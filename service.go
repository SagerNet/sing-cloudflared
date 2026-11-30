package cloudflared

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"math/rand"
	"net"
	"net/http"
	"runtime/debug"
	"slices"
	"sync"
	"time"

	"github.com/sagernet/sing-cloudflared/internal/config"
	"github.com/sagernet/sing-cloudflared/internal/control"
	"github.com/sagernet/sing-cloudflared/internal/datagram"
	"github.com/sagernet/sing-cloudflared/internal/discovery"
	"github.com/sagernet/sing-cloudflared/internal/protocol"
	"github.com/sagernet/sing-cloudflared/internal/transport"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/common/logger"
	N "github.com/sagernet/sing/common/network"

	"github.com/google/uuid"
)

var (
	discoverEdge        = discovery.DiscoverEdge
	newQUICConnection   = transport.NewQUICConnection
	newHTTP2Connection  = transport.NewHTTP2Connection
	serveQUICConnection = func(connection *transport.QUICConnection, ctx context.Context, handler transport.StreamHandler) error {
		return connection.Serve(ctx, handler)
	}
	serveHTTP2Connection = func(connection *transport.HTTP2Connection, ctx context.Context) error {
		return connection.Serve(ctx)
	}
)

type Service struct {
	ctx              context.Context
	cancel           context.CancelFunc
	logger           logger.ContextLogger
	connectionDialer N.Dialer
	icmpHandler      ICMPHandler
	connContext      func(context.Context) context.Context
	clientVersion    string
	locallyManaged   *LocallyManagedOptions
	credentials      protocol.Credentials
	connectorID      uuid.UUID
	haConnections    int
	protocol         string
	postQuantum      bool
	protocolSelector transport.ProtocolSelector
	region           string
	edgeIPVersion    int
	datagramVersion  string
	featureSelector  *transport.FeatureSelector
	gracePeriod      time.Duration
	configManager    *config.ConfigManager
	flowLimiter      *datagram.FlowLimiter
	accessCache      *accessValidatorCache
	controlDialer    N.Dialer
	tunnelDialer     N.Dialer
	controlResolver  Resolver
	tunnelResolver   Resolver

	credentialsAccess sync.Mutex

	connectionAccess sync.Mutex
	connections      []io.Closer
	done             sync.WaitGroup

	datagramMuxerAccess sync.Mutex
	datagramV2Muxers    map[protocol.DatagramSender]*datagram.DatagramV2Muxer
	datagramV3Muxers    map[protocol.DatagramSender]*datagram.DatagramV3Muxer
	datagramV3Manager   *datagram.DatagramV3SessionManager

	connectedAccess  sync.Mutex
	connectedIndices map[uint8]struct{}
	connectedNotify  chan uint8

	stateAccess      sync.Mutex
	connectionStates []connectionState

	directTransportAccess sync.Mutex
	directTransports      map[string]*http.Transport
}

type connectionState struct {
	protocol string
	retries  uint8
}

func connectionRetryDecision(err error) (retry bool, cancelAll bool) {
	switch {
	case err == nil:
		return false, false
	case E.IsMulti(err, control.ErrNonRemoteManagedTunnelUnsupported):
		return false, true
	case control.IsPermanentRegistrationError(err):
		return false, false
	default:
		return true, false
	}
}

func NewService(options ServiceOptions) (*Service, error) {
	var (
		credentials   protocol.Credentials
		configManager *config.ConfigManager
		err           error
	)
	haConnections := options.HAConnections
	if options.LocallyManaged != nil {
		if options.Token != "" {
			return nil, E.New("token and locally managed tunnel are mutually exclusive")
		}
		if options.LocallyManaged.Credentials != nil {
			credentials = *options.LocallyManaged.Credentials
		} else if options.LocallyManaged.Renew == nil {
			return nil, E.New("missing credentials")
		}
		if haConnections <= 0 {
			haConnections = 1
		}
		configManager, err = config.NewLocalConfigManager(options.LocallyManaged.Service)
	} else {
		if options.Token == "" {
			return nil, E.New("missing token")
		}
		credentials, err = parseToken(options.Token)
		if err != nil {
			return nil, E.Cause(err, "parse token")
		}
		if haConnections <= 0 {
			haConnections = 4
		}
		configManager, err = config.NewConfigManager()
	}
	if err != nil {
		return nil, E.Cause(err, "build cloudflared runtime config")
	}

	serviceLogger := options.Logger
	if serviceLogger == nil {
		serviceLogger = logger.NOP()
	}

	normalizedProtocol, err := transport.NormalizeProtocol(options.Protocol)
	if err != nil {
		return nil, err
	}
	selector, err := transport.NewProtocolSelector(normalizedProtocol, options.PostQuantum)
	if err != nil {
		return nil, err
	}
	if options.Protocol == transport.ProtocolH2MUX {
		serviceLogger.Warn("h2mux is no longer supported, using HTTP/2 instead")
	}

	edgeIPVersion := options.EdgeIPVersion
	if edgeIPVersion != 0 && edgeIPVersion != 4 && edgeIPVersion != 6 {
		return nil, E.New("unsupported edge_ip_version: ", edgeIPVersion, ", expected 0, 4 or 6")
	}

	datagramVersion := options.DatagramVersion
	if datagramVersion != "" && datagramVersion != protocol.DefaultDatagramVersion && datagramVersion != protocol.DatagramVersionV3 {
		return nil, E.New("unsupported datagram_version: ", datagramVersion, ", expected v2 or v3")
	}

	gracePeriod := options.GracePeriod
	if gracePeriod <= 0 {
		gracePeriod = 30 * time.Second
	}

	controlDialer := options.ControlDialer
	if controlDialer == nil {
		controlDialer = N.SystemDialer
	}
	tunnelDialer := options.TunnelDialer
	if tunnelDialer == nil {
		tunnelDialer = N.SystemDialer
	}
	var featureResolver transport.TXTResolver = net.DefaultResolver
	if options.ControlResolver != nil {
		featureResolver = options.ControlResolver
	}

	region := options.Region
	if region != "" && credentials.Endpoint != "" {
		return nil, E.New("region cannot be specified when credentials already include an endpoint")
	}
	if region == "" {
		region = credentials.Endpoint
	}

	clientVersion := options.ClientVersion
	if clientVersion == "" {
		clientVersion = "sing-cloudflared"
	}

	serviceCtx, cancel := context.WithCancel(context.Background())

	return &Service{
		ctx:               serviceCtx,
		cancel:            cancel,
		logger:            serviceLogger,
		connectionDialer:  options.ConnectionDialer,
		icmpHandler:       options.ICMPHandler,
		connContext:       options.ConnContext,
		clientVersion:     clientVersion,
		locallyManaged:    options.LocallyManaged,
		credentials:       credentials,
		connectorID:       uuid.New(),
		haConnections:     haConnections,
		protocol:          normalizedProtocol,
		postQuantum:       options.PostQuantum,
		protocolSelector:  selector,
		region:            region,
		edgeIPVersion:     edgeIPVersion,
		datagramVersion:   datagramVersion,
		featureSelector:   transport.NewFeatureSelector(credentials.AccountTag, datagramVersion, featureResolver),
		gracePeriod:       gracePeriod,
		configManager:     configManager,
		flowLimiter:       &datagram.FlowLimiter{},
		accessCache:       &accessValidatorCache{values: make(map[string]accessValidator), dialer: controlDialer},
		controlDialer:     controlDialer,
		tunnelDialer:      tunnelDialer,
		controlResolver:   options.ControlResolver,
		tunnelResolver:    options.TunnelResolver,
		datagramV2Muxers:  make(map[protocol.DatagramSender]*datagram.DatagramV2Muxer),
		datagramV3Muxers:  make(map[protocol.DatagramSender]*datagram.DatagramV3Muxer),
		datagramV3Manager: datagram.NewDatagramV3SessionManager(),
		connectedIndices:  make(map[uint8]struct{}),
		connectedNotify:   make(chan uint8, haConnections),
		connectionStates:  make([]connectionState, haConnections),
		directTransports:  make(map[string]*http.Transport),
	}, nil
}

func (s *Service) Start() (err error) {
	defer func() {
		if err != nil {
			s.cancel()
		}
	}()
	s.logger.Info("starting Cloudflare Tunnel with ", s.haConnections, " HA connections")
	s.featureSelector.Start(s.ctx)

	if s.locallyManaged != nil && s.currentCredentials().TunnelID == uuid.Nil {
		err := s.renewCredentials(uuid.Nil)
		if err != nil {
			return err
		}
	}

	regions, err := discoverEdge(s.ctx, s.region, s.controlDialer, s.controlResolver, s.tunnelResolver)
	if err != nil {
		return E.Cause(err, "discover edge")
	}
	pool := newEdgeAddrPool(regions, s.edgeIPVersion)
	availableAddrs := pool.availableAddrs()
	if availableAddrs == 0 {
		return E.New("no edge addresses available")
	}
	if cappedHAConnections := effectiveHAConnections(s.haConnections, availableAddrs); cappedHAConnections != s.haConnections {
		s.logger.Info("requested ", s.haConnections, " HA connections but only ", cappedHAConnections, " edge addresses are available")
		s.haConnections = cappedHAConnections
	}

	for connIndex := 0; connIndex < s.haConnections; connIndex++ {
		s.initializeConnectionState(uint8(connIndex))
		s.done.Add(1)
		stopped := make(chan error, 1)
		go func() {
			stopped <- s.superviseConnection(uint8(connIndex), pool)
		}()
		select {
		case readyConnIndex := <-s.connectedNotify:
			if readyConnIndex != uint8(connIndex) {
				s.logger.Debug("received unexpected ready notification for connection ", readyConnIndex)
			}
		case <-time.After(firstConnectionReadyTimeout):
		case err := <-stopped:
			if err == nil {
				return s.ctx.Err()
			}
			s.connectedAccess.Lock()
			connected := len(s.connectedIndices) > 0
			s.connectedAccess.Unlock()
			if !connected || s.ctx.Err() != nil {
				return err
			}
		}
	}
	return nil
}

func (s *Service) notifyConnected(connIndex uint8, _ string) {
	s.stateAccess.Lock()
	s.ensureConnectionStateLocked(connIndex)
	state := s.connectionStates[connIndex]
	state.retries = 0
	state.protocol = s.currentProtocol()
	s.connectionStates[connIndex] = state
	s.stateAccess.Unlock()

	if s.connectedNotify == nil {
		return
	}
	s.connectedAccess.Lock()
	if _, loaded := s.connectedIndices[connIndex]; loaded {
		s.connectedAccess.Unlock()
		return
	}
	s.connectedIndices[connIndex] = struct{}{}
	s.connectedAccess.Unlock()
	s.connectedNotify <- connIndex
}

func (s *Service) ApplyConfig(version int32, configData []byte) config.UpdateResult {
	result := s.configManager.Apply(version, configData)
	if result.Err != nil {
		s.logger.Error("update ingress configuration: ", result.Err)
		return result
	}
	s.resetDirectOriginTransports()
	s.logger.Info("updated ingress configuration (version ", result.LastAppliedVersion, ")")
	return result
}

func (s *Service) maxActiveFlows() uint64 {
	return s.configManager.Snapshot().WarpRouting.MaxActiveFlows
}

func (s *Service) Close() error {
	s.cancel()
	s.done.Wait()
	s.connectionAccess.Lock()
	for _, connection := range s.connections {
		connection.Close()
	}
	s.connections = nil
	s.connectionAccess.Unlock()
	s.resetDirectOriginTransports()
	return nil
}

const (
	backoffBaseTime             = time.Second
	backoffMaxTime              = 2 * time.Minute
	firstConnectionReadyTimeout = 15 * time.Second
	edgePrimaryRetryTimeout     = 10 * time.Minute
)

func (s *Service) superviseConnection(connIndex uint8, pool *edgeAddrPool) error {
	defer s.done.Done()
	defer pool.release(connIndex)

	edgeAddr := pool.next(connIndex)
	for {
		select {
		case <-s.ctx.Done():
			return nil
		default:
		}

		tunnelID := s.currentCredentials().TunnelID
		err := s.safeServeConnection(connIndex, edgeAddr)
		if err == nil || s.ctx.Err() != nil {
			return nil
		}
		if s.locallyManaged != nil && s.locallyManaged.Renew != nil && errors.Is(err, control.ErrUnauthorized) {
			s.logger.Warn("tunnel ", tunnelID, " rejected: ", err)
			err = s.renewCredentials(tunnelID)
			if err == nil {
				continue
			}
		}
		retry, cancelAll := connectionRetryDecision(err)
		if cancelAll {
			s.logger.Error("connection ", connIndex, " failed permanently: ", err)
			s.cancel()
			return err
		}
		if !retry {
			s.logger.Error("connection ", connIndex, " failed permanently: ", err)
			return err
		}

		retries, switchedProtocol, switched := s.recordConnectionFailure(connIndex, err)
		edgeAddr = pool.next(connIndex)
		backoff := backoffDuration(int(retries))
		retryableErr, isRetryable := E.Cast[*protocol.RetryableError](err)
		if isRetryable && retryableErr.Delay > 0 {
			backoff = retryableErr.Delay
		}
		if switched {
			s.logger.Warn("connection ", connIndex, " switching to fallback protocol ", switchedProtocol, ": ", err)
		}
		s.logger.Error("connection ", connIndex, " failed: ", err, ", retrying in ", backoff)

		select {
		case <-time.After(backoff):
		case <-s.ctx.Done():
			return nil
		}
	}
}

func (s *Service) serveConnection(connIndex uint8, edgeAddr *discovery.EdgeAddr) error {
	state := s.connectionState(connIndex)
	connProtocol := state.protocol
	numPreviousAttempts := state.retries
	datagramVersion, features := s.currentConnectionFeatures()

	switch connProtocol {
	case transport.ProtocolQUIC:
		return s.serveQUIC(connIndex, edgeAddr, datagramVersion, features, numPreviousAttempts)
	case transport.ProtocolHTTP2:
		return s.serveHTTP2(connIndex, edgeAddr, features, numPreviousAttempts)
	default:
		return E.New("unsupported protocol: ", connProtocol)
	}
}

func (s *Service) safeServeConnection(connIndex uint8, edgeAddr *discovery.EdgeAddr) (err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			err = E.New("panic in serve connection: ", recovered, "\n", string(debug.Stack()))
		}
	}()
	return s.serveConnection(connIndex, edgeAddr)
}

func (s *Service) serveQUIC(connIndex uint8, edgeAddr *discovery.EdgeAddr, datagramVersion string, features []string, numPreviousAttempts uint8) error {
	s.logger.Info("connecting to edge via QUIC (connection ", connIndex, ")")

	connection, err := newQUICConnection(
		s.ctx, edgeAddr, connIndex,
		s.currentCredentials(), s.connectorID, datagramVersion,
		features, numPreviousAttempts, s.gracePeriod, s.tunnelDialer, func() {
			s.notifyConnected(connIndex, transport.ProtocolQUIC)
		}, s.logger,
	)
	if err != nil {
		return E.Cause(err, "create QUIC connection")
	}
	connection.LocallyManaged = s.locallyManaged != nil

	s.trackConnection(connection)
	defer func() {
		s.untrackConnection(connection)
		s.removeDatagramMuxer(connection)
	}()

	return serveQUICConnection(connection, s.ctx, &streamHandlerAdapter{s})
}

func (s *Service) currentConnectionFeatures() (string, []string) {
	version, features := s.featureSelector.Snapshot()
	if s.postQuantum && !transport.HasFeature(features, transport.FeaturePostQuantum) {
		features = append(features, transport.FeaturePostQuantum)
	}
	return version, features
}

func (s *Service) serveHTTP2(connIndex uint8, edgeAddr *discovery.EdgeAddr, features []string, numPreviousAttempts uint8) error {
	s.logger.Info("connecting to edge via HTTP/2 (connection ", connIndex, ")")

	connection, err := newHTTP2Connection(
		s.ctx, edgeAddr, connIndex,
		s.currentCredentials(), s.connectorID,
		features, numPreviousAttempts, s.gracePeriod, s.tunnelDialer,
		&http2HandlerAdapter{s}, s.logger,
	)
	if err != nil {
		return E.Cause(err, "create HTTP/2 connection")
	}
	connection.LocallyManaged = s.locallyManaged != nil

	s.trackConnection(connection)
	defer s.untrackConnection(connection)

	return serveHTTP2Connection(connection, s.ctx)
}

func (s *Service) initializeConnectionState(connIndex uint8) {
	s.stateAccess.Lock()
	defer s.stateAccess.Unlock()
	s.ensureConnectionStateLocked(connIndex)
	if s.connectionStates[connIndex].protocol == "" {
		s.connectionStates[connIndex].protocol = s.currentProtocol()
	}
}

func (s *Service) connectionState(connIndex uint8) connectionState {
	s.stateAccess.Lock()
	defer s.stateAccess.Unlock()
	s.ensureConnectionStateLocked(connIndex)
	state := s.connectionStates[connIndex]
	if state.protocol == "" {
		state.protocol = s.currentProtocol()
		s.connectionStates[connIndex] = state
	}
	return state
}

func (s *Service) recordConnectionFailure(connIndex uint8, err error) (uint8, string, bool) {
	s.stateAccess.Lock()
	defer s.stateAccess.Unlock()
	s.ensureConnectionStateLocked(connIndex)
	state := s.connectionStates[connIndex]
	if state.protocol == "" {
		state.protocol = s.currentProtocol()
	}
	if state.retries < transport.DefaultProtocolRetry {
		state.retries++
	}
	backoffRetries := state.retries
	if state.protocol == transport.ProtocolQUIC && (backoffRetries >= transport.DefaultProtocolRetry || transport.IsQUICBroken(err)) {
		if fallback, hasFallback := s.fallbackProtocol(); hasFallback && state.protocol != fallback {
			state.protocol = fallback
			state.retries = 0
			s.connectionStates[connIndex] = state
			return backoffRetries, fallback, true
		}
	}
	s.connectionStates[connIndex] = state
	return backoffRetries, "", false
}

func (s *Service) incrementConnectionRetries(connIndex uint8) uint8 {
	s.stateAccess.Lock()
	defer s.stateAccess.Unlock()
	s.ensureConnectionStateLocked(connIndex)
	state := s.connectionStates[connIndex]
	if state.retries < transport.DefaultProtocolRetry {
		state.retries++
	}
	s.connectionStates[connIndex] = state
	return state.retries
}

func (s *Service) ensureConnectionStateLocked(connIndex uint8) {
	requiredLen := int(connIndex) + 1
	if len(s.connectionStates) >= requiredLen {
		return
	}
	grown := make([]connectionState, requiredLen)
	copy(grown, s.connectionStates)
	s.connectionStates = grown
}

func (s *Service) selector() transport.ProtocolSelector {
	if s.protocolSelector != nil {
		return s.protocolSelector
	}
	selector, err := transport.NewProtocolSelector(s.protocol, s.postQuantum)
	if err != nil {
		return staticProtocolSelector{current: transport.ProtocolQUIC}
	}
	return selector
}

func (s *Service) currentProtocol() string {
	return s.selector().Current()
}

func (s *Service) fallbackProtocol() (string, bool) {
	return s.selector().Fallback()
}

func (s *Service) resetDirectOriginTransports() {
	s.directTransportAccess.Lock()
	transports := s.directTransports
	s.directTransports = make(map[string]*http.Transport)
	s.directTransportAccess.Unlock()

	for _, t := range transports {
		t.CloseIdleConnections()
	}
}

func (s *Service) trackConnection(connection io.Closer) {
	s.connectionAccess.Lock()
	defer s.connectionAccess.Unlock()
	s.connections = append(s.connections, connection)
}

func (s *Service) untrackConnection(connection io.Closer) {
	s.connectionAccess.Lock()
	defer s.connectionAccess.Unlock()
	for index, tracked := range s.connections {
		if tracked == connection {
			s.connections = append(s.connections[:index], s.connections[index+1:]...)
			break
		}
	}
}

func backoffDuration(retries int) time.Duration {
	backoff := backoffBaseTime * (1 << min(retries, 7))
	if backoff > backoffMaxTime {
		backoff = backoffMaxTime
	}
	jitter := time.Duration(rand.Int63n(int64(backoff / 2)))
	return backoff/2 + jitter
}

type edgeAddrPool struct {
	access       sync.Mutex
	regions      []edgeAddrRegion
	regionCursor int
	usedBy       map[*discovery.EdgeAddr]uint8
}

type edgeAddrRegion struct {
	primary        edgeAddrSet
	secondary      edgeAddrSet
	primaryActive  bool
	primaryTimeout time.Time
}

type edgeAddrSet struct {
	addrs  []*discovery.EdgeAddr
	cursor int
}

func newEdgeAddrPool(regions [][]*discovery.EdgeAddr, edgeIPVersion int) *edgeAddrPool {
	regions = discovery.FilterByIPVersion(regions, edgeIPVersion)
	poolRegions := make([]edgeAddrRegion, 0, len(regions))
	for _, region := range regions {
		if len(region) == 0 {
			continue
		}
		primaryVersion := region[0].IPVersion
		var primary, secondary []*discovery.EdgeAddr
		for _, addr := range region {
			if addr.IPVersion == primaryVersion {
				primary = append(primary, addr)
			} else {
				secondary = append(secondary, addr)
			}
		}
		poolRegions = append(poolRegions, edgeAddrRegion{
			primary:       edgeAddrSet{addrs: primary},
			secondary:     edgeAddrSet{addrs: secondary},
			primaryActive: true,
		})
	}
	return &edgeAddrPool{
		regions: poolRegions,
		usedBy:  make(map[*discovery.EdgeAddr]uint8),
	}
}

func (r *edgeAddrRegion) activeSet() *edgeAddrSet {
	if r.primaryActive {
		return &r.primary
	}
	return &r.secondary
}

func (p *edgeAddrPool) availableAddrs() int {
	p.access.Lock()
	defer p.access.Unlock()
	var available int
	for index := range p.regions {
		for _, addr := range p.regions[index].activeSet().addrs {
			if _, inUse := p.usedBy[addr]; !inUse {
				available++
			}
		}
	}
	return available
}

func (p *edgeAddrPool) release(connIndex uint8) {
	p.access.Lock()
	defer p.access.Unlock()
	for addr, owner := range p.usedBy {
		if owner == connIndex {
			delete(p.usedBy, addr)
			return
		}
	}
}

func (p *edgeAddrPool) next(connIndex uint8) *discovery.EdgeAddr {
	p.access.Lock()
	defer p.access.Unlock()
	now := time.Now()
	var previous *discovery.EdgeAddr
	for addr, owner := range p.usedBy {
		if owner == connIndex {
			previous = addr
			delete(p.usedBy, addr)
			break
		}
	}
	failedRegion := -1
	if previous != nil {
		for index := range p.regions {
			region := &p.regions[index]
			inPrimary := slices.Contains(region.primary.addrs, previous)
			inSecondary := !inPrimary && slices.Contains(region.secondary.addrs, previous)
			if !inPrimary && !inSecondary {
				continue
			}
			failedRegion = index
			if region.primaryActive {
				if inPrimary && previous.IPVersion == 6 && len(region.secondary.addrs) > 0 {
					region.primaryActive = false
					region.primaryTimeout = now.Add(edgePrimaryRetryTimeout)
				}
			} else if previous.IPVersion == 4 || !now.Before(region.primaryTimeout) {
				region.primaryActive = true
				region.primaryTimeout = time.Time{}
			}
			break
		}
	}
	var (
		selected       *discovery.EdgeAddr
		selectedSet    *edgeAddrSet
		selectedIndex  int
		selectedRegion int
		selectedUsed   int
		selectedFailed bool
	)
	for offset := range p.regions {
		regionIndex := (p.regionCursor + offset) % len(p.regions)
		region := &p.regions[regionIndex]
		if !region.primaryActive && !region.primaryTimeout.IsZero() && !now.Before(region.primaryTimeout) {
			region.primaryActive = true
			region.primaryTimeout = time.Time{}
		}
		var used int
		for _, addr := range region.primary.addrs {
			if _, inUse := p.usedBy[addr]; inUse {
				used++
			}
		}
		for _, addr := range region.secondary.addrs {
			if _, inUse := p.usedBy[addr]; inUse {
				used++
			}
		}
		active := region.activeSet()
		var (
			candidate      *discovery.EdgeAddr
			candidateIndex int
		)
		for addrOffset := range active.addrs {
			index := (active.cursor + addrOffset) % len(active.addrs)
			addr := active.addrs[index]
			if _, inUse := p.usedBy[addr]; !inUse && addr != previous {
				candidate = addr
				candidateIndex = index
				break
			}
		}
		if candidate == nil {
			continue
		}
		fromFailedRegion := regionIndex == failedRegion
		if selected == nil || used < selectedUsed || (used == selectedUsed && selectedFailed && !fromFailedRegion) {
			selected = candidate
			selectedSet = active
			selectedIndex = candidateIndex
			selectedRegion = regionIndex
			selectedUsed = used
			selectedFailed = fromFailedRegion
		}
	}
	if selected == nil {
		for offset := range p.regions {
			regionIndex := (p.regionCursor + offset) % len(p.regions)
			active := p.regions[regionIndex].activeSet()
			for addrOffset := range active.addrs {
				index := (active.cursor + addrOffset) % len(active.addrs)
				addr := active.addrs[index]
				if _, inUse := p.usedBy[addr]; !inUse {
					selected = addr
					selectedSet = active
					selectedIndex = index
					selectedRegion = regionIndex
					break
				}
			}
			if selected != nil {
				break
			}
		}
	}
	if selected == nil {
		selected = previous
	} else {
		selectedSet.cursor = (selectedIndex + 1) % len(selectedSet.addrs)
		p.regionCursor = (selectedRegion + 1) % len(p.regions)
	}
	if selected != nil {
		p.usedBy[selected] = connIndex
	}
	return selected
}

func effectiveHAConnections(requested, available int) int {
	if available <= 0 {
		return 0
	}
	return min(requested, available)
}

func parseToken(token string) (protocol.Credentials, error) {
	data, err := base64.StdEncoding.DecodeString(token)
	if err != nil {
		return protocol.Credentials{}, E.Cause(err, "decode token")
	}
	var tunnelToken protocol.TunnelToken
	err = json.Unmarshal(data, &tunnelToken)
	if err != nil {
		return protocol.Credentials{}, E.Cause(err, "unmarshal token")
	}
	return tunnelToken.ToCredentials(), nil
}

type staticProtocolSelector struct {
	current string
}

func (s staticProtocolSelector) Current() string {
	return s.current
}

func (s staticProtocolSelector) Fallback() (string, bool) {
	return "", false
}

type streamHandlerAdapter struct {
	service *Service
}

func (a *streamHandlerAdapter) HandleDataStream(ctx context.Context, stream io.ReadWriteCloser, request *protocol.ConnectRequest, connIndex uint8) {
	a.service.handleDataStream(ctx, stream, request, connIndex)
}

func (a *streamHandlerAdapter) HandleRPCStream(ctx context.Context, stream io.ReadWriteCloser, connIndex uint8) {
	a.service.handleRPCStream(ctx, stream, connIndex)
}

func (a *streamHandlerAdapter) HandleRPCStreamWithSender(ctx context.Context, stream io.ReadWriteCloser, connIndex uint8, sender protocol.DatagramSender) {
	a.service.handleRPCStreamWithSender(ctx, stream, connIndex, sender)
}

func (a *streamHandlerAdapter) HandleDatagram(ctx context.Context, data []byte, sender protocol.DatagramSender) {
	a.service.handleDatagram(ctx, data, sender)
}

type http2HandlerAdapter struct {
	service *Service
}

func (a *http2HandlerAdapter) DispatchRequest(ctx context.Context, stream io.ReadWriteCloser, writer protocol.ConnectResponseWriter, request *protocol.ConnectRequest) {
	a.service.dispatchRequest(ctx, stream, writer, request)
}

func (a *http2HandlerAdapter) ApplyConfig(version int32, configData []byte) config.UpdateResult {
	return a.service.ApplyConfig(version, configData)
}

func (a *http2HandlerAdapter) NotifyConnected(connIndex uint8, connProtocol string) {
	a.service.notifyConnected(connIndex, connProtocol)
}
