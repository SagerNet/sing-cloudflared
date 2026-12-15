package cloudflared

import (
	"context"
	"net"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func (s *Service) dialRouterTCP(ctx context.Context, destination M.Socksaddr, connectTimeout time.Duration, keepAlive time.Duration) (net.Conn, error) {
	if connectTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, connectTimeout)
		defer cancel()
	}
	conn, err := s.connectionDialer.DialContext(ctx, N.NetworkTCP, destination)
	if err != nil {
		return nil, err
	}
	if keepAlive > 0 {
		tcpConn, isTCPConn := conn.(interface {
			SetKeepAlive(bool) error
			SetKeepAlivePeriod(time.Duration) error
		})
		if isTCPConn {
			_ = tcpConn.SetKeepAlive(true)
			_ = tcpConn.SetKeepAlivePeriod(keepAlive)
		}
	}
	return conn, nil
}
