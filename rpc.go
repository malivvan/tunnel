package tunnel

import (
	"context"
	"net"

	"github.com/malivvan/binco/rpc"
)

// Dialer returns a binco rpc.DialerFunc that opens a new multiplexed stream
// on the tunnel for every dial. The rpc client can therefore reconnect over
// the same tunnel without redoing the WebSocket or hybrid handshake.
func (t *Tunnel) Dialer() rpc.DialerFunc {
	return func() (net.Conn, error) {
		return t.Open()
	}
}

// DialRPC dials a tunnel and returns a binco rpc.Client running over a fresh
// stream of that tunnel, together with the underlying tunnel. The optional
// handler is passed to rpc.NewClient.
func DialRPC(ctx context.Context, url string, handler rpc.Handler, opts ...DialOption) (*rpc.Client, *Tunnel, error) {
	tun, err := Dial(ctx, url, opts...)
	if err != nil {
		return nil, nil, err
	}
	var args []interface{}
	if handler != nil {
		args = append(args, handler)
	}
	client, err := rpc.NewClient(tun.Dialer(), args...)
	if err != nil {
		_ = tun.Close()
		return nil, nil, err
	}
	return client, tun, nil
}

// ServeRPC serves the binco rpc server over the tunnel's accepted streams.
func (s *Server) ServeRPC(server *rpc.Server) error {
	return server.Serve(s)
}

// ServeRPC serves the binco rpc server over streams accepted by this tunnel.
func (t *Tunnel) ServeRPC(server *rpc.Server) error {
	return server.Serve(t)
}
