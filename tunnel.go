package tunnel

import (
	"net"
)

// Tunnel is a multiplexed, encrypted tunnel over a single WebSocket
// connection. It is safe for concurrent use. Both ends can open and accept
// streams.
type Tunnel struct {
	sess *muxSession
	conn *secureConn
}

// Open opens a new multiplexed stream and returns it as a net.Conn.
func (t *Tunnel) Open() (net.Conn, error) {
	st, err := t.sess.OpenStream()
	if err != nil {
		return nil, err
	}
	return st, nil
}

// Accept waits for and returns the next stream opened by the peer.
func (t *Tunnel) Accept() (net.Conn, error) {
	st, err := t.sess.AcceptStream()
	if err != nil {
		return nil, err
	}
	return st, nil
}

// Close closes the tunnel and all of its streams.
func (t *Tunnel) Close() error {
	return t.sess.Close()
}

// Done returns a channel that is closed when the tunnel shuts down.
func (t *Tunnel) Done() <-chan struct{} {
	return t.sess.done
}

// LocalAddr returns the local address of the tunnel.
func (t *Tunnel) LocalAddr() net.Addr {
	return t.conn.LocalAddr()
}

// RemoteAddr returns the remote address of the tunnel.
func (t *Tunnel) RemoteAddr() net.Addr {
	return t.conn.RemoteAddr()
}

// Addr implements net.Listener.
func (t *Tunnel) Addr() net.Addr {
	return t.LocalAddr()
}

var (
	_ net.Listener = (*Tunnel)(nil)
	_ net.Conn     = (*muxStream)(nil)
)
