//go:build !js

package tunnel

import (
	"context"
	"io"
	"net"

	"github.com/malivvan/http/websocket"
	"github.com/malivvan/tls"
)

// ServeConn upgrades an already accepted raw connection to a WebSocket tunnel
// using github.com/malivvan/http/websocket (no net/http is involved), performs
// the hybrid handshake and serves streams until the tunnel or server closes.
//
// If TLS is desired, wrap the listener or connection with github.com/malivvan/tls
// before calling ServeConn (or use ListenAndServe).
func (s *Server) ServeConn(raw io.ReadWriteCloser) error {
	if raw == nil {
		return errNilConn
	}
	if s.cfgErr != nil {
		_ = raw.Close()
		return s.cfgErr
	}
	conn := NetConn(raw)
	if conn == nil {
		_ = raw.Close()
		return errNilConn
	}
	if !s.registerConn(conn) {
		_ = conn.Close()
		return net.ErrClosed
	}
	defer func() {
		s.unregisterConn(conn)
		_ = conn.Close()
	}()

	ws, err := websocket.Serve(conn, &websocket.AcceptOptions{
		InsecureSkipVerify: s.cfg.insecureSkipVerify,
		OriginPatterns:     s.cfg.originPatterns,
	})
	if err != nil {
		return err
	}
	pc := newWSPacketConn(ws)

	hsCtx, cancel := context.WithTimeout(context.Background(), s.config.HandshakeTimeout)
	c2s, s2c, err := serverHandshake(hsCtx, pc, s.cfg.psk)
	cancel()
	if err != nil {
		_ = ws.CloseNow()
		return err
	}

	sc := newSecureConn(pc, c2s, s2c, s.config.MaxMessageSize,
		nonNilAddr(conn.LocalAddr(), "local"), nonNilAddr(conn.RemoteAddr(), "remote"))
	sess := newMuxSession(sc, s.config, false)
	t := &Tunnel{sess: sess, conn: sc}

	if !s.registerTunnel(t) {
		_ = t.Close()
		return net.ErrClosed
	}
	defer func() {
		s.unregisterTunnel(t)
		_ = t.Close()
	}()

	if s.cfg.tunnelHandler != nil {
		s.cfg.tunnelHandler(t)
		return nil
	}

	for {
		st, err := sess.AcceptStream()
		if err != nil {
			return nil
		}
		if !s.deliverStream(st) {
			_ = st.Close()
			return nil
		}
	}
}

// Serve accepts raw connections from ln and serves each as a tunnel. It
// blocks until ln fails or the server is closed.
func (s *Server) Serve(ln net.Listener) error {
	if s.cfgErr != nil {
		return s.cfgErr
	}
	s.mu.Lock()
	select {
	case <-s.done:
		s.mu.Unlock()
		return net.ErrClosed
	default:
	}
	s.ln = ln
	s.mu.Unlock()

	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-s.done:
				return net.ErrClosed
			default:
				return err
			}
		}
		go func(c net.Conn) {
			_ = s.ServeConn(c)
		}(conn)
	}
}

// ListenAndServe listens on addr and serves tunnels. When tlsConfig is non-nil
// the listener is wrapped with github.com/malivvan/tls.
func (s *Server) ListenAndServe(addr string, tlsConfig *tls.Config) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	if tlsConfig != nil {
		ln = tls.NewListener(ln, tlsConfig)
	}
	defer ln.Close()
	return s.Serve(ln)
}

// Accept returns the next multiplexed stream accepted from any tunnel.
func (s *Server) Accept() (net.Conn, error) {
	if s.cfgErr != nil {
		return nil, s.cfgErr
	}
	select {
	case conn := <-s.acceptCh:
		if conn == nil {
			return nil, net.ErrClosed
		}
		return conn, nil
	case <-s.done:
		return nil, net.ErrClosed
	}
}
