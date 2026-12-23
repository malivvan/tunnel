//go:build !js

package tunnel

import (
	"context"
	"io"
	"net"
	"strings"

	"github.com/malivvan/tunnel/internal/tls"
	"github.com/malivvan/tunnel/internal/ws"
)

// ServeConn upgrades an already accepted raw connection to a WebSocket tunnel
// using the in-tree WebSocket implementation (no net/http is involved), performs
// the hybrid handshake and serves streams until the tunnel or server closes.
//
// If TLS is desired, wrap the listener or connection with NewTLSListener or
// TLSConfig before calling ServeConn (or use ListenAndServe).
func (s *Server) ServeConn(raw io.ReadWriteCloser) error {
	if raw == nil {
		return errNilConn
	}
	if s.cfgErr != nil {
		_ = raw.Close()
		return s.cfgErr
	}
	conn := NetConn(raw)
	if !s.registerConn(conn) {
		_ = conn.Close()
		return net.ErrClosed
	}
	defer func() {
		s.unregisterConn(conn)
		_ = conn.Close()
	}()

	wc, err := ws.Serve(conn, &ws.AcceptOptions{
		InsecureSkipVerify: s.cfg.insecureSkipVerify,
		OriginPatterns:     s.cfg.originPatterns,
	})
	if err != nil {
		return err
	}
	pc := newWSPacketConn(wc)

	hsCtx, cancel := context.WithTimeout(context.Background(), s.config.HandshakeTimeout)
	c2s, s2c, err := serverHandshake(hsCtx, pc, s.cfg.psk)
	cancel()
	if err != nil {
		_ = wc.CloseNow()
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
// the listener is wrapped with the in-tree TLS implementation. An addr with a
// "unix://" prefix is treated as a Unix domain socket path; any other value is
// passed to net.Listen("tcp", addr).
func (s *Server) ListenAndServe(addr string, tlsConfig *TLSConfig) error {
	if strings.HasPrefix(addr, "unix://") {
		return s.ListenAndServeUnix(strings.TrimPrefix(addr, "unix://"), tlsConfig)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	if tlsConfig != nil {
		ln = tls.NewListener(ln, tlsConfig)
	}
	defer func() { _ = ln.Close() }()
	return s.Serve(ln)
}

// ListenAndServeUnix listens on the Unix domain socket at path and serves
// tunnels. When tlsConfig is non-nil the listener is wrapped with the in-tree
// TLS implementation. A stale socket file left at path is replaced; an
// existing non-socket file is rejected. The socket file is removed when the
// server closes. On platforms without Unix domain socket support the call
// returns an error wrapping ErrUnsupported.
func (s *Server) ListenAndServeUnix(path string, tlsConfig *TLSConfig) error {
	if s.cfgErr != nil {
		return s.cfgErr
	}
	ln, err := listenUnixSocket(path)
	if err != nil {
		return err
	}
	if tlsConfig != nil {
		ln = tls.NewListener(ln, tlsConfig)
	}
	defer func() { _ = ln.Close() }()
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
