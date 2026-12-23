package tunnel

import (
	"errors"
	"io"
	"net"
	"sync"
)

// ErrUnsupported is returned by operations that are not supported on the
// current platform, such as server methods on js/wasm or Unix sockets on
// platforms without Unix domain socket support.
var ErrUnsupported = errors.New("tunnel: not supported on this platform")

// Server accepts WebSocket tunnel connections from a raw net.Listener
// without importing net/http, and exposes the multiplexed streams through the
// net.Listener interface. It composes directly with binco rpc:
//
//	rpcServer.Serve(tunnelServer)
type Server struct {
	cfg      *serverConfig
	config   *Config
	cfgErr   error
	acceptCh chan net.Conn
	done     chan struct{}

	closeOnce sync.Once
	closeErr  error

	mu      sync.Mutex
	ln      net.Listener
	tunnels map[*Tunnel]struct{}
	conns   map[net.Conn]struct{}
}

// NewServer creates a tunnel Server configured by opts.
func NewServer(opts ...ServerOption) *Server {
	cfg := newServerConfig(opts)
	config, err := cfg.config.normalized()
	return &Server{
		cfg:      cfg,
		config:   config,
		cfgErr:   err,
		acceptCh: make(chan net.Conn, 1024),
		done:     make(chan struct{}),
		tunnels:  make(map[*Tunnel]struct{}),
		conns:    make(map[net.Conn]struct{}),
	}
}

func (s *Server) registerConn(conn net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	select {
	case <-s.done:
		return false
	default:
	}
	s.conns[conn] = struct{}{}
	return true
}

func (s *Server) unregisterConn(conn net.Conn) {
	s.mu.Lock()
	delete(s.conns, conn)
	s.mu.Unlock()
}

func (s *Server) registerTunnel(t *Tunnel) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	select {
	case <-s.done:
		return false
	default:
	}
	s.tunnels[t] = struct{}{}
	return true
}

func (s *Server) unregisterTunnel(t *Tunnel) {
	s.mu.Lock()
	delete(s.tunnels, t)
	s.mu.Unlock()
}

func (s *Server) deliverStream(conn net.Conn) bool {
	select {
	case <-s.done:
		return false
	default:
	}
	select {
	case s.acceptCh <- conn:
		return true
	case <-s.done:
		return false
	}
}

// Close closes the server, its listener, active connections and tunnels.
// Accept returns net.ErrClosed afterwards.
func (s *Server) Close() error {
	s.closeOnce.Do(func() {
		close(s.done)

		s.mu.Lock()
		ln := s.ln
		conns := make([]net.Conn, 0, len(s.conns))
		for c := range s.conns {
			conns = append(conns, c)
		}
		tunnels := make([]*Tunnel, 0, len(s.tunnels))
		for t := range s.tunnels {
			tunnels = append(tunnels, t)
		}
		s.mu.Unlock()

		if ln != nil {
			if err := ln.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				s.closeErr = err
			}
		}
		for _, c := range conns {
			_ = c.Close()
		}
		for _, t := range tunnels {
			_ = t.Close()
		}
		for {
			select {
			case c := <-s.acceptCh:
				if c != nil {
					_ = c.Close()
				}
			default:
				return
			}
		}
	})
	return s.closeErr
}

// NewTunnel builds a server-role tunnel over an already established
// connection using the server's configuration and PSK. The connection may be
// anything from an io.ReadWriteCloser to a net.Conn.
func (s *Server) NewTunnel(conn io.ReadWriteCloser) (*Tunnel, error) {
	if s.cfgErr != nil {
		return nil, s.cfgErr
	}
	return newRawTunnel(conn, s.config, s.cfg.psk, false)
}

// Addr returns the address of the listener passed to Serve, if any.
func (s *Server) Addr() net.Addr {
	s.mu.Lock()
	ln := s.ln
	s.mu.Unlock()
	if ln != nil {
		return ln.Addr()
	}
	return tunnelAddr{network: "tunnel", address: "tunnel"}
}

// NewClient builds a client-role tunnel over an already established
// connection. conn may be anything from an io.ReadWriteCloser to a net.Conn;
// missing net.Conn methods (deadlines and addresses) are supplied dynamically
// by NetConn. Unlike Dial, no WebSocket handshake is performed: the connection
// carries the tunnel handshake and encrypted multiplexer frames directly.
func NewClient(conn io.ReadWriteCloser, opts ...DialOption) (*Tunnel, error) {
	cfg := newDialConfig(opts)
	mcfg, err := cfg.config.normalized()
	if err != nil {
		return nil, err
	}
	return newRawTunnel(conn, mcfg, cfg.psk, true)
}

// NewServerConn builds a server-role tunnel over an already established
// connection. It is the server-side counterpart of NewClient and accepts
// anything from an io.ReadWriteCloser to a net.Conn.
func NewServerConn(conn io.ReadWriteCloser, opts ...ServerOption) (*Tunnel, error) {
	cfg := newServerConfig(opts)
	mcfg, err := cfg.config.normalized()
	if err != nil {
		return nil, err
	}
	return newRawTunnel(conn, mcfg, cfg.psk, false)
}

var _ net.Listener = (*Server)(nil)
