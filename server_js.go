//go:build js

package tunnel

import (
	"io"
	"net"

	"github.com/malivvan/tls"
)

// ServeConn returns ErrUnsupported on js/wasm.
func (s *Server) ServeConn(conn io.ReadWriteCloser) error {
	return ErrUnsupported
}

// Serve returns ErrUnsupported on js/wasm.
func (s *Server) Serve(ln net.Listener) error {
	return ErrUnsupported
}

// ListenAndServe returns ErrUnsupported on js/wasm.
func (s *Server) ListenAndServe(addr string, tlsConfig *tls.Config) error {
	return ErrUnsupported
}

// Accept returns ErrUnsupported on js/wasm.
func (s *Server) Accept() (net.Conn, error) {
	return nil, ErrUnsupported
}
