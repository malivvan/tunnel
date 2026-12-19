package tunnel

import (
	"net"

	"github.com/malivvan/tunnel/internal/tls"
)

// NewTLSListener wraps inner with the in-tree TLS server implementation.
func NewTLSListener(inner net.Listener, config *TLSConfig) net.Listener {
	return tls.NewListener(inner, config)
}

// NewTLSServerConn wraps a raw connection with the in-tree TLS server
// implementation.
func NewTLSServerConn(conn net.Conn, config *TLSConfig) net.Conn {
	return tls.Server(conn, config)
}

// LoadX509KeyPair reads and parses a public/private key pair from files.
func LoadX509KeyPair(certFile, keyFile string) (TLSCertificate, error) {
	return tls.LoadX509KeyPair(certFile, keyFile)
}

// X509KeyPair parses a public/private key pair from PEM encoded data.
func X509KeyPair(certPEMBlock, keyPEMBlock []byte) (TLSCertificate, error) {
	return tls.X509KeyPair(certPEMBlock, keyPEMBlock)
}
