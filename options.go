package tunnel

import (
	"time"

	"github.com/malivvan/tunnel/internal/tls"
)

// TLSConfig is the TLS configuration type accepted by WithTLSConfig and
// ListenAndServe.
type TLSConfig = tls.Config

// TLSCertificate is a TLS certificate chain and private key.
type TLSCertificate = tls.Certificate

// DialOption configures Dial and DialRPC.
type DialOption func(*dialConfig)

type dialConfig struct {
	config             *Config
	psk                []byte
	profile            string
	insecureSkipVerify bool
	tlsConfig          *tls.Config
	headers            map[string][]string
	unixSocket         string
	unixSocketSet      bool
}

// WithConfig sets the tunnel configuration. Zero fields fall back to their
// defaults.
func WithConfig(c *Config) DialOption {
	return func(cfg *dialConfig) {
		cfg.config = c
	}
}

// WithPSK mixes a pre-shared key into the hybrid handshake. Both sides must
// configure the same key; otherwise the derived session keys differ and the
// encrypted stream fails authentication.
func WithPSK(psk []byte) DialOption {
	key := append([]byte(nil), psk...)
	return func(cfg *dialConfig) {
		cfg.psk = append([]byte(nil), key...)
	}
}

// WithProfile selects the browser TLS fingerprint to mimic. Supported names
// are "chrome_150" (default), "chrome_133", "firefox_147", "safari_16_0" and
// "safari_ios_18_0". An empty name or an unknown name keeps the default
// profile. On js/wasm the host browser's native WebSocket supplies its own
// genuine browser fingerprint.
func WithProfile(name string) DialOption {
	return func(cfg *dialConfig) {
		cfg.profile = name
	}
}

// WithInsecureSkipVerify disables TLS certificate verification. On js/wasm
// certificate handling is controlled by the host browser.
func WithInsecureSkipVerify() DialOption {
	return func(cfg *dialConfig) {
		cfg.insecureSkipVerify = true
	}
}

// WithTLSConfig sets the base TLS configuration used for wss connections. The
// client hello fingerprint of the selected profile is applied on top of it. On
// js/wasm TLS is controlled by the host browser.
func WithTLSConfig(config *TLSConfig) DialOption {
	return func(cfg *dialConfig) {
		cfg.tlsConfig = config
	}
}

// WithHeader adds an HTTP header to the WebSocket upgrade request. It can be
// called multiple times for the same key. On js/wasm the host browser controls
// WebSocket handshake headers.
func WithHeader(key, value string) DialOption {
	return func(cfg *dialConfig) {
		if cfg.headers == nil {
			cfg.headers = make(map[string][]string)
		}
		cfg.headers[key] = append(cfg.headers[key], value)
	}
}

// WithUnixSocket makes Dial and DialRPC connect through the Unix domain socket
// at path instead of opening a TCP connection. The URL passed to Dial still
// supplies the WebSocket request path, Host header and TLS server name, so
// both ws:// and wss:// URLs work over the same socket. On platforms without
// Unix domain socket support dialing fails with an error wrapping
// ErrUnsupported.
func WithUnixSocket(path string) DialOption {
	return func(cfg *dialConfig) {
		cfg.unixSocket = path
		cfg.unixSocketSet = true
	}
}

// WithHandshakeTimeout overrides Config.HandshakeTimeout.
func WithHandshakeTimeout(d time.Duration) DialOption {
	return func(cfg *dialConfig) {
		if cfg.config == nil {
			cfg.config = DefaultConfig()
		} else {
			c := *cfg.config
			cfg.config = &c
		}
		cfg.config.HandshakeTimeout = d
	}
}

func newDialConfig(opts []DialOption) *dialConfig {
	cfg := &dialConfig{}
	for _, opt := range opts {
		if opt != nil {
			opt(cfg)
		}
	}
	return cfg
}

// ServerOption configures Server.
type ServerOption func(*serverConfig)

type serverConfig struct {
	config             *Config
	psk                []byte
	originPatterns     []string
	insecureSkipVerify bool
	tunnelHandler      func(*Tunnel)
}

// WithServerConfig sets the tunnel configuration for accepted connections.
func WithServerConfig(c *Config) ServerOption {
	return func(cfg *serverConfig) {
		cfg.config = c
	}
}

// WithServerPSK mixes a pre-shared key into the server side of the hybrid
// handshake. It must match WithPSK on clients.
func WithServerPSK(psk []byte) ServerOption {
	key := append([]byte(nil), psk...)
	return func(cfg *serverConfig) {
		cfg.psk = append([]byte(nil), key...)
	}
}

// WithOriginPatterns sets the WebSocket origin patterns authorized by the
// server. The request host is always authorized; patterns are matched with
// path.Match against the origin host (or scheme://host when the pattern
// contains "://").
func WithOriginPatterns(patterns ...string) ServerOption {
	copied := append([]string(nil), patterns...)
	return func(cfg *serverConfig) {
		cfg.originPatterns = append([]string(nil), copied...)
	}
}

// WithAllowAnyOrigin disables WebSocket origin verification on the server.
func WithAllowAnyOrigin() ServerOption {
	return func(cfg *serverConfig) {
		cfg.insecureSkipVerify = true
	}
}

// WithTunnelHandler registers a callback invoked for every accepted tunnel.
// When set, streams are not queued for Server.Accept; the handler owns the
// tunnel and typically loops on Tunnel.Accept. ServeConn closes the tunnel
// when the handler returns.
func WithTunnelHandler(handler func(*Tunnel)) ServerOption {
	return func(cfg *serverConfig) {
		cfg.tunnelHandler = handler
	}
}

func newServerConfig(opts []ServerOption) *serverConfig {
	cfg := &serverConfig{}
	for _, opt := range opts {
		if opt != nil {
			opt(cfg)
		}
	}
	return cfg
}
