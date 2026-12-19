//go:build !js

package tunnel

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/textproto"
	"net/url"
	"strings"

	"github.com/malivvan/client/profiles"
	"github.com/malivvan/http"
	"github.com/malivvan/http/websocket"
	"github.com/malivvan/tls"
)

// Dial connects to a tunnel server at url (ws:// or wss://).
//
// On desktop builds the WebSocket handshake mimics the browser selected by
// WithProfile: the TLS ClientHello uses the profile's uTLS fingerprint, and
// the HTTP upgrade request uses the profile's browser header order,
// Sec-WebSocket-Extensions value and permessage-deflate behavior. The context
// bounds connection establishment and the hybrid handshake; it does not bound
// the lifetime of the returned tunnel.
func Dial(ctx context.Context, rawURL string, opts ...DialOption) (*Tunnel, error) {
	cfg := newDialConfig(opts)
	mcfg, err := cfg.config.normalized()
	if err != nil {
		return nil, err
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("tunnel: parse url: %w", err)
	}

	profile := resolveProfile(cfg.profile)
	wsOpts := &websocket.DialOptions{
		HTTPHeader:             buildHeaders(cfg, profile, u),
		HeaderOrder:            webSocketHeaderOrder(profile),
		SecWebSocketExtensions: webSocketExtensions(profile),
		CompressionMode:        webSocketCompressionMode(profile),
		NetDialTLSContext:      newTLSDialContext(cfg, profile),
	}

	hsCtx := ctx
	var cancel context.CancelFunc
	if mcfg.HandshakeTimeout > 0 {
		hsCtx, cancel = context.WithTimeout(ctx, mcfg.HandshakeTimeout)
	}
	ws, _, err := websocket.Dial(hsCtx, rawURL, wsOpts)
	if err != nil {
		if cancel != nil {
			cancel()
		}
		return nil, err
	}
	pc := newWSPacketConn(ws)

	readKey, writeKey, err := clientHandshake(hsCtx, pc, cfg.psk)
	if cancel != nil {
		cancel()
	}
	if err != nil {
		_ = ws.CloseNow()
		return nil, err
	}

	remote := tunnelAddr{network: "tunnel", address: u.Host}
	sc := newSecureConn(pc, readKey, writeKey, mcfg.MaxMessageSize, nil, remote)
	sess := newMuxSession(sc, mcfg, true)
	return &Tunnel{sess: sess, conn: sc}, nil
}

func resolveProfile(name string) profiles.ClientProfile {
	if name != "" {
		if p, ok := profiles.MappedTLSClients[strings.ToLower(name)]; ok {
			return p
		}
	}
	return profiles.DefaultClientProfile
}

func buildHeaders(cfg *dialConfig, profile profiles.ClientProfile, u *url.URL) http.Header {
	h := http.Header{}
	h.Set("User-Agent", defaultUserAgent(profile.GetClientHelloStr()))
	h.Set("Accept-Language", "en-US,en;q=0.9")
	h.Set("Accept-Encoding", "gzip, deflate, br, zstd")
	if u.Host != "" {
		scheme := "http"
		if u.Scheme == "https" || u.Scheme == "wss" {
			scheme = "https"
		}
		h.Set("Origin", scheme+"://"+u.Host)
		h.Set("Sec-Fetch-Site", "same-origin")
		h.Set("Sec-Fetch-Mode", "websocket")
		h.Set("Sec-Fetch-Dest", "empty")
	}
	for key, values := range cfg.headers {
		h[textproto.CanonicalMIMEHeaderKey(key)] = append([]string(nil), values...)
	}
	return h
}

func clientHelloFamilyVersion(clientHello string) (family, version string) {
	// profiles.ClientProfile.GetClientHelloStr formats the id as
	// "<Client>-<Version>"; tolerate "<Client>_<Version>" too.
	if f, v, ok := strings.Cut(clientHello, "-"); ok {
		family, version = f, v
	} else if f, v, ok := strings.Cut(clientHello, "_"); ok {
		family, version = f, v
	} else {
		family = clientHello
	}
	// Versions such as "146_PSK" keep only the numeric part.
	if family == "Chrome" || family == "Brave" || family == "Opera" || family == "Edge" || family == "Firefox" {
		if v, _, ok := strings.Cut(version, "_"); ok {
			version = v
		}
	}
	return family, version
}

func defaultUserAgent(clientHello string) string {
	family, version := clientHelloFamilyVersion(clientHello)
	switch family {
	case "Firefox":
		if version == "" {
			version = "147"
		}
		return fmt.Sprintf("Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:%s.0) Gecko/20100101 Firefox/%s.0", version, version)
	case "Safari":
		if version == "" {
			version = "16.0"
		}
		return fmt.Sprintf("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/%s Safari/605.1.15", version)
	case "iOS":
		if version == "" {
			version = "18.0"
		}
		return fmt.Sprintf("Mozilla/5.0 (iPhone; CPU iPhone OS %s like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/%s Mobile/15E148 Safari/604.1", strings.ReplaceAll(version, ".", "_"), version)
	case "Chrome", "Brave", "Opera", "Edge":
		if version == "" {
			version = "150"
		}
		return fmt.Sprintf("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/%s.0.0.0 Safari/537.36", version)
	default:
		if version == "" {
			version = "150"
		}
		return fmt.Sprintf("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/%s.0.0.0 Safari/537.36", version)
	}
}

func isSafariFamily(hello string) bool {
	return strings.HasPrefix(hello, "Safari") || strings.HasPrefix(hello, "iOS")
}

func newTLSDialContext(cfg *dialConfig, profile profiles.ClientProfile) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialer := net.Dialer{}
		raw, err := dialer.DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			host = addr
		}
		return wrapTLS(ctx, raw, host, cfg, profile)
	}
}

func wrapTLS(ctx context.Context, raw net.Conn, host string, cfg *dialConfig, profile profiles.ClientProfile) (net.Conn, error) {
	var tlsConfig *tls.Config
	if cfg.tlsConfig != nil {
		tlsConfig = cfg.tlsConfig.Clone()
	} else {
		tlsConfig = &tls.Config{}
	}
	if tlsConfig.ServerName == "" {
		tlsConfig.ServerName = host
	}
	if cfg.insecureSkipVerify {
		tlsConfig.InsecureSkipVerify = true
	}
	// Force HTTP/1.1 for WebSocket and disable HTTP/3 so the ALPN matches
	// what a browser advertises for a WebSocket connection.
	uconn := tls.UClient(raw, tlsConfig, profile.GetClientHelloId(), false, true, true)
	if err := uconn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	return uconn, nil
}

// DialConn performs the WebSocket handshake and tunnel handshake over an
// already established connection. conn may be anything from an
// io.ReadWriteCloser to a net.Conn; missing net.Conn methods are supplied
// dynamically by NetConn. For wss/https URLs the provided connection is
// wrapped with the profile's uTLS ClientHello before the WebSocket upgrade.
func DialConn(ctx context.Context, conn io.ReadWriteCloser, rawURL string, opts ...DialOption) (*Tunnel, error) {
	if conn == nil {
		return nil, errNilConn
	}
	cfg := newDialConfig(opts)
	mcfg, err := cfg.config.normalized()
	if err != nil {
		return nil, err
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("tunnel: parse url: %w", err)
	}
	nc := NetConn(conn)
	profile := resolveProfile(cfg.profile)
	wsOpts := &websocket.DialOptions{
		HTTPHeader:             buildHeaders(cfg, profile, u),
		HeaderOrder:            webSocketHeaderOrder(profile),
		SecWebSocketExtensions: webSocketExtensions(profile),
		CompressionMode:        webSocketCompressionMode(profile),
		NetDialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			if u.Scheme == "wss" || u.Scheme == "https" {
				return wrapTLS(ctx, nc, u.Hostname(), cfg, profile)
			}
			return nc, nil
		},
	}

	hsCtx := ctx
	var cancel context.CancelFunc
	if mcfg.HandshakeTimeout > 0 {
		hsCtx, cancel = context.WithTimeout(ctx, mcfg.HandshakeTimeout)
	}
	ws, _, err := websocket.Dial(hsCtx, rawURL, wsOpts)
	if err != nil {
		if cancel != nil {
			cancel()
		}
		return nil, err
	}
	pc := newWSPacketConn(ws)

	readKey, writeKey, err := clientHandshake(hsCtx, pc, cfg.psk)
	if cancel != nil {
		cancel()
	}
	if err != nil {
		_ = ws.CloseNow()
		return nil, err
	}

	remote := tunnelAddr{network: "tunnel", address: u.Host}
	sc := newSecureConn(pc, readKey, writeKey, mcfg.MaxMessageSize,
		nonNilAddr(nc.LocalAddr(), "local"), remote)
	sess := newMuxSession(sc, mcfg, true)
	return &Tunnel{sess: sess, conn: sc}, nil
}

var (
	chromeWebSocketHeaderOrder = []string{
		"host",
		"connection",
		"upgrade",
		"sec-websocket-key",
		"sec-websocket-version",
		"sec-websocket-extensions",
		"user-agent",
		"origin",
		"sec-fetch-site",
		"sec-fetch-mode",
		"sec-fetch-dest",
		"accept-encoding",
		"accept-language",
	}
	firefoxWebSocketHeaderOrder = []string{
		"Host",
		"user-agent",
		"accept",
		"accept-language",
		"accept-encoding",
		"sec-websocket-version",
		"origin",
		"sec-websocket-extensions",
		"sec-websocket-key",
		"connection",
		"upgrade",
		"pragma",
		"cache-control",
	}
	safariWebSocketHeaderOrder = []string{
		"Host",
		"upgrade",
		"connection",
		"sec-websocket-key",
		"sec-websocket-version",
		"sec-websocket-extensions",
		"user-agent",
		"origin",
		"accept-encoding",
		"accept-language",
	}
)

func webSocketHeaderOrder(profile profiles.ClientProfile) []string {
	if order := profile.GetWebSocketHeaderOrder(); len(order) > 0 {
		return order
	}
	hello := profile.GetClientHelloStr()
	switch {
	case strings.HasPrefix(hello, "Chrome"):
		return chromeWebSocketHeaderOrder
	case strings.HasPrefix(hello, "Firefox"):
		return firefoxWebSocketHeaderOrder
	case isSafariFamily(hello):
		return safariWebSocketHeaderOrder
	default:
		return nil
	}
}

func webSocketExtensions(profile profiles.ClientProfile) string {
	if ext := profile.GetWebSocketExtensions(); ext != "" {
		return ext
	}
	hello := profile.GetClientHelloStr()
	switch {
	case strings.HasPrefix(hello, "Chrome"):
		return "permessage-deflate; client_max_window_bits"
	case strings.HasPrefix(hello, "Firefox"):
		return "permessage-deflate"
	case isSafariFamily(hello):
		return "permessage-deflate; client_max_window_bits"
	default:
		return ""
	}
}

func webSocketCompressionMode(profile profiles.ClientProfile) websocket.CompressionMode {
	switch profile.GetWebSocketCompressionMode() {
	case profiles.WebSocketCompressionNoContextTakeover:
		return websocket.CompressionNoContextTakeover
	case profiles.WebSocketCompressionContextTakeover:
		return websocket.CompressionContextTakeover
	}
	hello := profile.GetClientHelloStr()
	switch {
	case isSafariFamily(hello):
		return websocket.CompressionContextTakeover
	case strings.HasPrefix(hello, "Chrome"), strings.HasPrefix(hello, "Firefox"):
		return websocket.CompressionNoContextTakeover
	default:
		return websocket.CompressionDisabled
	}
}
