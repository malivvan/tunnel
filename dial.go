package tunnel

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/textproto"
	"net/url"
	"strings"

	"github.com/malivvan/tunnel/internal/profiles"
	"github.com/malivvan/tunnel/internal/tls"
	"github.com/malivvan/tunnel/internal/ws"
)

// Dial connects to a tunnel server at url (ws:// or wss://).
//
// The WebSocket handshake mimics the browser selected by WithProfile: on
// native platforms the TLS ClientHello uses the profile's TLS fingerprint and
// the HTTP upgrade request uses the profile's browser header order. On
// js/wasm the host browser's native WebSocket performs the connection with its
// genuine browser TLS fingerprint. The context bounds connection establishment
// and the hybrid handshake; it does not bound the lifetime of the returned
// tunnel.
//
// By default the connection is made over TCP. Use WithUnixSocket, or the
// DialUnix helper, to connect through a Unix domain socket instead.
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
	if cfg.unixSocketSet {
		if err := checkUnixSocketSupport(); err != nil {
			return nil, err
		}
		if cfg.unixSocket == "" {
			return nil, errors.New("tunnel: unix socket path must not be empty")
		}
	}

	profile := resolveProfile(cfg.profile)
	wsOpts := &ws.DialOptions{
		HTTPHeader:        buildHeaders(cfg, profile, u),
		HeaderOrder:       webSocketHeaderOrder(profile),
		NetDialTLSContext: newTLSDialContext(cfg, profile),
	}
	if cfg.unixSocketSet {
		unixPath := cfg.unixSocket
		wsOpts.NetDialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialUnixSocket(ctx, unixPath)
		}
		wsOpts.NetDialTLSContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			raw, err := dialUnixSocket(ctx, unixPath)
			if err != nil {
				return nil, err
			}
			return wrapTLS(ctx, raw, u.Hostname(), cfg, profile)
		}
	}

	hsCtx := ctx
	var cancel context.CancelFunc
	if mcfg.HandshakeTimeout > 0 {
		hsCtx, cancel = context.WithTimeout(ctx, mcfg.HandshakeTimeout)
	}
	wsc, _, err := ws.Dial(hsCtx, rawURL, wsOpts)
	if err != nil {
		if cancel != nil {
			cancel()
		}
		return nil, err
	}
	pc := newWSPacketConn(wsc)

	readKey, writeKey, err := clientHandshake(hsCtx, pc, cfg.psk)
	if cancel != nil {
		cancel()
	}
	if err != nil {
		_ = wsc.CloseNow()
		return nil, err
	}

	remote := tunnelAddr{network: "tunnel", address: u.Host}
	sc := newSecureConn(pc, readKey, writeKey, mcfg.MaxMessageSize, nil, remote)
	sess := newMuxSession(sc, mcfg, true)
	return &Tunnel{sess: sess, conn: sc}, nil
}

// DialUnix connects to the tunnel server listening on the Unix domain socket
// at socketPath. rawURL supplies the WebSocket request path, Host header and
// TLS server name and must use the ws:// or wss:// scheme. It is equivalent to
// calling Dial with WithUnixSocket(socketPath).
func DialUnix(ctx context.Context, socketPath, rawURL string, opts ...DialOption) (*Tunnel, error) {
	all := make([]DialOption, 0, len(opts)+1)
	all = append(all, opts...)
	all = append(all, WithUnixSocket(socketPath))
	return Dial(ctx, rawURL, all...)
}

func resolveProfile(name string) profiles.ClientProfile {
	if name != "" {
		if p, ok := profiles.MappedTLSClients[strings.ToLower(name)]; ok {
			return p
		}
	}
	return profiles.DefaultClientProfile
}

func buildHeaders(cfg *dialConfig, profile profiles.ClientProfile, u *url.URL) ws.Header {
	h := ws.Header{}
	h.Set("User-Agent", defaultUserAgent(profile.GetClientHelloStr()))
	h.Set("Accept-Language", "en-US,en;q=0.9")
	h.Set("Accept-Encoding", "identity")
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

var (
	chromeWebSocketHeaderOrder = []string{
		"host",
		"connection",
		"upgrade",
		"sec-websocket-key",
		"sec-websocket-version",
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
