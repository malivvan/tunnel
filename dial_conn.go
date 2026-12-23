//go:build !js

package tunnel

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"

	"github.com/malivvan/tunnel/internal/ws"
)

// DialConn performs the WebSocket handshake and tunnel handshake over an
// already established connection. conn may be anything from an
// io.ReadWriteCloser to a net.Conn; missing net.Conn methods are supplied
// dynamically by NetConn. For wss/https URLs the provided connection is
// wrapped with the profile's TLS ClientHello before the WebSocket upgrade.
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
	if cfg.unixSocketSet {
		return nil, errors.New("tunnel: WithUnixSocket cannot be used with DialConn")
	}
	nc := NetConn(conn)
	profile := resolveProfile(cfg.profile)
	wsOpts := &ws.DialOptions{
		HTTPHeader:  buildHeaders(cfg, profile, u),
		HeaderOrder: webSocketHeaderOrder(profile),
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
	sc := newSecureConn(pc, readKey, writeKey, mcfg.MaxMessageSize,
		nonNilAddr(nc.LocalAddr(), "local"), remote)
	sess := newMuxSession(sc, mcfg, true)
	return &Tunnel{sess: sess, conn: sc}, nil
}
