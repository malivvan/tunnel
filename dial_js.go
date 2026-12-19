//go:build js

package tunnel

import (
	"context"
	"io"
	"net/url"

	"github.com/malivvan/tunnel/internal/websocket"
)

// Dial connects to a tunnel server at url (ws:// or wss://).
//
// On js/wasm the browser's native WebSocket provides the transport and its
// own browser TLS fingerprint, so profile, header, TLS and proxy options are
// ignored. The hybrid handshake, encryption and smux multiplexing run exactly
// as on desktop builds. The context bounds connection establishment and the
// hybrid handshake; it does not bound the lifetime of the returned tunnel.
func Dial(ctx context.Context, rawURL string, opts ...DialOption) (*Tunnel, error) {
	cfg := newDialConfig(opts)
	mcfg, err := cfg.config.normalized()
	if err != nil {
		return nil, err
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}

	hsCtx := ctx
	var cancel context.CancelFunc
	if mcfg.HandshakeTimeout > 0 {
		hsCtx, cancel = context.WithTimeout(ctx, mcfg.HandshakeTimeout)
	}
	ws, _, err := websocket.Dial(hsCtx, rawURL, nil)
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

// DialConn returns ErrUnsupported on js/wasm: the browser owns the WebSocket
// transport and cannot adopt an arbitrary io.ReadWriteCloser. Use Dial instead.
func DialConn(ctx context.Context, conn io.ReadWriteCloser, rawURL string, opts ...DialOption) (*Tunnel, error) {
	return nil, ErrUnsupported
}
