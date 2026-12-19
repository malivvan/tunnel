//go:build js

package tunnel

import (
	"context"
	"io"
)

// DialConn returns ErrUnsupported on js/wasm: the browser owns the WebSocket
// transport and cannot adopt an arbitrary io.ReadWriteCloser. Use Dial instead.
func DialConn(ctx context.Context, conn io.ReadWriteCloser, rawURL string, opts ...DialOption) (*Tunnel, error) {
	return nil, ErrUnsupported
}
