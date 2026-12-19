package tunnel

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/malivvan/tunnel/internal/compress"
	"github.com/malivvan/tunnel/internal/websocket"
)

// packetCloseTimeout bounds how long secureConn.Close waits for the transport
// to close. It is a variable so tests can exercise the timeout path quickly.
var packetCloseTimeout = time.Second

var errUnexpectedMessage = errors.New("tunnel: unexpected websocket message type")

// wsPacketConn adapts *websocket.Conn to packetConn.
type wsPacketConn struct {
	ws *websocket.Conn
}

func newWSPacketConn(ws *websocket.Conn) *wsPacketConn {
	// Bound a single WebSocket message so a peer cannot force the transport to
	// allocate unbounded memory. maxRawPacketSize is the protocol-wide cap also
	// enforced by the raw framing transport; the largest legitimate ciphertext
	// (MaxMessageSize plaintext + 1 payload-flag byte + tag) fits well within it.
	ws.SetReadLimit(maxRawPacketSize)
	return &wsPacketConn{ws: ws}
}

func (w *wsPacketConn) ReadPacket(ctx context.Context) ([]byte, error) {
	typ, data, err := w.ws.Read(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return nil, net.ErrClosed
		}
		switch websocket.CloseStatus(err) {
		case websocket.StatusNormalClosure, websocket.StatusGoingAway:
			return nil, io.EOF
		}
		return nil, err
	}
	if typ != websocket.MessageBinary {
		_ = w.ws.CloseNow()
		return nil, fmt.Errorf("%w: %d", errUnexpectedMessage, typ)
	}
	return data, nil
}

func (w *wsPacketConn) WritePacket(ctx context.Context, p []byte) error {
	return w.ws.Write(ctx, websocket.MessageBinary, p)
}

func (w *wsPacketConn) Close() error {
	return w.ws.CloseNow()
}

// secureConn adapts an encrypted packet connection to an io.ReadWriteCloser.
// Every Write emits one or more encrypted packets; every Read returns the
// plaintext of one decrypted packet. Message sequence numbers provide unique
// XChaCha20-Poly1305 nonces per direction.
type secureConn struct {
	pc     packetConn
	ctx    context.Context
	cancel context.CancelFunc

	readKey  [32]byte
	writeKey [32]byte
	maxPlain int

	rmu  sync.Mutex
	rseq uint64
	rbuf []byte

	wmu  sync.Mutex
	wseq uint64
	wbuf []byte
	cbuf []byte
	nbuf []byte

	closeOnce sync.Once
	closeErr  error

	localAddr  net.Addr
	remoteAddr net.Addr
}

func newSecureConn(pc packetConn, readKey, writeKey [32]byte, maxPlain int, local, remote net.Addr) *secureConn {
	ctx, cancel := context.WithCancel(context.Background())
	local = nonNilAddr(local, "local")
	remote = nonNilAddr(remote, "remote")
	return &secureConn{
		pc:         pc,
		ctx:        ctx,
		cancel:     cancel,
		readKey:    readKey,
		writeKey:   writeKey,
		maxPlain:   maxPlain,
		localAddr:  local,
		remoteAddr: remote,
	}
}

func (c *secureConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.rmu.Lock()
	defer c.rmu.Unlock()

	for {
		if len(c.rbuf) > 0 {
			n := copy(p, c.rbuf)
			c.rbuf = c.rbuf[n:]
			return n, nil
		}

		data, err := c.pc.ReadPacket(c.ctx)
		if err != nil {
			return 0, err
		}

		nonce := xnonce(c.rseq)
		c.rseq++
		plain, err := openXChaCha20Poly1305InPlace(&c.readKey, nonce, data, nil)
		if err != nil {
			_ = c.pc.Close()
			return 0, err
		}
		if len(plain) == 0 {
			continue
		}
		payload, err := c.decompress(plain)
		if err != nil {
			_ = c.pc.Close()
			return 0, err
		}
		if len(payload) == 0 {
			continue
		}
		n := copy(p, payload)
		if n < len(payload) {
			c.rbuf = payload[n:]
		}
		return n, nil
	}
}

func (c *secureConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.wmu.Lock()
	defer c.wmu.Unlock()

	total := 0
	for total < len(p) {
		end := total + c.maxPlain
		if end > len(p) {
			end = len(p)
		}
		chunk := p[total:end]
		nonce := xnonce(c.wseq)
		c.wseq++
		envelope := c.compress(chunk)
		ciphertext := sealXChaCha20Poly1305Into(c.wbuf[:0], &c.writeKey, nonce, envelope, nil)
		c.wbuf = ciphertext
		if err := c.pc.WritePacket(c.ctx, ciphertext); err != nil {
			return total, err
		}
		total += len(chunk)
	}
	return total, nil
}

const (
	payloadRaw        byte = 0
	payloadCompressed byte = 1

	compressThreshold = 64
)

// compress encodes p as [flag][payload], using compress when it reduces the size.
func (c *secureConn) compress(p []byte) []byte {
	dst := c.cbuf
	if len(p) >= compressThreshold {
		need := compress.MaxEncodedLen(len(p))
		if need > 0 {
			if cap(dst) < need+1 {
				dst = make([]byte, need+1)
			} else {
				dst = dst[:need+1]
			}
			if enc := compress.TryEncode(dst[1:], p, compress.LevelFastest); enc != nil {
				dst[0] = payloadCompressed
				n := 1 + len(enc)
				if n > cap(dst) {
					panic("tunnel: compress output overflow")
				}
				c.cbuf = dst[:n]
				return c.cbuf
			}
		}
	}
	if cap(dst) < len(p)+1 {
		dst = make([]byte, len(p)+1)
	} else {
		dst = dst[:len(p)+1]
	}
	dst[0] = payloadRaw
	copy(dst[1:], p)
	c.cbuf = dst
	return dst
}

func (c *secureConn) decompress(p []byte) ([]byte, error) {
	if len(p) == 0 {
		return nil, nil
	}
	switch p[0] {
	case payloadRaw:
		return p[1:], nil
	case payloadCompressed:
		out, err := compress.Decode(c.nbuf[:0], p[1:])
		if err != nil {
			return nil, fmt.Errorf("tunnel: compress decode: %w", err)
		}
		c.nbuf = out
		return out, nil
	default:
		return nil, fmt.Errorf("tunnel: unknown payload flag %d", p[0])
	}
}

func (c *secureConn) Close() error {
	c.closeOnce.Do(func() {
		c.cancel()
		done := make(chan error, 1)
		go func() {
			done <- c.pc.Close()
		}()
		select {
		case err := <-done:
			if errors.Is(err, net.ErrClosed) {
				err = nil
			}
			c.closeErr = err
		case <-time.After(packetCloseTimeout):
			// The transport's Close is misbehaving; do not block tunnel
			// shutdown forever on it. The close goroutine will finish when
			// the transport does.
			c.closeErr = nil
		}
	})
	return c.closeErr
}

func (c *secureConn) LocalAddr() net.Addr  { return c.localAddr }
func (c *secureConn) RemoteAddr() net.Addr { return c.remoteAddr }

// tunnelAddr is the default net.Addr reported for tunnel connections.
type tunnelAddr struct {
	network string
	address string
}

func (a tunnelAddr) Network() string {
	if a.network == "" {
		return "tunnel"
	}
	return a.network
}

func (a tunnelAddr) String() string {
	if a.address == "" {
		return "tunnel"
	}
	return a.address
}
