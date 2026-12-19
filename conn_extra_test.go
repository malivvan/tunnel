package tunnel

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"

	"github.com/malivvan/tunnel/internal/websocket"
)

type fakePacketConn struct {
	mu       sync.Mutex
	packets  [][]byte
	readFn   func(context.Context) ([]byte, error)
	writeFn  func(context.Context, []byte) error
	closeFn  func() error
	closeCnt int
	written  [][]byte
}

func (f *fakePacketConn) ReadPacket(ctx context.Context) ([]byte, error) {
	if f.readFn != nil {
		return f.readFn(ctx)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.packets) == 0 {
		return nil, io.EOF
	}
	p := f.packets[0]
	f.packets = f.packets[1:]
	return p, nil
}

func (f *fakePacketConn) WritePacket(ctx context.Context, p []byte) error {
	if f.writeFn != nil {
		return f.writeFn(ctx, p)
	}
	f.mu.Lock()
	f.written = append(f.written, append([]byte(nil), p...))
	f.mu.Unlock()
	return nil
}

func (f *fakePacketConn) Close() error {
	f.mu.Lock()
	f.closeCnt++
	fn := f.closeFn
	f.mu.Unlock()
	if fn != nil {
		return fn()
	}
	return nil
}

func (f *fakePacketConn) packetCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.written)
}

func TestSecureConnRoundTripAndChunking(t *testing.T) {
	var writeKey, readKey [32]byte
	for i := range writeKey {
		writeKey[i] = byte(i + 1)
		readKey[i] = byte(255 - i)
	}
	pc := &fakePacketConn{}
	// Feed the writer's packets to the reader.
	pc.readFn = func(context.Context) ([]byte, error) {
		pc.mu.Lock()
		defer pc.mu.Unlock()
		if len(pc.written) == 0 {
			return nil, io.EOF
		}
		p := pc.written[0]
		pc.written = pc.written[1:]
		return p, nil
	}

	writer := newSecureConn(pc, [32]byte{}, writeKey, 4, nil, nil)
	reader := newSecureConn(pc, writeKey, [32]byte{}, 4, nil, nil)
	if writer.LocalAddr() == nil || writer.RemoteAddr() == nil {
		t.Fatal("expected fallback addresses")
	}

	payload := []byte("0123456789")
	if n, err := writer.Write(payload); err != nil || n != len(payload) {
		t.Fatalf("Write = %d, %v", n, err)
	}
	if got := pc.packetCount(); got != 3 {
		t.Fatalf("expected 3 encrypted packets, got %d", got)
	}

	var got []byte
	buf := make([]byte, 1)
	for len(got) < len(payload) {
		n, err := reader.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, buf[:n]...)
	}
	if string(got) != string(payload) {
		t.Fatalf("got %q", got)
	}

	if n, err := writer.Write(nil); n != 0 || err != nil {
		t.Fatalf("Write(nil) = %d, %v", n, err)
	}
	if n, err := reader.Read(nil); n != 0 || err != nil {
		t.Fatalf("Read(nil) = %d, %v", n, err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	if pc.closeCnt != 2 {
		t.Fatalf("close count = %d", pc.closeCnt)
	}
}

func TestSecureConnSkipsEmptyPlaintext(t *testing.T) {
	var key [32]byte
	key[0] = 42
	empty := sealXChaCha20Poly1305(&key, xnonce(0), []byte{}, nil)
	msg := sealXChaCha20Poly1305(&key, xnonce(1), []byte{payloadRaw, 'h', 'i'}, nil)
	pc := &fakePacketConn{}
	pc.packets = [][]byte{empty, msg}
	sc := newSecureConn(pc, key, key, 8, nil, nil)
	buf := make([]byte, 2)
	if _, err := io.ReadFull(sc, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "hi" {
		t.Fatalf("got %q", buf)
	}
	_ = sc.Close()
}

func TestSecureConnErrorPaths(t *testing.T) {
	var key [32]byte
	wantErr := errors.New("transport")
	pc := &fakePacketConn{readFn: func(context.Context) ([]byte, error) { return nil, wantErr }}
	sc := newSecureConn(pc, key, key, 8, nil, nil)
	if _, err := sc.Read(make([]byte, 1)); !errors.Is(err, wantErr) {
		t.Fatalf("Read error = %v", err)
	}

	pc2 := &fakePacketConn{writeFn: func(context.Context, []byte) error { return wantErr }}
	sc2 := newSecureConn(pc2, key, key, 8, nil, nil)
	if _, err := sc2.Write([]byte("x")); !errors.Is(err, wantErr) {
		t.Fatalf("Write error = %v", err)
	}

	// Tampered packets fail authentication and close the transport.
	pc3 := &fakePacketConn{}
	pc3.packets = [][]byte{[]byte("not valid ciphertext")}
	sc3 := newSecureConn(pc3, key, key, 8, nil, nil)
	if _, err := sc3.Read(make([]byte, 1)); !errors.Is(err, errAEADOpen) {
		t.Fatalf("decrypt error = %v", err)
	}
	if pc3.closeCnt == 0 {
		t.Fatal("decrypt failure should close packet transport")
	}

	// Close propagates errors and is idempotent.
	closeErr := errors.New("close failed")
	pc4 := &fakePacketConn{closeFn: func() error { return closeErr }}
	sc4 := newSecureConn(pc4, key, key, 8, nil, nil)
	if err := sc4.Close(); !errors.Is(err, closeErr) {
		t.Fatalf("Close error = %v", err)
	}
	if err := sc4.Close(); !errors.Is(err, closeErr) {
		t.Fatalf("second Close error = %v", err)
	}
	pc5 := &fakePacketConn{closeFn: func() error { return net.ErrClosed }}
	sc5 := newSecureConn(pc5, key, key, 8, nil, nil)
	if err := sc5.Close(); err != nil {
		t.Fatalf("net.ErrClosed should be normalized: %v", err)
	}
}

func TestOpenXChaChaShortCiphertext(t *testing.T) {
	var key [32]byte
	var nonce [24]byte
	if _, err := openXChaCha20Poly1305(&key, nonce, []byte("short"), nil); !errors.Is(err, errAEADOpen) {
		t.Fatalf("open error = %v", err)
	}
	if _, err := openXChaCha20Poly1305InPlace(&key, nonce, []byte("short"), nil); !errors.Is(err, errAEADOpen) {
		t.Fatalf("open in place error = %v", err)
	}
}

func TestTunnelAddrDefaults(t *testing.T) {
	var a tunnelAddr
	if a.Network() != "tunnel" || a.String() != "tunnel" {
		t.Fatalf("defaults = %q %q", a.Network(), a.String())
	}
	a = tunnelAddr{network: "x", address: "y"}
	if a.Network() != "x" || a.String() != "y" {
		t.Fatalf("explicit = %q %q", a.Network(), a.String())
	}
}

func makeWSPair(t *testing.T) (*websocket.Conn, *websocket.Conn) {
	t.Helper()
	cpipe, spipe := net.Pipe()
	type result struct {
		ws  *websocket.Conn
		err error
	}
	srvCh := make(chan result, 1)
	go func() {
		ws, err := websocket.Serve(spipe, &websocket.AcceptOptions{InsecureSkipVerify: true})
		srvCh <- result{ws, err}
	}()
	cws, _, err := websocket.Dial(context.Background(), "ws://example.test/", &websocket.DialOptions{
		NetDialContext: func(context.Context, string, string) (net.Conn, error) {
			return NetConn(&simpleRWC{ReadWriteCloser: cpipe}), nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	res := <-srvCh
	if res.err != nil {
		t.Fatal(res.err)
	}
	t.Cleanup(func() {
		_ = cws.CloseNow()
		_ = res.ws.CloseNow()
	})
	return cws, res.ws
}

func TestWSPacketConnErrors(t *testing.T) {
	cws, sws := makeWSPair(t)
	pc := newWSPacketConn(cws)
	go func() {
		_ = sws.Write(context.Background(), websocket.MessageText, []byte("text"))
	}()
	if _, err := pc.ReadPacket(context.Background()); !errors.Is(err, errUnexpectedMessage) {
		t.Fatalf("expected unexpected message error, got %v", err)
	}

	cws2, _ := makeWSPair(t)
	pc2 := newWSPacketConn(cws2)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := pc2.ReadPacket(ctx); err == nil {
		t.Fatal("expected error for canceled context")
	}
}

func TestSecureConnBlockCompression(t *testing.T) {
	var key [32]byte
	key[0] = 0x5a
	pc := &fakePacketConn{}
	pc.readFn = func(context.Context) ([]byte, error) {
		pc.mu.Lock()
		defer pc.mu.Unlock()
		if len(pc.written) == 0 {
			return nil, io.EOF
		}
		p := pc.written[0]
		pc.written = pc.written[1:]
		return p, nil
	}
	writer := newSecureConn(pc, [32]byte{}, key, 1<<20, nil, nil)
	reader := newSecureConn(pc, key, [32]byte{}, 1<<20, nil, nil)
	payload := bytes.Repeat([]byte("compress compression payload "), 64)
	if _, err := writer.Write(payload); err != nil {
		t.Fatal(err)
	}
	pc.mu.Lock()
	packet := append([]byte(nil), pc.written[0]...)
	pc.mu.Unlock()
	plain, err := openXChaCha20Poly1305(&key, xnonce(0), packet, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(plain) == 0 || plain[0] != payloadCompressed {
		t.Fatalf("expected compress payload flag, got %v", plain[:min(1, len(plain))])
	}
	buf := make([]byte, len(payload))
	if _, err := io.ReadFull(reader, buf); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf, payload) {
		t.Fatal("decompressed payload mismatch")
	}

	// Unknown payload flag is rejected.
	bad := sealXChaCha20Poly1305(&key, xnonce(0), []byte{99, 'x'}, nil)
	sc := newSecureConn(&fakePacketConn{packets: [][]byte{bad}}, key, key, 64, nil, nil)
	if _, err := sc.Read(make([]byte, 4)); err == nil {
		t.Fatal("expected unknown flag error")
	}

	// Invalid compress data is rejected.
	bad = sealXChaCha20Poly1305(&key, xnonce(0), []byte{payloadCompressed, 0xff, 0xff}, nil)
	sc = newSecureConn(&fakePacketConn{packets: [][]byte{bad}}, key, key, 64, nil, nil)
	if _, err := sc.Read(make([]byte, 4)); err == nil {
		t.Fatal("expected compress decode error")
	}
}
