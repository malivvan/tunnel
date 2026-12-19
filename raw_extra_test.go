package tunnel

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

func TestNewClientServerConnErrors(t *testing.T) {
	if _, err := NewClient(nil); !errors.Is(err, errNilConn) {
		t.Fatalf("NewClient(nil) = %v", err)
	}
	if _, err := NewServerConn(nil); !errors.Is(err, errNilConn) {
		t.Fatalf("NewServerConn(nil) = %v", err)
	}
	bad := DefaultConfig()
	bad.MaxFrameSize = -1
	if _, err := NewClient(&simpleRWC{}, WithConfig(bad)); err == nil {
		t.Fatal("expected config error")
	}
	if _, err := NewServerConn(&simpleRWC{}, WithServerConfig(bad)); err == nil {
		t.Fatal("expected config error")
	}

	a, b := net.Pipe()
	_ = b.Close()
	if _, err := NewClient(&simpleRWC{ReadWriteCloser: a}, WithHandshakeTimeout(time.Second)); err == nil {
		t.Fatal("expected client handshake error")
	}

	a2, b2 := net.Pipe()
	_ = b2.Close()
	serverCfg := DefaultConfig()
	serverCfg.HandshakeTimeout = time.Second
	if _, err := NewServerConn(&simpleRWC{ReadWriteCloser: a2}, WithServerConfig(serverCfg)); err == nil {
		t.Fatal("expected server handshake error")
	}
}

type zeroWriteRWC struct {
	closed chan struct{}
}

func (z *zeroWriteRWC) Read([]byte) (int, error) {
	<-z.closed
	return 0, io.EOF
}
func (z *zeroWriteRWC) Write([]byte) (int, error) { return 0, nil }
func (z *zeroWriteRWC) Close() error {
	select {
	case <-z.closed:
	default:
		close(z.closed)
	}
	return nil
}

type chunkRWC struct {
	buf      bytes.Buffer
	maxChunk int
}

func (c *chunkRWC) Read([]byte) (int, error) { return 0, io.EOF }
func (c *chunkRWC) Write(p []byte) (int, error) {
	n := len(p)
	if n > c.maxChunk {
		n = c.maxChunk
	}
	_, _ = c.buf.Write(p[:n])
	return n, nil
}
func (c *chunkRWC) Close() error { return nil }

func TestRawPacketConnWritePaths(t *testing.T) {
	if err := newRawPacketConn(NetConn(&chunkRWC{maxChunk: 1})).
		WritePacket(context.Background(), make([]byte, maxRawPacketSize+1)); err == nil {
		t.Fatal("expected packet too large error")
	}

	// Zero-length writes must be reported as short writes.
	pc := newRawPacketConn(NetConn(&zeroWriteRWC{closed: make(chan struct{})}))
	if err := pc.WritePacket(context.Background(), []byte("data")); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("zero write error = %v", err)
	}

	// Partial writes are retried until the whole framed packet is sent.
	chunk := &chunkRWC{maxChunk: 3}
	pc = newRawPacketConn(NetConn(chunk))
	payload := []byte("abcdefghij")
	if err := pc.WritePacket(context.Background(), payload); err != nil {
		t.Fatal(err)
	}
	data := chunk.buf.Bytes()
	if len(data) != 4+len(payload) {
		t.Fatalf("framed length = %d", len(data))
	}
	if !bytes.Equal(data[4:], payload) {
		t.Fatalf("payload = %q", data[4:])
	}

	// Write errors are propagated.
	want := errors.New("write error")
	pc = newRawPacketConn(NetConn(newScriptedRWC(want, false)))
	if err := pc.WritePacket(context.Background(), []byte("x")); !errors.Is(err, want) {
		t.Fatalf("write error = %v", err)
	}
}

func TestRawPacketConnReadPaths(t *testing.T) {
	// Zero-length read packet.
	a, b := net.Pipe()
	pc := newRawPacketConn(a)
	go func() {
		_, _ = b.Write([]byte{0, 0, 0, 0})
		_ = b.Close()
	}()
	data, err := pc.ReadPacket(context.Background())
	if err != nil || len(data) != 0 {
		t.Fatalf("zero packet = %q, %v", data, err)
	}
	if _, err := pc.ReadPacket(context.Background()); err == nil {
		t.Fatal("expected EOF after close")
	}

	// Oversized read packet is rejected before allocating.
	a2, b2 := net.Pipe()
	pc2 := newRawPacketConn(a2)
	go func() {
		_, _ = b2.Write([]byte{0x7f, 0xff, 0xff, 0xff})
		_ = b2.Close()
	}()
	if _, err := pc2.ReadPacket(context.Background()); err == nil {
		t.Fatal("expected oversized packet error")
	}

	// Truncated header propagates the read error.
	a3, b3 := net.Pipe()
	_ = b3.Close()
	pc3 := newRawPacketConn(a3)
	if _, err := pc3.ReadPacket(context.Background()); err == nil {
		t.Fatal("expected read error")
	}
}

func TestRawTunnelHandshakeTimeout(t *testing.T) {
	a, b := net.Pipe()
	defer func() { _ = a.Close() }()
	defer func() { _ = b.Close() }()
	cfg := DefaultConfig()
	cfg.HandshakeTimeout = 30 * time.Millisecond
	done := make(chan error, 1)
	go func() {
		_, err := NewServerConn(&simpleRWC{ReadWriteCloser: a}, WithServerConfig(cfg))
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected handshake timeout")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("handshake did not time out")
	}
}
