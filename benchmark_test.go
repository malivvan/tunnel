package tunnel

import (
	"context"
	"io"
	"net"
	"testing"
)

var benchKey = [32]byte{
	0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
	0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
	0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
	0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20,
}

var benchNonce = [24]byte{
	0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
	0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
	0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
}

func BenchmarkXChaCha20Poly1305Seal1KiB(b *testing.B) {
	payload := make([]byte, 1024)
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = sealXChaCha20Poly1305(&benchKey, benchNonce, payload, nil)
	}
}

func BenchmarkXChaCha20Poly1305Open1KiB(b *testing.B) {
	payload := make([]byte, 1024)
	ciphertext := sealXChaCha20Poly1305(&benchKey, benchNonce, payload, nil)
	buf := make([]byte, len(ciphertext))
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		copy(buf, ciphertext)
		if _, err := openXChaCha20Poly1305InPlace(&benchKey, benchNonce, buf, nil); err != nil {
			b.Fatal(err)
		}
	}
}

type benchPacketConn struct{}

func (benchPacketConn) ReadPacket(context.Context) ([]byte, error) { return nil, io.EOF }
func (benchPacketConn) WritePacket(context.Context, []byte) error  { return nil }
func (benchPacketConn) Close() error                               { return nil }

func BenchmarkSecureConnWrite1KiB(b *testing.B) {
	sc := newSecureConn(benchPacketConn{}, [32]byte{}, benchKey, 64<<10, nil, nil)
	payload := make([]byte, 1024)
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := sc.Write(payload); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkMuxStreamThroughput(b *testing.B) {
	cfg := DefaultConfig()
	a, bb := net.Pipe()
	client := newMuxSession(a, cfg, true)
	server := newMuxSession(bb, cfg, false)
	defer func() { _ = client.Close() }()
	defer func() { _ = server.Close() }()

	accepted := make(chan *muxStream, 1)
	go func() {
		st, err := server.AcceptStream()
		if err == nil {
			accepted <- st
		}
	}()
	cst, err := client.OpenStream()
	if err != nil {
		b.Fatal(err)
	}
	sst := <-accepted
	payload := make([]byte, 16<<10)
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		buf := make([]byte, len(payload))
		for {
			if _, err := io.ReadFull(sst, buf); err != nil {
				return
			}
		}
	}()

	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := cst.Write(payload); err != nil {
			b.Fatal(err)
		}
	}
	b.StopTimer()
	_ = cst.Close()
	<-readDone
}
