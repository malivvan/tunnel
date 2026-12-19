package tunnel

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"testing"
	"time"
)

func testMuxConfig() *Config {
	cfg := DefaultConfig()
	cfg.KeepAliveDisabled = true
	return cfg
}

func newMuxPair(t *testing.T, cfg *Config) (*muxSession, *muxSession) {
	t.Helper()
	a, b := net.Pipe()
	client := newMuxSession(a, cfg, true)
	server := newMuxSession(b, cfg, false)
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})
	return client, server
}

func TestMuxStreamEcho(t *testing.T) {
	client, server := newMuxPair(t, testMuxConfig())

	accepted := make(chan *muxStream, 1)
	go func() {
		st, err := server.AcceptStream()
		if err == nil {
			accepted <- st
		}
	}()

	cst, err := client.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	var sst *muxStream
	select {
	case sst = <-accepted:
	case <-time.After(2 * time.Second):
		t.Fatal("server did not accept stream")
	}

	msg := []byte("hello tunnel")
	if _, err := cst.Write(msg); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(sst, buf); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf, msg) {
		t.Fatalf("got %q want %q", buf, msg)
	}

	if _, err := sst.Write([]byte("reply")); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 5)
	if _, err := io.ReadFull(cst, reply); err != nil {
		t.Fatal(err)
	}
	if string(reply) != "reply" {
		t.Fatalf("got %q", reply)
	}
}

func TestMuxConcurrentStreamsFlowControl(t *testing.T) {
	cfg := DefaultConfig()
	cfg.KeepAliveDisabled = true
	cfg.MaxStreamBuffer = 16 << 10
	cfg.MaxReceiveBuffer = 2 << 20
	cfg.MaxFrameSize = 4096
	client, server := newMuxPair(t, cfg)

	const streams = 4
	const size = 256 << 10

	var wg sync.WaitGroup
	errCh := make(chan error, streams*2)

	// Server accepts and echoes every stream.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < streams; i++ {
			st, err := server.AcceptStream()
			if err != nil {
				errCh <- err
				return
			}
			go func(st *muxStream) {
				defer func() { _ = st.Close() }()
				if _, err := io.Copy(st, st); err != nil && !errors.Is(err, io.ErrClosedPipe) {
					errCh <- err
				}
			}(st)
		}
	}()

	start := make(chan struct{})
	var clientWG sync.WaitGroup
	for i := 0; i < streams; i++ {
		clientWG.Add(1)
		go func(seed byte) {
			defer clientWG.Done()
			<-start
			st, err := client.OpenStream()
			if err != nil {
				errCh <- err
				return
			}
			defer func() { _ = st.Close() }()

			payload := bytes.Repeat([]byte{seed}, size)
			go func() {
				if _, err := st.Write(payload); err != nil {
					errCh <- err
				}
				_ = st.CloseWrite()
			}()

			got := make([]byte, size)
			if _, err := io.ReadFull(st, got); err != nil {
				errCh <- err
				return
			}
			if sha256.Sum256(got) != sha256.Sum256(payload) {
				errCh <- errors.New("payload checksum mismatch")
			}
		}(byte('A' + i))
	}
	close(start)
	clientWG.Wait()
	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestMuxHalfClose(t *testing.T) {
	client, server := newMuxPair(t, testMuxConfig())

	done := make(chan error, 1)
	go func() {
		st, err := server.AcceptStream()
		if err != nil {
			done <- err
			return
		}
		data, err := io.ReadAll(st)
		if err != nil {
			done <- err
			return
		}
		if string(data) != "request" {
			done <- errors.New("unexpected request")
			return
		}
		// The peer half-closed its write side, but we can still write.
		if _, err := st.Write([]byte("response")); err != nil {
			done <- err
			return
		}
		done <- st.CloseWrite()
	}()

	cst, err := client.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cst.Write([]byte("request")); err != nil {
		t.Fatal(err)
	}
	if err := cst.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	reply, err := io.ReadAll(cst)
	if err != nil {
		t.Fatal(err)
	}
	if string(reply) != "response" {
		t.Fatalf("got %q", reply)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestMuxDeadline(t *testing.T) {
	client, server := newMuxPair(t, testMuxConfig())
	go func() {
		st, err := server.AcceptStream()
		if err == nil {
			<-st.sess.done
		}
	}()
	st, err := client.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetReadDeadline(time.Now().Add(30 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	_, err = st.Read(make([]byte, 1))
	if err == nil {
		t.Fatal("expected timeout")
	}
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("expected net.Error timeout, got %v", err)
	}
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expected deadline error, got %v", err)
	}
	// Clearing the deadline allows reads again, so closing then reading gives
	// a non-timeout error.
	if err := st.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	if _, err := st.Read(make([]byte, 1)); err == nil {
		t.Fatal("expected error after close")
	}
}

func TestMuxSessionCloseUnblocks(t *testing.T) {
	client, server := newMuxPair(t, testMuxConfig())
	acceptDone := make(chan error, 1)
	go func() {
		_, err := server.AcceptStream()
		acceptDone <- err
	}()
	readDone := make(chan error, 1)
	go func() {
		_, err := client.AcceptStream()
		readDone <- err
	}()
	time.Sleep(20 * time.Millisecond)
	if err := server.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-acceptDone:
		if err == nil {
			t.Fatal("expected accept error")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("AcceptStream did not unblock")
	}
	_ = client.Close()
	select {
	case err := <-readDone:
		if err == nil {
			t.Fatal("expected accept error")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("client AcceptStream did not unblock")
	}
}

func TestConfigValidation(t *testing.T) {
	cfg := DefaultConfig()
	cfg.MaxFrameSize = 70000
	if _, err := cfg.normalized(); err == nil {
		t.Fatal("expected max frame size error")
	}
	cfg = DefaultConfig()
	cfg.MaxStreamBuffer = cfg.MaxReceiveBuffer + 1
	if _, err := cfg.normalized(); err == nil {
		t.Fatal("expected stream buffer error")
	}
	if c, err := (*Config)(nil).normalized(); err != nil {
		t.Fatal(err)
	} else if c.MaxFrameSize != DefaultMaxFrameSize || c.MaxMessageSize != DefaultMaxMessageSize {
		t.Fatal("defaults not applied")
	}
}

func TestKeepAliveConfigFloor(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.KeepAliveInterval != MinKeepAliveInterval || cfg.KeepAliveInterval < 10*time.Second {
		t.Fatalf("default keep-alive interval = %v", cfg.KeepAliveInterval)
	}
	cfg.KeepAliveInterval = time.Second
	cfg.KeepAliveTimeout = 0
	n, err := cfg.normalized()
	if err != nil {
		t.Fatal(err)
	}
	if n.KeepAliveInterval != MinKeepAliveInterval {
		t.Fatalf("keep-alive interval not clamped: %v", n.KeepAliveInterval)
	}
	if n.KeepAliveTimeout < n.KeepAliveInterval {
		t.Fatalf("keep-alive timeout %v < interval %v", n.KeepAliveTimeout, n.KeepAliveInterval)
	}

	// The deprecated disable switch must not turn heartbeats off.
	cfg = DefaultConfig()
	cfg.KeepAliveDisabled = true
	n, err = cfg.normalized()
	if err != nil {
		t.Fatal(err)
	}
	if n.KeepAliveInterval < MinKeepAliveInterval {
		t.Fatal("heartbeat disabled or too slow")
	}
}

func TestMuxHeartbeatDetectsStalledTransport(t *testing.T) {
	// The peer side never reads, so pings block on writes; timeout detection
	// must still fire and close the session.
	a, b := net.Pipe()
	defer func() { _ = b.Close() }()
	cfg := DefaultConfig()
	cfg.KeepAliveInterval = 20 * time.Millisecond
	cfg.KeepAliveTimeout = 60 * time.Millisecond
	sess := newMuxSession(a, cfg, true)

	if sess.isClosed() {
		t.Fatal("session should not be closed yet")
	}
	select {
	case <-sess.done:
	case <-time.After(2 * time.Second):
		t.Fatal("heartbeat timeout did not close stalled session")
	}
	if err := sess.err(); !errors.Is(err, errKeepAlive) {
		t.Fatalf("expected keep-alive error, got %v", err)
	}
	_ = sess.Close() // idempotent
}
