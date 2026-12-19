package tunnel

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/malivvan/tunnel/internal/ws"
)

func rawTunnelPair(t *testing.T, cfg *Config, psk []byte) (*Tunnel, *Tunnel) {
	t.Helper()
	a, b := net.Pipe()
	clientCh := make(chan struct {
		tun *Tunnel
		err error
	}, 1)
	serverCh := make(chan struct {
		tun *Tunnel
		err error
	}, 1)

	go func() {
		tun, err := NewServerConn(&simpleRWC{ReadWriteCloser: b},
			WithServerConfig(cfg), WithServerPSK(psk))
		serverCh <- struct {
			tun *Tunnel
			err error
		}{tun, err}
	}()
	go func() {
		tun, err := NewClient(&simpleRWC{ReadWriteCloser: a},
			WithConfig(cfg), WithPSK(psk))
		clientCh <- struct {
			tun *Tunnel
			err error
		}{tun, err}
	}()

	var client, server *Tunnel
	for i := 0; i < 2; i++ {
		select {
		case r := <-clientCh:
			if r.err != nil {
				t.Fatalf("client constructor: %v", r.err)
			}
			client = r.tun
		case r := <-serverCh:
			if r.err != nil {
				t.Fatalf("server constructor: %v", r.err)
			}
			server = r.tun
		case <-time.After(5 * time.Second):
			t.Fatal("timed out building raw tunnel pair")
		}
	}
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})
	return client, server
}

func TestRawTunnelOverSimpleRWC(t *testing.T) {
	cfg := DefaultConfig()
	client, server := rawTunnelPair(t, cfg, []byte("raw-psk"))

	if client.LocalAddr() == nil || client.RemoteAddr() == nil {
		t.Fatal("client addresses must be non-nil on simple RWC")
	}
	if server.LocalAddr() == nil || server.RemoteAddr() == nil {
		t.Fatal("server addresses must be non-nil on simple RWC")
	}

	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := server.Accept()
		if err == nil {
			accepted <- conn
		}
	}()
	st, err := client.Open()
	if err != nil {
		t.Fatal(err)
	}
	if st.LocalAddr() == nil || st.RemoteAddr() == nil {
		t.Fatal("stream addresses must be non-nil on simple RWC")
	}
	var sst net.Conn
	select {
	case sst = <-accepted:
	case <-time.After(2 * time.Second):
		t.Fatal("server did not accept stream")
	}

	// Stream deadlines work identically over a raw RWC transport.
	if err := st.SetReadDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Read(make([]byte, 1)); err == nil {
		t.Fatal("expected stream read timeout")
	} else {
		var ne net.Error
		if !errors.As(err, &ne) || !ne.Timeout() {
			t.Fatalf("expected timeout, got %v", err)
		}
	}
	if err := st.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}

	msg := []byte("raw rwc tunnel")
	if _, err := st.Write(msg); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(sst, buf); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf, msg) {
		t.Fatalf("got %q", buf)
	}
	if _, err := sst.Write([]byte("ok")); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(st, reply); err != nil {
		t.Fatal(err)
	}
	if string(reply) != "ok" {
		t.Fatalf("got %q", reply)
	}
}

func TestRawTunnelRemoteCloseDetected(t *testing.T) {
	cfg := DefaultConfig()
	client, server := rawTunnelPair(t, cfg, nil)

	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := server.Accept()
		if err == nil {
			accepted <- conn
		}
	}()
	st, err := client.Open()
	if err != nil {
		t.Fatal(err)
	}
	var sst net.Conn
	select {
	case sst = <-accepted:
	case <-time.After(2 * time.Second):
		t.Fatal("server did not accept stream")
	}

	readDone := make(chan error, 1)
	go func() {
		_, err := sst.Read(make([]byte, 1))
		readDone <- err
	}()
	_ = client.Close()

	select {
	case err := <-readDone:
		if err == nil {
			t.Fatal("expected remote close error")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("remote tunnel close was not detected")
	}
	select {
	case <-server.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("server tunnel Done did not close")
	}
	_ = st.Close()
}

func TestRawTunnelCloseUnblocksAndIsIdempotent(t *testing.T) {
	cfg := DefaultConfig()
	client, server := rawTunnelPair(t, cfg, nil)

	st, err := client.Open()
	if err != nil {
		t.Fatal(err)
	}
	readDone := make(chan error, 1)
	go func() {
		_, err := st.Read(make([]byte, 1))
		readDone <- err
	}()
	time.Sleep(10 * time.Millisecond)
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-readDone:
		if err == nil {
			t.Fatal("expected read error after tunnel close")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("tunnel close did not unblock stream read")
	}
	_ = st.Close()
	_ = server.Close()
}

func TestServerServeConnSimpleRWC(t *testing.T) {
	cpipe, spipe := net.Pipe()
	cfg := DefaultConfig()
	srv := NewServer(WithServerConfig(cfg))
	defer func() { _ = srv.Close() }()

	go func() {
		_ = srv.ServeConn(&simpleRWC{ReadWriteCloser: spipe})
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	wsc, _, err := ws.Dial(ctx, "ws://example.test/", &ws.DialOptions{
		NetDialContext: func(context.Context, string, string) (net.Conn, error) {
			return NetConn(&simpleRWC{ReadWriteCloser: cpipe}), nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	pc := newWSPacketConn(wsc)
	readKey, writeKey, err := clientHandshake(ctx, pc, nil)
	if err != nil {
		t.Fatal(err)
	}
	sc := newSecureConn(pc, readKey, writeKey, cfg.MaxMessageSize, nil, nil)
	sess := newMuxSession(sc, cfg, true)
	tun := &Tunnel{sess: sess, conn: sc}
	defer func() { _ = tun.Close() }()

	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := srv.Accept()
		if err == nil {
			accepted <- conn
		}
	}()
	st, err := tun.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	var sst net.Conn
	select {
	case sst = <-accepted:
	case <-time.After(2 * time.Second):
		t.Fatal("server did not accept stream")
	}
	if _, err := st.Write([]byte("serveconn")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 9)
	if _, err := io.ReadFull(sst, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "serveconn" {
		t.Fatalf("got %q", buf)
	}
}

func TestDialConnSimpleRWC(t *testing.T) {
	cpipe, spipe := net.Pipe()
	cfg := DefaultConfig()
	srv := NewServer(WithServerConfig(cfg))
	defer func() { _ = srv.Close() }()
	go func() {
		_ = srv.ServeConn(&simpleRWC{ReadWriteCloser: spipe})
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tun, err := DialConn(ctx, &simpleRWC{ReadWriteCloser: cpipe}, "ws://example.test/",
		WithConfig(cfg))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tun.Close() }()

	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := srv.Accept()
		if err == nil {
			accepted <- conn
		}
	}()
	st, err := tun.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	var sst net.Conn
	select {
	case sst = <-accepted:
	case <-time.After(2 * time.Second):
		t.Fatal("server did not accept stream")
	}
	if _, err := st.Write([]byte("dialconn")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 8)
	if _, err := io.ReadFull(sst, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "dialconn" {
		t.Fatalf("got %q", buf)
	}
}
