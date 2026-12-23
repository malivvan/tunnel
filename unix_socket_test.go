//go:build unix || windows

package tunnel

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/malivvan/binco/rpc"
)

func shortUnixSocketPath(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "tun")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return filepath.Join(dir, "t.sock")
}

func requireUnixSockets(t *testing.T) {
	t.Helper()
	path := shortUnixSocketPath(t)
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Skipf("unix sockets unavailable: %v", err)
	}
	_ = ln.Close()
}

func serveEchoStreams(srv *Server) {
	for {
		conn, err := srv.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer func() { _ = c.Close() }()
			_, _ = io.Copy(c, c)
		}(conn)
	}
}

func serveEchoTunnel(tun *Tunnel) {
	for {
		conn, err := tun.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer func() { _ = c.Close() }()
			_, _ = io.Copy(c, c)
		}(conn)
	}
}

func assertEchoStream(t *testing.T, tun *Tunnel, payload string) {
	t.Helper()
	st, err := tun.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	if _, err := st.Write([]byte(payload)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(payload))
	if _, err := io.ReadFull(st, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != payload {
		t.Fatalf("got %q want %q", buf, payload)
	}
}

func waitServerStopped(t *testing.T, errCh <-chan error) {
	t.Helper()
	select {
	case err := <-errCh:
		if err != nil && !errors.Is(err, net.ErrClosed) {
			t.Fatalf("server returned %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("server did not stop")
	}
}

func waitForUnixSocket(t *testing.T, path string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		conn, err := net.Dial("unix", path)
		if err == nil {
			_ = conn.Close()
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("unix socket not ready: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestUnixSocketEcho(t *testing.T) {
	requireUnixSockets(t)
	cfg := DefaultConfig()
	path := shortUnixSocketPath(t)
	srv := NewServer(WithServerConfig(cfg))
	errCh := make(chan error, 1)
	go func() { errCh <- srv.ListenAndServe("unix://"+path, nil) }()
	t.Cleanup(func() { _ = srv.Close() })
	go serveEchoStreams(srv)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tun := waitDial(t, ctx, "ws://tunnel.test/echo",
		WithConfig(cfg), WithUnixSocket(path), WithHandshakeTimeout(2*time.Second))
	defer func() { _ = tun.Close() }()

	addr := srv.Addr()
	if addr.Network() != "unix" || addr.String() != path {
		t.Fatalf("server addr = %s %s, want unix %s", addr.Network(), addr.String(), path)
	}
	assertEchoStream(t, tun, "unix echo")

	tun2, err := DialUnix(ctx, path, "ws://tunnel.test/echo",
		WithConfig(cfg), WithHandshakeTimeout(2*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tun2.Close() }()
	assertEchoStream(t, tun2, "dial unix")

	_ = tun.Close()
	_ = tun2.Close()
	if err := srv.Close(); err != nil {
		t.Fatal(err)
	}
	waitServerStopped(t, errCh)
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("socket file after Close: %v", err)
	}
}

func TestUnixSocketTLS(t *testing.T) {
	requireUnixSockets(t)
	cfg := DefaultConfig()
	path := shortUnixSocketPath(t)
	tlsCfg := testTLSConfig(t)
	srv := NewServer(WithServerConfig(cfg))
	errCh := make(chan error, 1)
	go func() { errCh <- srv.ListenAndServeUnix(path, tlsCfg) }()
	t.Cleanup(func() { _ = srv.Close() })
	go serveEchoStreams(srv)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tun := waitDial(t, ctx, "wss://tunnel.test/tunnel",
		WithConfig(cfg), WithUnixSocket(path), WithProfile("chrome_133"),
		WithInsecureSkipVerify(), WithHandshakeTimeout(2*time.Second))
	defer func() { _ = tun.Close() }()
	assertEchoStream(t, tun, "tls unix")

	_ = tun.Close()
	_ = srv.Close()
	waitServerStopped(t, errCh)
}

func TestUnixSocketRPC(t *testing.T) {
	requireUnixSockets(t)
	cfg := DefaultConfig()
	path := shortUnixSocketPath(t)
	srv := NewServer(WithServerConfig(cfg))
	errCh := make(chan error, 1)
	go func() { errCh <- srv.ListenAndServeUnix(path, nil) }()
	t.Cleanup(func() { _ = srv.Close() })

	rpcServer := rpc.NewServer()
	rpcServer.Handler.Handle("Echo", func(ctx *rpc.Request) {
		var v string
		if err := ctx.Bind(&v); err != nil {
			_ = ctx.Error(err)
			return
		}
		_ = ctx.Write("echo: " + v)
	})
	go func() { _ = srv.ServeRPC(rpcServer) }()

	waitForUnixSocket(t, path)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client, tun, err := DialRPC(ctx, "ws://tunnel.test/rpc", nil,
		WithConfig(cfg), WithUnixSocket(path), WithHandshakeTimeout(2*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tun.Close() }()
	defer client.Stop()

	var rsp string
	if err := client.Call("Echo", "unix", &rsp, 3*time.Second); err != nil {
		t.Fatal(err)
	}
	if rsp != "echo: unix" {
		t.Fatalf("got %q", rsp)
	}
}

func TestUnixSocketRawDialConn(t *testing.T) {
	requireUnixSockets(t)
	cfg := DefaultConfig()
	path := shortUnixSocketPath(t)
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	srv := NewServer(WithServerConfig(cfg))
	defer func() { _ = srv.Close() }()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) { _ = srv.ServeConn(c) }(conn)
		}
	}()
	go serveEchoStreams(srv)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	raw, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	tun, err := DialConn(ctx, raw, "ws://tunnel.test/",
		WithConfig(cfg), WithHandshakeTimeout(2*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tun.Close() }()
	assertEchoStream(t, tun, "dialconn unix")
}

func TestUnixSocketRawTunnel(t *testing.T) {
	requireUnixSockets(t)
	cfg := DefaultConfig()
	path := shortUnixSocketPath(t)
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	serverCh := make(chan *Tunnel, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		srvTun, err := NewServerConn(conn, WithServerConfig(cfg))
		if err != nil {
			return
		}
		serverCh <- srvTun
	}()
	raw, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	clientTun, err := NewClient(raw, WithConfig(cfg))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = clientTun.Close() }()
	var serverTun *Tunnel
	select {
	case serverTun = <-serverCh:
	case <-time.After(5 * time.Second):
		t.Fatal("server tunnel not established")
	}
	defer func() { _ = serverTun.Close() }()
	go serveEchoTunnel(serverTun)
	assertEchoStream(t, clientTun, "raw unix")
}

func TestUnixSocketServerErrorsAndStaleSocket(t *testing.T) {
	requireUnixSockets(t)
	dir, err := os.MkdirTemp("", "tun")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	if _, err := listenUnixSocket(""); err == nil {
		t.Fatal("expected empty path error")
	}
	if err := NewServer().ListenAndServeUnix("", nil); err == nil {
		t.Fatal("expected ListenAndServeUnix empty path error")
	}
	if err := NewServer().ListenAndServe("unix://", nil); err == nil {
		t.Fatal("expected ListenAndServe unix empty path error")
	}

	regular := filepath.Join(dir, "regular")
	if err := os.WriteFile(regular, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := NewServer().ListenAndServeUnix(regular, nil); err == nil ||
		!strings.Contains(err.Error(), "is not a socket") {
		t.Fatalf("regular file error = %v", err)
	}
	if data, err := os.ReadFile(regular); err != nil || string(data) != "keep" {
		t.Fatalf("regular file changed: %q, %v", data, err)
	}
	if _, err := listenUnixSocket(filepath.Join(regular, "child")); err == nil {
		t.Fatal("expected lstat error for path below regular file")
	}

	stale := filepath.Join(dir, "stale.sock")
	staleLn, err := net.Listen("unix", stale)
	if err != nil {
		t.Fatal(err)
	}
	if ul, ok := staleLn.(*net.UnixListener); ok {
		ul.SetUnlinkOnClose(false)
	}
	_ = staleLn.Close()
	if _, err := os.Stat(stale); err != nil {
		t.Fatalf("expected stale socket file: %v", err)
	}

	srv := NewServer()
	errCh := make(chan error, 1)
	go func() { errCh <- srv.ListenAndServeUnix(stale, nil) }()
	t.Cleanup(func() { _ = srv.Close() })
	waitForUnixSocket(t, stale)
	if err := srv.Close(); err != nil {
		t.Fatal(err)
	}
	waitServerStopped(t, errCh)
	if _, err := os.Stat(stale); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stale socket not cleaned up: %v", err)
	}

	bad := DefaultConfig()
	bad.MaxFrameSize = -1
	badPath := filepath.Join(dir, "bad.sock")
	if err := NewServer(WithServerConfig(bad)).ListenAndServeUnix(badPath, nil); err == nil {
		t.Fatal("expected invalid config error")
	}
	if _, err := os.Stat(badPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("invalid config created socket: %v", err)
	}
}

func TestUnixSocketDialErrors(t *testing.T) {
	requireUnixSockets(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	dir, err := os.MkdirTemp("", "tun")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	missing := filepath.Join(dir, "missing.sock")
	if _, err := Dial(ctx, "ws://tunnel.test/", WithUnixSocket(missing),
		WithHandshakeTimeout(2*time.Second)); err == nil {
		t.Fatal("expected missing socket error")
	}
	if _, err := Dial(ctx, "ws://tunnel.test/", WithUnixSocket("")); err == nil ||
		!strings.Contains(err.Error(), "must not be empty") {
		t.Fatalf("empty unix socket error = %v", err)
	}
	if _, err := DialUnix(ctx, "", "ws://tunnel.test/"); err == nil {
		t.Fatal("expected DialUnix empty path error")
	}

	a, b := net.Pipe()
	defer func() { _ = a.Close() }()
	defer func() { _ = b.Close() }()
	if _, err := DialConn(ctx, a, "ws://tunnel.test/", WithUnixSocket(missing)); err == nil ||
		!strings.Contains(err.Error(), "DialConn") {
		t.Fatalf("DialConn WithUnixSocket error = %v", err)
	}

	path := filepath.Join(dir, "plain.sock")
	srv := NewServer()
	errCh := make(chan error, 1)
	go func() { errCh <- srv.ListenAndServeUnix(path, nil) }()
	defer func() { _ = srv.Close() }()
	waitForUnixSocket(t, path)
	if _, err := Dial(ctx, "wss://tunnel.test/", WithUnixSocket(path),
		WithInsecureSkipVerify(), WithHandshakeTimeout(2*time.Second)); err == nil {
		t.Fatal("expected TLS handshake error over plain unix server")
	}
	_ = srv.Close()
	waitServerStopped(t, errCh)
}
