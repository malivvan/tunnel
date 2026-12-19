package tunnel

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/malivvan/binco/rpc"
)

func freeTCPAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func waitDial(t *testing.T, ctx context.Context, rawURL string, opts ...DialOption) *Tunnel {
	t.Helper()
	var lastErr error
	for {
		tun, err := Dial(ctx, rawURL, opts...)
		if err == nil {
			return tun
		}
		lastErr = err
		select {
		case <-ctx.Done():
			t.Fatalf("dial did not become ready: %v", lastErr)
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func TestServerInvalidConfig(t *testing.T) {
	bad := DefaultConfig()
	bad.MaxFrameSize = -1
	srv := NewServer(WithServerConfig(bad))
	if err := srv.Serve(&errListener{}); err == nil {
		t.Fatal("expected config error from Serve")
	}
	if _, err := srv.Accept(); err == nil {
		t.Fatal("expected config error from Accept")
	}
	a, b := net.Pipe()
	defer func() { _ = b.Close() }()
	if err := srv.ServeConn(&simpleRWC{ReadWriteCloser: a}); err == nil {
		t.Fatal("expected config error from ServeConn")
	}
	if _, err := srv.NewTunnel(&simpleRWC{ReadWriteCloser: b}); err == nil {
		t.Fatal("expected config error from NewTunnel")
	}
}

type errListener struct {
	closeErr error
	addr     net.Addr
}

func (l *errListener) Accept() (net.Conn, error) { return nil, net.ErrClosed }
func (l *errListener) Close() error              { return l.closeErr }
func (l *errListener) Addr() net.Addr {
	if l.addr != nil {
		return l.addr
	}
	return tunnelAddr{network: "tcp", address: "test"}
}

func TestServerNilAndClosedPaths(t *testing.T) {
	srv := NewServer()
	if err := srv.ServeConn(nil); !errors.Is(err, errNilConn) {
		t.Fatalf("ServeConn(nil) = %v", err)
	}
	if addr := srv.Addr(); addr == nil {
		t.Fatal("Addr must be non-nil")
	}
	if err := srv.Close(); err != nil {
		t.Fatal(err)
	}
	if err := srv.Close(); err != nil {
		t.Fatal(err)
	}
	if err := srv.Serve(&errListener{}); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Serve after Close = %v", err)
	}
	a, b := net.Pipe()
	defer func() { _ = b.Close() }()
	if err := srv.ServeConn(&simpleRWC{ReadWriteCloser: a}); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("ServeConn after Close = %v", err)
	}
	if _, err := srv.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Accept after Close = %v", err)
	}
}

func TestServerCloseError(t *testing.T) {
	srv := NewServer()
	want := errors.New("close failed")
	srv.ln = &errListener{closeErr: want}
	if err := srv.Close(); !errors.Is(err, want) {
		t.Fatalf("Close error = %v", err)
	}
	// Second call returns the stored error and does not re-close.
	if err := srv.Close(); !errors.Is(err, want) {
		t.Fatalf("second Close error = %v", err)
	}
}

func TestServerDeliverStreamAfterClose(t *testing.T) {
	a, b := net.Pipe()
	defer func() { _ = a.Close() }()
	defer func() { _ = b.Close() }()
	srv := NewServer()
	_ = srv.Close()
	if srv.deliverStream(a) {
		t.Fatal("deliverStream should fail after close")
	}
}

func TestServerTunnelHandler(t *testing.T) {
	handlerDone := make(chan struct{})
	var once sync.Once
	srv, url := startTestServer(t, nil, WithTunnelHandler(func(tun *Tunnel) {
		defer once.Do(func() { close(handlerDone) })
		for {
			st, err := tun.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				_, _ = io.Copy(c, c)
			}(st)
		}
	}))
	_ = srv
	cfg := DefaultConfig()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tun, err := Dial(ctx, url, WithConfig(cfg), WithHandshakeTimeout(2*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	st, err := tun.Open()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Write([]byte("handler")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 7)
	if _, err := io.ReadFull(st, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "handler" {
		t.Fatalf("got %q", buf)
	}
	_ = st.Close()
	_ = tun.Close()
	select {
	case <-handlerDone:
	case <-time.After(2 * time.Second):
		t.Fatal("tunnel handler did not return after tunnel close")
	}
}

func TestServerNewTunnel(t *testing.T) {
	a, b := net.Pipe()
	cfg := DefaultConfig()
	psk := []byte("new-tunnel")
	srv := NewServer(WithServerConfig(cfg), WithServerPSK(psk))
	srvCh := make(chan struct {
		tun *Tunnel
		err error
	}, 1)
	go func() {
		tun, err := srv.NewTunnel(&simpleRWC{ReadWriteCloser: b})
		srvCh <- struct {
			tun *Tunnel
			err error
		}{tun, err}
	}()
	client, err := NewClient(&simpleRWC{ReadWriteCloser: a}, WithConfig(cfg), WithPSK(psk))
	if err != nil {
		t.Fatal(err)
	}
	res := <-srvCh
	if res.err != nil {
		t.Fatal(res.err)
	}
	defer func() {
		_ = client.Close()
		_ = res.tun.Close()
	}()

	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := res.tun.Accept()
		if err == nil {
			accepted <- c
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
	if _, err := st.Write([]byte("ok")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2)
	if _, err := io.ReadFull(sst, buf); err != nil {
		t.Fatal(err)
	}
}

func TestServerListenAndServe(t *testing.T) {
	cfg := DefaultConfig()
	addr := freeTCPAddr(t)
	srv := NewServer(WithServerConfig(cfg))
	errCh := make(chan error, 1)
	go func() { errCh <- srv.ListenAndServe(addr, nil) }()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tun := waitDial(t, ctx, "ws://"+addr, WithConfig(cfg), WithHandshakeTimeout(2*time.Second))
	defer func() { _ = tun.Close() }()

	go func() {
		for {
			c, err := srv.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()
	st, err := tun.Open()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Write([]byte("las")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 3)
	if _, err := io.ReadFull(st, buf); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	_ = srv.Close()
	select {
	case err := <-errCh:
		if err != nil && !errors.Is(err, net.ErrClosed) {
			t.Fatalf("ListenAndServe returned %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ListenAndServe did not return after Close")
	}

	if err := NewServer().ListenAndServe("not a valid address", nil); err == nil {
		t.Fatal("expected listen error")
	}
}

func TestServerListenAndServeTLS(t *testing.T) {
	tlsCfg := testTLSConfig(t)
	cfg := DefaultConfig()
	addr := freeTCPAddr(t)
	srv := NewServer(WithServerConfig(cfg))
	errCh := make(chan error, 1)
	go func() { errCh <- srv.ListenAndServe(addr, tlsCfg) }()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tun := waitDial(t, ctx, "wss://"+addr,
		WithConfig(cfg), WithInsecureSkipVerify(), WithHandshakeTimeout(2*time.Second))
	_ = tun.Close()
	_ = srv.Close()
	select {
	case err := <-errCh:
		if err != nil && !errors.Is(err, net.ErrClosed) {
			t.Fatalf("ListenAndServe TLS returned %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ListenAndServe TLS did not return after Close")
	}
}

func TestTunnelServeRPCAndAddr(t *testing.T) {
	cfg := DefaultConfig()
	a, b := net.Pipe()
	srvCh := make(chan struct {
		tun *Tunnel
		err error
	}, 1)
	go func() {
		tun, err := NewServerConn(&simpleRWC{ReadWriteCloser: b}, WithServerConfig(cfg))
		srvCh <- struct {
			tun *Tunnel
			err error
		}{tun, err}
	}()
	clientTun, err := NewClient(&simpleRWC{ReadWriteCloser: a}, WithConfig(cfg))
	if err != nil {
		t.Fatal(err)
	}
	res := <-srvCh
	if res.err != nil {
		t.Fatal(res.err)
	}
	serverTun := res.tun
	defer func() {
		_ = clientTun.Close()
		_ = serverTun.Close()
	}()

	if clientTun.Addr() == nil || clientTun.Addr().String() != clientTun.LocalAddr().String() {
		t.Fatal("Tunnel.Addr should report LocalAddr")
	}
	if clientTun.LocalAddr() == nil || clientTun.RemoteAddr() == nil {
		t.Fatal("tunnel addresses must be non-nil")
	}

	rpcServer := rpc.NewServer()
	rpcServer.Handler.Handle("Ping", func(ctx *rpc.Request) {
		var v string
		if err := ctx.Bind(&v); err != nil {
			_ = ctx.Error(err)
			return
		}
		_ = ctx.Write("pong:" + v)
	})
	go func() { _ = serverTun.ServeRPC(rpcServer) }()

	rpcClient, err := rpc.NewClient(clientTun.Dialer())
	if err != nil {
		t.Fatal(err)
	}
	defer rpcClient.Stop()
	var rsp string
	if err := rpcClient.Call("Ping", "x", &rsp, 3*time.Second); err != nil {
		t.Fatal(err)
	}
	if rsp != "pong:x" {
		t.Fatalf("got %q", rsp)
	}
	_ = rpcServer.Stop()
}

func TestDialRPCErrorAndHandler(t *testing.T) {
	if _, _, err := DialRPC(context.Background(), "://bad", nil); err == nil {
		t.Fatal("expected DialRPC error")
	}

	srv, url := startTestServer(t, nil)
	rpcServer := rpc.NewServer()
	rpcServer.Handler.Handle("Echo", func(ctx *rpc.Request) {
		var v string
		if err := ctx.Bind(&v); err != nil {
			_ = ctx.Error(err)
			return
		}
		_ = ctx.Write("echo:" + v)
	})
	go func() { _ = rpcServer.Serve(srv) }()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client, tun, err := DialRPC(ctx, url, rpc.NewHandler(), WithHandshakeTimeout(2*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tun.Close() }()
	defer client.Stop()
	var rsp string
	if err := client.Call("Echo", "handler", &rsp, 3*time.Second); err != nil {
		t.Fatal(err)
	}
	if rsp != "echo:handler" {
		t.Fatalf("got %q", rsp)
	}
}
