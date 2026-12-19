package tunnel

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/malivvan/binco/rpc"
	"github.com/malivvan/tunnel/internal/tls"
)

func startTestServer(t *testing.T, tlsConfig *tls.Config, opts ...ServerOption) (*Server, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if tlsConfig != nil {
		ln = tls.NewListener(ln, tlsConfig)
	}
	srv := NewServer(opts...)
	go func() {
		_ = srv.Serve(ln)
	}()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
	})
	scheme := "ws"
	if tlsConfig != nil {
		scheme = "wss"
	}
	return srv, scheme + "://" + ln.Addr().String()
}

func testTLSConfig(t *testing.T) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "tunnel.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{cert}}
}

func TestTunnelEchoPlainWebSocket(t *testing.T) {
	srv, url := startTestServer(t, nil)
	go func() {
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
	}()

	cfg := DefaultConfig()
	cfg.KeepAliveDisabled = true
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tun, err := Dial(ctx, url, WithConfig(cfg))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tun.Close() }()

	st, err := tun.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	msg := []byte("ping over tunnel")
	if _, err := st.Write(msg); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(st, buf); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf, msg) {
		t.Fatalf("got %q want %q", buf, msg)
	}
}

func TestTunnelProfilesWSS(t *testing.T) {
	tlsCfg := testTLSConfig(t)
	for _, profile := range []string{"chrome_133", "firefox_147", "safari_16_0"} {
		t.Run(profile, func(t *testing.T) {
			srv, url := startTestServer(t, tlsCfg)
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
			cfg := DefaultConfig()
			cfg.KeepAliveDisabled = true
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			tun, err := Dial(ctx, url, WithConfig(cfg), WithProfile(profile), WithInsecureSkipVerify())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tun.Close() }()
			st, err := tun.Open()
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = st.Close() }()
			if _, err := st.Write([]byte("fingerprint")); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 11)
			if _, err := io.ReadFull(st, buf); err != nil {
				t.Fatal(err)
			}
			if string(buf) != "fingerprint" {
				t.Fatalf("got %q", buf)
			}
		})
	}
}

func TestTunnelPSK(t *testing.T) {
	srv, url := startTestServer(t, nil, WithServerPSK([]byte("secret-psk")))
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
	cfg := DefaultConfig()
	cfg.KeepAliveDisabled = true
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tun, err := Dial(ctx, url, WithConfig(cfg), WithPSK([]byte("secret-psk")))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tun.Close() }()
	st, err := tun.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	if _, err := st.Write([]byte("psk")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 3)
	if _, err := io.ReadFull(st, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "psk" {
		t.Fatalf("got %q", buf)
	}
}

func TestTunnelRPC(t *testing.T) {
	srv, url := startTestServer(t, nil)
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

	cfg := DefaultConfig()
	cfg.KeepAliveDisabled = true
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client, tun, err := DialRPC(ctx, url, nil, WithConfig(cfg))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tun.Close() }()
	defer client.Stop()

	// Multiple concurrent calls share one tunnel and one rpc stream.
	var wg sync.WaitGroup
	errCh := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var rsp string
			if err := client.Call("Echo", "hello", &rsp, 3*time.Second); err != nil {
				errCh <- err
				return
			}
			if rsp != "echo: hello" {
				errCh <- errors.New("unexpected response: " + rsp)
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			t.Fatal(err)
		}
	}

	// A second rpc client can use another stream on the same tunnel via the
	// tunnel dialer.
	client2, err := rpc.NewClient(tun.Dialer())
	if err != nil {
		t.Fatal(err)
	}
	defer client2.Stop()
	var rsp string
	if err := client2.Call("Echo", "second", &rsp, 3*time.Second); err != nil {
		t.Fatal(err)
	}
	if rsp != "echo: second" {
		t.Fatalf("got %q", rsp)
	}
}

func TestTunnelPSKMismatch(t *testing.T) {
	srv, url := startTestServer(t, nil, WithServerPSK([]byte("correct")))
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
	cfg := DefaultConfig()
	cfg.KeepAliveDisabled = true
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tun, err := Dial(ctx, url, WithConfig(cfg), WithPSK([]byte("wrong")))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tun.Close() }()
	st, err := tun.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	_ = st.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := st.Write([]byte("mismatch")); err == nil {
		buf := make([]byte, 8)
		if _, err := io.ReadFull(st, buf); err == nil {
			t.Fatal("expected authentication failure with mismatched PSK")
		}
	}
}
