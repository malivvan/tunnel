// Command demo showcases the tunnel package end to end:
//
//   - two tunnel servers accepting WebSocket connections over TLS without
//     net/http (github.com/malivvan/http/websocket + github.com/malivvan/tls);
//   - a desktop client that mimics a Chrome TLS/WebSocket fingerprint;
//   - the hybrid X25519 + ML-KEM-768 handshake with a pre-shared key;
//   - multiplexed raw streams over one tunnel;
//   - binco rpc running over the tunnel via its net.Conn streams.
//
// Run it with:
//
//	go run ./demo
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"sync"
	"time"

	"github.com/malivvan/binco/rpc"
	"github.com/malivvan/tls"
	"github.com/malivvan/tunnel"
)

func main() {
	if err := run(context.Background()); err != nil {
		log.Fatal(err)
	}
}

func run(parent context.Context) error {
	ctx, cancel := context.WithTimeout(parent, 20*time.Second)
	defer cancel()

	tlsConfig, err := selfSignedTLS()
	if err != nil {
		return err
	}
	psk := []byte("demo-tunnel-psk")
	cfg := tunnel.DefaultConfig()

	// 1. Raw echo server: every accepted stream is echoed back.
	echoAddr, stopEcho, err := startEchoServer(tlsConfig, cfg, psk)
	if err != nil {
		return err
	}
	defer stopEcho()

	// 2. binco rpc server carried by tunnel streams.
	rpcAddr, stopRPC, err := startRPCServer(tlsConfig, cfg, psk)
	if err != nil {
		return err
	}
	defer stopRPC()

	// A client that mimics Chrome's TLS ClientHello and WebSocket handshake.
	clientOpts := []tunnel.DialOption{
		tunnel.WithConfig(cfg),
		tunnel.WithProfile("chrome_150"),
		tunnel.WithInsecureSkipVerify(), // self-signed demo certificate
		tunnel.WithPSK(psk),
	}

	fmt.Println("== raw multiplexed streams ==")
	echoTunnel, err := tunnel.Dial(ctx, "wss://"+echoAddr, clientOpts...)
	if err != nil {
		return err
	}
	var wg sync.WaitGroup
	errCh := make(chan error, 3)
	for i := 1; i <= 3; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			if err := echoStream(echoTunnel, n); err != nil {
				errCh <- err
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	_ = echoTunnel.Close()
	for err := range errCh {
		return err
	}

	fmt.Println("== binco rpc over the tunnel ==")
	rpcClient, rpcTunnel, err := tunnel.DialRPC(ctx, "wss://"+rpcAddr, nil, clientOpts...)
	if err != nil {
		return err
	}
	defer func() {
		rpcClient.Stop()
		_ = rpcTunnel.Close()
	}()

	var response string
	if err := rpcClient.Call("Echo", "binco rpc on a tunnel stream", &response, 5*time.Second); err != nil {
		return err
	}
	fmt.Printf("rpc response: %s\n", response)
	return nil
}

func echoStream(tun *tunnel.Tunnel, n int) error {
	stream, err := tun.Open()
	if err != nil {
		return err
	}
	defer stream.Close()
	msg := fmt.Sprintf("hello from stream %d", n)
	if _, err := stream.Write([]byte(msg)); err != nil {
		return err
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(stream, buf); err != nil {
		return err
	}
	fmt.Printf("stream %d echoed: %s\n", n, buf)
	return nil
}

func startEchoServer(tlsConfig *tls.Config, cfg *tunnel.Config, psk []byte) (string, func(), error) {
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}
	ln := tls.NewListener(rawLn, tlsConfig)
	srv := tunnel.NewServer(tunnel.WithServerConfig(cfg), tunnel.WithServerPSK(psk))
	go func() { _ = srv.Serve(ln) }()
	go func() {
		for {
			conn, err := srv.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(conn)
		}
	}()
	return rawLn.Addr().String(), func() {
		_ = srv.Close()
		_ = rawLn.Close()
	}, nil
}

func startRPCServer(tlsConfig *tls.Config, cfg *tunnel.Config, psk []byte) (string, func(), error) {
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}
	ln := tls.NewListener(rawLn, tlsConfig)
	srv := tunnel.NewServer(tunnel.WithServerConfig(cfg), tunnel.WithServerPSK(psk))

	rpcServer := rpc.NewServer()
	rpcServer.Handler.Handle("Echo", func(ctx *rpc.Request) {
		var v string
		if err := ctx.Bind(&v); err != nil {
			_ = ctx.Error(err)
			return
		}
		_ = ctx.Write("echo: " + v)
	})

	go func() { _ = srv.Serve(ln) }()
	go func() { _ = rpcServer.Serve(srv) }()
	return rawLn.Addr().String(), func() {
		_ = rpcServer.Stop()
		_ = srv.Close()
		_ = rawLn.Close()
	}, nil
}

func selfSignedTLS() (*tls.Config, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "tunnel-demo"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	return &tls.Config{Certificates: []tls.Certificate{cert}}, nil
}
