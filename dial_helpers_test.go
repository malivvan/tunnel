package tunnel

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/malivvan/client/profiles"
	"github.com/malivvan/http/websocket"
	"github.com/malivvan/tls"
)

func TestDefaultUserAgent(t *testing.T) {
	cases := []struct {
		hello string
		want  string
	}{
		{"Chrome-150", "Chrome/150.0.0.0"},
		{"Chrome-146_PSK", "Chrome/146.0.0.0"},
		{"Chrome_120", "Chrome/120.0.0.0"},
		{"Brave-146", "Chrome/146.0.0.0"},
		{"Opera-89", "Chrome/89.0.0.0"},
		{"Edge-120", "Chrome/120.0.0.0"},
		{"Firefox-147", "Firefox/147.0"},
		{"Safari-16.0", "Version/16.0"},
		{"iOS-18.0", "Version/18.0"},
		{"Golang-1.0", "Chrome/1.0"},
		{"Chrome", "Chrome/150.0.0.0"},
		{"Firefox", "Firefox/147.0"},
		{"Safari", "Version/16.0"},
		{"iOS", "Version/18.0"},
		{"", "Chrome/150.0.0.0"},
	}
	for _, tc := range cases {
		ua := defaultUserAgent(tc.hello)
		if !strings.Contains(ua, tc.want) {
			t.Errorf("defaultUserAgent(%q) = %q, want substring %q", tc.hello, ua, tc.want)
		}
	}
	if ua := defaultUserAgent("iOS-18.0"); !strings.Contains(ua, "iPhone") {
		t.Errorf("iOS UA = %q", ua)
	}
}

func TestWebSocketProfileHelpers(t *testing.T) {
	cases := []struct {
		name         string
		profile      profiles.ClientProfile
		wantOrder    bool
		wantExt      string
		wantCompMode websocket.CompressionMode
	}{
		{"chrome", profiles.Chrome_150, true, "permessage-deflate; client_max_window_bits", websocket.CompressionNoContextTakeover},
		{"firefox", profiles.Firefox_147, true, "permessage-deflate", websocket.CompressionNoContextTakeover},
		{"safari", profiles.Safari_16_0, true, "permessage-deflate; client_max_window_bits", websocket.CompressionContextTakeover},
		{"ios", profiles.Safari_IOS_18_0, true, "permessage-deflate; client_max_window_bits", websocket.CompressionContextTakeover},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			order := webSocketHeaderOrder(tc.profile)
			if (len(order) > 0) != tc.wantOrder {
				t.Fatalf("header order %#v", order)
			}
			if ext := webSocketExtensions(tc.profile); ext != tc.wantExt {
				t.Fatalf("extensions = %q, want %q", ext, tc.wantExt)
			}
			if mode := webSocketCompressionMode(tc.profile); mode != tc.wantCompMode {
				t.Fatalf("compression mode = %v, want %v", mode, tc.wantCompMode)
			}
		})
	}

	custom := profiles.Chrome_150.
		WithWebSocketHeaderOrder([]string{"x-one"}).
		WithWebSocketExtensions("custom-ext").
		WithWebSocketCompressionMode(profiles.WebSocketCompressionContextTakeover)
	if got := webSocketHeaderOrder(custom); len(got) != 1 || got[0] != "x-one" {
		t.Fatalf("custom order = %#v", got)
	}
	if got := webSocketExtensions(custom); got != "custom-ext" {
		t.Fatalf("custom ext = %q", got)
	}
	if got := webSocketCompressionMode(custom); got != websocket.CompressionContextTakeover {
		t.Fatalf("custom compression = %v", got)
	}
	noTakeover := profiles.Chrome_150.WithWebSocketCompressionMode(profiles.WebSocketCompressionNoContextTakeover)
	if got := webSocketCompressionMode(noTakeover); got != websocket.CompressionNoContextTakeover {
		t.Fatalf("no-takeover compression = %v", got)
	}

	unknown := profiles.NewClientProfile(tls.ClientHelloID{Client: "Unknown", Version: "1"},
		nil, nil, nil, 0, nil, nil, 0, false, nil, nil, 0, nil, false)
	if order := webSocketHeaderOrder(unknown); order != nil {
		t.Fatalf("unknown order = %#v", order)
	}
	if ext := webSocketExtensions(unknown); ext != "" {
		t.Fatalf("unknown extensions = %q", ext)
	}
	if mode := webSocketCompressionMode(unknown); mode != websocket.CompressionDisabled {
		t.Fatalf("unknown compression = %v", mode)
	}
}

func TestResolveProfile(t *testing.T) {
	if got := resolveProfile(""); got.GetClientHelloStr() != profiles.DefaultClientProfile.GetClientHelloStr() {
		t.Fatalf("empty profile = %q", got.GetClientHelloStr())
	}
	if got := resolveProfile("chrome_133"); got.GetClientHelloStr() != profiles.Chrome_133.GetClientHelloStr() {
		t.Fatalf("chrome_133 = %q", got.GetClientHelloStr())
	}
	if got := resolveProfile("CHROME_133"); got.GetClientHelloStr() != profiles.Chrome_133.GetClientHelloStr() {
		t.Fatalf("case-insensitive lookup failed: %q", got.GetClientHelloStr())
	}
	if got := resolveProfile("not-a-profile"); got.GetClientHelloStr() != profiles.DefaultClientProfile.GetClientHelloStr() {
		t.Fatalf("unknown profile = %q", got.GetClientHelloStr())
	}
}

func TestBuildHeaders(t *testing.T) {
	u, _ := url.Parse("wss://example.com:8443/tunnel")
	d := &dialConfig{headers: map[string][]string{
		"user-agent": {"custom-agent"},
		"x-test":     {"a", "b"},
	}}
	h := buildHeaders(d, profiles.Chrome_150, u)
	if h.Get("User-Agent") != "custom-agent" {
		t.Fatalf("User-Agent = %q", h.Get("User-Agent"))
	}
	if got := h["X-Test"]; len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Fatalf("X-Test = %#v", got)
	}
	if h.Get("Origin") != "https://example.com:8443" {
		t.Fatalf("Origin = %q", h.Get("Origin"))
	}
	if h.Get("Sec-Fetch-Mode") != "websocket" {
		t.Fatalf("Sec-Fetch-Mode = %q", h.Get("Sec-Fetch-Mode"))
	}

	u2, _ := url.Parse("ws://example.com/path")
	h2 := buildHeaders(&dialConfig{}, profiles.Firefox_147, u2)
	if h2.Get("Origin") != "http://example.com" {
		t.Fatalf("ws Origin = %q", h2.Get("Origin"))
	}
	if !strings.Contains(h2.Get("User-Agent"), "Firefox") {
		t.Fatalf("ws User-Agent = %q", h2.Get("User-Agent"))
	}

	u3, _ := url.Parse("ws:///path")
	h3 := buildHeaders(&dialConfig{}, profiles.Chrome_150, u3)
	if h3.Get("Origin") != "" {
		t.Fatalf("hostless Origin = %q", h3.Get("Origin"))
	}
}

func TestDialErrors(t *testing.T) {
	ctx := context.Background()

	if _, err := Dial(ctx, "://bad-url"); err == nil {
		t.Fatal("expected URL parse error")
	}

	badCfg := DefaultConfig()
	badCfg.MaxFrameSize = -1
	if _, err := Dial(ctx, "ws://127.0.0.1:1", WithConfig(badCfg)); err == nil {
		t.Fatal("expected config validation error")
	}

	// Connection refused.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	if _, err := Dial(ctx, "ws://"+addr, WithHandshakeTimeout(2*time.Second)); err == nil {
		t.Fatal("expected dial error on closed port")
	}

	// wss against a plain TCP server must fail during the uTLS handshake.
	plainLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer plainLn.Close()
	go func() {
		c, err := plainLn.Accept()
		if err != nil {
			return
		}
		_, _ = c.Write([]byte("not a tls server"))
		_ = c.Close()
	}()
	if _, err := Dial(ctx, "wss://"+plainLn.Addr().String(),
		WithInsecureSkipVerify(), WithHandshakeTimeout(2*time.Second)); err == nil {
		t.Fatal("expected TLS handshake error")
	}

	// WebSocket upgrade succeeds, then the server closes before the tunnel
	// handshake completes.
	wsLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer wsLn.Close()
	go func() {
		c, err := wsLn.Accept()
		if err != nil {
			return
		}
		ws, err := websocket.Serve(c, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err == nil {
			_ = ws.CloseNow()
		}
	}()
	if _, err := Dial(ctx, "ws://"+wsLn.Addr().String(),
		WithHandshakeTimeout(2*time.Second)); err == nil {
		t.Fatal("expected tunnel handshake error")
	}
}

func TestDialConnErrors(t *testing.T) {
	ctx := context.Background()
	if _, err := DialConn(ctx, nil, "ws://example.test/"); err == nil {
		t.Fatal("expected nil connection error")
	}
	dummy := &simpleRWC{ReadWriteCloser: nil}
	if _, err := DialConn(ctx, dummy, "://bad"); err == nil {
		t.Fatal("expected URL error")
	}
	badCfg := DefaultConfig()
	badCfg.MaxFrameSize = -1
	if _, err := DialConn(ctx, dummy, "ws://example.test/", WithConfig(badCfg)); err == nil {
		t.Fatal("expected config error")
	}

	a, b := net.Pipe()
	_ = a.Close()
	_ = b.Close()
	if _, err := DialConn(ctx, &simpleRWC{ReadWriteCloser: a}, "ws://example.test/",
		WithHandshakeTimeout(2*time.Second)); err == nil {
		t.Fatal("expected transport error")
	}

	// WebSocket upgrade succeeds but the tunnel handshake fails.
	wsLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer wsLn.Close()
	go func() {
		c, err := wsLn.Accept()
		if err != nil {
			return
		}
		ws, err := websocket.Serve(c, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err == nil {
			_ = ws.CloseNow()
		}
	}()
	raw, err := net.Dial("tcp", wsLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DialConn(ctx, &simpleRWC{ReadWriteCloser: raw}, "ws://"+wsLn.Addr().String(),
		WithHandshakeTimeout(2*time.Second)); err == nil {
		t.Fatal("expected tunnel handshake error")
	}
}

func TestDialConnWSSOverRWC(t *testing.T) {
	tlsCfg := testTLSConfig(t)
	srv, url := startTestServer(t, tlsCfg)
	go func() {
		for {
			c, err := srv.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()

	addr := strings.TrimPrefix(url, "wss://")
	raw, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tun, err := DialConn(ctx, &simpleRWC{ReadWriteCloser: raw}, url,
		WithConfig(cfg),
		WithProfile("chrome_133"),
		WithTLSConfig(&tls.Config{InsecureSkipVerify: true}),
		WithHeader("X-Demo", "yes"),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer tun.Close()

	st, err := tun.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.Write([]byte("dialconn-wss")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len("dialconn-wss"))
	if _, err := io.ReadFull(st, buf); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf, []byte("dialconn-wss")) {
		t.Fatalf("got %q", buf)
	}
}
