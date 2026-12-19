package tunnel

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"math"
	"net"
	"testing"
	"time"

	"github.com/malivvan/client/profiles"
	"github.com/malivvan/http/websocket"
	"github.com/malivvan/tls"
)

type failAfterReader struct {
	remaining int
	err       error
}

func (r *failAfterReader) Read(p []byte) (int, error) {
	if r.remaining <= 0 {
		return 0, r.err
	}
	if len(p) > r.remaining {
		p = p[:r.remaining]
	}
	for i := range p {
		p[i] = 1
	}
	r.remaining -= len(p)
	return len(p), nil
}

func TestHandshakeRandomErrors(t *testing.T) {
	old := rand.Reader
	defer func() { rand.Reader = old }()
	want := errors.New("rand failure")

	// Client: X25519 key generation fails.
	rand.Reader = &failAfterReader{remaining: 0, err: want}
	if _, _, err := clientHandshake(context.Background(), &fakePacketConn{}, nil); !errors.Is(err, errHandshake) {
		t.Fatalf("client key rand error = %v", err)
	}

	// Client: client random fails after the 32-byte X25519 key succeeds.
	rand.Reader = &failAfterReader{remaining: x25519PublicSize, err: want}
	if _, _, err := clientHandshake(context.Background(), &fakePacketConn{}, nil); !errors.Is(err, errHandshake) {
		t.Fatalf("client random error = %v", err)
	}

	// Server: X25519 key generation fails.
	hello := makeTestClientHello(t, 0, false)
	rand.Reader = &failAfterReader{remaining: 0, err: want}
	pc := &fakePacketConn{readFn: func(context.Context) ([]byte, error) { return hello, nil }}
	if _, _, err := serverHandshake(context.Background(), pc, nil); !errors.Is(err, errHandshake) {
		t.Fatalf("server key rand error = %v", err)
	}

	// Server: server random fails after the 32-byte X25519 key succeeds.
	rand.Reader = &failAfterReader{remaining: x25519PublicSize, err: want}
	pc = &fakePacketConn{readFn: func(context.Context) ([]byte, error) { return hello, nil }}
	if _, _, err := serverHandshake(context.Background(), pc, nil); !errors.Is(err, errHandshake) {
		t.Fatalf("server random error = %v", err)
	}
}

func TestWebSocketProfileFallbackBranches(t *testing.T) {
	rawProfile := func(client, version string) profiles.ClientProfile {
		return profiles.NewClientProfile(
			tls.ClientHelloID{Client: client, Version: version},
			nil, nil, nil, 0, nil, nil, 0, false, nil, nil, 0, nil, false)
	}
	cases := []struct {
		name     string
		client   string
		version  string
		wantExt  string
		wantComp websocket.CompressionMode
		wantLen  bool
	}{
		{"chrome", "Chrome", "133", "permessage-deflate; client_max_window_bits", websocket.CompressionNoContextTakeover, true},
		{"firefox", "Firefox", "147", "permessage-deflate", websocket.CompressionNoContextTakeover, true},
		{"safari", "Safari", "16.0", "permessage-deflate; client_max_window_bits", websocket.CompressionContextTakeover, true},
		{"ios", "iOS", "18.0", "permessage-deflate; client_max_window_bits", websocket.CompressionContextTakeover, true},
		{"other", "Unknown", "1", "", websocket.CompressionDisabled, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := rawProfile(tc.client, tc.version)
			if order := webSocketHeaderOrder(p); (len(order) > 0) != tc.wantLen {
				t.Fatalf("header order = %#v", order)
			}
			if ext := webSocketExtensions(p); ext != tc.wantExt {
				t.Fatalf("extensions = %q, want %q", ext, tc.wantExt)
			}
			if mode := webSocketCompressionMode(p); mode != tc.wantComp {
				t.Fatalf("compression = %v, want %v", mode, tc.wantComp)
			}
		})
	}
}

func TestServerCoverageBranches(t *testing.T) {
	// websocket.Serve error branch.
	srv := NewServer()
	a, b := net.Pipe()
	errCh := make(chan error, 1)
	go func() { errCh <- srv.ServeConn(&simpleRWC{ReadWriteCloser: a}) }()
	_, _ = b.Write([]byte("not an http request\r\n\r\n"))
	_ = b.Close()
	if err := <-errCh; err == nil {
		t.Fatal("expected websocket.Serve error")
	}

	// Tunnel handshake error branch after a successful WebSocket upgrade.
	srv2 := NewServer()
	cpipe, spipe := net.Pipe()
	errCh2 := make(chan error, 1)
	go func() { errCh2 <- srv2.ServeConn(&simpleRWC{ReadWriteCloser: spipe}) }()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, "ws://example.test/", &websocket.DialOptions{
		NetDialContext: func(context.Context, string, string) (net.Conn, error) {
			return NetConn(&simpleRWC{ReadWriteCloser: cpipe}), nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := ws.Write(ctx, websocket.MessageBinary, []byte("bad-hello")); err != nil {
		t.Fatal(err)
	}
	if err := <-errCh2; !errors.Is(err, errHandshake) {
		t.Fatalf("ServeConn handshake error = %v", err)
	}
	_ = ws.CloseNow()

	// registerTunnel after close.
	closed := NewServer()
	_ = closed.Close()
	if closed.registerTunnel(&Tunnel{}) {
		t.Fatal("registerTunnel should fail after Close")
	}

	// deliverStream blocked on send, then server closes.
	blocked := &Server{acceptCh: make(chan net.Conn), done: make(chan struct{})}
	pa, pb := net.Pipe()
	defer pa.Close()
	defer pb.Close()
	res := make(chan bool, 1)
	go func() { res <- blocked.deliverStream(pa) }()
	time.Sleep(10 * time.Millisecond)
	close(blocked.done)
	if <-res {
		t.Fatal("deliverStream should fail when done closes")
	}

	// Close drains queued streams, including nil entries.
	drain := NewServer()
	da, db := net.Pipe()
	defer db.Close()
	drain.acceptCh <- da
	drain.acceptCh <- nil
	if err := drain.Close(); err != nil {
		t.Fatal(err)
	}

	// Serve returns non-close accept errors.
	wantErr := errors.New("accept failure")
	srv3 := NewServer()
	if err := srv3.Serve(&acceptErrListener{err: wantErr}); !errors.Is(err, wantErr) {
		t.Fatalf("Serve error = %v", err)
	}

	// Accept rejects a nil queued connection.
	srv4 := NewServer()
	srv4.acceptCh <- nil
	if _, err := srv4.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Accept(nil) = %v", err)
	}
}

type acceptErrListener struct{ err error }

func (l *acceptErrListener) Accept() (net.Conn, error) { return nil, l.err }
func (l *acceptErrListener) Close() error              { return nil }
func (l *acceptErrListener) Addr() net.Addr {
	return tunnelAddr{network: "tcp", address: "test"}
}

func TestServeConnDeliverStreamFailure(t *testing.T) {
	srv := NewServer()
	srv.acceptCh = make(chan net.Conn) // unbuffered: deliverStream blocks

	cpipe, spipe := net.Pipe()
	errCh := make(chan error, 1)
	go func() { errCh <- srv.ServeConn(&simpleRWC{ReadWriteCloser: spipe}) }()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tun, err := DialConn(ctx, &simpleRWC{ReadWriteCloser: cpipe}, "ws://example.test/",
		WithConfig(DefaultConfig()))
	if err != nil {
		t.Fatal(err)
	}
	defer tun.Close()
	st, err := tun.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	// Give the server loop time to accept the stream and block in deliverStream.
	time.Sleep(20 * time.Millisecond)
	_ = srv.Close()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("ServeConn returned %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ServeConn did not return after server close")
	}
}

func TestMuxSessionWhiteBoxBranches(t *testing.T) {
	cfg := DefaultConfig()

	// shutdown(nil) defaults to io.ErrClosedPipe.
	s := &muxSession{cfg: cfg, streams: map[uint32]*muxStream{}, done: make(chan struct{})}
	s.shutdown(nil, false)
	if err := s.err(); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("shutdown(nil) err = %v", err)
	}

	// OpenStream reports stream ID exhaustion.
	client, server := newMuxPair(t, cfg)
	client.nextID = math.MaxUint32
	if _, err := client.OpenStream(); !errors.Is(err, errSmuxGoAway) {
		t.Fatalf("OpenStream overflow = %v", err)
	}
	_ = server.Close()

	// AcceptStream returns the terminal session error with a queued stream.
	want := errors.New("session error")
	queued := &muxSession{
		cfg:      cfg,
		streams:  map[uint32]*muxStream{},
		acceptCh: make(chan *muxStream, 1),
		done:     make(chan struct{}),
	}
	qst := newMuxStream(1, queued)
	queued.acceptCh <- qst
	queued.termErr = want
	if _, err := queued.AcceptStream(); !errors.Is(err, want) {
		t.Fatalf("AcceptStream queued error = %v", err)
	}

	// streamClosed returns tokens for buffered data.
	tokens := &muxSession{
		cfg:          cfg,
		streams:      map[uint32]*muxStream{},
		bucketNotify: make(chan struct{}, 1),
	}
	tst := newMuxStream(1, tokens)
	tst.pushBytes([]byte("abc"))
	tokens.streams[1] = tst
	tokens.streamClosed(1)
	if tokens.bucket.Load() != 3 {
		t.Fatalf("returned tokens = %d", tokens.bucket.Load())
	}
}

func TestReadRecordTruncatedAndClosedBranches(t *testing.T) {
	// SYN received while the session is already closed.
	a, b := net.Pipe()
	sess := &muxSession{
		conn:    a,
		cfg:     DefaultConfig(),
		streams: map[uint32]*muxStream{},
		done:    make(chan struct{}),
	}
	close(sess.done)
	syn := make([]byte, headerSize)
	syn[0] = smuxVersion
	syn[1] = cmdSYN
	go func() {
		_, _ = b.Write(syn)
		_ = b.Close()
	}()
	if err := sess.readRecord(); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("SYN after close = %v", err)
	}

	// SYN blocked on a full accept queue, then session closes.
	a2, b2 := net.Pipe()
	sess2 := &muxSession{
		conn:     a2,
		cfg:      DefaultConfig(),
		streams:  map[uint32]*muxStream{},
		acceptCh: make(chan *muxStream),
		done:     make(chan struct{}),
	}
	go func() {
		_, _ = b2.Write(syn)
		_ = b2.Close()
	}()
	errCh := make(chan error, 1)
	go func() { errCh <- sess2.readRecord() }()
	waitUntil(t, func() bool {
		sess2.mu.Lock()
		defer sess2.mu.Unlock()
		return len(sess2.streams) == 1
	})
	close(sess2.done)
	select {
	case err := <-errCh:
		if !errors.Is(err, io.ErrClosedPipe) {
			t.Fatalf("blocked SYN accept error = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("readRecord did not return")
	}
}

func TestMuxTimerLoopBranches(t *testing.T) {
	// Very short timeout exercises the minimum check interval clamp.
	cfg := DefaultConfig()
	cfg.KeepAliveInterval = 20 * time.Millisecond
	cfg.KeepAliveTimeout = 20 * time.Millisecond
	a, b := net.Pipe()
	defer b.Close()
	sess := newMuxSession(a, cfg, true)
	select {
	case <-sess.done:
	case <-time.After(2 * time.Second):
		t.Fatal("short-timeout session did not close")
	}

	// Successful ping writes exercise the notifyBucket path.
	cfg2 := DefaultConfig()
	cfg2.KeepAliveInterval = 20 * time.Millisecond
	cfg2.KeepAliveTimeout = 300 * time.Millisecond
	a2, b2 := net.Pipe()
	c1 := newMuxSession(a2, cfg2, true)
	s1 := newMuxSession(b2, cfg2, false)
	time.Sleep(60 * time.Millisecond)
	_ = c1.Close()
	_ = s1.Close()
}

func TestStreamWhiteBoxBranches(t *testing.T) {
	cfg := DefaultConfig()

	// Read with an already-expired deadline hits the fast timeout path.
	client, server := newMuxPair(t, cfg)
	accepted := make(chan *muxStream, 1)
	go func() {
		st, err := server.AcceptStream()
		if err == nil {
			accepted <- st
		}
	}()
	st, err := client.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	sst := <-accepted
	defer sst.Close()
	defer st.Close()
	if err := st.SetReadDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Read(make([]byte, 1)); err == nil {
		t.Fatal("expected timeout")
	}
	if err := st.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}

	// waitRead: normal done close returns nil.
	doneSess := &muxSession{cfg: cfg, streams: map[uint32]*muxStream{}, done: make(chan struct{})}
	doneStream := newMuxStream(1, doneSess)
	doneStream.closeDone()
	if err := doneStream.waitRead(); err != nil {
		t.Fatalf("waitRead normal done = %v", err)
	}

	// waitRead: session done with terminal error.
	want := errors.New("term")
	errSess := &muxSession{cfg: cfg, streams: map[uint32]*muxStream{}, done: make(chan struct{})}
	errSess.termErr = want
	close(errSess.done)
	errStream := newMuxStream(2, errSess)
	if err := errStream.waitRead(); !errors.Is(err, want) {
		t.Fatalf("waitRead session err = %v", err)
	}

	// waitRead: deadline with forced close.
	dlSess := &muxSession{cfg: cfg, streams: map[uint32]*muxStream{}, done: make(chan struct{})}
	dlStream := newMuxStream(3, dlSess)
	dlStream.forcedClose.Store(true)
	dlStream.readDeadline.Set(time.Now().Add(-time.Second))
	if err := dlStream.waitRead(); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("waitRead forced deadline = %v", err)
	}
}

func TestStreamIOSessionErrorPaths(t *testing.T) {
	cfg := DefaultConfig()
	want := errors.New("transport write failure")

	// Read data then fail to send the window update.
	readSess := &muxSession{
		conn:    newScriptedRWC(want, false),
		cfg:     cfg,
		streams: map[uint32]*muxStream{},
		done:    make(chan struct{}),
	}
	readStream := newMuxStream(1, readSess)
	readSess.streams[1] = readStream
	readStream.pushBytes([]byte("abcdef"))
	n, err := readStream.Read(make([]byte, 6))
	if n != 6 || !errors.Is(err, want) {
		t.Fatalf("Read = %d, %v", n, err)
	}

	// checkWrite returns the session error.
	errSess := &muxSession{
		cfg:     cfg,
		streams: map[uint32]*muxStream{},
		done:    make(chan struct{}),
	}
	errSess.termErr = want
	errStream := newMuxStream(1, errSess)
	if _, err := errStream.Write([]byte("x")); !errors.Is(err, want) {
		t.Fatalf("Write session err = %v", err)
	}

	// Write path frame-write failure.
	writeSess := &muxSession{
		conn:    newScriptedRWC(want, false),
		cfg:     cfg,
		streams: map[uint32]*muxStream{},
		done:    make(chan struct{}),
	}
	writeStream := newMuxStream(1, writeSess)
	writeSess.streams[1] = writeStream
	writeStream.peerWindow.Store(initialPeerWindow)
	if _, err := writeStream.Write([]byte("x")); !errors.Is(err, want) {
		t.Fatalf("Write frame err = %v", err)
	}
}

type errSetReadDeadlineRWC struct {
	simpleRWC
	err error
}

func (e *errSetReadDeadlineRWC) SetReadDeadline(time.Time) error { return e.err }

func TestNetConnCoverageBranches(t *testing.T) {
	// Native read/write deadline paths delegate Read/Write directly.
	a, b := net.Pipe()
	raw := &nativeDeadlineRWC{simpleRWC: simpleRWC{ReadWriteCloser: a}}
	nc := NetConn(raw)
	go func() { _, _ = b.Write([]byte("r")) }()
	buf := make([]byte, 1)
	if _, err := io.ReadFull(nc, buf); err != nil {
		t.Fatal(err)
	}
	go func() { _, _ = io.ReadFull(b, make([]byte, 1)) }()
	if _, err := nc.Write([]byte("w")); err != nil {
		t.Fatal(err)
	}
	_ = nc.Close()
	_ = b.Close()

	// SetDeadline propagates a read deadline error from the underlying value.
	a2, b2 := net.Pipe()
	defer b2.Close()
	want := errors.New("deadline error")
	nc2 := NetConn(&errSetReadDeadlineRWC{simpleRWC: simpleRWC{ReadWriteCloser: a2}, err: want})
	if err := nc2.SetDeadline(time.Now()); !errors.Is(err, want) {
		t.Fatalf("SetDeadline error = %v", err)
	}
	_ = nc2.Close()

	// Expiring a read deadline immediately while a read is active closes the
	// transport and unblocks the read.
	a3, b3 := net.Pipe()
	defer b3.Close()
	nc3 := NetConn(&simpleRWC{ReadWriteCloser: a3})
	readDone := make(chan error, 1)
	go func() {
		_, err := nc3.Read(make([]byte, 1))
		readDone <- err
	}()
	time.Sleep(20 * time.Millisecond)
	if err := nc3.SetReadDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-readDone:
		if err == nil {
			t.Fatal("expected read error")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("read did not unblock")
	}

	// Same for a blocked write.
	a4, b4 := net.Pipe()
	defer b4.Close()
	nc4 := NetConn(&simpleRWC{ReadWriteCloser: a4})
	writeDone := make(chan error, 1)
	go func() {
		_, err := nc4.Write([]byte("blocked"))
		writeDone <- err
	}()
	time.Sleep(20 * time.Millisecond)
	if err := nc4.SetWriteDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-writeDone:
		if err == nil {
			t.Fatal("expected write error")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("write did not unblock")
	}
}

func TestRawPacketConnTruncatedPayload(t *testing.T) {
	a, b := net.Pipe()
	pc := newRawPacketConn(a)
	go func() {
		_, _ = b.Write([]byte{0, 0, 0, 4, 'x'})
		_ = b.Close()
	}()
	if _, err := pc.ReadPacket(context.Background()); err == nil {
		t.Fatal("expected truncated payload error")
	}
}

func TestTunnelOpenAfterClose(t *testing.T) {
	client, server := rawTunnelPair(t, DefaultConfig(), nil)
	_ = client.Close()
	if _, err := client.Open(); err == nil {
		t.Fatal("expected Open error after close")
	}
	_ = server.Close()
}

func TestSecureConnCloseTimeout(t *testing.T) {
	old := packetCloseTimeout
	packetCloseTimeout = 10 * time.Millisecond
	defer func() { packetCloseTimeout = old }()

	block := make(chan struct{})
	pc := &fakePacketConn{closeFn: func() error {
		<-block
		return nil
	}}
	sc := newSecureConn(pc, [32]byte{}, [32]byte{}, 8, nil, nil)
	start := time.Now()
	if err := sc.Close(); err != nil {
		t.Fatalf("Close error = %v", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("Close waited too long: %v", elapsed)
	}
	close(block)
}

func TestWSPacketConnNormalClose(t *testing.T) {
	cws, sws := makeWSPair(t)
	pc := newWSPacketConn(cws)
	go func() {
		_ = sws.Close(websocket.StatusNormalClosure, "")
	}()
	_, err := pc.ReadPacket(context.Background())
	if !errors.Is(err, io.EOF) {
		t.Fatalf("normal close error = %v, want io.EOF", err)
	}
}

func TestNewTLSDialContextAddressFallback(t *testing.T) {
	sock := t.TempDir() + "/tls.sock"
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Skipf("unix listener unavailable: %v", err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			buf := make([]byte, 16)
			_, _ = c.Read(buf)
			_ = c.Close()
		}
	}()
	fn := newTLSDialContext(&dialConfig{}, profiles.DefaultClientProfile)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if conn, err := fn(ctx, "unix", sock); err == nil {
		_ = conn.Close()
		t.Fatal("expected TLS handshake failure on plain unix socket")
	}
}
