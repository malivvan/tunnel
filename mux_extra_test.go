package tunnel

import (
	"encoding/binary"
	"errors"
	"io"
	"math"
	"net"
	"os"
	"sync"
	"testing"
	"time"
)

type plainRWC struct{}

func (*plainRWC) Read([]byte) (int, error)    { return 0, io.EOF }
func (*plainRWC) Write(p []byte) (int, error) { return len(p), nil }
func (*plainRWC) Close() error                { return nil }

type scriptedRWC struct {
	writeErr  error
	short     bool
	closed    chan struct{}
	closeOnce sync.Once
}

func newScriptedRWC(writeErr error, short bool) *scriptedRWC {
	return &scriptedRWC{writeErr: writeErr, short: short, closed: make(chan struct{})}
}

func (c *scriptedRWC) Read([]byte) (int, error) {
	<-c.closed
	return 0, io.EOF
}

func (c *scriptedRWC) Write(p []byte) (int, error) {
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	if c.short && len(p) > 0 {
		return len(p) - 1, nil
	}
	return len(p), nil
}

func (c *scriptedRWC) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return nil
}

func TestTimeoutError(t *testing.T) {
	if errTimeout.Error() == "" {
		t.Fatal("empty timeout error")
	}
	if !errTimeout.Timeout() || !errTimeout.Temporary() { //nolint:staticcheck // verify legacy net.Error behavior
		t.Fatal("timeout flags not set")
	}
	if !errors.Is(errTimeout, os.ErrDeadlineExceeded) {
		t.Fatal("timeout error should unwrap to os.ErrDeadlineExceeded")
	}
}

func TestStreamIDAndAddressFallback(t *testing.T) {
	sess := &muxSession{conn: &plainRWC{}, cfg: DefaultConfig()}
	st := newMuxStream(7, sess)
	if st.ID() != 7 {
		t.Fatalf("ID = %d", st.ID())
	}
	if st.LocalAddr() == nil || st.RemoteAddr() == nil {
		t.Fatal("expected fallback addresses")
	}
	if st.LocalAddr().Network() == "" || st.RemoteAddr().String() == "" {
		t.Fatal("expected non-empty address strings")
	}
}

func TestAllocStreamIDOverflow(t *testing.T) {
	s := &muxSession{nextID: math.MaxUint32}
	if _, err := s.allocStreamID(); !errors.Is(err, errMuxGoAway) {
		t.Fatalf("overflow error = %v", err)
	}
	s = &muxSession{nextID: 1}
	id, err := s.allocStreamID()
	if err != nil || id != 3 {
		t.Fatalf("alloc = %d, %v", id, err)
	}
}

func TestWriteFrameErrors(t *testing.T) {
	client, _ := newMuxPair(t, DefaultConfig())
	if err := client.writeFrame(cmdPSH, 1, make([]byte, 65536)); !errors.Is(err, errMuxProtocol) {
		t.Fatalf("large frame error = %v", err)
	}

	want := errors.New("write boom")
	s := newMuxSession(newScriptedRWC(want, false), DefaultConfig(), true)
	if err := s.writeFrame(cmdNOP, 0, nil); !errors.Is(err, want) {
		t.Fatalf("write error = %v", err)
	}
	if !s.isClosed() {
		t.Fatal("write failure should close session")
	}

	s2 := newMuxSession(newScriptedRWC(nil, true), DefaultConfig(), true)
	if err := s2.writeFrame(cmdNOP, 0, nil); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("short write error = %v", err)
	}

	// Writing after shutdown fails with the closed-session error.
	_ = client.Close()
	if err := client.writeFrame(cmdNOP, 0, nil); err == nil {
		t.Fatal("expected closed session error")
	}
}

func TestOpenStreamWriteError(t *testing.T) {
	want := errors.New("write fail")
	s := newMuxSession(newScriptedRWC(want, false), DefaultConfig(), true)
	if _, err := s.OpenStream(); !errors.Is(err, want) {
		t.Fatalf("OpenStream error = %v", err)
	}
}

func TestOpenAcceptAfterClose(t *testing.T) {
	client, server := newMuxPair(t, testMuxConfig())
	_ = server.Close()
	if _, err := server.OpenStream(); err == nil {
		t.Fatal("expected OpenStream error")
	}
	if _, err := server.AcceptStream(); err == nil {
		t.Fatal("expected AcceptStream error")
	}
	// The peer detects the closed connection too.
	select {
	case <-client.done:
	case <-time.After(2 * time.Second):
		t.Fatal("peer did not close")
	}
	if _, err := client.OpenStream(); err == nil {
		t.Fatal("expected peer OpenStream error")
	}
}

func TestSessionErrFallback(t *testing.T) {
	s := &muxSession{done: make(chan struct{})}
	close(s.done)
	if err := s.err(); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("err = %v", err)
	}
	want := errors.New("boom")
	s.termErr = want
	if err := s.err(); !errors.Is(err, want) {
		t.Fatalf("err = %v", err)
	}
}

func TestReturnTokensBranches(t *testing.T) {
	s := &muxSession{bucketNotify: make(chan struct{}, 1)}
	s.bucket.Store(-10)
	s.returnTokens(0)
	s.returnTokens(-1)
	s.returnTokens(5)
	if s.bucket.Load() != -5 {
		t.Fatalf("bucket = %d", s.bucket.Load())
	}
	select {
	case <-s.bucketNotify:
		t.Fatal("should not notify while bucket <= 0")
	default:
	}
	s.returnTokens(10)
	if s.bucket.Load() != 5 {
		t.Fatalf("bucket = %d", s.bucket.Load())
	}
	select {
	case <-s.bucketNotify:
	default:
		t.Fatal("expected bucket notification")
	}
	s.streamClosed(12345)
}

func TestPushBytesAfterCloseAndDuplicateFin(t *testing.T) {
	client, server := newMuxPair(t, testMuxConfig())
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
	st.fin()
	st.fin() // duplicate FIN must be ignored
	sst.fin()
	sst.fin()
	_ = st.Close()
	if n := st.pushBytes([]byte("late")); n != 0 {
		t.Fatalf("pushBytes after close = %d", n)
	}
	_ = sst.Close()
	_ = server.Close()
	// pushBytes on a forced-closed stream is also discarded.
	if n := sst.pushBytes([]byte("forced")); n != 0 {
		t.Fatalf("pushBytes after session close = %d", n)
	}
}

func TestMalformedFrames(t *testing.T) {
	frame := func(ver, cmd byte, length uint16, sid uint32, payload ...byte) []byte {
		b := make([]byte, headerSize+len(payload))
		b[0] = ver
		b[1] = cmd
		binary.LittleEndian.PutUint16(b[2:4], length)
		binary.LittleEndian.PutUint32(b[4:8], sid)
		copy(b[headerSize:], payload)
		return b
	}
	udpPayload := func(consumed, window uint32) []byte {
		p := make([]byte, 8)
		binary.LittleEndian.PutUint32(p[0:4], consumed)
		binary.LittleEndian.PutUint32(p[4:8], window)
		return p
	}
	updOverflow := make([]byte, 8)
	binary.LittleEndian.PutUint32(updOverflow[4:8], math.MaxInt32+1)
	upd := frame(muxVersion, cmdUPD, szCmdUPD, 1, updOverflow...)

	cases := []struct {
		name      string
		frame     []byte
		setup     func(*muxSession)
		wantProto bool
	}{
		{"bad version", frame(3, cmdNOP, 0, 0), nil, true},
		{"nop with payload", frame(muxVersion, cmdNOP, 1, 0), nil, true},
		{"syn with payload", frame(muxVersion, cmdSYN, 1, 1), nil, true},
		{"fin with payload", frame(muxVersion, cmdFIN, 1, 1), nil, true},
		{"upd wrong length", frame(muxVersion, cmdUPD, 4, 1), nil, true},
		{"unknown command", frame(muxVersion, 99, 0, 0), nil, true},
		{"upd window overflow", upd, func(s *muxSession) {
			s.mu.Lock()
			s.streams[1] = newMuxStream(1, s)
			s.mu.Unlock()
		}, true},
		{"psh zero length", frame(muxVersion, cmdPSH, 0, 1), nil, false},
		{"psh unknown stream", frame(muxVersion, cmdPSH, 1, 99, 'x'), nil, false},
		{"fin unknown stream", frame(muxVersion, cmdFIN, 0, 99), nil, false},
		{"upd unknown stream", frame(muxVersion, cmdUPD, szCmdUPD, 99, udpPayload(0, 1024)...), nil, false},
		{"valid nop", frame(muxVersion, cmdNOP, 0, 0), nil, false},
		{"psh truncated payload", frame(muxVersion, cmdPSH, 5, 1), nil, false},
		{"upd truncated payload", frame(muxVersion, cmdUPD, szCmdUPD, 1), nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, b := net.Pipe()
			sess := newMuxSession(a, DefaultConfig(), true)
			if tc.setup != nil {
				tc.setup(sess)
			}
			go func() {
				_, _ = b.Write(tc.frame)
				_ = b.Close()
			}()
			select {
			case <-sess.done:
			case <-time.After(2 * time.Second):
				t.Fatal("session did not terminate")
			}
			err := sess.err()
			if tc.wantProto && !errors.Is(err, errMuxProtocol) {
				t.Fatalf("error = %v, want protocol error", err)
			}
			if !tc.wantProto && errors.Is(err, errMuxProtocol) {
				t.Fatalf("unexpected protocol error: %v", err)
			}
			_ = sess.Close()
		})
	}
}

func TestDuplicateSYNIgnored(t *testing.T) {
	a, b := net.Pipe()
	sess := newMuxSession(a, DefaultConfig(), true)
	go func() {
		frame := make([]byte, headerSize)
		frame[0] = muxVersion
		frame[1] = cmdSYN
		binary.LittleEndian.PutUint32(frame[4:8], 7)
		_, _ = b.Write(frame)
		_, _ = b.Write(frame) // duplicate
		_ = b.Close()
	}()
	select {
	case <-sess.acceptCh:
	case <-time.After(2 * time.Second):
		t.Fatal("missing accepted stream")
	}
	time.Sleep(10 * time.Millisecond)
	if len(sess.acceptCh) != 0 {
		t.Fatalf("duplicate SYN enqueued %d streams", len(sess.acceptCh))
	}
	_ = sess.Close()
}

func TestStreamHalfCloseWithBufferedData(t *testing.T) {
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
	sst := <-accepted
	if _, err := cst.Write([]byte("buffered")); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, func() bool {
		sst.mu.Lock()
		defer sst.mu.Unlock()
		return sst.recvBuf.Len() == len("buffered")
	})
	if err := cst.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if err := sst.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	// Both write sides are closed, but unread data must keep the stream open.
	waitUntil(t, func() bool {
		sst.mu.Lock()
		defer sst.mu.Unlock()
		return sst.readClosed && sst.writeClosed
	})
	select {
	case <-sst.done:
		t.Fatal("stream closed before buffered data was consumed")
	default:
	}
	data, err := io.ReadAll(sst)
	if err != nil && !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal(err)
	}
	if string(data) != "buffered" {
		t.Fatalf("got %q", data)
	}
	if err := sst.CloseWrite(); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("second CloseWrite = %v", err)
	}
	_ = cst.Close()
}

func TestStreamDeadlinesAndWriteErrors(t *testing.T) {
	client, server := newMuxPair(t, testMuxConfig())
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
	defer func() { _ = sst.Close() }()
	defer func() { _ = st.Close() }()

	// Peer-consumed > written triggers ErrConsumed.
	st.peerConsumed.Store(1)
	if _, err := st.Write([]byte("x")); !errors.Is(err, errMuxConsumed) {
		t.Fatalf("expected consumed error, got %v", err)
	}
	st.peerConsumed.Store(0)

	// Blocked write hits the write deadline.
	st.peerWindow.Store(0)
	if err := st.SetWriteDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Write([]byte("blocked")); err == nil {
		t.Fatal("expected write timeout")
	} else {
		var ne net.Error
		if !errors.As(err, &ne) || !ne.Timeout() {
			t.Fatalf("expected timeout, got %v", err)
		}
	}
	if err := st.SetDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	st.peerWindow.Store(initialPeerWindow)
	if _, err := st.Write([]byte("ok")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2)
	if _, err := io.ReadFull(sst, buf); err != nil {
		t.Fatal(err)
	}

	// A CloseWrite wakes a blocked writer and makes further writes fail.
	st.peerWindow.Store(0)
	writeDone := make(chan error, 1)
	go func() {
		_, err := st.Write([]byte("waiting"))
		writeDone <- err
	}()
	time.Sleep(20 * time.Millisecond)
	if err := st.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-writeDone:
		if err == nil {
			t.Fatal("expected write error after CloseWrite")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("CloseWrite did not unblock Write")
	}
	if _, err := st.Write([]byte("after")); err == nil {
		t.Fatal("expected write error after CloseWrite")
	}

	// Closed stream errors.
	_ = st.Close()
	if _, err := st.Write([]byte("closed")); err == nil {
		t.Fatal("expected write error after Close")
	}
	if _, err := st.Read(make([]byte, 1)); err == nil {
		t.Fatal("expected read error after Close")
	}
}

func TestStreamReadDeadlineAndEmptyBuffers(t *testing.T) {
	client, server := newMuxPair(t, testMuxConfig())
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
	defer func() { _ = sst.Close() }()
	defer func() { _ = st.Close() }()

	if n, err := st.Read(nil); n != 0 || err != nil {
		t.Fatalf("Read(nil) = %d, %v", n, err)
	}
	if n, err := st.Write(nil); n != 0 || err != nil {
		t.Fatalf("Write(nil) = %d, %v", n, err)
	}
	if err := st.SetReadDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Read(make([]byte, 1)); err == nil {
		t.Fatal("expected read timeout")
	}
	if err := st.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
}

func TestRecvLoopBucketWait(t *testing.T) {
	a, b := net.Pipe()
	cfg := DefaultConfig()
	cfg.MaxReceiveBuffer = 16
	cfg.MaxStreamBuffer = 16
	cfg.MaxFrameSize = 16
	client := newMuxSession(a, cfg, true)
	server := newMuxSession(b, cfg, false)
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
		t.Fatal(err)
	}
	sst := <-accepted

	payload := []byte("0123456789abcdef")
	if _, err := cst.Write(payload); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, func() bool { return server.bucket.Load() <= 0 })
	// Reading frees receive capacity and wakes the blocked receive loop.
	buf := make([]byte, len(payload))
	if _, err := io.ReadFull(sst, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != string(payload) {
		t.Fatalf("got %q", buf)
	}
	// Fill the bucket again and close while the receive loop is blocked.
	if _, err := cst.Write(payload); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, func() bool { return server.bucket.Load() <= 0 })
	_ = server.Close()
	select {
	case <-server.done:
	case <-time.After(2 * time.Second):
		t.Fatal("server did not close")
	}
}

func waitUntil(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met in time")
		}
		time.Sleep(time.Millisecond)
	}
}
