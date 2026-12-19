package tunnel

import (
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"
)

// simpleRWC exposes only io.ReadWriteCloser (no deadlines and no addresses).
type simpleRWC struct {
	io.ReadWriteCloser
}

func TestNetConnDynamicAdapter(t *testing.T) {
	a, b := net.Pipe()
	defer func() { _ = b.Close() }()
	nc := NetConn(&simpleRWC{ReadWriteCloser: a})
	if nc == nil {
		t.Fatal("nil conn")
	}
	if nc.LocalAddr() == nil {
		t.Fatal("expected fallback local address")
	}
	if nc.RemoteAddr() == nil {
		t.Fatal("expected fallback remote address")
	}
	if nc.LocalAddr().Network() == "" || nc.RemoteAddr().String() == "" {
		t.Fatal("expected non-empty fallback address fields")
	}

	// Expired deadline fails without blocking and can be cleared.
	if err := nc.SetReadDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := nc.Read(make([]byte, 1)); err == nil {
		t.Fatal("expected timeout")
	} else {
		var ne net.Error
		if !errors.As(err, &ne) || !ne.Timeout() {
			t.Fatalf("expected net.Error timeout, got %v", err)
		}
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("expected os.ErrDeadlineExceeded, got %v", err)
		}
	}
	if err := nc.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	go func() { _, _ = b.Write([]byte("ok")) }()
	buf := make([]byte, 2)
	if _, err := io.ReadFull(nc, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "ok" {
		t.Fatalf("got %q", buf)
	}
	_ = nc.Close()
}

func TestNetConnEmulatedReadDeadlineUnblocks(t *testing.T) {
	a, b := net.Pipe()
	defer func() { _ = b.Close() }()
	nc := NetConn(&simpleRWC{ReadWriteCloser: a})
	_ = nc.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
	start := time.Now()
	_, err := nc.Read(make([]byte, 1))
	if err == nil {
		t.Fatal("expected timeout")
	}
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("expected timeout, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("read deadline took too long: %v", elapsed)
	}
	_ = nc.Close()
}

func TestNetConnEmulatedWriteDeadlineUnblocks(t *testing.T) {
	a, b := net.Pipe()
	defer func() { _ = b.Close() }()
	nc := NetConn(&simpleRWC{ReadWriteCloser: a})
	_ = nc.SetWriteDeadline(time.Now().Add(30 * time.Millisecond))
	_, err := nc.Write([]byte("blocked"))
	if err == nil {
		t.Fatal("expected timeout")
	}
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("expected timeout, got %v", err)
	}
	_ = nc.Close()
}

func TestNetConnCloseUnblocksRead(t *testing.T) {
	a, b := net.Pipe()
	defer func() { _ = b.Close() }()
	nc := NetConn(&simpleRWC{ReadWriteCloser: a})
	done := make(chan error, 1)
	go func() {
		_, err := nc.Read(make([]byte, 1))
		done <- err
	}()
	time.Sleep(20 * time.Millisecond)
	if err := nc.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected read error after close")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("close did not unblock Read")
	}
}

type nativeDeadlineRWC struct {
	simpleRWC
	readDeadlineSet  bool
	writeDeadlineSet bool
}

func (c *nativeDeadlineRWC) SetReadDeadline(time.Time) error {
	c.readDeadlineSet = true
	return nil
}

func (c *nativeDeadlineRWC) SetWriteDeadline(time.Time) error {
	c.writeDeadlineSet = true
	return nil
}

func TestNetConnDelegatesAvailableMethods(t *testing.T) {
	a, b := net.Pipe()
	defer func() { _ = b.Close() }()
	raw := &nativeDeadlineRWC{simpleRWC: simpleRWC{ReadWriteCloser: a}}
	nc := NetConn(raw)
	if err := nc.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := nc.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if !raw.readDeadlineSet || !raw.writeDeadlineSet {
		t.Fatal("expected deadline methods to be delegated")
	}
	_ = nc.Close()
}

func TestNetConnNativePassthrough(t *testing.T) {
	a, b := net.Pipe()
	defer func() { _ = b.Close() }()
	if got := NetConn(a); got != a {
		t.Fatal("NetConn should return an existing net.Conn unchanged")
	}
	if NetConn(nil) != nil {
		t.Fatal("NetConn(nil) should be nil")
	}
	_ = a.Close()
}

type testAddr string

func (a testAddr) Network() string { return "test" }
func (a testAddr) String() string  { return string(a) }

type addrRWC struct {
	simpleRWC
	local  net.Addr
	remote net.Addr
}

func (a *addrRWC) LocalAddr() net.Addr  { return a.local }
func (a *addrRWC) RemoteAddr() net.Addr { return a.remote }

type setDeadlineRWC struct {
	simpleRWC
	called bool
}

func (d *setDeadlineRWC) SetDeadline(time.Time) error {
	d.called = true
	return nil
}

func TestNetConnAddressDelegationAndFallback(t *testing.T) {
	a, b := net.Pipe()
	defer func() { _ = a.Close() }()
	defer func() { _ = b.Close() }()

	raw := &addrRWC{simpleRWC: simpleRWC{ReadWriteCloser: a}, local: testAddr("l"), remote: testAddr("r")}
	nc := NetConn(raw)
	if nc.LocalAddr().String() != "l" || nc.RemoteAddr().String() != "r" {
		t.Fatalf("addresses = %v %v", nc.LocalAddr(), nc.RemoteAddr())
	}

	rawNil := &addrRWC{simpleRWC: simpleRWC{ReadWriteCloser: b}}
	ncNil := NetConn(rawNil)
	if ncNil.LocalAddr() == nil || ncNil.RemoteAddr() == nil {
		t.Fatal("nil underlying addresses must fall back")
	}
	if ncNil.LocalAddr().Network() != "rwc" || ncNil.RemoteAddr().String() == "" {
		t.Fatalf("fallback addresses = %v %v", ncNil.LocalAddr(), ncNil.RemoteAddr())
	}
}

func TestNetConnSetDeadlineDelegation(t *testing.T) {
	a, b := net.Pipe()
	defer func() { _ = b.Close() }()
	raw := &setDeadlineRWC{simpleRWC: simpleRWC{ReadWriteCloser: a}}
	nc := NetConn(raw)
	if err := nc.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if !raw.called {
		t.Fatal("SetDeadline was not delegated")
	}
	_ = nc.Close()
}

func TestNetConnWriteDeadlineImmediateAndSuccess(t *testing.T) {
	a, b := net.Pipe()
	defer func() { _ = b.Close() }()
	nc := NetConn(&simpleRWC{ReadWriteCloser: a})

	if err := nc.SetWriteDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := nc.Write([]byte("x")); err == nil {
		t.Fatal("expected immediate write timeout")
	}
	if err := nc.SetWriteDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	readDone := make(chan error, 1)
	go func() {
		buf := make([]byte, 1)
		_, err := io.ReadFull(b, buf)
		readDone <- err
	}()
	if _, err := nc.Write([]byte("y")); err != nil {
		t.Fatal(err)
	}
	if err := <-readDone; err != nil {
		t.Fatal(err)
	}
	_ = nc.Close()
}
