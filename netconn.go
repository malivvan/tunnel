package tunnel

import (
	"io"
	"net"
	"sync"
	"time"
)

// NetConn adapts anything from a plain io.ReadWriteCloser to a net.Conn.
//
// If rwc already implements net.Conn it is returned unchanged. Otherwise the
// returned wrapper implements the missing net.Conn functionality dynamically:
//
//   - LocalAddr and RemoteAddr delegate to the underlying value when it
//     provides them and fall back to a non-nil tunnelAddr otherwise;
//   - SetDeadline, SetReadDeadline and SetWriteDeadline delegate to the
//     underlying value when it implements the corresponding method;
//   - when deadlines are not supported by the underlying value they are
//     emulated. Expiring a deadline while a Read or Write is blocked closes
//     the underlying connection to interrupt it (the same trade-off as
//     net.Conn adapters over non-cancellable transports) and the blocked call
//     reports a timeout via os.ErrDeadlineExceeded.
func NetConn(rwc io.ReadWriteCloser) net.Conn {
	if rwc == nil {
		return nil
	}
	if conn, ok := rwc.(net.Conn); ok {
		return conn
	}
	w := &rwcConn{rwc: rwc}
	_, w.hasSetDeadline = rwc.(interface{ SetDeadline(time.Time) error })
	_, w.hasSetReadDeadline = rwc.(interface{ SetReadDeadline(time.Time) error })
	_, w.hasSetWriteDeadline = rwc.(interface{ SetWriteDeadline(time.Time) error })
	return w
}

type rwcConn struct {
	rwc io.ReadWriteCloser

	hasSetDeadline      bool
	hasSetReadDeadline  bool
	hasSetWriteDeadline bool

	mu            sync.Mutex
	readDeadline  time.Time
	writeDeadline time.Time
	readTimer     *time.Timer
	writeTimer    *time.Timer
	readActive    bool
	writeActive   bool

	closeOnce sync.Once
	closeErr  error
}

var _ net.Conn = (*rwcConn)(nil)

func (c *rwcConn) Read(p []byte) (int, error) {
	if c.hasSetReadDeadline {
		return c.rwc.Read(p)
	}
	c.mu.Lock()
	if deadlineExpired(c.readDeadline) {
		c.mu.Unlock()
		return 0, errTimeout
	}
	c.readActive = true
	c.mu.Unlock()

	n, err := c.rwc.Read(p)

	c.mu.Lock()
	c.readActive = false
	expired := deadlineExpired(c.readDeadline)
	c.mu.Unlock()
	if err != nil && expired {
		return n, errTimeout
	}
	return n, err
}

func (c *rwcConn) Write(p []byte) (int, error) {
	if c.hasSetWriteDeadline {
		return c.rwc.Write(p)
	}
	c.mu.Lock()
	if deadlineExpired(c.writeDeadline) {
		c.mu.Unlock()
		return 0, errTimeout
	}
	c.writeActive = true
	c.mu.Unlock()

	n, err := c.rwc.Write(p)

	c.mu.Lock()
	c.writeActive = false
	expired := deadlineExpired(c.writeDeadline)
	c.mu.Unlock()
	if err != nil && expired {
		return n, errTimeout
	}
	return n, err
}

func (c *rwcConn) Close() error {
	c.closeOnce.Do(func() {
		c.mu.Lock()
		if c.readTimer != nil {
			c.readTimer.Stop()
			c.readTimer = nil
		}
		if c.writeTimer != nil {
			c.writeTimer.Stop()
			c.writeTimer = nil
		}
		c.mu.Unlock()
		c.closeErr = c.rwc.Close()
	})
	return c.closeErr
}

func (c *rwcConn) LocalAddr() net.Addr {
	if a, ok := c.rwc.(interface{ LocalAddr() net.Addr }); ok {
		if addr := a.LocalAddr(); addr != nil {
			return addr
		}
	}
	return tunnelAddr{network: "rwc", address: "rwc-local"}
}

func (c *rwcConn) RemoteAddr() net.Addr {
	if a, ok := c.rwc.(interface{ RemoteAddr() net.Addr }); ok {
		if addr := a.RemoteAddr(); addr != nil {
			return addr
		}
	}
	return tunnelAddr{network: "rwc", address: "rwc-remote"}
}

func (c *rwcConn) SetDeadline(t time.Time) error {
	if c.hasSetDeadline {
		return c.rwc.(interface{ SetDeadline(time.Time) error }).SetDeadline(t)
	}
	if err := c.SetReadDeadline(t); err != nil {
		return err
	}
	return c.SetWriteDeadline(t)
}

func (c *rwcConn) SetReadDeadline(t time.Time) error {
	if c.hasSetReadDeadline {
		return c.rwc.(interface{ SetReadDeadline(time.Time) error }).SetReadDeadline(t)
	}
	c.mu.Lock()
	if c.readTimer != nil {
		c.readTimer.Stop()
		c.readTimer = nil
	}
	c.readDeadline = t
	var timer *time.Timer
	var active bool
	if !t.IsZero() {
		d := time.Until(t)
		if d <= 0 {
			active = c.readActive
		} else {
			timer = time.AfterFunc(d, func() {
				c.mu.Lock()
				still := c.readDeadline.Equal(t)
				activeNow := c.readActive
				c.mu.Unlock()
				if still && activeNow {
					_ = c.Close()
				}
			})
			c.readTimer = timer
		}
	}
	c.mu.Unlock()
	if active {
		_ = c.Close()
	}
	return nil
}

func (c *rwcConn) SetWriteDeadline(t time.Time) error {
	if c.hasSetWriteDeadline {
		return c.rwc.(interface{ SetWriteDeadline(time.Time) error }).SetWriteDeadline(t)
	}
	c.mu.Lock()
	if c.writeTimer != nil {
		c.writeTimer.Stop()
		c.writeTimer = nil
	}
	c.writeDeadline = t
	var timer *time.Timer
	var active bool
	if !t.IsZero() {
		d := time.Until(t)
		if d <= 0 {
			active = c.writeActive
		} else {
			timer = time.AfterFunc(d, func() {
				c.mu.Lock()
				still := c.writeDeadline.Equal(t)
				activeNow := c.writeActive
				c.mu.Unlock()
				if still && activeNow {
					_ = c.Close()
				}
			})
			c.writeTimer = timer
		}
	}
	c.mu.Unlock()
	if active {
		_ = c.Close()
	}
	return nil
}

func deadlineExpired(t time.Time) bool {
	return !t.IsZero() && !time.Now().Before(t)
}

func nonNilAddr(addr net.Addr, fallback string) net.Addr {
	if addr != nil {
		return addr
	}
	return tunnelAddr{network: "tunnel", address: fallback}
}
