package tunnel

import (
	"sync"
	"time"
)

// deadlineTimer is a lightweight, resettable deadline used by multiplexed
// streams for net.Conn read/write deadlines.
type deadlineTimer struct {
	mu    sync.Mutex
	t     time.Time
	timer *time.Timer
	done  chan struct{}
}

func newDeadlineTimer() *deadlineTimer {
	return &deadlineTimer{done: make(chan struct{})}
}

// Set changes the deadline. A zero time disables it.
func (d *deadlineTimer) Set(t time.Time) {
	d.mu.Lock()
	if d.timer != nil {
		d.timer.Stop()
		d.timer = nil
	}
	d.t = t
	ch := make(chan struct{})
	d.done = ch
	if !t.IsZero() {
		if !t.After(time.Now()) {
			close(ch)
		} else {
			d.timer = time.AfterFunc(time.Until(t), func() {
				close(ch)
			})
		}
	}
	d.mu.Unlock()
}

// Err reports whether the deadline has expired.
func (d *deadlineTimer) Err() error {
	d.mu.Lock()
	expired := !d.t.IsZero() && !time.Now().Before(d.t)
	d.mu.Unlock()
	if expired {
		return errTimeout
	}
	return nil
}

// Done returns a channel closed when the current deadline expires.
func (d *deadlineTimer) Done() <-chan struct{} {
	d.mu.Lock()
	ch := d.done
	d.mu.Unlock()
	return ch
}
