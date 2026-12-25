package svc

import (
	"context"
	"syscall"
	"time"
)

// Work for a visitor who has hung up is work for nobody. A service that computes does not read, so it would not notice:
// follow does.

const (
	lookEach = 300 * time.Millisecond
	settleIn = 250 * time.Millisecond // the longest that work waits for the log
)

// follow is a budget.WithBegin: it waits until what the visitor sent is in the log, and gives a context that ends
// within a second of the visitor leaving. One who only says that nothing more will come looks the same, as he does to
// nginx, and has that second for his answer.
func (c *Conn) follow(ctx context.Context) (context.Context, func()) {
	c.Sess.Settle()
	raw, err := syscall.RawConn(nil), error(syscall.EINVAL)
	if c.raw != nil {
		raw, err = c.raw.SyscallConn()
	}
	if err != nil {
		return ctx, nil // a connection in memory, whose context ends with the command at the other end
	}
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	c.Sess.Go(func() {
		defer close(done)
		t := time.NewTicker(lookEach)
		defer t.Stop()
		for gone := 0; gone < 2; {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			if hungUp(raw) {
				gone++
			}
		}
		cancel()
	})
	return ctx, func() { cancel(); <-done }
}

// Settle returns when what the session has logged is where it survives the process: call it before work that could be
// the end of it. A session that floods the log does not wait.
func (s *Session) Settle() { s.bus.Settle(settleIn) }
