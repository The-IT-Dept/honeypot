package py

import (
	"runtime"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/cmds/core/unix"
)

// Real Python counts references, so a file or a socket that a program lets go of is closed at once. Here the garbage
// collector finds it, and is asked to look when descriptors or threads run short: a scan that never closes a socket
// must not end at the thousandth.

const (
	manyFiles   = 200 // open ones before the first look
	manyThreads = 512
)

// loose closes fd once nobody has v, which it belongs to, any more. That is not done where the collector calls: all
// programs share that place, and nobody there recovers.
func loose[T any](os *unix.Proc, v *T, fd int) runtime.Cleanup {
	s := os.Sh.Sess // now, as the next cell of a notebook has another
	return runtime.AddCleanup(v, func(fd int) { s.Go(func() { _ = os.Close(fd) }) }, fd)
}

var sweeps struct {
	sync.Mutex
	last time.Time
}

// collect closes what is loose. The whole machine shares one collector, so it is not asked more than ten times a second,
// whoever asks.
func (t *Thread) collect() {
	t.sync()
	t.away(func() {
		sweeps.Lock()
		defer sweeps.Unlock()
		if d := time.Until(sweeps.last.Add(100 * time.Millisecond)); d > 0 && !t.in.os.Sleep(d) {
			return
		}
		done := make(chan struct{})
		func() { runtime.AddCleanup(new([64]byte), func(c chan struct{}) { close(c) }, done) }()
		runtime.GC()
		select {
		case <-done:
			time.Sleep(time.Millisecond) // the others are done beside it
		case <-time.After(100 * time.Millisecond):
		}
		sweeps.last = time.Now()
	})
}

// idle looks when a program sleeps after it opened some, for it may be about to see what became of them. It gives the time
// that took.
func (t *Thread) idle(s float64) time.Duration {
	n := len(t.in.os.Fds())
	if s < 0.05 || n < max(t.in.idleAt, 12) {
		return 0
	}
	at := time.Now()
	t.collect()
	t.in.idleAt = len(t.in.os.Fds()) + 8
	return time.Since(at)
}

// spare makes place for one more descriptor.
func (t *Thread) spare() {
	if n := len(t.in.os.Fds()); n >= max(t.in.sweepAt, manyFiles) {
		t.collect()
		t.in.sweepAt = 2 * len(t.in.os.Fds())
	}
}
