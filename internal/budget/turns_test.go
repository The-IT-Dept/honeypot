package budget

import (
	"context"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/testkit/raced"
)

func host(i int) netip.Addr { return netip.AddrFrom4([4]byte{192, 0, 2, byte(i)}) }

// TestWhoeverComesNewIsNext has many sources with many programs that never end by themselves.
func TestWhoeverComesNewIsNext(t *testing.T) {
	q := NewTurns(3, 2)
	ctx, stop := context.WithCancel(t.Context())
	var wg sync.WaitGroup
	var now, most, turns atomic.Int64
	for i := range 40 {
		r := q.Runner(host(i % 10))
		ctx := WithRest(ctx, func() {
			if r.Due() {
				r.Leave()
				r.Enter(ctx)
			}
		}, nil)
		wg.Go(func() {
			r.Enter(ctx)
			defer r.Leave()
			for {
				n := now.Add(1)
				for m := most.Load(); n > m && !most.CompareAndSwap(m, n); m = most.Load() {
				}
				time.Sleep(5 * time.Millisecond)
				now.Add(-1)
				turns.Add(1)
				if Rest(ctx) != nil {
					return
				}
			}
		})
	}
	time.Sleep(300 * time.Millisecond)
	for range 3 {
		start := time.Now()
		r := q.Runner(host(99))
		r.Enter(ctx)
		if d := time.Since(start); d > raced.Limit(200*time.Millisecond) {
			t.Errorf("a new source waited %v", d)
		}
		r.Leave()
	}
	time.Sleep(500 * time.Millisecond)
	if n := most.Load(); n > 3 {
		t.Errorf("%d ran at once", n)
	}
	stop()
	wg.Wait()
	if q.running != 0 || q.waiting.Load() != 0 || len(q.at) != 0 {
		t.Errorf("%d are running and %d wait after the end", q.running, q.waiting.Load())
	}
	for k, s := range q.from {
		if s.running != 0 || len(s.line) != 0 {
			t.Errorf("%s: %d, %d", k, s.running, len(s.line))
		}
	}
}

func TestAProgramThatBlocksLosesItsPlace(t *testing.T) {
	q := NewTurns(2, 2)
	a := q.Runner(host(1))
	a.Enter(t.Context())
	a.Enter(t.Context())
	b := q.Runner(host(2))
	start := time.Now()
	b.Enter(t.Context()) // a never rests
	if d := time.Since(start); d < absent || d > 2*absent {
		t.Errorf("waited %v", d)
	}
	a.Leave()
	a.Leave()
	a.Enter(t.Context())
	if q.running != 2 || a.n != 1 || a.lost != 0 {
		t.Errorf("%d running, a has %d", q.running, a.n)
	}
	a.Leave()
	b.Leave()
	if q.running != 0 {
		t.Errorf("%d are left", q.running)
	}
}

// One whose events are held up slept with its place, and everybody else waited with it.
func TestWhoIsKeptWaitingHasNoPlace(t *testing.T) {
	q := NewTurns(1, 1)
	a, b := q.Runner(host(1)), q.Runner(host(2))
	q.Aside(host(1)) // nothing to give up
	a.Enter(t.Context())
	q.Aside(host(2))
	if q.running != 1 {
		t.Fatal("somebody else's place is gone")
	}
	q.Aside(host(1))
	ctx, stop := context.WithTimeout(t.Context(), absent/8)
	defer stop()
	if b.Enter(ctx); ctx.Err() != nil {
		t.Error("the one who sleeps kept his place")
	}
	a.Leave()
	if q.running != 1 {
		t.Errorf("%d are running", q.running)
	}
	b.Leave()
	if q.running != 0 || len(q.at) != 0 {
		t.Errorf("%d are left", q.running)
	}
}

// Whoever has used least keeps its place, though its slice is over: it had to stand in line after each step, with all
// those before it who had come meanwhile.
func TestOnlyWhoHasUsedLessComesBefore(t *testing.T) {
	q := NewTurns(1, 1)
	a, b, again := q.Runner(host(1)), q.Runner(host(2)), q.Runner(host(1))
	q.share(b.from).used = time.Second
	a.Enter(t.Context())
	defer a.Leave()
	wait := func(r *Runner) (stop func()) {
		ctx, cancel := context.WithCancel(t.Context())
		was, done := q.waiting.Load(), make(chan struct{})
		go func() {
			defer close(done)
			r.Enter(ctx)
			r.Leave()
		}()
		for q.waiting.Load() == was {
			time.Sleep(time.Millisecond)
		}
		return func() { cancel(); <-done }
	}
	due := func() bool { time.Sleep(slice + slice/4); return a.Due() }
	defer wait(b)()
	if due() {
		t.Error("it gives way to somebody who has used more")
	}
	stop := wait(again)
	if !due() {
		t.Error("it keeps the other program of its source waiting")
	}
	stop()
	if due() {
		t.Error("it gives way once more")
	}
	q.mu.Lock()
	q.share(a.from).used = 2 * time.Second
	q.mu.Unlock()
	if !due() {
		t.Error("it keeps its place though it has used more")
	}
}

// When many sources have just had a slice each, one that has had a little more than they goes on for as long as they did.
func TestAMomentMoreIsAsMuch(t *testing.T) {
	q := NewTurns(1, 1)
	a := q.Runner(host(1))
	a.Enter(t.Context())
	defer a.Leave()
	ctx, stop := context.WithCancel(t.Context())
	var wg sync.WaitGroup
	for i := range 20 {
		b := q.Runner(host(10 + i))
		q.mu.Lock()
		q.share(b.from).used = slice
		q.mu.Unlock()
		wg.Go(func() { b.Enter(ctx); b.Leave() })
	}
	for q.waiting.Load() < 20 {
		time.Sleep(time.Millisecond)
	}
	q.mu.Lock()
	used := &q.share(a.from).used
	*used = slice / 4
	q.mu.Unlock()
	time.Sleep(slice + slice/8)
	if due := a.Due(); due && *used < 2*slice {
		t.Errorf("after %v it stands behind twenty that have had %v", *used, slice)
	}
	time.Sleep(slice)
	if !a.Due() {
		t.Error("it keeps its place though it has used a slice more")
	}
	stop()
	wg.Wait()
}

// A login comes before those who ask a page for something, though it has used more than each of them, until it is much more.
func TestALoginComesBeforeGuests(t *testing.T) {
	for _, x := range []struct {
		used  time.Duration
		first bool
	}{{ahead / 2, true}, {2 * ahead, false}} {
		q := NewTurns(1, 1)
		busy, guest, login := q.Runner(host(1)), q.Runner(host(2)), q.Runner(host(3))
		guest.Guest()
		busy.Enter(t.Context())
		q.share(login.from).used = x.used
		order := make(chan *Runner, 2)
		for i, r := range []*Runner{guest, login} {
			go func() { r.Enter(t.Context()); order <- r; r.Leave() }()
			for q.waiting.Load() <= int32(i) {
				time.Sleep(time.Millisecond)
			}
		}
		busy.Leave()
		if got := <-order; (got == login) != x.first {
			t.Errorf("having used %v more the login came first: %v", x.used, got == login)
		}
		<-order
	}
}

// Whoever waited in vain goes on without a place, and not at once back into the line.
func TestAfterTheLongestWaitItRuns(t *testing.T) {
	q := NewTurns(1, 1)
	a, b := q.Runner(host(1)), q.Runner(host(2))
	b.Enter(t.Context())
	time.Sleep(2 * slice)
	b.Leave()
	a.Enter(t.Context())
	ctx, stop := context.WithTimeout(t.Context(), absent/8)
	defer stop()
	b.Enter(ctx) // as when its patience ends
	q.waiting.Add(1)
	defer q.waiting.Add(-1)
	start := time.Now()
	if due := b.Due(); due && time.Since(start) < slice {
		t.Error("it is to wait again")
	}
	time.Sleep(slice + slice/4)
	if !b.Due() {
		t.Error("it goes on for ever")
	}
	b.Leave()
	a.Leave()
	if q.running != 0 {
		t.Errorf("%d are left", q.running)
	}
}

// Two hundred sources filled the memory, again and again. A login had its place meanwhile, and stood behind all of them for
// ten seconds afterwards.
func TestTightMemoryIsNobodysTime(t *testing.T) {
	q := NewTurns(1, 1)
	a, b := q.Runner(host(1)), q.Runner(host(2))
	a.Enter(t.Context())
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		b.Enter(ctx)
	}()
	for q.waiting.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	start := time.Now()
	for range 2 {
		q.hold()
		time.Sleep(5 * slice)
		if a.Due() && time.Since(start) < 6*slice {
			t.Error("its time went by while it could not run")
		}
		q.resume()
	}
	rest := time.Since(start) - 10*slice
	a.Leave()
	if used := q.share(a.from).used; used > max(rest, 0)+slice {
		t.Errorf("%v count, and %v were its own", used, rest)
	}
	<-done
	stop()
	b.Leave()
}

func TestSourcesAreForgotten(t *testing.T) {
	q := NewTurns(2, 2)
	for i := range 3 * maxShares {
		r := q.Runner(netip.MustParseAddr(fmt.Sprintf("10.%d.%d.%d", i>>16, i>>8&255, i&255)))
		r.Enter(t.Context())
		r.Leave()
	}
	if len(q.from) > maxShares {
		t.Errorf("%d are kept", len(q.from))
	}
	r := q.Runner(host(1))
	q.share(r.from).work = 2 * workHour
	if !r.Tired() || q.Runner(host(2)).Tired() {
		t.Error("the wrong one is tired")
	}
}
