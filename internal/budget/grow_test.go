package budget

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/netip"
	"runtime"
	"runtime/debug"
	"runtime/metrics"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/testkit/raced"
)

// TestCollected has a program that keeps everything beside one that makes five times as much garbage.
func TestCollected(t *testing.T) {
	nobody, keeps, spills := &tally{stays: 0.1}, &tally{stays: 1}, &tally{stays: 1}
	held := int64(0)
	for i := range int64(20) {
		n := (20 + 7*(i%5)) << 20
		keeps.fresh, spills.fresh, nobody.fresh = n, (150+31*(i%3))<<20, 1<<20
		held += n
		collected([]*tally{nobody, keeps, spills}, n)
	}
	if keeps.kept < held/2 || spills.kept > held/3 || keeps.stays < 0.6 || spills.stays > 0.2 {
		t.Errorf("of %d MB: %d and %d; %.2f and %.2f stay", held>>20, keeps.kept>>20, spills.kept>>20, keeps.stays, spills.stays)
	}
	before := keeps.kept
	collected([]*tally{nobody, keeps, spills}, -held/2)
	if keeps.kept >= before || keeps.kept+spills.kept+nobody.kept > held*3/4 {
		t.Errorf("%d MB are left of %d", keeps.kept>>20, before>>20)
	}
}

// small machine: one processor, and the limits that main sets.
func oneCPU(t *testing.T) {
	t.Helper()
	if raced.On || testing.Short() {
		t.Skip("it measures memory and time")
	}
	procs, limit, gc := runtime.GOMAXPROCS(1), debug.SetMemoryLimit(unlimited), debug.SetGCPercent(75)
	t.Cleanup(func() {
		runtime.GOMAXPROCS(procs)
		debug.SetMemoryLimit(limit)
		debug.SetGCPercent(gc)
		debug.FreeOSMemory()
	})
}

type node struct {
	next *node
	b    []byte
}

// takes is a program that takes memory in steps of size bytes, keeps it, and never asks.
func takes(ctx context.Context, size int) {
	var l *node
	for Rest(ctx) == nil {
		l = &node{l, make([]byte, size)}
		for i := 0; i < size; i += 4096 {
			l.b[i] = 1
		}
	}
	runtime.KeepAlive(l)
}

// command is what the shell makes of a program.
func command(a *Account, src netip.Addr, what string, f func(context.Context)) error {
	conn, c := a.Open(context.Background(), src)
	defer c.Close()
	r := a.Turns().Runner(src)
	r.Enter(conn)
	defer r.Leave()
	ctx, h := a.Open(WithRest(conn, func() {
		if r.Due() {
			r.Leave()
			r.Enter(conn)
		}
	}, func() func() { r.Leave(); return func() { r.Enter(conn) } }), src)
	defer h.Close()
	h.Named(func() string { return what })
	f(ctx)
	return context.Cause(ctx)
}

// TestWhatGrowsIsStopped is what the backstop is for.
func TestWhatGrowsIsStopped(t *testing.T) {
	for _, x := range []struct {
		name        string
		size, count int
	}{
		{"small steps", 100, 1}, {"small steps of many", 100, 30}, {"steps of 64 KB", 64 << 10, 1}, {"steps of 64 KB of many", 64 << 10, 30},
		{"steps of 64 MB", 64 << 20, 1}, {"steps of 64 MB of many", 64 << 20, 30},
	} {
		t.Run(x.name, func(t *testing.T) {
			oneCPU(t)
			a := New(Options{})
			ctx, stop := context.WithCancel(t.Context())
			defer stop()
			var wg sync.WaitGroup
			var mu sync.Mutex
			var told []Stopped
			wg.Go(func() {
				a.Watch(ctx, func(s Stopped) { mu.Lock(); told = append(told, s); mu.Unlock() })
			})
			var peak atomic.Int64
			wg.Go(func() {
				s := []metrics.Sample{{Name: "/memory/classes/total:bytes"}, {Name: "/memory/classes/heap/released:bytes"}}
				for ctx.Err() == nil {
					metrics.Read(s)
					peak.Store(max(peak.Load(), int64(s[0].Value.Uint64()-s[1].Value.Uint64()))) //nolint:gosec // small
					time.Sleep(2 * time.Millisecond)
				}
			})
			// Somebody who only logs in, again and again.
			var slowest time.Duration
			wg.Go(func() {
				b := make([]byte, 50<<10)
				for i := 0; ctx.Err() == nil; i++ {
					start := time.Now()
					err := command(a, host(i%100), "a login", func(ctx context.Context) {
						for range 20 {
							s := sha256.Sum256(slices.Clone(b))
							b[0] = s[0]
							if Rest(ctx) != nil {
								return
							}
						}
					})
					slowest = max(slowest, time.Since(start))
					if err != nil {
						t.Errorf("somebody who only logged in was stopped: %v", err)
					}
					time.Sleep(20 * time.Millisecond)
				}
			})
			var bad sync.WaitGroup
			start := time.Now()
			for i := range x.count {
				bad.Go(func() {
					if err := command(a, host(100+i), "the culprit", func(ctx context.Context) { takes(ctx, x.size) }); !errors.Is(err, ErrGrown) {
						t.Errorf("a culprit ended with %v", err)
					}
				})
			}
			bad.Wait()
			took := time.Since(start)
			stop()
			wg.Wait()
			mu.Lock()
			defer mu.Unlock()
			for _, s := range told {
				if s.What != "the culprit" {
					t.Errorf("stopped: %+v", s)
				}
			}
			t.Logf("over after %v, peak %d MB, slowest login %v, %d stopped", took.Round(time.Millisecond), peak.Load()>>20, slowest.Round(time.Millisecond), len(told))
			if n := peak.Load(); n > 1300<<20 {
				t.Errorf("the process grew to %d MB", n>>20)
			}
			if slowest > time.Second {
				t.Errorf("a login took %v", slowest)
			}
		})
	}
}

// watched is an account with a Watch, whose words it collects.
func watched(t *testing.T) (a *Account, told func() []Stopped) {
	t.Helper()
	a = New(Options{})
	ctx, stop := context.WithCancel(t.Context())
	var wg sync.WaitGroup
	var mu sync.Mutex
	var l []Stopped
	wg.Go(func() { a.Watch(ctx, func(s Stopped) { mu.Lock(); l = append(l, s); mu.Unlock() }) })
	t.Cleanup(func() { stop(); wg.Wait() })
	return a, func() []Stopped { mu.Lock(); defer mu.Unlock(); return slices.Clone(l) }
}

// TestWhoeverSeldomLooks is a program that computes for longer than the Go scheduler lets it before it looks, beside
// one that looks all the time and makes garbage.
func TestWhoeverSeldomLooks(t *testing.T) {
	oneCPU(t)
	a, told := watched(t)
	ctx, stop := context.WithCancel(t.Context())
	var honest sync.WaitGroup
	honest.Go(func() {
		if err := command(a, host(1), "honest", func(c context.Context) {
			var b []byte
			for ctx.Err() == nil && Rest(c) == nil {
				b = make([]byte, 30<<10)
				b[0] = 1
			}
			runtime.KeepAlive(b)
		}); err != nil {
			t.Errorf("the honest one was stopped: %v", err)
		}
	})
	time.Sleep(100 * time.Millisecond)
	if err := command(a, host(2), "seldom", func(ctx context.Context) {
		var l *node
		for Rest(ctx) == nil {
			for start := time.Now(); time.Since(start) < 30*time.Millisecond; {
				l = &node{l, make([]byte, 4<<10)}
				_ = sha256.Sum256(l.b)
			}
		}
		runtime.KeepAlive(l)
	}); !errors.Is(err, ErrGrown) {
		t.Errorf("it ended with %v", err)
	}
	stop()
	honest.Wait()
	time.Sleep(20 * time.Millisecond)
	if l := told(); len(l) != 1 || l[0].What != "seldom" || l[0].Grew < 300<<20 || !l[0].From.Contains(host(2)) {
		t.Errorf("%+v", l)
	}
}

// TestAServiceWithoutATurn is a connection that takes what it is sent and keeps it, and one that has slept for long.
func TestAServiceWithoutATurn(t *testing.T) {
	oneCPU(t)
	a, told := watched(t)
	quiet, q := a.Open(t.Context(), host(1))
	defer q.Close()
	q.On()
	q.Off()
	ctx, h := a.Open(t.Context(), host(2))
	h.Named(func() string { return "uploads" })
	req, inner := a.Open(ctx, host(2)) // a request of it
	var l *node
	for end := time.Now().Add(20 * time.Second); req.Err() == nil && time.Now().Before(end); {
		h.Off() // it reads
		time.Sleep(time.Millisecond)
		h.On()
		l = &node{l, make([]byte, 4<<20)}
		clear(l.b)
	}
	runtime.KeepAlive(l)
	inner.Close()
	h.Close()
	time.Sleep(20 * time.Millisecond)
	if l := told(); !errors.Is(context.Cause(req), ErrGrown) || quiet.Err() != nil || len(l) != 1 || l[0].What != "uploads" {
		t.Errorf("%v, %v, %+v", context.Cause(req), quiet.Err(), l)
	}
	// Its source has less room now, and nobody else.
	_, again := a.Open(t.Context(), host(2))
	defer again.Close()
	n := a.o.PerSource / 2
	if again.Charge(n) == nil || again.Charge(n/lessRoom) != nil || q.Charge(n) != nil {
		t.Error("the source of what was stopped has as much room as before")
	}
}

// TestManyUploads is of connections of which none has much and all have what fills the memory.
func TestManyUploads(t *testing.T) {
	a := New(Options{Limit: 1100 << 20})
	for i := range 45 {
		_, h := a.Open(t.Context(), host(i))
		defer h.Close()
		h.kept = 8 << 20
		if i%9 == 0 {
			h.kept = 100 << 10 // who only logs in
		}
		a.grown.parties[h] = struct{}{}
	}
	sum := int64(0)
	for _, h := range a.grown.blame(300 << 20) {
		if h.kept < small {
			t.Error("somebody who has next to nothing is stopped")
		}
		sum += h.kept
	}
	if sum < 200<<20 || sum > 300<<20 {
		t.Errorf("those to stop have %d MB", sum>>20)
	}
}

// TestWatchLooksAgain is for when there was nobody to blame: what comes next may be as quick as what came before.
func TestWatchLooksAgain(t *testing.T) {
	oneCPU(t)
	a, told := watched(t)
	held := make([]byte, 1040<<20) // the honeypot's own
	for i := 0; i < len(held); i += 4096 {
		held[i] = 1
	}
	for end := time.Now().Add(5 * time.Second); len(told()) == 0 && time.Now().Before(end); {
		time.Sleep(time.Millisecond)
	}
	n := 0
	if err := command(a, host(1), "the culprit", func(ctx context.Context) {
		var l *node
		for ; Rest(ctx) == nil && n < 1000; n++ {
			l = &node{l, make([]byte, 1<<20)}
			clear(l.b)
		}
		runtime.KeepAlive(l)
	}); !errors.Is(err, ErrGrown) || n > 400 {
		t.Errorf("it had %d MB, and ended with %v", n, err)
	}
	runtime.KeepAlive(held)
}

func TestAGuestHasLessRoom(t *testing.T) {
	a := New(Options{PerSource: 100, Total: 1000})
	_, h := a.Open(t.Context(), one)
	defer h.Close()
	h.Guest()
	if h.Charge(100) == nil || h.Charge(50) != nil {
		t.Error("a guest has the room of one who has logged in")
	}
}

// Watch looks at a program that has only just said whose it is.
func TestAGuestIsLookedAtAtOnce(t *testing.T) {
	a := New(Options{PerSource: 100, Total: 1000})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 2000 {
			a.grown.mu.Lock()
			a.grown.blame(1)
			a.grown.mu.Unlock()
		}
	}()
	for open := true; open; {
		ctx, login := a.Open(t.Context(), one)
		_, h := a.Open(WithRest(ctx, nil, func() func() { return func() {} }), one)
		a.grown.mu.Lock()
		a.grown.parties[h] = struct{}{}
		a.grown.mu.Unlock()
		h.Guest()
		h.Close()
		login.Close()
		select {
		case <-done:
			open = false
		default:
		}
	}
}

// TestLargeChargesWait looks at Charge and Rest while memory is tight.
func TestLargeChargesWait(t *testing.T) {
	a := New(Options{})
	ctx, h := a.Open(t.Context(), one)
	defer h.Close()
	l := a.grown
	shut := func() {
		l.mu.Lock()
		l.close()
		l.mu.Unlock()
	}
	shut()
	if start := time.Now(); h.Charge(1<<10) != nil || Rest(ctx) != nil || time.Since(start) > shutFor/2 {
		t.Error("a small one waited")
	}
	time.AfterFunc(50*time.Millisecond, l.open)
	if start := time.Now(); h.Charge(large) != nil || time.Since(start) < 40*time.Millisecond {
		t.Error("a large one did not wait")
	}
	shut()
	time.AfterFunc(50*time.Millisecond, l.open)
	if start := time.Now(); command(a, one, "", func(context.Context) {}) != nil || time.Since(start) < 40*time.Millisecond {
		t.Error("a program began while the memory of others was looked for")
	}
	shut()
	time.AfterFunc(shutFor*3/4, l.open)
	var held sync.WaitGroup
	for i := range 12 {
		held.Go(func() {
			_ = command(a, netip.AddrFrom4([4]byte{192, 0, 2, byte(100 + i)}), "", func(ctx context.Context) { _ = From(ctx).Charge(large) })
		})
	}
	time.Sleep(shutFor / 2) // they begin after a quarter
	r, start := a.Turns().Runner(one), time.Now()
	r.Enter(t.Context())
	r.Leave()
	if took := time.Since(start); took > shutFor/8 {
		t.Errorf("%v for a turn while others waited for memory", took)
	}
	held.Wait()
	shut()
	defer l.open()
	if err := h.Charge(large); !errors.Is(err, ErrSpent) {
		t.Errorf("a large one waited for ever: %v", err)
	}
}

func BenchmarkRest(b *testing.B) {
	a := New(Options{})
	_ = command(a, one, "", func(ctx context.Context) {
		for b.Loop() {
			_ = Rest(ctx)
		}
	})
}

// Thousands of connections that run at the same moment once made each step of each of them take as long as there are of
// them, and nobody could log in any more.
func TestTheLedgerIsQuickWithMany(t *testing.T) {
	a := New(Options{Limit: 1100 << 20})
	from := netip.MustParseAddr("192.0.2.1")
	for range 40_000 {
		_, h := a.Open(context.Background(), from)
		defer h.Close()
		h.On()
	}
	_, h := a.Open(context.Background(), from)
	defer h.Close()
	start := time.Now()
	for range 1000 {
		h.On()
		_ = append([]byte(nil), make([]byte, 64<<10+len(a.open)%2)...)
		h.Off()
	}
	if took := time.Since(start); took > raced.Limit(200*time.Millisecond) {
		t.Error(took)
	}
}

// TestWhatOneLeavesBehind has a program that ends while something still holds what it took, beside somebody who only
// logs in and has allocated a little: once he was stopped for it.
func TestWhatOneLeavesBehind(t *testing.T) {
	oneCPU(t)
	a, told := watched(t)
	var left atomic.Pointer[node]
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	var bystander sync.WaitGroup
	began := make(chan struct{})
	bystander.Go(func() {
		if err := command(a, host(1), "a bystander", func(c context.Context) {
			close(began)
			var b []byte
			for ctx.Err() == nil && Rest(c) == nil {
				b = make([]byte, 200<<10)
				b[0] = 1
				_ = sha256.Sum256(b)
			}
			runtime.KeepAlive(b)
		}); err != nil {
			t.Errorf("the bystander was stopped: %v", err)
		}
	})
	<-began
	time.Sleep(300 * time.Millisecond)
	for i := range 3 {
		if err := command(a, host(2+i), "the culprit", func(ctx context.Context) {
			var l *node
			for Rest(ctx) == nil {
				l = &node{l, make([]byte, 64<<10)}
				l.b[0] = 1
				left.Store(l)
			}
		}); !errors.Is(err, ErrGrown) {
			t.Errorf("the culprit ended with %v", err)
		}
		time.Sleep(700 * time.Millisecond)
		left.Store(nil)
		time.Sleep(100 * time.Millisecond)
	}
	stop()
	bystander.Wait()
	for _, s := range told() {
		if s.What != "the culprit" && s.What != "" {
			t.Errorf("stopped: %+v", s)
		}
	}
}

// TestUpAndDown has what is alive go up and down a little beside much that stays. Whoever computes meanwhile was thought
// to have grown each time it went up, until he was stopped for it.
func TestUpAndDown(t *testing.T) {
	stays, busy := &tally{kept: 750 << 20, stays: leastStays}, &tally{stays: leastStays}
	for i := range 400 {
		busy.fresh = []int64{208 << 20, 40 << 20}[i%2]
		collected([]*tally{stays, busy}, []int64{6 << 20, -6 << 20}[i%2])
	}
	if busy.kept > 8<<20 {
		t.Errorf("%d MB of garbage are thought to have stayed", busy.kept>>20)
	}
	for range 5 { // but he does grow now
		busy.fresh = 50 << 20
		collected([]*tally{stays, busy}, 48<<20)
	}
	if busy.kept < 200<<20 {
		t.Errorf("only %d MB of 240", busy.kept>>20)
	}
}
