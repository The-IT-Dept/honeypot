package budget

import (
	"context"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/testkit/raced"
)

func TestWork(t *testing.T) {
	a := New(Options{PerSource: 1 << 20, Total: 2 << 20})
	ctx, h := a.Open(t.Context(), one)
	defer h.Close()
	var order []string
	note := func(s string) func(context.Context) (context.Context, func()) {
		return func(ctx context.Context) (context.Context, func()) {
			order = append(order, s)
			return ctx, func() { order = append(order, "end of "+s) }
		}
	}
	ctx = WithBegin(WithBegin(ctx, note("connection")), note("request"))
	start := time.Now()
	Work(ctx, 50*time.Millisecond, func(ctx context.Context) {
		order = append(order, "work")
		for Rest(ctx) == nil {
			time.Sleep(time.Millisecond)
		}
	})
	if d := time.Since(start); d > raced.Limit(time.Second) {
		t.Errorf("it went on for %v", d)
	}
	if want := []string{"request", "connection", "work", "end of connection", "end of request"}; !slices.Equal(order, want) {
		t.Errorf("%q", order)
	}
	if a.turns.running != 0 {
		t.Errorf("%d are running", a.turns.running)
	}
}

// However many scripts one source has, somebody else's work gets its turn.
func TestWorkTakesTurns(t *testing.T) {
	a := New(Options{PerSource: 1 << 20, Total: 2 << 20})
	ctx, stop := context.WithCancel(t.Context())
	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() {
			ctx, h := a.Open(ctx, one)
			defer h.Close()
			Work(ctx, time.Minute, func(ctx context.Context) {
				for i := 0; i&1023 != 0 || Rest(ctx) == nil; i++ {
				}
			})
		})
	}
	time.Sleep(200 * time.Millisecond)
	c, h := a.Open(t.Context(), two)
	defer h.Close()
	start := time.Now()
	Work(c, time.Minute, func(ctx context.Context) {
		for range 20 {
			_ = Rest(ctx)
			time.Sleep(time.Millisecond)
		}
		Away(ctx)()
	})
	if d := time.Since(start); d > raced.Limit(500*time.Millisecond) {
		t.Errorf("a new source needed %v", d)
	}
	stop()
	wg.Wait()
	if a.turns.running != 0 || a.turns.waiting.Load() != 0 {
		t.Errorf("%d run and %d wait after the end", a.turns.running, a.turns.waiting.Load())
	}
}

// TestTurn has many that compute before they answer: a few at once do, and those that talk to their visitors keep nobody
// waiting.
func TestTurn(t *testing.T) {
	a := New(Options{})
	var mu sync.Mutex
	now, peak := 0, 0
	step := func(n int) { mu.Lock(); now += n; peak = max(peak, now); mu.Unlock() }
	var all sync.WaitGroup
	start := time.Now()
	for range 40 {
		all.Go(func() {
			ctx, h := a.Open(t.Context(), one)
			defer h.Close()
			ctx, leave := Turn(ctx)
			defer leave()
			Work(ctx, time.Second, func(ctx context.Context) { // which has the same turn
				step(1)
				for end := time.Now().Add(2 * time.Millisecond); time.Now().Before(end); {
					_ = Rest(ctx)
				}
				step(-1)
			})
			back := Away(ctx)
			time.Sleep(time.Millisecond)
			back()
			leave()
			time.Sleep(300 * time.Millisecond)
			_ = Rest(ctx)
			Away(ctx)()
		})
	}
	all.Wait()
	if took := time.Since(start); took > raced.Limit(2*time.Second) || peak > a.turns.each+1 || a.turns.running != 0 {
		t.Errorf("%d at once, %v, and %d still run", peak, took, a.turns.running)
	}
}

// TestWhoWaitsForMemoryHasNoTurn fills the account and has one more ask for some. Whoever only computes goes on.
func TestWhoWaitsForMemoryHasNoTurn(t *testing.T) {
	a := New(Options{PerSource: 4 << 20, Total: 8 << 20})
	a.turns = NewTurns(1, 1)
	for i := range 2 { // who do not let go when they are told to
		_, h := a.Open(t.Context(), host(10+i))
		defer h.Close()
		if h.Charge(4<<20) != nil {
			t.Fatal("no room")
		}
	}
	asks := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		ctx, h := a.Open(t.Context(), host(1))
		defer h.Close()
		Work(ctx, time.Minute, func(ctx context.Context) {
			close(asks)
			if From(ctx).Charge(1<<20) == nil {
				t.Error("there was room")
			}
		})
	})
	<-asks
	time.Sleep(20 * time.Millisecond)
	ctx, h := a.Open(t.Context(), host(2))
	defer h.Close()
	start := time.Now()
	Work(ctx, time.Minute, func(context.Context) {})
	if d := time.Since(start); d > absent/4 {
		t.Errorf("the next one had to wait for %v", d)
	}
	wg.Wait()
	if a.turns.running != 0 || len(a.turns.at) != 0 {
		t.Errorf("%d are left", a.turns.running)
	}
}
