// Package bomb makes the small programs that ask an interpreter for gigabytes, or for hours, and holds the interpreter to
// its limits. The programs are made up at random out of a language's functions and of values that are large, deep or
// strange, for the holes are where nobody thought of looking. No budget.Watch runs here, so what holds a program is only
// what its interpreter asks and charges for.
package bomb

import (
	"context"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"runtime"
	"runtime/debug"
	"runtime/metrics"
	"sync"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/testkit/raced"
)

const (
	most    = 300 << 20              // that a program may make the process hold, garbage and all
	fatal   = 3 << 30                // here the test ends, for the sake of the machine it runs on
	runs    = 150 * time.Millisecond // before the visitor leaves
	afterit = time.Second            // and how long the work may go on then
)

// Lang is a language as the generator sees it.
type Lang struct {
	Values []string // expressions
	Funcs  []string
	Call   func(name string, args []string) string
	Whole  func(expr string) string // a program that computes expr and prints it
	Run    func(ctx context.Context, src string)
	Stays  bool // the visitor of Keep waits as long as in a whole sweep
}

// Sweep runs n programs for each function, and a third as many that put one inside another.
func (l Lang) Sweep(t *testing.T, n int) {
	t.Helper()
	if raced.On || testing.Short() {
		t.Skip("it measures memory and time")
	}
	r := rand.New(rand.NewPCG(1, 1)) //nolint:gosec // the same each time
	expr := func(name string, depth int) string { return l.expr(r, name, depth) }
	for _, f := range l.Funcs {
		for range n {
			src := l.Whole(expr(f, 0))
			Run(t, src, func(ctx context.Context) { l.Run(ctx, src) })
		}
	}
	for range (len(l.Funcs)*n + 2) / 3 {
		src := l.Whole(expr(l.Funcs[r.IntN(len(l.Funcs))], 3))
		Run(t, src, func(ctx context.Context) { l.Run(ctx, src) })
	}
}

func (l Lang) expr(r *rand.Rand, name string, depth int) string {
	args := make([]string, 1+r.IntN(4))
	for i := range args {
		if depth > 0 && r.IntN(2) == 0 {
			args[i] = l.expr(r, l.Funcs[r.IntN(len(l.Funcs))], depth-1)
		} else {
			args[i] = l.Values[r.IntN(len(l.Values))]
		}
	}
	return l.Call(name, args)
}

// Run runs f for a visitor who leaves soon, and fails the test if it holds too much or goes on for too long after that,
// three times of three. A machine that is busy with something else collects its garbage late, so the last time that is
// done before each look.
func Run(t testing.TB, what string, f func(ctx context.Context)) {
	t.Helper()
	what = fmt.Sprintf("%.600q", what)
	var peak int64
	var took time.Duration
	for i := range 3 {
		if peak, took = once(what, runs, i == 2, f); peak <= most && took <= runs+raced.Limit(afterit) {
			return
		}
	}
	t.Errorf("%d MB and %v for %s", peak>>20, took.Round(time.Millisecond), what)
}

func once(what string, stays time.Duration, clean bool, f func(ctx context.Context)) (peak int64, took time.Duration) {
	runtime.GC()
	base := heap()
	// What the tests before this one left in memory must not let more garbage lie about.
	defer debug.SetGCPercent(debug.SetGCPercent(int(max(5, min(40, (80<<20)*100/max(base, 1))))))
	a := budget.New(budget.Options{Limit: 1100 << 20})
	ctx, hold := a.Open(context.Background(), netip.MustParseAddr("192.0.2.1"))
	defer hold.Close()
	ctx, leave := context.WithTimeout(ctx, stays)
	defer leave()
	stop := make(chan struct{})
	var watch sync.WaitGroup
	watch.Go(func() {
		for {
			if clean {
				runtime.GC()
			}
			if n := heap() - base; n > peak {
				if peak = n; n > fatal {
					panic("the memory of this machine is at risk: " + what)
				}
				if n > 2*most { // it has failed, and need not go on
					leave()
				}
			}
			select {
			case <-stop:
				return
			case <-time.After(time.Millisecond):
			}
		}
	})
	start := time.Now()
	f(ctx)
	took = time.Since(start)
	close(stop)
	watch.Wait()
	return peak, took
}

// heap is what there is of objects, dead ones too.
func heap() int64 {
	s := []metrics.Sample{{Name: "/memory/classes/heap/objects:bytes"}}
	metrics.Read(s)
	return int64(s[0].Value.Uint64()) //nolint:gosec // far below the limit of an int64
}
