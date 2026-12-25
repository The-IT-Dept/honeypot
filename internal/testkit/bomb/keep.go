package bomb

import (
	"context"
	"flag"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/testkit/raced"
)

// How long the visitor of a program that keeps what it makes waits for it: long enough for many copies of eight
// megabytes, if nothing refuses them, or in a whole sweep for many hundreds.
const (
	stays     = 150 * time.Millisecond
	staysLong = 2 * time.Second
)

var (
	only  string
	whole bool
)

func init() {
	flag.Func("bomb", "run whole sweeps, of the functions with this in their names", func(s string) error { only, whole = s, true; return nil })
}

// Whole reports whether sweeps are to be whole, which takes minutes, and if only for some functions what is in their names.
func Whole() (name string, all bool) { return only, whole }

// Keep calls each function on each of the lists of arguments, 1500 times over as whole writes it, and keeps the results.
// Run finds what takes too much at once; this finds what takes a little each time and does not say so.
// That is hours of work for a language with many functions, so each is called with one of the lists, the next with the
// next one. go test -bomb= runs all of them, -bomb=name the functions with that in their name, and says how much each took.
func (l Lang) Keep(t *testing.T, whole func(expr string) string, args ...[]string) {
	t.Helper()
	if raced.On || testing.Short() {
		t.Skip("it measures memory and time")
	}
	only, told := Whole()
	stays := stays
	if told || l.Stays {
		stays = staysLong
	}
	type result struct {
		what string
		peak int64
		late time.Duration
	}
	var all []result
	for i, f := range l.Funcs {
		if !strings.Contains(f, only) {
			continue
		}
		for k, a := range args {
			if !told && k != i%len(args) {
				continue
			}
			expr := l.Call(f, slices.Clone(a))
			src := whole(expr)
			var r result
			for i := range 3 {
				peak, took := once(expr, stays, i == 2, func(ctx context.Context) { l.Run(ctx, src) })
				if r = (result{expr, peak >> 20, took - stays}); peak <= most && r.late <= raced.Limit(afterit) {
					break
				}
			}
			if told {
				t.Logf("%4d MB %6d ms %.100q", r.peak, r.late.Milliseconds(), r.what)
			}
			if r.peak > most>>20 || r.late > raced.Limit(afterit) {
				t.Errorf("%d MB, and %v after its visitor had left: %.200q", r.peak, r.late.Round(time.Millisecond), r.what)
			}
			all = append(all, r)
		}
	}
	say := func(what string, by func(result) int64) {
		slices.SortFunc(all, func(a, b result) int { return int(by(b) - by(a)) })
		var s strings.Builder
		for _, r := range all[:min(5, len(all))] {
			fmt.Fprintf(&s, " %d %.60q;", by(r), r.what)
		}
		t.Logf("%d programs; %s:%s", len(all), what, s.String())
	}
	say("most MB", func(r result) int64 { return r.peak })
	say("longest ms after the end", func(r result) int64 { return r.late.Milliseconds() })
}
