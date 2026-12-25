package shell_test

import (
	"bytes"
	"context"
	"net/netip"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/testkit/raced"
)

// hog takes memory in steps of as many bytes as its argument says, and never asks: an interpreter with a hole.
func hog(ctx context.Context, p *shell.Proc) int {
	size, _ := strconv.Atoi(p.Args[0])
	var all [][]byte
	for budget.Rest(ctx) == nil {
		b := make([]byte, size)
		for i := 0; i < len(b); i += 4096 {
			b[i] = 1
		}
		all = append(all, b)
	}
	runtime.KeepAlive(all)
	return 1
}

// TestWhatGrowsEndsWithItsLine has such a program run by itself, below a shell, beside others and as a copy of another
// one. The login goes on, and somebody else's never notices.
func TestWhatGrowsEndsWithItsLine(t *testing.T) {
	if raced.On || testing.Short() {
		t.Skip("it measures memory")
	}
	defer debug.SetMemoryLimit(debug.SetMemoryLimit(1100 << 20))
	defer debug.SetGCPercent(debug.SetGCPercent(75))
	d, mem, stop := testkit.Deps()
	defer stop()
	ctx, end := context.WithCancel(t.Context())
	var watch sync.WaitGroup
	var mu sync.Mutex
	var told []budget.Stopped
	watch.Go(func() {
		d.Budget.Watch(ctx, func(s budget.Stopped) { mu.Lock(); told = append(told, s); mu.Unlock() })
	})
	defer watch.Wait()
	defer end()
	login := func(src string) (*shell.Shell, *bytes.Buffer) {
		sess := svc.NewSession(d.Bus, "ssh", netip.MustParseAddrPort(src), 22)
		sess.Log(event.Event{Kind: event.Login, User: "root", Data: map[string]any{"accepted": true}})
		out := &bytes.Buffer{}
		return shell.New(shell.Options{Deps: d, Sess: sess, User: "root", Stdin: strings.NewReader(""), Stdout: out, Stderr: out}), out
	}
	var slowest time.Duration
	watch.Go(func() {
		for ctx.Err() == nil {
			start := time.Now()
			sh, out := login("192.0.2.77:4000")
			if st := sh.Run(ctx, "x=$(whoami); echo $x | wc"); st != 0 || out.String() != "1\n" {
				if ctx.Err() == nil {
					t.Errorf("somebody else got %d and %q", st, out)
				}
			}
			slowest = max(slowest, time.Since(start))
			time.Sleep(10 * time.Millisecond)
		}
	})
	for i, line := range []string{
		"hog 1000000",
		"bash -c 'env A=1 hog 100000; echo it went on'",
		"hog 1000000 | cat | wc",
		"hog 64000000 & hog 64000000 & hog 64000000 & wait",
		"twice hog 1000000",
	} {
		sh, out := login("192.0.2." + strconv.Itoa(1+i) + ":4000")
		start := time.Now()
		st := sh.Run(ctx, line)
		if took := time.Since(start); !strings.Contains(out.String(), "Killed") || strings.Contains(out.String(), "went on") || st != 137 || took > 10*time.Second {
			t.Errorf("%s: %d and %q after %v", line, st, out, took)
		}
		out.Reset()
		if st := sh.Run(ctx, "echo still here"); st != 0 || !strings.HasPrefix(out.String(), "still here\n") {
			t.Errorf("after %s the login says %d and %q", line, st, out)
		}
	}
	end()
	watch.Wait()
	if slowest > time.Second {
		t.Errorf("somebody else waited %v", slowest)
	}
	for _, s := range told {
		if !strings.Contains(s.What, "hog ") {
			t.Errorf("stopped: %+v", s)
		}
	}
	stop()
	n := 0
	for _, e := range mem.Events() {
		if e.Kind == event.Command && e.Data["limit"] == "memory reclaimed" {
			n++
		}
	}
	if n < 5 {
		t.Errorf("the log has %d lines that ended for their memory", n)
	}
}
