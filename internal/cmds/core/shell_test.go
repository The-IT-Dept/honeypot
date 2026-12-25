package core

import (
	"bytes"
	"context"
	"io"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit"
)

// box is a machine that keeps its files from one script to the next.
type box struct {
	t    testing.TB
	d    svc.Deps
	mem  *event.Memory
	stop func()
}

func newBox(t testing.TB) *box {
	b := &box{t: t}
	b.d, b.mem, b.stop = testkit.Deps()
	b.stop = sync.OnceFunc(b.stop)
	t.Cleanup(func() { b.stop(); *b = box{} }) // the test is remembered until the last one ends, and so would its world be
	return b
}

// as runs a script the way an ssh exec request does and returns everything it printed.
func (b *box) as(user, script string) (string, int) {
	b.t.Helper()
	var out bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	src := netip.MustParseAddrPort("198.51.100.7:40000")
	s := shell.New(shell.Options{Deps: b.d, Sess: svc.NewSession(b.d.Bus, "ssh", src, 22), User: user, Stdin: strings.NewReader(""), Stdout: &out, Stderr: &out})
	st := s.Run(ctx, script)
	return out.String(), st
}

func (b *box) want(script, want string) {
	b.t.Helper()
	if got, _ := b.as("root", script); got != want {
		b.t.Errorf("%s\n got %q\nwant %q", script, got, want)
	}
}

// sys is what a login of root's shares.
func (b *box) sys() *shell.Sys {
	return shell.New(shell.Options{Deps: b.d, Sess: svc.NewSession(b.d.Bus, "ssh", netip.MustParseAddrPort("198.51.100.7:40000"), 22), User: "root", Stdin: strings.NewReader(""), Stdout: io.Discard, Stderr: io.Discard}).Sys()
}

// events stops the bus and returns the events of a kind.
func (b *box) events(k event.Kind) []event.Event {
	b.stop()
	var l []event.Event
	for _, e := range b.mem.Events() {
		if e.Kind == k {
			l = append(l, e)
		}
	}
	return l
}
