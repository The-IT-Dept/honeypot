package budget

import (
	"context"
	"net/netip"
	"sync"
	"time"
)

type beginKey struct{}

// begin is a list of what is to be done before the work of ctx, the innermost first.
type begin struct {
	f     func(context.Context) (context.Context, func())
	outer *begin
}

// WithBegin has f run at the beginning of each Work of ctx, before those given earlier. It may give the work a context
// that ends sooner, and what it returns runs at the end.
func WithBegin(ctx context.Context, f func(context.Context) (context.Context, func())) context.Context {
	outer, _ := ctx.Value(beginKey{}).(*begin)
	return context.WithValue(ctx, beginKey{}, &begin{f, outer})
}

// Alone takes from ctx the turn of a command that waits while something else, which takes its own, works for it.
func Alone(ctx context.Context) context.Context {
	return WithRest(ctx, nil, nil)
}

// tiredWork is the longest Work of a source that has used up its hour.
const tiredWork = 3 * time.Second

// Work runs f, which computes for a visitor outside the shell: the script of a page, a query, an EVAL. It begins when
// what the visitor asked for is in the log, waits for its turn, and has to end within most, or soon after the visitor has
// gone. f calls Rest with the context it gets, or writes to a Text of it.
func Work(ctx context.Context, most time.Duration, f func(context.Context)) {
	for b, _ := ctx.Value(beginKey{}).(*begin); b != nil; b = b.outer {
		var done func()
		if ctx, done = b.f(ctx); done != nil {
			defer done()
		}
	}
	h, rest := of(ctx).h, of(ctx).rest
	if rest != nil || h == nil || h.a == nil { // the shell's turn, or nobody's
		ctx, stop := context.WithTimeout(ctx, most)
		defer stop()
		f(ctx)
		return
	}
	r := h.a.turns.guest(h.from)
	if r.Tired() {
		most = min(most, tiredWork)
	}
	r.Enter(ctx)
	defer r.Leave()
	ctx, stop := context.WithTimeout(ctx, most) // which begins with the turn
	defer stop()
	rest = func() {
		if r.Due() {
			r.Leave()
			r.Enter(ctx)
		}
	}
	h.On()
	f(WithRest(ctx, rest, func() func() {
		if !r.Has() { // it is away already
			return func() {}
		}
		r.Leave()
		return func() { r.Enter(ctx) }
	}))
}

// Turn is Work for what goes on after it has computed, to talk to its visitor for as long as he likes: it has a turn, and
// lets go of it for good when leave is called, which has to be before anything is written to him. A turn that ctx has
// already stays as it is.
func Turn(ctx context.Context) (at context.Context, leave func()) {
	h := of(ctx).h
	if of(ctx).rest != nil || h == nil || h.a == nil {
		return ctx, func() {}
	}
	r := h.a.turns.guest(h.from)
	r.Enter(ctx)
	var mu sync.Mutex
	over := false
	rest := func() {
		mu.Lock()
		defer mu.Unlock()
		if !over && r.Due() {
			r.Leave()
			r.Enter(ctx)
		}
	}
	away := func() (back func()) {
		mu.Lock()
		defer mu.Unlock()
		if over || !r.Has() {
			return func() {}
		}
		r.Leave()
		return func() {
			mu.Lock()
			defer mu.Unlock()
			if !over {
				r.Enter(ctx)
			}
		}
	}
	return WithRest(ctx, rest, away), func() {
		mu.Lock()
		defer mu.Unlock()
		if !over {
			over = true
			r.Leave()
		}
	}
}

// Away gives up the turn of ctx, a Work's or a command's, while it waits for something else. Call what it returns after
// the wait.
func Away(ctx context.Context) (back func()) {
	still, in := Still(ctx), func() {}
	if away := of(ctx).away; away != nil {
		in = away()
	}
	return func() {
		in()
		still()
	}
}

func (t *Turns) runner(from netip.Prefix) *Runner { return &Runner{t: t, from: from} }

// guest is runner for what a service computes: whoever asks it has no login on the machine.
func (t *Turns) guest(from netip.Prefix) *Runner { return &Runner{t: t, from: from, guest: true} }
