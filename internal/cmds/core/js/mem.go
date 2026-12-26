package js

import (
	"errors"
	"math/big"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
)

const (
	maxMemory = 96 << 20 // bytes that the values of a program may take, where its visitor's share is not smaller
	maxText   = 16 << 20 // and one string among them
	slack     = 3 << 20  // what a small program may make before the first look
	few       = 256 << 10

	quick     = 200 << 20 // steps, after which a loop without end goes on but costs little
	slowStep  = 1 << 20
	slowPause = 100 * time.Millisecond
)

// The ways in which a program ends before its end.
type (
	outOfMemory struct{}
	gone        struct{ status int } // the visitor left, or somebody stopped it
	exits       struct{ status int }
	thrown      struct{ v any } // what throw threw, on its way to a catch
)

// step counts n small pieces of work.
func (in *Interp) step(n int) {
	if in.ticks += n; in.ticks >= 1024 || budget.Tight() {
		in.tick()
	}
}

func (in *Interp) tick() {
	before := in.steps
	in.steps += int64(in.ticks)
	in.ticks = 0
	if budget.Rest(in.os.Ctx) != nil {
		panic(gone{130})
	}
	if !in.until.IsZero() && in.Now().After(in.until) {
		in.until = time.Time{}
		panic(in.coded(in.p.err, "ERR_SCRIPT_EXECUTION_TIMEOUT", "Script execution timed out after "+in.lateBy+"ms"))
	}
	if in.steps > quick && before/slowStep != in.steps/slowStep {
		in.os.Sleep(slowPause)
		if budget.Rest(in.os.Ctx) != nil {
			panic(gone{130})
		}
	}
}

// charge counts n bytes before they are made. Nobody tells when a value is dropped, so all that is made counts as held
// until the program has made about twice what it held when somebody last looked: then look does again. What a function
// of ours has in the making is not in any variable yet, and counts until it is done.
func (in *Interp) charge(n int) {
	in.step(n / 256)
	in.making += int64(n)
	if in.used += int64(n); in.used > in.room {
		in.look()
	}
	if n >= 16<<10 {
		collect(int64(n))
	}
}

// sized is charge for a text, or for bytes in one piece.
func (in *Interp) sized(n int) {
	if n > maxText || n < 0 {
		panic(outOfMemory{})
	}
	in.charge(n)
}

var (
	collecting sync.Mutex
	large      atomic.Int64
	walks      atomic.Uint32
)

// collect has the garbage collected each time that so many large values have been made, by all programs together: Go lets
// the heap grow to twice what is held before it begins.
func collect(n int64) {
	if large.Add(n) > 64<<20 {
		collecting.Lock()
		defer collecting.Unlock()
		if large.Load() > 64<<20 {
			runtime.GC()
			large.Store(0)
		}
	}
}

func (in *Interp) build() *budget.Text {
	return budget.NewText(in.os.Ctx, maxText, func(err error) {
		if !errors.Is(err, budget.ErrLong) && !errors.Is(err, budget.ErrSpent) {
			panic(gone{130})
		}
		panic(outOfMemory{})
	})
}

func (in *Interp) built(b *budget.Text) string {
	s := b.String()
	in.charge(len(s))
	return s
}

// look finds out what the program really holds, and takes as much from its visitor's share.
func (in *Interp) look() {
	in.used = in.weigh() + in.fixed + in.making
	if in.used > maxMemory || !in.reserve(max(slack, in.used)) {
		panic(outOfMemory{})
	}
}

// rest gives back what the program does not hold, for it is about to wait: there may be hundreds that do.
func (in *Interp) rest() {
	if in.charged < few*2 || in.charged-in.used < few/2 {
		return
	}
	in.used = in.weigh() + in.fixed + in.making
	if in.used <= maxMemory {
		in.reserve(few / 4)
	}
}

// reserve takes what the program holds from its visitor's share, and more for what it makes before the next look, but
// leaves half as much again: a text in the making and a command that it starts are charged apart from it.
func (in *Interp) reserve(more int64) bool {
	hold := budget.From(in.os.Ctx)
	if in.charged > in.used {
		hold.Release(in.charged - in.used)
		in.charged = in.used
	}
	for more = min(more, maxMemory+few-in.used); hold.Charge(in.used+more+more/2-in.charged) != nil; more /= 2 {
		if more < 64<<10 { // the end of the share
			in.room = in.charged
			return in.used <= in.charged
		}
	}
	hold.Release(more / 2)
	in.charged = in.used + more
	in.room = in.charged
	return true
}

// weigher goes through what a program can reach.
type weigher struct {
	walk uint32
	n    int64
	todo []*Object
	more []any // scopes, coroutines and whatever else is no object
	seen map[any]bool
}

func (w *weigher) add(v any) {
	switch x := v.(type) {
	case nil, nullT, bool, holeT, unsetT:
	case float64:
		w.n += 8
	case string:
		w.n += 16 + int64(len(x))
	case *Symbol:
		w.n += 32 + int64(len(x.desc))
	case *big.Int:
		w.n += 48 + int64(x.BitLen()/8)
	case *Object:
		if x != nil && x.at != w.walk {
			x.at = w.walk
			w.n += 144 + int64(cap(x.props))*72 + int64(len(x.index))*40 + int64(cap(x.arr))*16
			w.todo = append(w.todo, x)
		}
	case *scope:
		for ; x != nil && x.at != w.walk; x = x.up {
			x.at = w.walk
			w.n += 64 + int64(cap(x.v))*16
			w.more = append(w.more, x)
		}
	case *abuf:
		if x != nil && x.at != w.walk {
			x.at = w.walk
			w.n += 48 + int64(cap(x.b))
		}
	case *coro:
		if x != nil && !w.seen[x] {
			w.seen[x] = true
			w.more = append(w.more, x)
		}
	default:
		if !w.seen[v] {
			w.seen[v] = true
			w.more = append(w.more, v)
		}
	}
}

func (w *weigher) adds(l []any) {
	for _, v := range l {
		w.add(v)
	}
}

func (w *weigher) frame(f *frame) {
	w.n += 240 + int64(cap(f.st))*16 + int64(cap(f.tries))*32
	w.adds(f.st[:cap(f.st)]) // what was taken off is held until something else is there
	w.add(f.this)
	w.add(f.sc)
	w.lex(f.lex)
}

func (w *weigher) lex(x *lex) {
	if x != nil && x.at != w.walk {
		x.at = w.walk
		w.n += 96 + int64(cap(x.args))*16
		w.add(x.this)
		w.add(x.fn)
		w.add(x.target)
		w.adds(x.args)
	}
}

func (w *weigher) inside(v any) {
	switch x := v.(type) {
	case *scope:
		w.adds(x.v)
	case *fn:
		w.n += 160
		if x.c == nil || x.name != x.c.name { // it was made while the program ran
			w.n += int64(len(x.name))
		}
		w.add(x.sc)
		w.lex(x.lex)
		w.add(x.home)
		w.add(x.fields)
		w.add(x.bound)
		if x.proxy != nil {
			x.proxy.weigh(w)
		}
		w.add(x.this)
		w.adds(x.args)
	case *view:
		w.n += 48
		w.add(x.buf)
		w.add(x.of)
	case *table:
		w.n += 64 + int64(cap(x.l))*40 + int64(len(x.m))*56
		for i := range x.l {
			w.add(x.l[i].k)
			w.add(x.l[i].v)
		}
	case *promise:
		w.n += 96 + int64(cap(x.waits))*64
		w.add(x.v)
		for _, t := range x.waits {
			w.add(t.ok)
			w.add(t.bad)
			w.add(t.p)
			w.add(t.co)
			w.add(t.around)
		}
	case *coro:
		w.n += 128 + int64(cap(x.queue))*48
		if x.f != nil {
			w.frame(x.f)
		}
		w.add(x.o)
		w.add(x.p)
		for _, q := range x.queue {
			w.add(q.v)
			w.add(q.p)
		}
	case *returning:
		w.add(x.v)
	case *iter:
		w.n += 96
		w.add(x.arr)
		w.add(x.o)
		w.add(x.next)
		w.add(x.s)
		w.n += int64(cap(x.keys)) * 24
		for _, k := range x.keys {
			w.n += int64(len(k.s))
		}
	case *regex:
		w.n += 160 + int64(len(x.src))
		w.add(x.p)
	case *rprog: // which takes far more than its text
		w.n += int64(cap(x.ins)) * 72
		for i := range x.ins {
			if s := x.ins[i].set; s != nil {
				w.n += 104 + int64(cap(s.l))*4 + int64(cap(s.tables)+cap(s.none))*8
			}
		}
	case interface{ weigh(*weigher) }:
		x.weigh(w)
	case string, float64, bool, *big.Int, *Symbol:
		w.add(v)
	}
}

func (in *Interp) weigh() int64 {
	w := &weigher{walk: walks.Add(1), seen: map[any]bool{}}
	for f := in.f; f != nil; f = f.up {
		w.frame(f)
	}
	for _, v := range in.p.all {
		w.add(v)
	}
	w.add(in.global)
	w.adds(in.held)
	w.adds(in.emitted[:])
	w.add(in.around)
	w.n += int64(in.takenOf)
	for _, s := range in.seen {
		w.n += int64(len(s.s) + 2*cap(s.u))
	}
	for _, t := range in.jobs {
		w.n += 64
		w.job(t)
	}
	for _, t := range in.ticksNext {
		w.job(t)
	}
	for _, t := range in.timers {
		w.n += 64
		w.job(t.job)
		w.add(t.o)
	}
	for _, t := range in.soon {
		w.job(t)
	}
	for _, x := range in.watched {
		w.n += 64
		w.add(x.o)
		w.add(x.reads)
		if l, ok := x.writes.([]any); ok {
			w.adds(l)
		}
	}
	for _, m := range in.modules {
		w.add(m)
	}
	for _, u := range in.units {
		w.add(u.ns)
		w.add(u.wait)
		w.add(u.err)
	}
	for _, c := range in.kids {
		w.n += 64
		w.add(c.then)
	}
	for _, o := range in.unheard {
		w.add(o)
	}
	for n := 0; len(w.todo)+len(w.more) > 0 && w.n <= 2*maxMemory; n++ {
		if n&4095 == 0 && budget.Rest(in.os.Ctx) != nil {
			panic(gone{130})
		}
		if len(w.more) > 0 {
			v := w.more[len(w.more)-1]
			w.more = w.more[:len(w.more)-1]
			w.inside(v)
			continue
		}
		o := w.todo[len(w.todo)-1]
		w.todo = w.todo[:len(w.todo)-1]
		w.add(o.proto)
		w.adds(o.arr)
		for i := range o.props {
			p := &o.props[i]
			if w.n += int64(len(p.k.s)); p.k.y != nil {
				w.add(p.k.y)
			}
			w.add(p.v)
			w.add(p.get)
			w.add(p.set)
		}
		if o.in != nil {
			w.inside(o.in)
		}
	}
	return w.n
}

func (w *weigher) job(j job) {
	w.add(j.around)
	w.add(j.f)
	w.adds(j.a)
	w.add(j.co)
	w.add(j.p)
}
