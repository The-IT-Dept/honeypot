package pl

import (
	"errors"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/the-it-dept/honeypot/internal/budget"
)

const (
	maxMemory = 96 << 20 // bytes that the values of a program may take, where its visitor's share is not smaller
	maxText   = 16 << 20 // and one string among them
	maxSlots  = 2 << 20  // elements of one array
	slack     = 3 << 20  // what a small program may make before the first look
	few       = 256 << 10
)

// charge counts n bytes before they are made. Nobody tells when a value is dropped, so all that is made counts as held
// until the program has made about twice what it held when somebody last looked: then look does again. What an
// instruction has in the making is not in any variable yet, and counts until the next one.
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

// sized is charge for a string.
func (in *Interp) sized(n int) {
	if n > maxText || n < 0 {
		panic(outOfMemory{})
	}
	in.charge(n)
}

// part is s[from:to], and by itself where that is little of a long text: a variable with ten bytes in it is not to hold
// on to the megabytes they came from.
func (in *Interp) part(s string, from, to int) string {
	if to-from < len(s)/2 && len(s) > 256 {
		in.charge(to - from)
		return strings.Clone(s[from:to])
	}
	return s[from:to]
}

var (
	collecting sync.Mutex
	large      atomic.Int64
	walks      atomic.Uint32
)

// collect has the garbage collected each time that so many large values have been made, by all programs together. Go lets
// the heap grow to twice what is held before it begins, which is too much where a loop makes megabytes in each round.
func collect(n int64) {
	if large.Add(n) > 64<<20 {
		collecting.Lock()
		defer collecting.Unlock()
		if large.Load() > 64<<20 { // or somebody else has done it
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
	in.used = in.weigh() + in.fixed + in.making + in.held
	if in.used > maxMemory || !in.reserve(max(slack, in.used)) {
		panic(outOfMemory{})
	}
}

// rest gives back what the program does not hold, for it is about to wait: there may be hundreds that do.
func (in *Interp) rest() {
	if in.charged < few*2 || in.charged-in.used < few/2 {
		return
	}
	in.used = in.weigh() + in.fixed + in.making + in.held
	if in.used <= maxMemory {
		in.reserve(few / 4)
	}
}

func (in *Interp) reserve(more int64) bool {
	hold := budget.From(in.os.Ctx)
	if in.kin { // there are others that need some of it
		more = min(more, max(in.used/4, 2*few))
	}
	want := min(in.used+more, maxMemory+few)
	switch {
	case in.charged > want:
		hold.Release(in.charged - want)
		in.charged = want
	case in.charged < want && hold.Charge(want-in.charged) == nil:
		in.charged = want
	case in.charged < want: // near the end of the share: as much as there is
		for ; in.used+more > in.charged; more /= 2 {
			if hold.Charge(in.used+more-in.charged) == nil {
				in.charged = in.used + more
			} else if more < 64<<10 {
				if in.used > in.charged {
					return false
				}
				break
			}
		}
	}
	in.room = in.charged
	return true
}

func (m *mark) first(walk uint32) bool {
	if m.at == walk {
		return false
	}
	m.at = walk
	return true
}

// weigher goes through what a program can reach.
type weigher struct {
	walk uint32
	text map[any]bool // the protos and patterns seen: processes that forked have them in common, so they bear no mark
	n    int64
	todo []any
}

func (w *weigher) add(v any) {
	switch x := v.(type) {
	case nil:
	case string:
		w.n += int64(len(x))
	case *strbuf:
		w.n += int64(cap(x.b) + len(x.s))
	case *cell:
		if x != nil && x.first(w.walk) {
			w.n += 48
			if x.x != nil {
				w.n += 48
				if m := x.x.m; m != nil {
					w.n += 80
					w.arr(m.a)
					if m.c != nil {
						w.todo = append(w.todo, m.c)
					}
				}
			}
			switch y := x.v.(type) {
			case string:
				w.n += 16 + int64(len(y))
			case nil:
			case int64, float64, uint64:
				w.n += 8
			default:
				w.todo = append(w.todo, y)
			}
		}
	case sref:
		w.n += 8
		w.todo = append(w.todo, x.c)
	case *arr:
		w.arr(x)
	case *hash:
		if x != nil && x.first(w.walk) {
			w.n += 120 + int64(cap(x.ents))*24 + int64(len(x.m))*48
			w.todo = append(w.todo, x)
		}
	case *code:
		if x != nil && x.first(w.walk) {
			w.n += 160 + int64(len(x.caps))*16
			w.todo = append(w.todo, x.caps...)
			w.todo = append(w.todo, x.value)
			w.proto(x.p)
		}
	case *regex:
		if x != nil && x.first(w.walk) {
			w.n += 120 + int64(len(x.src))
			w.prog(x.p)
		}
	case globVal:
		w.add(x.g)
	case *glob:
		if x != nil && x.first(w.walk) {
			w.n += 160 + int64(len(x.name))
			w.todo = append(w.todo, x.sv, x.av, x.hv, x.cv)
			if x.io != nil {
				w.n += 200 + int64(cap(x.io.buf)+cap(x.io.out)+len(x.io.names)*24)
				w.todo = append(w.todo, x.io.to)
			}
		}
	}
}

func (w *weigher) proto(p *proto) {
	if p != nil && !w.text[p] {
		w.text[p] = true
		w.n += p.size
	}
}

func (w *weigher) prog(p *prog) {
	if p != nil && !w.text[p] {
		w.text[p] = true
		w.n += int64(p.size())
	}
}

func (w *weigher) arr(x *arr) {
	if x != nil && x.first(w.walk) {
		w.n += 64 + int64(cap(x.l))*8
		w.todo = append(w.todo, x)
	}
}

func (in *Interp) weigh() int64 {
	w := &weigher{walk: walks.Add(1), text: map[any]bool{}}
	add := func(l []any) {
		w.n += int64(cap(l)) * 16
		for _, v := range l {
			w.add(v)
		}
	}
	add(in.stack)
	for _, f := range in.frames {
		w.n += 200
		add(f.pad)
		w.arr(f.args)
		w.add(f.sub)
		w.proto(f.p)
		for _, b := range f.blocks {
			if w.n += 96; b.it != nil {
				w.n += 120
				add(b.it.l)
				add(b.it.out)
				w.arr(b.it.of)
			}
			if b.m != nil {
				w.n += int64(len(b.m.s))
			}
		}
	}
	w.n += int64(cap(in.undo)) * 104
	for _, u := range in.undo {
		w.add(u.c)
		w.add(u.v)
	}
	for _, p := range in.units {
		add(p)
	}
	for _, g := range in.globs {
		w.add(g)
	}
	for _, c := range in.ends {
		w.add(c)
	}
	for _, c := range in.consts {
		w.add(c)
	}
	w.n += in.cached + int64(cap(in.flips))*8
	w.prog(in.last)
	if in.m != nil {
		w.n += int64(len(in.m.s))
	}
	in.all(w)
	return w.n
}

// all goes on until there is nothing more to go through.
func (in *Interp) all(w *weigher) {
	for n := 0; len(w.todo) > 0 && w.n <= 2*maxMemory; n++ {
		if n&4095 == 0 && budget.Rest(in.os.Ctx) != nil {
			panic(gone{130})
		}
		v := w.todo[len(w.todo)-1]
		w.todo = w.todo[:len(w.todo)-1]
		switch x := v.(type) {
		case *arr:
			if x != nil {
				for _, c := range x.l {
					w.add(c)
				}
			}
		case *hash:
			if x != nil {
				for _, e := range x.ents {
					w.n += int64(len(e.k))
					w.add(e.c)
				}
			}
		default:
			w.add(v)
		}
	}
}
