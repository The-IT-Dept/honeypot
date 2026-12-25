package py

import (
	"math/big"
	"reflect"
	"runtime"
	"sync"
	"sync/atomic"

	"github.com/the-it-dept/honeypot/internal/budget"
)

const (
	maxMemory = 96 << 20 // bytes that the values of a program may take, where its visitor's share is not smaller
	maxOne    = 16 << 20 // and one string or number among them, or 32 for a list
	maxText   = maxOne
	maxSlots  = 2 << 20
	spare     = 1 << 20 // what there is left to say that there is no more
	slack     = 3 << 20 // what a small program may make before the first look
)

// charge counts n bytes before they are made. Nobody tells when a value is dropped, so all that is made counts as held
// until the program has made about twice what it held the last time that somebody looked: then look does again. So what
// a program has reserved from its visitor's share covers what it keeps, its garbage since that look, and what a function
// of Go's has in the making, which nothing of Python's refers to yet: that is making, and begins anew with each
// instruction.
func (t *Thread) charge(n int) {
	t.making += int64(n)
	if in := t.in; n < 0 || in.used+int64(n) > in.room && n > 0 {
		t.look(int64(n))
	} else {
		in.used += int64(n)
	}
	if n >= 16<<10 {
		collect(int64(n))
	}
}

// collect has the garbage collected each time that so many large values have been made, by all programs together, and
// keeps the one that makes them waiting meanwhile. What is made while Go collects counts as held, however soon it is
// dropped, and Go lets the heap grow to twice what is held before it begins again: s[::-1] in a loop took it to 800 MB.
func collect(n int64) {
	if n >= 16<<10 && large.Add(n) > 64<<20 {
		collecting.Lock()
		defer collecting.Unlock()
		if large.Load() > 64<<20 { // or somebody else has done it
			runtime.GC()
			large.Store(0)
		}
	}
}

// keep is charge for what stays in the making through the rounds of each. The rest of the instruction may take it back.
func (t *Thread) keep(n int) {
	if n > 0 {
		t.charge(n)
		t.making -= int64(n) - 1
	}
	t.kept += int64(n)
}

// note counts what cannot be refused: the exceptions that say that there is no more memory, for one.
func (t *Thread) note(n int) { t.in.used += int64(n) }

// dropped takes back what charge(n) was for, in the same instruction and by who knows that nothing has it any more.
func (t *Thread) dropped(n int) {
	t.making -= int64(n)
	t.in.used -= int64(n)
}

// root lets look see v, which a function of Go's is filling, until the end of the instruction.
func (t *Thread) root(v Value) {
	t.roots = append(t.roots, v)
	t.making++ // so that the end of the instruction notices
}

// round ends one of a loop's: what was made in it has been dropped, or is in something that look can see. making and roots
// are what there were before the first.
func (t *Thread) round(making int64, roots int) {
	if t.making != making {
		t.making = making + 1
		t.unroot(roots)
	}
}

func (t *Thread) unroot(n int) {
	if len(t.roots) > n {
		clear(t.roots[n:])
		t.roots = t.roots[:n]
	}
}

// holder is a list of one place that look sees until the end of the instruction, for a result that rounds of each work on.
func (t *Thread) holder(v Value) []Value {
	l := &List{l: []Value{v}}
	t.root(l)
	return l.l
}

// got is about a value that a function of Python's gave one of Go's, which may keep it.
func (t *Thread) got(v Value) {
	switch x := v.(type) {
	case nil, noneT, bool, int64, float64, *Type:
	case string:
		t.making += int64(len(x)) + 1
	case Bytes:
		t.making += int64(len(x)) + 1
	default:
		t.root(v)
	}
}

// boxed charges the box that a value is in, which nothing else does. was is what had been used before.
func (t *Thread) boxed(v Value, was int64) {
	n := int64(48)
	switch x := v.(type) {
	case nil, noneT, bool, *Type, *Builtin, *Module, *Function, *Object, *List, *Tuple, *Dict, *Set: // charged where they are made
		return
	case int64:
		if uint64(x) < 256 {
			return
		}
		n = 8
	case float64:
		n = 8
	case string:
		n = 16 + int64(min(len(x), 4096))
	case Bytes:
		n = 16 + int64(min(len(x), 4096))
	default:
		if r := reflect.TypeOf(v); r.Kind() == reflect.Pointer {
			n = max(n, int64(r.Elem().Size()))
		}
	}
	if n -= max(0, t.in.used-was); n > 0 {
		t.charge(int(n))
	}
}

// result is boxed for what a function of Go's gave back: a large string of it may be a new one.
func (t *Thread) result(v Value, was int64) {
	n := 0
	switch x := v.(type) {
	case string:
		n = len(x)
	case Bytes:
		n = len(x)
	case *Tuple:
		n = 48 + 16*len(x.l)
	case *List, *Object, *Dict, *Set:
		n = 48
	}
	if n < 48 {
		t.boxed(v, was)
	} else if n -= int(max(0, t.in.used-was)); n > 0 {
		t.charge(n)
	}
}

// look finds out how much the program really holds.
func (t *Thread) look(n int64) {
	in := t.in
	if n >= 0 && n <= maxMemory {
		w := &weigher{most: maxMemory, t: t}
		held := in.walk(w)
		if in.child {
			held -= min(w.texts, alike)
		}
		if held <= maxMemory && len(in.lent) > 0 {
			in.regain(w.walk)
		}
		if held <= maxMemory {
			in.forget(w.walk)
		}
		for _, x := range in.threads {
			held += x.making + x.kept
		}
		if in.used = held; held <= maxMemory && in.reserve(held) {
			in.full = 0
			return
		}
	}
	t.making -= n
	in.used -= n
	// There is a little for whoever catches it, and he that makes more each time comes to an end of that too.
	if in.full == 0 {
		in.full = max(in.used, in.charged)
	}
	in.room = min(max(in.used, in.charged)+spare, in.full+8*spare)
	t.raise(MemoryError, "")
}

// forget drops the classes that the walk did not come to from the lists of what came of their bases, as they are weak.
func (in *Interp) forget(walk uint32) {
	for b, l := range in.subs {
		l = without(l, func(c *Type) bool { return !c.builtin && !c.mark.seen(walk) })
		if in.subs[b] = l; len(l) == 0 {
			delete(in.subs, b)
		}
	}
}

// without is l less what is to go. It leaves l alone, as the look that asks for it may be on behalf of whoever is just
// about to put something into l.
func without[T any](l []T, goes func(T) bool) []T {
	n := 0
	for _, x := range l {
		if goes(x) {
			n++
		}
	}
	if n == 0 {
		return l
	}
	kept := make([]T, 0, len(l)-n)
	for _, x := range l {
		if !goes(x) {
			kept = append(kept, x)
		}
	}
	return kept
}

// reserve takes held bytes from the visitor's share, and as many more as the program may make before the next look.
func (in *Interp) reserve(held int64) bool {
	hold := budget.From(in.os.Ctx)
	more := max(held, slack)
	if in.child || in.parent { // there are others that need some of it
		more = max(held/4, few)
	}
	want := min(held+more, maxMemory)
	switch {
	case in.charged > want+8<<20:
		hold.Release(in.charged - want)
		in.charged = want
	case in.charged >= want:
	case hold.Charge(want-in.charged) == nil:
		in.charged = want
	default: // near the end of the share: as much as there is, or it would look again after each few bytes
		for more = min(more/2, held/2+few); held+more > in.charged; more /= 2 {
			if hold.Charge(held+more-in.charged) == nil {
				in.charged = held + more
			} else if more < 64<<10 {
				if held > in.charged {
					return false
				}
				break
			}
		}
	}
	in.room = in.charged
	return true
}

// trim gives back what a program that is about to wait for a long time has reserved and does not hold.
func (in *Interp) trim(t *Thread) {
	w := &weigher{most: maxMemory, t: t}
	held := in.walk(w)
	if in.child {
		held -= min(w.texts, alike)
	}
	if in.used = held; in.charged > held+few/4 {
		budget.From(in.os.Ctx).Release(in.charged - held - few/4)
		in.charged = held + few/4
		in.room = in.charged
	}
}

// mark is part of whatever a walk may come to more than once: it has the number of the walk that saw it last. Programs
// share some of what they are made of, and walk at the same time.
type mark struct{ at uint32 }

var walks atomic.Uint32

var (
	collecting sync.Mutex
	large      atomic.Int64
)

// fresh reports whether this walk is here for the first time, and notes it.
func (m *mark) fresh(walk uint32) bool {
	if atomic.LoadUint32(&m.at) == walk {
		return false
	}
	atomic.StoreUint32(&m.at, walk)
	return true
}

func (m *mark) seen(walk uint32) bool { return atomic.LoadUint32(&m.at) == walk }

// weigher goes through what a program can reach. It takes no memory of its own worth speaking of: of a list it keeps what
// is left to do.
type weigher struct {
	in      *Interp
	t       *Thread // if set, looks whether it is to end
	walk    uint32
	n, most int64
	texts   int64 // of n, that of strings
	lists   [][]Value
	todo    []Value
	rare    map[any]struct{} // what has no mark
	each    func(Value)      // if set, is told of all of them
	looks   uint32
}

// weigh is about how many bytes the program's values take, or something over most.
func (in *Interp) weigh(most int64) int64 { return in.walk(&weigher{most: most}) }

// walk is weigh that also says what the program can reach: that has the mark of w.walk after it.
func (in *Interp) walk(w *weigher) int64 {
	w.in, w.walk = in, walks.Add(1)
	w.roots()
	if in.sweeping == nil { // or else it is to find those that nobody has any more
		for _, o := range in.named {
			w.add(o)
		}
		for _, r := range in.weaks {
			w.add(r.to)
		}
	}
	for w.n <= w.most {
		if w.looks++; w.looks&1023 == 0 && w.t != nil {
			w.t.stopped()
		}
		if k := len(w.todo); k > 0 {
			v := w.todo[k-1]
			w.todo[k-1] = nil
			w.todo = w.todo[:k-1]
			w.value(v)
		} else if k := len(w.lists); k > 0 {
			l := w.lists[k-1]
			most := min(len(l), 64)
			if w.lists[k-1] = l[most:]; most == len(l) {
				w.lists[k-1] = nil
				w.lists = w.lists[:k-1]
			}
			for _, v := range l[:most] {
				w.part(v)
			}
		} else {
			break
		}
	}
	return w.n
}

// roots are what a program reaches everything from.
func (w *weigher) roots() {
	in := w.in
	w.dict(in.modules)
	w.dict(in.codecSeen)
	w.dict(in.csv)
	w.list(in.codecs)
	w.n += 4096 * int64(len(in.closers))
	w.list(in.stdio[:])
	for b := range in.dirty {
		w.add(b)
	}
	w.list(in.asyncHooks[:])
	for _, v := range in.signals {
		w.part(v)
	}
	for _, v := range in.errHandlers {
		w.part(v)
	}
	for _, v := range in.inner {
		w.part(v)
	}
	for _, l := range in.subs {
		w.n += 8 * int64(cap(l))
	}
	w.n += 48 * int64(cap(in.atexit))
	for _, h := range in.atexit {
		w.add(h.f)
		w.list(h.a)
		w.kw(h.kw)
	}
	for i := range in.atFork {
		w.list(in.atFork[i][:])
	}
	for _, t := range in.threads {
		if t != in.sweeping { // a function of Go's that another thread calls may hold what was on its stack
			for f := t.frame; f != nil; f = f.back {
				w.list(f.stack[len(f.stack):cap(f.stack)])
			}
		}
		w.list(t.roots)
		w.frame(t.frame)
		w.add(t.ctx)
		w.n += 4 * int64(cap(t.idx.at))
		if n := len(t.idx.s); n > 1<<16 { // nobody else may have it any more
			w.n += int64(n)
		}
		for x := t.exc; x != nil; x = x.prev {
			if x.val != nil {
				w.add(x.val)
			}
		}
	}
}

func (w *weigher) add(v Value) {
	if v != nil {
		w.todo = append(w.todo, v)
	}
}

// part weighs a value that is in a slot which has been counted.
func (w *weigher) part(v Value) {
	switch x := v.(type) {
	case nil, noneT, bool:
	case int64:
		if uint64(x) >= 256 {
			w.n += 8
		}
	case float64:
		w.n += 8
	case string:
		w.n += 24 + int64(len(x))
		w.texts += 24 + int64(len(x))
	default:
		w.todo = append(w.todo, v)
	}
}

func (w *weigher) list(l []Value) {
	if w.n += 16 * int64(cap(l)); len(l) > 0 {
		w.lists = append(w.lists, l)
	}
}

func (w *weigher) tuple(x *Tuple) {
	if x != nil {
		w.add(x)
	}
}

func (w *weigher) kw(kw *Kw) {
	if kw != nil {
		w.n += 16 * int64(cap(kw.k))
		w.list(kw.v)
	}
}

func (w *weigher) dict(d *Dict) {
	if d == nil || !d.fresh(w.walk) {
		return
	}
	if w.each != nil {
		w.each(d)
	}
	w.entries(d)
}

func (w *weigher) entries(d *Dict) {
	w.n += 48 + int64(cap(d.ents))*48
	if d.idx != nil {
		w.n += 32 + int64(len(d.idx.at))*8
	}
	for i := range d.ents {
		e := &d.ents[i]
		w.part(e.k)
		w.part(e.v)
		switch n := e.n.(type) {
		case tupKey:
			w.n += 24 + int64(len(n))
		case bigKey:
			w.n += 24 + int64(len(n))
		case hashKey:
			w.n += 16
		}
	}
}

func (w *weigher) frame(f *Frame) {
	for ; f != nil && f.fresh(w.walk); f = f.back {
		w.n += 256
		w.list(f.locals)
		w.list(f.stack)
		w.add(f.made)
		w.add(f.space)
		w.dict(f.names)
		w.dict(f.globals)
		w.dict(f.extra)
		w.add(f.code)
		if f.fn != nil {
			w.add(f.fn)
		}
		if f.gen != nil {
			w.add(f.gen)
		}
	}
}

func (w *weigher) code(c *Code) {
	if c.src != nil && c.src.lib || !c.fresh(w.walk) { // all programs share the library
		return
	}
	w.n += 320 + 12*int64(cap(c.ins)) + 8*int64(cap(c.hs)) + 24*int64(cap(c.poss)) + 16*int64(cap(c.names)+cap(c.vars))
	for _, k := range c.kws {
		w.n += 24 + 16*int64(cap(k))
	}
	w.list(c.consts)
	if s := c.src; s != nil && s.fresh(w.walk) {
		w.n += int64(len(s.text))
	}
}

// value weighs one of the todo.
func (w *weigher) value(v Value) {
	switch x := v.(type) {
	case nil, noneT, bool, int64, float64, notImplT, ellipsis, complex128, Range, *Builtin, *getset:
		w.n += 32
		return
	case string:
		w.n += 24 + int64(len(x))
		return
	case Bytes:
		w.n += 24 + int64(len(x))
		return
	case *big.Int:
		w.n += 40 + int64(x.BitLen()/8)
		return
	case *Dict:
		w.dict(x)
		return
	case *Code:
		w.code(x)
		return
	case *Type:
		if x == nil || x.builtin {
			return
		}
	case *Frame:
		w.frame(x)
		return
	}
	if m, ok := v.(interface{ fresh(walk uint32) bool }); !ok {
		if _, ok := w.rare[v]; ok {
			return
		}
		if w.rare == nil {
			w.rare = map[any]struct{}{}
		}
		w.rare[v] = struct{}{}
	} else if !m.fresh(w.walk) {
		return
	}
	if w.each != nil {
		w.each(v)
	}
	w.n += 48
	switch x := v.(type) {
	case *List:
		w.list(x.l)
	case *Tuple:
		w.list(x.l)
	case *Set:
		w.entries(&x.d)
	case *ByteArray:
		w.n += int64(cap(x.b))
	case *Object:
		if w.n += 24; !x.cls.builtin && !x.cls.mark.seen(w.walk) {
			w.add(x.cls)
		}
		w.dict(x.dict)
		w.dict(x.slots)
		w.add(x.val)
	case *Type:
		w.n += 224 + 8*int64(cap(x.bases)+cap(x.mro)+cap(x.subs))
		if n := int64(len(x.seen)); n > 0 {
			w.n += 320 + 80*n
		}
		w.dict(x.dict)
		if x.meta != nil {
			w.add(x.meta)
		}
		for _, k := range x.bases {
			w.add(k)
		}
	case *Module:
		w.dict(x.d)
	case *Function:
		w.n += 128 + 8*int64(cap(x.closure))
		w.dict(x.globals)
		w.dict(x.dict)
		w.dict(x.kwdefs)
		w.dict(x.ann)
		w.list(x.defs)
		if doc, ok := x.doc.(string); !ok || !x.code.src.lib || doc != x.code.doc {
			w.part(x.doc)
		}
		w.code(x.code)
		for _, c := range x.closure {
			w.add(c)
		}
		if x.params != nil {
			w.add(x.params)
		}
	case *cell:
		w.part(x.v)
	case *Method:
		w.part(x.fn)
		w.part(x.self)
	case *Slice:
		w.part(x.lo)
		w.part(x.hi)
		w.part(x.step)
	case *Gen:
		w.n += 160
		w.frame(x.frame)
		w.add(x.finalize)
		if x.exc.val != nil {
			w.add(x.exc.val)
		}
	case *Iter:
		w.n += 160 + int64(x.size)
		w.add(x.at)
	case *Exc:
		w.n += 80 + 80*int64(len(x.f))
		w.tuple(x.args)
		for _, y := range x.f {
			w.part(y)
		}
		if x.context != nil {
			w.add(x.context)
		}
		if x.cause != nil {
			w.add(x.cause)
		}
		w.trace(x.tb)
	case *Traceback:
		w.n += 48
		w.frame(x.frame)
		w.trace(x.next)
	case *memView:
		w.n += 64
		if w.add(x.of); x.stray() {
			w.add(x.all)
		}
	case *mapProxy:
		w.dict(x.d)
	case *dictView:
		w.dict(x.d)
	case *Property:
		w.n += 32
		w.part(x.get)
		w.part(x.set)
		w.part(x.del)
		w.part(x.doc)
	case *StaticMethod:
		w.part(x.fn)
	case *ClassMethod:
		w.part(x.fn)
	case *super:
		w.part(x.obj)
	case *alias:
		w.add(x.origin)
		w.tuple(x.args)
	case *union:
		w.tuple(x.args)
	case interface{ weight(w *weigher) int }:
		w.n += int64(x.weight(w))
	default: // a lock, a file, an entry of a directory
		w.n += 256
	}
}

func (w *weigher) trace(b *Traceback) {
	for ; b != nil && b.fresh(w.walk); b = b.next {
		w.n += 96
		w.frame(b.frame)
	}
}
