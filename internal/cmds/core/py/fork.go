package py

import (
	"maps"
	"runtime"
	"slices"
	"sync/atomic"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/cmds/core/unix"
	"github.com/the-it-dept/honeypot/internal/shell"
)

// This file is os.fork. The child gets a copy of everything the program can reach, and goes on from the frames of the
// thread that forked. What Go does not copy, the closures of iterators, is made again by a function of their own.

type copier struct {
	t        *Thread // that forks
	from, to *Interp
	seen     map[any]any
	todo     []func()
	loose    []func(os *unix.Proc) // what is to close with the child's values, once its process is there
}

const (
	few   = 512 << 10 // how many bytes a program and its child may make before they look
	alike = 1 << 20   // how many of the child's strings are taken to be those of its parent, which they share
)

// fork makes a child, in which child gives what the call returns. The parent gets the child's id.
func (t *Thread) fork(child func(t *Thread) Value) Value {
	in := t.in
	in.parent = true
	hooks := func(i int) {
		for _, h := range in.atFork {
			if h[i] != nil && h[i] != None {
				t.catch(func() { t.call(h[i], nil, nil) })
			}
		}
	}
	slices.Reverse(in.atFork)
	hooks(0)
	slices.Reverse(in.atFork)
	w := &weigher{most: maxMemory, t: t}
	held := in.walk(w)
	own := held - min(w.texts, alike) // what the child has of its own
	hold := budget.From(in.os.Ctx)
	if in.used = held; in.charged > held+few { // the child needs it more than the garbage to come
		hold.Release(in.charged - held - few)
		in.charged = held + few
		in.room = in.charged
	}
	most := held + held/4 // while the copy is made: what tells which values are there already takes a quarter of it
	if hold.Charge(most) != nil {
		t.throw(osError(12))
	}
	given := false
	give := func() {
		if !given {
			given = true
			hold.Release(most)
		}
	}
	defer give()
	c := &copier{t: t, from: in, seen: make(map[any]any, 4096)}
	k := c.thread(t)
	files := c.loose
	give()
	pid, err := in.os.Fork(t.joinedBy(in.Whole, " "), func(q *unix.Proc) int {
		k.in.os = q
		for _, f := range files {
			f(q)
		}
		files = nil
		k.in.first = k
		k.in.used, k.in.room = own, 0
		if budget.From(q.Ctx).Charge(own+few/4) == nil {
			k.in.charged = own + few/4
			k.in.room = k.in.charged
		}
		return k.goOn(child)
	})
	t.check(err)
	hooks(2)
	return int64(pid)
}

// goOn goes on after a fork, in the child.
func (t *Thread) goOn(child func(t *Thread) Value) int {
	in := t.in
	top, entries, exc := t.frame, t.entries, t.exc
	return in.whole(func(t *Thread) {
		t.exc = exc
		var v Value
		for _, h := range in.atFork {
			if h[1] != nil && h[1] != None {
				t.catch(func() { t.call(h[1], nil, nil) })
			}
		}
		t.frame, t.depth = top, top.depth
		v = child(t)
		var err *Object
		for f := top; ; {
			if err == nil && !f.answer(v) {
				t.unknown("os.fork below a function that is not Python's")
				panic(&exit{})
			}
			bottom := entries[len(entries)-1]
			entries = entries[:len(entries)-1]
			t.entries = entries // exec puts bottom there again, and the child may have one of its own
			made := Value(nil)
			if bottom.code.name == "__init__" && len(bottom.locals) > 0 {
				made = bottom.locals[0]
			}
			next := bottom.back
			t.frame = f
			for err == nil || t.unwind(bottom, err) {
				if v, err = t.exec(bottom); err == nil {
					break
				}
			}
			if len(entries) == 0 {
				if err != nil {
					panic(&pyErr{err})
				}
				return
			}
			if made != nil {
				v = made
			}
			f = next
		}
	})
}

// answer puts the value of a call where the frame that called waits for it.
func (f *Frame) answer(v Value) bool {
	i := f.code.ins[f.pc]
	n := len(f.stack)
	switch i.op {
	case opCall:
		n -= int(i.arg) + 2
	case opCallEx:
		n -= 3 + int(i.arg&1)
	case opImport: // the module is there now, and it is looked up again
		return true
	default:
		return false
	}
	if n < 0 {
		return false
	}
	f.stack = append(f.stack[:n], v)
	f.kw = nil
	f.pc++
	return true
}

func (c *copier) thread(t *Thread) *Thread {
	in := c.from
	n := *in
	c.to = &n
	k := &Thread{in: &n, id: t.id, name: t.name, over: make(chan struct{}), exc: c.excItem(t.exc), frame: c.frame(t.frame), ctx: c.v(t.ctx)}
	for _, f := range t.entries {
		k.entries = push(t, k.entries, c.frame(f))
	}
	n.lock = make(chan struct{}, 1)
	n.waiting = new(atomic.Int32)
	n.first, n.threads = k, map[int64]*Thread{k.id: k}
	n.modules, n.builtins, n.sys, n.main = c.dict(in.modules), c.module(in.builtins), c.module(in.sys), c.module(in.main)
	n.subs = make(map[*Type][]*Type, len(in.subs))
	for b, l := range in.subs {
		for _, x := range l {
			n.subs[c.class(b)] = push(t, n.subs[c.class(b)], c.class(x))
		}
	}
	n.atexit = nil
	for _, h := range in.atexit {
		n.atexit = push(t, n.atexit, exitHook{c.v(h.f), c.vs(h.a), c.kw(h.kw)})
	}
	n.signals = map[int]Value{}
	for s, f := range in.signals {
		n.signals[s] = c.v(f)
	}
	n.begun, n.missed, n.alarm, n.closers, n.lent, n.untty, n.stop = nil, maps.Clone(in.missed), nil, nil, nil, nil, nil
	n.atFork = some[[3]Value](t, len(in.atFork))
	for i, h := range in.atFork {
		n.atFork[i] = [3]Value{c.v(h[0]), c.v(h[1]), c.v(h[2])}
	}
	n.asyncHooks = [2]Value{c.v(in.asyncHooks[0]), c.v(in.asyncHooks[1])}
	n.charged, n.ending, n.child, n.parent = 0, false, true, false
	n.dirty = map[*buffered]bool{}
	for b := range in.dirty {
		n.dirty[c.v(b).(*buffered)] = true
	}
	n.errHandlers = map[string]Value{}
	for s, f := range in.errHandlers {
		n.errHandlers[s] = c.v(f)
	}
	n.inner = map[string]Value{}
	for s, m := range in.inner {
		n.inner[s] = c.v(m)
	}
	n.limits, n.debug = maps.Clone(in.limits), c.v(in.debug)
	n.codecs, n.codecSeen, n.csv = c.vs(in.codecs), c.dict(in.codecSeen), c.dict(in.csv)
	n.stdio = [3]Value{c.v(in.stdio[0]), c.v(in.stdio[1]), c.v(in.stdio[2])}
	n.named = nil
	for _, o := range in.named {
		n.named = push(t, n.named, c.v(o).(*Object))
	}
	n.weaks = nil
	for _, w := range in.weaks {
		n.weaks = push(t, n.weaks, c.v(w).(*weak))
	}
	if in.ast != nil {
		n.ast = map[string]*astClass{}
		for s, a := range in.ast {
			b := *a
			b.typ = c.class(a.typ)
			n.ast[s] = &b
		}
	}
	for len(c.todo) > 0 {
		f := c.todo[len(c.todo)-1]
		c.todo = c.todo[:len(c.todo)-1]
		f()
	}
	return k
}

// made is for a copy whose parts are still to be copied.
func made[T any](c *copier, old, n *T, fill func()) *T {
	c.seen[old] = n
	if fill != nil {
		c.todo = append(c.todo, fill)
	}
	return n
}

func (c *copier) vs(l []Value) []Value {
	if l == nil {
		return nil
	}
	n := make([]Value, len(l), max(len(l), min(cap(l), 64)))
	for i, v := range l {
		n[i] = c.v(v)
	}
	return n
}

func (c *copier) kw(k *Kw) *Kw {
	if k == nil {
		return nil
	}
	return &Kw{slices.Clip(k.k), c.vs(k.v)}
}

func (c *copier) dict(d *Dict) *Dict {
	if d == nil {
		return nil
	}
	if n, ok := c.seen[d]; ok {
		return n.(*Dict)
	}
	n := &Dict{}
	return made(c, d, n, func() { c.entries(d, n) })
}

func (c *copier) entries(d, n *Dict) {
	n.live = d.live
	n.ents = make([]ent, len(d.ents))
	for i, e := range d.ents {
		x := ent{c.v(e.k), c.v(e.v), e.n}
		if e.n == e.k || c.isKey(e.n) {
			x.n = c.v(e.n)
		}
		n.ents[i] = x
	}
	if d.idx != nil {
		n.index()
	}
}

func (*copier) isKey(n Value) bool {
	switch n.(type) {
	case nil, string, int64, float64, Bytes, bigKey, tupKey, noneKey, hashKey:
		return false
	}
	return true
}

func (c *copier) class(k *Type) *Type {
	if k == nil || k.builtin {
		return k
	}
	if n, ok := c.seen[k]; ok {
		return n.(*Type)
	}
	n := *k
	n.seen, n.stamp = nil, 0
	n.was = c.address(k)
	return made(c, k, &n, func() {
		n.bases, n.mro, n.subs = c.classes(k.bases), c.classes(k.mro), c.classes(k.subs)
		n.dict, n.meta, n.layout = c.dict(k.dict), c.class(k.meta), c.class(k.layout)
		if k.abc != nil {
			set := func(m map[*Type]bool) map[*Type]bool {
				r := make(map[*Type]bool, len(m))
				for x, y := range m {
					r[c.class(x)] = y
				}
				return r
			}
			n.abc = &abcData{c.classes(k.abc.reg), set(k.abc.yes), set(k.abc.no), k.abc.since}
		}
	})
}

func (c *copier) classes(l []*Type) []*Type {
	n := make([]*Type, len(l))
	for i, x := range l {
		n[i] = c.class(x)
	}
	return n
}

func (c *copier) module(m *Module) *Module {
	if m == nil {
		return nil
	}
	return c.v(m).(*Module)
}

func (c *copier) address(v Value) int64 { return c.from.first.address(v) }

func (c *copier) excItem(x *excItem) *excItem {
	if x == nil {
		return nil
	}
	if n, ok := c.seen[x]; ok {
		return n.(*excItem)
	}
	n := &excItem{}
	c.seen[x] = n
	if n.prev = c.excItem(x.prev); x.val != nil {
		n.val = c.v(x.val).(*Object)
	}
	return n
}

func (c *copier) frame(f *Frame) *Frame {
	if f == nil {
		return nil
	}
	if n, ok := c.seen[f]; ok {
		return n.(*Frame)
	}
	n := *f
	return made(c, f, &n, func() {
		if f.fn != nil {
			n.fn = c.v(f.fn).(*Function)
		}
		if f.gen != nil {
			n.gen = c.v(f.gen).(*Gen)
		}
		n.stack, n.locals, n.space, n.made = c.vs(f.stack), c.vs(f.locals), c.v(f.space), c.v(f.made)
		n.names, n.globals, n.builtin, n.extra = c.dict(f.names), c.dict(f.globals), c.dict(f.builtin), c.dict(f.extra)
		n.back = c.frame(f.back)
	})
}

func (c *copier) trace(b *Traceback) *Traceback {
	if b == nil {
		return nil
	}
	if n, ok := c.seen[b]; ok {
		return n.(*Traceback)
	}
	n := *b
	return made(c, b, &n, func() { n.next, n.frame = c.trace(b.next), c.frame(b.frame) })
}

// one is v with the type it had.
func one[T any](c *copier, v *T) *T {
	if v == nil {
		return nil
	}
	return c.v(v).(*T) //nolint:forcetypeassert // a copy is of the same type
}

// v copies a value. What cannot change is shared.
func (c *copier) v(v Value) Value {
	c.t.quiet()
	switch v.(type) {
	case nil, noneT, bool, int64, float64, string, Bytes, notImplT, ellipsis, complex128, *Code, Range:
		return v
	}
	if x, ok := v.(*Builtin); ok && x.dup == nil {
		return x
	}
	if x, ok := v.(*Type); ok {
		return c.class(x)
	}
	if n, ok := c.seen[v]; ok {
		return n
	}
	switch x := v.(type) {
	case *Builtin:
		return made(c, x, x.dup(c), nil)
	case *Tuple:
		n := &Tuple{}
		return made(c, x, n, func() { n.l = c.vs(x.l) })
	case *List:
		n := &List{}
		return made(c, x, n, func() { n.l = c.vs(x.l) })
	case *Dict:
		return c.dict(x)
	case *Set:
		n := &Set{frozen: x.frozen}
		return made(c, x, n, func() { c.entries(&x.d, &n.d) })
	case *Object:
		n := &Object{cls: c.class(x.cls), was: c.address(x), watched: x.watched}
		return made(c, x, n, func() { n.dict, n.slots, n.val = c.dict(x.dict), c.dict(x.slots), c.v(x.val) })
	case *Function:
		n := *x
		n.was = c.address(x)
		return made(c, x, &n, func() {
			n.globals, n.kwdefs, n.dict, n.ann = c.dict(x.globals), c.dict(x.kwdefs), c.dict(x.dict), c.dict(x.ann)
			n.defs, n.doc, n.module, n.params = c.vs(x.defs), c.v(x.doc), c.v(x.module), one(c, x.params)
			n.closure = make([]*cell, len(x.closure))
			for i, y := range x.closure {
				n.closure[i] = one(c, y)
			}
		})
	case *Module:
		n := &Module{was: c.address(x)}
		return made(c, x, n, func() { n.d = c.dict(x.d) })
	case *cell:
		n := &cell{}
		return made(c, x, n, func() { n.v = c.v(x.v) })
	case *Method:
		n := &Method{}
		return made(c, x, n, func() { n.fn, n.self = c.v(x.fn), c.v(x.self) })
	case *Property:
		n := &Property{}
		return made(c, x, n, func() {
			*n = Property{get: c.v(x.get), set: c.v(x.set), del: c.v(x.del), doc: c.v(x.doc), name: c.v(x.name)}
		})
	case *StaticMethod:
		n := &StaticMethod{}
		return made(c, x, n, func() { n.fn = c.v(x.fn) })
	case *ClassMethod:
		n := &ClassMethod{}
		return made(c, x, n, func() { n.fn = c.v(x.fn) })
	case *getset:
		if x.typ == nil || x.typ.builtin {
			return x
		}
		n := *x
		return made(c, x, &n, func() { n.typ = c.class(x.typ) })
	case *mapProxy:
		n := &mapProxy{}
		return made(c, x, n, func() { n.d = c.dict(x.d) })
	case *super:
		n := &super{}
		return made(c, x, n, func() { n.cls, n.obj, n.objType = c.class(x.cls), c.v(x.obj), c.class(x.objType) })
	case *dictView:
		return made(c, x, &dictView{d: c.dict(x.d), kind: x.kind}, nil)
	case *alias:
		n := &alias{star: x.star}
		return made(c, x, n, func() { n.origin, n.args, n.params = c.v(x.origin), one(c, x.args), one(c, x.params) })
	case *union:
		n := &union{}
		return made(c, x, n, func() { n.args, n.params = one(c, x.args), one(c, x.params) })
	case *Slice:

		n := &Slice{}
		return made(c, x, n, func() { n.lo, n.hi, n.step = c.v(x.lo), c.v(x.hi), c.v(x.step) })
	case *ByteArray:
		return made(c, x, &ByteArray{b: slices.Clone(x.b)}, nil)
	case *memView:
		n := *x
		n.of = c.v(x.of)
		made(c, x, &n, nil)
		if x.common != nil {
			return &n
		}
		all := x.all
		if b, ok := base(x.of).(*ByteArray); ok && !x.stray() {
			all = b
		}
		n.all = one(c, all)
		at := cap(all.b) - cap(x.b) // each view is a slice of an array, to its end
		n.b = n.all.b[at : at+len(x.b)]
		return &n
	case *Gen:
		n := *x
		return made(c, x, &n, func() {
			n.frame, n.finalize = c.frame(x.frame), c.v(x.finalize)
			if x.exc.val != nil {
				n.exc.val = one(c, x.exc.val)
			}
			n.exc.prev = c.excItem(x.exc.prev)
		})
	case *Traceback:
		return c.trace(x)
	case *Frame:
		return c.frame(x)
	case *Exc:
		n := *x
		return made(c, x, &n, func() {
			n.cls, n.args, n.cause, n.context, n.tb = c.class(x.cls), one(c, x.args), one(c, x.cause), one(c, x.context), c.trace(x.tb)
			n.f = make(map[string]Value, len(x.f))
			for k, y := range x.f {
				n.f[k] = c.v(y)
			}
		})
	case *Iter:
		if x.dup != nil {
			n := &Iter{}
			return made(c, x, n, func() { *n, n.typ = *x.dup(c), x.typ })
		}
		what := "a copy of an iterator of the type " + x.typ.name
		n := &Iter{typ: x.typ, at: None, next: func(t *Thread) (Value, bool) { t.unknown(what); return nil, false }}
		return made(c, x, n, nil)
	}
	return c.native(v)
}

// native copies values that Go's modules made.
func (c *copier) native(v Value) Value {
	switch x := v.(type) {
	case *partial:
		n := &partial{}
		return made(c, x, n, func() { *n = partial{fn: c.v(x.fn), args: c.vs(x.args), kw: c.dict(x.kw), dict: c.dict(x.dict)} })
	case *lruCache:
		n := *x
		return made(c, x, &n, func() { n.fn, n.info, n.d, n.dict = c.v(x.fn), c.v(x.info), c.dict(x.d), c.dict(x.dict) })
	case *deque:
		n := &deque{most: x.most, stamp: x.stamp}
		return made(c, x, n, func() { n.l = c.vs(x.l) })
	case *keyWrap:

		n := &keyWrap{}
		return made(c, x, n, func() { n.cmp, n.v = c.v(x.cmp), c.v(x.v) })
	case *lock:
		n := *x
		return made(c, x, &n, nil)
	case *perThread:
		n := &perThread{of: map[int64]*Dict{}}
		return made(c, x, n, func() {
			n.a, n.kw = c.vs(x.a), c.kw(x.kw)
			if id := c.to.first.id; x.of[id] != nil {
				n.of[id] = c.dict(x.of[id])
			}
		})
	case *weak:
		n := &weak{in: c.to}
		return made(c, x, n, func() { n.to, n.cb, n.self, n.hash = c.v(x.to), c.v(x.cb), one(c, x.self), x.hash })
	case *weakProxy:

		n := &weakProxy{}
		return made(c, x, n, func() { n.w = one(c, x.w) })
	case *ctxVar:

		n := &ctxVar{name: x.name}
		return made(c, x, n, func() { n.def = c.v(x.def) })
	case *context1:
		return made(c, x, &context1{d: c.dict(x.d), entered: x.entered}, nil)
	case *ctxToken:

		n := &ctxToken{used: x.used}
		return made(c, x, n, func() { n.v, n.old, n.in = one(c, x.v), c.v(x.old), one(c, x.in) })
	case *fileIO:
		n := *x
		if !x.keep && !x.closed {
			c.loose = append(c.loose, func(os *unix.Proc) { n.mind = loose(os, &n, n.fd) })
		}
		return made(c, x, &n, func() { n.name = c.v(x.name) })
	case *buffered:
		n := *x
		n.in, n.out = slices.Clone(x.in), slices.Clone(x.out)
		return made(c, x, &n, func() { n.raw, n.file = c.v(x.raw), one(c, x.file) })
	case *textIO:
		n := *x
		return made(c, x, &n, func() { n.buf, n.b, n.nl, n.mode = c.v(x.buf), one(c, x.b), c.v(x.nl), c.v(x.mode) })
	case *bytesIO:
		n := *x
		n.b = slices.Clone(x.b)
		return made(c, x, &n, nil)
	case *stringIO:
		n := *x
		n.s = slices.Clone(x.s)
		return made(c, x, &n, nil)
	case *sock:
		n := *x
		if n.opts = maps.Clone(x.opts); x.mind != (runtime.Cleanup{}) && x.fd >= 0 {
			c.loose = append(c.loose, func(os *unix.Proc) { n.mind = loose(os, &n, n.fd) })
		}
		return made(c, x, &n, nil)
	case *poller:
		n := *x
		n.fds, n.of, n.list = maps.Clone(x.fds), maps.Clone(x.of), slices.Clone(x.list)
		return made(c, x, &n, nil)
	case *twister:
		n := *x
		return made(c, x, &n, nil)
	case *array:
		n := *x
		n.b = slices.Clone(x.b)
		return made(c, x, &n, nil)
	case *maker:
		n := *x
		return made(c, x, &n, nil)
	case *newlines:
		n := *x
		return made(c, x, &n, func() { n.dec = c.v(x.dec) })
	case *match:
		n := *x
		return made(c, x, &n, func() { n.str = c.v(x.str) })
	case *mapping:
		n := *x
		if !x.shared { // or it is the same memory, which is what it is for
			n.b = slices.Clone(x.b)
		}
		return made(c, x, &n, nil)
	case *jsonScan:
		n := *x
		return made(c, x, &n, func() {
			n.t, n.keys = c.to.first, map[string]Value{}
			n.object, n.pairs, n.float, n.whole, n.constant = c.v(x.object), c.v(x.pairs), c.v(x.float), c.v(x.whole), c.v(x.constant)
		})
	case *jsonMake:
		n := *x
		return made(c, x, &n, func() { n.def, n.enc, n.markers, n.inside = c.v(x.def), c.v(x.enc), c.v(x.markers), map[any]bool{} })
	case *csvReader:

		n := &csvReader{d: x.d, line: x.line}
		return made(c, x, n, func() { n.it = c.v(x.it) })
	case *csvWriter:

		n := &csvWriter{d: x.d}
		return made(c, x, n, func() { n.write = c.v(x.write) })
	case *sslContext:
		n := *x
		n.alpn, n.certs, n.roots = slices.Clip(x.alpn), slices.Clip(x.certs), slices.Clip(x.roots)
		return made(c, x, &n, func() {
			n.more = map[string]Value{}
			for k, v := range x.more {
				n.more[k] = c.v(v)
			}
		})
	case interface{ fork(c *copier) Value }:
		return x.fork(c)
	}
	return v // it does not change
}

// fork gives a child a decompressor without the coroutine, which goes on with the parent's.
func (d *decompressor) fork(c *copier) Value {
	n := &decompressor{typ: d.typ, open: d.open, tail: d.tail, copy: slices.Clone(d.copy), dict: d.dict, given: d.given, got: d.got}
	n.inflater = &inflater{stop: func() {}, in: slices.Clone(d.in), done: d.done, err: d.err, left: slices.Clone(d.left), rest: slices.Clone(d.rest)}
	n.halted = !d.done && d.err == nil
	return made(c, d, n, nil)
}

func (c *compressor) fork(o *copier) Value {
	n := *c
	n.b = slices.Clone(c.b)
	return made(o, c, &n, nil)
}

func (u *unxz) fork(c *copier) Value {
	return made(c, u, &unxz{in: slices.Clone(u.in), out: slices.Clone(u.out), done: u.done}, nil)
}

func (h *hasher) fork(c *copier) Value {
	n := h.twin()
	if n == nil { // the sum will be wrong, but it is the child's own
		k := *h
		n, k.h = &k, h.new()
	}
	return made(c, h, n, nil)
}

// fork copies the numbers that are kept, once for all that show them. What a large array is worked out from never
// changes, see still, so a child works it out from the same.
func (g *grid) fork(c *copier) Value {
	n := *g
	if g.own != nil {
		x, ok := c.seen[g.own].(*grid)
		if !ok {
			x = &grid{v: slices.Clone(g.v), own: &numbers{n: g.own.n}}
			c.seen[g.own] = x
		}
		n.v, n.own = x.v, x.own
	} else {
		n.v = slices.Clone(g.v)
	}
	if f := g.far; f != nil {
		x, ok := c.seen[f].(*far)
		if !ok {
			f.lent = f.over != nil
			x = &far{at: f.at, mean: f.mean, sd: f.sd, hi: f.hi, lo: f.lo, n: f.n, cost: f.cost, over: f.over, lent: f.lent, of: f.of}
			c.seen[f] = x
		}
		n.far = x
	}
	return made(c, g, &n, nil)
}

func (x *scanner) fork(c *copier) Value {
	n, r := *x, *x.r
	r.t, r.marks, r.loops, r.back = c.to.first, slices.Clone(x.r.marks), slices.Clone(x.r.loops), nil
	n.r = &r
	return made(c, x, &n, func() { n.v = c.v(x.v) })
}

func (p *xmlParser) fork(c *copier) Value {
	n := *p
	n.raw, n.stack, n.spaces, n.entities = slices.Clone(p.raw), slices.Clone(p.stack), slices.Clone(p.spaces), maps.Clone(p.entities)
	for i, m := range n.spaces {
		n.spaces[i] = maps.Clone(m)
	}
	return made(c, p, &n, func() { n.sep, n.attrs = c.v(p.sep), c.dict(p.attrs) })
}

// semaphore is what multiprocessing synchronises with. The processes of a program share it.
type semaphore struct {
	c         chan struct{} // holds what can be taken
	kind, max int64
	name      string
}

// semHandle is one process's view of it.
type semHandle struct {
	s     *semaphore
	count int64
	by    int64
}

var semT = newType("_multiprocessing.SemLock")

func (*semHandle) pyType() *Type { return semT }

func (h *semHandle) fork(c *copier) Value { n := *h; n.count = 0; c.seen[h] = &n; return &n }

func init() {
	m := library("_multiprocessing", nil)
	m.set("SemLock", semT)
	m.set("flags", dictOfPairs("HAVE_SEM_OPEN", int64(1), "HAVE_SEM_TIMEDWAIT", int64(1)))
	m.fn("sem_unlink", "name, /", func(*Thread, []Value) Value { return None })
	c := semT
	c.dict.SetStr("SEM_VALUE_MAX", int64(2147483647))
	self := func(v Value) *semHandle { return v.(*semHandle) }
	c.make = func(t *Thread, a []Value, kw *Kw) Value {
		b := fn("SemLock", "cls, kind, value, maxvalue, name, unlink", nil).bind(t, a, kw, 1)
		n, most := t.index(b[2]), t.index(b[3])
		if n < 0 || n > most {
			t.throw(osError(22))
		}
		s := &semaphore{c: make(chan struct{}, min(most, 1<<16)), kind: t.index(b[1]), max: most, name: t.str(b[4])}
		for range min(n, 1<<16) {
			s.c <- struct{}{}
		}
		return &semHandle{s: s}
	}
	mine := func(t *Thread, h *semHandle) bool { return h.count > 0 && h.by == t.id }
	take := func(t *Thread, a []Value) Value {
		h := self(a[0])
		if h.s.kind == 0 && mine(t, h) {
			h.count++
			return true
		}
		select {
		case <-h.s.c:
		default:
			if a[1] != nil && !t.truth(a[1]) {
				return false
			}
			var over <-chan time.Time
			if a[2] != nil && a[2] != None {
				k := time.NewTimer(max(0, t.timeoutArg(a[2])))
				defer k.Stop()
				over = k.C
			}
			ok := false
			t.away(func() {
				defer shell.Idle(t.in.os.Ctx)()
				select {
				case <-h.s.c:
					ok = true
				case <-over:
				case <-t.in.os.Ctx.Done():
				}
			})
			if t.stopped(); !ok {
				return false
			}
		}
		h.count++
		h.by = t.id
		return true
	}
	give := func(t *Thread, h *semHandle) {
		if h.s.kind == 0 {
			if !mine(t, h) {
				t.raise(AssertionError, "attempt to release recursive lock not owned by thread")
			}
			if h.count > 1 {
				h.count--
				return
			}
		}
		h.count--
		select {
		case h.s.c <- struct{}{}:
		default:
			t.raise(ValueError, "semaphore or lock released too many times")
		}
	}
	c.def("acquire", "block=, timeout=", take)
	c.def("release", "", func(t *Thread, a []Value) Value { give(t, self(a[0])); return None })
	c.def("__enter__", "", func(t *Thread, a []Value) Value { return take(t, []Value{a[0], nil, nil}) })
	c.def("__exit__", "*args", func(t *Thread, a []Value) Value { give(t, self(a[0])); return None })
	c.def("_count", "", func(_ *Thread, a []Value) Value { return self(a[0]).count })
	c.def("_is_mine", "", func(t *Thread, a []Value) Value { return mine(t, self(a[0])) })
	c.def("_get_value", "", func(_ *Thread, a []Value) Value { return int64(len(self(a[0]).s.c)) })
	c.def("_is_zero", "", func(_ *Thread, a []Value) Value { return len(self(a[0]).s.c) == 0 })
	c.def("_after_fork", "", func(_ *Thread, a []Value) Value { self(a[0]).count = 0; return None })
	c.attr("handle", func(*Thread, Value) Value { return int64(1) })
	c.attr("kind", func(_ *Thread, v Value) Value { return self(v).s.kind })
	c.attr("maxvalue", func(_ *Thread, v Value) Value { return self(v).s.max })
	c.attr("name", func(_ *Thread, v Value) Value { return self(v).s.name })
}
