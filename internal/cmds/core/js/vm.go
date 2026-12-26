package js

import (
	"cmp"
	"math"
	"math/big"
	"slices"
	"strconv"
	"strings"
)

const (
	maxFrames = 9000 // of a program, about as many as node has room for
	maxDeep   = 900  // calls of the program from functions of ours, which go on the real stack
)

type (
	scope struct {
		v  []any
		up *scope
		at uint32
	}
	// lex is what an arrow function shares with the function around it.
	lex struct {
		this   any
		fn     *Object
		target *Object
		args   []any
		at     uint32
	}
	try struct {
		pc, sp int
		sc     *scope
		fin    bool
	}
	frame struct {
		c     *code
		pc    int
		sc    *scope
		st    []any
		lex   *lex
		tries []try
		up    *frame
		made  *Object // what new gives
		this  any     // what it was called on, also if it is an arrow function
		n     int     // of the frames below
		all   bool    // it waits in a yield*
		co    *coro
	}
	fn struct {
		name   string
		noName bool
		length int
		c      *code
		sc     *scope
		lex    *lex
		home   *Object // where super looks from
		proxy  *proxy
		fields *Object // gives a new object its fields
		native func(this any, a []any) any
		ctor   func(a []any, target *Object) any
		bound  *Object
		this   any
		args   []any
		loc    string // where in node it is, for a trace
	}
	// iter is an iterator on the stack.
	iter struct {
		arr   *Object
		o     any
		next  any
		s     string
		keys  []key
		i     int
		end   bool
		async bool
		plain bool // for await over what is not asynchronous
	}
	returning struct{ v any } // what goes up from a yield that was told to return
	native    struct {
		o    *Object
		f    *frame
		this any
		made bool // with new
	}
)

// How exec ends.
const (
	returned = iota
	yielded
	awaits
)

func (in *Interp) function(o *Object) *fn {
	f, _ := o.in.(*fn)
	return f
}

// call calls v.
func (in *Interp) call(v, this any, a ...any) any {
	o, ok := v.(*Object)
	if ok {
		if f, ok := o.in.(*fn); ok {
			return in.invoke(o, f, this, a)
		}
	}
	panic(in.typeError(in.brief2(v) + " is not a function"))
}

func (in *Interp) brief2(v any) string {
	if o, ok := v.(*Object); ok {
		return in.brief(o)
	}
	return in.inspect(v, 0)
}

// callSite is how V8 names a value when it does not know what in the program gave it.
func callSite(v any) string {
	switch x := v.(type) {
	case nil:
		return "undefined"
	case nullT:
		return "object null"
	case string:
		return "string \"" + x[:min(len(x), 1000)] + "\""
	case bool, float64:
		return kind(x) + " " + plain(x)
	}
	return kind(v)
}

func (in *Interp) invoke(o *Object, f *fn, this any, a []any) any {
	switch {
	case f.bound != nil:
		if len(f.args) > 0 {
			in.charge(16 * (len(f.args) + len(a)))
			a = append(slices.Clip(f.args), a...)
		}
		in.deep()
		r := in.invoke(f.bound, in.function(f.bound), f.this, a)
		in.nest--
		return r
	case f.c == nil:
		if f.native == nil {
			panic(in.typeError("Class constructor " + f.name + " cannot be invoked without 'new'"))
		}
		if len(in.nats) > maxFrames {
			panic(in.rangeError("Maximum call stack size exceeded"))
		}
		in.nats = append(in.nats, native{o, in.f, this, false})
		r := f.native(this, a)
		in.nats = in.nats[:len(in.nats)-1]
		return r
	case f.c.class:
		panic(in.typeError("Class constructor " + f.name + " cannot be invoked without 'new'"))
	}
	making := in.making
	fr := in.enter(o, f, this, a, nil)
	if f.c.gen || f.c.async {
		in.f = fr.up
		return in.coroutine(o, f, fr)
	}
	v, _ := in.exec(fr)
	in.making = making // nor is the frame there any more: map calls a function for each of many elements
	return v
}

func (in *Interp) deep() {
	if in.nest++; in.nest > maxDeep {
		in.nest--
		panic(in.rangeError("Maximum call stack size exceeded"))
	}
}

// enter makes the frame of a call, which is then the one that runs.
func (in *Interp) enter(o *Object, f *fn, this any, a []any, target *Object) *frame {
	c := f.c
	n := 1
	if in.f != nil {
		if n = in.f.n + 1; n > maxFrames {
			panic(in.rangeError("Maximum call stack size exceeded"))
		}
	}
	in.charge(320 + 16*c.slots)
	sc := &scope{v: make([]any, c.slots), up: f.sc}
	for _, i := range c.unset {
		sc.v[i] = unset
	}
	if c.rest {
		last := c.params - 1
		copy(sc.v[:last], a)
		l := in.array(nil)
		if len(a) > last {
			in.append(l, a[last:]...)
		}
		sc.v[last] = l
	} else {
		copy(sc.v[:c.params], a)
	}
	x := f.lex
	if !c.arrow {
		if !c.strict && nullish(this) {
			this = in.global
		}
		x = &lex{this: this, fn: o, target: target}
		if c.args >= 0 {
			l := in.array(nil)
			in.append(l, a...)
			l.class, l.proto = "Array", in.p.object
			l.put(key{y: in.p.iterator}, in.get(in.p.array, k("values")), fHid)
			l.put(key{y: in.p.tag}, "Arguments", 0)
			sc.v[c.args] = l
		}
		if c.self >= 0 {
			sc.v[c.self] = o
		}
	}
	fr := &frame{c: c, sc: sc, lex: x, this: this, up: in.f, st: make([]any, 0, 8), n: n}
	in.f = fr
	return fr
}

// construct is new v(…a).
func (in *Interp) construct(o *Object, a []any, target *Object) any {
	f := in.function(o)
	switch {
	case f == nil:
		panic(in.typeError(in.brief(o) + " is not a constructor"))
	case f.bound != nil:
		if target == o {
			target = f.bound
		}
		return in.construct(f.bound, append(slices.Clip(f.args), a...), target)
	case f.ctor != nil:
		if len(in.nats) > maxFrames {
			panic(in.rangeError("Maximum call stack size exceeded"))
		}
		in.nats = append(in.nats, native{o, in.f, nil, true})
		r := f.ctor(a, target)
		in.nats = in.nats[:len(in.nats)-1]
		if x, ok := r.(*Object); ok && target != o {
			if p, ok := in.get(target, k("prototype")).(*Object); ok {
				x.proto = p
			}
		}
		return r
	case f.c == nil || f.c.arrow || f.c.method && !f.c.class || f.c.gen || f.c.async:
		panic(in.typeError(f.name + " is not a constructor"))
	}
	fr := in.building(o, f, a, target)
	in.nest++
	if in.nest > maxDeep {
		in.nest--
		in.f = fr.up
		panic(in.rangeError("Maximum call stack size exceeded"))
	}
	v, _ := in.exec(fr)
	in.nest--
	return v
}

// building is the frame of a constructor.
func (in *Interp) building(o *Object, f *fn, a []any, target *Object) *frame {
	if f.c.derived {
		fr := in.enter(o, f, nil, a, target)
		fr.lex.this = unset
		if f.c.field { // there is none in the class: that of its parent gets the arguments
			fr.lex.args = slices.Clone(a)
		}
		return fr
	}
	x := in.object()
	if p, ok := in.get(target, k("prototype")).(*Object); ok {
		x.proto = p
	}
	if f.fields != nil {
		in.call(f.fields, x)
	}
	fr := in.enter(o, f, x, a, target)
	fr.made = x
	return fr
}

// super is super(…a) in a constructor.
func (in *Interp) super(x *lex, a []any) any {
	parent := x.fn.proto
	if parent == nil || in.function(parent) == nil {
		panic(in.typeError("Super constructor " + in.brief2(any(parent)) + " of anonymous class is not a constructor"))
	}
	r := in.construct(parent, a, x.target)
	if x.this != unset {
		panic(in.fail(in.p.referenceError, "Super constructor may only be called once"))
	}
	x.this = r
	if f := in.function(x.fn); f.fields != nil {
		in.call(f.fields, r)
	}
	return r
}

// exec runs until the frame ends or waits. It is the one that runs.
func (in *Interp) exec(base *frame) (v any, how int) {
	in.deep()
	making := in.making
	for again := true; again; {
		v, how, again = in.spin(base, making)
	}
	in.making = making
	in.nest--
	return v, how
}

// unwind goes to where v is caught, no further up than base.
func (in *Interp) unwind(v any, base *frame) bool {
	_, ret := v.(*returning)
	for f := in.f; f != nil; f = f.up {
		for len(f.tries) > 0 {
			t := f.tries[len(f.tries)-1]
			f.tries = f.tries[:len(f.tries)-1]
			if ret && !t.fin {
				continue
			}
			f.st = append(f.st[:t.sp], v)
			f.sc, f.pc = t.sc, t.pc
			in.f = f
			return true
		}
		if f == base {
			break
		}
	}
	in.f = base.up
	return false
}

func (in *Interp) spin(base *frame, making int64) (v any, how int, again bool) {
	nest, nats, held := in.nest, len(in.nats), len(in.held)
	past := false // nothing up to base catches what was thrown
	defer func() {
		if x := recover(); x != nil {
			t, ok := x.(thrown)
			if !ok {
				panic(x)
			}
			if f := in.f; !past && t.v != in.lastThrown && f != nil && f.pc > 0 && f.c.src.file != "" {
				in.lastThrown, in.thrownAt = t.v, where{f.c.src, int(f.c.ins[f.pc-1].at), true}
			}
			in.nest, in.nats, in.held, in.making = nest, in.nats[:nats], in.held[:held], making
			if past || !in.unwind(t.v, base) {
				in.nest--
				panic(t)
			}
			again = true
		}
	}()
	f := in.f
	st, sc, code := f.st, f.sc, f.c.ins
	pc := f.pc
	for {
		x := &code[pc]
		pc++
		f.pc, f.st = pc, st
		in.making = making
		if in.ticks++; in.ticks >= 1024 {
			in.tick()
		}
		n := len(st)
		if cap(st)-n < 3 {
			in.charge(16 * n)
			st = slices.Grow(st, n+8)
			f.st = st
		}
		switch x.op {
		case oConst:
			v := f.c.k[x.a]
			if t, ok := v.(*tagged); ok {
				v = in.tag(t)
			}
			st = append(st, v)
		case oUndef:
			st = append(st, nil)
		case oPop:
			st = st[:n-1]
		case oDup:
			st = append(st, st[n-1])
		case oDup2:
			st = append(st, st[n-2], st[n-1])
		case oSwap:
			st[n-1], st[n-2] = st[n-2], st[n-1]
		case oRot3:
			st[n-3], st[n-2], st[n-1] = st[n-1], st[n-3], st[n-2]
		case oRot4:
			st[n-4], st[n-3], st[n-2], st[n-1] = st[n-1], st[n-4], st[n-3], st[n-2]
		case oGet:
			s := sc
			for i := x.b; i > 0; i-- {
				s = s.up
			}
			st = append(st, s.v[x.a])
		case oGetSure, oSet:
			s := sc
			for i := x.b; i > 0; i-- {
				s = s.up
			}
			if s.v[x.a] == unset {
				panic(in.fail(in.p.referenceError, "Cannot access '"+wordAt(f.c.src.text, int(x.at))+"' before initialization"))
			}
			if x.op == oSet {
				s.v[x.a] = st[n-1]
			} else {
				st = append(st, s.v[x.a])
			}
		case oInit:
			s := sc
			for i := x.b; i > 0; i-- {
				s = s.up
			}
			s.v[x.a] = st[n-1]
			st = st[:n-1]
		case oGlobal, oGlobalType:
			s := f.c.k[x.a].(string)
			v, ok := in.globalOf(s)
			switch {
			case x.op == oGlobalType:
				v = kind(v)
			case !ok:
				panic(in.fail(in.p.referenceError, s+" is not defined"))
			}
			st = append(st, v)
		case oSetGlobal:
			s := f.c.k[x.a].(string)
			if _, ok := in.globalOf(s); !ok && x.b == 1 {
				panic(in.fail(in.p.referenceError, s+" is not defined"))
			}
			in.set(in.global, k(s), st[n-1])
		case oVarGlobal:
			if s := k(f.c.k[x.a].(string)); in.global.find(s) < 0 {
				in.set(in.global, s, nil)
			}
		case oConstant:
			panic(in.typeError("Assignment to constant variable."))
		case oThis:
			if f.lex.this == unset {
				panic(in.fail(in.p.referenceError, "Must call super constructor in derived class before accessing 'this' or returning from derived constructor"))
			}
			st = append(st, f.lex.this)
		case oTarget:
			var v any
			if f.lex.target != nil {
				v = f.lex.target
			}
			st = append(st, v)
		case oMeta:
			st = append(st, in.meta(f.c.src.file))
		case oDot:
			st[n-1] = in.get(st[n-1], key{s: f.c.k[x.a].(string)})
		case oDotKeep:
			st = append(st, in.get(st[n-1], key{s: f.c.k[x.a].(string)}))
		case oDotCall: // o: f o
			o := st[n-1]
			st[n-1] = in.get(o, key{s: f.c.k[x.a].(string)})
			st = append(st, o)
		case oSetDot: // o v: v
			v := st[n-1]
			in.set(st[n-2], key{s: f.c.k[x.a].(string)}, v)
			st[n-2] = v
			st = st[:n-1]
		case oIndex:
			st[n-2] = in.element(st[n-2], st[n-1])
			st = st[:n-1]
		case oIndexKeep:
			st = append(st, in.element(st[n-2], st[n-1]))
		case oIndexCall: // o k: f o
			o := st[n-2]
			st[n-2] = in.element(o, st[n-1])
			st[n-1] = o
		case oSetIndex: // o k v: v
			v := st[n-1]
			in.setElement(st[n-3], st[n-2], v)
			st[n-3] = v
			st = st[:n-2]
		case oDelDot:
			st[n-1] = in.remove(st[n-1], key{s: f.c.k[x.a].(string)})
		case oDelIndex:
			st[n-2] = in.remove(st[n-2], in.key(st[n-1]))
			st = st[:n-1]
		case oPrivate, oPrivateKeep, oPrivateCall:
			o := st[n-1]
			key := key{s: f.c.k[x.a].(string), y: private}
			p, ok := o.(*Object)
			if !ok || !in.has(p, key) {
				panic(in.typeError("Cannot read private member " + key.s + " from an object whose class did not declare it"))
			}
			v := in.get(o, key)
			switch x.op {
			case oPrivate:
				st[n-1] = v
			case oPrivateKeep:
				st = append(st, v)
			default:
				st[n-1] = v
				st = append(st, o)
			}
		case oSetPrivate:
			v := st[n-1]
			key := key{s: f.c.k[x.a].(string), y: private}
			if p, ok := st[n-2].(*Object); !ok || !in.has(p, key) {
				panic(in.typeError("Cannot write private member " + key.s + " to an object whose class did not declare it"))
			}
			in.set(st[n-2], key, v)
			st[n-2] = v
			st = st[:n-1]
		case oPrivateIn:
			o, ok := st[n-1].(*Object)
			st[n-1] = ok && in.has(o, key{s: f.c.k[x.a].(string), y: private})
		case oSetSuper:
			q := k(f.c.k[x.a].(string))
			v := st[n-1]
			if h := in.function(f.lex.fn).home; h != nil {
				p := h.proto
				for ; p != nil; p = p.proto {
					if i := p.find(q); i >= 0 {
						break
					}
				}
				if p != nil {
					if y := p.props[p.find(q)]; y.f&fAcc != 0 {
						if y.set == nil {
							panic(in.typeError("Cannot set property " + q.s + " of " + in.brief(p) + " which has only a getter"))
						}
						in.call(y.set, f.lex.this, v)
						break
					}
				}
			}
			if o, ok := f.lex.this.(*Object); ok {
				if i := o.find(q); i >= 0 && o.props[i].f&fAcc == 0 {
					o.props[i].v = v
				} else if i < 0 {
					in.define(o, prop{k: q, v: v, f: fAll}, true)
				}
			}
		case oSuper, oSuperIndex:
			var key key
			if x.op == oSuper {
				key.s = f.c.k[x.a].(string)
			} else {
				key = in.key(st[n-1])
				st = st[:n-1]
			}
			var v any
			if f.lex.fn != nil {
				if h := in.function(f.lex.fn).home; h != nil && h.proto != nil {
					v = in.getFor(h.proto, key, f.lex.this)
				}
			}
			st = append(st, v)
		case oCall, oCallList:
			var a []any
			at := n - 3
			if x.op == oCall {
				at = n - 2 - int(x.a)
				a = st[at+2:]
			} else {
				a = st[n-1].(*Object).arr
			}
			o, ok := st[at].(*Object)
			var g *fn
			if ok {
				g, ok = o.in.(*fn)
			}
			if !ok {
				panic(in.typeError(plain(f.c.k[x.b]) + " is not a function"))
			}
			if c := g.c; c != nil && !c.gen && !c.async && !c.class {
				f.st = st[:at]
				f = in.enter(o, g, st[at+1], a, nil)
				st, sc, code, pc = f.st, f.sc, f.c.ins, 0
				continue
			}
			r := in.invoke(o, g, st[at+1], a)
			st[at] = r
			clear(st[at+1:])
			st = st[:at+1]
		case oNew, oNewList:
			var a []any
			at := n - 2
			if x.op == oNew {
				at = n - 1 - int(x.a)
				a = st[at+1:]
			} else {
				a = st[n-1].(*Object).arr
			}
			o, ok := st[at].(*Object)
			if ok {
				g := in.function(o)
				ok = g != nil && (g.bound != nil || g.ctor != nil || g.c != nil && !g.c.arrow && (!g.c.method || g.c.class) && !g.c.gen && !g.c.async)
			}
			if !ok {
				panic(in.typeError(plain(f.c.k[x.b]) + " is not a constructor"))
			}
			r := in.construct(o, a, o)
			st[at] = r
			st = st[:at+1]
		case oSuperCall, oSuperList:
			at := n - 1
			var a []any
			if x.op == oSuperCall {
				at = n - int(x.a)
				a = st[at:]
			} else {
				a = st[n-1].(*Object).arr
			}
			r := in.super(f.lex, slices.Clone(a))
			st = append(st[:at], r)
		case oArray:
			st = append(st, in.array(nil))
		case oPush:
			in.append(st[n-2].(*Object), st[n-1])
			st = st[:n-1]
		case oHole:
			if x.a == 1 {
				st = append(st, hole)
			} else {
				in.append(st[n-1].(*Object), hole)
			}
		case oSpread:
			o := st[n-2].(*Object)
			in.each(st[n-1], plain(f.c.k[x.a]), func(v any) bool { in.append(o, v); return true })
			st = st[:n-1]
		case oObject:
			st = append(st, in.object())
		case oProp:
			o, v := st[n-2].(*Object), st[n-1]
			if x.b == 1 {
				if p, ok := v.(*Object); ok {
					o.proto = p
				} else if v == null {
					o.proto = nil
				}
			} else {
				in.charge(80)
				o.put(key{s: f.c.k[x.a].(string)}, v, fAll)
			}
			st = st[:n-1]
		case oPropIndex: // o k v: o
			in.charge(80)
			st[n-3].(*Object).put(in.key(st[n-2]), st[n-1], fAll)
			st = st[:n-2]
		case oAccess: // o k f: o
			in.access(st[n-3].(*Object), in.key(st[n-2]), st[n-1].(*Object), byte(x.a), fEnum|fConf)
			st = st[:n-2]
		case oCopy: // o v: o
			in.copyTo(st[n-2].(*Object), st[n-1], nil)
			st = st[:n-1]
		case oSure:
			if v := st[n-1]; nullish(v) {
				s, text, _ := strings.Cut(f.c.k[x.a].(string), "\x00")
				if text == "\x01" {
					panic(in.typeError("Cannot read properties of " + plain(v) + " (reading '" + s + "')"))
				}
				text = cmp.Or(text, callSite(v))
				if s != "" {
					panic(in.typeError("Cannot destructure property '" + s + "' of '" + text + "' as it is " + plain(v) + "."))
				}
				panic(in.typeError("Cannot destructure '" + text + "' as it is " + plain(v) + "."))
			}
		case oRest: // v l: v {…}
			o := in.object()
			in.copyTo(o, st[n-2], st[n-1].(*Object).arr)
			st[n-1] = o
		case oFunc:
			c := f.c.codes[x.a]
			o := in.closure(c, sc)
			if c.arrow {
				o.in.(*fn).lex = f.lex
				o.in.(*fn).home = nil
			}
			st = append(st, o)
		case oHome: // 1: o f, 2: o k f, 3: f this, the home of the function that runs
			switch x.a {
			case 1:
				in.function(st[n-1].(*Object)).home = st[n-2].(*Object)
			case 2:
				in.function(st[n-1].(*Object)).home = st[n-3].(*Object)
			default:
				in.function(st[n-2].(*Object)).home = in.function(f.lex.fn).home
			}
		case oNameIt: // k f
			g := in.function(st[n-1].(*Object))
			g.name = name(in.key(st[n-2]))
			if y, ok := st[n-2].(*Symbol); ok {
				in.charge(len(y.desc))
				g.name = "[" + y.desc + "]"
			}
			if x.a == 'g' || x.a == 's' {
				in.charge(len(g.name))
				g.name = map[int32]string{'g': "get ", 's': "set "}[x.a] + g.name
			}
		case oClass: // parent: ctor proto
			c := f.c.codes[x.a]
			o := in.closure(c, sc)
			p := in.object()
			switch v := st[n-1].(type) {
			case holeT:
			case nullT:
				p.proto, o.proto = nil, in.p.function
			case *Object:
				if in.function(v) == nil {
					panic(in.typeError("Class extends value " + in.inspect(v, 0) + " is not a constructor or null"))
				}
				o.proto = v
				p.proto, _ = in.get(v, k("prototype")).(*Object)
			default:
				panic(in.typeError("Class extends value " + in.inspect(v, 0) + " is not a constructor or null"))
			}
			o.put(k("prototype"), p, 0)
			p.put(kConstructor, o, fHid)
			o.in.(*fn).home = p
			st[n-1] = o
			st = append(st, p)
		case oMember: // ctor proto k f: ctor proto
			o := st[n-3].(*Object)
			if x.b&1 != 0 {
				o = st[n-4].(*Object)
			}
			g := st[n-1].(*Object)
			g.in.(*fn).home = o
			key := in.key(st[n-2])
			if x.b&2 != 0 {
				key.y = private
			}
			if x.a == 'm' {
				in.charge(80)
				o.put(key, g, fHid)
			} else {
				in.access(o, key, g, byte(x.a), fConf)
			}
			st = st[:n-2]
		case oFields:
			g := in.closure(f.c.codes[x.a], sc)
			g.in.(*fn).home = st[n-1].(*Object)
			st[n-2].(*Object).in.(*fn).fields = g
		case oStatic: // ctor: ctor f ctor
			g := in.closure(f.c.codes[x.a], sc)
			g.in.(*fn).home = st[n-1].(*Object)
			st = append(st, g, st[n-1])
		case oField: // o k v:
			key := in.key(st[n-2])
			if x.a == 1 {
				key.y = private
			}
			o, ok := st[n-3].(*Object)
			if ok {
				in.charge(80)
				if i, is := index(key.s); is && o.isArray() && key.y == nil {
					in.setAt(o, i, st[n-1])
				} else {
					o.put(key, st[n-1], fAll)
				}
			}
			st = st[:n-3]
		case oKey:
			switch v := st[n-1].(type) {
			case string, *Symbol, float64:
			default:
				if key := in.key(v); key.y != nil {
					st[n-1] = key.y
				} else {
					st[n-1] = key.s
				}
			}
		case oJump:
			pc = int(x.a)
		case oIfNot:
			if !truth(st[n-1]) {
				pc = int(x.a)
			}
			st = st[:n-1]
		case oIf:
			if truth(st[n-1]) {
				pc = int(x.a)
			}
			st = st[:n-1]
		case oAnd, oOr:
			if truth(st[n-1]) == (x.op == oOr) {
				pc = int(x.a)
			} else {
				st = st[:n-1]
			}
		case oNullish:
			if !nullish(st[n-1]) {
				pc = int(x.a)
			} else {
				st = st[:n-1]
			}
		case oChain: // with b there is a this on top, which goes too
			if nullish(st[n-1-int(x.b)]) {
				st = append(st[:n-1-int(x.b)], nil)
				pc = int(x.a)
			}
		case oDefault:
			if st[n-1] != nil {
				pc = int(x.a)
			} else {
				st = st[:n-1]
			}
		case oIter:
			if x.b == 2 {
				st[n-1] = in.namesOf(st[n-1])
			} else {
				st[n-1] = in.iterate(st[n-1], plain(f.c.k[x.a]), x.b == 1)
			}
		case oNext:
			v, ok := in.next(st[n-1].(*iter))
			if !ok {
				st = st[:n-1]
				pc = int(x.a)
				break
			}
			st = append(st, v)
		case oNextWait:
			it := st[n-1].(*iter)
			if it.plain {
				v, ok := in.next(it)
				st = append(st, in.result(v, !ok))
				break
			}
			st = append(st, in.call(it.next, it.o))
		case oUnpack: // it result: it value, or with b only the value of the end
			o, ok := st[n-1].(*Object)
			if !ok {
				panic(in.typeError("Iterator result " + in.brief2(st[n-1]) + " is not an object"))
			}
			if truth(in.get(o, k("done"))) {
				if x.b == 1 {
					st[n-2] = in.get(o, k("value"))
					st = st[:n-1]
				} else {
					st = st[:n-2]
				}
				pc = int(x.a)
				break
			}
			st[n-1] = in.get(o, k("value"))
		case oAwaitIf:
			if !st[n-2].(*iter).plain {
				break
			}
			if _, ok := st[n-1].(*Object); !ok {
				break
			}
			fallthrough
		case oAwait:
			v := st[n-1]
			f.st = st[:n-1]
			clear(st[n-1 : cap(st)]) // it may be there for long, and is not to hold what it has done with
			return v, awaits, false
		case oTake:
			v, _ := in.next(st[n-1].(*iter))
			st = append(st, v)
		case oTakeRest:
			l := in.array(nil)
			st = append(st, l)
			f.st = st
			for {
				v, ok := in.next(st[n-1].(*iter))
				if !ok {
					break
				}
				in.step(1)
				in.append(l, v)
			}
		case oClose, oCloseDone:
			in.close(st[n-1].(*iter))
			st = st[:n-1]
		case oCloseUnder: // it v: v
			it := st[n-2].(*iter)
			st[n-2] = st[n-1]
			st = st[:n-1]
			f.st = st
			in.close(it)
		case oTry:
			f.tries = append(f.tries, try{int(x.a), n, sc, x.b == 1})
		case oEndTry:
			f.tries = f.tries[:len(f.tries)-1]
		case oThrow:
			v := st[n-1]
			in.nest = nest
			if r, ok := v.(*returning); ok {
				if !in.unwind(v, f) {
					in.f = f
					st = append(st[:0], r.v)
					f.c, pc = theEnd, 0
					code = theEnd.ins
					continue
				}
			} else {
				if x.a == 0 {
					in.lastThrown, in.thrownAt = v, where{f.c.src, int(x.at), false}
				}
				if !in.unwind(v, base) {
					past = true
					panic(thrown{v})
				}
			}
			f = in.f
			st, sc, code, pc = f.st, f.sc, f.c.ins, f.pc
		case oReturn:
			v := st[n-1]
			if f.c.derived {
				if f.c.field && f.lex.this == unset {
					in.super(f.lex, f.lex.args)
				}
				if _, ok := v.(*Object); !ok {
					if v = f.lex.this; v == unset {
						panic(in.fail(in.p.referenceError, "Must call super constructor in derived class before accessing 'this' or returning from derived constructor"))
					}
				}
			} else if f.made != nil {
				if _, ok := v.(*Object); !ok {
					v = f.made
				}
			}
			in.f = f.up
			if f == base {
				return v, returned, false
			}
			f = in.f
			st, sc, code, pc = append(f.st, v), f.sc, f.c.ins, f.pc
		case oYield:
			v := st[n-1]
			f.st = st[:n-1]
			clear(st[n-1 : cap(st)])
			return v, yielded, false
		case oYieldAll:
			it := st[n-1].(*iter)
			v, ok := in.next(it)
			if !ok {
				st[n-1] = it.o // next puts there what the iterator ended with
				break
			}
			f.pc, f.st, f.all = pc-1, st, true // it comes here again, and what is sent then is not kept
			return v, yielded, false
		case oScope:
			in.charge(48 + 16*int(x.a))
			sc = &scope{v: make([]any, x.a), up: sc}
			for _, i := range f.c.k[x.b].([]int32) {
				sc.v[i] = unset
			}
			f.sc = sc
		case oPopScope:
			sc = sc.up
			f.sc = sc
		case oFreshScope:
			in.charge(48 + 16*len(sc.v))
			sc = &scope{v: slices.Clone(sc.v), up: sc.up}
			f.sc = sc
		case oTypeof:
			st[n-1] = kind(st[n-1])
		case oNot:
			st[n-1] = !truth(st[n-1])
		case oMinus:
			if y, ok := in.numeric2(st[n-1]).(*big.Int); ok {
				in.charge(48 + y.BitLen()/8)
				st[n-1] = new(big.Int).Neg(y)
			} else {
				st[n-1] = -in.num(st[n-1])
			}
		case oPlus:
			st[n-1] = in.num(st[n-1])
		case oFlip:
			if y, ok := in.numeric2(st[n-1]).(*big.Int); ok {
				in.charge(48 + y.BitLen()/8)
				st[n-1] = new(big.Int).Not(y)
			} else {
				st[n-1] = float64(^int32Of(in.num(st[n-1])))
			}
		case oInc, oDec:
			d := 1.0
			if x.op == oDec {
				d = -1
			}
			switch y := in.numeric2(st[n-1]).(type) {
			case float64:
				st[n-1] = y + d
			case *big.Int:
				in.charge(48 + y.BitLen()/8)
				st[n-1] = new(big.Int).Add(y, big.NewInt(int64(d)))
			}
		case oNumeric:
			st[n-1] = in.numeric2(st[n-1])
		case oText:
			st[n-1] = in.str(st[n-1])
		case oTemplate:
			l := st[n-int(x.a):]
			s := in.build()
			for _, v := range l {
				_, _ = s.WriteString(v.(string))
			}
			st = append(st[:n-int(x.a)], fixPairs(in.built(s)))
		case oRegex:
			st = append(st, in.newRegex(f.c.k[x.a].(string), f.c.k[x.b].(string)))
		case oImport:
			st[n-1] = in.importLater(st[n-1], f.c.src.file)
		case oImportAll:
			st = append(st, in.importNow(f.c.k[x.a].(string), f.c.src.file))
		case oImportName:
			o, s := st[n-1].(*Object), f.c.k[x.a].(string)
			if s == "*" {
				st = append(st, o)
				break
			}
			p, ok := in.own(o, k(s))
			if !ok {
				panic(in.notExported(s, plain(f.c.k[x.b]), f))
			}
			st = append(st, p.v)
		case oExport:
			in.exports(f).put(k(f.c.k[x.a].(string)), st[n-1], fEnum|fWrite)
			st = st[:n-1]
		case oExportAll:
			o := in.exports(f)
			for _, p := range st[n-1].(*Object).props {
				if p.k.s != "default" && p.k.y == nil && o.find(p.k) < 0 {
					o.put(p.k, p.v, fEnum|fWrite)
				}
			}
			st = st[:n-1]
		default:
			a, b := st[n-2], st[n-1]
			if p, ok := a.(float64); ok {
				if q, ok := b.(float64); ok {
					if v, ok := quickly(int(x.op)-oBinary, p, q); ok {
						st[n-2] = v
						st = st[:n-1]
						break
					}
				}
			}
			v := in.binary(int(x.op)-oBinary, a, b, func() string { return plain(f.c.k[x.a]) })
			st[n-2] = v
			st = st[:n-1]
		}
	}
}

// theEnd is what is left of a function that was told to return and has done its finally.
var theEnd = &code{src: &source{}, ins: []ins{{op: oReturn}}, args: -1, self: -1}

type where struct {
	src *source
	at  int
	own bool // it was thrown by a function of ours, which may show lines of node's
}

func wordAt(s string, at int) string {
	end := at
	for end < len(s) && (namePart(rune(s[end])) || s[end] >= 0x80) {
		end++
	}
	return s[at:end]
}

// fixPairs joins halves of pairs that came from two texts.
func fixPairs(s string) string {
	if !strings.Contains(s, "\xed") {
		return s
	}
	var b []byte
	for i := 0; i < len(s); {
		if s[i] == 0xed && i+2 < len(s) && s[i+1] >= 0xb0 {
			r, _ := decode(s[i:])
			b = putUnit(b, uint16(r)) //nolint:gosec // half of a pair
			i += 3
			continue
		}
		b = append(b, s[i])
		i++
	}
	return string(b)
}

const (
	bAdd = iota
	bSub
	bMul
	bDiv
	bMod
	bPow
	bOr
	bAnd
	bXor
	bShl
	bShr
	bUshr
	bEq
	bNe
	bSame
	bDiffer
	bLess
	bMore
	bAtMost
	bAtLeast
	bIn
	bInstance
)

func quickly(op int, a, b float64) (any, bool) {
	switch op {
	case bAdd:
		return a + b, true
	case bSub:
		return a - b, true
	case bMul:
		return a * b, true
	case bDiv:
		return a / b, true
	case bMod:
		if a >= 0 && b > 0 && a < 1<<53 && b < 1<<53 && a == math.Trunc(a) && b == math.Trunc(b) {
			return float64(int64(a) % int64(b)), true
		}
		return math.Mod(a, b), true
	case bPow:
		if (a == 1 || a == -1) && (b != b || math.IsInf(b, 0)) {
			return math.NaN(), true
		}
		return math.Pow(a, b), true
	case bOr:
		return float64(int32Of(a) | int32Of(b)), true
	case bAnd:
		return float64(int32Of(a) & int32Of(b)), true
	case bXor:
		return float64(int32Of(a) ^ int32Of(b)), true
	case bShl:
		return float64(int32Of(a) << (uint32Of(b) & 31)), true
	case bShr:
		return float64(int32Of(a) >> (uint32Of(b) & 31)), true
	case bUshr:
		return float64(uint32Of(a) >> (uint32Of(b) & 31)), true
	case bEq, bSame:
		return a == b, true
	case bNe, bDiffer:
		return a != b, true
	case bLess:
		return a < b, true
	case bMore:
		return a > b, true
	case bAtMost:
		return a <= b, true
	case bAtLeast:
		return a >= b, true
	}
	return nil, false
}

func (in *Interp) binary(op int, a, b any, shown func() string) any {
	switch op {
	case bSame:
		if x, ok := a.(string); ok {
			in.step(len(x) / 64)
		}
		return same(a, b)
	case bDiffer:
		return !same(a, b)
	case bEq:
		return in.equal(a, b)
	case bNe:
		return !in.equal(a, b)
	case bLess:
		r, ok := in.less(a, b)
		return ok && r
	case bMore:
		r, ok := in.less(b, a)
		return ok && r
	case bAtMost:
		r, ok := in.less(b, a)
		return ok && !r
	case bAtLeast:
		r, ok := in.less(a, b)
		return ok && !r
	case bIn:
		o, ok := b.(*Object)
		if !ok {
			panic(in.typeError("Cannot use 'in' operator to search for '" + in.str(a) + "' in " + plain(b)))
		}
		return in.has(o, in.key(a))
	case bInstance:
		return in.instance(a, b, shown)
	case bAdd:
		a, b = in.prim(a, "default"), in.prim(b, "default")
		_, x := a.(string)
		_, y := b.(string)
		if x || y {
			return in.join(in.str(a), in.str(b))
		}
	}
	a, b = in.numeric2(a), in.numeric2(b)
	x, ok := a.(*big.Int)
	y, ok2 := b.(*big.Int)
	if ok != ok2 {
		panic(in.typeError("Cannot mix BigInt and other types, use explicit conversions"))
	}
	if !ok {
		r, _ := quickly(op, a.(float64), b.(float64))
		return r
	}
	return in.bigs(op, x, y)
}

func (in *Interp) bigs(op int, x, y *big.Int) any {
	n := max(x.BitLen(), y.BitLen())
	z := new(big.Int)
	most := func(bits int) {
		if bits > maxBig {
			panic(in.rangeError("Maximum BigInt size exceeded"))
		}
		in.charge(bits/8 + 64)
	}
	switch op {
	case bAdd:
		most(n + 1)
		return z.Add(x, y)
	case bSub:
		most(n + 1)
		return z.Sub(x, y)
	case bMul:
		most(x.BitLen() + y.BitLen())
		in.step(x.BitLen() / 64 * (y.BitLen() / 64) / 8)
		return z.Mul(x, y)
	case bDiv, bMod:
		if y.Sign() == 0 {
			panic(in.rangeError("Division by zero"))
		}
		most(n)
		in.step(max(0, x.BitLen()-y.BitLen()) / 64 * (y.BitLen() / 64) / 4)
		if op == bDiv {
			return z.Quo(x, y)
		}
		return z.Rem(x, y)
	case bPow:
		if y.Sign() < 0 {
			panic(in.rangeError("Exponent must be non-negative"))
		}
		if x.BitLen() > 1 {
			if !y.IsInt64() || y.Int64() > maxBig {
				panic(in.rangeError("Maximum BigInt size exceeded"))
			}
			most(x.BitLen() * int(y.Int64()))
			in.step(x.BitLen() * int(y.Int64()) / 64 * (x.BitLen() * int(y.Int64()) / 4096))
		}
		return z.Exp(x, y, nil)
	case bOr:
		most(n + 1)
		return z.Or(x, y)
	case bAnd:
		most(n + 1)
		return z.And(x, y)
	case bXor:
		most(n + 1)
		return z.Xor(x, y)
	case bShl, bShr:
		if !y.IsInt64() || y.Int64() > maxBig || y.Int64() < -maxBig {
			if x.Sign() == 0 {
				return z
			}
			panic(in.rangeError("Maximum BigInt size exceeded"))
		}
		s := int(y.Int64())
		if op == bShr {
			s = -s
		}
		most(x.BitLen() + max(0, s))
		if s < 0 {
			return z.Rsh(x, uint(-s))
		}
		return z.Lsh(x, uint(s))
	}
	panic(in.typeError("BigInts have no unsigned right shift, use >> instead"))
}

func (in *Interp) instance(a, b any, shown func() string) bool {
	c, ok := b.(*Object)
	if !ok {
		panic(in.typeError("Right-hand side of 'instanceof' is not an object"))
	}
	if in.function(c) == nil {
		panic(in.typeError("Right-hand side of 'instanceof' is not callable"))
	}
	if h := in.get(c, key{y: in.p.hasInstance}); h != nil {
		return truth(in.call(h, c, a))
	}
	if f := in.function(c); f.bound != nil {
		c = f.bound
	}
	o, ok := a.(*Object)
	if !ok {
		return false
	}
	p, _ := in.get(c, k("prototype")).(*Object)
	if p == nil {
		panic(in.typeError("Function has non-object prototype 'undefined' in instanceof check"))
	}
	_ = shown
	for n := 0; o.proto != nil && n < 1000; n++ {
		if o = o.proto; o == p {
			return true
		}
	}
	return false
}

// numeric2 is a value as a number or a BigInt.
func (in *Interp) numeric2(v any) any {
	switch v := in.prim(v, "number").(type) {
	case float64, *big.Int:
		return v
	default:
		return in.num(v)
	}
}

// getFor is o[k] for a getter that is to see another this.
func (in *Interp) getFor(o *Object, k key, this any) any {
	for ; o != nil; o = o.proto {
		if x := proxyOf(o); x != nil {
			return in.proxyGet(x, k, this)
		}
		if p, ok := in.own(o, k); ok {
			if p.f&fAcc == 0 {
				return p.v
			}
			if p.get == nil {
				return nil
			}
			return in.call(p.get, this)
		}
	}
	return nil
}

func (in *Interp) setElement(v, i, x any) {
	if f, ok := i.(float64); ok {
		if n := int(f); float64(n) == f && n >= 0 && n < 1<<32-1 {
			if o, ok := v.(*Object); ok {
				if o.isArray() {
					in.setAt(o, n, x)
					return
				}
				if w, ok := o.in.(*view); ok {
					if x = in.numeric(w, x); n < w.n {
						w.set(n, x)
					}
					return
				}
			}
		}
	}
	in.set(v, in.key(i), x)
}

func (in *Interp) closure(c *code, sc *scope) *Object {
	in.charge(320)
	o := &Object{class: "Function", proto: in.p.function}
	switch {
	case c.gen && c.async:
		o.proto = in.p.asyncGeneratorFunction
	case c.gen:
		o.proto = in.p.generatorFunction
	case c.async:
		o.proto = in.p.asyncFunction
	}
	o.in = &fn{name: c.name, length: c.length, c: c, sc: sc}
	return o
}

func (in *Interp) access(o *Object, key key, g *Object, kind byte, f uint8) {
	in.charge(80)
	i := o.find(key)
	if i < 0 || o.props[i].f&fAcc == 0 {
		o.put(key, nil, f|fAcc)
		i = o.find(key)
	}
	if kind == 'g' {
		o.props[i].get = g
	} else {
		o.props[i].set = g
	}
}

// copyTo is {...v}, but for some keys.
func (in *Interp) copyTo(o *Object, v any, but []any) {
	if s, ok := v.(string); ok {
		v = in.objectOf(s)
	}
	from, ok := v.(*Object)
	if !ok {
		return
	}
	skip := map[key]bool{}
	for _, b := range but {
		skip[in.key(b)] = true
	}
	for _, key := range in.keys(from, false, true) {
		if skip[key] {
			continue
		}
		in.charge(80)
		x := in.get(from, key)
		if i, ok := index(key.s); ok && o.isArray() && key.y == nil {
			in.setAt(o, i, x)
			continue
		}
		o.put(key, x, fAll)
	}
}

// namesOf is what for (… in v) goes through.
func (in *Interp) namesOf(v any) *iter {
	it := &iter{}
	if nullish(v) {
		return it
	}
	o := in.objectOf(v)
	seen := map[string]bool{}
	for n := 0; o != nil && n < 1000; n++ {
		for _, key := range in.keys(o, false, false) {
			if o.proto != nil {
				if seen[key.s] {
					continue
				}
				seen[key.s] = true
			}
			it.keys = append(it.keys, key)
		}
		o = o.proto
	}
	it.o = v
	return it
}

func (in *Interp) iterate(v any, shown string, async bool) *iter {
	it := &iter{async: async}
	if async {
		if f := in.member(v, in.p.asyncIterator); !nullish(f) {
			it.o = in.call(f, v)
			it.next = in.get(it.o, k("next"))
			return it
		}
		it.plain = true
	}
	switch x := v.(type) {
	case string:
		it.s, it.o = x, x
		return it
	case *Object:
		if x.isArray() && !in.changed {
			it.arr = x
			return it
		}
	}
	f := in.member(v, in.p.iterator)
	if !callable(f) {
		const inner = " is not iterable (cannot read property Symbol(Symbol.iterator))"
		switch at, ok := strings.CutPrefix(shown, "\x01"); { // spread as the last argument of a call
		case ok && nullish(v):
			panic(in.typeError(at + " is not iterable (cannot read property " + plain(v) + ")"))
		case ok && in.major() == "18":
			panic(in.typeError("Found non-callable @@iterator"))
		case ok:
			panic(in.typeError("Spread syntax requires ...iterable[Symbol.iterator] to be a function"))
		}
		switch at, ok := strings.CutPrefix(shown, "\x02"); { // a pattern in a pattern
		case ok && nullish(v):
			panic(in.typeError("Cannot destructure property 'Symbol(Symbol.iterator)' of '" + at + "' as it is " + plain(v) + "."))
		case ok:
			panic(in.typeError(at + inner))
		case shown == "" && !async:
			panic(in.typeError(callSite(v) + inner))
		case shown == "":
			shown = in.brief2(v)
		}
		if async {
			panic(in.typeError(shown + " is not async iterable"))
		}
		panic(in.typeError(shown + " is not iterable"))
	}
	it.o = in.call(f, v)
	if !isObject(it.o) {
		panic(in.typeError("Result of the Symbol.iterator method is not an object"))
	}
	it.next = in.get(it.o, k("next"))
	return it
}

// member is v[y], or undefined where there is nothing.
func (in *Interp) member(v any, y *Symbol) any {
	if nullish(v) {
		return nil
	}
	return in.get(v, key{y: y})
}

// next is the next value. When there is none, o is what the iterator ended with.
func (in *Interp) next(it *iter) (v any, ok bool) {
	if it.end {
		return nil, false
	}
	switch {
	case it.keys != nil || it.next == nil && it.arr == nil && it.s == "" && !isText(it.o):
		for it.i < len(it.keys) {
			key := it.keys[it.i]
			it.i++
			if o, ok := it.o.(*Object); ok && !in.has(o, key) {
				continue // it is gone by now
			}
			return key.s, true
		}
	case it.arr != nil:
		if it.i < len(it.arr.arr) {
			v := it.arr.arr[it.i]
			it.i++
			if v == hole {
				v = nil
			}
			return v, true
		}
	case it.next == nil:
		if it.i < len(it.s) {
			_, n := decode(it.s[it.i:])
			v := it.s[it.i : it.i+n]
			it.i += n
			return v, true
		}
	default:
		r, isObj := in.call(it.next, it.o).(*Object)
		if !isObj {
			panic(in.typeError("Iterator result undefined is not an object"))
		}
		if !truth(in.get(r, k("done"))) {
			return in.get(r, k("value")), true
		}
		it.o = in.get(r, k("value"))
		it.end = true
		return nil, false
	}
	it.end, it.o = true, nil
	return nil, false
}

func isText(v any) bool { _, ok := v.(string); return ok }

// close tells an iterator that no more is wanted.
func (in *Interp) close(it *iter) {
	if it.end || it.next == nil {
		return
	}
	it.end = true
	if f := in.get(it.o, k("return")); callable(f) {
		in.call(f, it.o)
	}
}

// each goes through what can be iterated.
func (in *Interp) each(v any, shown string, f func(v any) bool) {
	it := in.iterate(v, shown, false)
	in.held = append(in.held, it)
	for {
		x, ok := in.next(it)
		if !ok {
			break
		}
		in.step(1)
		if !f(x) {
			in.close(it)
			break
		}
	}
	in.held = in.held[:len(in.held)-1]
}

// result is {value, done}.
func (in *Interp) result(v any, done bool) *Object {
	o := in.object()
	o.put(k("value"), v, fAll)
	o.put(k("done"), done, fAll)
	return o
}

func (in *Interp) tag(t *tagged) *Object {
	if t.o == nil {
		l, raw := in.array(nil), in.array(nil)
		for i := 0; i < len(t.t); i += 2 {
			in.append(l, t.t[i])
			in.append(raw, t.t[i+1])
		}
		raw.fixed = noNew | noDelete | noWrite
		l.put(k("raw"), raw, 0)
		l.fixed = raw.fixed
		t.o = l
	}
	return t.o
}

// trace is what an error says of where it was made.
func (in *Interp) trace(limit int, skip *Object) string {
	var b strings.Builder
	n := 0
	line := func(s string) {
		if n++; n <= limit {
			b.WriteString("\n    at " + s)
		}
	}
	nats := len(in.nats) - 1
	natives := func(f *frame) {
		for ; nats >= 0 && in.nats[nats].f == f; nats-- {
			o := in.nats[nats].o
			if f != nil && strings.HasPrefix(f.c.src.file, prelude) && o != skip {
				continue
			}
			g := in.function(o)
			if o == skip {
				b.Reset()
				n = 0
				skip = nil
				continue
			}
			if g.name == "" || g.loc == "-" {
				continue
			}
			loc := g.loc
			s := g.name
			if i := strings.LastIndexByte(loc, ' '); i >= 0 {
				s, loc = loc[:i], loc[i+1:]
			}
			switch _, short, ok := strings.Cut(s, "."); {
			case loc == "":
				loc = "<anonymous>"
			case loc == "<anonymous>" && (s == "Proxy" || strings.HasPrefix(s, "new ")):
				if s == "new Array" || s == "new Proxy" || s == "Proxy" { // which run in the frame of who calls them
					continue
				}
				if !in.nats[nats].made {
					s = s[4:]
				}
			case loc == "<anonymous>" && ok && !strings.HasPrefix(short, "<"):
				if s = short; !nullish(in.nats[nats].this) {
					s = in.typeOf(in.nats[nats].this) + "." + short
				}
			}
			s += " (" + loc + ")"
			if name, _, _ := strings.Cut(strings.TrimPrefix(s, "new "), " ("); nodeInside().any[name].frames[0] != "" {
				s = "\x00" + name + "\t" + s
			}
			line(s)
		}
	}
	f := in.f
	var last *frame
	for ; f != nil && n < limit+2; f = f.up {
		last = f
		natives(f)
		if f.c == theEnd {
			continue
		}
		if f.lex != nil && f.lex.fn != nil && f.lex.fn == skip {
			b.Reset()
			n = 0
			skip = nil
			continue
		}
		for s := range strings.SplitSeq(in.placeOf(f), "\n    at ") {
			if s != "" {
				line(s)
			}
		}
	}
	natives(nil)
	if last != nil && last.co != nil && last.co.async && !last.co.gen {
		in.waiting(last.co.p, line)
	}
	for _, s := range in.below {
		line(s)
	}
	return b.String()
}

// waiting gives line those who wait for a promise, and those who wait for them.
func (in *Interp) waiting(o *Object, line func(string)) {
	for range 200 {
		p, ok := o.in.(*promise)
		if !ok || len(p.waits) == 0 || p.waits[0].co == nil {
			return
		}
		co := p.waits[0].co
		if s := in.placeOf(co.f); s != "" {
			line("async " + s)
		}
		if !co.async || co.gen || co.p == nil {
			return
		}
		o = co.p
	}
}

// typeOf is what a trace calls what a function was called on.
func (in *Interp) typeOf(this any) string {
	o, ok := this.(*Object)
	if !ok {
		return map[string]string{"string": "String", "number": "Number", "boolean": "Boolean", "symbol": "Symbol", "bigint": "BigInt"}[kind(this)]
	}
	if g := in.function(o); g != nil {
		if g.c != nil && g.c.class {
			return g.name
		}
		return "Function"
	}
	c := in.className(o)
	if c != "" && c != "Object" {
		return c
	}
	for p, n := o, 0; p != nil && n < 100; p, n = p.proto, n+1 {
		if i := p.find(key{y: in.p.tag}); i >= 0 {
			if s, ok := p.props[i].v.(string); ok && s != "" {
				return s
			}
		}
	}
	return "Object"
}

// method is the name of a function in a trace with what it was called on, and as what.
func (in *Interp) method(f *frame, name string) string {
	c := in.typeOf(f.this)
	o, ok := f.this.(*Object)
	as := ""
	if ok && f.lex != nil {
		as = in.calledAs(o, f, name)
	}
	switch {
	case name == "":
		return c + "." + cmp.Or(as, "<anonymous>")
	case as != "" && !strings.HasSuffix(name, as):
		name += " [as " + as + "]"
	}
	if strings.HasPrefix(name, c) {
		return name
	}
	return c + "." + name
}

// calledAs is under which name an object has the function that runs, if it is under one only.
func (in *Interp) calledAs(o *Object, f *frame, name string) string {
	is := func(p prop) bool {
		x, ok := p.v.(*Object)
		if !ok || p.f&fAcc != 0 {
			return false
		}
		g, ok := x.in.(*fn)
		return ok && g.c == f.c
	}
	if name != "" {
		for p, n := o, 0; p != nil && n < 100; p, n = p.proto, n+1 {
			if i := p.find(k(name)); i >= 0 && is(p.props[i]) {
				return name
			}
		}
	}
	as := ""
	for p, n := o, 0; p != nil && n < 100; p, n = p.proto, n+1 {
		in.step(len(p.props))
		for _, x := range p.props {
			if x.k.y == nil && is(x) {
				if as != "" {
					return ""
				}
				as = x.k.s
			}
		}
	}
	return as
}

func (in *Interp) placeOf(f *frame) string {
	at := 0
	if f.pc > 0 {
		at = int(f.c.ins[f.pc-1].at)
	}
	if f.c.src.file == "" {
		return ""
	}
	if strings.HasPrefix(f.c.src.file, prelude) {
		if f.up == nil || !strings.HasPrefix(f.up.c.src.file, prelude) {
			return in.markOf(f)
		}
		return ""
	}
	in.step(at / 16)
	l, col, _ := f.c.src.line(at)
	loc := f.c.src.file + ":" + strconv.Itoa(l) + ":" + strconv.Itoa(col)
	name := f.c.name
	if f.c.src.from != "" {
		loc = "eval at " + f.c.src.from + ", " + loc
	}
	switch {
	case f.c.top && f.c.src.from != "":
		name = "eval"
	case f.c.top && f.c.params > 0:
		name = "Object.<anonymous>"
	case f.c.top:
		return loc
	case f.made != nil || f.c.class:
		name = "new " + name
	case strings.HasPrefix(name, "get "), strings.HasPrefix(name, "set "), strings.HasPrefix(name, "#"):
		if in.major() == "18" && name[0] != '#' {
			name += " [as " + name[4:] + "]"
		}
	case !nullish(f.this) && f.this != any(in.global):
		name = in.method(f, name)
	}
	if name == "" {
		return loc
	}
	return name + " (" + loc + ")"
}
