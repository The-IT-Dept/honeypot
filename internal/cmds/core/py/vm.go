package py

import (
	"fmt"
	"runtime"
	"slices"
	"strings"

	"github.com/the-it-dept/honeypot/internal/budget"
)

// Frame is a call of a function.
type Frame struct {
	code    *Code
	fn      *Function
	pc      int
	stack   []Value
	locals  []Value
	names   *Dict // the namespace of a module or a class
	space   Value // which is this, when that is not a plain dictionary
	globals *Dict
	builtin *Dict
	back    *Frame
	gen     *Gen
	kw      []string
	made    Value // what a class returns whose __init__ this is
	depth   int
	extra   *Dict // f_locals of a function, once somebody asked
	bare    bool  // what called it has no values that nobody else knows of
	mark
}

func (f *Frame) place() place {
	if len(f.code.ins) == 0 || len(f.code.poss) == 0 {
		return place{line: int32(f.code.first), eline: int32(f.code.first)}
	}
	return f.code.poss[f.code.ins[min(f.pc, len(f.code.ins)-1)].pos]
}

// Gen is a generator, a coroutine or an asynchronous generator.
type Gen struct {
	typ      *Type
	frame    *Frame
	exc      excItem
	started  bool
	running  bool
	done     bool
	name     string
	qual     string
	code     *Code
	awaited  bool
	closed   bool // an asynchronous one that was closed
	hooked   bool
	finalize Value
	mark
}

func (t *Thread) newGen(f *Frame) *Gen {
	g := &Gen{typ: genT, frame: f, name: f.code.name, qual: f.code.qual, code: f.code}
	if f.fn != nil {
		g.name, g.qual = f.fn.name, f.fn.qual
	}
	switch {
	case f.code.flags&flagCoroutine != 0:
		g.typ = coroT
	case f.code.flags&flagAsyncGen != 0:
		g.typ = asyncGenT
	}
	f.gen = g
	t.charge(700 + 16*len(f.locals))
	return g
}

// newFrame binds the arguments of a call to the parameters of f.
func (t *Thread) newFrame(f *Function, a []Value, kw *Kw) *Frame {
	c := f.code.ready()
	if len(c.vars) > 32 || t.depth%nested > 500 { // garbage soon, unless it is one of many inside another
		t.charge(256 + 16*len(c.vars))
	}
	l := t.values(len(c.vars))
	fr := &Frame{code: c, fn: f, locals: l, globals: f.globals, builtin: t.in.builtins.d}
	cellsOf(l[len(l)-c.nfree:], f.closure)
	n := copy(l[:c.argc], a)
	at := c.argc + c.kwonly
	if c.flags&flagStar != 0 {
		if len(a) > c.argc {
			l[at] = &Tuple{l: t.clone(a[c.argc:])}
		} else {
			l[at] = noArgs
		}
		at++
	}
	if kw == nil && len(a) == c.argc && c.kwonly == 0 && c.flags&flagKw == 0 {
		return fr
	}
	var rest *Dict
	if c.flags&flagKw != 0 {
		rest = NewDict()
		l[at] = rest
	}
	if kw != nil {
		t.keywords(f, c, l, kw, rest)
	}
	if len(a) > c.argc && c.flags&flagStar == 0 {
		t.tooMany(f, c, l, len(a))
	}
	if n < c.argc {
		first := c.argc - len(f.defs)
		var missing []string
		for i := n; i < c.argc; i++ {
			if l[i] == nil {
				if i >= first {
					l[i] = f.defs[i-first]
				} else {
					missing = push(t, missing, c.vars[i])
				}
			}
		}
		t.missing(f, missing, "positional")
	}
	if c.kwonly > 0 {
		var missing []string
		for i := c.argc; i < c.argc+c.kwonly; i++ {
			if l[i] == nil {
				if f.kwdefs != nil {
					if v, ok := f.kwdefs.Str(c.vars[i]); ok {
						l[i] = v
						continue
					}
				}
				missing = push(t, missing, c.vars[i])
			}
		}
		t.missing(f, missing, "keyword-only")
	}
	return fr
}

var noArgs = &Tuple{}

func cellsOf(out []Value, l []*cell) {
	for i, c := range l {
		out[i] = c
	}
}

// kwOf makes keyword arguments of a dict.
func (t *Thread) kwOf(d *Dict) *Kw {
	kw := &Kw{k: some[string](t, d.live)[:0], v: t.values(d.live)[:0]}
	for i := range d.ents {
		if e := &d.ents[i]; e.n != nil {
			kw.k, kw.v = append(kw.k, e.k.(string)), append(kw.v, e.v)
		}
	}
	return kw
}

func (t *Thread) keywords(f *Function, c *Code, l []Value, kw *Kw, rest *Dict) {
	for i, k := range kw.k {
		j := slices.Index(c.vars[c.posOnly:c.argc+c.kwonly], k)
		if j < 0 {
			if rest != nil {
				t.charge(entSize)
				rest.SetStr(k, kw.v[i])
				continue
			}
			if p := slices.Index(c.vars[:c.posOnly], k); p >= 0 {
				t.raise(TypeError, "%s() got some positional-only arguments passed as keyword arguments: '%s'", f.qual, k)
			}
			t.raise(TypeError, "%s() got an unexpected keyword argument '%s'", f.qual, k)
		}
		if j += c.posOnly; l[j] != nil {
			t.raise(TypeError, "%s() got multiple values for argument '%s'", f.qual, k)
		}
		l[j] = kw.v[i]
	}
}

func (t *Thread) tooMany(f *Function, c *Code, l []Value, given int) {
	kwonly := 0
	for _, v := range l[c.argc : c.argc+c.kwonly] {
		if v != nil {
			kwonly++
		}
	}
	takes := t.sprintf("%d", c.argc)
	pl := plural(c.argc)
	if len(f.defs) > 0 {
		takes, pl = t.sprintf("from %d to %d", c.argc-len(f.defs), c.argc), "s"
	}
	was := "were"
	if given == 1 && kwonly == 0 {
		was = "was"
	}
	more := ""
	if kwonly > 0 {
		more = t.sprintf(" positional argument%s (and %d keyword-only argument%s)", plural(given), kwonly, plural(kwonly))
	}
	t.raise(TypeError, "%s() takes %s positional argument%s but %d%s %s given", f.qual, takes, pl, given, more, was)
}

func (t *Thread) missing(f *Function, l []string, kind string) {
	if len(l) == 0 {
		return
	}
	for i := range l {
		l[i] = t.cat("'", l[i], "'")
	}
	s := l[0]
	switch n := len(l); {
	case n == 2:
		s = t.cat(l[0], " and ", l[1])
	case n > 2:
		s = t.cat(t.joinedBy(l[:n-1], ", "), ", and ", l[n-1])
	}
	t.raise(TypeError, "%s() missing %d required %s argument%s: %s", f.qual, len(l), kind, plural(len(l)), s)
}

func (t *Thread) callFunc(f *Function, a []Value, kw *Kw) Value {
	fr := t.newFrame(f, a, kw)
	if fr.code.flags&(flagGenerator|flagCoroutine|flagAsyncGen) != 0 {
		return t.newGen(fr)
	}
	return t.run(fr)
}

// run runs a frame, and those it calls, until it returns.
func (t *Thread) run(f *Frame) Value {
	t.deeper()
	f.back, f.depth = t.frame, t.depth
	t.frame = f
	for {
		v, err := t.exec(f)
		if err == nil {
			t.frame = f.back
			t.depth = f.depth - 1
			return v
		}
		if !t.unwind(f, err) {
			t.frame = f.back
			t.depth = f.depth - 1
			panic(&pyErr{err})
		}
	}
}

// unwind finds what handles an exception, in the frame it came from or one that called it, up to entry.
func (t *Thread) unwind(entry *Frame, o *Object) bool {
	e := o.exc()
	skip := 0
	for f := t.frame; ; f = t.frame {
		in := f.code.ins[f.pc]
		switch {
		case in.op == opReraise, in.op == opRaise && in.arg == 0 && e.tb != nil: // it is known already where it came from
		case skip > 0:
			skip--
		default: // a comprehension is a part of the function around it
			at := f
			for ; at.code.hidden && at != entry && at.back != nil; at = at.back {
				skip++
			}
			if !f.code.src.inner {
				t.note(400)
				e.tb = &Traceback{next: e.tb, frame: at, pos: f.code.poss[in.pos], pc: f.pc}
			}
		}
		if in.h > 0 {
			h := f.code.hs[in.h-1]
			f.stack = append(f.stack[:h.depth], o)
			f.pc = int(h.to)
			f.kw = nil
			t.depth = f.depth
			return true
		}
		if f == entry {
			return false
		}
		t.frame = f.back
		f.back = nil
	}
}

// direct is the function of Python's that a call of g with a is one of, with what it gets, and what it is to make if it
// is an __init__. It is nil for whatever only call knows.
func (t *Thread) direct(g Value, a []Value) (fn *Function, args []Value, made Value) {
	var self Value
	switch x := g.(type) {
	case *Function:
		return x, a, nil
	case *Method:
		fn, _ = x.fn.(*Function)
		self = x.self
	case *Type:
		if init, ok := x.find("__init__").(*Function); ok && !x.builtin && (x.meta == nil || x.meta == typeT) && x.layout == nil && plainNew(x) {
			t.abstract(x)
			made = t.alloc(x, nil)
			fn, self = init, made
		}
	}
	if fn == nil {
		return nil, nil, nil
	}
	args = t.values(len(a) + 1)
	args[0] = self
	copy(args[1:], a)
	return fn, args, made
}

// exec runs the topmost frame until entry returns or something raises an exception, which it gives back.
func (t *Thread) exec(entry *Frame) (ret Value, err *Object) {
	t.entries = append(t.entries, entry)
	making, kept, roots := t.making, t.kept, len(t.roots)
	defer func() {
		t.entries = t.entries[:len(t.entries)-1]
		t.making, t.kept = making, kept
		t.unroot(roots)
		if ret != nil {
			t.got(ret)
		}
		switch e := recover().(type) {
		case nil:
		case *pyErr:
			err = e.o
		case *exit:
			panic(e)
		default: // a mistake of this package
			what := fmt.Sprint(e)
			if strings.Contains(what, "makeslice") {
				err = newExc(MemoryError)
				return
			}
			var b [4096]byte
			t.unknown(t.cat("internal error: ", what, "\n", t.copied(b[:runtime.Stack(b[:], false)])))
			err = newExc(SystemError, "error return without exception set")
		}
	}()
	f := t.frame
	ins := f.code.ins
	push := func(v Value) { f.stack = append(f.stack, v) }
	var dead Value // what an instruction let go of
	for {
		if t.ticks++; t.ticks >= 1024 || budget.Tight() {
			t.tick()
		}
		if t.making != making { // what the last instruction made is where it belongs
			t.making, t.kept = making, kept
			t.unroot(roots)
		}
		i := ins[f.pc]
		s := f.stack
		n := len(s)
		switch i.op {
		case opNop:
		case opPopTop:
			if t.in.watching {
				dead = s[n-1]
			}
			s[n-1] = nil
			f.stack = s[:n-1]
		case opCopy:
			f.stack = append(s, s[n-int(i.arg)])
		case opSwap:
			s[n-1], s[n-int(i.arg)] = s[n-int(i.arg)], s[n-1]
		case opPushNull:
			f.stack = append(s, nil)
		case opLoadConst:
			f.stack = append(s, f.code.consts[i.arg])
		case opLoadFast:
			v := f.locals[i.arg]
			if v == nil {
				t.unbound(f.code.vars[i.arg])
			}
			f.stack = append(s, v)
		case opStoreFast:
			if t.in.watching {
				dead = f.locals[i.arg]
			}
			f.locals[i.arg] = s[n-1]
			f.stack = s[:n-1]
		case opDeleteFast:
			if f.locals[i.arg] == nil {
				t.unbound(f.code.vars[i.arg])
			}
			dead = f.locals[i.arg]
			f.locals[i.arg] = nil
		case opLoadName:
			f.stack = append(s, t.loadName(f, f.code.names[i.arg]))
		case opStoreName:
			if len(f.names.ents) > line {
				t.note(16)
			}
			if f.space != nil {
				t.setItem(f.space, f.code.names[i.arg], s[n-1])
			} else {
				if t.in.watching {
					dead, _ = f.names.Str(f.code.names[i.arg])
				}
				f.names.SetStr(f.code.names[i.arg], s[n-1])
			}
			f.stack = s[:n-1]
		case opDeleteName:
			if f.space != nil {
				t.delItem(f.space, f.code.names[i.arg])
				break
			}
			if dead, _ = f.names.Str(f.code.names[i.arg]); !f.names.DelStr(t, f.code.names[i.arg]) {
				t.noName(f, f.code.names[i.arg])
			}
		case opLoadGlobal:
			name := f.code.names[i.arg>>1]
			v, ok := f.globals.Str(name)
			if !ok {
				if v, ok = f.builtin.Str(name); !ok {
					t.noName(f, name)
				}
			}
			if i.arg&1 != 0 {
				f.stack = append(s, nil, v)
			} else {
				f.stack = append(s, v)
			}
		case opStoreGlobal:
			t.note(16)
			f.globals.SetStr(f.code.names[i.arg], s[n-1])
			f.stack = s[:n-1]
		case opDeleteGlobal:
			if dead, _ = f.globals.Str(f.code.names[i.arg]); !f.globals.DelStr(t, f.code.names[i.arg]) {
				t.noName(f, f.code.names[i.arg])
			}
		case opLoadDeref:
			v := f.locals[i.arg].(*cell).v
			if v == nil {
				t.unboundCell(f, int(i.arg))
			}
			f.stack = append(s, v)
		case opStoreDeref:
			f.locals[i.arg].(*cell).v = s[n-1]
			f.stack = s[:n-1]
		case opDeleteDeref:
			c := f.locals[i.arg].(*cell)
			if c.v == nil {
				t.unboundCell(f, int(i.arg))
			}
			c.v = nil
		case opLoadClassDeref:
			if v := t.spaceName(f, f.code.vars[i.arg]); v != nil {
				push(v)
				break
			}
			v := f.locals[i.arg].(*cell).v
			if v == nil {
				t.unboundCell(f, int(i.arg))
			}
			push(v)
		case opLoadClosure:
			f.stack = append(s, f.locals[i.arg])
		case opMakeCell:
			f.locals[i.arg] = &cell{v: f.locals[i.arg]}
		case opLoadAttr:
			name := f.code.names[i.arg>>1]
			v := s[n-1]
			was := t.in.used
			if i.arg&1 != 0 {
				if m := t.quickMethod(v, name); m != nil {
					s[n-1] = m
					f.stack = append(s, v)
					break
				}
				a := t.getattr(v, name)
				t.boxed(a, was)
				f.stack[n-1] = nil
				f.stack = append(f.stack, a)
				break
			}
			a := t.getattr(v, name)
			t.boxed(a, was)
			f.stack[n-1] = a
		case opStoreAttr:
			t.setattr(s[n-1], f.code.names[i.arg], s[n-2])
			f.stack = s[:n-2]
		case opDeleteAttr:
			if t.in.watching {
				dead = t.attr(s[n-1], f.code.names[i.arg])
			}
			t.setattr(s[n-1], f.code.names[i.arg], nil)
			f.stack = s[:n-1]
		case opSubscr:
			was := t.in.used
			v := t.item(s[n-2], s[n-1])
			t.boxed(v, was)
			s[n-2], s[n-1] = v, nil
			f.stack = s[:n-1]
		case opStoreSubscr:
			t.setItem(s[n-2], s[n-1], s[n-3])
			f.stack = s[:n-3]
		case opDeleteSubscr:
			if d, ok := s[n-2].(*Dict); ok && t.in.watching {
				dead, _ = t.get(d, s[n-1])
			}
			t.delItem(s[n-2], s[n-1])
			f.stack = s[:n-2]
		case opNeg:
			s[n-1] = t.negate(s[n-1])
		case opPos:
			s[n-1] = t.positive(s[n-1])
		case opInvert:
			s[n-1] = t.invert(s[n-1])
		case opNot:
			s[n-1] = !t.truth(s[n-1])
		case opBinary:
			was := t.in.used
			v := t.binop(int(i.arg), s[n-2], s[n-1])
			t.boxed(v, was)
			s[n-2], s[n-1] = v, nil
			f.stack = s[:n-1]
		case opCompare:
			s[n-2] = t.compare(int(i.arg), s[n-2], s[n-1])
			f.stack = s[:n-1]
		case opIs:
			s[n-2] = is(s[n-2], s[n-1]) != (i.arg == 1)
			f.stack = s[:n-1]
		case opContains:
			s[n-2] = t.contains(s[n-1], s[n-2]) != (i.arg == 1)
			f.stack = s[:n-1]
		case opJump:
			f.pc = int(i.arg)
			continue
		case opJumpFalse, opJumpTrue:
			v := s[n-1]
			f.stack = s[:n-1]
			b, ok := v.(bool)
			if !ok {
				b = t.truth(v)
			}
			if b == (i.op == opJumpTrue) {
				f.pc = int(i.arg)
				continue
			}
		case opJumpNone, opJumpNotNone:
			f.stack = s[:n-1]
			if (s[n-1] == None) == (i.op == opJumpNone) {
				f.pc = int(i.arg)
				continue
			}
		case opFalseOrPop, opTrueOrPop:
			if t.truth(s[n-1]) == (i.op == opTrueOrPop) {
				f.pc = int(i.arg)
				continue
			}
			f.stack = s[:n-1]
		case opGetIter:
			s[n-1] = t.iter(s[n-1])
		case opForIter:
			var v Value
			var ok bool
			if it, is := s[n-1].(*Iter); is {
				was := t.in.used
				v, ok = it.next(t)
				t.boxed(v, was)
			} else {
				v, ok = t.next(s[n-1])
			}
			if !ok {
				f.stack[n-1] = nil
				f.stack = f.stack[:n-1]
				f.pc = int(i.arg)
				continue
			}
			f.stack = append(f.stack, v)
		case opBuildTuple, opBuildList:
			k := n - int(i.arg)
			l := t.clone(s[k:])
			t.charge(48)
			f.stack = s[:k]
			if i.op == opBuildTuple {
				push(&Tuple{l: l})
			} else {
				push(&List{l: l})
			}
		case opBuildSet:
			k := n - int(i.arg)
			x := &Set{}
			for _, v := range s[k:] {
				t.add(x, v)
			}
			f.stack = s[:k]
			push(x)
		case opBuildMap:
			k := n - 2*int(i.arg)
			d := NewDict()
			for j := k; j < n; j += 2 {
				t.set(d, s[j], s[j+1])
			}
			t.charge(48)
			f.stack = s[:k]
			push(d)
		case opBuildString:
			k := n - int(i.arg)
			b := t.text()
			for _, v := range s[k:] {
				b.add(v.(string))
			}
			f.stack = s[:k]
			push(b.String())
		case opBuildSlice:
			x := &Slice{lo: None, hi: None, step: None}
			k := n - int(i.arg)
			if x.lo, x.hi = s[k], s[k+1]; i.arg == 3 {
				x.step = s[k+2]
			}
			f.stack = s[:k]
			push(x)
		case opListAppend:
			l := s[n-1-int(i.arg)].(*List)
			l.l = t.put(l.l, s[n-1])
			f.stack = s[:n-1]
		case opSetAdd:
			t.add(s[n-1-int(i.arg)].(*Set), s[n-1])
			f.stack = s[:n-1]
		case opMapAdd:
			t.set(s[n-2-int(i.arg)].(*Dict), s[n-2], s[n-1])
			f.stack = s[:n-2]
		case opListExtend:
			l := s[n-1-int(i.arg&0xff)].(*List)
			if i.arg>>8 != 0 && t.special(s[n-1], "__iter__") == nil && t.special(s[n-1], "__getitem__") == nil {
				t.raise(TypeError, "%s argument after * must be an iterable, not %s", t.called(s[n-3]), t.typeName(s[n-1]))
			}
			if t.special(s[n-1], "__iter__") == nil && t.special(s[n-1], "__getitem__") == nil {
				t.raise(TypeError, "Value after * must be an iterable, not %s", t.typeName(s[n-1]))
			}
			t.extend(l, s[n-1])
			f.stack = s[:n-1]
		case opSetUpdate:
			x := s[n-1-int(i.arg)].(*Set)
			t.each(s[n-1], func(v Value) bool { t.add(x, v); return true })
			f.stack = s[:n-1]
		case opDictUpdate:
			if !t.isMapping(s[n-1]) {
				t.raise(TypeError, "'%s' object is not a mapping", t.typeName(s[n-1]))
			}
			t.update(s[n-1-int(i.arg)].(*Dict), s[n-1])
			f.stack = s[:n-1]
		case opDictMerge:
			t.merge(s[n-1-int(i.arg)].(*Dict), s[n-1], s[n-3-int(i.arg)])
			f.stack = f.stack[:n-1]
		case opListToTuple:
			s[n-1] = &Tuple{l: s[n-1].(*List).l}
		case opFormat:
			was, spec := t.in.used, ""
			if i.arg&4 != 0 {
				spec, _ = s[n-1].(string)
				n--
				f.stack = s[:n]
			}
			v := s[n-1]
			switch i.arg & 3 {
			case 1:
				v = t.str(v)
			case 2:
				v = t.repr(v)
			case 3:
				v = t.ascii(t.repr(v))
			}
			if x, ok := v.(string); !ok || spec != "" {
				v = t.format(v, spec)
			} else {
				v = x
			}
			t.result(v, was)
			f.stack[n-1] = v
		case opUnpack:
			l := t.unpack(s[n-1], int(i.arg))
			f.stack = s[:n-1]
			for _, v := range slices.Backward(l) {
				push(v)
			}
		case opUnpackEx:
			before, after := int(i.arg&0xff), int(i.arg>>8)
			if t.special(s[n-1], "__iter__") == nil && t.special(s[n-1], "__getitem__") == nil {
				t.raise(TypeError, "cannot unpack non-iterable %s object", t.typeName(s[n-1]))
			}
			l := t.list(s[n-1])
			if len(l) < before+after {
				t.raise(ValueError, "not enough values to unpack (expected at least %d, got %d)", before+after, len(l))
			}
			f.stack = s[:n-1]
			for _, v := range slices.Backward(l[len(l)-after:]) {
				push(v)
			}
			push(&List{l: t.clone(l[before : len(l)-after])})
			for _, v := range slices.Backward(l[:before]) {
				push(v)
			}
		case opKwNames:
			f.kw = f.code.kws[i.arg]
		case opCall:
			k := n - int(i.arg)
			g := s[k-2]
			a := s[k:]
			if g != nil {
				a = s[k-1:]
			} else {
				g = s[k-1]
			}
			var kw *Kw
			if f.kw != nil {
				j := len(a) - len(f.kw)
				kw = &Kw{f.kw, t.clone(a[j:])}
				a, f.kw = a[:j], nil
			}
			if m, ok := g.(*Method); ok {
				if _, ok := m.fn.(*Function); ok {
					b := t.values(len(a) + 1)
					b[0] = m.self
					copy(b[1:], a)
					g, a = m.fn, b
				}
			}
			var made Value
			if c, ok := g.(*Type); ok && !c.builtin && (c.meta == nil || c.meta == typeT) {
				if init, ok := c.find("__init__").(*Function); ok && c.layout == nil && plainNew(c) {
					t.abstract(c)
					made = t.alloc(c, nil)
					b := t.values(len(a) + 1)
					b[0] = made
					copy(b[1:], a)
					g, a = init, b
				}
			}
			if fn, ok := g.(*Function); ok {
				if cap(s) > 64 { // it stays for as long as the call
					t.charge(16 * cap(s))
				}
				fr := t.newFrame(fn, a, kw)
				if fr.code.flags&(flagGenerator|flagCoroutine|flagAsyncGen) == 0 {
					f.stack = s[:k-2]
					clear(s[k-2:])
					t.deeper()
					fr.back, fr.depth, fr.made = f, t.depth, made
					t.frame, f = fr, fr
					ins = f.code.ins
					continue
				}
				f.stack = s[:k-2]
				push(t.newGen(fr))
				break
			}
			v := t.call(g, t.clone(a), kw)
			f.stack = f.stack[:k-2]
			clear(f.stack[k-2 : n])
			push(v)
		case opCallEx:
			kw := (*Kw)(nil)
			if i.arg&1 != 0 {
				kw = t.kwOf(s[n-1].(*Dict))
				n--
			}
			if fn, a, made := t.direct(s[n-2], s[n-1].(*Tuple).l); fn != nil && fn.code.ready().flags&(flagGenerator|flagCoroutine|flagAsyncGen) == 0 {
				fr := t.newFrame(fn, a, kw)
				f.stack = s[:n-3]
				clear(s[n-3:])
				t.deeper()
				fr.back, fr.depth, fr.made = f, t.depth, made
				t.frame, f = fr, fr
				ins = f.code.ins
				continue
			}
			v := t.call(s[n-2], s[n-1].(*Tuple).l, kw)
			f.stack = f.stack[:n-3]
			push(v)
		case opMakeFunction:
			c := s[n-1].(*Code)
			fn := &Function{name: c.name, qual: c.qual, code: c, globals: f.globals}
			n--
			if i.arg&8 != 0 {
				n--
				l := s[n].(*Tuple).l
				fn.closure = some[*cell](t, len(l))
				for i, x := range l {
					fn.closure[i] = x.(*cell)
				}
			}
			if i.arg&4 != 0 {
				n--
				fn.ann = s[n].(*Dict)
			}
			if i.arg&2 != 0 {
				n--
				fn.kwdefs = s[n].(*Dict)
			}
			if i.arg&1 != 0 {
				n--
				fn.defs = s[n].(*Tuple).l
			}
			fn.module, _ = f.globals.Str("__name__")
			t.charge(224)
			f.stack = append(s[:n], fn)
		case opReturn:
			v := s[n-1]
			if f.made != nil {
				if v != None {
					t.raise(TypeError, "__init__() should return None, not '%s'", t.typeName(v))
				}
				v = f.made
			}
			done := f
			if f == entry {
				if f.gen != nil {
					f.stack = nil
				}
				t.yield = false
				return v, nil
			}
			b := f.back
			f.back = nil
			t.frame, t.depth, f = b, b.depth, b
			ins = f.code.ins
			f.stack = append(f.stack, v)
			if t.in.watching {
				dead = done.lost()
			}
		case opYield:
			f.stack = s[:n-1]
			f.pc++
			t.yield, t.given = true, true
			return s[n-1], nil
		case opYieldFrom:
			v, more := t.sendTo(s[n-2], s[n-1])
			if more {
				f.stack[n-1] = nil
				f.stack = f.stack[:n-1]
				t.yield, t.given = true, false
				return v, nil
			}
			f.stack = append(f.stack[:n-2], v)
		case opGetAwaitable:
			s[n-1] = t.awaitable(s[n-1])
		case opYieldFromIter:
			if g, ok := s[n-1].(*Gen); !ok || g.typ == asyncGenT {
				s[n-1] = t.iter(s[n-1])
			} else if g.typ == coroT {
				t.raise(TypeError, "cannot 'yield from' a coroutine object in a non-coroutine generator")
			}
		case opGetAiter:
			m := t.special(s[n-1], "__aiter__")
			if m == nil {
				t.raise(TypeError, "'async for' requires an object with __aiter__ method, got %s", t.typeName(s[n-1]))
			}
			s[n-1] = t.callSpecial(m, s[n-1])
		case opGetAnext:
			m := t.special(s[n-1], "__anext__")
			if m == nil {
				t.raise(TypeError, "'async for' received an object from __aiter__ that does not implement __anext__: %s", t.typeName(s[n-1]))
			}
			v := t.awaitable(t.callSpecial(m, s[n-1]))
			push(v)
		case opEndAsyncFor:
			o := s[n-1].(*Object)
			if !o.cls.is(StopAsyncIteration) {
				return nil, o
			}
			f.stack = s[:n-2]
			f.pc = int(i.arg)
			continue
		case opBeforeWith, opBeforeAsyncWith:
			v := s[n-1]
			enter, leave, what := "__enter__", "__exit__", "context manager"
			if i.op == opBeforeAsyncWith {
				enter, leave, what = "__aenter__", "__aexit__", "asynchronous context manager"
			}
			in, out := t.special(v, enter), t.special(v, leave)
			if in == nil || out == nil {
				miss := ""
				if in != nil {
					miss = t.cat(" (missed ", leave, " method)")
				}
				t.raise(TypeError, "'%s' object does not support the %s protocol%s", t.typeName(v), what, miss)
			}
			s[n-1] = t.bindTo(out, v, t.typeOf(v))
			r := t.callSpecial(in, v)
			push(r)
		case opWithExcept:
			o := s[n-1].(*Object)
			tb := None
			if o.exc().tb != nil {
				tb = o.exc().tb
			}
			v := t.call(s[n-3], []Value{o.cls, o, tb}, nil)
			push(v)
		case opPushExc:
			o := s[n-1]
			if t.exc.val != nil {
				s[n-1] = t.exc.val
			} else {
				s[n-1] = nil
			}
			t.exc.val = o.(*Object)
			f.stack = append(s, o)
		case opPopExcept:
			t.exc.val, _ = s[n-1].(*Object)
			f.stack = s[:n-1]
		case opReraise:
			return nil, s[n-1].(*Object)
		case opExcMatch:
			s[n-1] = t.excMatch(s[n-2].(*Object), s[n-1])
		case opEgMatch:
			t.egMatch(f)
		case opEgFinish:
			t.egFinish(f)
		case opRaise:
			t.raiseOp(f, int(i.arg))
		case opAssertionError:
			f.stack = append(s, AssertionError)
		case opBuildClass:
			v, _ := f.builtin.Str("__build_class__")
			f.stack = append(s, v)
		case opImport:
			v := t.importOp(f, f.code.names[i.arg], s[n-1], s[n-2])
			f.stack = append(f.stack[:n-2], v)
		case opImportFrom:
			v := t.importFrom(s[n-1], f.code.names[i.arg])
			push(v)
		case opImportStar:
			t.importStar(f, s[n-1])
			f.stack = f.stack[:n-1]
		case opPrintExpr:
			t.show(s[n-1])
			f.stack = f.stack[:n-1]
		case opAnnotations:
			if t.spaceName(f, "__annotations__") == nil {
				if f.space != nil {
					t.setItem(f.space, "__annotations__", NewDict())
				} else {
					f.names.SetStr("__annotations__", NewDict())
				}
			}
		case opMatchClass, opMatchMapping, opMatchSequence, opMatchKeys, opMatchRest, opGetLen:
			t.matchOp(f, i)
		case opTypeVar:
			t.typeOp(f, i.arg)
		default:
			t.unknown(t.sprintf("instruction %d", i.op))
			t.raise(SystemError, "unknown opcode")
		}
		f.pc++
		if dead != nil {
			if o, ok := dead.(*Object); ok && o.watched {
				t.sweep()
			}
			dead = nil
		}
	}
}

// plainNew reports whether a class has object's __new__.
func plainNew(c *Type) bool {
	s, ok := c.find("__new__").(*StaticMethod)
	return ok && isObjectNew(s)
}

// quickMethod finds a method without making an object of it and its self.
func (t *Thread) quickMethod(v Value, name string) Value {
	switch x := v.(type) {
	case *Object:
		c := x.cls
		f := c.find(name)
		switch m := f.(type) {
		case *Function:
		case *Builtin:
			if m.typ == nil {
				return nil
			}
		default:
			return nil
		}
		if x.dict != nil {
			if _, ok := x.dict.Str(name); ok {
				return nil
			}
		}
		if _, ok := c.find("__getattribute__").(*Function); ok {
			return nil
		}
		return f
	case *Type, *Module, *super, *Function, *Method, *alias, *Iter:
		return nil
	case interface {
		attr(t *Thread, name string) Value
	}:
		return nil
	}
	if m, ok := t.typeOf(v).find(name).(*Builtin); ok && m.typ != nil {
		return m
	}
	return nil
}

func (t *Thread) unbound(name string) {
	o := newExc(UnboundLocalError, t.sprintf("cannot access local variable '%s' where it is not associated with a value", name))
	o.exc().put("name", name)
	t.throw(o)
}

func (t *Thread) unboundCell(f *Frame, i int) {
	name := f.code.vars[i]
	if i < len(f.code.vars)-f.code.nfree {
		t.unbound(name)
	}
	o := newExc(NameError, t.sprintf("cannot access free variable '%s' where it is not associated with a value in enclosing scope", name))
	o.exc().put("name", name)
	t.throw(o)
}

// spaceName is a name of the namespace that a frame has, or nil.
func (t *Thread) spaceName(f *Frame, name string) (v Value) {
	if f.space != nil {
		t.catch(func() { v = t.item(f.space, name) }, KeyError)
		return v
	}
	v, _ = f.names.Str(name)
	return v
}

func (t *Thread) loadName(f *Frame, name string) Value {
	if v := t.spaceName(f, name); v != nil {
		return v
	}
	if f.globals != f.names {
		if v, ok := f.globals.Str(name); ok {
			return v
		}
	}
	if v, ok := f.builtin.Str(name); ok {
		return v
	}
	t.noName(f, name)
	return nil
}

func (t *Thread) noName(_ *Frame, name string) {
	o := newExc(NameError, t.sprintf("name '%s' is not defined", name))
	o.exc().put("name", name)
	t.throw(o)
}

// called is a function as the messages about its arguments name it.
func (t *Thread) called(f Value) string {
	for m, ok := f.(*Method); ok; m, ok = f.(*Method) {
		f = m.fn
	}
	switch g := f.(type) {
	case *Function:
		return t.cat(modPrefix(g.module), g.qual, "()")
	case *Builtin:
		if g.typ != nil {
			return t.cat(g.typ.name, ".", g.name, "()")
		}
		return t.cat(g.name, "()")
	case *Type:
		return t.cat(g.full(), "()")
	}
	return t.cat(t.typeName(f), " object")
}

func modPrefix(m Value) string {
	if s, ok := m.(string); ok && s != "builtins" {
		return s + "."
	}
	return ""
}

func (t *Thread) unpack(v Value, n int) []Value {
	switch y := v.(type) {
	case *Tuple:
		if len(y.l) == n {
			return y.l
		}
	case *List:
		if len(y.l) == n {
			return y.l
		}
	default:
		if t.special(v, "__iter__") == nil && t.special(v, "__getitem__") == nil {
			t.raise(TypeError, "cannot unpack non-iterable %s object", t.typeName(v))
		}
	}
	x := &List{}
	t.root(x)
	t.each(v, func(y Value) bool { x.l = t.put(x.l, y); return len(x.l) <= n })
	l := x.l
	if len(l) > n {
		t.raise(ValueError, "too many values to unpack (expected %d)", n)
	}
	if len(l) < n {
		t.raise(ValueError, "not enough values to unpack (expected %d, got %d)", n, len(l))
	}
	return l
}

func (t *Thread) isMapping(v Value) bool {
	switch base(v).(type) {
	case *Dict, *mapProxy:
		return true
	}
	return t.attr(v, "keys") != nil
}

// merge adds keyword arguments given with ** to d.
func (t *Thread) merge(d *Dict, v, f Value) {
	if !t.isMapping(v) {
		t.raise(TypeError, "%s argument after ** must be a mapping, not %s", t.called(f), t.typeName(v))
	}
	t.eachItem(v, func(k, x Value) {
		s, ok := base(k).(string)
		if !ok {
			t.raise(TypeError, "keywords must be strings")
		}
		if _, dup := d.Str(s); dup {
			t.raise(TypeError, "%s got multiple values for keyword argument '%s'", t.called(f), s)
		}
		t.charge(entSize)
		d.SetStr(s, x)
	})
}

func (t *Thread) excMatch(o *Object, c Value) bool {
	switch x := c.(type) {
	case *Type:
		if x.is(BaseException) {
			return o.cls.is(x)
		}
	case *Tuple:
		t.nest("")
		defer func() { t.depth -= nested }()
		for _, y := range x.l {
			if t.excMatch(o, y) {
				return true
			}
		}
		return false
	}
	t.raise(TypeError, "catching classes that do not inherit from BaseException is not allowed")
	return false
}

// egMatch takes a type for except* off the stack, takes what matches it out of what is left of the exception, and pushes
// that or None.
func (t *Thread) egMatch(f *Frame) {
	n := len(f.stack)
	by, rest := f.stack[n-1], f.stack[n-3]
	if rest == None {
		f.stack[n-1] = None
		return
	}
	o := rest.(*Object)
	if !o.cls.is(BaseExceptionGroup) {
		if t.excMatch(o, by) {
			g := newExc(ExceptionGroup, "", NewList(o))
			g.exc().put("exceptions", NewTuple(o))
			f.stack[n-1], f.stack[n-3] = g, None
			return
		}
		f.stack[n-1] = None
		return
	}
	yes, no := groupSplit(t, o, by)
	f.stack[n-1], f.stack[n-3] = yes, no
	if y, ok := yes.(*Object); ok {
		t.exc.val = y
	}
}

// egFinish decides what comes of a try with except*.
func (t *Thread) egFinish(f *Frame) {
	n := len(f.stack)
	rest, raised := f.stack[n-2], f.stack[n-1].(*List)
	f.stack = f.stack[:n-1]
	l := raised.l
	switch {
	case len(l) == 0:
		f.stack[n-2] = rest
	default:
		if rest != None {
			l = append(l, rest)
		}
		g := newExc(ExceptionGroup, "", NewList(l...))
		g.exc().put("exceptions", NewTuple(l...))
		f.stack[n-2] = g
	}
}

func (t *Thread) raiseOp(f *Frame, n int) {
	if n == 0 {
		h := t.handled()
		if h == nil {
			t.raise(RuntimeError, "No active exception to reraise")
		}
		panic(&pyErr{h})
	}
	s := f.stack
	var cause Value
	if n == 2 {
		cause = s[len(s)-1]
		s = s[:len(s)-1]
	}
	o := t.exceptionOf(s[len(s)-1])
	if o == nil {
		t.raise(TypeError, "exceptions must derive from BaseException")
	}
	if cause != nil {
		if o.exc().suppress = true; cause == None {
			o.exc().cause = nil
		} else if o.exc().cause = t.exceptionOf(cause); o.exc().cause == nil {
			t.raise(TypeError, "exception causes must derive from BaseException")
		}
	}
	t.throw(o)
}

// exceptionOf is the exception that raise v raises, or nil.
func (t *Thread) exceptionOf(v Value) *Object {
	if c, ok := v.(*Type); ok && c.is(BaseException) {
		v = t.call(c, nil, nil)
	}
	if o, ok := v.(*Object); ok && o.exc() != nil {
		return o
	}
	return nil
}

// lost is something watched that only a function that has ended knew, if there is any. Its arguments are its caller's.
func (f *Frame) lost() Value {
	for i := f.code.params; i < len(f.locals); i++ {
		if o, ok := f.locals[i].(*Object); ok && o.watched {
			return o
		}
	}
	return nil
}
