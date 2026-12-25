package py

// resume lets a generator go on with the value of its yield, or an exception from it. ok is false when it has ended; v
// is what it returned then.
func (t *Thread) resume(g *Gen, v Value, err *Object) (r Value, ok bool) {
	if g.running {
		t.raise(ValueError, "%s already executing", map[*Type]string{genT: "generator", coroT: "coroutine", asyncGenT: "asynchronous generator"}[g.typ])
	}
	if g.done {
		if err != nil {
			panic(&pyErr{err})
		}
		if g.typ == coroT {
			t.raise(RuntimeError, "cannot reuse already awaited coroutine")
		}
		return None, false
	}
	f := g.frame
	first := !g.started
	if first {
		if err == nil && v != None {
			t.raise(TypeError, "can't send non-None value to a just-started %s", map[*Type]string{genT: "generator", coroT: "coroutine", asyncGenT: "async generator"}[g.typ])
		}
		g.started = true
	}
	if t.depth += nested; t.depth > 9*nested { // nest, without the look: the program's own steps have that
		t.tooDeep("")
	}
	g.running = true
	g.exc.prev = t.exc
	was := t.exc
	t.exc = &g.exc
	ended := true
	defer func() {
		t.depth -= nested
		t.exc, g.running, g.exc.prev = was, false, nil
		if ended {
			g.done, g.frame = true, nil
		}
	}()
	switch {
	case err == nil:
		if !first {
			f.stack = append(f.stack, v)
		}
		t.guard(g, func() { r = t.run(f) })
	case first:
		f.back = nil
		err.exc().tb = &Traceback{next: err.exc().tb, frame: f, pos: place{line: int32(f.code.first)}}
		panic(&pyErr{err})
	default:
		t.guard(g, func() { r = t.throwInto(g, err) })
	}
	ended = !t.yield
	return r, t.yield
}

// throwInto raises an exception where a generator waits.
func (t *Thread) throwInto(g *Gen, err *Object) Value {
	f := g.frame
	if in := f.code.ins[f.pc]; in.op == opYieldFrom { // it waits for another one
		it := f.stack[len(f.stack)-1]
		var v Value
		var more bool
		caught := t.catch(func() {
			if err.cls.is(GeneratorExit) {
				t.closeIter(it)
				panic(&pyErr{err})
			}
			if x, ok := it.(*Gen); ok {
				v, more = t.resume(x, nil, err)
				return
			}
			throw := t.attr(it, "throw")
			if throw == nil {
				panic(&pyErr{err})
			}
			if o := t.catch(func() { v, more = t.call(throw, []Value{err}, nil), true }, StopIteration); o != nil {
				v = o.exc().f["value"]
				if v == nil {
					v = None
				}
			}
		})
		if caught != nil {
			return t.raiseIn(f, caught)
		}
		if more {
			t.yield, t.given = true, false
			return v
		}
		f.stack[len(f.stack)-1] = v
		f.pc++
		return t.run(f)
	}
	f.pc-- // the yield itself
	return t.raiseIn(f, err)
}

// raiseIn runs a frame that begins with an exception.
func (t *Thread) raiseIn(f *Frame, err *Object) Value {
	t.context(err)
	t.deeper()
	f.back, f.depth = t.frame, t.depth
	t.frame = f
	for {
		if !t.unwind(f, err) {
			t.frame = f.back
			t.depth = f.depth - 1
			panic(&pyErr{err})
		}
		var v Value
		if v, err = t.exec(f); err == nil {
			t.frame = f.back
			t.depth = f.depth - 1
			return v
		}
	}
}

// closeIter is close() for what a generator waits for.
func (t *Thread) closeIter(it Value) {
	if g, ok := it.(*Gen); ok {
		t.closeGen(g)
		return
	}
	if c := t.attr(it, "close"); c != nil {
		t.call(c, nil, nil)
	}
}

func (t *Thread) closeGen(g *Gen) {
	if g.done || !g.started {
		g.done, g.frame = true, nil
		return
	}
	var more bool
	if t.catch(func() { _, more = t.resume(g, nil, newExc(GeneratorExit)) }, GeneratorExit, StopIteration) == nil && more {
		t.raise(RuntimeError, "%s ignored GeneratorExit", map[*Type]string{genT: "generator", coroT: "coroutine", asyncGenT: "async generator"}[g.typ])
	}
}

// guard makes a StopIteration that comes out of a generator a RuntimeError.
func (t *Thread) guard(g *Gen, f func()) {
	o := t.catch(f, StopIteration, StopAsyncIteration)
	if o == nil {
		return
	}
	if o.cls.is(StopAsyncIteration) && g.typ != asyncGenT {
		panic(&pyErr{o})
	}
	what := map[*Type]string{genT: "generator", coroT: "coroutine", asyncGenT: "async generator"}[g.typ]
	e := newExc(RuntimeError, t.cat(what, " raised ", o.cls.name))
	e.exc().cause, e.exc().context, e.exc().suppress = o, o, true
	panic(&pyErr{e})
}

// sendTo gives v to an iterator. more is false when it has ended with r.
func (t *Thread) sendTo(it, v Value) (r Value, more bool) {
	if g, ok := it.(*Gen); ok && g.typ != asyncGenT {
		return t.resume(g, v, nil)
	}
	if x, ok := it.(*Iter); ok && x.more == nil {
		if r, more = x.next(t); !more {
			r = None
		}
		return r, more
	}
	o := t.catch(func() {
		if v == None {
			if x, ok := it.(*Iter); ok {
				if r, more = x.next(t); !more {
					t.throw(newExc(StopIteration))
				}
				return
			}
			f := t.special(it, "__next__")
			if f == nil {
				t.raise(TypeError, "'%s' object is not an iterator", t.typeName(it))
			}
			r, more = t.callSpecial(f, it), true
			return
		}
		r, more = t.method(it, "send", v), true
	}, StopIteration)
	if o != nil {
		if r = o.exc().f["value"]; r == nil {
			r = None
		}
		return r, false
	}
	return r, more
}

// awaitable is the iterator that await waits for.
func (t *Thread) awaitable(v Value) Value {
	if g, ok := v.(*Gen); ok && (g.typ == coroT || g.code.flags&0x100 != 0) {
		if g.awaited && !g.running && g.done {
			t.raise(RuntimeError, "cannot reuse already awaited coroutine")
		}
		g.awaited = true
		return g
	}
	if x, ok := v.(*Iter); ok && x.typ == asyncStepT {
		return x
	}
	f := t.special(v, "__await__")
	if f == nil {
		t.raise(TypeError, "object %s can't be used in 'await' expression", t.typeName(v))
	}
	r := t.callSpecial(f, v)
	if g, ok := r.(*Gen); ok && g.typ == coroT {
		t.raise(TypeError, "__await__() returned a coroutine")
	}
	if _, ok := r.(*Gen); !ok {
		if _, ok := r.(*Iter); !ok && t.special(r, "__next__") == nil {
			t.raise(TypeError, "__await__() returned non-iterator of type '%s'", t.typeName(r))
		}
	}
	return r
}

var asyncStepT = newType("async_generator_asend")

// asyncStep is what __anext__, asend, athrow and aclose of an asynchronous generator return.
func (t *Thread) asyncStep(g *Gen, v Value, err *Object, closing bool) Value {
	first, over := true, false
	step := func(t *Thread, sent Value, thrown *Object) Value {
		if over {
			t.raise(RuntimeError, "cannot reuse already awaited __anext__()/asend()")
		}
		if closing && (g.done || !g.started) {
			over, g.done, g.closed = true, true, true
			t.throw(newExc(StopIteration))
		}
		if first && !g.hooked {
			g.hooked = true
			if h := t.in.asyncHooks[0]; h != nil && h != None {
				t.call(h, []Value{g}, nil)
			}
			g.finalize = t.in.asyncHooks[1]
		}
		var r Value
		var more bool
		run := func() {
			if first {
				first = false
				if thrown == nil {
					sent, thrown = v, err
				}
			}
			r, more = t.resume(g, sent, thrown)
		}
		if closing {
			if t.catch(run, GeneratorExit, StopAsyncIteration) != nil {
				more = false
			}
			if !more {
				over, g.closed = true, true
				t.throw(newExc(StopIteration))
			}
			if t.given {
				t.raise(RuntimeError, "async generator ignored GeneratorExit")
			}
			return r
		}
		run()
		switch {
		case !more:
			over = true
			t.throw(newExc(StopAsyncIteration))
		case t.given:
			over = true
			t.throw(newExc(StopIteration, r))
		}
		return r
	}
	x := &Iter{typ: asyncStepT, at: g}
	x.next = func(t *Thread) (Value, bool) { return step(t, None, nil), true }
	x.more = func(_ *Thread, name string) (Value, bool) {
		switch name {
		case "send":
			return alone(fn("send", "value, /", func(t *Thread, a []Value) Value { return step(t, a[0], nil) })), true
		case "throw":
			return alone(fn("throw", "type, value=, tb=, /", func(t *Thread, a []Value) Value { return step(t, nil, t.exceptionOf(a[0])) })), true
		case "close":
			return alone(fn("close", "", func(*Thread, []Value) Value { over = true; return None })), true
		}
		return nil, false
	}
	return x
}

func init() {
	thrown := func(t *Thread, a []Value) *Object {
		v := a[1]
		if a[2] != nil && a[2] != None {
			if c, ok := v.(*Type); ok {
				if x, ok := a[2].(*Object); ok && x.exc() != nil {
					v = x
				} else {
					v = t.call(c, []Value{a[2]}, nil)
				}
			}
		}
		o := t.exceptionOf(v)
		if o == nil {
			t.raise(TypeError, "exceptions must be classes or instances deriving from BaseException, not %s", t.typeName(v))
		}
		if a[3] != nil && a[3] != None {
			t.setTB(o, a[3])
		}
		return o
	}
	ended := func(t *Thread, r Value) {
		if r == None {
			t.throw(newExc(StopIteration))
		}
		t.throw(newExc(StopIteration, r))
	}
	for _, c := range []*Type{genT, coroT} {
		c.def("send", "value, /", func(t *Thread, a []Value) (r Value) {
			g := a[0].(*Gen)
			more := false
			if r, more = t.resume(g, a[1], nil); !more {
				ended(t, r)
			}
			return r
		})
		c.def("throw", "type, value=, traceback=, /", func(t *Thread, a []Value) (r Value) {
			g := a[0].(*Gen)
			o := thrown(t, a)
			more := false
			if o.cls.is(StopIteration) && g.done {
				panic(&pyErr{o})
			}
			if r, more = t.resume(g, nil, o); !more {
				ended(t, r)
			}
			return r
		})
		c.def("close", "", func(t *Thread, a []Value) Value { t.closeGen(a[0].(*Gen)); return None })
	}
	genT.def("__iter__", "", func(_ *Thread, a []Value) Value { return a[0] })
	genT.def("__next__", "", func(t *Thread, a []Value) (r Value) {
		g := a[0].(*Gen)
		more := false
		if r, more = t.resume(g, None, nil); !more {
			ended(t, r)
		}
		return r
	})
	coroT.def("__await__", "", func(_ *Thread, a []Value) Value {
		g := a[0].(*Gen)
		x := &Iter{typ: coroWrapT, at: g}
		x.next = func(t *Thread) (Value, bool) { r, more := t.sendTo(g, None); return stopWith(t, r, more) }
		x.more = func(t *Thread, name string) (Value, bool) {
			if name == "send" || name == "throw" || name == "close" {
				return t.getattr(g, name), true
			}
			return nil, false
		}
		return x
	})
	asyncGenT.def("__aiter__", "", func(_ *Thread, a []Value) Value { return a[0] })
	asyncGenT.def("__anext__", "", func(t *Thread, a []Value) Value { return t.asyncStep(a[0].(*Gen), None, nil, false) })
	asyncGenT.def("asend", "value, /", func(t *Thread, a []Value) Value { return t.asyncStep(a[0].(*Gen), a[1], nil, false) })
	asyncGenT.def("athrow", "type, value=, traceback=, /", func(t *Thread, a []Value) Value {
		return t.asyncStep(a[0].(*Gen), nil, thrown(t, a), false)
	})
	asyncGenT.def("aclose", "", func(t *Thread, a []Value) Value { return t.asyncStep(a[0].(*Gen), nil, newExc(GeneratorExit), true) })
	asyncStepT.def("__await__", "", func(_ *Thread, a []Value) Value { return a[0] })
	for _, c := range []*Type{genT, coroT, asyncGenT} {
		p := map[*Type]string{genT: "gi", coroT: "cr", asyncGenT: "ag"}[c]
		c.attr(p+"_frame", func(_ *Thread, v Value) Value {
			if f := v.(*Gen).frame; f != nil {
				return f
			}
			return None
		})
		c.attr(p+"_running", func(_ *Thread, v Value) Value { return v.(*Gen).running })
		c.attr(p+"_suspended", func(_ *Thread, v Value) Value { g := v.(*Gen); return g.started && !g.running && !g.done })
		c.attr(p+"_code", func(_ *Thread, v Value) Value { return v.(*Gen).code })
		waits := func(_ *Thread, v Value) Value {
			g := v.(*Gen)
			if f := g.frame; f != nil && !g.running && g.started && f.code.ins[f.pc].op == opYieldFrom {
				return f.stack[len(f.stack)-1]
			}
			return None
		}
		c.attr(p+map[bool]string{true: "_yieldfrom", false: "_await"}[c == genT], waits)
		c.attr("__name__", func(_ *Thread, v Value) Value { return v.(*Gen).name }).set = func(t *Thread, v, x Value) { v.(*Gen).name = t.str(x) }
		c.attr("__qualname__", func(_ *Thread, v Value) Value { return v.(*Gen).qual }).set = func(t *Thread, v, x Value) { v.(*Gen).qual = t.str(x) }
	}
	coroT.attr("cr_origin", func(*Thread, Value) Value { return None })
}

func stopWith(t *Thread, r Value, more bool) (Value, bool) {
	if !more && r != None {
		t.throw(newExc(StopIteration, r))
	}
	return r, more
}

var coroWrapT = newType("coroutine_wrapper")

// alone marks a function that goes on with what a child of os.fork has no copy of.
func alone(b *Builtin) *Builtin {
	b.dup = func(*copier) *Builtin {
		return rawFn(b.name, func(t *Thread, _ []Value, _ *Kw) Value {
			t.unknown("a copy of a step of an asynchronous generator")
			t.raise(RuntimeError, "cannot reuse already awaited __anext__()/asend()")
			return nil
		})
	}
	return b
}
