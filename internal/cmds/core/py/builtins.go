package py

import (
	"math/big"
	"strings"
)

func builtin(name, par string, f func(t *Thread, a []Value) Value) { basics[name] = fn(name, par, f) }

func builtinRaw(name string, f func(t *Thread, a []Value, kw *Kw) Value) {
	basics[name] = rawFn(name, f)
}

// basics are the names of the module builtins that all programs share.
var basics = map[string]Value{}

// iterType makes a type like zip, whose instances are iterators of Go's.
func iterType(name string, mk func(t *Thread, c *Type, a []Value, kw *Kw) *Iter) *Type {
	c := holding(name)
	c.make = func(t *Thread, a []Value, kw *Kw) Value {
		x := mk(t, a[0].(*Type), a[1:], kw)
		if x.typ == nil {
			x.typ = c
		}
		return x
	}
	iterator(c)
	return c
}

func (t *Thread) attrName(v Value) string {
	n, ok := base(v).(string)
	if !ok {
		t.raise(TypeError, "attribute name must be string, not '%s'", t.typeName(v))
	}
	return n
}

func (t *Thread) best(name string, a []Value, kw *Kw, op int) Value {
	var key, def Value
	for i := range kw.len() {
		switch kw.k[i] {
		case "key":
			if key = kw.v[i]; key == None {
				key = nil
			}
		case "default":
			def = kw.v[i]
		default:
			t.raise(TypeError, "'%s' is an invalid keyword argument for %s()", kw.k[i], name)
		}
	}
	if len(a) == 0 {
		t.raise(TypeError, "%s expected at least 1 argument, got 0", name)
	}
	src := Value(&Tuple{l: a})
	if len(a) == 1 {
		src = a[0]
	} else if def != nil {
		t.raise(TypeError, "Cannot specify a default for %s() with multiple positional arguments", name)
	}
	var top, topKey Value
	h := t.holder(nil)
	t.each(src, func(v Value) bool {
		k := v
		if key != nil {
			k = t.call(key, []Value{v}, nil)
		}
		if top == nil || t.truth(t.compare(op, k, topKey)) {
			top, topKey = v, k
			h[0] = NewTuple(v, k)
		}
		return true
	})
	if top == nil {
		if def == nil {
			t.raise(ValueError, "%s() iterable argument is empty", name)
		}
		return def
	}
	return top
}

func (t *Thread) sum(v, start Value) Value {
	if _, ok := start.(string); ok {
		t.raise(TypeError, "sum() can't sum strings [use ''.join(seq) instead]")
	}
	// Floats are added with what the last sum lost, as CPython does since 3.12.
	var f, c float64
	floats := false
	acc := start
	h := t.holder(nil)
	t.each(v, func(x Value) bool {
		if floats {
			if y, ok := x.(float64); ok {
				s := f + y
				if abs := func(z float64) float64 { return max(z, -z) }; abs(f) >= abs(y) {
					c += (f - s) + y
				} else {
					c += (y - s) + f
				}
				f = s
				return true
			}
			if n, ok := x.(int64); ok {
				f += float64(n)
				return true
			}
			if c != 0 && c-c == 0 {
				f += c
			}
			acc, floats = f, false
			acc = t.binop(opAdd, acc, x)
			return true
		}
		if y, ok := x.(float64); ok && rank(acc) != 0 && rank(acc) < 3 {
			f, c, floats = t.floatOf(acc), 0, true
			s := f + y
			if max(f, -f) >= max(y, -y) {
				c += (f - s) + y
			} else {
				c += (y - s) + f
			}
			f = s
			return true
		}
		acc = t.binop(opAdd, acc, x)
		h[0] = acc
		return true
	})
	if floats {
		if c != 0 && c-c == 0 {
			f += c
		}
		return f
	}
	return acc
}

func (t *Thread) powMod(a, b, m Value) Value {
	x, y, z := t.intOf(a), t.intOf(b), t.intOf(m)
	if x == nil || y == nil || z == nil {
		t.raise(TypeError, "unsupported operand type(s) for ** or pow(): '%s', '%s', '%s'", t.typeName(a), t.typeName(b), t.typeName(m))
	}
	bx, by, bz := toBig(x), toBig(y), toBig(z)
	if bz.Sign() == 0 {
		t.raise(ValueError, "pow() 3rd argument cannot be 0")
	}
	n := int64(max(bz.BitLen(), 512))
	if n > 1<<17 || n*n > 1<<36/int64(max(by.BitLen(), 1)) { // a moment in which nothing can stop it
		t.raise(MemoryError, "")
	}
	t.fits(bx.BitLen())
	t.step(int(n * n / 1024 * int64(by.BitLen()) / 1024))
	mod := new(big.Int).Abs(bz)
	if by.Sign() < 0 {
		inv := new(big.Int).ModInverse(new(big.Int).Mod(bx, mod), mod)
		if inv == nil {
			t.raise(ValueError, "base is not invertible for the given modulus")
		}
		bx, by = inv, new(big.Int).Neg(by)
	}
	r := new(big.Int).Exp(new(big.Int).Mod(bx, mod), by, mod)
	if bz.Sign() < 0 && r.Sign() != 0 {
		r.Add(r, bz)
	}
	return norm(r)
}

// run executes code in the namespaces g and l.
func (t *Thread) runCode(c *Code, g *Dict, l Value) Value {
	if _, ok := g.Str("__builtins__"); !ok {
		g.SetStr("__builtins__", t.in.builtins)
	}
	f := t.newFrame(&Function{name: c.name, qual: c.qual, code: c, globals: g}, nil, nil)
	if l == nil {
		l = g
	}
	switch b, _ := g.Str("__builtins__"); x := b.(type) {
	case *Module:
		f.builtin = x.d
	case *Dict:
		f.builtin = x
	}
	t.namespace(f, l)
	f.bare = true
	return t.run(f)
}

// codeFrom is the code of what exec, eval and compile are given.
func (t *Thread) codeFrom(v Value, name, mode string) *Code {
	if c, ok := v.(*Code); ok {
		return c
	}
	if o, ok := v.(*Object); ok && o.val == nil {
		return t.compileTree(o, name, mode)
	}
	s, ok := base(v).(string)
	if !ok {
		if !t.isBytes(v) {
			t.raise(TypeError, "%s() arg 1 must be a string, bytes or code object", map[string]string{"eval": "eval", "exec": "exec"}[mode])
		}
		s = t.sourceText(t.copied(t.bytesOf(v)), name)
	}
	return t.compileText(s, name, mode)
}

func (t *Thread) compileText(s, name, mode string) *Code {
	if strings.IndexByte(s, 0) >= 0 {
		t.throw(newExc(SyntaxError, "source code string cannot contain null bytes"))
	}
	t.charge(len(s))
	src := &source{name: name, text: s, bare: mode != "exec"}
	var c *Code
	t.parsing(src, func() {
		if mode == "eval" {
			c = compileExpr(src)
		} else {
			c = compile(src, mode)
		}
	})
	return c
}

func (t *Thread) scopes(a []Value, what string) (*Dict, Value) {
	f := t.frame
	for f != nil && f.code.hidden && f.back != nil {
		f = f.back
	}
	var g *Dict
	var l Value
	if a[1] != nil && a[1] != None {
		d, ok := base(a[1]).(*Dict)
		if !ok {
			t.raise(TypeError, "%s() globals must be a dict, not %s", what, t.typeName(a[1]))
		}
		g, l = d, d
	} else if f != nil {
		g, l = f.globals, t.localsOf(f)
	} else {
		g = t.in.main.d
		l = g
	}
	if a[2] != nil && a[2] != None {
		if !t.isMapping(a[2]) {
			t.raise(TypeError, "locals must be a mapping or None, not %s", t.typeName(a[2]))
		}
		l = a[2]
	}
	return g, l
}

func (t *Thread) baseText(v Value, radix int, pre string) Value {
	n := t.intOf(v)
	if n == nil {
		t.raise(TypeError, "'%s' object cannot be interpreted as an integer", t.typeName(v))
	}
	x := toBig(n)
	if x.Sign() < 0 {
		return t.cat("-", pre, t.digits(t.bits(x.BitLen()).Neg(x), radix))
	}
	return t.cat(pre, t.digits(x, radix))
}

func init() {
	for _, c := range []*Type{objectT, typeT, intT, boolT, floatT, complexT, strT, bytesT, byteArrT, memViewT, tupleT, listT, dictT, setT, frozenT, rangeT, sliceT, propertyT, staticT, classMT, superT} {
		basics[c.name] = c
	}
	for name, c := range excTypes {
		basics[name] = c
	}
	basics["EnvironmentError"], basics["IOError"] = OSError, OSError
	basics["None"], basics["True"], basics["False"], basics["NotImplemented"], basics["Ellipsis"], basics["__debug__"] = None, true, false, NotImplemented, Ellipsis, true

	builtin("abs", "x, /", func(t *Thread, a []Value) Value { return t.abs(a[0]) })
	builtin("len", "obj, /", func(t *Thread, a []Value) Value { return int64(t.length(a[0])) })
	builtin("repr", "obj, /", func(t *Thread, a []Value) Value { return t.repr(a[0]) })
	builtin("ascii", "obj, /", func(t *Thread, a []Value) Value { return t.ascii(t.repr(a[0])) })
	builtin("id", "obj, /", func(t *Thread, a []Value) Value { return t.address(a[0]) })
	builtin("hash", "obj, /", func(t *Thread, a []Value) Value { return t.hashOf(a[0]) })
	builtin("callable", "obj, /", func(t *Thread, a []Value) Value { return t.callable(a[0]) })
	builtin("hex", "number, /", func(t *Thread, a []Value) Value { return t.baseText(a[0], 16, "0x") })
	builtin("oct", "number, /", func(t *Thread, a []Value) Value { return t.baseText(a[0], 8, "0o") })
	builtin("bin", "number, /", func(t *Thread, a []Value) Value { return t.baseText(a[0], 2, "0b") })
	builtin("format", "value, format_spec=, /", func(t *Thread, a []Value) Value { return t.format(a[0], t.optStr(a[1], "")) })
	builtin("chr", "i, /", func(t *Thread, a []Value) Value {
		n := t.index(a[0])
		if n < 0 || n > 0x10ffff {
			t.raise(ValueError, "chr() arg not in range(0x110000)")
		}
		return chr(rune(n))
	})
	builtin("ord", "c, /", func(t *Thread, a []Value) Value {
		n := 0
		switch x := base(a[0]).(type) {
		case string:
			if n = t.long(x); n == 1 {
				r, _ := firstRune(x)
				return int64(r)
			}
		case Bytes, *ByteArray:
			b := t.bytesOf(x)
			if n = len(b); n == 1 {
				return int64(b[0])
			}
		default:
			t.raise(TypeError, "ord() expected string of length 1, but %s found", t.typeName(x))
		}
		t.raise(TypeError, "ord() expected a character, but string of length %d found", n)
		return nil
	})
	builtin("divmod", "x, y, /", func(t *Thread, a []Value) Value {
		if rank(a[0]) > 0 && rank(a[1]) > 0 {
			return NewTuple(t.native(opFloorDiv, a[0], a[1]), t.native(opMod, a[0], a[1]))
		}
		if f := t.special(a[0], "__divmod__"); f != nil {
			if r := t.callSpecial(f, a[0], a[1]); r != NotImplemented {
				return r
			}
		}
		if f := t.special(a[1], "__rdivmod__"); f != nil {
			if r := t.callSpecial(f, a[1], a[0]); r != NotImplemented {
				return r
			}
		}
		t.raise(TypeError, "unsupported operand type(s) for divmod(): '%s' and '%s'", t.typeName(a[0]), t.typeName(a[1]))
		return nil
	})
	builtin("pow", "base, exp, mod=", func(t *Thread, a []Value) Value {
		if a[2] == nil || a[2] == None {
			return t.binop(opPow, a[0], a[1])
		}
		if f, ok := t.special(a[0], "__pow__").(*Function); ok {
			return t.callSpecial(f, a[0], a[1], a[2])
		}
		return t.powMod(a[0], a[1], a[2])
	})
	builtin("round", "number, ndigits=", func(t *Thread, a []Value) Value {
		f := t.special(a[0], "__round__")
		if f == nil {
			t.raise(TypeError, "type %s doesn't define __round__ method", t.typeName(a[0]))
		}
		if a[1] == nil {
			return t.callSpecial(f, a[0])
		}
		return t.callSpecial(f, a[0], a[1])
	})
	builtin("sum", "iterable, /, start=", func(t *Thread, a []Value) Value {
		if a[1] == nil {
			a[1] = int64(0)
		}
		return t.sum(a[0], a[1])
	})
	builtin("any", "iterable, /", func(t *Thread, a []Value) Value {
		r := false
		t.each(a[0], func(v Value) bool { r = t.truth(v); return !r })
		return r
	})
	builtin("all", "iterable, /", func(t *Thread, a []Value) Value {
		r := true
		t.each(a[0], func(v Value) bool { r = t.truth(v); return r })
		return r
	})
	builtinRaw("min", func(t *Thread, a []Value, kw *Kw) Value { return t.best("min", a, kw, cmpLT) })
	builtinRaw("max", func(t *Thread, a []Value, kw *Kw) Value { return t.best("max", a, kw, cmpGT) })
	sorted := newSpec("iterable, /, *, key=, reverse=")
	builtinRaw("sorted", func(t *Thread, a []Value, kw *Kw) Value {
		if len(a) != 1 {
			t.raise(TypeError, "sorted expected 1 argument, got %d", len(a))
		}
		a = (&Builtin{name: "sort", par: sorted}).bind(t, a, kw, 0)
		l := t.list(a[0])
		t.sort(l, a[1], a[2] != nil && t.truth(a[2]))
		return &List{l: l}
	})
	builtin("iter", "object, sentinel=, /", func(t *Thread, a []Value) Value {
		if a[1] == nil {
			return t.iter(a[0])
		}
		if !t.callable(a[0]) {
			t.raise(TypeError, "iter(v, w): v must be callable")
		}
		over := false
		return newIter(callIterT, a[0], func(t *Thread) (Value, bool) {
			if over {
				return nil, false
			}
			v := t.call(a[0], nil, nil)
			if over = t.eq(v, a[1]); over {
				return nil, false
			}
			return v, true
		})
	})
	builtin("next", "iterator, default=, /", func(t *Thread, a []Value) Value {
		if _, ok := a[0].(*Iter); !ok && t.special(a[0], "__next__") == nil {
			t.raise(TypeError, "'%s' object is not an iterator", t.typeName(a[0]))
		}
		if o, ok := a[0].(*Object); ok && a[1] == nil {
			return t.callSpecial(t.special(o, "__next__"), o)
		}
		v, ok := t.next(a[0])
		if ok {
			return v
		}
		if a[1] != nil {
			return a[1]
		}
		if g, is := a[0].(*Gen); is && g.done && v != nil && v != None {
			t.throw(newExc(StopIteration, v))
		}
		t.throw(newExc(StopIteration))
		return nil
	})
	builtin("aiter", "async_iterable, /", func(t *Thread, a []Value) Value { return t.method(a[0], "__aiter__") })
	builtin("anext", "async_iterator, default=, /", func(t *Thread, a []Value) Value {
		if a[1] != nil {
			t.unknown("anext() with a default")
		}
		return t.method(a[0], "__anext__")
	})
	builtin("getattr", "object, name, default=, /", func(t *Thread, a []Value) Value {
		name := t.attrName(a[1])
		if a[2] == nil {
			return t.getattr(a[0], name)
		}
		if v := t.maybe(func() Value { return t.attr(a[0], name) }); v != nil {
			return v
		}
		return a[2]
	})
	builtin("hasattr", "obj, name, /", func(t *Thread, a []Value) Value {
		name := t.attrName(a[1])
		return t.maybe(func() Value { return t.attr(a[0], name) }) != nil
	})
	builtin("setattr", "obj, name, value, /", func(t *Thread, a []Value) Value {
		t.setattr(a[0], t.attrName(a[1]), a[2])
		return None
	})
	builtin("delattr", "obj, name, /", func(t *Thread, a []Value) Value {
		t.setattr(a[0], t.attrName(a[1]), nil)
		return None
	})
	builtin("isinstance", "obj, class_or_tuple, /", func(t *Thread, a []Value) Value { return t.isInstance(a[0], a[1]) })
	builtin("issubclass", "cls, class_or_tuple, /", func(t *Thread, a []Value) Value { return t.isSubclass(a[0], a[1]) })
	builtin("dir", "object=, /", func(t *Thread, a []Value) Value {
		if a[0] != nil {
			return &List{l: t.dir(a[0])}
		}
		l := t.list(t.method(t.localsOf(t.frame), "keys"))
		t.sort(l, nil, false)
		return &List{l: l}
	})
	builtin("vars", "object=, /", func(t *Thread, a []Value) Value {
		if a[0] == nil {
			return t.localsOf(t.frame)
		}
		if d := t.attr(a[0], "__dict__"); d != nil {
			return d
		}
		t.raise(TypeError, "vars() argument must have __dict__ attribute")
		return nil
	})
	builtin("globals", "", func(t *Thread, _ []Value) Value { return t.frame.globals })
	builtin("locals", "", func(t *Thread, _ []Value) Value { return t.localsOf(t.frame) })
	builtin("exec", "source, globals=, locals=, /, *, closure=", func(t *Thread, a []Value) Value {
		g, l := t.scopes(a, "exec")
		t.runCode(t.codeFrom(a[0], "<string>", "exec"), g, l)
		return None
	})
	builtin("eval", "source, globals=, locals=, /", func(t *Thread, a []Value) Value {
		g, l := t.scopes(a, "eval")
		return t.runCode(t.codeFrom(a[0], "<string>", "eval"), g, l)
	})
	builtin("compile", "source, filename, mode, flags=, dont_inherit=, optimize=, *, _feature_version=", func(t *Thread, a []Value) Value {
		mode := t.wantStr(a[2], "compile", 3)
		if mode != "exec" && mode != "eval" && mode != "single" && mode != "func_type" {
			t.raise(ValueError, "compile() mode must be 'exec', 'eval' or 'single'")
		}
		name := t.fsText(a[1])
		if a[3] != nil && t.index(a[3])&0x400 != 0 {
			if o, ok := a[0].(*Object); ok && o.val == nil {
				return o
			}
			return t.tree(t.str(a[0]), name, mode)
		}
		return t.codeFrom(a[0], name, mode)
	})
	builtinRaw("__build_class__", func(t *Thread, a []Value, kw *Kw) Value { return t.buildClass(a, kw) })
	builtin("__import__", "name, globals=, locals=, fromlist=, level=", func(t *Thread, a []Value) Value {
		level := int64(0)
		if a[4] != nil {
			level = t.index(a[4])
		}
		pkg := ""
		if g, ok := a[1].(*Dict); ok && level > 0 {
			pkg = t.packageOf(g)
		}
		return t.importName(t.wantStr(a[0], "__import__", 1), pkg, orNone(a[3]), int(level))
	})
	builtinRaw("print", func(t *Thread, a []Value, kw *Kw) Value { t.print(a, kw); return None })
	builtin("input", "prompt=, /", func(t *Thread, a []Value) Value {
		out, _ := t.in.sys.d.Str("stdout")
		if a[0] != nil {
			t.method(out, "write", t.str(a[0]))
		}
		if out != nil && out != None {
			t.method(out, "flush")
		}
		in, ok := t.in.sys.d.Str("stdin")
		if !ok || in == None {
			t.raise(RuntimeError, "input(): lost sys.stdin")
		}
		s, _ := base(t.method(in, "readline")).(string)
		if s == "" {
			t.raise(EOFError, "EOF when reading a line")
		}
		return strings.TrimSuffix(s, "\n")
	})
	builtinRaw("open", func(t *Thread, a []Value, kw *Kw) Value { return t.call(t.getattr(t.module("_io"), "open"), a, kw) })
	builtinRaw("breakpoint", func(t *Thread, a []Value, kw *Kw) Value {
		h, _ := t.in.sys.d.Str("breakpointhook")
		return t.call(h, a, kw)
	})

	basics["enumerate"] = iterType("enumerate", func(t *Thread, _ *Type, a []Value, kw *Kw) *Iter {
		i, start := Value(int64(0)), kw.get("start")
		if len(a) > 1 {
			start = a[1]
		}
		if len(a) == 0 {
			if v := kw.get("iterable"); v != nil {
				a = []Value{v}
			} else {
				t.raise(TypeError, "enumerate() missing required argument 'iterable' (pos 1)")
			}
		}
		if start != nil {
			if i = t.intOf(start); i == nil {
				t.raise(TypeError, "'%s' object cannot be interpreted as an integer", t.typeName(start))
			}
		}
		return numbered(i, t.iter(a[0]))
	})
	basics["zip"] = iterType("zip", func(t *Thread, _ *Type, a []Value, kw *Kw) *Iter {
		strict := false
		if v := kw.get("strict"); v != nil {
			strict = t.truth(v)
		}
		its := t.values(len(a))
		for i, v := range a {
			if t.special(v, "__iter__") == nil && t.special(v, "__getitem__") == nil {
				t.raise(TypeError, "'%s' object is not iterable", t.typeName(v))
			}
			its[i] = t.iter(v)
		}
		return zipped(its, strict)
	})
	basics["map"] = iterType("map", func(t *Thread, _ *Type, a []Value, _ *Kw) *Iter {
		if len(a) < 2 {
			t.raise(TypeError, "map() must have at least two arguments.")
		}
		its := t.values(len(a) - 1)
		for i, v := range a[1:] {
			its[i] = t.iter(v)
		}
		return calledOver(a[0], its)
	})
	basics["filter"] = iterType("filter", func(t *Thread, _ *Type, a []Value, _ *Kw) *Iter {
		if len(a) != 2 {
			t.raise(TypeError, "filter expected 2 arguments, got %d", len(a))
		}
		it := t.iter(a[1])
		return filtered(a[0], it)
	})
	reversedT.make = func(t *Thread, a []Value, _ *Kw) Value {
		if len(a) != 2 {
			t.raise(TypeError, "reversed expected 1 argument, got %d", len(a)-1)
		}
		v := a[1]
		if f := t.special(v, "__reversed__"); f != nil && f != None {
			return t.callSpecial(f, v)
		}
		if t.special(v, "__getitem__") == nil || t.isA(v, dictT) {
			t.raise(TypeError, "'%s' object is not reversible", t.typeName(v))
		}
		i := t.length(v)
		return newIter(reversedT, v, func(t *Thread) (Value, bool) {
			if i <= 0 {
				return nil, false
			}
			i--
			return t.item(v, int64(i)), true
		})
	}
	basics["reversed"] = reversedT

	// What the module site adds.
	quitter := newType("_sitebuiltins.Quitter")
	quitter.def("__repr__", "", func(_ *Thread, a []Value) Value {
		return "Use " + a[0].(*siteThing).name + "() or Ctrl-D (i.e. EOF) to exit"
	})
	quitter.def("__call__", "code=", func(t *Thread, a []Value) Value {
		t.throw(newExc(SystemExit, orNone(a[1])))
		return nil
	})
	printer := newType("_sitebuiltins._Printer")
	printer.def("__repr__", "", func(_ *Thread, a []Value) Value { return a[0].(*siteThing).text })
	printer.def("__call__", "", func(t *Thread, a []Value) Value { t.print([]Value{a[0].(*siteThing).text}, nil); return None })
	helper := newType("_sitebuiltins._Helper")
	helper.def("__repr__", "", func(*Thread, []Value) Value {
		return "Type help() for interactive help, or help(object) for help about object."
	})
	helper.defRaw("__call__", func(t *Thread, a []Value, kw *Kw) Value {
		return t.call(t.getattr(t.module("pydoc"), "help"), a[1:], kw)
	})
	basics["exit"], basics["quit"] = &siteThing{quitter, "exit", ""}, &siteThing{quitter, "quit", ""}
	basics["help"] = &siteThing{helper, "help", ""}
	basics["copyright"] = &siteThing{printer, "copyright", copyright}
	basics["credits"] = &siteThing{printer, "credits", "    Thanks to CWI, CNRI, BeOpen.com, Zope Corporation and a cast of thousands\n    for supporting Python development.  See www.python.org for more information."}
	basics["license"] = &siteThing{printer, "license", "Type license() to see the full license text"}
}

type siteThing struct {
	typ        *Type
	name, text string
}

func (s *siteThing) pyType() *Type { return s.typ }

func (t *Thread) print(a []Value, kw *Kw) {
	sep, end, flush := " ", "\n", false
	var file Value
	for i := range kw.len() {
		v := kw.v[i]
		switch kw.k[i] {
		case "sep":
			if v != None {
				s, ok := base(v).(string)
				if !ok {
					t.raise(TypeError, "sep must be None or a string, not %s", t.typeName(v))
				}
				sep = s
			}
		case "end":
			if v != None {
				s, ok := base(v).(string)
				if !ok {
					t.raise(TypeError, "end must be None or a string, not %s", t.typeName(v))
				}
				end = s
			}
		case "file":
			file = v
		case "flush":
			flush = t.truth(v)
		default:
			t.raise(TypeError, "'%s' is an invalid keyword argument for print()", kw.k[i])
		}
	}
	if file == nil || file == None {
		v, ok := t.in.sys.d.Str("stdout")
		if !ok {
			t.raise(RuntimeError, "lost sys.stdout")
		}
		if file = v; v == None {
			return
		}
	}
	var write func(s string) // one call for each piece, as CPython does it
	if w, ok := file.(*textIO); ok {
		write = func(s string) { w.write(t, s) }
	} else {
		f := t.getattr(file, "write")
		write = func(s string) { t.call1(f, s) }
	}
	for i, v := range a {
		if i > 0 {
			write(sep)
		}
		write(t.str(v))
	}
	write(end)
	if flush {
		t.method(file, "flush")
	}
}

func numbered(i, it Value) *Iter {
	x := newIter(nil, it, func(t *Thread) (Value, bool) {
		v, ok := t.next(it)
		if !ok {
			return nil, false
		}
		n := i
		i = t.native(opAdd, i, int64(1))
		return t.pair(n, v), true
	})
	x.dup = func(c *copier) *Iter { return numbered(i, c.v(it)) }
	return x
}

func zipped(its []Value, strict bool) *Iter {
	over := len(its) == 0
	x := newIter(nil, &Tuple{l: its}, func(t *Thread) (Value, bool) {
		if over {
			return nil, false
		}
		out := t.values(len(its))
		for i, it := range its {
			v, ok := t.next(it)
			if ok {
				out[i] = v
				continue
			}
			over = true
			if strict {
				say := func(i int, how string) {
					s := "argument 1"
					if i > 1 {
						s = t.sprintf("arguments 1-%d", i)
					}
					t.raise(ValueError, "zip() argument %d is %s than %s", i+1, how, s)
				}
				if i > 0 {
					say(i, "shorter")
				}
				for j := 1; j < len(its); j++ {
					if _, ok := t.next(its[j]); ok {
						say(j, "longer")
					}
				}
			}
			return nil, false
		}
		return &Tuple{l: out}, true
	})
	x.dup = func(c *copier) *Iter {
		if over {
			return zipped(nil, false)
		}
		return zipped(c.vs(its), strict)
	}
	return x
}

func calledOver(f Value, its []Value) *Iter {
	x := newIter(nil, NewTuple(f, &Tuple{l: its}), func(t *Thread) (Value, bool) {
		args := t.values(len(its))
		for i, it := range its {
			v, ok := t.next(it)
			if !ok {
				return nil, false
			}
			args[i] = v
		}
		return t.call(f, args, nil), true
	})
	x.dup = func(c *copier) *Iter { return calledOver(c.v(f), c.vs(its)) }
	return x
}

func filtered(f, it Value) *Iter {
	x := newIter(nil, NewTuple(f, it), func(t *Thread) (Value, bool) {
		for {
			v, ok := t.next(it)
			if !ok {
				return nil, false
			}
			if f == None && t.truth(v) || f != None && t.truth(t.call(f, []Value{v}, nil)) {
				return v, true
			}
		}
	})
	x.dup = func(c *copier) *Iter { return filtered(c.v(f), c.v(it)) }
	return x
}
