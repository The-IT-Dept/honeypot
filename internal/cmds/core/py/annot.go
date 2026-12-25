package py

// typeOp makes the parameters of generic functions, classes and types.
func (t *Thread) typeOp(f *Frame, arg int32) {
	s := f.stack
	n := len(s)
	m := t.module("_typing")
	switch arg & 0xff {
	case 'T', 'P', 'S':
		bound := None
		if arg>>8 != 0 {
			bound = s[n-1]
			n--
		}
		p := t.method(m, "_param", string(arg&0xff), s[n-1], bound)
		if name, ok := f.globals.Str("__name__"); ok {
			t.setattr(p, "__module__", name)
		}
		f.stack = append(s[:n-1], p)
	case 'G':
		f.stack = append(s[:n-1], t.item(t.getattr(m, "Generic"), s[n-1]))
	case 'F':
		s[n-2].(*Function).params, _ = s[n-1].(*Tuple)
		f.stack = s[:n-1]
	case 'A':
		f.stack = append(s[:n-3], t.method(m, "_alias", s[n-3], s[n-2], s[n-1]))
	}
}

// typeParams are the type variables among the arguments of a generic type.
func (t *Thread) typeParams(l []Value) *Tuple {
	t.nest("")
	defer func() { t.depth -= nested }()
	var out []Value
	add := func(v Value) {
		for _, x := range out {
			t.step(1)
			if t.eq(x, v) {
				return
			}
		}
		out = t.push(out, v)
	}
	for _, v := range l {
		t.step(1)
		switch x := v.(type) {
		case *Type, noneT, string, ellipsis:
		case *alias:
			for _, p := range x.params.l {
				add(p)
			}
		case *union:
			for _, p := range x.params.l {
				add(p)
			}
		case *Tuple:
			for _, p := range t.typeParams(x.l).l {
				add(p)
			}
		case *List:
			for _, p := range t.typeParams(x.l).l {
				add(p)
			}
		case *Object:
			if x.cls.find("__typing_subst__") != nil {
				add(v)
			} else if p, ok := t.attr(v, "__parameters__").(*Tuple); ok {
				for _, q := range p.l {
					add(q)
				}
			}
		}
	}
	return &Tuple{l: out}
}

func (t *Thread) makeAlias(origin, args Value) Value {
	l, ok := args.(*Tuple)
	if !ok {
		l = NewTuple(args)
	}
	return &alias{origin: origin, args: l, params: t.typeParams(l.l)}
}

// substitute is list[T][int].
func (t *Thread) substitute(a *alias, args Value) Value {
	l, ok := args.(*Tuple)
	if !ok {
		l = NewTuple(args)
	}
	if len(a.params.l) == 0 {
		t.raise(TypeError, "%s is not a generic class", t.repr(a))
	}
	for _, p := range a.params.l {
		if f := t.special(p, "__typing_prepare_subst__"); f != nil {
			l = t.tuple(t.callSpecial(f, p, a, l))
		}
	}
	if len(l.l) != len(a.params.l) {
		how := "many"
		if len(l.l) < len(a.params.l) {
			how = "few"
		}
		t.raise(TypeError, "Too %s arguments for %s; actual %d, expected %d", how, t.repr(a), len(l.l), len(a.params.l))
	}
	var put func(v Value) Value
	put = func(v Value) Value {
		t.nest("")
		defer func() { t.depth -= nested }()
		for i, p := range a.params.l {
			if is(p, v) {
				return t.callSpecial(t.special(p, "__typing_subst__"), p, l.l[i])
			}
		}
		switch x := v.(type) {
		case *alias:
			if len(x.params.l) == 0 {
				return x
			}
			var in []Value
			for _, y := range x.args.l {
				in = t.push(in, put(y))
			}
			return t.makeAlias(x.origin, &Tuple{l: in})
		case *List:
			var in []Value
			for _, y := range x.l {
				in = t.push(in, put(y))
			}
			return &List{l: in}
		case *union:
			var in []Value
			for _, y := range x.args.l {
				in = t.push(in, put(y))
			}
			return t.makeUnion(in...)
		case *Object:
			if p, ok := t.attr(v, "__parameters__").(*Tuple); ok && len(p.l) > 0 && x.cls.find("__typing_subst__") == nil {
				var in []Value
				for _, y := range p.l {
					in = t.push(in, put(y))
				}
				return t.item(v, &Tuple{l: in})
			}
		}
		return v
	}
	var out []Value
	for _, v := range a.args.l {
		r := put(v)
		if x, ok := r.(*Tuple); ok {
			if _, was := v.(*Tuple); !was {
				out = t.push(out, x.l...)
				continue
			}
		}
		out = t.push(out, r)
	}
	return t.makeAlias(a.origin, &Tuple{l: out})
}

func init() {
	c := aliasT
	c.make = func(t *Thread, a []Value, _ *Kw) Value {
		if len(a) != 3 {
			t.raise(TypeError, "GenericAlias expected 2 arguments, got %d", len(a)-1)
		}
		return t.makeAlias(a[1], a[2])
	}
	c.attr("__origin__", func(_ *Thread, v Value) Value { return v.(*alias).origin })
	c.attr("__args__", func(_ *Thread, v Value) Value { return v.(*alias).args })
	c.attr("__parameters__", func(_ *Thread, v Value) Value { return v.(*alias).params })
	c.attr("__unpacked__", func(_ *Thread, v Value) Value { return v.(*alias).star })
	c.attr("__typing_unpacked_tuple_args__", func(_ *Thread, v Value) Value {
		if x := v.(*alias); x.star && x.origin == Value(tupleT) {
			return x.args
		}
		return None
	})
	c.def("__mro_entries__", "bases, /", func(_ *Thread, a []Value) Value { return NewTuple(a[0].(*alias).origin) })
	c.def("__iter__", "", func(_ *Thread, a []Value) Value {
		x := *a[0].(*alias)
		x.star = true
		return sliceIter(tupleIterT, []Value{&x})
	})
	c.def("__getitem__", "key, /", func(t *Thread, a []Value) Value { return t.substitute(a[0].(*alias), a[1]) })
	c.def("__reduce__", "", func(_ *Thread, a []Value) Value {
		x := a[0].(*alias)
		return NewTuple(aliasT, NewTuple(x.origin, x.args))
	})
	c.def("__or__", "value, /", func(t *Thread, a []Value) Value { return orNot(t.typeOr(opOr, a[0], a[1])) })
	c.def("__ror__", "value, /", func(t *Thread, a []Value) Value { return orNot(t.typeOr(opOr, a[1], a[0])) })
	u := unionT
	u.attr("__args__", func(_ *Thread, v Value) Value { return v.(*union).args })
	u.attr("__parameters__", func(_ *Thread, v Value) Value { return v.(*union).params })
	u.def("__or__", "value, /", func(t *Thread, a []Value) Value { return orNot(t.typeOr(opOr, a[0], a[1])) })
	u.def("__ror__", "value, /", func(t *Thread, a []Value) Value { return orNot(t.typeOr(opOr, a[1], a[0])) })
	u.def("__instancecheck__", "obj, /", func(t *Thread, a []Value) Value { return t.isInstance(a[1], a[0]) })
	u.def("__subclasscheck__", "cls, /", func(t *Thread, a []Value) Value { return t.isSubclass(a[1], a[0]) })
	u.def("__getitem__", "key, /", func(t *Thread, a []Value) Value {
		x := a[0].(*union)
		return t.makeUnion(t.substitute(&alias{origin: unionT, args: x.args, params: x.params}, a[1]).(*alias).args.l...)
	})
}
