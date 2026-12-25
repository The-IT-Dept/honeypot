package py

import (
	"slices"
	"strings"
	"sync"
)

// isInstance is isinstance(v, c).
func (t *Thread) isInstance(v, c Value) bool {
	switch x := c.(type) {
	case *Type:
		if t.typeOf(v) == x {
			return true
		}
		if x.meta != nil && x.meta != typeT {
			if f, ok := x.meta.find("__instancecheck__").(*Function); ok {
				t.nest(" in __instancecheck__")
				defer func() { t.depth -= nested }()
				return t.truth(t.call(f, []Value{x, v}, nil))
			}
		}
		return t.plainInstance(v, x)
	case *Tuple:
		t.nest(" in __instancecheck__")
		defer func() { t.depth -= nested }()
		for _, y := range x.l {
			if t.isInstance(v, y) {
				return true
			}
		}
		return false
	case *union:
		t.nest(" in __instancecheck__")
		defer func() { t.depth -= nested }()
		for _, y := range x.args.l {
			if t.isInstance(v, y) {
				return true
			}
		}
		return false
	case *alias:
		t.raise(TypeError, "isinstance() argument 2 cannot be a parameterized generic")
	}
	if f := t.special(c, "__instancecheck__"); f != nil {
		return t.truth(t.callSpecial(f, c, v))
	}
	t.raise(TypeError, "isinstance() arg 2 must be a type, a tuple of types, or a union")
	return false
}

func (t *Thread) plainInstance(v Value, x *Type) bool {
	if t.typeOf(v).is(x) {
		return true
	}
	if o, ok := v.(*Object); ok {
		if g, ok := o.cls.find("__class__").(*getset); !ok || g == nil { // something that poses as another class
			c, ok := t.attr(o, "__class__").(*Type)
			return ok && c.is(x)
		}
	}
	return false
}

func (t *Thread) isSubclass(k, c Value) bool {
	switch x := c.(type) {
	case *Type:
		if k == c {
			return true
		}
		if x.meta != nil && x.meta != typeT {
			if f, ok := x.meta.find("__subclasscheck__").(*Function); ok {
				t.nest(" in __subclasscheck__")
				defer func() { t.depth -= nested }()
				return t.truth(t.call(f, []Value{x, k}, nil))
			}
		}
		if y, ok := k.(*Type); ok {
			return y.is(x)
		}
		t.raise(TypeError, "issubclass() arg 1 must be a class")
	case *Tuple:
		t.nest(" in __subclasscheck__")
		defer func() { t.depth -= nested }()
		return slices.ContainsFunc(x.l, func(y Value) bool { return t.isSubclass(k, y) })
	case *union:
		t.nest(" in __subclasscheck__")
		defer func() { t.depth -= nested }()
		return slices.ContainsFunc(x.args.l, func(y Value) bool { return t.isSubclass(k, y) })
	}
	if f := t.special(c, "__subclasscheck__"); f != nil {
		return t.truth(t.callSpecial(f, c, k))
	}
	t.raise(TypeError, "issubclass() arg 2 must be a class, a tuple of classes, or a union")
	return false
}

// newClass is type(name, bases, ns).
func (t *Thread) newClass(meta *Type, name string, bases []Value, ns *Dict, kw *Kw) *Type {
	if len(bases) == 0 {
		bases = []Value{objectT}
	}
	c := &Type{name: name, qual: name, dict: t.copyOf(ns), meta: meta}
	t.charge(1024)
	for _, v := range bases {
		b, ok := v.(*Type)
		if !ok {
			t.raise(TypeError, "metaclass conflict: the metaclass of a derived class must be a (non-strict) subclass of the metaclasses of all its bases")
		}
		if b.final {
			t.raise(TypeError, "type '%s' is not an acceptable base type", b.full())
		}
		if slices.Contains(c.bases, b) {
			t.raise(TypeError, "duplicate base class %s", b.name)
		}
		c.bases = push(t, c.bases, b)
		if b.layout != nil && b.layout != c.layout {
			switch {
			case c.layout == nil || b.layout.is(c.layout):
				c.layout = b.layout
			case !c.layout.is(b.layout):
				t.raise(TypeError, "multiple bases have instance lay-out conflict")
			}
		}
		c.hasDict = c.hasDict || b.hasDict && b != typeT
		if b.meta != nil && b.meta != meta {
			switch {
			case meta.is(b.meta):
			case b.meta.is(meta):
				meta, c.meta = b.meta, b.meta
			default:
				t.raise(TypeError, "metaclass conflict: the metaclass of a derived class must be a (non-strict) subclass of the metaclasses of all its bases")
			}
		}
	}
	c.mro = t.linearize(c)
	if f, ok := meta.find("mro").(*Function); ok {
		c.mro = nil
		for _, v := range t.list(t.call(f, []Value{c}, nil)) {
			c.mro = push(t, c.mro, v.(*Type))
		}
	}
	if q, ok := c.dict.Str("__qualname__"); ok {
		c.qual = t.str(q)
		c.dict.DelStr(t, "__qualname__")
	}
	if _, ok := c.dict.Str("__module__"); !ok && t.frame != nil {
		if m, ok := t.frame.globals.Str("__name__"); ok {
			c.dict.SetStr("__module__", m)
		}
	}
	for _, s := range []string{"__new__"} {
		if f, ok := c.dict.Str(s); ok {
			if _, ok := f.(*Function); ok {
				c.dict.SetStr(s, &StaticMethod{fn: f})
			}
		}
	}
	for _, s := range []string{"__init_subclass__", "__class_getitem__"} {
		if f, ok := c.dict.Str(s); ok {
			if _, ok := f.(*Function); ok {
				c.dict.SetStr(s, &ClassMethod{fn: f})
			}
		}
	}
	if _, ok := c.dict.Str("__eq__"); ok {
		if _, ok := c.dict.Str("__hash__"); !ok {
			c.dict.SetStr("__hash__", None)
		}
	}
	t.slots(c)
	if _, ok := c.dict.Str("__doc__"); !ok {
		c.dict.SetStr("__doc__", None)
	}
	if v, ok := c.dict.Str("__classcell__"); ok {
		if x, ok := v.(*cell); ok {
			x.v = c
		}
		c.dict.DelStr(t, "__classcell__")
	}
	changes.Add(1)
	for _, b := range c.bases {
		t.in.subs[b] = push(t, t.in.subs[b], c)
	}
	for _, e := range clone(t, c.dict.ents) {
		switch e.v.(type) {
		case nil, *Function, *Builtin, string, int64, *Type, *Module:
			continue
		}
		if s, ok := e.k.(string); ok {
			if f := t.special(e.v, "__set_name__"); f != nil {
				if o := t.catch(func() { t.callSpecial(f, e.v, c, s) }); o != nil {
					o.dict.SetStr("__notes__", NewList(t.cat("Error calling __set_name__ on '", t.typeName(e.v), "' instance ", t.quote(s), " in ", t.quote(c.name))))
					panic(&pyErr{o})
				}
			}
		}
	}
	for _, b := range c.mro[1:] {
		f, ok := b.dict.Str("__init_subclass__")
		if !ok {
			continue
		}
		if b == objectT {
			if kw.len() > 0 {
				t.raise(TypeError, "%s.__init_subclass__() takes no keyword arguments", c.name)
			}
			break
		}
		t.call(t.bindTo(f, nil, c), nil, kw)
		break
	}
	return c
}

func (t *Thread) slots(c *Type) {
	v, ok := c.dict.Str("__slots__")
	if !ok {
		c.hasDict = true
		return
	}
	var names []string
	if s, ok := v.(string); ok {
		names = []string{s}
	} else {
		t.each(v, func(x Value) bool {
			s, ok := x.(string)
			if !ok {
				t.raise(TypeError, "__slots__ items must be strings, not '%s'", t.typeName(x))
			}
			names = append(names, s)
			return true
		})
	}
	made := map[string]bool{}
	for _, s := range names {
		if !t.identifier(s) {
			t.raise(TypeError, "__slots__ must be identifiers")
		}
		if s == "__dict__" {
			c.hasDict = true
			continue
		}
		if s == "__weakref__" {
			continue
		}
		if s = mangle(c.name, s); made[s] {
			continue
		}
		made[s] = true
		if _, ok := c.dict.Str(s); ok {
			t.raise(ValueError, "%s in __slots__ conflicts with class variable", t.quote(s))
		}
		g := &getset{name: s, typ: c, slot: true}
		g.get = func(t *Thread, self Value) Value {
			if o, ok := self.(*Object); ok && o.slots != nil {
				if v, ok := o.slots.Str(s); ok {
					return v
				}
			}
			t.noAttr(self, s)
			return nil
		}
		g.set = func(t *Thread, self, v Value) {
			o := self.(*Object)
			if o.slots == nil {
				o.slots = NewDict()
			}
			if v == nil {
				if !o.slots.DelStr(t, s) {
					t.noAttr(self, s)
				}
				return
			}
			o.slots.SetStr(s, v)
		}
		c.dict.SetStr(s, g)
	}
}

// buildClass is __build_class__.
func (t *Thread) buildClass(a []Value, kw *Kw) Value {
	f, name, orig := a[0].(*Function), a[1].(string), a[2:]
	bases, changed := []Value{}, false
	for _, b := range orig {
		if _, ok := b.(*Type); !ok {
			if m := t.attr(b, "__mro_entries__"); m != nil {
				l, ok := t.call(m, []Value{&Tuple{l: orig}}, nil).(*Tuple)
				if !ok {
					t.raise(TypeError, "__mro_entries__ must return a tuple")
				}
				bases = t.push(bases, l.l...)
				changed = true
				continue
			}
		}
		bases = t.push(bases, b)
	}
	var meta Value
	rest := &Kw{}
	for i := range kw.len() {
		if kw.k[i] == "metaclass" {
			meta = kw.v[i]
			continue
		}
		rest.k, rest.v = push(t, rest.k, kw.k[i]), t.push(rest.v, kw.v[i])
	}
	if meta == nil {
		meta = typeT
		if len(bases) > 0 {
			meta = t.typeOf(bases[0])
		}
	}
	if m, ok := meta.(*Type); ok {
		for _, b := range bases {
			if k := t.typeOf(b); k != m && k.is(m) {
				m = k
			} else if !m.is(k) {
				t.raise(TypeError, "metaclass conflict: the metaclass of a derived class must be a (non-strict) subclass of the metaclasses of all its bases")
			}
		}
		meta = m
	}
	var ns Value = NewDict()
	if p := t.attr(meta, "__prepare__"); p != nil && meta != Value(typeT) {
		ns = t.call(p, []Value{name, &Tuple{l: bases}}, rest)
		if _, ok := base(ns).(*Dict); !ok && t.special(ns, "__getitem__") == nil {
			t.raise(TypeError, "%s.__prepare__() must return a mapping, not %s", t.typeOf(meta).name, t.typeName(ns))
		}
	}
	fr := t.newFrame(f, nil, nil)
	t.namespace(fr, ns)
	t.run(fr)
	if changed {
		t.setItem(ns, "__orig_bases__", &Tuple{l: orig})
	}
	return t.call(meta, []Value{name, &Tuple{l: bases}, ns}, rest)
}

// namespace makes v what the names of a frame are kept in.
func (t *Thread) namespace(f *Frame, v Value) {
	if d, ok := v.(*Dict); ok {
		f.names = d
		return
	}
	f.space = v
	if d, ok := base(v).(*Dict); ok {
		f.names = d
	} else {
		f.names = NewDict()
	}
}

// names puts those that d has in a set.
func (t *Thread) names(set map[string]bool, d *Dict) {
	if d == nil {
		return
	}
	for _, e := range d.ents {
		if s, ok := e.k.(string); ok && !set[s] {
			t.charge(50)
			set[s] = true
		}
	}
	t.step(len(d.ents) / 8)
}

func (t *Thread) sorted(set map[string]bool) []string {
	l := some[string](t, len(set))[:0]
	for s := range set {
		l = push(t, l, s)
	}
	t.step(len(l))
	slices.Sort(l)
	return l
}

// dir are the names that dir(v) lists.
func (t *Thread) dir(v Value) []Value {
	set := map[string]bool{}
	add := func(d *Dict) { t.names(set, d) }
	class := func(c *Type) {
		for _, k := range c.mro {
			add(k.dict)
		}
	}
	if f := t.special(v, "__dir__"); f != nil {
		if b, ok := f.(*Builtin); !ok || b.typ != objectT && b.typ != typeT {
			l := t.list(t.callSpecial(f, v))
			t.sort(l, nil, false)
			return l
		}
	}
	switch x := v.(type) {
	case *Module:
		if f, ok := x.d.Str("__dir__"); ok {
			l := t.list(t.call(f, nil, nil))
			t.sort(l, nil, false)
			return l
		}
		add(x.d)
	case *Type:
		class(x)
	default:
		if o, ok := v.(*Object); ok {
			add(o.dict)
		}
		if f, ok := v.(*Function); ok {
			add(f.dict)
		}
		class(t.typeOf(v))
		set["__class__"] = true
	}
	l := t.values(len(set))[:0]
	for _, s := range t.sorted(set) {
		if !strings.HasPrefix(s, ".") {
			l = t.push(l, s)
		}
	}
	return l
}

func docAttr(v Value) Value {
	if v == nil {
		return None
	}
	return v
}

func strAttr(c *Type, name string, get func(v Value) *string) {
	c.attr(name, func(_ *Thread, v Value) Value { return *get(v) }).set = func(t *Thread, v, x Value) {
		s, ok := x.(string)
		if !ok {
			t.raise(TypeError, "%s must be set to a string object", name)
		}
		*get(v) = s
	}
}

func init() {
	for _, c := range []*Type{listT, tupleT, dictT, setT, frozenT} {
		c.class("__class_getitem__", "object, /", func(t *Thread, a []Value) Value { return t.makeAlias(a[0], a[1]) })
	}
	o := objectT
	o.make = func(t *Thread, a []Value, _ *Kw) Value { return t.alloc(a[0].(*Type), nil) }
	newOf := &Builtin{name: "__new__", mod: "object", raw: func(t *Thread, a []Value, kw *Kw) Value {
		if len(a) == 0 {
			t.raise(TypeError, "object.__new__(): not enough arguments")
		}
		c, ok := a[0].(*Type)
		if !ok {
			t.raise(TypeError, "object.__new__(X): X is not a type object (%s)", t.typeName(a[0]))
		}
		if len(a) > 1 || kw.len() > 0 {
			if n, ok := c.find("__new__").(*StaticMethod); ok && !isObjectNew(n) {
				t.raise(TypeError, "object.__new__() takes exactly one argument (the type to instantiate)")
			}
			if b, ok := c.find("__init__").(*Builtin); ok && b.typ == objectT && c.layout == nil && !c.builtin {
				t.raise(TypeError, "%s() takes no arguments", c.name)
			}
		}
		return t.newOf(c, a, kw)
	}}
	o.dict.SetStr("__new__", &StaticMethod{fn: newOf})
	o.defRaw("__init__", func(*Thread, []Value, *Kw) Value { return None }).whole = true
	o.def("__getattribute__", "name, /", func(t *Thread, a []Value) Value {
		name := t.wantStr(a[1], "__getattribute__", 0)
		var r Value
		switch x := a[0].(type) {
		case *Object:
			r = t.plainAttr(x, x.cls, name)
		case *Module:
			if r, _ = x.d.Str(name); r == nil {
				if f := moduleT.find(name); f != nil {
					r = t.bindTo(f, x, moduleT)
				}
			}
		default:
			r = t.attr(a[0], name)
		}
		if r == nil {
			t.noAttr(a[0], name)
		}
		return r
	}).whole = true
	o.def("__setattr__", "name, value, /", func(t *Thread, a []Value) Value {
		t.plainSet(a[0], t.wantStr(a[1], "__setattr__", 0), a[2])
		return None
	}).whole = true
	o.def("__delattr__", "name, /", func(t *Thread, a []Value) Value {
		t.plainSet(a[0], t.wantStr(a[1], "__delattr__", 0), nil)
		return None
	}).whole = true
	o.def("__dir__", "", func(t *Thread, a []Value) Value {
		if x, ok := a[0].(*Object); ok {
			set := map[string]bool{}
			for _, k := range x.cls.mro {
				t.names(set, k.dict)
			}
			t.names(set, x.dict)
			var l []Value
			for _, s := range t.sorted(set) {
				l = t.push(l, s)
			}
			return &List{l: l}
		}
		return &List{l: t.dir(a[0])}
	}).whole = true
	o.def("__sizeof__", "", func(t *Thread, a []Value) Value { return t.sizeOf(a[0]) - gcHead(a[0]) }).whole = true
	o.class("__init_subclass__", "", func(*Thread, []Value) Value { return None })
	o.class("__subclasshook__", "object, /", func(*Thread, []Value) Value { return NotImplemented })
	class := o.attr("__class__", func(t *Thread, v Value) Value { return t.typeOf(v) })
	class.slot = true
	class.set = func(t *Thread, self, v Value) {
		c, ok := v.(*Type)
		if !ok {
			t.raise(TypeError, "__class__ must be set to a class, not '%s' object", t.typeName(orNone(v)))
		}
		switch x := self.(type) {
		case *Object:
			if c.builtin || c.layout != x.cls.layout {
				t.raise(TypeError, "__class__ assignment: '%s' object layout differs from '%s'", c.name, x.cls.name)
			}
			if x.cls = c; x.exc() != nil {
				x.exc().cls = c
			}
		case *Module: // a module that takes part in its own import; its class only adds properties, which are rare
		default:
			t.raise(TypeError, "__class__ assignment only supported for mutable types or ModuleType subclasses")
		}
	}
	o.dict.SetStr("__doc__", "The base class of the class hierarchy.\n\nWhen called, it accepts no arguments and returns a new featureless\ninstance that has no instance attributes and cannot be given any.\n")
	o.def("__getstate__", "", func(t *Thread, a []Value) Value { return t.state(a[0]) }).whole = true
	o.def("__reduce_ex__", "protocol, /", func(t *Thread, a []Value) Value {
		if f := t.typeOf(a[0]).find("__reduce__"); f != nil {
			if b, ok := f.(*Builtin); !ok || b.typ != objectT {
				return t.callSpecial(f, a[0])
			}
		}
		return t.reduce(a[0], t.index(a[1]))
	}).whole = true
	o.def("__reduce__", "", func(t *Thread, a []Value) Value { return t.reduce(a[0], 2) }).whole = true

	c := typeT
	c.layout = typeT
	c.make = func(t *Thread, a []Value, kw *Kw) Value {
		if len(a) != 4 {
			t.raise(TypeError, "type.__new__() takes exactly 3 arguments (%d given)", len(a)-1)
		}
		name, ok := base(a[1]).(string)
		if !ok {
			t.raise(TypeError, "type.__new__() argument 1 must be str, not %s", t.typeName(a[1]))
		}
		bases, ok := base(a[2]).(*Tuple)
		if !ok {
			t.raise(TypeError, "type.__new__() argument 2 must be tuple, not %s", t.typeName(a[2]))
		}
		ns, ok := base(a[3]).(*Dict)
		if !ok {
			t.raise(TypeError, "type.__new__() argument 3 must be dict, not %s", t.typeName(a[3]))
		}
		meta := a[0].(*Type)
		for _, b := range bases.l { // the metaclass of a base may make classes in a way of its own
			if b, ok := b.(*Type); ok && b.meta != nil && b.meta != meta && b.meta.is(meta) {
				if meta = b.meta; meta.find("__new__") != a[0].(*Type).find("__new__") {
					return t.call(t.attr(meta, "__new__"), t.joined([]Value{meta}, a[1:]), kw)
				}
			}
		}
		return t.newClass(meta, name, bases.l, ns, kw)
	}
	c.defRaw("__init__", func(*Thread, []Value, *Kw) Value { return None }).whole = true
	c.defRaw("__call__", func(t *Thread, a []Value, kw *Kw) Value { return t.instance(a[0].(*Type), a[1:], kw) }).whole = true
	c.dict.SetStr("__prepare__", &ClassMethod{fn: rawFn("__prepare__", func(*Thread, []Value, *Kw) Value { return NewDict() })})
	c.def("__instancecheck__", "instance, /", func(t *Thread, a []Value) Value { return t.plainInstance(a[1], a[0].(*Type)) })
	c.def("__subclasscheck__", "subclass, /", func(t *Thread, a []Value) Value {
		k, ok := a[1].(*Type)
		return ok && k.is(a[0].(*Type))
	})
	c.def("mro", "", func(t *Thread, a []Value) Value {
		var l []Value
		for _, k := range t.linearize(a[0].(*Type)) {
			l = t.push(l, k)
		}
		return &List{l: l}
	})
	c.def("__subclasses__", "", func(t *Thread, a []Value) Value {
		k := a[0].(*Type)
		var l []Value
		for _, s := range k.subs {
			l = t.push(l, s)
		}
		for _, s := range t.in.subs[k] {
			l = t.push(l, s)
		}
		return &List{l: l}
	})
	c.def("__dir__", "", func(t *Thread, a []Value) Value { return &List{l: t.dir(a[0])} })
	c.def("__or__", "value, /", func(t *Thread, a []Value) Value { return orNot(t.typeOr(opOr, a[0], a[1])) })
	c.def("__ror__", "value, /", func(t *Thread, a []Value) Value { return orNot(t.typeOr(opOr, a[1], a[0])) })
	kind := func(v Value) *Type { return v.(*Type) }
	c.attr("__name__", func(_ *Thread, v Value) Value { return kind(v).name }).set = func(t *Thread, v, x Value) { kind(v).name = t.wantStr(x, "__name__", 0) }
	c.attr("__qualname__", func(_ *Thread, v Value) Value { return kind(v).qual }).set = func(t *Thread, v, x Value) { kind(v).qual = t.wantStr(x, "__qualname__", 0) }
	c.attr("__module__", func(_ *Thread, v Value) Value {
		if m, ok := kind(v).dict.Str("__module__"); ok && !kind(v).builtin {
			return m
		}
		return kind(v).mod()
	}).set = func(_ *Thread, v, x Value) { kind(v).dict.SetStr("__module__", x) }
	c.attr("__bases__", func(t *Thread, v Value) Value {
		l := t.values(len(kind(v).bases))
		for i, b := range kind(v).bases {
			l[i] = b
		}
		return &Tuple{l: l}
	}).set = func(t *Thread, v, x Value) {
		k := kind(v)
		k.bases = nil
		for _, b := range t.list(x) {
			k.bases = push(t, k.bases, b.(*Type))
		}
		k.mro = t.linearize(k)
	}
	c.attr("__base__", func(_ *Thread, v Value) Value {
		if b := kind(v).bases; len(b) > 0 {
			for _, x := range b {
				if x.layout == kind(v).layout {
					return x
				}
			}
			return b[0]
		}
		return None
	})
	c.attr("__mro__", func(t *Thread, v Value) Value {
		l := t.values(len(kind(v).mro))
		for i, b := range kind(v).mro {
			l[i] = b
		}
		return &Tuple{l: l}
	})
	c.attr("__dict__", func(_ *Thread, v Value) Value { return &mapProxy{d: kind(v).dict} })
	c.attr("__doc__", func(t *Thread, v Value) Value {
		if d, ok := kind(v).dict.Str("__doc__"); ok {
			return t.bindTo(d, nil, kind(v))
		}
		if kind(v).doc != "" {
			return kind(v).doc
		}
		return None
	}).set = func(_ *Thread, v, x Value) { kind(v).dict.SetStr("__doc__", x) }
	c.attr("__abstractmethods__", func(t *Thread, v Value) Value {
		if d, ok := kind(v).dict.Str("__abstractmethods__"); ok {
			return d
		}
		t.noAttr(v, "__abstractmethods__")
		return nil
	}).set = func(_ *Thread, v, x Value) { kind(v).dict.SetStr("__abstractmethods__", orNone(x)) }
	c.attr("__annotations__", func(t *Thread, v Value) Value {
		k := kind(v)
		if d, ok := k.dict.Str("__annotations__"); ok {
			return d
		}
		if k.builtin {
			t.noAttr(v, "__annotations__")
		}
		d := NewDict()
		k.dict.SetStr("__annotations__", d)
		return d
	}).set = func(_ *Thread, v, x Value) { kind(v).dict.SetStr("__annotations__", orNone(x)) }
	c.attr("__type_params__", func(_ *Thread, v Value) Value {
		if d, ok := kind(v).dict.Str("__type_params__"); ok {
			return d
		}
		return noArgs
	}).set = func(_ *Thread, v, x Value) { kind(v).dict.SetStr("__type_params__", x) }
	c.attr("__basicsize__", func(t *Thread, v Value) Value {
		if n, ok := basicSizes[kind(v)]; ok {
			return n
		}
		return int64(16)
	})
	c.attr("__itemsize__", func(*Thread, Value) Value { return int64(0) })
	c.attr("__dictoffset__", func(*Thread, Value) Value { return int64(0) })
	c.attr("__weakrefoffset__", func(*Thread, Value) Value { return int64(0) })
	c.attr("__flags__", func(_ *Thread, v Value) Value {
		n := int64(1<<12 | 1<<14)
		k := kind(v)
		if !k.builtin {
			n |= 1 << 9
		} else {
			n |= 1 << 8
		}
		if !k.final {
			n |= 1 << 10
		}
		if a, ok := k.dict.Str("__abstractmethods__"); ok {
			if s, ok := a.(*Set); ok && s.d.live > 0 {
				n |= 1 << 20
			}
		}
		return n
	})
	c.attr("__text_signature__", func(_ *Thread, _ Value) Value { return None })

	f := funcT
	f.make = func(t *Thread, a []Value, kw *Kw) Value {
		get := func(i int, name string) Value {
			if i < len(a) {
				return a[i]
			}
			return kw.get(name)
		}
		code, ok := get(1, "code").(*Code)
		if !ok {
			t.raise(TypeError, "function() argument 'code' must be code, not %s", t.typeName(orNone(get(1, "code"))))
		}
		g, ok := base(get(2, "globals")).(*Dict)
		if !ok {
			t.raise(TypeError, "function() argument 'globals' must be dict, not %s", t.typeName(orNone(get(2, "globals"))))
		}
		n := &Function{name: code.name, qual: code.qual, code: code, globals: g}
		if s, ok := get(3, "name").(string); ok {
			n.name, n.qual = s, s
		}
		if d, ok := get(4, "argdefs").(*Tuple); ok {
			n.defs = d.l
		}
		if d, ok := get(5, "closure").(*Tuple); ok {
			for _, x := range d.l {
				n.closure = push(t, n.closure, x.(*cell))
			}
		}
		if len(n.closure) != code.ready().nfree {
			t.raise(ValueError, "%s requires closure of length %d, not %d", code.name, code.nfree, len(n.closure))
		}
		n.module, _ = g.Str("__name__")
		return n
	}
	fun := func(v Value) *Function { return v.(*Function) }
	strAttr(f, "__name__", func(v Value) *string { return &fun(v).name })
	strAttr(f, "__qualname__", func(v Value) *string { return &fun(v).qual })
	f.attr("__module__", func(_ *Thread, v Value) Value { return orNone(fun(v).module) }).set = func(_ *Thread, v, x Value) { fun(v).module = x }
	f.attr("__doc__", func(_ *Thread, v Value) Value {
		if d := fun(v).doc; d != nil {
			return d
		}
		return docAttr(fun(v).code.ready().doc)
	}).set = func(_ *Thread, v, x Value) { fun(v).doc = orNone(x) }
	f.attr("__code__", func(_ *Thread, v Value) Value { return fun(v).code.ready() }).set = func(_ *Thread, v, x Value) { fun(v).code = x.(*Code) }
	f.attr("__globals__", func(_ *Thread, v Value) Value { return fun(v).globals })
	f.attr("__builtins__", func(t *Thread, _ Value) Value { return t.in.builtins.d })
	f.attr("__dict__", func(_ *Thread, v Value) Value { return fun(v).attrs() }).set = func(_ *Thread, v, x Value) { fun(v).dict, _ = base(x).(*Dict) }
	f.attr("__defaults__", func(_ *Thread, v Value) Value {
		if d := fun(v).defs; len(d) > 0 {
			return &Tuple{l: d}
		}
		return None
	}).set = func(t *Thread, v, x Value) {
		if fun(v).defs = nil; x != nil && x != None {
			fun(v).defs = t.list(x)
		}
	}
	f.attr("__kwdefaults__", func(_ *Thread, v Value) Value {
		if d := fun(v).kwdefs; d != nil {
			return d
		}
		return None
	}).set = func(_ *Thread, v, x Value) { fun(v).kwdefs, _ = x.(*Dict) }
	f.attr("__annotations__", func(_ *Thread, v Value) Value {
		if fun(v).ann == nil {
			fun(v).ann = NewDict()
		}
		return fun(v).ann
	}).set = func(_ *Thread, v, x Value) { fun(v).ann, _ = x.(*Dict) }
	f.attr("__closure__", func(t *Thread, v Value) Value {
		if len(fun(v).closure) == 0 {
			return None
		}
		l := t.values(len(fun(v).closure))
		cellsOf(l, fun(v).closure)
		return &Tuple{l: l}
	})
	f.attr("__type_params__", func(_ *Thread, v Value) Value {
		if p := fun(v).params; p != nil {
			return p
		}
		return noArgs
	}).set = func(_ *Thread, v, x Value) { fun(v).params, _ = x.(*Tuple) }
	f.defRaw("__call__", func(t *Thread, a []Value, kw *Kw) Value { return t.call(a[0], a[1:], kw) })
	getter := func(c *Type) {
		c.def("__get__", "instance, owner=, /", func(t *Thread, a []Value) Value {
			self := a[1]
			if self == None {
				self = nil
			}
			k, _ := a[2].(*Type)
			if k == nil && self != nil {
				k = t.typeOf(self)
			}
			if g, ok := a[0].(*getset); ok && self != nil && g.typ != nil && !t.typeOf(self).is(g.typ) {
				t.raise(TypeError, "descriptor '%s' for '%s' objects doesn't apply to a '%s' object", g.name, g.typ.name, t.typeOf(self).name)
			}
			return t.bindTo(a[0], self, k)
		})
	}
	for _, c := range []*Type{funcT, propertyT, staticT, classMT, getsetT, memberT, methDescT, wrapDescT} {
		getter(c)
	}

	m := methodT
	m.make = func(t *Thread, a []Value, _ *Kw) Value {
		if len(a) != 3 {
			t.raise(TypeError, "method expected 2 arguments, got %d", len(a)-1)
		}
		if !t.callable(a[1]) {
			t.raise(TypeError, "first argument must be callable")
		}
		return &Method{fn: a[1], self: a[2]}
	}
	m.attr("__doc__", func(t *Thread, v Value) Value { return orNone(t.attr(v.(*Method).fn, "__doc__")) })
	m.attr("__func__", func(_ *Thread, v Value) Value { return v.(*Method).fn })
	m.attr("__self__", func(_ *Thread, v Value) Value { return v.(*Method).self })
	m.defRaw("__call__", func(t *Thread, a []Value, kw *Kw) Value { return t.call(a[0], a[1:], kw) })
	m.def("__reduce__", "", func(t *Thread, a []Value) Value {
		x := a[0].(*Method)
		get, _ := t.in.builtins.d.Str("getattr")
		return NewTuple(get, NewTuple(x.self, t.getattr(x.fn, "__name__")))
	})

	b := builtinT
	b.attr("__self__", func(t *Thread, v Value) Value {
		if x, ok := v.(*Method); ok {
			return x.self
		}
		if x := v.(*Builtin); x.mod != "" {
			if m, ok := t.in.modules.Str(x.mod); ok {
				return m
			}
		}
		return t.in.builtins
	})
	b.def("__reduce__", "", func(t *Thread, a []Value) Value {
		if x, ok := a[0].(*Method); ok {
			get, _ := t.in.builtins.d.Str("getattr")
			return NewTuple(get, NewTuple(x.self, x.fn.(*Builtin).name))
		}
		return a[0].(*Builtin).name
	})
	for _, c := range []*Type{builtinT, methDescT, wrapDescT, getsetT, memberT} {
		name := func(v Value) (string, *Type, string) {
			switch x := v.(type) {
			case *Method:
				b := x.fn.(*Builtin)
				return b.name, b.typ, b.doc
			case *Builtin:
				return x.name, x.typ, x.doc
			case *getset:
				return x.name, x.typ, ""
			}
			return "", nil, ""
		}
		c.attr("__name__", func(_ *Thread, v Value) Value { s, _, _ := name(v); return s })
		c.attr("__qualname__", func(_ *Thread, v Value) Value {
			s, k, _ := name(v)
			if k != nil {
				return k.name + "." + s
			}
			return s
		})
		c.attr("__doc__", func(_ *Thread, v Value) Value {
			if _, _, d := name(v); d != "" {
				return d
			}
			return None
		})
		c.attr("__text_signature__", (*Thread).signature)
		c.attr("__module__", func(t *Thread, v Value) Value {
			if x, ok := v.(*Builtin); ok {
				if x.mod != "" {
					return x.mod
				}
				return "builtins"
			}
			return None
		})
		if c != builtinT {
			c.attr("__objclass__", func(_ *Thread, v Value) Value { _, k, _ := name(v); return k })
		}
		c.defRaw("__call__", func(t *Thread, a []Value, kw *Kw) Value { return t.call(a[0], a[1:], kw) })
	}
	for _, c := range []*Type{getsetT, memberT} {
		c.def("__set__", "instance, value, /", func(t *Thread, a []Value) Value {
			g := a[0].(*getset)
			if g.set == nil {
				t.raise(AttributeError, "attribute %s of %s objects is not writable", t.quote(g.name), t.quote(g.typ.full()))
			}
			g.set(t, a[1], a[2])
			return None
		})
	}

	p := propertyT
	p.make = func(_ *Thread, _ []Value, _ *Kw) Value { return &Property{} }
	p.def("__init__", "fget=, fset=, fdel=, doc=", func(t *Thread, a []Value) Value {
		x := a[0].(*Property)
		x.get, x.set, x.del, x.doc = a[1], a[2], a[3], a[4]
		for _, q := range []*Value{&x.get, &x.set, &x.del} {
			if *q == None {
				*q = nil
			}
		}
		if x.doc == nil && x.get != nil {
			if d := t.attr(x.get, "__doc__"); d != None {
				x.doc = d
			}
		}
		return None
	})
	with := func(name string, set func(p *Property, v Value)) {
		p.def(name, "f, /", func(t *Thread, a []Value) Value {
			x := *base(a[0]).(*Property)
			set(&x, a[1])
			if o, ok := a[0].(*Object); ok {
				return t.alloc(o.cls, &x)
			}
			return &x
		}).whole = true
	}
	with("getter", func(p *Property, v Value) { p.get = v })
	with("setter", func(p *Property, v Value) { p.set = v })
	with("deleter", func(p *Property, v Value) { p.del = v })
	p.def("__set_name__", "owner, name, /", func(_ *Thread, a []Value) Value { a[0].(*Property).name = a[2]; return None })
	for k, get := range map[string]func(p *Property) Value{"fget": func(p *Property) Value { return p.get }, "fset": func(p *Property) Value { return p.set }, "fdel": func(p *Property) Value { return p.del }} {
		p.attr(k, func(_ *Thread, v Value) Value { return orNone(get(v.(*Property))) })
	}
	p.attr("__doc__", func(_ *Thread, v Value) Value { return orNone(v.(*Property).doc) }).set = func(_ *Thread, v, x Value) { v.(*Property).doc = x }
	p.attr("__isabstractmethod__", func(t *Thread, v Value) Value {
		x := v.(*Property)
		for _, f := range []Value{x.get, x.set, x.del} {
			if f != nil && t.isAbstract(f) {
				return true
			}
		}
		return false
	})
	p.def("__set__", "instance, value, /", func(t *Thread, a []Value) Value { t.call1(a[0].(*Property).set, a[1], a[2]); return None })
	p.def("__delete__", "instance, /", func(t *Thread, a []Value) Value { t.call1(a[0].(*Property).del, a[1]); return None })

	for _, c := range []*Type{staticT, classMT} {
		in := func(v Value) Value {
			if s, ok := v.(*StaticMethod); ok {
				return s.fn
			}
			return v.(*ClassMethod).fn
		}
		c.make = func(t *Thread, a []Value, _ *Kw) Value {
			if len(a) != 2 {
				t.raise(TypeError, "%s expected 1 argument, got %d", c.name, len(a)-1)
			}
			if c == staticT {
				return &StaticMethod{fn: a[1]}
			}
			return &ClassMethod{fn: a[1]}
		}
		for _, k := range []string{"__func__", "__wrapped__"} {
			c.attr(k, func(_ *Thread, v Value) Value { return in(v) })
		}
		c.attr("__isabstractmethod__", func(t *Thread, v Value) Value { return t.isAbstract(in(v)) })
		for _, k := range []string{"__name__", "__qualname__", "__doc__", "__module__", "__annotations__"} {
			c.attr(k, func(t *Thread, v Value) Value { return t.getattr(in(v), k) })
		}
	}
	staticT.defRaw("__call__", func(t *Thread, a []Value, kw *Kw) Value { return t.call(a[0].(*StaticMethod).fn, a[1:], kw) })

	s := superT
	s.make = func(t *Thread, a []Value, _ *Kw) Value {
		x := &super{}
		if len(a) == 1 {
			f := t.frame
			if f == nil || len(f.locals) == 0 && f.code.argc == 0 {
				t.raise(RuntimeError, "super(): no arguments")
			}
			self := t.selfOrFirst(f)
			if self == nil {
				t.raise(RuntimeError, "super(): arg[0] deleted")
			}
			for i, n := range f.code.vars {
				if n == "__class__" {
					if c, ok := f.locals[i].(*cell); ok {
						x.cls, _ = c.v.(*Type)
					}
				}
			}
			if x.cls == nil {
				t.raise(RuntimeError, "super(): __class__ cell not found")
			}
			x.obj = self
		} else {
			c, ok := a[1].(*Type)
			if !ok {
				t.raise(TypeError, "super() argument 1 must be a type, not %s", t.typeName(a[1]))
			}
			if x.cls = c; len(a) > 2 && a[2] != None {
				x.obj = a[2]
			}
		}
		if x.obj != nil {
			if k, ok := x.obj.(*Type); ok && k.is(x.cls) {
				x.objType = k
			} else if x.objType = t.typeOf(x.obj); !x.objType.is(x.cls) {
				if c, ok := t.attr(x.obj, "__class__").(*Type); ok && c.is(x.cls) {
					x.objType = c
				} else {
					t.raise(TypeError, "super(type, obj): obj must be an instance or subtype of type")
				}
			}
		}
		return x
	}
	s.attr("__self__", func(_ *Thread, v Value) Value { return orNone(v.(*super).obj) })
	s.attr("__thisclass__", func(_ *Thread, v Value) Value { return v.(*super).cls })
	s.attr("__self_class__", func(_ *Thread, v Value) Value { return v.(*super).objType })
	s.def("__getattribute__", "name, /", func(t *Thread, a []Value) Value { return t.getattr(a[0], t.str(a[1])) })

	mod := moduleT
	mod.make = func(t *Thread, a []Value, _ *Kw) Value {
		m := &Module{d: NewDict()}
		if len(a) < 2 {
			t.raise(TypeError, "module() missing required argument 'name' (pos 1)")
		}
		for _, k := range []string{"__name__", "__doc__", "__package__", "__loader__", "__spec__"} {
			m.d.SetStr(k, None)
		}
		m.d.SetStr("__name__", a[1])
		if len(a) > 2 {
			m.d.SetStr("__doc__", a[2])
		}
		return m
	}
	mod.attr("__dict__", func(_ *Thread, v Value) Value { return v.(*Module).d })
	mod.def("__getattribute__", "name, /", func(t *Thread, a []Value) Value {
		if r := t.attr(a[0].(*Module), t.str(a[1])); r != nil {
			return r
		}
		t.noAttr(a[0], t.str(a[1]))
		return nil
	})

	cellT.make = func(_ *Thread, a []Value, _ *Kw) Value {
		if len(a) > 1 {
			return &cell{v: a[1]}
		}
		return &cell{}
	}
	cellT.attr("cell_contents", func(t *Thread, v Value) Value {
		if x := v.(*cell).v; x != nil {
			return x
		}
		t.raise(ValueError, "Cell is empty")
		return nil
	}).set = func(_ *Thread, v, x Value) { v.(*cell).v = x }

	codeAttrs()
}

func orNot(v Value) Value {
	if v == nil {
		return NotImplemented
	}
	return v
}

func (t *Thread) isAbstract(f Value) bool {
	v := t.attr(f, "__isabstractmethod__")
	return v != nil && t.truth(v)
}

func (t *Thread) selfOrFirst(f *Frame) Value {
	if f.code.argc == 0 && f.code.flags&flagStar == 0 {
		t.raise(RuntimeError, "super(): no arguments")
	}
	v := f.locals[0]
	if c, ok := v.(*cell); ok && f.code.cellParams {
		return c.v
	}
	if x, ok := v.(*Tuple); ok && f.code.argc == 0 && len(x.l) > 0 {
		return x.l[0]
	}
	return v
}

// signature is what inspect makes the parameters of a function of Go's from.
func (t *Thread) signature(v Value) Value {
	if m, ok := v.(*Method); ok {
		v = m.fn
	}
	b, ok := v.(*Builtin)
	if !ok || b.par == nil {
		return None
	}
	p := b.par
	var l []string
	for i, n := range p.names {
		if i == p.pos && !p.star {
			l = push(t, l, "*")
		}
		switch {
		case i == 0 && b.typ != nil:
			n = "$self"
		case p.opt[i]:
			n = t.cat(n, "=None")
		}
		if l = push(t, l, n); i == p.only-1 {
			l = push(t, l, "/")
		}
	}
	if p.star {
		l = push(t, l, "*args")
	}
	return t.cat("(", t.joinedBy(l, ", "), ")")
}

func codeAttrs() {
	c := codeT
	code := func(name string, f func(t *Thread, c *Code) Value) {
		c.attr(name, func(t *Thread, v Value) Value { return f(t, v.(*Code).ready()) })
	}
	num := func(name string, f func(c *Code) int) {
		code(name, func(_ *Thread, c *Code) Value { return int64(f(c)) })
	}
	names := func(t *Thread, l []string) Value {
		out := t.values(len(l))
		for i, s := range l {
			out[i] = s
		}
		return &Tuple{l: out}
	}
	code("co_name", func(_ *Thread, c *Code) Value { return c.name })
	code("co_qualname", func(_ *Thread, c *Code) Value { return c.qual })
	code("co_filename", func(_ *Thread, c *Code) Value { return c.src.name })
	num("co_firstlineno", func(c *Code) int { return c.first })
	num("co_argcount", func(c *Code) int { return c.argc })
	num("co_posonlyargcount", func(c *Code) int { return c.posOnly })
	num("co_kwonlyargcount", func(c *Code) int { return c.kwonly })
	num("co_nlocals", func(c *Code) int { return c.nlocals })
	num("co_stacksize", func(c *Code) int { return 8 })
	num("co_flags", func(c *Code) int {
		n := c.flags
		if !c.class && c.name != "<module>" {
			n |= 3
		}
		return n
	})
	code("co_varnames", func(t *Thread, c *Code) Value { return names(t, c.vars[:c.nlocals]) })
	code("co_cellvars", func(t *Thread, c *Code) Value { return names(t, c.vars[c.nlocals:len(c.vars)-c.nfree]) })
	code("co_freevars", func(t *Thread, c *Code) Value { return names(t, c.vars[len(c.vars)-c.nfree:]) })
	code("co_names", func(t *Thread, c *Code) Value { return names(t, c.names) })
	code("co_consts", func(t *Thread, c *Code) Value { return &Tuple{l: t.clone(c.consts)} })
	code("co_code", func(t *Thread, c *Code) Value {
		b := t.text()
		for _, i := range c.ins {
			b.put(byte(i.op))
			b.put(byte(i.arg))
		}
		return Bytes(b.String())
	})
	c.attr("co_exceptiontable", func(t *Thread, _ Value) Value { // what dis reads is the bytecode of CPython, which this is not
		t.unknown("the bytecode of a code object")
		t.raise(MemoryError, "")
		return nil
	})
	c.def("co_positions", "", func(_ *Thread, a []Value) Value {
		k := a[0].(*Code).ready()
		i := 0
		return newIter(genericIterT, k, func(t *Thread) (Value, bool) {
			if i >= len(k.ins) {
				return nil, false
			}
			p := k.poss[k.ins[i].pos]
			i++
			return t.pair(int64(p.line), int64(p.eline), int64(p.c0), int64(p.c1)), true
		})
	})
	c.def("co_lines", "", func(t *Thread, a []Value) Value {
		k := a[0].(*Code).ready()
		var l []Value
		for i := 0; i < len(k.ins); {
			from, line := i, k.poss[k.ins[i].pos].line
			for i < len(k.ins) && k.poss[k.ins[i].pos].line == line {
				i++
			}
			l = t.push(l, t.pair(int64(2*from), int64(2*i), int64(line)))
		}
		return sliceIter(tupleIterT, l)
	})
	c.defRaw("replace", func(t *Thread, a []Value, kw *Kw) Value {
		k := a[0].(*Code).ready()
		n := *k
		for i := range kw.len() {
			switch kw.k[i] {
			case "co_name":
				n.name = t.str(kw.v[i])
			case "co_qualname":
				n.qual = t.str(kw.v[i])
			case "co_firstlineno":
				n.first = int(t.index(kw.v[i]))
			case "co_flags":
				n.flags = int(t.index(kw.v[i]))
			case "co_filename":
				n.src = &source{name: t.str(kw.v[i]), text: k.src.text, lib: k.src.lib, shown: k.src.shown}
			default:
				t.unknown(t.cat("code.replace(", kw.k[i], ")"))
			}
		}
		return &n
	})

	f := frameT
	frame := func(name string, get func(t *Thread, f *Frame) Value) *getset {
		return f.attr(name, func(t *Thread, v Value) Value { return get(t, v.(*Frame)) })
	}
	frame("f_code", func(_ *Thread, f *Frame) Value { return f.code })
	frame("f_globals", func(_ *Thread, f *Frame) Value { return f.globals })
	frame("f_builtins", func(t *Thread, _ *Frame) Value { return t.in.builtins.d })
	frame("f_locals", func(t *Thread, f *Frame) Value { return t.localsOf(f) })
	frame("f_lineno", func(_ *Thread, f *Frame) Value { return int64(f.place().line) })
	frame("f_lasti", func(_ *Thread, f *Frame) Value { return int64(2 * f.pc) })
	frame("f_back", func(_ *Thread, f *Frame) Value {
		for b := f.back; b != nil; b = b.back {
			if !b.code.hidden {
				return b
			}
		}
		return None
	})
	for _, s := range []string{"f_trace", "f_trace_lines", "f_trace_opcodes"} {
		f.attr(s, func(*Thread, Value) Value { return None }).set = func(*Thread, Value, Value) {}
	}
	f.def("clear", "", func(*Thread, []Value) Value { return None })

	tb := tbT
	tb.make = func(t *Thread, a []Value, _ *Kw) Value {
		if len(a) != 5 {
			t.raise(TypeError, "traceback() missing required arguments")
		}
		x := &Traceback{}
		x.next, _ = a[1].(*Traceback)
		x.frame, _ = a[2].(*Frame)
		x.pc, x.pos.line = int(t.index(a[3])/2), int32(t.index(a[4]))
		return x
	}
	tb.attr("tb_next", func(_ *Thread, v Value) Value {
		if n := v.(*Traceback).next; n != nil {
			return n
		}
		return None
	}).set = func(_ *Thread, v, x Value) { v.(*Traceback).next, _ = x.(*Traceback) }
	tb.attr("tb_frame", func(_ *Thread, v Value) Value { return v.(*Traceback).frame })
	tb.attr("tb_lineno", func(_ *Thread, v Value) Value { return int64(v.(*Traceback).pos.line) })
	tb.attr("tb_lasti", func(_ *Thread, v Value) Value { return int64(2 * v.(*Traceback).pc) })
}

// localsOf is the dictionary that locals() gives.
func (t *Thread) localsOf(f *Frame) Value {
	if f.space != nil {
		return f.space
	}
	if f.names != nil {
		return f.names
	}
	if f.extra == nil {
		f.extra = NewDict()
	}
	for i, n := range f.code.vars {
		if strings.HasPrefix(n, ".") {
			continue
		}
		v := f.locals[i]
		if c, ok := v.(*cell); ok && i >= f.code.nlocals || ok && f.code.cellParams {
			v = c.v
		}
		if v == nil {
			f.extra.DelStr(t, n)
		} else {
			f.extra.SetStr(n, v)
		}
	}
	return f.extra
}

// state is what an object holds, for copy and pickle.
func (t *Thread) state(v Value) Value {
	o, ok := v.(*Object)
	if !ok {
		return None
	}
	d := None
	if o.dict != nil && o.dict.live > 0 {
		d = o.dict
	}
	if o.slots != nil && o.slots.live > 0 {
		return NewTuple(d, t.copyOf(o.slots))
	}
	return d
}

func (t *Thread) reduce(v Value, proto int64) Value {
	reg := t.module("copyreg")
	if proto < 2 {
		return t.method(reg, "_reduce_ex", v, proto)
	}
	c := t.typeOf(v)
	if c.builtin && c.make == nil || c == moduleT || c == funcT || c == frameT || c == codeT {
		t.raise(TypeError, "cannot pickle %s object", t.quote(c.name))
	}
	args := []Value{c}
	var kw *Dict
	of := func(name string) Value { return t.maybe(func() Value { return t.attr(v, name) }) }
	if f := of("__getnewargs_ex__"); f != nil {
		l := t.tuple(t.call(f, nil, nil)).l
		args = t.push(args, t.tuple(l[0]).l...)
		kw, _ = l[1].(*Dict)
	} else if f := of("__getnewargs__"); f != nil {
		args = t.push(args, t.tuple(t.call(f, nil, nil)).l...)
	}
	how, all := t.getattr(reg, "__newobj__"), Value(&Tuple{l: args})
	if kw != nil && kw.live > 0 {
		how, all = t.getattr(reg, "__newobj_ex__"), NewTuple(c, &Tuple{l: args[1:]}, kw)
	}
	var state Value
	if f := of("__getstate__"); f != nil {
		state = t.call(f, nil, nil)
	} else {
		state = t.state(v)
	}
	out := []Value{how, all, state, None, None}
	if t.isA(v, listT) {
		out[3] = t.iter(v)
	}
	if t.isA(v, dictT) {
		out[4] = t.iter(t.method(v, "items"))
	}
	return &Tuple{l: out}
}

var basicSizes = map[*Type]int64{intT: 24, boolT: 24, floatT: 24, strT: 64, bytesT: 33, listT: 40, tupleT: 24, dictT: 48, setT: 200, objectT: 16, typeT: 928, complexT: 32, byteArrT: 56}

// gcHead is the part of sys.getsizeof that things the garbage collector looks after do not count in __sizeof__.
func gcHead(v Value) int64 {
	switch v.(type) {
	case *List, *Dict, *Tuple, *Set, *Object, *Function, *Module, *Type, *Method, *Gen, *Frame:
		return 16
	}
	return 0
}

// sizeOf is sys.getsizeof(v) on a 64 bit CPython 3.12.
func (t *Thread) sizeOf(v Value) int64 {
	switch x := v.(type) {
	case bool, int64:
		n := toBig(v).BitLen()
		return 24 + 4*int64(max(1, (n+29)/30))
	case noneT, notImplT, ellipsis:
		return 16
	case float64:
		return 24
	case complex128:
		return 32
	case string:
		top := rune(0)
		n := 0
		for r := range t.chars(x) {
			top = max(top, r)
			n++
		}
		switch {
		case top < 0x80:
			return 41 + int64(n)
		case top < 0x100:
			return 57 + int64(n)
		case top < 0x10000:
			return 58 + 2*int64(n)
		}
		return 60 + 4*int64(n)
	case Bytes:
		return 33 + int64(len(x))
	case *ByteArray:
		if len(x.b) == 0 {
			return 56
		}
		return 57 + int64(len(x.b))
	case *List:
		return 56 + 8*int64(len(x.l))
	case *Tuple:
		return 40 + 8*int64(len(x.l))
	case *Dict:
		if x.live == 0 {
			return 64
		}
		n := int64(8)
		for n*2/3 < int64(x.live) {
			n *= 2
		}
		ix := n
		if n > 256 {
			ix = 2 * n
		}
		if n > 65536 {
			ix = 4 * n
		}
		size := int64(24)
		for _, e := range x.ents {
			if _, ok := e.k.(string); !ok && e.n != nil {
				size = 24
				break
			}
			size = 16
		}
		return 64 + 16 + 24 - 8 + ix + n*2/3*size
	case *Set:
		n := int64(8)
		for int64(x.d.live)*5 >= n*3 {
			n *= 4
		}
		if n == 8 {
			return 216
		}
		return 216 + 16*n
	case *Function:
		return 160
	case *Type:
		return 1688
	case *Object:
		if x.val != nil {
			return t.sizeOf(x.val) + 16
		}
		return 56
	case *Builtin, *Method:
		return 72
	case *Module:
		return 72
	case Range, *Slice:
		return 48
	}
	switch rank(v) {
	case 1:
		return 24 + 4*int64((toBig(v).BitLen()+29)/30)
	}
	return 64
}

// ownNew gives every builtin type a __new__ of its own, which its subclasses call by name.
var ownNew = sync.OnceFunc(func() {
	defer sealed.Store(true)
	for _, c := range builtinTypes {
		if _, ok := c.dict.Str("__new__"); ok || c.make == nil {
			continue
		}
		c.dict.SetStr("__new__", &StaticMethod{fn: &Builtin{name: "__new__", raw: func(t *Thread, a []Value, kw *Kw) Value {
			k, ok := (Value)(nil), false
			if len(a) > 0 {
				k, ok = a[0], true
			}
			cls, is := k.(*Type)
			if !ok || !is {
				t.raise(TypeError, "%s.__new__(X): X is not a type object (%s)", c.name, t.typeName(orNone(k)))
			}
			if !cls.is(c) {
				t.raise(TypeError, "%s.__new__(%s): %s is not a subtype of %s", c.name, cls.name, cls.name, c.name)
			}
			return t.newOf(cls, a, kw)
		}}})
	}
})
