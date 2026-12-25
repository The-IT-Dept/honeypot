package py

import (
	"math/big"
	"math/bits"
	"strings"
)

func (t *Thread) hashStr(s string) int64 {
	h := uint64(14695981039346656037) ^ t.in.seed
	mix := func(s string) {
		for i := range len(s) {
			h = (h ^ uint64(s[i])) * 1099511628211
		}
	}
	if n := len(s); n > 1<<16 { // goes by its ends and by one byte in many
		for i := 0; i < n; i += n >> 14 {
			h = (h ^ uint64(s[i])) * 1099511628211
		}
		mix(s[n-1<<14:])
		h ^= uint64(n)
		s = s[:1<<14]
	}
	mix(s)
	t.step(len(s) / 64)
	h ^= h >> 32
	if s == "" {
		return 0
	}
	return int64(h)
}

func hashTuple(n int, at func(i int) int64) int64 {
	const p1, p2, p5 = 11400714785074694791, 14029467366897019727, 2870177450012600261
	acc := uint64(p5)
	for i := range n {
		acc += uint64(at(i)) * p2
		acc = bits.RotateLeft64(acc, 31) * p1
	}
	acc += uint64(n) ^ (p5 ^ 3527539)
	if acc == ^uint64(0) {
		return 1546275796
	}
	return int64(acc)
}

// hashOf is hash(v).
func (t *Thread) hashOf(v Value) int64 {
	switch x := v.(type) {
	case string:
		return t.hashStr(x)
	case int64, *big.Int:
		return hashInt(x)
	case bool:
		return t.index(x)
	case float64:
		return hashFloat(x)
	case complex128:
		return hashFloat(real(x)) + 1000003*hashFloat(imag(x))
	case Bytes:
		return t.hashStr(string(x))
	case noneT:
		return 0xfca86420
	case *Tuple:
		t.nest("")
		h := hashTuple(len(x.l), func(i int) int64 { t.step(0); return t.hashOf(x.l[i]) })
		t.depth -= nested
		return h
	case *Set:
		if !x.frozen {
			break
		}
		t.nest("")
		h := int64(1927868237) * int64(x.d.live+1)
		for _, e := range x.d.ents {
			if t.step(0); e.n != nil {
				k := uint64(t.hashOf(e.k))
				h ^= int64((k ^ 89869747 ^ k<<16) * 3644798167)
			}
		}
		t.depth -= nested
		return h*69069 + 907133923
	case Range:
		return hashInt(x.lo) ^ int64(x.len())*31 ^ x.step
	case *alias:
		t.nest("")
		h := t.hashOf(x.origin) ^ t.hashOf(x.args)
		t.depth -= nested
		return h
	case *union:
		t.nest("")
		h := int64(77)
		for _, y := range x.args.l {
			h ^= t.hashOf(y)
		}
		t.depth -= nested
		return h
	case *Method:
		t.nest("")
		h := t.hashOf(x.fn) ^ t.address(x.self)
		t.depth -= nested
		return h
	case *List, *Dict, *ByteArray, *Slice, *dictView:
	case *memView:
		if x.fixed {
			return t.hashStr(t.copied(x.b))
		}
		t.raise(ValueError, "cannot hash writable memoryview object")
	case *Object:
		f := x.cls.find("__hash__")
		if b, ok := f.(*Builtin); ok && b.typ == objectT && x.val == nil {
			return t.address(x) >> 4
		}
		if f == nil || f == None {
			break
		}
		h := base(t.callSpecial(f, x))
		if rank(h) != 1 {
			t.raise(TypeError, "__hash__ method should return an integer")
		}
		return hashInt(t.toInt(h))
	case *Type:
		if f, ok := t.typeOf(x).find("__hash__").(*Function); ok {
			return hashInt(t.call(f, []Value{x}, nil))
		}
		return t.address(v) >> 4
	case interface{ hash(t *Thread) int64 }:
		return x.hash(t)
	default:
		if t.typeOf(v).find("__hash__") != None {
			return t.address(v) >> 4
		}
	}
	t.raise(TypeError, "unhashable type: '%s'", t.typeName(v))
	return 0
}

// inside reports whether v's repr is being made already, and notes that it is until done is called.
func (t *Thread) inside(v any) (bool, func()) {
	for _, x := range t.reprs {
		if x == v {
			return true, nil
		}
	}
	t.reprs = append(t.reprs, v)
	n := len(t.reprs) - 1
	return false, func() { t.reprs = t.reprs[:n] }
}

func (t *Thread) reprList(open string, l []Value, end string) string {
	b := t.text()
	b.add(open)
	for i, v := range l {
		if i > 0 {
			b.add(", ")
		}
		b.add(t.repr(v))
		t.step(1)
	}
	b.add(end)
	return b.String()
}

func (t *Thread) at0x(v Value) string { return t.sprintf("0x%x", t.address(v)) }

// repr is repr(v).
func (t *Thread) repr(v Value) string {
	switch x := v.(type) {
	case string:
		return t.quote(x)
	case int64:
		return formatInt(x)
	case *big.Int:
		return t.bigText(x)
	case float64:
		return floatRepr(x)
	case bool:
		if x {
			return "True"
		}
		return "False"
	case noneT:
		return "None"
	case notImplT:
		return "NotImplemented"
	case ellipsis:
		return "Ellipsis"
	case complex128:
		return complexRepr(x)
	case Bytes:
		return t.byteRepr(string(x))
	}
	t.nest(" while getting the repr of an object")
	s := t.reprDeep(v)
	t.depth -= nested
	return s
}

// reprDeep is repr of what may have more of its kind inside.
func (t *Thread) reprDeep(v Value) string {
	switch x := v.(type) {
	case *ByteArray:
		return t.cat("bytearray(", t.byteRepr(t.copied(x.b)), ")")
	case *List:
		in, done := t.inside(x)
		if in {
			return "[...]"
		}
		s := t.reprList("[", x.l, "]")
		done()
		return s
	case *Tuple:
		if len(x.l) == 1 {
			return t.cat("(", t.repr(x.l[0]), ",)")
		}
		in, done := t.inside(x)
		if in {
			return "(...)"
		}
		s := t.reprList("(", x.l, ")")
		done()
		return s
	case *Dict:
		in, done := t.inside(x)
		if in {
			return "{...}"
		}
		b := t.text()
		b.put('{')
		n := 0
		for i := 0; i < len(x.ents); i++ {
			e := x.ents[i]
			if e.n == nil {
				continue
			}
			if n++; n > 1 {
				b.add(", ")
			}
			t.step(1)
			b.add(t.repr(e.k))
			b.add(": ")
			b.add(t.repr(e.v))
		}
		b.put('}')
		done()
		return b.String()
	case *Set:
		return t.setRepr(x, map[bool]string{true: "frozenset", false: "set"}[x.frozen], !x.frozen)
	case *mapProxy:
		return t.cat("mappingproxy(", t.repr(x.d), ")")
	case *dictView:
		l := t.values(x.d.live)[:0]
		for i := range x.d.ents {
			if x.d.ents[i].n != nil {
				t.step(0)
				l = t.push(l, x.at(t, &x.d.ents[i]))
			}
		}
		return t.reprList(t.cat(t.typeName(x), "(["), l, "])")
	case Range:
		if x.step == 1 {
			return t.sprintf("range(%d, %d)", x.lo, x.hi)
		}
		return t.sprintf("range(%d, %d, %d)", x.lo, x.hi, x.step)
	case *Slice:
		return t.cat("slice", t.reprList("(", []Value{x.lo, x.hi, x.step}, ")"))
	case *Function:
		return t.cat("<function ", x.qual, " at ", t.at0x(x), ">")
	case *Builtin:
		if x.typ == nil {
			return t.cat("<built-in function ", x.name, ">")
		}
		if t.typeOf(x) == wrapDescT {
			return t.cat("<slot wrapper '", x.name, "' of '", x.typ.full(), "' objects>")
		}
		return t.cat("<method '", x.name, "' of '", x.typ.full(), "' objects>")
	case *getset:
		if x.slot {
			return t.cat("<member '", x.name, "' of '", x.typ.full(), "' objects>")
		}
		return t.cat("<attribute '", x.name, "' of '", x.typ.full(), "' objects>")
	case *Method:
		if b, ok := x.fn.(*Builtin); ok {
			if c, ok := x.self.(*Type); ok {
				return t.cat("<built-in method ", b.name, " of type object at ", t.at0x(c), ">")
			}
			if strings.HasPrefix(b.name, "__") {
				return t.cat("<method-wrapper '", b.name, "' of ", t.typeName(x.self), " object at ", t.at0x(x.self), ">")
			}
			return t.cat("<built-in method ", b.name, " of ", t.typeName(x.self), " object at ", t.at0x(x.self), ">")
		}
		name := t.attr(x.fn, "__qualname__")
		if name == nil {
			name = "?"
		}
		return t.cat("<bound method ", t.str(name), " of ", t.repr(x.self), ">")
	case *Module:
		return t.moduleRepr(x)
	case *Type:
		if m := x.meta; m != nil && m != typeT {
			if f, ok := m.find("__repr__").(*Function); ok {
				return t.reprOf(f, x)
			}
		}
		return t.cat("<class '", x.full(), "'>")
	case *Property, *super, *StaticMethod, *ClassMethod, *cell, *Traceback:
		if s, ok := x.(*StaticMethod); ok {
			return t.cat("<staticmethod(", t.repr(s.fn), ")>")
		}
		if s, ok := x.(*ClassMethod); ok {
			return t.cat("<classmethod(", t.repr(s.fn), ")>")
		}
		if s, ok := x.(*super); ok {
			if s.obj == nil {
				return t.cat("<super: <class '", s.cls.name, "'>, NULL>")
			}
			return t.cat("<super: <class '", s.cls.name, "'>, <", s.objType.name, " object>>")
		}
		if c, ok := x.(*cell); ok {
			if c.v == nil {
				return t.cat("<cell at ", t.at0x(c), ": empty>")
			}
			return t.cat("<cell at ", t.at0x(c), ": ", t.typeName(c.v), " object at ", t.at0x(c.v), ">")
		}
		return t.cat("<", t.typeOf(x).full(), " object at ", t.at0x(x), ">")
	case *Code:
		return t.sprintf("<code object %s at %s, file \"%s\", line %d>", x.name, t.at0x(x), x.src.name, x.first)
	case *Frame:
		return t.sprintf("<frame at %s, file %s, line %d, code %s>", t.at0x(x), t.quote(x.code.src.name), x.place().line, x.code.name)
	case *Gen:
		what := map[*Type]string{genT: "generator", coroT: "coroutine", asyncGenT: "async_generator"}[x.typ]
		return t.cat("<", what, " object ", x.qual, " at ", t.at0x(x), ">")
	case *memView:
		return t.cat("<memory at ", t.at0x(x), ">")
	case *alias:
		return t.aliasRepr(x)
	case *union:
		var l []string
		for _, y := range x.args.l {
			l = push(t, l, t.typeRepr(y))
		}
		return t.joinedBy(l, " | ")
	case *Exc:
		return t.cat(x.cls.name, t.repr(x.args))
	}
	if f := t.special(v, "__repr__"); f != nil {
		return t.reprOf(f, v)
	}
	return t.cat("<", t.typeOf(v).full(), " object at ", t.at0x(v), ">")
}

func (t *Thread) setRepr(x *Set, name string, plain bool) string {
	if x.d.live == 0 {
		return t.cat(name, "()")
	}
	in, done := t.inside(x)
	if in {
		return t.cat(name, "(...)")
	}
	defer done()
	if plain {
		return t.reprList("{", t.members(x), "}")
	}
	return t.reprList(t.cat(name, "({"), t.members(x), "})")
}

func (t *Thread) reprOf(f, v Value) string {
	t.nest(" while getting the repr of an object")
	r := t.callSpecial(f, v)
	t.depth -= nested
	s, ok := base(r).(string)
	if !ok {
		t.raise(TypeError, "__repr__ returned non-string (type %s)", t.typeName(r))
	}
	return s
}

func (t *Thread) moduleRepr(m *Module) string {
	name, _ := m.d.Str("__name__")
	n, ok := name.(string)
	if !ok {
		n = "?"
	}
	if file, ok := m.d.Str("__file__"); ok && file != None {
		return t.cat("<module ", t.quote(n), " from ", t.repr(file), ">")
	}
	if s, ok := m.d.Str("__spec__"); ok && s != None {
		if o := t.attr(s, "origin"); o == "built-in" {
			return t.cat("<module ", t.quote(n), " (built-in)>")
		} else if o == "frozen" {
			return t.cat("<module ", t.quote(n), " (frozen)>")
		}
		if p := t.attr(s, "submodule_search_locations"); p != nil && p != None {
			return t.cat("<module ", t.quote(n), " (namespace)>")
		}
	}
	return t.cat("<module ", t.quote(n), ">")
}

// typeRepr is how a type is written inside list[int] and int | None.
func (t *Thread) typeRepr(v Value) string {
	switch x := v.(type) {
	case *Type:
		if x == noneTT {
			return "None"
		}
		return x.full()
	case ellipsis:
		return "..."
	case *List:
		var l []string
		t.nest("")
		for _, y := range x.l {
			l = push(t, l, t.typeRepr(y))
			t.step(0)
		}
		t.depth -= nested
		return t.cat("[", t.joinedBy(l, ", "), "]")
	}
	return t.repr(v)
}

func (t *Thread) aliasRepr(x *alias) string {
	var l []string
	for _, y := range x.args.l {
		l = push(t, l, t.typeRepr(y))
	}
	if len(l) == 0 {
		l = []string{"()"}
	}
	s := t.cat(t.typeRepr(x.origin), "[", t.joinedBy(l, ", "), "]")
	if x.star {
		s = t.cat("*", s)
	}
	return s
}

// str is str(v).
func (t *Thread) str(v Value) string {
	switch x := v.(type) {
	case string:
		return x
	case int64:
		return formatInt(x)
	case *List, *Dict, *Tuple, float64, noneT, bool, *big.Int, Bytes, *Set:
		return t.repr(v)
	case *Exc:
		return t.excText(x)
	}
	return base(t.strValue(v)).(string)
}

// strValue is str(v), which may be of a class below str.
func (t *Thread) strValue(v Value) Value {
	o, ok := v.(*Object)
	if !ok {
		if c, ok := v.(*Type); ok && c.meta != nil && c.meta != typeT {
			if f, ok := c.meta.find("__str__").(*Function); ok {
				return t.callSpecial(f, v)
			}
			return t.repr(v)
		}
		if s, ok := v.(string); ok {
			return s
		}
		if f, ok := t.typeOf(v).find("__str__").(*Builtin); ok && f.typ != objectT {
			return t.callSpecial(f, v)
		}
		return t.repr(v)
	}
	f := o.cls.find("__str__")
	if b, ok := f.(*Builtin); ok && b.typ == objectT {
		if s, ok := o.val.(string); ok {
			if g, ok := o.cls.find("__repr__").(*Function); !ok || g == nil {
				return s
			}
		}
		return t.repr(v)
	}
	t.nest(" while getting the str of an object")
	r := t.callSpecial(f, v)
	t.depth -= nested
	if _, ok := base(r).(string); !ok {
		t.raise(TypeError, "__str__ returned non-string (type %s)", t.typeName(r))
	}
	return r
}

func init() {
	// What repr, hash and the comparisons do for each type, for those who call or inherit them.
	repr := func(t *Thread, a []Value) Value {
		if o, ok := a[0].(*Object); ok {
			switch x := o.val.(type) {
			case nil:
				return t.cat("<", o.cls.full(), " object at ", t.at0x(o), ">")
			case *Set:
				return t.setRepr(x, o.cls.name, false)
			case *ByteArray:
				return t.cat(o.cls.name, "(", t.byteRepr(t.copied(x.b)), ")")
			case *Exc:
				return t.repr(x)
			case *Module, *Type:
				return t.repr(x)
			}
			return t.repr(o.val)
		}
		return t.repr(a[0])
	}
	objectT.def("__repr__", "", func(t *Thread, a []Value) Value {
		if o, ok := a[0].(*Object); ok {
			return t.cat("<", o.cls.full(), " object at ", t.at0x(o), ">")
		}
		return t.cat("<", t.typeOf(a[0]).full(), " object at ", t.at0x(a[0]), ">")
	}).whole = true
	objectT.def("__str__", "", func(t *Thread, a []Value) Value { return t.repr(a[0]) }).whole = true
	objectT.def("__hash__", "", func(t *Thread, a []Value) Value { return t.address(a[0]) >> 4 }).whole = true
	compare := func(c *Type, op int) {
		c.def(cmpNames[op], "value, /", func(t *Thread, a []Value) Value {
			x, y := base(a[0]), base(a[1])
			if _, ok := x.(*Object); ok {
				return NotImplemented
			}
			if _, ok := y.(*Object); ok {
				return NotImplemented
			}
			return t.nativeCompare(op, x, y)
		}).whole = true
	}
	for _, c := range []*Type{intT, floatT, complexT, strT, bytesT, byteArrT, listT, tupleT, dictT, setT, frozenT, rangeT, sliceT, memViewT, noneTT, proxyT, keysT, itemsT, unionT, aliasT, methodT, builtinT} {
		if c != noneTT {
			c.def("__repr__", "", repr).whole = true
		}
		for op := range cmpNames {
			if op > cmpNE || op < cmpEQ {
				if c == complexT || c == dictT || c == rangeT || c == noneTT || c == proxyT || c == unionT || c == aliasT || c == methodT || c == builtinT {
					continue
				}
			}
			compare(c, op)
		}
		if v, _ := c.dict.Str("__hash__"); v == nil && c != keysT && c != itemsT && c != sliceT {
			c.def("__hash__", "", func(t *Thread, a []Value) Value { return t.hashOf(a[0]) })
		}
	}
	keysT.dict.SetStr("__hash__", None)
	itemsT.dict.SetStr("__hash__", None)
	strT.def("__str__", "", func(_ *Thread, a []Value) Value { return a[0] })
	objectT.def("__eq__", "value, /", func(_ *Thread, a []Value) Value {
		if is(a[0], a[1]) {
			return true
		}
		return NotImplemented
	}).whole = true
	objectT.def("__ne__", "value, /", func(t *Thread, a []Value) Value {
		if f := t.typeOf(a[0]).find("__eq__"); f != nil {
			r := t.callSpecial(f, a[0], a[1])
			if r == NotImplemented {
				return r
			}
			return !t.truth(r)
		}
		return NotImplemented
	}).whole = true
	for _, op := range []int{cmpLT, cmpLE, cmpGT, cmpGE} {
		objectT.def(cmpNames[op], "value, /", func(*Thread, []Value) Value { return NotImplemented }).whole = true
	}
}
