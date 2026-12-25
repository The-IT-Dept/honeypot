package py

import (
	"cmp"
	"math"
	"math/big"
	"slices"
	"strings"
)

// The iterators of Go's.
var (
	listIterT    = newType("list_iterator")
	listRevT     = newType("list_reverseiterator")
	tupleIterT   = newType("tuple_iterator")
	bytesIterT   = newType("bytes_iterator")
	seqIterT     = newType("iterator")
	strIterT     = newType("str_ascii_iterator")
	rangeIterT   = newType("range_iterator")
	setIterT     = newType("set_iterator")
	keyIterT     = newType("dict_keyiterator")
	valueIterT   = newType("dict_valueiterator")
	itemIterT    = newType("dict_itemiterator")
	keyRevT      = newType("dict_reversekeyiterator")
	reversedT    = newType("reversed")
	callIterT    = newType("callable_iterator")
	genericIterT = newType("iterator")
)

func init() {
	for _, c := range []*Type{listIterT, listRevT, tupleIterT, bytesIterT, seqIterT, strIterT, rangeIterT, setIterT, keyIterT, valueIterT, itemIterT, keyRevT, reversedT, callIterT, genericIterT, byteArrIterT, memIterT} {
		iterator(c)
	}
}

// iterator gives a type the methods of iterators.
func iterator(c *Type) {
	c.def("__iter__", "", func(_ *Thread, a []Value) Value { return a[0] })
	c.def("__next__", "", func(t *Thread, a []Value) Value {
		v, ok := a[0].(*Iter).next(t)
		if !ok {
			t.throw(newExc(StopIteration))
		}
		return v
	})
	c.def("__length_hint__", "", func(t *Thread, a []Value) Value {
		if f := a[0].(*Iter).left; f != nil {
			return int64(f(t))
		}
		return NotImplemented
	})
}

func newIter(typ *Type, at Value, next func(t *Thread) (Value, bool)) *Iter {
	return &Iter{typ: typ, at: at, next: next}
}

func listIter(x *List) *Iter { return listFrom(x, 0) }

func listFrom(x *List, i int) *Iter {
	return &Iter{dup: func(c *copier) *Iter { return listFrom(one(c, x), i) }, typ: listIterT, at: x, next: func(*Thread) (Value, bool) {
		if i < 0 || i >= len(x.l) {
			i = -1
			return nil, false
		}
		i++
		return x.l[i-1], true
	}, left: func(*Thread) int {
		if i < 0 {
			return 0
		}
		return max(0, len(x.l)-i)
	}}
}

func sliceIter(typ *Type, l []Value) *Iter {
	i := 0
	return &Iter{dup: func(c *copier) *Iter { return sliceIter(typ, c.vs(l[i:])) }, typ: typ, at: &Tuple{l: l}, next: func(*Thread) (Value, bool) {
		if i >= len(l) {
			return nil, false
		}
		i++
		return l[i-1], true
	}, left: func(*Thread) int { return len(l) - i }}
}

func (v *dictView) at(t *Thread, e *ent) Value {
	switch v.kind {
	case 'k':
		return e.k
	case 'v':
		return e.v
	}
	return t.pair(e.k, e.v)
}

func dictIter(v *dictView) *Iter { return dictFrom(v, 0, v.d.live, len(v.d.ents)) }

func dictFrom(v *dictView, i, n, first int) *Iter {
	d := v.d
	typ := map[byte]*Type{'k': keyIterT, 'v': valueIterT, 'i': itemIterT}[v.kind]
	return &Iter{dup: func(c *copier) *Iter { return dictFrom(one(c, v), i, n, first) }, typ: typ, at: d, next: func(t *Thread) (Value, bool) {
		if d.live != n {
			if n == -1 {
				return nil, false
			}
			n = -1
			t.raise(RuntimeError, "dictionary changed size during iteration")
		}
		if len(d.ents) < first && i > 0 { // it was packed since: what went before moved up
			i = 0
			first = len(d.ents)
			t.raise(RuntimeError, "dictionary keys changed during iteration")
		}
		for i < len(d.ents) {
			e := &d.ents[i]
			i++
			if e.n != nil {
				return v.at(t, e), true
			}
		}
		n = -1
		return nil, false
	}, left: func(*Thread) int { return max(0, n) }}
}

func (t *Thread) setIter(x *Set) *Iter { t.tidy(x); return setFrom(x, 0, x.d.live) }

func setFrom(x *Set, i, n int) *Iter {
	return &Iter{dup: func(c *copier) *Iter { return setFrom(one(c, x), i, n) }, typ: setIterT, at: x, next: func(t *Thread) (Value, bool) {
		if x.d.live != n {
			if n == -1 {
				return nil, false
			}
			n = -1
			t.raise(RuntimeError, "Set changed size during iteration")
		}
		for i < len(x.d.ents) {
			e := &x.d.ents[i]
			i++
			if e.n != nil {
				return e.k, true
			}
		}
		n = -1
		return nil, false
	}, left: func(*Thread) int { return max(0, n) }}
}

func strIter(s string) *Iter {
	return &Iter{dup: func(*copier) *Iter { return strIter(s) }, typ: strIterT, at: s, next: func(*Thread) (Value, bool) {
		if s == "" {
			return nil, false
		}
		n := 1
		if s[0] >= 0x80 {
			_, n = firstRune(s)
		}
		c := s[:n]
		s = s[n:]
		return c, true
	}, left: func(t *Thread) int { return t.long(s) }}
}

func (r Range) len() int { return sliceLen64(r.lo, r.hi, r.step) }

func sliceLen64(lo, hi, step int64) int {
	if step > 0 {
		if hi <= lo {
			return 0
		}
		return int(uint64(hi-lo-1)/uint64(step) + 1)
	}
	if lo <= hi {
		return 0
	}
	return int(uint64(lo-hi-1)/uint64(-step) + 1)
}

func rangeIter(r Range) *Iter {
	i, n := r.lo, r.len()
	return &Iter{dup: func(*copier) *Iter { return rangeIter(Range{lo: i, hi: r.hi, step: r.step}) }, typ: rangeIterT, next: func(*Thread) (Value, bool) {
		if n <= 0 {
			return nil, false
		}
		n--
		v := i
		i += r.step
		return v, true
	}, left: func(*Thread) int { return n }}
}

func (t *Thread) extend(x *List, v Value) {
	if t.special(v, "__iter__") == nil && t.special(v, "__getitem__") == nil {
		t.raise(TypeError, "'%s' object is not iterable", t.typeName(v))
	}
	t.root(x)
	switch v.(type) {
	case *List, *Tuple:
		x.l = t.put(x.l, t.list(v)...)
		return
	}
	t.each(v, func(y Value) bool { x.l = t.put(x.l, y); return true }) // what it has when an exception comes stays
}

// eachItem goes through a mapping.
func (t *Thread) eachItem(v Value, f func(k, x Value)) {
	switch x := base(v).(type) {
	case *Dict:
		if o, ok := v.(*Object); ok {
			if _, own := o.cls.find("keys").(*Function); own {
				break
			}
		}
		for i := 0; i < len(x.ents); i++ {
			if e := x.ents[i]; e.n != nil {
				f(e.k, e.v)
			}
		}
		return
	case *mapProxy:
		t.eachItem(x.d, f)
		return
	}
	t.each(t.method(v, "keys"), func(k Value) bool { f(k, t.item(v, k)); return true })
}

// update is d.update(v).
func (t *Thread) update(d *Dict, v Value) {
	t.root(d)
	if t.isMapping(v) {
		t.eachItem(v, func(k, x Value) { t.set(d, k, x) })
		return
	}
	i := 0
	t.each(v, func(p Value) bool {
		if t.special(p, "__iter__") == nil && t.special(p, "__getitem__") == nil {
			t.raise(TypeError, "cannot convert dictionary update sequence element #%d to a sequence", i)
		}
		l := t.list(p)
		if len(l) != 2 {
			t.raise(ValueError, "dictionary update sequence element #%d has length %d; 2 is required", i, len(l))
		}
		t.set(d, l[0], l[1])
		i++
		return true
	})
}

func (t *Thread) dictEq(a, b *Dict) bool {
	if a.live != b.live {
		return false
	}
	t.nest(" in comparison")
	defer func() { t.depth -= nested }()
	for i := range a.ents {
		if e := a.ents[i]; e.n != nil {
			t.step(1)
			if v, ok := t.get(b, e.k); !ok || !is(v, e.v) && !t.eq(e.v, v) {
				return false
			}
		}
	}
	return true
}

func (t *Thread) setOf(v Value) *Set {
	switch x := v.(type) {
	case *Set:
		return x
	case *Object:
		if s, ok := x.val.(*Set); ok {
			return s
		}
	}
	s := &Set{}
	t.root(s)
	t.each(v, func(y Value) bool { t.add(s, y); return true })
	return s
}

func (t *Thread) subset(a, b *Set) bool {
	if a.d.live > b.d.live {
		return false
	}
	for _, e := range a.d.ents {
		if e.n != nil {
			t.step(1)
			if !t.has(b, e.k) {
				return false
			}
		}
	}
	return true
}

func (t *Thread) setCompare(op int, a, b *Set) Value {
	switch op {
	case cmpEQ:
		return a.d.live == b.d.live && t.subset(a, b)
	case cmpNE:
		return a.d.live != b.d.live || !t.subset(a, b)
	case cmpLE:
		return t.subset(a, b)
	case cmpLT:
		return a.d.live < b.d.live && t.subset(a, b)
	case cmpGE:
		return t.subset(b, a)
	}
	return b.d.live < a.d.live && t.subset(b, a)
}

func isSetLike(v Value) bool {
	switch x := v.(type) {
	case *Set:
		return true
	case *dictView:
		return x.kind != 'v'
	}
	return false
}

func (t *Thread) setOp(op int, a, b Value) Value {
	if x, ok := a.(*Dict); ok && op == opOr {
		if y, ok := b.(*Dict); ok {
			d := t.copyOf(x)
			t.update(d, y)
			return d
		}
	}
	if x, ok := a.(*mapProxy); ok && op == opOr {
		return t.setOp(op, x.d, b)
	}
	if !isSetLike(a) {
		return NotImplemented
	}
	if _, view := a.(*dictView); !isSetLike(b) && !view {
		return NotImplemented
	}
	x, y := t.setOf(a), t.setOf(b)
	return t.setResult(op, x, y)
}

func (t *Thread) setResult(op int, x, y *Set) *Set {
	r := &Set{frozen: x.frozen}
	switch op {
	case opOr:
		r.d = *t.copyOf(&x.d)
		for _, e := range y.d.ents {
			if e.n != nil {
				t.add(r, e.k)
			}
		}
	case opAnd:
		if y.d.live < x.d.live {
			x, y = y, x
		}
		for _, e := range x.d.ents {
			if e.n != nil && t.has(y, e.k) {
				t.add(r, e.k)
			}
		}
	case opSub:
		for _, e := range x.d.ents {
			if e.n != nil && !t.has(y, e.k) {
				t.add(r, e.k)
			}
		}
	case opXor:
		for _, e := range x.d.ents {
			if e.n != nil && !t.has(y, e.k) {
				t.add(r, e.k)
			}
		}
		for _, e := range y.d.ents {
			if e.n != nil && !t.has(x, e.k) {
				t.add(r, e.k)
			}
		}
	}
	return r
}

// sort sorts in place, keeping equal ones in order. key may be nil.
func (t *Thread) sort(l []Value, key Value, reverse bool) {
	if key == nil || key == None {
		if len(l) > 1 {
			sortBy(t, l, reverse, func(v Value) Value { return v })
		}
		return
	}
	type pair struct{ k, v Value }
	p := some[pair](t, len(l))
	for i, v := range l {
		p[i] = pair{t.call(key, []Value{v}, nil), v}
	}
	sortBy(t, p, reverse, func(x pair) Value { return x.k })
	for i := range p {
		l[i] = p[i].v
	}
}

func sortBy[T any](t *Thread, l []T, reverse bool, key func(T) Value) {
	ints, strs := true, true
	for i := range l {
		_, a := key(l[i]).(int64)
		_, b := key(l[i]).(string)
		if ints, strs = ints && a, strs && b; !ints && !strs {
			break
		}
		if i&255 == 255 {
			t.step(8)
		}
	}
	if reverse {
		slices.Reverse(l)
	}
	switch {
	case ints:
		slices.SortStableFunc(l, func(a, b T) int { t.pace(); return cmp.Compare(key(a).(int64), key(b).(int64)) })
	case strs:
		slices.SortStableFunc(l, func(a, b T) int { t.pace(); return strings.Compare(key(a).(string), key(b).(string)) })
	default:
		var merge func(a, tmp []T)
		less := func(x, y T) bool {
			t.step(2)
			a, b := key(x), key(y)
			if f, ok := a.(float64); ok {
				if g, ok := b.(float64); ok {
					return f < g
				}
			}
			return t.truth(t.compare(cmpLT, a, b))
		}
		merge = func(a, tmp []T) {
			if len(a) < 2 {
				return
			}
			m := len(a) / 2
			merge(a[:m], tmp)
			merge(a[m:], tmp)
			if !less(a[m], a[m-1]) {
				return
			}
			tmp = tmp[:m]
			copy(tmp, a)
			i, j := 0, m
			for n := range a {
				switch {
				case i == m:
					return
				case j == len(a) || !less(a[j], tmp[i]):
					a[n] = tmp[i]
					i++
				default:
					a[n] = a[j]
					j++
				}
			}
		}
		merge(l, some[T](t, len(l)/2))
	}
	if reverse {
		slices.Reverse(l)
	}
}

func init() {
	l := listT
	l.make = func(*Thread, []Value, *Kw) Value { return &List{} }
	l.def("__init__", "iterable=, /", func(t *Thread, a []Value) Value {
		x := a[0].(*List)
		x.l = nil
		if a[1] != nil {
			x.l = t.list(a[1])
		}
		return None
	})
	self := func(a []Value) *List { return a[0].(*List) }
	l.def("append", "object, /", func(t *Thread, a []Value) Value {
		x := self(a)
		x.l = t.put(x.l, a[1])
		return None
	})
	l.def("extend", "iterable, /", func(t *Thread, a []Value) Value { t.extend(self(a), a[1]); return None })
	l.def("insert", "index, object, /", func(t *Thread, a []Value) Value {
		x := self(a)
		i, _ := t.span(a[1], nil, len(x.l))
		x.l = t.put(x.l, nil)
		i = min(i, len(x.l)-1)
		t.step((len(x.l) - i) / 256)
		copy(x.l[i+1:], x.l[i:])
		x.l[i] = a[2]
		return None
	})
	l.def("pop", "index=, /", func(t *Thread, a []Value) Value {
		x := self(a)
		i := int64(-1)
		if a[1] != nil {
			i = t.index(a[1])
		}
		if len(x.l) == 0 {
			t.raise(IndexError, "pop from empty list")
		}
		if i < 0 {
			i += int64(len(x.l))
		}
		if i < 0 || i >= int64(len(x.l)) {
			t.raise(IndexError, "pop index out of range")
		}
		v := x.l[i]
		if int(i) == len(x.l)-1 {
			x.l[i] = nil
			x.l = x.l[:i]
		} else {
			t.step(len(x.l) / 256)
			x.l = slices.Delete(x.l, int(i), int(i)+1)
		}
		return v
	})
	l.def("remove", "value, /", func(t *Thread, a []Value) Value {
		x := self(a)
		for i := 0; i < len(x.l); i++ {
			t.step(1)
			if is(x.l[i], a[1]) || t.eq(x.l[i], a[1]) {
				x.l = slices.Delete(x.l, i, i+1)
				return None
			}
		}
		t.raise(ValueError, "list.remove(x): x not in list")
		return nil
	})
	l.def("clear", "", func(_ *Thread, a []Value) Value { self(a).l = nil; return None })
	l.def("copy", "", func(t *Thread, a []Value) Value { return &List{l: t.list(a[0])} })
	l.def("reverse", "", func(_ *Thread, a []Value) Value { slices.Reverse(self(a).l); return None })
	l.def("sort", "*, key=, reverse=", func(t *Thread, a []Value) Value {
		x := self(a)
		v := t.clone(x.l)
		had := x.l
		x.l = nil
		if err := t.catch(func() { t.sort(v, a[1], a[2] != nil && t.truth(a[2])) }); err != nil {
			x.l = had
			panic(&pyErr{err})
		}
		if len(x.l) > 0 {
			x.l = v
			t.raise(ValueError, "list modified during sort")
		}
		x.l = v
		return None
	})
	l.def("__iter__", "", func(_ *Thread, a []Value) Value { return listIter(self(a)) })
	l.def("__reversed__", "", func(_ *Thread, a []Value) Value {
		x := self(a)
		i := len(x.l)
		return &Iter{typ: listRevT, at: x, next: func(*Thread) (Value, bool) {
			if i = min(i, len(x.l)); i <= 0 {
				return nil, false
			}
			i--
			return x.l[i], true
		}, left: func(*Thread) int { return i }}
	})
	l.def("__iadd__", "value, /", func(t *Thread, a []Value) Value { t.extend(self(a), a[1]); return a[0] })
	l.def("__imul__", "value, /", func(t *Thread, a []Value) Value { return t.inplace(opMul, a[0], a[1]) })

	tupleT.make = func(t *Thread, a []Value, kw *Kw) Value {
		if kw.len() > 0 {
			t.raise(TypeError, "tuple() takes no keyword arguments")
		}
		if len(a) > 2 {
			t.raise(TypeError, "tuple expected at most 1 argument, got %d", len(a)-1)
		}
		if len(a) == 1 {
			return noArgs
		}
		if x, ok := base(a[1]).(*Tuple); ok {
			return x
		}
		return &Tuple{l: t.list(a[1])}
	}
	tupleT.def("__iter__", "", func(_ *Thread, a []Value) Value { return sliceIter(tupleIterT, a[0].(*Tuple).l) })
	tupleT.def("__getnewargs__", "", func(_ *Thread, a []Value) Value { return NewTuple(a[0]) })

	for _, c := range []*Type{listT, tupleT} {
		at := func(v Value) []Value {
			if x, ok := v.(*List); ok {
				return x.l
			}
			return v.(*Tuple).l
		}
		c.def("index", "value, start=, stop=, /", func(t *Thread, a []Value) Value {
			v := at(a[0])
			lo, hi := t.span(a[2], a[3], len(v))
			for i := lo; i < hi && i < len(v); i++ {
				t.step(1)
				if is(v[i], a[1]) || t.eq(v[i], a[1]) {
					return int64(i)
				}
			}
			if c == listT {
				t.raise(ValueError, "%s is not in list", t.repr(a[1]))
			}
			t.raise(ValueError, "tuple.index(x): x not in tuple")
			return nil
		})
		c.def("count", "value, /", func(t *Thread, a []Value) Value {
			n := int64(0)
			for _, v := range at(a[0]) {
				t.step(1)
				if is(v, a[1]) || t.eq(v, a[1]) {
					n++
				}
			}
			return n
		})
		arithmetic(c, opAdd, opMul)
		c.def("__rmul__", "value, /", func(t *Thread, a []Value) Value { return t.native(opMul, a[0], base(a[1])) })
	}
	for _, c := range []*Type{strT, listT, tupleT, dictT, setT, frozenT, bytesT, byteArrT, rangeT, keysT, valuesT, itemsT, proxyT} {
		c.def("__len__", "", func(t *Thread, a []Value) Value {
			if p, ok := a[0].(*mapProxy); ok {
				return int64(p.d.live)
			}
			return int64(t.length(a[0]))
		})
		if c != valuesT {
			c.def("__contains__", "key, /", func(t *Thread, a []Value) Value { return t.contains(a[0], a[1]) })
		}
	}
	for _, c := range []*Type{strT, listT, tupleT, bytesT, byteArrT, rangeT, proxyT} {
		c.def("__getitem__", "key, /", func(t *Thread, a []Value) Value { return t.item(a[0], a[1]) })
	}
	for _, c := range []*Type{listT, dictT, byteArrT} {
		c.def("__setitem__", "key, value, /", func(t *Thread, a []Value) Value { t.setItem(a[0], a[1], a[2]); return None })
		c.def("__delitem__", "key, /", func(t *Thread, a []Value) Value { t.delItem(a[0], a[1]); return None })
	}
	for _, c := range []*Type{strT, bytesT, rangeT, keysT, valuesT, itemsT, setT, frozenT, dictT} {
		c.def("__iter__", "", func(t *Thread, a []Value) Value { return t.iter(a[0]) })
	}
	for _, c := range []*Type{listT, dictT, setT, byteArrT} {
		c.dict.SetStr("__hash__", None)
	}

	d := dictT
	d.make = func(*Thread, []Value, *Kw) Value { return NewDict() }
	d.defRaw("__init__", func(t *Thread, a []Value, kw *Kw) Value {
		if len(a) > 2 {
			t.raise(TypeError, "dict expected at most 1 argument, got %d", len(a)-1)
		}
		t.dictUpdate(a[0].(*Dict), a[1:], kw)
		return None
	})
	dict := func(a []Value) *Dict { return a[0].(*Dict) }
	d.def("__getitem__", "key, /", func(t *Thread, a []Value) Value {
		if v, ok := t.get(base(a[0]).(*Dict), a[1]); ok {
			return v
		}
		if o, ok := a[0].(*Object); ok {
			if f := o.cls.find("__missing__"); f != nil {
				return t.callSpecial(f, o, a[1])
			}
		}
		t.throw(newExc(KeyError, a[1]))
		return nil
	}).whole = true
	d.def("get", "key, default=, /", func(t *Thread, a []Value) Value {
		if v, ok := t.get(dict(a), a[1]); ok {
			return v
		}
		return orNone(a[2])
	})
	d.def("setdefault", "key, default=, /", func(t *Thread, a []Value) Value {
		if v, ok := t.get(dict(a), a[1]); ok {
			return v
		}
		t.set(dict(a), a[1], orNone(a[2]))
		return orNone(a[2])
	})
	d.def("pop", "key, default=, /", func(t *Thread, a []Value) Value {
		if v, ok := t.del(dict(a), a[1]); ok {
			return v
		}
		if a[2] == nil {
			t.throw(newExc(KeyError, a[1]))
		}
		return a[2]
	})
	d.def("popitem", "", func(t *Thread, a []Value) Value {
		x := dict(a)
		if x.live == 0 {
			t.raise(KeyError, "popitem(): dictionary is empty")
		}
		i := len(x.ents) - 1
		for x.ents[i].n == nil {
			i--
		}
		e := x.ents[i]
		x.delAt(t, i)
		return NewTuple(e.k, e.v)
	})
	d.defRaw("update", func(t *Thread, a []Value, kw *Kw) Value {
		if len(a) > 2 {
			t.raise(TypeError, "update expected at most 1 argument, got %d", len(a)-1)
		}
		t.dictUpdate(dict(a), a[1:], kw)
		return None
	})
	d.def("clear", "", func(_ *Thread, a []Value) Value { dict(a).clear(); return None })
	d.def("copy", "", func(t *Thread, a []Value) Value { return t.copyOf(dict(a)) })
	d.def("keys", "", func(_ *Thread, a []Value) Value { return &dictView{d: dict(a), kind: 'k'} })
	d.def("values", "", func(_ *Thread, a []Value) Value { return &dictView{d: dict(a), kind: 'v'} })
	d.def("items", "", func(_ *Thread, a []Value) Value { return &dictView{d: dict(a), kind: 'i'} })
	d.class("fromkeys", "iterable, value=, /", func(t *Thread, a []Value) Value {
		v := orNone(a[2])
		if a[0] == Value(dictT) {
			x := NewDict()
			t.each(a[1], func(k Value) bool { t.set(x, k, v); return true })
			return x
		}
		x := t.call1(a[0])
		t.each(a[1], func(k Value) bool { t.setItem(x, k, v); return true })
		return x
	})
	d.def("__or__", "value, /", func(t *Thread, a []Value) Value { return t.setOp(opOr, a[0], base(a[1])) })
	d.def("__ror__", "value, /", func(t *Thread, a []Value) Value {
		if x, ok := base(a[1]).(*Dict); ok {
			return t.setOp(opOr, x, a[0])
		}
		return NotImplemented
	})
	d.def("__ior__", "value, /", func(t *Thread, a []Value) Value { t.update(base(a[0]).(*Dict), a[1]); return a[0] }).whole = true
	back := func(v *dictView) Value {
		i := len(v.d.ents)
		return newIter(keyRevT, v.d, func(t *Thread) (Value, bool) {
			for i = min(i, len(v.d.ents)); i > 0; {
				i--
				if e := &v.d.ents[i]; e.n != nil {
					return v.at(t, e), true
				}
			}
			return nil, false
		})
	}
	d.def("__reversed__", "", func(_ *Thread, a []Value) Value { return back(&dictView{d: dict(a), kind: 'k'}) })
	for _, c := range []*Type{keysT, valuesT, itemsT} {
		c.def("__reversed__", "", func(_ *Thread, a []Value) Value { return back(a[0].(*dictView)) })
		c.attr("mapping", func(_ *Thread, v Value) Value { return &mapProxy{d: v.(*dictView).d} })
		if c != valuesT {
			for _, op := range []int{opOr, opAnd, opSub, opXor} {
				c.def(dunder[op][0], "value, /", func(t *Thread, a []Value) Value { return t.setOp(op, a[0], base(a[1])) })
			}
			c.def("isdisjoint", "other, /", func(t *Thread, a []Value) Value {
				return t.setResult(opAnd, t.setOf(a[0]), t.setOf(a[1])).d.live == 0
			})
		}
	}

	p := proxyT
	p.def("__str__", "", func(t *Thread, a []Value) Value { return t.str(a[0].(*mapProxy).d) })
	p.make = func(t *Thread, a []Value, _ *Kw) Value {
		if len(a) != 2 {
			t.raise(TypeError, "mappingproxy() missing required argument 'mapping' (pos 1)")
		}
		x, ok := base(a[1]).(*Dict)
		if !ok {
			t.raise(TypeError, "mappingproxy() argument must be a mapping, not %s", t.typeName(a[1]))
		}
		return &mapProxy{d: x}
	}
	p.def("__iter__", "", func(_ *Thread, a []Value) Value { return dictIter(&dictView{d: a[0].(*mapProxy).d, kind: 'k'}) })
	for _, s := range []string{"get", "keys", "values", "items", "copy", "__reversed__"} {
		p.defRaw(s, func(t *Thread, a []Value, kw *Kw) Value {
			return t.call(dictT.find(s), t.push([]Value{a[0].(*mapProxy).d}, a[1:]...), kw)
		})
	}

	for _, c := range []*Type{setT, frozenT} {
		frozen := c == frozenT
		set := func(a []Value) *Set { return a[0].(*Set) }
		c.def("copy", "", func(t *Thread, a []Value) Value {
			return &Set{d: *t.copyOf(&set(a).d), frozen: frozen}
		})
		many := func(name string, op int) {
			c.defRaw(name, func(t *Thread, a []Value, _ *Kw) Value {
				x := set(a)
				if len(a) == 1 {
					return &Set{d: *t.copyOf(&x.d), frozen: frozen}
				}
				for _, y := range a[1:] {
					x = t.setResult(op, x, t.setOf(y))
				}
				x.frozen = frozen
				return x
			})
		}
		many("union", opOr)
		many("intersection", opAnd)
		many("difference", opSub)
		c.def("symmetric_difference", "other, /", func(t *Thread, a []Value) Value { return t.setResult(opXor, set(a), t.setOf(a[1])) })
		c.def("issubset", "other, /", func(t *Thread, a []Value) Value { return t.subset(set(a), t.setOf(a[1])) })
		c.def("issuperset", "other, /", func(t *Thread, a []Value) Value { return t.subset(t.setOf(a[1]), set(a)) })
		c.def("isdisjoint", "other, /", func(t *Thread, a []Value) Value {
			return t.setResult(opAnd, set(a), t.setOf(a[1])).d.live == 0
		})
		for _, op := range []int{opOr, opAnd, opSub, opXor} {
			c.def(dunder[op][0], "value, /", func(t *Thread, a []Value) Value { return t.setOp(op, a[0], base(a[1])) })
			c.def(dunder[op][1], "value, /", func(t *Thread, a []Value) Value { return t.setOp(op, base(a[1]), a[0]) })
		}
		c.def("__reduce__", "", func(t *Thread, a []Value) Value {
			return NewTuple(t.typeOf(a[0]), NewTuple(&List{l: t.list(base(a[0]))}), None)
		}).whole = true
	}
	frozenT.make = func(t *Thread, a []Value, _ *Kw) Value {
		if len(a) == 1 {
			return &Set{frozen: true}
		}
		if s, ok := a[1].(*Set); ok && s.frozen {
			return s
		}
		s := &Set{frozen: true}
		t.each(a[1], func(v Value) bool { t.add(s, v); return true })
		return s
	}
	s := setT
	s.make = func(*Thread, []Value, *Kw) Value { return &Set{} }
	s.def("__init__", "iterable=, /", func(t *Thread, a []Value) Value {
		x := a[0].(*Set)
		x.d.clear()
		if a[1] != nil {
			t.each(a[1], func(v Value) bool { t.add(x, v); return true })
		}
		return None
	})
	s.def("add", "object, /", func(t *Thread, a []Value) Value { t.add(a[0].(*Set), a[1]); return None })
	s.def("discard", "object, /", func(t *Thread, a []Value) Value { t.del(&a[0].(*Set).d, t.freeze(a[1])); return None })
	s.def("remove", "object, /", func(t *Thread, a []Value) Value {
		if _, ok := t.del(&a[0].(*Set).d, t.freeze(a[1])); !ok {
			t.throw(newExc(KeyError, a[1]))
		}
		return None
	})
	s.def("pop", "", func(t *Thread, a []Value) Value {
		x := a[0].(*Set)
		t.tidy(x)
		for i := range x.d.ents {
			if x.d.ents[i].n != nil {
				v := x.d.ents[i].k
				if x.d.delAt(t, i); i > 64 && x.d.live > 0 {
					t.tighten(&x.d)
				}
				return v
			}
		}
		t.raise(KeyError, "pop from an empty set")
		return nil
	})
	s.def("clear", "", func(_ *Thread, a []Value) Value { a[0].(*Set).d.clear(); return None })
	into := func(name string, op int) {
		s.defRaw(name, func(t *Thread, a []Value, _ *Kw) Value {
			x := a[0].(*Set)
			for _, y := range a[1:] {
				if op == opOr {
					t.each(y, func(v Value) bool { t.add(x, v); return true })
				} else {
					x.d = t.setResult(op, x, t.setOf(y)).d
				}
			}
			return None
		})
	}
	into("update", opOr)
	into("intersection_update", opAnd)
	into("difference_update", opSub)
	into("symmetric_difference_update", opXor)
	for _, op := range []int{opOr, opAnd, opSub, opXor} {
		s.def(dunder[op][2], "value, /", func(t *Thread, a []Value) Value {
			y, ok := base(a[1]).(*Set)
			if !ok {
				return NotImplemented
			}
			x := base(a[0]).(*Set)
			x.d = t.setResult(op, x, y).d
			return a[0]
		}).whole = true
	}

	r := rangeT
	r.make = func(t *Thread, a []Value, kw *Kw) Value {
		if kw.len() > 0 {
			t.raise(TypeError, "range() takes no keyword arguments")
		}
		if len(a) == 1 {
			t.raise(TypeError, "range expected at least 1 argument, got 0")
		}
		if len(a) > 4 {
			t.raise(TypeError, "range expected at most 3 arguments, got %d", len(a)-1)
		}
		n := make([]int64, 0, 3)
		for _, v := range a[1:] {
			x := t.intOf(v)
			if x == nil {
				t.raise(TypeError, "'%s' object cannot be interpreted as an integer", t.typeName(v))
			}
			if b, ok := x.(*big.Int); ok { // nobody gets that far
				if x = int64(math.MaxInt64); b.Sign() < 0 {
					x = int64(math.MinInt64)
				}
			}
			n = push(t, n, x.(int64))
		}
		switch len(n) {
		case 1:
			return Range{0, n[0], 1}
		case 2:
			return Range{n[0], n[1], 1}
		}
		if n[2] == 0 {
			t.raise(ValueError, "range() arg 3 must not be zero")
		}
		return Range{n[0], n[1], n[2]}
	}
	for k, f := range map[string]func(r Range) int64{"start": func(r Range) int64 { return r.lo }, "stop": func(r Range) int64 { return r.hi }, "step": func(r Range) int64 { return r.step }} {
		r.attr(k, func(_ *Thread, v Value) Value { return f(v.(Range)) })
	}
	r.def("index", "value, /", func(t *Thread, a []Value) Value {
		x := a[0].(Range)
		if n, ok := base(a[1]).(int64); ok && t.contains(x, n) {
			return (n - x.lo) / x.step
		}
		t.raise(ValueError, "%s is not in range", t.repr(a[1]))
		return nil
	})
	r.def("count", "value, /", func(t *Thread, a []Value) Value {
		if t.contains(a[0], a[1]) {
			return int64(1)
		}
		return int64(0)
	})
	r.def("__reversed__", "", func(_ *Thread, a []Value) Value {
		x := a[0].(Range)
		n := int64(x.len())
		return rangeIter(Range{x.lo + (n-1)*x.step, x.lo - x.step, -x.step})
	})

	sliceT.make = func(t *Thread, a []Value, _ *Kw) Value {
		switch len(a) {
		case 2:
			return &Slice{lo: None, hi: a[1], step: None}
		case 3:
			return &Slice{lo: a[1], hi: a[2], step: None}
		case 4:
			return &Slice{lo: a[1], hi: a[2], step: a[3]}
		}
		if len(a) == 1 {
			t.raise(TypeError, "slice expected at least 1 argument, got 0")
		}
		t.raise(TypeError, "slice expected at most 3 arguments, got %d", len(a)-1)
		return nil
	}
	sliceT.attr("start", func(_ *Thread, v Value) Value { return v.(*Slice).lo })
	sliceT.attr("stop", func(_ *Thread, v Value) Value { return v.(*Slice).hi })
	sliceT.attr("step", func(_ *Thread, v Value) Value { return v.(*Slice).step })
	sliceT.def("indices", "length, /", func(t *Thread, a []Value) Value {
		n := t.index(a[1])
		if n < 0 {
			t.raise(ValueError, "length should not be negative")
		}
		s := a[0].(*Slice)
		lo, hi, step := t.bounds(s, int(n))
		if hi == lo && s.hi != None { // what was asked, not what it comes to
			if h := t.index(s.hi); step > 0 {
				if h < 0 {
					h += n
				}
				hi = int(max(0, min(h, n)))
			}
		}
		return NewTuple(int64(lo), int64(hi), int64(step))
	})
}

func (t *Thread) dictUpdate(d *Dict, a []Value, kw *Kw) {
	if len(a) > 0 {
		t.update(d, a[0])
	}
	for i := range kw.len() {
		t.charge(entSize)
		d.SetStr(kw.k[i], kw.v[i])
	}
}
