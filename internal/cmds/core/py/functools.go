package py

import (
	"slices"
	"strings"
)

// This file has the modules _functools, _collections and _operator.

// partial is functools.partial.
type partial struct {
	fn   Value
	args []Value
	kw   *Dict
	dict *Dict
}

// lruCache is what functools.lru_cache makes of a function.
type lruCache struct {
	fn           Value
	size         int // -1 for none
	typed        bool
	hits, misses int64
	info         Value
	d            *Dict // the results by their arguments, the oldest first
	dict         *Dict
}

var (
	partialT  = holding("functools.partial")
	lruT      = newType("functools._lru_cache_wrapper")
	keyWrapT  = newType("functools.KeyWrapper")
	dequeT    = holding("collections.deque")
	defaultT  = newType("collections.defaultdict", dictT)
	orderedT  = newType("collections.OrderedDict", dictT)
	dequeItT  = newType("_collections._deque_iterator")
	tupleGetT = newType("_collections._tuplegetter")
)

func (*partial) pyType() *Type  { return partialT }
func (*lruCache) pyType() *Type { return lruT }

func (p *partial) dictOf() *Dict  { return p.dict }
func (c *lruCache) dictOf() *Dict { return c.dict }

func (p *partial) weight(w *weigher) int {
	w.add(p.fn)
	w.list(p.args)
	w.dict(p.kw)
	w.dict(p.dict)
	return 64
}

func (c *lruCache) weight(w *weigher) int {
	w.add(c.fn)
	w.add(c.info)
	w.dict(c.d)
	w.dict(c.dict)
	return 96
}

func (t *Thread) callPartial(p *partial, a []Value, kw *Kw) Value {
	all := t.values(len(p.args) + len(a))[:0]
	all = t.push(t.push(all, p.args...), a...)
	if p.kw.live > 0 {
		k := &Kw{}
		for i := range p.kw.ents {
			if e := &p.kw.ents[i]; e.n != nil {
				s, _ := e.k.(string)
				if kw.get(s) == nil {
					k.k, k.v = push(t, k.k, s), t.push(k.v, e.v)
				}
			}
		}
		if kw != nil {
			k.k, k.v = push(t, k.k, kw.k...), t.push(k.v, kw.v...)
		}
		kw = k
	}
	return t.call(p.fn, all, kw)
}

func (t *Thread) callCached(c *lruCache, a []Value, kw *Kw) Value {
	if c.size == 0 {
		c.misses++
		return t.call(c.fn, a, kw)
	}
	key := t.clone(a)
	for i := range kw.len() {
		if i == 0 {
			key = t.push(key, kwMark)
		}
		key = t.push(key, kw.k[i], kw.v[i])
	}
	if c.typed {
		for _, v := range a {
			key = t.push(key, t.typeOf(v))
		}
		for i := range kw.len() {
			key = t.push(key, t.typeOf(kw.v[i]))
		}
	} else if len(key) == 1 { // 1 and 1.0 are one, but not 1 and "1"
		switch key[0].(type) {
		case int64, string:
		default:
			key = t.push(key, kwMark)
		}
	}
	k := &Tuple{l: key}
	if v, ok := t.get(c.d, k); ok {
		c.hits++
		if c.size > 0 {
			t.del(c.d, k)
			t.set(c.d, k, v)
		}
		return v
	}
	c.misses++
	v := t.call(c.fn, a, kw)
	if c.size > 0 && c.d.live >= c.size {
		for i := range c.d.ents {
			if c.d.ents[i].n != nil {
				c.d.delAt(t, i)
				break
			}
		}
	}
	t.set(c.d, k, v)
	return v
}

var kwMark = &Object{cls: objectT}

type deque struct {
	l     []Value
	most  int // -1 for no limit
	stamp int
	size  int // places that it takes, also those before l
}

func (*deque) pyType() *Type { return dequeT }

func (d *deque) weight(w *weigher) int { w.list(d.l); return 64 + 16*(max(d.size, cap(d.l))-cap(d.l)) }

func (d *deque) push(t *Thread, v Value) {
	if d.most == 0 {
		return
	}
	d.stamp++
	if d.most > 0 && len(d.l) >= d.most {
		d.drop(t, 1)
	}
	if len(d.l) == cap(d.l) {
		d.l = t.put(d.l, v)
		d.size = cap(d.l)
		return
	}
	d.l = d.l[:len(d.l)+1]
	d.l[len(d.l)-1] = v
}

// drop takes n off the front.
func (d *deque) drop(t *Thread, n int) {
	clear(d.l[:n])
	if d.l = d.l[n:]; d.size > 64 && len(d.l) < d.size/4 {
		d.l = t.clone(d.l)
		d.size = len(d.l)
	}
}

// insert puts v at place i.
func (d *deque) insert(t *Thread, i int, v Value) {
	d.stamp++
	was := cap(d.l)
	d.l = t.put(d.l, nil)
	copy(d.l[i+1:], d.l[i:])
	d.l[i] = v
	if cap(d.l) != was {
		d.size = cap(d.l)
	}
	t.step(len(d.l) / 512)
}

func (d *deque) pushLeft(t *Thread, v Value) {
	if d.most == 0 {
		return
	}
	if d.most > 0 && len(d.l) >= d.most {
		d.l = d.l[:len(d.l)-1]
	}
	d.insert(t, 0, v)
}

func init() {
	c := partialT
	c.make = func(t *Thread, a []Value, kw *Kw) Value {
		if len(a) < 2 {
			t.raise(TypeError, "type 'partial' takes at least one argument")
		}
		if !t.callable(a[1]) {
			t.raise(TypeError, "the first argument must be callable")
		}
		p := &partial{fn: a[1], args: t.clone(a[2:]), kw: NewDict(), dict: NewDict()}
		if q, ok := a[1].(*partial); ok {
			p.fn, p.args, p.kw = q.fn, t.push(t.clone(q.args), a[2:]...), t.copyOf(q.kw)
		}
		for i := range kw.len() {
			p.kw.SetStr(kw.k[i], kw.v[i])
		}
		return p
	}
	c.defRaw("__call__", func(t *Thread, a []Value, kw *Kw) Value { return t.callPartial(a[0].(*partial), a[1:], kw) })
	c.attr("func", func(_ *Thread, v Value) Value { return v.(*partial).fn })
	c.attr("args", func(_ *Thread, v Value) Value { return &Tuple{l: v.(*partial).args} })
	c.attr("keywords", func(_ *Thread, v Value) Value { return v.(*partial).kw })
	c.attr("__dict__", func(_ *Thread, v Value) Value { return v.(*partial).dict })
	c.def("__repr__", "", func(t *Thread, a []Value) Value {
		p := a[0].(*partial)
		s := []string{t.repr(p.fn)}
		for _, v := range p.args {
			s = push(t, s, t.repr(v))
		}
		for i := range p.kw.ents {
			if e := &p.kw.ents[i]; e.n != nil {
				s = push(t, s, t.cat(t.str(e.k), "=", t.repr(e.v)))
			}
		}
		return t.cat("functools.partial(", t.joinedBy(s, ", "), ")")
	})
	c.def("__reduce__", "", func(_ *Thread, a []Value) Value {
		p := a[0].(*partial)
		return NewTuple(partialT, NewTuple(p.fn), NewTuple(p.fn, &Tuple{l: p.args}, p.kw, p.dict))
	})
	c.def("__setstate__", "state, /", func(t *Thread, a []Value) Value {
		l, p := t.list(a[1]), a[0].(*partial)
		p.fn, p.args = l[0], t.list(l[1])
		p.kw, _ = l[2].(*Dict)
		return None
	})

	c = lruT
	c.make = func(t *Thread, a []Value, _ *Kw) Value {
		w := &lruCache{fn: a[1], size: -1, typed: t.truth(a[3]), info: a[4], d: NewDict(), dict: NewDict()}
		if a[2] != None {
			w.size = max(0, int(t.index(a[2])))
		}
		return w
	}
	c.defRaw("__call__", func(t *Thread, a []Value, kw *Kw) Value { return t.callCached(a[0].(*lruCache), a[1:], kw) })
	c.def("cache_info", "", func(t *Thread, a []Value) Value {
		w := a[0].(*lruCache)
		size := None
		if w.size >= 0 {
			size = int64(w.size)
		}
		return t.call1(w.info, w.hits, w.misses, size, int64(w.d.live))
	})
	c.def("cache_clear", "", func(_ *Thread, a []Value) Value {
		w := a[0].(*lruCache)
		w.hits, w.misses = 0, 0
		w.d.clear()
		return None
	})
	c.attr("__dict__", func(_ *Thread, v Value) Value { return v.(*lruCache).dict })
	c.def("__copy__", "", func(_ *Thread, a []Value) Value { return a[0] })
	c.def("__deepcopy__", "memo, /", func(_ *Thread, a []Value) Value { return a[0] })
	c.def("__repr__", "", func(t *Thread, a []Value) Value {
		w := a[0].(*lruCache)
		if n, ok := w.dict.Str("__qualname__"); ok {
			return t.cat("<functools._lru_cache_wrapper object at ", t.at0x(n), ">")
		}
		return t.cat("<functools._lru_cache_wrapper object at ", t.at0x(w), ">")
	})

	m := library("_functools", nil)
	m.set("partial", partialT)
	m.set("_lru_cache_wrapper", lruT)
	m.fn("reduce", "function, iterable, initial=, /", func(t *Thread, a []Value) Value {
		r := a[2]
		h := t.holder(nil)
		t.each(a[1], func(v Value) bool {
			if r == nil {
				r = v
			} else {
				r = t.call1(a[0], r, v)
			}
			h[0] = r
			return true
		})
		if r == nil {
			t.raise(TypeError, "reduce() of empty iterable with no initial value")
		}
		return r
	})
	m.fn("cmp_to_key", "mycmp", func(_ *Thread, a []Value) Value { return keyOf(&cell{v: a[0]}) })
	for op, name := range map[int]string{cmpLT: "__lt__", cmpGT: "__gt__", cmpLE: "__le__", cmpGE: "__ge__", cmpEQ: "__eq__"} {
		keyWrapT.def(name, "other, /", func(t *Thread, a []Value) Value {
			y, ok := a[1].(*keyWrap)
			if !ok {
				t.raise(TypeError, "other argument must be K instance")
			}
			x := a[0].(*keyWrap)
			return t.compare(op, t.call1(x.cmp, x.v, y.v), int64(0))
		})
	}
	keyWrapT.attr("obj", func(_ *Thread, v Value) Value { return v.(*keyWrap).v })

	collections()
	operators()
}

type keyWrap struct{ cmp, v Value }

func (*keyWrap) pyType() *Type { return keyWrapT }

func (k *keyWrap) weight(w *weigher) int { w.add(k.cmp); w.add(k.v); return 0 }

func collections() {
	c := dequeT
	c.make = func(*Thread, []Value, *Kw) Value { return &deque{most: -1} }
	self := func(v Value) *deque { return v.(*deque) }
	c.def("__init__", "iterable=, maxlen=", func(t *Thread, a []Value) Value {
		d := self(a[0])
		d.l, d.most, d.size = nil, -1, 0
		t.root(d)
		if a[2] != nil && a[2] != None {
			n := t.index(a[2])
			if n < 0 {
				t.raise(ValueError, "maxlen must be non-negative")
			}
			d.most = int(min(n, 1<<40))
		}
		if a[1] != nil {
			t.each(a[1], func(v Value) bool { d.push(t, v); return true })
		}
		return None
	})
	c.dict.SetStr("__hash__", None)
	c.def("append", "x, /", func(t *Thread, a []Value) Value { self(a[0]).push(t, a[1]); return None })
	c.def("appendleft", "x, /", func(t *Thread, a []Value) Value { self(a[0]).pushLeft(t, a[1]); return None })
	extend := func(t *Thread, a []Value) Value {
		if a[1] == a[0] {
			a[1] = &Tuple{l: t.clone(self(a[0]).l)}
		}
		t.each(a[1], func(v Value) bool { self(a[0]).push(t, v); return true })
		return None
	}
	c.def("extend", "iterable, /", extend)
	c.def("__iadd__", "iterable, /", func(t *Thread, a []Value) Value { extend(t, a); return a[0] })
	c.def("extendleft", "iterable, /", func(t *Thread, a []Value) Value {
		t.each(a[1], func(v Value) bool { self(a[0]).pushLeft(t, v); return true })
		return None
	})
	c.def("pop", "", func(t *Thread, a []Value) Value {
		d := self(a[0])
		if len(d.l) == 0 {
			t.raise(IndexError, "pop from an empty deque")
		}
		d.stamp++
		v := d.l[len(d.l)-1]
		d.l[len(d.l)-1] = nil
		d.l = d.l[:len(d.l)-1]
		return v
	})
	c.def("popleft", "", func(t *Thread, a []Value) Value {
		d := self(a[0])
		if len(d.l) == 0 {
			t.raise(IndexError, "pop from an empty deque")
		}
		d.stamp++
		v := d.l[0]
		d.drop(t, 1)
		return v
	})
	c.def("clear", "", func(_ *Thread, a []Value) Value { self(a[0]).l = nil; self(a[0]).stamp++; return None })
	dup := func(t *Thread, a []Value) Value {
		return &deque{l: t.clone(self(a[0]).l), most: self(a[0]).most}
	}
	c.def("copy", "", dup)
	c.def("__copy__", "", dup)
	c.def("count", "x, /", func(t *Thread, a []Value) Value {
		n := int64(0)
		for _, v := range self(a[0]).l {
			if t.eq(v, a[1]) {
				n++
			}
		}
		return n
	})
	c.def("index", "x, start=, stop=, /", func(t *Thread, a []Value) Value {
		d := self(a[0])
		lo, hi := t.span(a[2], a[3], len(d.l))
		for i := lo; i < min(hi, len(d.l)); i++ {
			if t.eq(d.l[i], a[1]) {
				return int64(i)
			}
		}
		t.raise(ValueError, "%s is not in deque", t.repr(a[1]))
		return nil
	})
	c.def("insert", "index, object, /", func(t *Thread, a []Value) Value {
		d := self(a[0])
		if d.most >= 0 && len(d.l) >= d.most {
			t.raise(IndexError, "deque already at its maximum size")
		}
		i, _ := t.span(a[1], nil, len(d.l))
		d.insert(t, min(i, len(d.l)), a[2])
		return None
	})
	c.def("remove", "value, /", func(t *Thread, a []Value) Value {
		d := self(a[0])
		for i, v := range d.l {
			if t.eq(v, a[1]) {
				d.l = slices.Delete(d.l, i, i+1)
				d.stamp++
				return None
			}
		}
		t.raise(ValueError, "deque.remove(x): x not in deque")
		return nil
	})
	c.def("reverse", "", func(_ *Thread, a []Value) Value { slices.Reverse(self(a[0]).l); return None })
	c.def("rotate", "n=, /", func(t *Thread, a []Value) Value {
		d, n := self(a[0]), int64(1)
		if a[1] != nil {
			n = t.index(a[1])
		}
		if k := int64(len(d.l)); k > 1 {
			n = (n%k + k) % k
			d.l = t.joined(d.l[k-n:], d.l[:k-n])
			d.size = len(d.l)
			d.stamp++
		}
		return None
	})
	c.attr("maxlen", func(_ *Thread, v Value) Value {
		if n := self(v).most; n >= 0 {
			return int64(n)
		}
		return None
	})
	c.def("__len__", "", func(_ *Thread, a []Value) Value { return int64(len(self(a[0]).l)) })
	c.def("__bool__", "", func(_ *Thread, a []Value) Value { return len(self(a[0]).l) > 0 })
	at := func(t *Thread, d *deque, v Value) int {
		i := t.index(v)
		if i < 0 {
			i += int64(len(d.l))
		}
		if i < 0 || i >= int64(len(d.l)) {
			t.raise(IndexError, "deque index out of range")
		}
		return int(i)
	}
	c.def("__getitem__", "key, /", func(t *Thread, a []Value) Value {
		if t.intOf(a[1]) == nil {
			t.raise(TypeError, "sequence index must be integer, not '%s'", t.typeName(a[1]))
		}
		return self(a[0]).l[at(t, self(a[0]), a[1])]
	})
	c.def("__setitem__", "key, value, /", func(t *Thread, a []Value) Value { self(a[0]).l[at(t, self(a[0]), a[1])] = a[2]; return None })
	c.def("__delitem__", "key, /", func(t *Thread, a []Value) Value {
		d := self(a[0])
		i := at(t, d, a[1])
		d.l = slices.Delete(d.l, i, i+1)
		return None
	})
	c.def("__contains__", "key, /", func(t *Thread, a []Value) Value {
		return slices.ContainsFunc(t.clone(self(a[0]).l), func(v Value) bool { t.step(0); return t.eq(v, a[1]) })
	})
	walk := func(d *deque, back bool) Value {
		i, stamp := 0, d.stamp
		return newIter(dequeItT, d, func(t *Thread) (Value, bool) {
			if d.stamp != stamp {
				t.raise(RuntimeError, "deque mutated during iteration")
			}
			if i >= len(d.l) {
				return nil, false
			}
			i++
			if back {
				return d.l[len(d.l)-i], true
			}
			return d.l[i-1], true
		})
	}
	iterator(dequeItT)
	c.def("__iter__", "", func(_ *Thread, a []Value) Value { return walk(self(a[0]), false) })
	c.def("__reversed__", "", func(_ *Thread, a []Value) Value { return walk(self(a[0]), true) })
	c.def("__repr__", "", func(t *Thread, a []Value) Value {
		d := self(a[0])
		again, done := t.inside(d)
		if again {
			return "[...]"
		}
		defer done()
		end := "])"
		if d.most >= 0 {
			end = t.cat("], maxlen=", formatInt(int64(d.most)), ")")
		}
		return t.reprList("deque([", d.l, end)
	})
	c.def("__add__", "other, /", func(t *Thread, a []Value) Value {
		y, ok := base(a[1]).(*deque)
		if !ok {
			t.raise(TypeError, "can only concatenate deque (not \"%s\") to deque", t.typeName(a[1]))
		}
		r := &deque{l: t.clone(self(a[0]).l), most: self(a[0]).most}
		t.root(r)
		for _, v := range y.l {
			r.push(t, v)
			t.step(0)
		}
		return r
	})
	for _, s := range []string{"__mul__", "__rmul__"} {
		c.def(s, "n, /", func(t *Thread, a []Value) Value {
			r, l := &deque{most: self(a[0]).most}, self(a[0]).l
			t.root(r)
			for range max(0, t.index(a[1])) {
				for _, v := range l {
					r.push(t, v)
					t.step(0)
				}
				if t.step(1); len(l) == 0 {
					break
				}
			}
			return r
		})
	}
	for op, name := range map[int]string{cmpLT: "__lt__", cmpGT: "__gt__", cmpLE: "__le__", cmpGE: "__ge__", cmpEQ: "__eq__", cmpNE: "__ne__"} {
		c.def(name, "other, /", func(t *Thread, a []Value) Value {
			y, ok := base(a[1]).(*deque)
			if !ok {
				return NotImplemented
			}
			return t.compareSeq(op, self(a[0]).l, y.l)
		})
	}
	c.def("__reduce__", "", func(t *Thread, a []Value) Value {
		d := self(a[0])
		args := NewTuple(&List{l: t.clone(d.l)})
		if d.most >= 0 {
			args.l = []Value{args.l[0], int64(d.most)}
		}
		return NewTuple(dequeT, args)
	})

	// A defaultdict is an instance around a dict. What it calls is under a name no program uses.
	const factory = "default_factory"
	d := defaultT
	d.layout, d.hasDict = dictT, true
	d.make = func(*Thread, []Value, *Kw) Value { return NewDict() }
	d.defRaw("__init__", func(t *Thread, a []Value, kw *Kw) Value {
		o := a[0].(*Object)
		f := None
		if len(a) > 1 {
			if f = a[1]; f != None && !t.callable(f) {
				t.raise(TypeError, "first argument must be callable or None")
			}
			a = t.push([]Value{a[0]}, a[2:]...)
		}
		o.dict.SetStr(factory, f)
		t.dictUpdate(o.val.(*Dict), a, kw)
		return None
	}).whole = true
	d.def("__missing__", "key, /", func(t *Thread, a []Value) Value {
		o := a[0].(*Object)
		f := orNone(first2(o.dict.Str(factory)))
		if f == None {
			t.throw(newExc(KeyError, a[1]))
		}
		v := t.call(f, nil, nil)
		t.setItem(o, a[1], v)
		return v
	}).whole = true
	d.def("__repr__", "", func(t *Thread, a []Value) Value {
		o := a[0].(*Object)
		return t.cat(o.cls.name, "(", t.repr(orNone(first2(o.dict.Str(factory)))), ", ", t.repr(o.val), ")")
	}).whole = true
	dupe := func(t *Thread, a []Value) Value {
		o := a[0].(*Object)
		return t.call1(o.cls, orNone(first2(o.dict.Str(factory))), o.val)
	}
	d.def("copy", "", dupe).whole = true
	d.def("__copy__", "", dupe).whole = true
	d.def("__reduce__", "", func(t *Thread, a []Value) Value {
		o := a[0].(*Object)
		args := &Tuple{}
		if f := orNone(first2(o.dict.Str(factory))); f != None {
			args = NewTuple(f)
		}
		return NewTuple(o.cls, args, None, None, t.iter(t.method(o.val, "items")))
	}).whole = true

	d = orderedT
	d.layout, d.hasDict = dictT, true
	d.make = func(*Thread, []Value, *Kw) Value { return NewDict() }
	d.def("move_to_end", "key, last=", func(t *Thread, a []Value) Value {
		x := a[0].(*Dict)
		v, ok := t.del(x, a[1])
		if !ok {
			t.throw(newExc(KeyError, a[1]))
		}
		if a[2] == nil || t.truth(a[2]) {
			t.set(x, a[1], v)
			return None
		}
		old := t.copyOf(x)
		x.clear()
		t.set(x, a[1], v)
		t.update(x, old)
		return None
	})
	d.def("popitem", "last=", func(t *Thread, a []Value) Value {
		x := a[0].(*Dict)
		if x.live == 0 {
			t.throw(newExc(KeyError, "dictionary is empty"))
		}
		if a[1] == nil || t.truth(a[1]) {
			return t.method(x, "popitem")
		}
		for i := range x.ents {
			if e := x.ents[i]; e.n != nil {
				x.delAt(t, i)
				return NewTuple(e.k, e.v)
			}
		}
		return nil
	})
	d.def("__repr__", "", func(t *Thread, a []Value) Value {
		o := a[0].(*Object)
		if o.val.(*Dict).live == 0 {
			return t.cat(o.cls.name, "()")
		}
		return t.cat(o.cls.name, "(", t.repr(o.val), ")")
	}).whole = true
	d.def("copy", "", func(t *Thread, a []Value) Value { return t.call1(a[0].(*Object).cls, a[0]) }).whole = true
	d.def("__eq__", "other, /", func(t *Thread, a []Value) Value {
		y, ok := base(a[1]).(*Dict)
		if !ok {
			return NotImplemented
		}
		x := a[0].(*Object).val.(*Dict)
		if o, ok := a[1].(*Object); ok && o.cls.is(orderedT) {
			return x.live == y.live && t.compareSeq(cmpEQ, t.keys(x), t.keys(y)) == true && t.dictEq(x, y)
		}
		return t.dictEq(x, y)
	}).whole = true
	d.def("__reduce__", "", func(t *Thread, a []Value) Value {
		return NewTuple(a[0].(*Object).cls, &Tuple{}, None, None, t.iter(t.method(a[0], "items")))
	}).whole = true

	c = tupleGetT
	c.make = func(t *Thread, a []Value, _ *Kw) Value {
		n := t.index(a[1])
		return &Property{get: fn("get", "self", func(t *Thread, b []Value) Value { return t.item(base(b[0]), n) }), doc: a[2]}
	}

	m := library("_collections", nil)
	m.set("deque", dequeT)
	m.set("defaultdict", defaultT)
	m.set("OrderedDict", orderedT)
	m.set("_deque_iterator", dequeItT)
	m.set("_tuplegetter", tupleGetT)
	m.fn("_count_elements", "mapping, iterable, /", func(t *Thread, a []Value) Value {
		if x, ok := base(a[0]).(*Dict); ok {
			t.each(a[1], func(v Value) bool {
				n, ok := t.get(x, v)
				if !ok {
					n = int64(0)
				}
				t.set(x, v, t.binop(opAdd, n, int64(1)))
				return true
			})
		}
		return None
	})
}

func operators() {
	m := library("_operator", nil)
	for name, op := range map[string]int{"add": opAdd, "sub": opSub, "mul": opMul, "truediv": opDiv, "floordiv": opFloorDiv, "mod": opMod, "pow": opPow, "lshift": opLsh, "rshift": opRsh, "and_": opAnd, "or_": opOr, "xor": opXor, "matmul": opMatmul} {
		m.fn(name, "a, b, /", func(t *Thread, a []Value) Value { return t.binop(op, a[0], a[1]) })
		m.fn("i"+strings.TrimSuffix(name, "_"), "a, b, /", func(t *Thread, a []Value) Value { return t.inplace(op, a[0], a[1]) })
	}
	for name, op := range map[string]int{"lt": cmpLT, "le": cmpLE, "eq": cmpEQ, "ne": cmpNE, "gt": cmpGT, "ge": cmpGE} {
		m.fn(name, "a, b, /", func(t *Thread, a []Value) Value { return t.compare(op, a[0], a[1]) })
	}
	one := func(name string, f func(t *Thread, v Value) Value) {
		m.fn(name, "a, /", func(t *Thread, a []Value) Value { return f(t, a[0]) })
	}
	one("neg", (*Thread).negate)
	one("pos", (*Thread).positive)
	one("invert", (*Thread).invert)
	one("inv", (*Thread).invert)
	one("abs", (*Thread).abs)
	one("not_", func(t *Thread, v Value) Value { return !t.truth(v) })
	one("truth", func(t *Thread, v Value) Value { return t.truth(v) })
	one("index", func(t *Thread, v Value) Value {
		if n := t.intOf(v); n != nil {
			return n
		}
		t.raise(TypeError, "'%s' object cannot be interpreted as an integer", t.typeName(v))
		return nil
	})
	m.fn("is_", "a, b, /", func(_ *Thread, a []Value) Value { return is(a[0], a[1]) })
	m.fn("is_not", "a, b, /", func(_ *Thread, a []Value) Value { return !is(a[0], a[1]) })
	for _, s := range []string{"concat", "iconcat"} {
		m.fn(s, "a, b, /", func(t *Thread, a []Value) Value {
			if s == "iconcat" {
				return t.inplace(opAdd, a[0], a[1])
			}
			return t.binop(opAdd, a[0], a[1])
		})
	}
	m.fn("contains", "a, b, /", func(t *Thread, a []Value) Value { return t.contains(a[0], a[1]) })
	m.fn("countOf", "a, b, /", func(t *Thread, a []Value) Value {
		n := int64(0)
		t.each(a[0], func(v Value) bool {
			if t.eq(v, a[1]) {
				n++
			}
			return true
		})
		return n
	})
	m.fn("indexOf", "a, b, /", func(t *Thread, a []Value) Value {
		i, at := int64(0), int64(-1)
		t.each(a[0], func(v Value) bool {
			if t.eq(v, a[1]) {
				at = i
			}
			i++
			return at < 0
		})
		if at < 0 {
			t.raise(ValueError, "sequence.index(x): x not in sequence")
		}
		return at
	})
	m.fn("getitem", "a, b, /", func(t *Thread, a []Value) Value { return t.item(a[0], a[1]) })
	m.fn("setitem", "a, b, c, /", func(t *Thread, a []Value) Value { t.setItem(a[0], a[1], a[2]); return None })
	m.fn("delitem", "a, b, /", func(t *Thread, a []Value) Value { t.delItem(a[0], a[1]); return None })
	m.fn("length_hint", "obj, default=, /", func(t *Thread, a []Value) Value {
		for _, s := range []string{"__len__", "__length_hint__"} {
			if f := t.special(a[0], s); f != nil {
				if n := t.callSpecial(f, a[0]); n != NotImplemented {
					return n
				}
			}
		}
		return t.orElse(a[1], int64(0))
	})
	m.raw("call", func(t *Thread, a []Value, kw *Kw) Value { return t.call(a[0], a[1:], kw) })
	m.fn("_compare_digest", "a, b, /", func(t *Thread, a []Value) Value {
		x, ok1 := base(a[0]).(string)
		y, ok2 := base(a[1]).(string)
		if ok1 && ok2 {
			if !isASCII(x) || !isASCII(y) {
				t.raise(TypeError, "comparing strings with non-ASCII characters is not supported")
			}
			return x == y
		}
		if ok1 != ok2 || !t.isBytes(a[0]) || !t.isBytes(a[1]) {
			t.raise(TypeError, "unsupported operand types(s) or combination of types: '%s' and '%s'", t.typeName(a[0]), t.typeName(a[1]))
		}
		return t.view(a[0]) == t.view(a[1])
	})
}

// keyOf is what cmp_to_key makes of a function.
func keyOf(cmp *cell) *Builtin {
	b := fn("K", "obj", func(_ *Thread, a []Value) Value { return &keyWrap{cmp: cmp.v, v: a[0]} })
	b.dup = func(c *copier) *Builtin {
		n := &cell{}
		c.todo = append(c.todo, func() { n.v = c.v(cmp.v) }) // later, as it may be such a one too
		return keyOf(n)
	}
	return b
}
