package py

import (
	"bytes"
	"math"
	"math/big"
	"slices"
	"strings"
)

// The binary operators, numbered as CPython does; those of a += b are 13 higher.
const (
	opAdd = iota
	opAnd
	opFloorDiv
	opLsh
	opMatmul
	opMul
	opMod
	opOr
	opPow
	opRsh
	opSub
	opDiv
	opXor
	inplace
)

var opNames = [...]string{"add", "and", "floordiv", "lshift", "matmul", "mul", "mod", "or", "pow", "rshift", "sub", "truediv", "xor"}
var opSigns = [...]string{"+", "&", "//", "<<", "@", "*", "%", "|", "**", ">>", "-", "/", "^"}
var opOf = func() map[string]int {
	m := map[string]int{}
	for i, s := range opSigns {
		m[s] = i
	}
	return m
}()

// The comparisons, numbered as CPython does.
const (
	cmpLT = iota
	cmpLE
	cmpEQ
	cmpNE
	cmpGT
	cmpGE
)

var (
	cmpNames = [...]string{"__lt__", "__le__", "__eq__", "__ne__", "__gt__", "__ge__"}
	cmpSigns = [...]string{"<", "<=", "==", "!=", ">", ">="}
	swapped  = [...]int{cmpGT, cmpGE, cmpEQ, cmpNE, cmpLT, cmpLE}
	dunder   = func() (l [len(opNames)][3]string) { // __add__, __radd__, __iadd__
		for i, s := range opNames {
			l[i] = [3]string{"__" + s + "__", "__r" + s + "__", "__i" + s + "__"}
		}
		return l
	}()
)

// operand is a Go value that does arithmetic of its own.
type operand interface {
	operate(t *Thread, op int, a, b Value) Value
	compare(t *Thread, op int, a, b Value) Value
}

// special finds a method that the interpreter calls by itself, which is one of the class, not of the object.
func (t *Thread) special(v Value, name string) Value {
	f := t.typeOf(v).find(name)
	if f == nil {
		return nil
	}
	return f
}

// callSpecial calls what special found.
func (t *Thread) callSpecial(f, self Value, a ...Value) Value {
	switch f.(type) {
	case *Function, *Builtin:
		return t.call(f, t.joined([]Value{self}, a), nil)
	}
	t.nest("")
	defer func() { t.depth -= nested }()
	return t.call(t.bindTo(f, self, t.typeOf(self)), a, nil)
}

// method calls a method by name.
func (t *Thread) method(v Value, name string, a ...Value) Value {
	return t.call(t.getattr(v, name), a, nil)
}

func (t *Thread) call1(f Value, a ...Value) Value { return t.call(f, a, nil) }

// bindTo is what an attribute of the class gives when it is asked for through an instance; self is nil when it is asked
// for through the class itself.
func (t *Thread) bindTo(v, self Value, c *Type) Value {
	switch f := v.(type) {
	case *Function:
		if self == nil {
			return f
		}
		return &Method{fn: f, self: self}
	case *Builtin:
		if self == nil || f.typ == nil {
			return f
		}
		return &Method{fn: f, self: self}
	case *Property:
		if self == nil {
			return f
		}
		if f.get == nil || f.get == None {
			name, _ := f.name.(string)
			t.raise(AttributeError, "property %s of %s object has no getter", t.quote(name), t.quote(c.qual))
		}
		return t.call(f.get, []Value{self}, nil)
	case *StaticMethod:
		return f.fn
	case *ClassMethod:
		if _, ok := f.fn.(*Function); !ok {
			if _, ok := f.fn.(*Builtin); !ok {
				t.nest("")
				g := t.bindTo(f.fn, c, t.typeOf(c))
				if t.depth -= nested; g != f.fn {
					return g
				}
			}
		}
		return &Method{fn: f.fn, self: c}
	case *getset:
		if self == nil {
			return f
		}
		return t.getset(f, self)
	case *Object:
		if get := f.cls.find("__get__"); get != nil {
			if self == nil {
				return t.callSpecial(get, f, None, c)
			}
			return t.callSpecial(get, f, self, c)
		}
	case *partial:
		return f
	case *lruCache:
		if self == nil {
			return f
		}
		return &Method{fn: f, self: self}
	}
	return v
}

func (t *Thread) getset(g *getset, self Value) Value {
	v := self
	if g.typ != nil && !g.slot || g.typ != nil && g.typ.is(BaseException) {
		v = base(self)
	}
	return g.get(t, v)
}

// isData reports whether a value found in the class comes before the attributes of the object.
func isData(v Value) bool {
	switch f := v.(type) {
	case *Property, *getset:
		return true
	case *Object:
		return f.cls.find("__set__") != nil || f.cls.find("__delete__") != nil
	}
	return false
}

// getattr is v.name.
func (t *Thread) getattr(v Value, name string) Value {
	r := t.attr(v, name)
	if r == nil {
		t.noAttr(v, name)
	}
	return r
}

// elsewhere are names that programs try although Linux does not have them.
const elsewhere = " winver getwindowsversion dllhandle startfile O_BINARY frozen _MEIPASS real_prefix ps1 ps2 last_traceback gettotalrefcount windll WinDLL CREATE_NO_WINDOW STARTUPINFO kqueue SIGBREAK fork1 lchmod lchflags "

func (t *Thread) noAttr(v Value, name string) {
	var o *Object
	switch x := v.(type) {
	case *Type:
		o = newExc(AttributeError, t.sprintf("type object %s has no attribute %s", t.quote(x.name), t.quote(name)))
	case *Module:
		n, _ := x.d.Str("__name__")
		if s, ok := n.(string); ok {
			o = newExc(AttributeError, t.sprintf("module %s has no attribute %s", t.quote(s), t.quote(name)))
			if top, _, _ := strings.Cut(s, "."); !strings.HasPrefix(name, "__") && !strings.Contains(elsewhere, t.cat(" ", name, " ")) && (stdlib(s) || t.installed(top)) {
				t.unknown(t.cat("attribute ", s, ".", name))
			}
		} else {
			o = newExc(AttributeError, t.sprintf("module has no attribute %s", t.quote(name)))
		}
	default:
		o = newExc(AttributeError, t.sprintf("%s object has no attribute %s", t.quote(t.typeName(v)), t.quote(name)))
	}
	o.exc().put("name", name)
	o.exc().put("obj", v)
	t.throw(o)
}

// attr is getattr, but nil when there is none.
func (t *Thread) attr(v Value, name string) Value {
	c := t.typeOf(v)
	switch x := v.(type) {
	case *Object:
		if p, ok := x.val.(*perThread); ok {
			p.here(t, x)
		}
		if g, ok := c.find("__getattribute__").(*Function); ok {
			return t.fallback(v, name, func() Value { return t.call(g, []Value{v, name}, nil) })
		}
		if r := t.plainAttr(x, c, name); r != nil {
			return r
		}
		return t.fallback(v, name, nil)
	case *Module:
		if r, ok := x.d.Str(name); ok {
			return r
		}
		if f := moduleT.find(name); f != nil {
			return t.bindTo(f, v, moduleT)
		}
		if g, ok := x.d.Str("__getattr__"); ok {
			return t.maybe(func() Value { return t.call(g, []Value{name}, nil) })
		}
		return nil
	case *Type:
		return t.typeAttr(x, c, name)
	case *super:
		return t.superAttr(x, name)
	case *Method:
		if f := c.find(name); f != nil {
			return t.bindTo(f, v, c)
		}
		t.nest("")
		r := t.attr(x.fn, name)
		t.depth -= nested
		return r
	case *Function:
		if f := c.find(name); f != nil {
			return t.bindTo(f, v, c)
		}
		if x.dict != nil {
			if r, ok := x.dict.Str(name); ok {
				return r
			}
		}
		return nil
	case *Iter:
		if x.more != nil {
			if r, ok := x.more(t, name); ok {
				return r
			}
		}
	case *alias:
		if f := c.find(name); f != nil {
			return t.bindTo(f, v, c)
		}
		if strings.HasPrefix(name, "__") && name != "__name__" && name != "__qualname__" && name != "__module__" && name != "__doc__" {
			return nil
		}
		t.nest("")
		r := t.attr(x.origin, name)
		t.depth -= nested
		return r
	case interface {
		attr(t *Thread, name string) Value
	}:
		if r := x.attr(t, name); r != nil {
			return r
		}
	}
	if f := c.find(name); f != nil {
		return t.bindTo(f, v, c)
	}
	if o, ok := v.(interface{ dictOf() *Dict }); ok {
		if r, ok := o.dictOf().Str(name); ok {
			return r
		}
	}
	return nil
}

// plainAttr is object.__getattribute__ without its error.
func (t *Thread) plainAttr(o *Object, c *Type, name string) Value {
	f := c.find(name)
	if f != nil && isData(f) {
		return t.bindTo(f, o, c)
	}
	if o.dict != nil {
		if r, ok := o.dict.Str(name); ok {
			return r
		}
	}
	if f != nil {
		return t.bindTo(f, o, c)
	}
	if name == "__dict__" && o.dict != nil {
		return o.dict
	}
	return nil
}

// fallback asks __getattr__ when first says that there is no such attribute.
func (t *Thread) fallback(v Value, name string, first func() Value) Value {
	get := t.special(v, "__getattr__")
	if first != nil {
		if get == nil {
			return t.maybe(first)
		}
		if r := t.maybe(first); r != nil {
			return r
		}
	}
	if get == nil {
		return nil
	}
	return t.callSpecial(get, v, name)
}

// maybe is what f returns, or nil if that is an AttributeError.
func (t *Thread) maybe(f func() Value) (v Value) {
	if t.catch(func() { v = f() }, AttributeError) != nil {
		return nil
	}
	return v
}

func (t *Thread) typeAttr(x, meta *Type, name string) Value {
	m := meta.find(name)
	if m != nil && isData(m) {
		return t.bindTo(m, x, meta)
	}
	if f := x.find(name); f != nil {
		return t.bindTo(f, nil, x)
	}
	if m != nil {
		return t.bindTo(m, x, meta)
	}
	if meta != typeT {
		if g := meta.find("__getattr__"); g != nil {
			return t.callSpecial(g, x, name)
		}
	}
	return nil
}

func (t *Thread) superAttr(s *super, name string) Value {
	if s.obj != nil && name != "__class__" {
		mro := s.objType.mro
		i := slices.Index(mro, s.cls)
		for _, k := range mro[i+1:] {
			if f, ok := k.dict.Str(name); ok {
				if c, ok := s.obj.(*Type); ok && c == s.objType {
					return t.bindTo(f, nil, c)
				}
				return t.bindTo(f, s.obj, s.objType)
			}
		}
	}
	if f := superT.find(name); f != nil {
		return t.bindTo(f, s, superT)
	}
	return nil
}

// setattr is v.name = x, or del v.name when x is nil.
func (t *Thread) setattr(v Value, name string, x Value) {
	c := t.typeOf(v)
	hook := "__setattr__"
	if x == nil {
		hook = "__delattr__"
	}
	if f, ok := c.find(hook).(*Function); ok {
		if x == nil {
			t.call(f, []Value{v, name}, nil)
		} else {
			t.call(f, []Value{v, name, x}, nil)
		}
		return
	}
	t.plainSet(v, name, x)
}

// plainSet is object.__setattr__.
func (t *Thread) plainSet(v Value, name string, x Value) {
	c := t.typeOf(v)
	if k, ok := v.(*Type); ok {
		t.typeSet(k, name, x)
		return
	}
	f := c.find(name)
	switch d := f.(type) {
	case *Property:
		do, what := d.set, "setter"
		if x == nil {
			do, what = d.del, "deleter"
		}
		if do == nil || do == None {
			n, _ := d.name.(string)
			t.raise(AttributeError, "property %s of %s object has no %s", t.quote(n), t.quote(c.qual), what)
		}
		if x == nil {
			t.call(do, []Value{v}, nil)
		} else {
			t.call(do, []Value{v, x}, nil)
		}
		return
	case *getset:
		if d.set == nil {
			t.raise(AttributeError, "attribute %s of %s objects is not writable", t.quote(name), t.quote(d.typ.full()))
		}
		self := v
		if !d.slot || d.typ.is(BaseException) {
			self = base(v)
		}
		d.set(t, self, x)
		return
	case *Object:
		if x == nil {
			if g := d.cls.find("__delete__"); g != nil {
				t.callSpecial(g, d, v)
				return
			}
			if d.cls.find("__set__") != nil {
				t.raise(AttributeError, "__delete__")
			}
		} else if g := d.cls.find("__set__"); g != nil {
			t.callSpecial(g, d, v, x)
			return
		}
	}
	var d *Dict
	switch o := v.(type) {
	case *Object:
		if p, ok := o.val.(*perThread); ok {
			p.here(t, o)
		}
		if name == "__dict__" && o.dict != nil && x != nil {
			n, ok := base(x).(*Dict)
			if !ok {
				t.raise(TypeError, "__dict__ must be set to a dictionary, not a '%s'", t.typeName(x))
			}
			o.dict = n
			return
		}
		d = o.dict
	case *Module:
		d = o.d
	case *Function:
		d = o.attrs()
	case interface{ dictOf() *Dict }:
		d = o.dictOf()
	}
	if d == nil {
		if f != nil {
			t.raise(AttributeError, "%s object attribute %s is read-only", t.quote(c.name), t.quote(name))
		}
		t.noAttr(v, name)
	}
	if x == nil {
		if !d.DelStr(t, name) {
			t.noAttr(v, name)
		}
		return
	}
	if d.live > line {
		t.charge(entSize)
	}
	d.SetStr(name, x)
}

func (t *Thread) typeSet(k *Type, name string, x Value) {
	if k.builtin {
		if name == "__module__" { // io says so of its own class
			return
		}
		t.raise(TypeError, "cannot set %s attribute of immutable type %s", t.quote(name), t.quote(k.full()))
	}
	if m := t.typeOf(k).find(name); m != nil && isData(m) {
		if g, ok := m.(*getset); ok {
			if g.set != nil {
				g.set(t, k, x)
				changes.Add(1)
				return
			}
		} else if p, ok := m.(*Property); ok && p.set != nil && x != nil {
			t.call(p.set, []Value{k, x}, nil)
			return
		} else if d, ok := m.(*Object); ok && x != nil {
			t.callSpecial(d.cls.find("__set__"), d, k, x)
			return
		}
		t.raise(AttributeError, "attribute %s of 'type' objects is not writable", t.quote(name))
	}
	if x == nil {
		if !k.dict.DelStr(t, name) {
			t.noAttr(k, name)
		}
	} else {
		k.dict.SetStr(name, x)
	}
	changes.Add(1)
}

// callable reports whether something can be called.
func (t *Thread) callable(v Value) bool {
	switch v.(type) {
	case *Function, *Builtin, *Method, *Type, *partial, *lruCache:
		return true
	}
	return t.typeOf(v).find("__call__") != nil
}

// call calls anything.
func (t *Thread) call(f Value, a []Value, kw *Kw) Value {
	if kw != nil && len(kw.k) == 0 {
		kw = nil
	}
	if f, ok := f.(*Function); ok {
		return t.callFunc(f, a, kw)
	}
	what := " while calling a Python object"
	if _, ok := f.(*Builtin); ok {
		what = ""
	}
	t.nest(what)
	v := t.callOther(f, a, kw)
	t.depth -= nested // which goes back by itself after an exception
	return v
}

func (t *Thread) callOther(f Value, a []Value, kw *Kw) Value {
	switch f := f.(type) {
	case *Builtin:
		was := t.in.used
		v := f.call(t, a, kw)
		t.result(v, was)
		return v
	case *Method:
		b := t.values(len(a) + 1)
		b[0] = f.self
		copy(b[1:], a)
		return t.call(f.fn, b, kw)
	case *Type:
		return t.construct(f, a, kw)
	case *partial:
		return t.callPartial(f, a, kw)
	case *lruCache:
		return t.callCached(f, a, kw)
	case *StaticMethod:
		return t.call(f.fn, a, kw)
	case *alias:
		v := t.call(f.origin, a, kw)
		if o, ok := v.(*Object); ok && o.dict != nil {
			o.dict.SetStr("__orig_class__", f)
		}
		return v
	}
	c := t.special(f, "__call__")
	if c == nil {
		t.raise(TypeError, "'%s' object is not callable", t.typeName(f))
	}
	switch c.(type) {
	case *Function, *Builtin:
		b := t.values(len(a) + 1)
		b[0] = f
		copy(b[1:], a)
		return t.call(c, b, kw)
	}
	return t.call(t.bindTo(c, f, t.typeOf(f)), a, kw)
}

// construct makes an instance of a class.
func (t *Thread) construct(c *Type, a []Value, kw *Kw) Value {
	if m := c.meta; m != nil && m != typeT {
		if f := m.find("__call__"); f != nil {
			if b, ok := f.(*Builtin); !ok || b.typ != typeT {
				return t.call(f, t.joined([]Value{c}, a), kw)
			}
		}
	}
	return t.instance(c, a, kw)
}

// instance is type.__call__.
func (t *Thread) instance(c *Type, a []Value, kw *Kw) Value {
	if c == typeT && len(a) == 1 && kw == nil {
		return t.typeOf(a[0])
	}
	full := t.values(len(a) + 1)
	full[0] = c
	copy(full[1:], a)
	var v Value
	if n := c.find("__new__"); n != nil && !c.builtin {
		if s, ok := n.(*StaticMethod); ok {
			n = s.fn
		}
		v = t.call(n, full, kw)
	} else {
		v = t.newOf(c, full, kw)
	}
	if t.isA(v, c) {
		full[0] = v
		switch f := t.typeOf(v).find("__init__").(type) {
		case *Function:
			if r := t.callFunc(f, full, kw); r != None {
				t.raise(TypeError, "__init__() should return None, not '%s'", t.typeName(r))
			}
		case *Builtin:
			if f.typ != objectT {
				t.root(v)
				f.call(t, full, kw)
			} else if len(a) > 0 || kw != nil {
				if n, ok := c.find("__new__").(*StaticMethod); !ok || isObjectNew(n) {
					if c.layout == nil && !c.builtin {
						t.raise(TypeError, "%s() takes no arguments", c.name)
					}
				}
			}
		case nil:
		default:
			t.call(t.bindTo(f, v, c), a, kw)
		}
	}
	return v
}

func isObjectNew(s *StaticMethod) bool { b, ok := s.fn.(*Builtin); return ok && b.mod == "object" }

// newOf is the __new__ of the builtin type that a class comes from.
func (t *Thread) newOf(c *Type, a []Value, kw *Kw) Value {
	mk := (*Type)(nil)
	for _, k := range c.mro {
		if k.make != nil {
			mk = k
			break
		}
	}
	if mk == nil {
		if c.builtin && c != objectT {
			t.raise(TypeError, "cannot create '%s' instances", c.full())
		}
		t.abstract(c)
		return t.alloc(c, nil)
	}
	if mk == c && c.builtin && (c == boolT || c.layout == nil || c.layout == c) && mk.layout != BaseException {
		return mk.make(t, a, kw)
	}
	t.abstract(c)
	v := mk.make(t, a, kw)
	if mk.layout == nil || mk == typeT {
		if o, ok := v.(*Object); ok {
			return o
		}
		return v
	}
	switch x := v.(type) {
	case *Object: // a tuple with names
		x.cls = c
		return x
	case *Exc:
		return t.alloc(x.cls, v)
	}
	return t.alloc(c, v)
}

// alloc makes an instance around v.
func (t *Thread) alloc(c *Type, v Value) *Object {
	n := 80
	if c.hasDict {
		n += 48
	}
	if _, ok := v.(*Exc); ok {
		n += 200
	}
	t.charge(n)
	o := &Object{cls: c, val: v}
	if c.hasDict {
		o.dict = NewDict()
	}
	if !c.builtin && c.find("__del__") != nil {
		o.watched = true
		t.in.named = append(t.in.named, o)
		t.in.watching = true
	}
	return o
}

func (t *Thread) abstract(c *Type) {
	if c.builtin || c.abc == nil && t.typeOf(c) == typeT {
		return
	}
	v, ok := c.dict.Str("__abstractmethods__")
	if !ok {
		return
	}
	var names []string
	t.each(v, func(x Value) bool {
		names = push(t, names, t.quote(t.str(x)))
		return len(names) < 1000
	})
	if len(names) == 0 {
		return
	}
	slices.Sort(names)
	what := t.cat("method ", names[0])
	if len(names) > 1 {
		what = t.cat("methods ", t.joinedBy(names, ", "))
	}
	t.raise(TypeError, "Can't instantiate abstract class %s without an implementation for abstract %s", c.name, what)
}

// truth is bool(v).
func (t *Thread) truth(v Value) bool {
	switch x := v.(type) {
	case bool:
		return x
	case noneT:
		return false
	case int64:
		return x != 0
	case string:
		return x != ""
	case *List:
		return len(x.l) > 0
	case *Dict:
		return x.live > 0
	case *Tuple:
		return len(x.l) > 0
	case float64:
		return x != 0
	case *big.Int, *Function, *Type, *Module, *Builtin, *Method:
		return true
	case Bytes:
		return x != ""
	case *Set:
		return x.d.live > 0
	case complex128:
		return x != 0
	case notImplT:
		return true
	}
	if f := t.special(v, "__bool__"); f != nil {
		r, ok := t.callSpecial(f, v).(bool)
		if !ok {
			t.raise(TypeError, "__bool__ should return bool, returned %s", t.typeName(r))
		}
		return r
	}
	if f := t.special(v, "__len__"); f != nil {
		return t.length(v) > 0
	}
	return true
}

// length is len(v).
func (t *Thread) length(v Value) int {
	switch x := v.(type) {
	case string:
		t.idx.of(t, x)
		return t.idx.n
	case *List:
		return len(x.l)
	case *Tuple:
		return len(x.l)
	case *Dict:
		return x.live
	case *Set:
		return x.d.live
	case Bytes:
		return len(x)
	case *ByteArray:
		return len(x.b)
	case Range:
		return x.len()
	case *dictView:
		return x.d.live
	case *memView:
		return len(x.b) / x.size
	}
	f := t.special(v, "__len__")
	if f == nil {
		t.raise(TypeError, "object of type '%s' has no len()", t.typeName(v))
	}
	n, ok := base(t.callSpecial(f, v)).(int64)
	if !ok {
		t.raise(TypeError, "'%s' object cannot be interpreted as an integer", t.typeName(v))
	}
	if n < 0 {
		t.raise(ValueError, "__len__() should return >= 0")
	}
	return int(n)
}

// iter is iter(v).
func (t *Thread) iter(v Value) Value {
	switch x := v.(type) {
	case *Iter, *Gen:
		if g, ok := v.(*Gen); !ok || g.typ == genT {
			return v
		}
	case *List:
		return listIter(x)
	case *Tuple:
		return sliceIter(tupleIterT, x.l)
	case *Dict:
		return dictIter(&dictView{d: x, kind: 'k'})
	case *dictView:
		return dictIter(x)
	case *Set:
		return t.setIter(x)
	case string:
		return strIter(x)
	case Bytes:
		i := 0
		return &Iter{typ: bytesIterT, at: x, next: func(*Thread) (Value, bool) {
			if i >= len(x) {
				return nil, false
			}
			i++
			return int64(x[i-1]), true
		}}
	case Range:
		return rangeIter(x)
	}
	if f := t.special(v, "__iter__"); f != nil && f != None {
		it := t.callSpecial(f, v)
		if t.special(it, "__next__") == nil {
			if _, ok := it.(*Iter); !ok {
				t.raise(TypeError, "iter() returned non-iterator of type '%s'", t.typeName(it))
			}
		}
		return it
	}
	if f := t.special(v, "__getitem__"); f != nil && t.special(v, "__iter__") == nil {
		i, over := int64(0), false
		return &Iter{typ: seqIterT, next: func(t *Thread) (r Value, ok bool) {
			if over || t.catch(func() { r = t.callSpecial(f, v, i) }, IndexError, StopIteration) != nil {
				over = true
				return nil, false
			}
			i++
			return r, true
		}}
	}
	t.raise(TypeError, "'%s' object is not iterable", t.typeName(v))
	return nil
}

// next is the next value of an iterator, if there is one.
func (t *Thread) next(it Value) (v Value, ok bool) {
	switch x := it.(type) {
	case *Iter:
		t.step(0)
		t.nest("")
		was := t.in.used
		v, ok = x.next(t)
		t.boxed(v, was)
		t.depth -= nested
		return v, ok
	case *Gen:
		return t.resume(x, None, nil)
	}
	f := t.special(it, "__next__")
	if f == nil {
		t.raise(TypeError, "'%s' object is not an iterator", t.typeName(it))
	}
	if t.catch(func() { v = t.callSpecial(f, it) }, StopIteration) != nil {
		return nil, false
	}
	return v, true
}

// each calls f for all that v yields, until f says no. What a call of f made is taken to be dropped after it, or to be in
// something that count can see, such as a root.
func (t *Thread) each(v Value, f func(Value) bool) {
	making, roots := t.making, len(t.roots)
	do := func(y Value) bool {
		more := f(y)
		t.round(making, roots)
		return more
	}
	switch x := v.(type) {
	case *Tuple:
		for i, y := range x.l {
			if i&15 == 15 {
				t.step(16)
			}
			if !do(y) {
				return
			}
		}
		return
	case *List:
		for i := 0; i < len(x.l); i++ {
			if i&15 == 15 {
				t.step(16)
			}
			if i < len(x.l) && !do(x.l[i]) {
				return
			}
		}
		return
	}
	it := t.iter(v)
	t.root(it)
	roots++
	for {
		t.step(4)
		y, ok := t.next(it)
		if !ok || !do(y) {
			return
		}
	}
}

// list is what v yields, in a new slice.
func (t *Thread) list(v Value) []Value {
	switch x := v.(type) {
	case *Tuple:
		return t.clone(x.l)
	case *List:
		return t.clone(x.l)
	}
	l := &List{}
	t.root(l)
	t.each(v, func(y Value) bool { l.l = t.put(l.l, y); return true })
	return l.l
}

func (t *Thread) tuple(v Value) *Tuple {
	if x, ok := v.(*Tuple); ok {
		return x
	}
	return &Tuple{l: t.list(v)}
}

// index is an integer that may be the place of something, or an error.
func (t *Thread) index(v Value) int64 {
	switch x := v.(type) {
	case int64:
		return x
	case bool:
		if x {
			return 1
		}
		return 0
	case *big.Int:
		t.raise(IndexError, "cannot fit 'int' into an index-sized integer")
	}
	if r := t.intOf(v); r != nil {
		return t.index(r)
	}
	t.raise(TypeError, "'%s' object cannot be interpreted as an integer", t.typeName(v))
	return 0
}

// intOf is the int that v is or stands for, or nil.
func (t *Thread) intOf(v Value) Value {
	switch x := v.(type) {
	case int64, *big.Int:
		return x
	case bool:
		return t.index(x)
	case *Object:
		switch y := x.val.(type) {
		case int64, *big.Int:
			return y
		}
	}
	if f := t.special(v, "__index__"); f != nil {
		return base(t.callSpecial(f, v))
	}
	return nil
}

func (t *Thread) binop(op int, a, b Value) Value {
	in := op >= inplace
	if in {
		op -= inplace
	}
	if in {
		if r := t.inplace(op, a, b); r != nil {
			return r
		}
	}
	_, oa := a.(*Object)
	_, ob := b.(*Object)
	if !oa && !ob {
		if r := t.native(op, a, b); r != NotImplemented {
			return r
		}
		if t1, ok := a.(*Type); ok || op == opOr {
			_ = t1
			if r := t.typeOr(op, a, b); r != nil {
				return r
			}
		}
	} else {
		if r := t.dispatch(op, a, b); r != NotImplemented {
			return r
		}
	}
	sign := opSigns[op]
	if in {
		sign += "="
	}
	switch op {
	case opAdd:
		switch x := base(a).(type) {
		case string, *List, *Tuple:
			n := t.typeName(x)
			t.raise(TypeError, `can only concatenate %s (not "%s") to %s`, n, t.typeName(b), n)
		case Bytes, *ByteArray:
			t.raise(TypeError, "can't concat %s to %s", t.typeName(b), t.typeName(x))
		}
	case opMul:
		for _, p := range [][2]Value{{a, b}, {b, a}} {
			switch base(p[0]).(type) {
			case string, *List, *Tuple, Bytes, *ByteArray:
				t.raise(TypeError, "can't multiply sequence by non-int of type '%s'", t.typeName(p[1]))
			}
		}
	case opPow:
		if !in {
			sign = "** or pow()"
		}
	case opRsh:
		if f, ok := a.(*Builtin); ok && f.name == "print" {
			t.raise(TypeError, "unsupported operand type(s) for >>: 'builtin_function_or_method' and '%s'. Did you mean \"print(<message>, file=<output_stream>)\"?", t.typeName(b))
		}
	}
	t.raise(TypeError, "unsupported operand type(s) for %s: '%s' and '%s'", sign, t.typeName(a), t.typeName(b))
	return nil
}

// dispatch asks the classes of a and b.
func (t *Thread) dispatch(op int, a, b Value) Value {
	ca, cb := t.typeOf(a), t.typeOf(b)
	names := &dunder[op]
	f, g := ca.find(names[0]), Value(nil)
	if ca != cb {
		g = cb.find(names[1])
	}
	if g != nil && f != nil && cb.is(ca) && g != ca.find(names[1]) {
		if r := t.callSpecial(g, b, a); r != NotImplemented {
			return r
		}
		g = nil
	}
	if f != nil {
		if r := t.callSpecial(f, a, b); r != NotImplemented {
			return r
		}
	}
	if g != nil {
		if r := t.callSpecial(g, b, a); r != NotImplemented {
			return r
		}
	}
	if r := t.typeOr(op, a, b); r != nil {
		return r
	}
	return NotImplemented
}

// inplace does what a += b can do to a itself. It returns nil when that is nothing.
func (t *Thread) inplace(op int, a, b Value) Value {
	switch x := a.(type) {
	case int64, float64, string, *Tuple, *big.Int, bool, noneT:
		return nil
	case *List:
		switch op {
		case opAdd:
			t.extend(x, b)
			return x
		case opMul:
			if n, ok := t.intOf(b).(int64); ok {
				x.l = t.native(opMul, x, n).(*List).l
				return x
			}
		}
		return nil
	case *Set:
		if y, ok := base(b).(*Set); ok && !x.frozen {
			switch op {
			case opOr, opAnd, opSub, opXor:
				x.d = t.native(op, x, y).(*Set).d
				return x
			}
		}
		return nil
	case *Dict:
		if op == opOr {
			t.update(x, b)
			return x
		}
		return nil
	case *ByteArray:
		if op == opAdd {
			x.b = push(t, x.b, t.bytesOf(b)...)
			return x
		}
		return nil
	}
	if f := t.special(a, dunder[op][2]); f != nil && f != None {
		if r := t.callSpecial(f, a, b); r != NotImplemented {
			return r
		}
	}
	return nil
}

func (t *Thread) typeOr(op int, a, b Value) Value {
	if op != opOr {
		if c, ok := a.(*Type); ok && c.meta != nil && c.meta != typeT || ok && op != opOr {
			if m := t.typeOf(a).find(dunder[op][0]); m != nil {
				if r := t.callSpecial(m, a, b); r != NotImplemented {
					return r
				}
			}
		}
		return nil
	}
	if c, ok := a.(*Type); ok && c.meta != nil && c.meta != typeT {
		if m := c.meta.find("__or__"); m != nil {
			if f, ok := m.(*Function); ok {
				if r := t.callSpecial(f, a, b); r != NotImplemented {
					return r
				}
			}
		}
	}
	part := func(v Value) bool {
		switch v.(type) {
		case *Type, *alias, *union:
			return true
		}
		return v == None
	}
	if !part(a) || !part(b) || a == None && b == None {
		return nil
	}
	return t.makeUnion(a, b)
}

func (t *Thread) makeUnion(vs ...Value) Value {
	var l []Value
	add := func(v Value) {
		if v == None {
			v = noneTT
		}
		for _, x := range l {
			if t.eq(x, v) {
				return
			}
		}
		l = append(l, v)
	}
	for _, v := range vs {
		if u, ok := v.(*union); ok {
			for _, x := range u.args.l {
				add(x)
			}
		} else {
			add(v)
		}
	}
	if len(l) == 1 {
		return l[0]
	}
	return &union{args: NewTuple(l...), params: t.typeParams(l)}
}

// eq is a == b as a bool.
func (t *Thread) eq(a, b Value) bool {
	switch x := a.(type) {
	case string:
		if y, ok := b.(string); ok {
			return x == y
		}
	case int64:
		if y, ok := b.(int64); ok {
			return x == y
		}
	}
	if is(a, b) {
		if f, ok := a.(float64); !ok || f == f {
			return true
		}
	}
	return t.truth(t.compare(cmpEQ, a, b))
}

// compare is a op b.
func (t *Thread) compare(op int, a, b Value) Value {
	switch x := a.(type) {
	case int64:
		if y, ok := b.(int64); ok {
			switch op {
			case cmpLT:
				return x < y
			case cmpLE:
				return x <= y
			case cmpEQ:
				return x == y
			case cmpNE:
				return x != y
			case cmpGT:
				return x > y
			}
			return x >= y
		}
	case string:
		if y, ok := b.(string); ok {
			switch op {
			case cmpLT:
				return x < y
			case cmpLE:
				return x <= y
			case cmpEQ:
				return x == y
			case cmpNE:
				return x != y
			case cmpGT:
				return x > y
			}
			return x >= y
		}
	}
	_, oa := a.(*Object)
	_, ob := b.(*Object)
	r := NotImplemented
	if !oa && !ob {
		t.nest(" in comparison")
		r = t.nativeCompare(op, a, b)
		t.depth -= nested
	}
	if r == NotImplemented {
		ca, cb := t.typeOf(a), t.typeOf(b)
		f, g := ca.find(cmpNames[op]), cb.find(cmpNames[swapped[op]])
		t.nest(" in comparison")
		tried := false
		if ca != cb && cb.is(ca) && g != nil {
			tried = true
			r = t.callSpecial(g, b, a)
		}
		if r == NotImplemented && f != nil {
			r = t.callSpecial(f, a, b)
		}
		if r == NotImplemented && g != nil && !tried {
			r = t.callSpecial(g, b, a)
		}
		t.depth -= nested
	}
	if r == NotImplemented {
		switch op {
		case cmpEQ:
			return is(a, b)
		case cmpNE:
			return !is(a, b)
		}
		t.raise(TypeError, "'%s' not supported between instances of '%s' and '%s'", cmpSigns[op], t.typeName(a), t.typeName(b))
	}
	return r
}

// ordered turns -1, 0 or 1 into the answer to a comparison.
func ordered(op, c int) bool {
	switch op {
	case cmpLT:
		return c < 0
	case cmpLE:
		return c <= 0
	case cmpEQ:
		return c == 0
	case cmpNE:
		return c != 0
	case cmpGT:
		return c > 0
	}
	return c >= 0
}

// nativeCompare compares what Go knows how to.
func (t *Thread) nativeCompare(op int, a, b Value) Value {
	switch x := a.(type) {
	case int64, *big.Int, float64, bool, complex128:
		return numCompare(op, a, b)
	case string:
		if y, ok := b.(string); ok {
			return ordered(op, strings.Compare(x, y))
		}
	case Bytes, *ByteArray, *memView:
		switch b.(type) {
		case Bytes, *ByteArray, *memView:
			if x, ok := a.(Bytes); ok {
				if y, ok := b.(Bytes); ok { // without a copy of either
					return ordered(op, strings.Compare(string(x), string(y)))
				}
			}
			return ordered(op, bytes.Compare(t.bytesOf(a), t.bytesOf(b)))
		}
	case *Tuple:
		if y, ok := b.(*Tuple); ok {
			return t.compareSeq(op, x.l, y.l)
		}
	case *List:
		if y, ok := b.(*List); ok {
			return t.compareSeq(op, x.l, y.l)
		}
	case *Dict:
		if y, ok := b.(*Dict); ok && (op == cmpEQ || op == cmpNE) {
			return t.dictEq(x, y) == (op == cmpEQ)
		}
	case *Set:
		if y, ok := b.(*Set); ok {
			return t.setCompare(op, x, y)
		}
	case *dictView:
		if x.kind != 'v' {
			switch y := b.(type) {
			case *dictView:
				if y.kind != 'v' {
					return t.setCompare(op, t.setOf(x), t.setOf(y))
				}
			case *Set:
				return t.setCompare(op, t.setOf(x), y)
			}
		}
	case Range:
		if y, ok := b.(Range); ok && (op == cmpEQ || op == cmpNE) {
			same := x.len() == y.len() && (x.len() == 0 || x.lo == y.lo && (x.len() == 1 || x.step == y.step))
			return same == (op == cmpEQ)
		}
	case *Slice:
		if y, ok := b.(*Slice); ok {
			return t.compareSeq(op, []Value{x.lo, x.hi, x.step}, []Value{y.lo, y.hi, y.step})
		}
	case *Method:
		if y, ok := b.(*Method); ok && (op == cmpEQ || op == cmpNE) {
			return (x.fn == y.fn && is(x.self, y.self)) == (op == cmpEQ)
		}
	case *alias:
		if y, ok := b.(*alias); ok && (op == cmpEQ || op == cmpNE) {
			return (t.eq(x.origin, y.origin) && t.eq(x.args, y.args) && x.star == y.star) == (op == cmpEQ)
		}
	case *union:
		if y, ok := b.(*union); ok && (op == cmpEQ || op == cmpNE) {
			return t.setCompare(op, t.setOf(x.args), t.setOf(y.args))
		}
	case *mapProxy:
		if op == cmpEQ || op == cmpNE {
			if y, ok := b.(*mapProxy); ok {
				b = y.d
			}
			return t.nativeCompare(op, x.d, b)
		}
	case operand:
		return x.compare(t, op, a, b)
	}
	if y, ok := b.(operand); ok {
		return y.compare(t, op, a, b)
	}
	return NotImplemented
}

func (t *Thread) compareSeq(op int, a, b []Value) Value {
	if len(a) != len(b) && (op == cmpEQ || op == cmpNE) {
		return op == cmpNE
	}
	for i := range min(len(a), len(b)) {
		if i >= len(a) || i >= len(b) {
			break
		}
		if i&63 == 0 {
			t.step(16)
		}
		if !t.eq(a[i], b[i]) {
			switch op {
			case cmpEQ:
				return false
			case cmpNE:
				return true
			}
			return t.compare(op, a[i], b[i])
		}
	}
	return ordered(op, cmpInt(len(a), len(b)))
}

func cmpInt(a, b int) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// contains is x in v.
func (t *Thread) contains(v, x Value) bool {
	switch c := v.(type) {
	case string:
		s, ok := base(x).(string)
		if !ok {
			t.raise(TypeError, "'in <string>' requires string as left operand, not %s", t.typeName(x))
		}
		t.step(len(c) / 64)
		return strings.Contains(c, s)
	case *List, *Tuple:
		found := false
		t.each(v, func(y Value) bool {
			t.step(1)
			found = is(x, y) || t.eq(y, x)
			return !found
		})
		return found
	case *Dict:
		_, ok := t.get(c, x)
		return ok
	case *Set:
		return t.has(c, t.freeze(x))
	case *mapProxy:
		return t.contains(c.d, x)
	case *dictView:
		switch c.kind {
		case 'k':
			_, ok := t.get(c.d, x)
			return ok
		case 'i':
			p, ok := x.(*Tuple)
			if !ok || len(p.l) != 2 {
				return false
			}
			y, ok := t.get(c.d, p.l[0])
			return ok && t.eq(y, p.l[1])
		}
	case Bytes, *ByteArray:
		n := t.intOf(x)
		if s, ok := c.(Bytes); ok { // without a copy
			if n == nil {
				if y, ok := x.(Bytes); ok {
					return strings.Contains(string(s), string(y))
				}
			} else if i := t.index(n); i >= 0 && i <= 255 {
				return strings.IndexByte(string(s), byte(i)) >= 0
			}
		}
		b := t.bytesOf(c)
		if n != nil {
			i := t.index(n)
			if i < 0 || i > 255 {
				t.raise(ValueError, "byte must be in range(0, 256)")
			}
			return bytes.IndexByte(b, byte(i)) >= 0
		}
		return bytes.Contains(b, t.bytesOf(x))
	case Range:
		if n, ok := x.(int64); ok {
			if c.step > 0 {
				return n >= c.lo && n < c.hi && (n-c.lo)%c.step == 0
			}
			return n <= c.lo && n > c.hi && (c.lo-n)%-c.step == 0
		}
	}
	if f := t.special(v, "__contains__"); f != nil {
		if f == None {
			t.raise(TypeError, "'%s' object is not a container", t.typeName(v))
		}
		return t.truth(t.callSpecial(f, v, x))
	}
	if t.special(v, "__iter__") == nil && t.special(v, "__getitem__") == nil {
		t.raise(TypeError, "argument of type '%s' is not iterable", t.typeName(v))
	}
	found := false
	t.each(v, func(y Value) bool { found = is(x, y) || t.eq(y, x); return !found })
	return found
}

// freeze lets a set be looked for in a set.
func (t *Thread) freeze(v Value) Value {
	if s, ok := v.(*Set); ok && !s.frozen {
		return &Set{d: s.d, frozen: true}
	}
	return v
}

// place resolves an index that may be negative.
func (t *Thread) place(i Value, n int, what string) int {
	j := t.indexFor(i, what)
	if j < 0 {
		j += int64(n)
	}
	if j < 0 || j >= int64(n) {
		if what == "bytes" {
			t.raise(IndexError, "index out of range")
		}
		t.raise(IndexError, "%s index out of range", t.cat(map[string]string{"str": "string"}[what], map[bool]string{true: what}[what != "str"]))
	}
	return int(j)
}

func (t *Thread) indexFor(i Value, what string) int64 {
	if n, ok := i.(int64); ok {
		return n
	}
	r := t.intOf(i)
	if r == nil {
		switch what {
		case "str":
			t.raise(TypeError, "string indices must be integers, not '%s'", t.typeName(i))
		case "bytes":
			t.raise(TypeError, "byte indices must be integers or slices, not %s", t.typeName(i))
		}
		t.raise(TypeError, "%s indices must be integers or slices, not %s", what, t.typeName(i))
	}
	return t.index(r)
}

// bounds resolves a slice of something n long.
func (t *Thread) bounds(s *Slice, n int) (lo, hi, step int) {
	num := func(v Value, def int) int {
		if v == None {
			return def
		}
		r := t.intOf(v)
		if r == nil {
			t.raise(TypeError, "slice indices must be integers or None or have an __index__ method")
		}
		if b, ok := r.(*big.Int); ok {
			if b.Sign() < 0 {
				return math.MinInt / 2
			}
			return math.MaxInt / 2
		}
		return int(max(math.MinInt/2, min(r.(int64), math.MaxInt/2)))
	}
	if step = num(s.step, 1); step == 0 {
		t.raise(ValueError, "slice step cannot be zero")
	}
	fix := func(v, low, high int) int {
		if v < 0 {
			v += n
		}
		return max(low, min(v, high))
	}
	if step > 0 {
		lo, hi = 0, n
		if s.lo != None {
			lo = fix(num(s.lo, 0), 0, n)
		}
		if s.hi != None {
			hi = fix(num(s.hi, n), 0, n)
		}
		return lo, max(lo, hi), step
	}
	lo, hi = n-1, -1
	if s.lo != None {
		lo = fix(num(s.lo, 0), -1, n-1)
	}
	if s.hi != None {
		hi = fix(num(s.hi, 0), -1, n-1)
	}
	return lo, min(lo, hi), step
}

func sliceLen(lo, hi, step int) int {
	if step > 0 {
		return max(0, (hi-lo+step-1)/step)
	}
	return max(0, (lo-hi-step-1)/-step)
}

func (t *Thread) cut(l []Value, s *Slice) []Value {
	lo, hi, step := t.bounds(s, len(l))
	if step == 1 {
		return t.clone(l[lo:hi])
	}
	out := t.values(sliceLen(lo, hi, step))
	for i := range out {
		out[i] = l[lo+i*step]
	}
	return out
}

func (t *Thread) cutBytes(b string, lo, hi, step int) string {
	if step == 1 {
		return b[lo:hi]
	}
	out := t.text()
	n := sliceLen(lo, hi, step)
	out.room(n)
	for i := range n {
		if out.b.WriteByte(b[lo+i*step]); i&(1<<14-1) == 0 {
			t.step(64)
		}
	}
	return out.String()
}

// item is v[k].
func (t *Thread) item(v, k Value) Value {
	switch x := v.(type) {
	case *List:
		if s, ok := k.(*Slice); ok {
			return &List{l: t.cut(x.l, s)}
		}
		return x.l[t.place(k, len(x.l), "list")]
	case *Tuple:
		if s, ok := k.(*Slice); ok {
			return &Tuple{l: t.cut(x.l, s)}
		}
		return x.l[t.place(k, len(x.l), "tuple")]
	case *Dict:
		if r, ok := t.get(x, k); ok {
			return r
		}
		t.throw(newExc(KeyError, k))
	case string:
		t.idx.of(t, x)
		if s, ok := k.(*Slice); ok {
			lo, hi, step := t.bounds(s, t.idx.n)
			if t.idx.ascii {
				return t.cutBytes(x, lo, hi, step)
			}
			if step == 1 {
				return x[t.idx.byteAt(lo):t.idx.byteAt(hi)]
			}
			b, idx := t.text(), t.idx // another thread may take the place of this one's
			for i, n := lo, sliceLen(lo, hi, step); n > 0; i, n = i+step, n-1 {
				at := idx.byteAt(i)
				_, w := firstRune(x[at:])
				b.add(x[at : at+w])
			}
			return b.String()
		}
		at := t.idx.byteAt(t.place(k, t.idx.n, "str"))
		_, w := firstRune(x[at:])
		return x[at : at+w]
	case Bytes:
		if s, ok := k.(*Slice); ok {
			lo, hi, step := t.b3(s, len(x))
			return Bytes(t.cutBytes(string(x), lo, hi, step))
		}
		return int64(x[t.place(k, len(x), "bytes")])
	case *ByteArray:
		if s, ok := k.(*Slice); ok {
			lo, hi, step := t.b3(s, len(x.b))
			if step == 1 {
				return &ByteArray{b: t.together(x.b[lo:hi])}
			}
			b := t.zeros(sliceLen(lo, hi, step))
			for i := range b {
				b[i] = x.b[lo+i*step]
			}
			return &ByteArray{b: b}
		}
		return int64(x.b[t.place(k, len(x.b), "bytearray")])
	case Range:
		n := x.len()
		if s, ok := k.(*Slice); ok {
			lo, hi, step := t.bounds(s, n)
			return Range{x.lo + int64(lo)*x.step, x.lo + int64(hi)*x.step, x.step * int64(step)}
		}
		return x.lo + int64(t.place(k, n, "range object"))*x.step
	case *Type:
		if m := x.meta; m != nil && m != typeT {
			if f := m.find("__getitem__"); f != nil {
				return t.callSpecial(f, x, k)
			}
		}
		if f := x.find("__class_getitem__"); f != nil {
			return t.call(t.bindTo(f, nil, x), []Value{k}, nil)
		}
		if x.builtin && (x == typeT || x.module != "builtins") {
			return t.makeAlias(x, k)
		}
		t.raise(TypeError, "type '%s' is not subscriptable", x.full())
	case *mapProxy:
		return t.item(x.d, k)
	case *alias:
		return t.substitute(x, k)
	}
	f := t.special(v, "__getitem__")
	if f == nil {
		t.raise(TypeError, "'%s' object is not subscriptable", t.typeName(v))
	}
	return t.callSpecial(f, v, k)
}

func (t *Thread) b3(s *Slice, n int) (lo, hi, step int) { return t.bounds(s, n) }

func (t *Thread) setItem(v, k, x Value) {
	switch o := v.(type) {
	case *List:
		if s, ok := k.(*Slice); ok {
			t.assignSlice(o, s, x)
			return
		}
		i := t.indexFor(k, "list")
		if i < 0 {
			i += int64(len(o.l))
		}
		if i < 0 || i >= int64(len(o.l)) {
			t.raise(IndexError, "list assignment index out of range")
		}
		o.l[i] = x
		return
	case *Dict:
		t.set(o, k, x)
		return
	case *ByteArray:
		if s, ok := k.(*Slice); ok {
			lo, hi, step := t.bounds(s, len(o.b))
			b := t.bytesOf(x)
			if step == 1 {
				o.b = t.together(o.b[:lo], b, o.b[hi:])
				return
			}
			if n := sliceLen(lo, hi, step); len(b) != n {
				t.raise(ValueError, "attempt to assign bytes of size %d to extended slice of size %d", len(b), n)
			}
			for i := range b {
				o.b[lo+i*step] = b[i]
			}
			return
		}
		i := t.place(k, len(o.b), "bytearray")
		n := t.index(x)
		if n < 0 || n > 255 {
			t.raise(ValueError, "byte must be in range(0, 256)")
		}
		o.b[i] = byte(n)
		return
	}
	f := t.special(v, "__setitem__")
	if f == nil {
		t.raise(TypeError, "'%s' object does not support item assignment", t.typeName(v))
	}
	t.callSpecial(f, v, k, x)
}

func (t *Thread) assignSlice(o *List, s *Slice, x Value) {
	lo, hi, step := t.bounds(s, len(o.l))
	var l []Value
	if t.special(x, "__iter__") == nil && t.special(x, "__getitem__") == nil {
		if step == 1 {
			t.raise(TypeError, "can only assign an iterable")
		}
		t.raise(TypeError, "must assign iterable to extended slice")
	}
	l = t.list(x)
	if step == 1 {
		o.l = t.joined(o.l[:lo], l, o.l[hi:])
		return
	}
	if n := sliceLen(lo, hi, step); len(l) != n {
		t.raise(ValueError, "attempt to assign sequence of size %d to extended slice of size %d", len(l), n)
	}
	for i := range l {
		o.l[lo+i*step] = l[i]
	}
}

func (t *Thread) delItem(v, k Value) {
	switch o := v.(type) {
	case *List:
		if s, ok := k.(*Slice); ok {
			lo, hi, step := t.bounds(s, len(o.l))
			if step == 1 {
				o.l = t.joined(o.l[:lo], o.l[hi:])
				return
			}
			n := sliceLen(lo, hi, step)
			if step < 0 && n > 0 {
				lo, step = lo+(n-1)*step, -step
			}
			l := t.values(len(o.l) - n)[:0]
			for i, y := range o.l {
				if i < lo || i >= lo+n*step || (i-lo)%step != 0 {
					l = t.push(l, y)
				}
			}
			o.l = l
			return
		}
		i := t.indexFor(k, "list")
		if i < 0 {
			i += int64(len(o.l))
		}
		if i < 0 || i >= int64(len(o.l)) {
			t.raise(IndexError, "list assignment index out of range")
		}
		t.step((len(o.l) - int(i)) / 256)
		o.l = slices.Delete(o.l, int(i), int(i)+1)
		return
	case *Dict:
		if _, ok := t.del(o, k); !ok {
			t.throw(newExc(KeyError, k))
		}
		return
	case *ByteArray:
		if s, ok := k.(*Slice); ok {
			if lo, hi, step := t.bounds(s, len(o.b)); step == 1 {
				o.b = t.together(o.b[:lo], o.b[hi:])
				return
			}
		}
		i := t.place(k, len(o.b), "bytearray")
		o.b = slices.Delete(o.b, i, i+1)
		return
	}
	f := t.special(v, "__delitem__")
	if f == nil {
		t.raise(TypeError, "'%s' object doesn't support item deletion", t.typeName(v))
	}
	t.callSpecial(f, v, k)
}
