package py

import (
	"fmt"
	"math/big"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
)

func sprintf(format string, a ...any) string {
	if len(a) == 0 {
		return format
	}
	return fmt.Sprintf(format, a...)
}

// Type is a class. Those of Go's are shared by all programs and never change.
type Type struct {
	name, qual string
	module     string
	bases, mro []*Type
	dict       *Dict
	meta       *Type
	builtin    bool
	layout     *Type // the builtin type whose value instances hold in val, or nil
	hasDict    bool
	final      bool // cannot be a base
	doc        string
	// make is __new__: it makes a value of the type, or for a class below it what goes into val.
	make func(t *Thread, a []Value, kw *Kw) Value
	subs []*Type
	abc  *abcData

	seen  map[string]Value // what find found
	stamp uint64
	was   int64
	mark
}

// changes counts what is done to classes, so that they know when what they remember is out of date.
var changes atomic.Uint64

// maxSeen is how many names a class remembers.
const maxSeen = 1024

// find looks a name up in the class and those it comes from. It returns nil when there is none.
func (c *Type) find(name string) Value {
	if c.builtin {
		for _, k := range c.mro {
			if v, ok := k.dict.Str(name); ok {
				return v
			}
		}
		return nil
	}
	if now := changes.Load(); c.stamp != now || c.seen == nil {
		c.seen, c.stamp = map[string]Value{}, now
	}
	if v, ok := c.seen[name]; ok {
		return v
	}
	if len(c.seen) >= maxSeen {
		clear(c.seen)
	}
	var v Value
	for _, k := range c.mro {
		if x, ok := k.dict.Str(name); ok {
			v = x
			break
		}
	}
	if len(name) < 256 {
		c.seen[name] = v
	}
	return v
}

func (c *Type) is(of *Type) bool {
	return c == of || slices.Contains(c.mro, of)
}

// full is the name with the module, as in a repr.
func (c *Type) full() string {
	if m := c.mod(); m != "" && m != "builtins" {
		return m + "." + c.qual
	}
	return c.qual
}

func (c *Type) mod() string {
	if c.builtin {
		return c.module
	}
	if m, ok := c.dict.Str("__module__"); ok {
		s, _ := m.(string)
		return s
	}
	return "builtins"
}

// objectType is a function because every other type is made with it.
var objectType = sync.OnceValue(func() *Type {
	o := &Type{name: "object", qual: "object", module: "builtins", dict: NewDict(), builtin: true}
	o.mro = []*Type{o}
	return o
})

// newType makes a type of Go's. Without bases it comes from object.
// builtinTypes are those made before the first program runs.
var (
	builtinTypes []*Type
	sealed       atomic.Bool
)

func newType(name string, bases ...*Type) *Type {
	c := &Type{name: name, qual: name, module: "builtins", dict: NewDict(), builtin: true, bases: bases, hasDict: true}
	if !sealed.Load() {
		builtinTypes = append(builtinTypes, c)
	}
	if i := strings.LastIndexByte(name, '.'); i > 0 {
		c.module, c.name, c.qual = name[:i], name[i+1:], name[i+1:]
	}
	if bases == nil {
		c.bases = []*Type{objectType()}
	}
	c.mro = []*Type{c}
	if len(c.bases) > 0 {
		c.layout = c.bases[0].layout
		c.mro = append(c.mro, c.bases[0].mro...)
	}
	for _, b := range c.bases {
		b.subs = append(b.subs, c)
	}
	return c
}

// holding is newType for one whose instances are Go values, which go into val for a class below it.
func holding(name string, bases ...*Type) *Type {
	c := newType(name, bases...)
	c.layout = c
	return c
}

// Builtin is a function of Go's. In a type it is a method, whose first argument is the object.
type Builtin struct {
	name  string
	typ   *Type
	mod   string
	par   *spec
	doc   string
	fn    func(t *Thread, a []Value) Value
	raw   func(t *Thread, a []Value, kw *Kw) Value
	whole bool                     // self stays an instance of the class below
	dup   func(c *copier) *Builtin // makes it again for a child of os.fork, if it holds a value of the program
}

// Kw are the arguments given by keyword.
type Kw struct {
	k []string
	v []Value
}

func (k *Kw) get(name string) Value {
	if k != nil {
		for i, s := range k.k {
			if s == name {
				return k.v[i]
			}
		}
	}
	return nil
}

func (k *Kw) len() int {
	if k == nil {
		return 0
	}
	return len(k.k)
}

// spec are the parameters of a Builtin. It is written as in Python, with "x=" for one that may be left out, which is
// nil then.
type spec struct {
	text  string
	names []string
	opt   []bool
	only  int // so many cannot be given by keyword
	pos   int // so many can be given by position
	need  int
	star  bool // the rest of the positional ones, as a tuple after the named ones
}

func newSpec(s string) *spec {
	p := &spec{text: s, pos: -1}
	for f := range strings.SplitSeq(s, ",") {
		switch f = strings.TrimSpace(f); {
		case f == "":
		case f == "/":
			p.only = len(p.names)
		case f == "*":
			p.pos = len(p.names)
		case f[0] == '*':
			p.pos, p.star = len(p.names), true
		default:
			name, opt := strings.CutSuffix(f, "=")
			p.names, p.opt = append(p.names, name), append(p.opt, opt)
			if !opt {
				p.need = len(p.names)
			}
		}
	}
	if p.pos < 0 {
		p.pos = len(p.names)
	}
	return p
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

// bind puts arguments in their places. skip is 1 for a method, whose first one messages do not count.
func (b *Builtin) bind(t *Thread, a []Value, kw *Kw, skip int) []Value {
	p := b.par
	if kw == nil && len(a) == len(p.names) && !p.star && len(a) <= p.pos {
		return a
	}
	name := b.name
	out := t.values(len(p.names) + 1)[:len(p.names)]
	n := copy(out[:p.pos], a)
	if len(a) > p.pos && !p.star {
		most, got := p.pos-skip, len(a)-skip
		switch {
		case most <= 0 && len(p.names) == p.pos:
			t.raise(TypeError, "%s() takes no arguments (%d given)", name, got)
		case p.need == p.pos && p.only == len(p.names) && most == 1:
			t.raise(TypeError, "%s() takes exactly one argument (%d given)", name, got)
		case p.only == len(p.names) && p.need == p.pos:
			t.raise(TypeError, "%s expected %d argument%s, got %d", name, most, plural(most), got)
		case p.only == len(p.names):
			t.raise(TypeError, "%s expected at most %d argument%s, got %d", name, most, plural(most), got)
		}
		t.raise(TypeError, "%s() takes at most %d argument%s (%d given)", name, most, plural(most), got)
	}
	strange := ""
	if kw != nil {
		for i, k := range kw.k {
			j := slices.Index(p.names, k)
			if j < p.only {
				if p.only == len(p.names) && !p.star {
					t.raise(TypeError, "%s() takes no keyword arguments", b.title())
				}
				if strange == "" {
					strange = k
				}
				continue
			}
			if out[j] != nil {
				t.raise(TypeError, "argument for %s() given by name ('%s') and position (%d)", name, k, j+1-skip)
			}
			out[j] = kw.v[i]
		}
	}
	for i := n; i < p.need; i++ {
		if out[i] == nil && !p.opt[i] {
			least, got := p.need-skip, len(a)-skip
			switch {
			case p.only == len(p.names) && p.need == p.pos && least == 1:
				t.raise(TypeError, "%s() takes exactly one argument (%d given)", b.title(), got)
			case p.only == len(p.names) && p.need == p.pos:
				t.raise(TypeError, "%s expected %d argument%s, got %d", name, least, plural(least), got)
			case p.only == len(p.names):
				t.raise(TypeError, "%s expected at least %d argument%s, got %d", name, least, plural(least), got)
			}
			t.raise(TypeError, "%s() missing required argument '%s' (pos %d)", name, p.names[i], i+1-skip)
		}
	}
	if strange != "" {
		if name == "sorted" { // which hands them on
			name = "sort"
		}
		t.raise(TypeError, "'%s' is an invalid keyword argument for %s()", strange, name)
	}
	if p.star {
		out = append(out, NewTuple(t.clone(a[min(len(a), p.pos):])...))
	}
	return out
}

// title is the name as messages about calls have it.
func (b *Builtin) title() string {
	if b.typ != nil && !strings.HasPrefix(b.name, "__") {
		return b.typ.name + "." + b.name
	}
	return b.name
}

func (b *Builtin) call(t *Thread, a []Value, kw *Kw) Value {
	skip := 0
	if b.typ != nil {
		skip = 1
		if len(a) == 0 {
			t.raise(TypeError, "unbound method %s.%s() needs an argument", b.typ.name, b.name)
		}
		if self := a[0]; !b.whole {
			fits := b.typ == objectT || t.typeOf(self).is(b.typ)
			if o, ok := self.(*Object); ok && o.val != nil {
				a = t.clone(a)
				a[0] = o.val
			}
			if !fits {
				t.raise(TypeError, "descriptor '%s' for '%s' objects doesn't apply to a '%s' object", b.name, b.typ.name, t.typeOf(self).name)
			}
		} else if b.typ != objectT && !t.typeOf(self).is(b.typ) {
			t.raise(TypeError, "descriptor '%s' requires a '%s' object but received a '%s'", b.name, b.typ.name, t.typeOf(self).name)
		}
	}
	if b.raw != nil {
		r := b.raw(t, a, kw)
		runtime.KeepAlive(a) // what is waited for is in use
		return r
	}
	r := b.fn(t, b.bind(t, a, kw, skip))
	runtime.KeepAlive(a)
	return r
}

// def adds a method. par has the parameters after self.
func (c *Type) def(name, par string, fn func(t *Thread, a []Value) Value) *Builtin {
	if par == "" {
		par = "self, /"
	} else if strings.Contains(par, "/") {
		par = "self, " + par
	} else {
		par = "self, /, " + par
	}
	b := &Builtin{name: name, typ: c, par: newSpec(par), fn: fn}
	c.dict.SetStr(name, b)
	return b
}

// defRaw adds a method that looks at its arguments itself.
func (c *Type) defRaw(name string, fn func(t *Thread, a []Value, kw *Kw) Value) *Builtin {
	b := &Builtin{name: name, typ: c, raw: fn}
	c.dict.SetStr(name, b)
	return b
}

// static adds a static method, and class one that gets the class.
func (c *Type) static(name, par string, fn func(t *Thread, a []Value) Value) {
	c.dict.SetStr(name, &StaticMethod{fn: &Builtin{name: name, par: newSpec(par), fn: fn}})
}

func (c *Type) class(name, par string, fn func(t *Thread, a []Value) Value) {
	if par != "" {
		par = "cls, " + par
	} else {
		par = "cls, /"
	}
	c.dict.SetStr(name, &ClassMethod{fn: &Builtin{name: name, par: newSpec(par), fn: fn}})
}

// getset is an attribute of Go's.
type getset struct {
	name string
	typ  *Type
	get  func(t *Thread, self Value) Value
	set  func(t *Thread, self, v Value) // v is nil when it is deleted
	slot bool                           // it is one of __slots__
}

func (c *Type) attr(name string, get func(t *Thread, self Value) Value) *getset {
	g := &getset{name: name, typ: c, get: get}
	c.dict.SetStr(name, g)
	return g
}

// fn makes a function of a module.
func fn(name, par string, f func(t *Thread, a []Value) Value) *Builtin {
	return &Builtin{name: name, par: newSpec(par), fn: f}
}

func rawFn(name string, f func(t *Thread, a []Value, kw *Kw) Value) *Builtin {
	return &Builtin{name: name, raw: f}
}

// The types. What they can do is in the files named after them.
var (
	objectT   = objectType()
	typeT     = newType("type")
	noneTT    = newType("NoneType")
	notImplTT = newType("NotImplementedType")
	ellipsisT = newType("ellipsis")
	intT      = holding("int")
	boolT     = newType("bool", intT)
	floatT    = holding("float")
	complexT  = holding("complex")
	strT      = holding("str")
	bytesT    = holding("bytes")
	byteArrT  = holding("bytearray")
	memViewT  = newType("memoryview")
	tupleT    = holding("tuple")
	listT     = holding("list")
	dictT     = holding("dict")
	setT      = holding("set")
	frozenT   = holding("frozenset")
	rangeT    = newType("range")
	sliceT    = newType("slice")
	funcT     = newType("function")
	methodT   = newType("method")
	builtinT  = newType("builtin_function_or_method")
	methDescT = newType("method_descriptor")
	wrapDescT = newType("wrapper_descriptor")
	getsetT   = newType("getset_descriptor")
	memberT   = newType("member_descriptor")
	propertyT = holding("property")
	staticT   = holding("staticmethod")
	classMT   = holding("classmethod")
	moduleT   = holding("module")
	codeT     = newType("code")
	frameT    = newType("frame")
	tbT       = newType("traceback")
	genT      = newType("generator")
	coroT     = newType("coroutine")
	asyncGenT = newType("async_generator")
	proxyT    = newType("mappingproxy")
	superT    = newType("super")
	cellT     = newType("cell")
	aliasT    = newType("types.GenericAlias")
	unionT    = newType("types.UnionType")
	keysT     = newType("dict_keys")
	valuesT   = newType("dict_values")
	itemsT    = newType("dict_items")
)

func init() {
	typeT.meta = typeT
	objectT.mro = []*Type{objectT}
	for _, c := range []*Type{objectT, noneTT, notImplTT, ellipsisT, intT, boolT, floatT, complexT, strT, bytesT, byteArrT, tupleT, listT, dictT, setT, frozenT, rangeT, sliceT, memViewT} {
		c.hasDict = false
	}
	for _, c := range []*Type{noneTT, notImplTT, ellipsisT, boolT, memViewT, rangeT, sliceT, funcT, methodT, builtinT, genT, coroT, codeT, frameT, tbT, cellT, unionT, proxyT, asyncGenT, keysT, valuesT, itemsT} {
		c.final = true
	}
}

// typed is a value of Go's that knows its type.
type typed interface{ pyType() *Type }

func (t *Thread) typeOf(v Value) *Type {
	switch x := v.(type) {
	case string:
		return strT
	case int64, *big.Int:
		return intT
	case *Object:
		return x.cls
	case noneT:
		return noneTT
	case bool:
		return boolT
	case float64:
		return floatT
	case *Tuple:
		return tupleT
	case *List:
		return listT
	case *Dict:
		return dictT
	case *Type:
		if x.meta != nil {
			return x.meta
		}
		return typeT
	case *Function:
		return funcT
	case *Method:
		if _, ok := x.fn.(*Builtin); ok {
			return builtinT
		}
		return methodT
	case *Builtin:
		if x.typ == nil {
			return builtinT
		}
		if strings.HasPrefix(x.name, "__") && strings.HasSuffix(x.name, "__") {
			return wrapDescT
		}
		return methDescT
	case Bytes:
		return bytesT
	case *Set:
		if x.frozen {
			return frozenT
		}
		return setT
	case *Module:
		return moduleT
	case *Iter:
		return x.typ
	case *Gen:
		return x.typ
	case typed:
		return x.pyType()
	case *ByteArray:
		return byteArrT
	case Range:
		return rangeT
	case *Slice:
		return sliceT
	case complex128:
		return complexT
	case *dictView:
		switch x.kind {
		case 'k':
			return keysT
		case 'v':
			return valuesT
		}
		return itemsT
	case *Property:
		return propertyT
	case *StaticMethod:
		return staticT
	case *ClassMethod:
		return classMT
	case *getset:
		if x.slot {
			return memberT
		}
		return getsetT
	case *super:
		return superT
	case *Code:
		return codeT
	case *Frame:
		return frameT
	case *Traceback:
		return tbT
	case *mapProxy:
		return proxyT
	case *cell:
		return cellT
	case *memView:
		return memViewT
	case *alias:
		return aliasT
	case *union:
		return unionT
	case notImplT:
		return notImplTT
	case ellipsis:
		return ellipsisT
	case *Exc:
		return x.cls
	}
	panic(fmt.Sprintf("py: no type for %T", v))
}

func (t *Thread) typeName(v Value) string { return t.typeOf(v).name }

// isA is isinstance without the parts that a class can change.
func (t *Thread) isA(v Value, c *Type) bool { return t.typeOf(v).is(c) }

// linearize finds the order in which a class and its bases are searched.
func (t *Thread) linearize(c *Type) []*Type {
	var seqs [][]*Type
	for _, b := range c.bases {
		seqs = push(t, seqs, clone(t, b.mro))
	}
	seqs = append(seqs, clone(t, c.bases))
	out := []*Type{c}
	for {
		seqs = slices.DeleteFunc(seqs, func(s []*Type) bool { return len(s) == 0 })
		if len(seqs) == 0 {
			return out
		}
		var next *Type
	search:
		for _, s := range seqs {
			for _, o := range seqs {
				if slices.Contains(o[1:], s[0]) {
					continue search
				}
			}
			next = s[0]
			break
		}
		if next == nil {
			var names []string
			for _, b := range c.bases {
				names = push(t, names, b.name)
			}
			t.raise(TypeError, "Cannot create a consistent method resolution\norder (MRO) for bases %s", t.joinedBy(names, ", "))
		}
		out = push(t, out, next)
		for i, s := range seqs {
			if s[0] == next {
				seqs[i] = s[1:]
			}
		}
	}
}
