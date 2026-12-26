// Package js runs programs for node on a pretend machine: the lines that people try one out with, and the scripts that
// they bring. Files, processes and the network are those of package unix, so nothing of it reaches the real ones. It is
// the language as people write it and the modules of node that such programs use, not all of either: what is not there is
// not a function, or a module that cannot be found, and the program ends as one does in node for that.
//
// A program is compiled to instructions for a machine whose state is all data. So what it holds can be weighed at any
// moment, and a generator is no more than a frame that waits.
package js

import (
	"context"
	"math/big"
	"slices"
	"strconv"
	"time"

	"github.com/the-it-dept/honeypot/internal/cmds/core/unix"
	"github.com/the-it-dept/honeypot/internal/shell"
)

// Host is what a program is told about the machine that it is on, and who is told about the program.
type Host struct {
	Ctx     context.Context
	Sh      *shell.Proc
	Node    string // the version, as v22.21.1
	Now     func() time.Time
	Up      func() time.Duration
	Release string            // of the kernel
	Version string            // of the kernel, as uname -v has it
	Code    func(src string)  // is told of code made at run time
	Unknown func(what string) // is told of what this package cannot do
	// Fetch is asked for the answer to a web request, and with no method is only told of an address.
	Fetch func(ctx context.Context, method, url string, head map[string]string, body []byte) unix.Answer
	// SQL runs statements on a database for node:sqlite: a request and its answer are JSON.
	SQL      func(ctx context.Context, request string) (answer string)
	Seed     uint64
	Zone     func(name string) *time.Location // by a name of the tz database, or nil
	Hostname string
	Flags    []string // the options of node itself that it was started with
}

// A value is nil for undefined, null, a bool, a float64, a string, a *Symbol, a *big.Int or an *Object. A string is
// UTF-8, in which half of a surrogate pair stands as three bytes of its own.
type (
	nullT  struct{}
	holeT  struct{} // an element that an array has not
	unsetT struct{} // a variable before its let

	// Symbol is a symbol.
	Symbol struct{ desc string }

	// key is the name of a property: a string, or a symbol. The names of private members have the symbol private.
	key struct {
		s string
		y *Symbol
	}
	prop struct {
		k        key
		v        any
		get, set *Object
		f        uint8
	}

	// Object is an object of any class.
	Object struct {
		class string
		proto *Object
		props []prop
		index map[key]int32 // of props, once they are many
		arr   []any         // the elements of an array
		in    any           // what the class has inside
		fixed uint8         // see noNew
		at    uint32        // the walk that saw it last
	}
)

var (
	null    = nullT{}
	hole    = holeT{}
	unset   = unsetT{}
	private = &Symbol{"private"}
)

// What a property may.
const (
	fEnum = 1 << iota
	fConf
	fWrite
	fAcc // it has functions in place of a value
	fAll = fEnum | fConf | fWrite
	fHid = fConf | fWrite // as methods are
)

// What an object may no longer.
const (
	noNew = 1 << iota
	noDelete
	noWrite
)

func k(s string) key { return key{s: s} }

// index is the number that a name is, if it is one of an element.
func index(s string) (int, bool) {
	if len(s) == 0 || len(s) > 10 || s[0] == '0' && len(s) > 1 {
		return 0, false
	}
	n := 0
	for i := range len(s) {
		c := s[i]
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + int(c-'0')
	}
	return n, n < 1<<32-1
}

func (o *Object) isArray() bool { return o.class == "Array" }

func (o *Object) find(k key) int {
	if o.index != nil {
		if i, ok := o.index[k]; ok {
			return int(i)
		}
		return -1
	}
	for i := range o.props {
		if o.props[i].k == k {
			return i
		}
	}
	return -1
}

// own is a property of the object's own.
func (in *Interp) own(o *Object, k key) (prop, bool) {
	if x := proxyOf(o); x != nil {
		return in.proxyOwn(x, k)
	}
	if k.y == nil && (o.arr != nil || o.in != nil || o.isArray()) {
		if p, ok := in.special(o, k); ok {
			return p, true
		}
	}
	if i := o.find(k); i >= 0 {
		if t, ok := o.props[i].v.(traced); ok {
			o.props[i].v = in.headline(o) + in.placed(string(t), o)
		}
		return o.props[i], true
	}
	return prop{}, false
}

// traced is the property stack of an error that nobody has looked at yet: its first line has the name that the error has
// by then.
type traced string

// special are the properties that are not in the list: elements, lengths, and what a function has.
func (in *Interp) special(o *Object, k key) (prop, bool) {
	if o.isArray() {
		if k.s == "length" {
			return prop{k: k, v: float64(len(o.arr)), f: fWrite}, true
		}
		if i, ok := index(k.s); ok {
			if i < len(o.arr) && o.arr[i] != hole {
				return prop{k: k, v: o.arr[i], f: o.elementFlags()}, true
			}
			return prop{}, false
		}
		return prop{}, false
	}
	switch x := o.in.(type) {
	case *view:
		if i, ok := index(k.s); ok {
			if i < x.n {
				return prop{k: k, v: x.get(i), f: fAll}, true
			}
			return prop{}, false
		}
	case string:
		if k.s == "length" {
			return prop{k: k, v: float64(in.length(x))}, true
		}
		if i, ok := index(k.s); ok && i < in.length(x) {
			return prop{k: k, v: in.charAt(x, i), f: fEnum}, true
		}
	case *fn:
		if o.find(k) >= 0 {
			return prop{}, false
		}
		switch k.s {
		case "name":
			if !x.noName {
				return prop{k: k, v: x.name, f: fConf}, true
			}
		case "length":
			return prop{k: k, v: float64(x.length), f: fConf}, true
		case "prototype":
			if x.c != nil && !x.c.arrow && !x.c.method && (!x.c.async || x.c.gen) {
				p := in.object()
				if x.c.gen {
					p.proto = in.p.generator
					if x.c.async {
						p.proto = in.p.asyncGenerator
					}
				} else {
					p.put(kConstructor, o, fHid)
				}
				o.put(k, p, fWrite)
				return prop{k: k, v: p, f: fWrite}, true
			}
		}
	}
	return prop{}, false
}

func (o *Object) elementFlags() uint8 {
	f := uint8(fAll)
	if o.fixed&noDelete != 0 {
		f &^= fConf
	}
	if o.fixed&noWrite != 0 {
		f &^= fWrite
	}
	return f
}

// put makes a property or changes it, whatever it may.
func (o *Object) put(k key, v any, f uint8) {
	if i := o.find(k); i >= 0 {
		o.props[i] = prop{k: k, v: v, f: f}
		return
	}
	o.add(prop{k: k, v: v, f: f})
}

func (o *Object) add(p prop) {
	o.props = append(o.props, p)
	if o.index != nil {
		o.index[p.k] = int32(len(o.props) - 1) //nolint:gosec // charged for
	} else if len(o.props) > 12 {
		o.index = make(map[key]int32, 2*len(o.props))
		for i := range o.props {
			o.index[o.props[i].k] = int32(i) //nolint:gosec // as above
		}
	}
}

func (o *Object) drop(i int) {
	o.props = slices.Delete(o.props, i, i+1)
	if o.index != nil {
		o.index = make(map[key]int32, len(o.props))
		for i := range o.props {
			o.index[o.props[i].k] = int32(i) //nolint:gosec // as above
		}
	}
}

// keys are the names of an object's own properties in their order: numbers first.
func (in *Interp) keys(o *Object, hidden, symbols bool) (l []key) {
	if x := proxyOf(o); x != nil {
		return in.proxyKeys(x, hidden, symbols)
	}
	n := 0
	switch x := o.in.(type) {
	case *view:
		n = x.n
	case string:
		n = in.length(x)
	}
	if o.isArray() {
		n = len(o.arr)
	}
	in.charge(24 * (n + len(o.props)))
	for i := range n {
		if o.isArray() && o.arr[i] == hole {
			continue
		}
		l = append(l, key{s: strconv.Itoa(i)})
	}
	first := len(l)
	if hidden && (o.isArray() || n > 0 && o.class == "String") {
		l = append(l, k("length"))
	}
	if _, ok := o.in.(*fn); ok && hidden {
		for _, s := range []string{"length", "name", "prototype"} {
			if o.find(k(s)) < 0 {
				if _, ok := in.own(o, k(s)); ok && s != "prototype" {
					l = append(l, k(s))
				}
			}
		}
	}
	var nums []int
	for _, p := range o.props {
		if i, ok := index(p.k.s); ok && p.k.y == nil && (hidden || p.f&fEnum != 0) {
			nums = append(nums, i)
		}
	}
	if len(nums) > 0 {
		slices.Sort(nums)
		more := make([]key, 0, len(nums))
		for _, i := range nums {
			more = append(more, key{s: strconv.Itoa(i)})
		}
		l = slices.Insert(l, first, more...)
	}
	for _, p := range o.props {
		if _, ok := index(p.k.s); !ok && p.k.y == nil && (hidden || p.f&fEnum != 0) {
			l = append(l, p.k)
		}
	}
	if symbols {
		for _, p := range o.props {
			if p.k.y != nil && p.k.y != private && (hidden || p.f&fEnum != 0) {
				l = append(l, p.k)
			}
		}
	}
	return l
}

// protoOf is where to look for the properties of a value that is no object.
func (in *Interp) protoOf(v any) *Object {
	switch x := v.(type) {
	case *Object:
		return x.proto
	case string:
		return in.p.str
	case float64:
		return in.p.num
	case bool:
		return in.p.boolean
	case *big.Int:
		return in.p.bigint
	case *Symbol:
		return in.p.symbol
	}
	return nil
}

// get is v[k].
func (in *Interp) get(v any, k key) any {
	o, ok := v.(*Object)
	if !ok {
		switch x := v.(type) {
		case string:
			if k.y == nil {
				if k.s == "length" {
					return float64(in.length(x))
				}
				if i, ok := index(k.s); ok {
					if i < in.length(x) {
						return in.charAt(x, i)
					}
					return nil
				}
			}
		case nil, nullT:
			panic(in.typeError("Cannot read properties of " + plain(v) + " (reading '" + name(k) + "')"))
		}
		o = in.protoOf(v)
	}
	for hops := 0; o != nil; o = o.proto {
		if x := proxyOf(o); x != nil {
			return in.proxyGet(x, k, v)
		}
		if p, ok := in.own(o, k); ok {
			if p.f&fAcc == 0 {
				return p.v
			}
			if p.get == nil {
				return nil
			}
			return in.call(p.get, v)
		}
		if x, ok := o.in.(*view); ok && k.y == nil && x != nil {
			if _, is := index(k.s); is {
				return nil
			}
		}
		if hops++; hops > 1000 {
			break
		}
	}
	return nil
}

// element is v[i] for any i.
func (in *Interp) element(v, i any) any {
	if f, ok := i.(float64); ok {
		if n := int(f); float64(n) == f && n >= 0 {
			switch x := v.(type) {
			case *Object:
				if x.isArray() {
					if n < len(x.arr) && x.arr[n] != hole {
						return x.arr[n]
					}
				} else if w, ok := x.in.(*view); ok {
					if n < w.n {
						return w.get(n)
					}
					return nil
				}
			case string:
				if n < in.length(x) {
					return in.charAt(x, n)
				}
				return nil
			}
		}
	}
	if v == nil || v == null {
		which := ""
		if isObject(i) {
			which = in.brief2(i)
		} else {
			which = name(in.key(i))
		}
		panic(in.typeError("Cannot read properties of " + plain(v) + " (reading '" + which + "')"))
	}
	return in.get(v, in.key(i))
}

const maxSlots = 4 << 20 // elements of one array

// set is v[k] = x.
func (in *Interp) set(v any, k key, x any) {
	o, ok := v.(*Object)
	if !ok {
		if s, ok := v.(string); ok && in.f != nil && in.f.c != nil && in.f.c.strict {
			if i, ok := index(k.s); k.y == nil && (k.s == "length" || ok && i < in.length(s)) {
				panic(in.typeError("Cannot assign to read only property '" + k.s + "' of string '" + s[:min(len(s), 1000)] + "'"))
			}
			panic(in.typeError("Cannot create property '" + name(k) + "' on string '" + s[:min(len(s), 1000)] + "'"))
		}
		if v == nil || v == null {
			panic(in.typeError("Cannot set properties of " + plain(v) + " (setting '" + name(k) + "')"))
		}
		return
	}
	strict := in.f != nil && in.f.c != nil && in.f.c.strict
	if q := proxyOf(o); q != nil {
		in.proxySet(q, k, x, v, strict)
		return
	}
	if o.isArray() && k.y == nil {
		if i, ok := index(k.s); ok {
			in.setAt(o, i, x)
			return
		}
		if k.s == "length" {
			in.setLength(o, x)
			return
		}
	}
	if w, ok := o.in.(*view); ok && k.y == nil {
		if i, ok := index(k.s); ok {
			if n := in.numeric(w, x); i < w.n {
				w.set(i, n)
			}
			return
		}
	}
	if i := o.find(k); i >= 0 {
		p := &o.props[i]
		switch {
		case p.f&fAcc != 0:
			if p.set == nil {
				if strict {
					panic(in.typeError("Cannot set property " + name(k) + " of " + in.brief(o) + " which has only a getter"))
				}
				return
			}
			in.call(p.set, v, x)
		case p.f&fWrite == 0 || o.fixed&noWrite != 0:
			if strict {
				panic(in.typeError("Cannot assign to read only property '" + name(k) + "' of object '" + in.brief(o) + "'"))
			}
		default:
			if p.v = x; o == in.env {
				p.v = in.str(x)
			}
		}
		return
	}
	for q := o.proto; q != nil; q = q.proto {
		if y := proxyOf(q); y != nil {
			in.proxySet(y, k, x, v, strict)
			return
		}
		if i := q.find(k); i >= 0 {
			if p := &q.props[i]; p.f&fAcc != 0 {
				if p.set != nil {
					in.call(p.set, v, x)
				} else if strict {
					panic(in.typeError("Cannot set property " + name(k) + " of " + in.brief(o) + " which has only a getter"))
				}
				return
			}
			break
		}
	}
	if f, ok := o.in.(*fn); ok && k.y == nil && (k.s == "name" || k.s == "length") && !f.noName {
		return
	}
	in.define(o, prop{k: k, v: x, f: fAll}, strict)
}

// define makes a property that was not there, if the object lets it.
func (in *Interp) define(o *Object, p prop, strict bool) {
	if o.fixed&noNew != 0 {
		if strict {
			panic(in.typeError("Cannot add property " + name(p.k) + ", object is not extensible"))
		}
		return
	}
	if o == in.env {
		p.v = in.str(p.v)
	}
	in.charge(96)
	o.add(p)
}

// setAt is o[i] = x for an array.
func (in *Interp) setAt(o *Object, i int, x any) {
	switch {
	case o.fixed&noWrite != 0 || i >= len(o.arr) && o.fixed&noNew != 0:
		if in.f != nil && in.f.c != nil && in.f.c.strict {
			panic(in.typeError("Cannot assign to read only property '" + strconv.Itoa(i) + "' of object '[object Array]'"))
		}
	case i < len(o.arr):
		o.arr[i] = x
	default:
		in.stretch(o, i)
		in.append(o, x)
	}
}

func (in *Interp) append(o *Object, l ...any) {
	in.grow(len(o.arr), len(o.arr)+len(l))
	o.arr = append(o.arr, l...)
}

func (in *Interp) grow(from, to int) {
	if to > maxSlots {
		panic(outOfMemory{})
	}
	in.charge(24 * (to - from))
}

// stretch makes an array longer.
func (in *Interp) stretch(o *Object, n int) {
	if n <= len(o.arr) {
		return
	}
	in.grow(len(o.arr), n)
	for len(o.arr) < n {
		o.arr = append(o.arr, hole)
	}
}

func (in *Interp) setLength(o *Object, x any) {
	f := in.num(x)
	if f < 0 || f != float64(uint32(f)) {
		panic(in.rangeError("Invalid array length"))
	}
	n := int(f)
	if o.fixed&noWrite != 0 {
		return
	}
	if n < len(o.arr) {
		clear(o.arr[n:])
		o.arr = o.arr[:n]
		return
	}
	in.stretch(o, n)
}

// remove is delete v[k].
func (in *Interp) remove(v any, k key) bool {
	o, ok := v.(*Object)
	if !ok {
		if v == nil || v == null {
			panic(in.typeError("Cannot convert undefined or null to object"))
		}
		return true
	}
	if x := proxyOf(o); x != nil {
		return in.proxyRemove(x, k, in.f != nil && in.f.c != nil && in.f.c.strict)
	}
	no := func() bool {
		if in.f != nil && in.f.c != nil && in.f.c.strict {
			panic(in.typeError("Cannot delete property '" + name(k) + "' of " + in.brief(o)))
		}
		return false
	}
	if o.isArray() && k.y == nil {
		if i, ok := index(k.s); ok {
			if o.fixed&noDelete != 0 {
				return no()
			}
			if i < len(o.arr) {
				o.arr[i] = hole
			}
			return true
		}
		if k.s == "length" {
			return no()
		}
	}
	if i := o.find(k); i >= 0 {
		if o.props[i].f&fConf == 0 || o.fixed&noDelete != 0 {
			return no()
		}
		in.step(len(o.props) / 8)
		o.drop(i)
	}
	return true
}

// has is k in o.
func (in *Interp) has(o *Object, k key) bool {
	for hops := 0; o != nil && hops < 1000; o = o.proto {
		if x := proxyOf(o); x != nil {
			return in.proxyHas(x, k)
		}
		if _, ok := in.own(o, k); ok {
			return true
		}
		hops++
	}
	return false
}

func name(k key) string {
	if k.y != nil && k.y != private {
		return "Symbol(" + k.y.desc + ")"
	}
	return k.s
}
