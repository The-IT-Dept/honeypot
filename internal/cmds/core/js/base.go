package js

import (
	"cmp"
	"math"
	"math/big"
	"slices"
	"strconv"
	"strings"
)

// protos are the prototypes and symbols that the language itself needs.
type protos struct {
	object, function, array, str, num, boolean, bigint, symbol             *Object
	generator, asyncGenerator, generatorFunction, asyncGeneratorFunction   *Object
	asyncFunction, iter, asyncIter                                         *Object
	err, typeError, rangeError, syntaxError, referenceError, evalE, uriE   *Object
	aggregate, promise, regexp, date, maps, sets, weakMap, weakSet, ref    *Object
	arrayBuffer, typed, dataView, buffer                                   *Object
	views                                                                  [viewKinds]*Object
	iterator, asyncIterator, hasInstance, toPrimitive, tag, custom, promis *Symbol
	then                                                                   any
	all                                                                    []any
	symbols                                                                map[string]*Symbol
	timeout, immediate, inspectFn                                          *Object
}

var kConstructor = k("constructor")

// m is a function of ours.
type m struct {
	n string
	l int
	f func(this any, a []any) any
}

func arg(a []any, i int) any {
	if i < len(a) {
		return a[i]
	}
	return nil
}

func (in *Interp) object() *Object {
	in.charge(160)
	return &Object{class: "Object", proto: in.p.object}
}

func (in *Interp) array(l []any) *Object {
	in.charge(160 + 16*len(l))
	return &Object{class: "Array", proto: in.p.array, arr: l}
}

func (in *Interp) strings(l []string) *Object {
	o := in.array(make([]any, 0, len(l)))
	for _, s := range l {
		in.append(o, s)
	}
	return o
}

func (in *Interp) func_(name string, n int, f func(this any, a []any) any) *Object {
	in.charge(300)
	return &Object{class: "Function", proto: in.p.function, in: &fn{name: name, length: n, native: f}}
}

// methods puts functions into an object. where is what a trace calls it, or - for what no trace has.
func (in *Interp) methods(o *Object, where string, l ...m) *Object {
	for _, x := range l {
		f := in.func_(x.n, x.l, x.f)
		if where == "-" {
			f.in.(*fn).loc = where
		} else if where != "" {
			loc := where + "." + x.n
			if s := places[loc]; s != "" {
				f.in.(*fn).loc = s
			} else {
				f.in.(*fn).loc = loc + " <anonymous>"
			}
		}
		o.put(k(x.n), f, fHid)
	}
	return o
}

func (in *Interp) getter(o *Object, name string, f func(this any, a []any) any) {
	in.access(o, k(name), in.func_("get "+name, 0, f), 'g', fConf)
}

// class makes a constructor of ours with its prototype, and puts it into the global object.
func (in *Interp) class(name string, n int, proto *Object, ctor func(a []any, target *Object) any, call func(this any, a []any) any) *Object {
	o := in.func_(name, n, call)
	f := o.in.(*fn)
	f.ctor, f.loc = ctor, "new "+name+" <anonymous>"
	o.put(k("prototype"), proto, 0)
	proto.put(kConstructor, o, fHid)
	in.p.all = append(in.p.all, proto)
	in.global.put(k(name), o, fHid)
	return o
}

func (in *Interp) proto(up *Object, class string) *Object {
	return &Object{class: class, proto: up}
}

// hold keeps a value of ours in sight while the program runs.
func (in *Interp) hold(v any)    { in.held = append(in.held, v) }
func (in *Interp) release(n int) { in.held = in.held[:len(in.held)-n] }

func (in *Interp) globalOf(s string) (any, bool) {
	if p, ok := in.own(in.global, k(s)); ok {
		if p.f&fAcc != 0 {
			if p.get == nil {
				return nil, true
			}
			return in.call(p.get, in.global), true
		}
		return p.v, true
	}
	return nil, false
}

// className is the name of the function that made an object.
func (in *Interp) className(o *Object) string {
	for p, n := o, 0; p != nil && n < 100; p, n = p.proto, n+1 {
		if i := p.find(kConstructor); i >= 0 && p.props[i].f&fAcc == 0 {
			if c, ok := p.props[i].v.(*Object); ok {
				if f := in.function(c); f != nil && f.name != "" {
					return f.name
				}
			}
		}
	}
	return ""
}

func (in *Interp) brief(o *Object) string {
	if f := in.function(o); f != nil {
		if f.c != nil {
			return in.sourceOf(f)
		}
		return "function " + f.name + "() { [native code] }"
	}
	if o.isArray() {
		return "[object Array]"
	}
	n := in.className(o)
	if n == "" {
		n = "Object"
	}
	return "#<" + n + ">"
}

func (in *Interp) sourceOf(f *fn) string {
	if f.c == nil || f.c.src.text == "" || f.c.to <= f.c.at {
		return "function " + f.name + "() { [native code] }"
	}
	return f.c.src.text[f.c.at:min(len(f.c.src.text), f.c.to)]
}

func (in *Interp) setup() {
	p := &in.p
	p.object = &Object{class: "Object"}
	p.function = &Object{class: "Function", proto: p.object}
	p.function.in = &fn{native: func(any, []any) any { return nil }}
	in.global = in.proto(p.object, "global")
	p.symbols = map[string]*Symbol{}
	for name, s := range map[string]**Symbol{"iterator": &p.iterator, "asyncIterator": &p.asyncIterator, "hasInstance": &p.hasInstance, "toPrimitive": &p.toPrimitive, "toStringTag": &p.tag} {
		*s = &Symbol{"Symbol." + name}
	}
	p.custom, p.promis = in.shared("nodejs.util.inspect.custom"), in.shared("nodejs.util.promisify.custom")
	p.array = in.proto(p.object, "Array")
	in.objects()
	in.functions()
	in.errors()
	in.arrays()
	in.texts()
	in.numbers()
	in.collections()
	in.promises()
	in.dates()
	in.regexes()
	in.bytes()
	in.reflect()
	in.proxies()
	if in.major() != "18" {
		in.iterators()
	}
	in.json()
	in.web()
	g := in.global
	if in.major() == "18" { // its V8 is older than these
		for o, names := range map[*Object]string{
			p.array: "toReversed toSorted toSpliced with", p.str: "isWellFormed toWellFormed", in.get(g, k("Object")).(*Object): "groupBy",
			in.get(g, k("Map")).(*Object): "groupBy", in.get(g, k("Promise")).(*Object): "withResolvers",
			in.get(in.get(g, k("Set")), k("prototype")).(*Object): "difference intersection isDisjointFrom isSubsetOf isSupersetOf symmetricDifference union",
			g: "WebSocket CustomEvent navigator",
		} {
			for n := range strings.FieldsSeq(names) {
				in.remove(o, k(n))
			}
		}
	}
	g.put(k("globalThis"), g, fHid)
	g.put(k("global"), g, fAll)
	g.put(k("undefined"), nil, 0)
	g.put(k("NaN"), math.NaN(), 0)
	g.put(k("Infinity"), math.Inf(1), 0)
	in.p.all = append(in.p.all, p.object, p.function, p.iter, p.asyncIter, p.generator, p.asyncGenerator)
}

func (in *Interp) shared(s string) *Symbol {
	y := in.p.symbols[s]
	if y == nil {
		in.charge(80 + len(s))
		in.fixed += int64(80 + len(s)) // nothing takes it out again
		y = &Symbol{s}
		in.p.symbols[s] = y
	}
	return y
}

func (in *Interp) tagOf(o *Object) string {
	if s, ok := in.get(o, key{y: in.p.tag}).(string); ok {
		return s
	}
	switch o.class {
	case "Array", "Function", "Error", "Boolean", "Number", "String", "Date", "RegExp":
		return o.class
	}
	return "Object"
}

func (in *Interp) descriptor(p prop) *Object {
	d := in.object()
	if p.f&fAcc != 0 {
		var g, s any
		if p.get != nil {
			g = p.get
		}
		if p.set != nil {
			s = p.set
		}
		d.put(k("get"), g, fAll)
		d.put(k("set"), s, fAll)
	} else {
		d.put(k("value"), p.v, fAll)
		d.put(k("writable"), p.f&fWrite != 0, fAll)
	}
	d.put(k("enumerable"), p.f&fEnum != 0, fAll)
	d.put(k("configurable"), p.f&fConf != 0, fAll)
	return d
}

func (in *Interp) defineBy(o *Object, key key, v any) {
	if x := proxyOf(o); x != nil {
		in.proxyDefine(x, key, v)
		return
	}
	d, ok := v.(*Object)
	if !ok {
		panic(in.typeError("Property description must be an object: " + plain(v)))
	}
	old, was := in.own(o, key)
	if was && old.f&fConf == 0 && (old.f&fWrite == 0 || in.has(d, k("get"))) {
		panic(in.typeError("Cannot redefine property: " + name(key)))
	}
	if !was && o.fixed&noNew != 0 {
		panic(in.typeError("Cannot define property " + name(key) + ", object is not extensible"))
	}
	f := old.f &^ fAcc
	flag := func(n string, b uint8) {
		if in.has(d, k(n)) {
			if f &^= b; truth(in.get(d, k(n))) {
				f |= b
			}
		}
	}
	flag("enumerable", fEnum)
	flag("configurable", fConf)
	flag("writable", fWrite)
	in.charge(96)
	if in.has(d, k("get")) || in.has(d, k("set")) {
		p := prop{k: key, f: f&^fWrite | fAcc, get: old.get, set: old.set}
		if x, ok := in.get(d, k("get")).(*Object); ok {
			p.get = x
		}
		if x, ok := in.get(d, k("set")).(*Object); ok {
			p.set = x
		}
		o.put(key, nil, p.f)
		o.props[o.find(key)] = p
		return
	}
	val := old.v
	if in.has(d, k("value")) {
		val = in.get(d, k("value"))
	} else if old.f&fAcc != 0 {
		o.put(key, nil, old.f)
		return
	}
	if o.isArray() && key.y == nil {
		if i, ok := index(key.s); ok {
			in.setAt(o, i, val)
			return
		}
		if key.s == "length" {
			in.setLength(o, val)
			return
		}
	}
	o.put(key, val, f)
}

func (in *Interp) keyValue(key key) any {
	if key.y != nil {
		return key.y
	}
	return key.s
}

func (in *Interp) list(o *Object, hidden, symbols bool, f func(key key) any) *Object {
	r := in.array(nil)
	in.hold(r)
	for _, key := range in.keys(o, hidden, symbols) {
		in.append(r, f(key))
	}
	in.release(1)
	return r
}

func (in *Interp) objects() {
	p := &in.p
	in.methods(p.object, "Object",
		m{"hasOwnProperty", 1, func(this any, a []any) any {
			key := in.key(arg(a, 0))
			_, ok := in.own(in.objectOf(this), key)
			return ok
		}},
		m{"isPrototypeOf", 1, func(this any, a []any) any {
			o, _ := arg(a, 0).(*Object)
			for n := 0; o != nil && n < 1000; n++ {
				if o = o.proto; o != nil && o == this {
					return true
				}
			}
			return false
		}},
		m{"propertyIsEnumerable", 1, func(this any, a []any) any {
			x, ok := in.own(in.objectOf(this), in.key(arg(a, 0)))
			return ok && x.f&fEnum != 0
		}},
		m{"toString", 0, func(this any, _ []any) any {
			switch this {
			case nil:
				return "[object Undefined]"
			case null:
				return "[object Null]"
			}
			return "[object " + in.tagOf(in.objectOf(this)) + "]"
		}},
		m{"toLocaleString", 0, func(this any, _ []any) any { return in.str(this) }},
		m{"valueOf", 0, func(this any, _ []any) any { return in.objectOf(this) }},
	)
	in.access(p.object, k("__proto__"), in.func_("get __proto__", 0, func(this any, _ []any) any {
		if x := in.protoOf(this); x != nil {
			return x
		}
		return null
	}), 'g', fConf)
	in.access(p.object, k("__proto__"), in.func_("set __proto__", 1, func(this any, a []any) any {
		if o, ok := this.(*Object); ok {
			in.setProto(o, arg(a, 0))
		}
		return nil
	}), 's', fConf)
	object := func(a []any) any {
		if nullish(arg(a, 0)) {
			return in.object()
		}
		return in.objectOf(a[0])
	}
	c := in.class("Object", 1, p.object, func(a []any, _ *Object) any { return object(a) }, func(_ any, a []any) any { return object(a) })
	fix := func(bits uint8) func(any, []any) any {
		return func(_ any, a []any) any {
			o, ok := arg(a, 0).(*Object)
			if !ok {
				return arg(a, 0)
			}
			o.fixed |= bits
			for i := range o.props {
				in.step(1)
				if bits&noDelete != 0 {
					o.props[i].f &^= fConf
				}
				if bits&noWrite != 0 && o.props[i].f&fAcc == 0 {
					o.props[i].f &^= fWrite
				}
			}
			return o
		}
	}
	is := func(bits uint8) func(any, []any) any {
		return func(_ any, a []any) any {
			o, ok := arg(a, 0).(*Object)
			return !ok || o.fixed&bits == bits
		}
	}
	in.methods(c, "Object",
		m{"assign", 2, func(_ any, a []any) any {
			o := in.objectOf(arg(a, 0))
			for _, v := range a[min(1, len(a)):] {
				if nullish(v) {
					continue
				}
				from := in.objectOf(v)
				for _, key := range in.keys(from, false, true) {
					in.set(o, key, in.get(from, key))
				}
			}
			return o
		}},
		m{"keys", 1, func(_ any, a []any) any {
			return in.list(in.objectOf(arg(a, 0)), false, false, in.keyValue)
		}},
		m{"values", 1, func(_ any, a []any) any {
			o := in.objectOf(arg(a, 0))
			return in.list(o, false, false, func(key key) any { return in.get(o, key) })
		}},
		m{"entries", 1, func(_ any, a []any) any {
			o := in.objectOf(arg(a, 0))
			return in.list(o, false, false, func(key key) any { return in.array([]any{in.keyValue(key), in.get(o, key)}) })
		}},
		m{"fromEntries", 1, func(_ any, a []any) any {
			if nullish(arg(a, 0)) {
				panic(in.typeError(plain(arg(a, 0)) + " is not iterable"))
			}
			o := in.object()
			in.hold(o)
			in.each(arg(a, 0), "", func(v any) bool {
				if !isObject(v) {
					panic(in.typeError("Iterator value " + in.shownText(v) + " is not an entry object"))
				}
				in.charge(80)
				o.put(in.key(in.element(v, 0.0)), in.element(v, 1.0), fAll)
				return true
			})
			in.release(1)
			return o
		}},
		m{"create", 2, func(_ any, a []any) any {
			o := in.object()
			switch v := arg(a, 0).(type) {
			case *Object:
				o.proto = v
			case nullT:
				o.proto = nil
			default:
				panic(in.typeError("Object prototype may only be an Object or null: " + plain(v)))
			}
			if d, ok := arg(a, 1).(*Object); ok {
				for _, key := range in.keys(d, false, true) {
					in.defineBy(o, key, in.get(d, key))
				}
			}
			return o
		}},
		m{"getPrototypeOf", 1, func(_ any, a []any) any {
			if p := in.protoOf(in.objectOf(arg(a, 0))); p != nil {
				return p
			}
			return null
		}},
		m{"setPrototypeOf", 2, func(_ any, a []any) any {
			if p := arg(a, 1); p != null && !isObject(p) {
				panic(in.typeError("Object prototype may only be an Object or null: " + in.brief2(p)))
			}
			if o, ok := arg(a, 0).(*Object); ok {
				in.setProto(o, arg(a, 1))
			}
			return arg(a, 0)
		}},
		m{"defineProperty", 3, func(_ any, a []any) any {
			o, ok := arg(a, 0).(*Object)
			if !ok {
				panic(in.typeError("Object.defineProperty called on non-object"))
			}
			in.defineBy(o, in.key(arg(a, 1)), arg(a, 2))
			return o
		}},
		m{"defineProperties", 2, func(_ any, a []any) any {
			o, d := in.objectOf(arg(a, 0)), in.objectOf(arg(a, 1))
			for _, key := range in.keys(d, false, true) {
				in.defineBy(o, key, in.get(d, key))
			}
			return o
		}},
		m{"getOwnPropertyNames", 1, func(_ any, a []any) any {
			return in.list(in.objectOf(arg(a, 0)), true, false, in.keyValue)
		}},
		m{"getOwnPropertySymbols", 1, func(_ any, a []any) any {
			r := in.array(nil)
			for _, key := range in.keys(in.objectOf(arg(a, 0)), true, true) {
				if key.y != nil {
					in.append(r, key.y)
				}
			}
			return r
		}},
		m{"getOwnPropertyDescriptor", 2, func(_ any, a []any) any {
			if x, ok := in.own(in.objectOf(arg(a, 0)), in.key(arg(a, 1))); ok {
				return in.descriptor(x)
			}
			return nil
		}},
		m{"getOwnPropertyDescriptors", 1, func(_ any, a []any) any {
			o, r := in.objectOf(arg(a, 0)), in.object()
			for _, key := range in.keys(o, true, true) {
				x, _ := in.own(o, key)
				r.put(key, in.descriptor(x), fAll)
			}
			return r
		}},
		m{"freeze", 1, fix(noNew | noDelete | noWrite)},
		m{"seal", 1, fix(noNew | noDelete)},
		m{"preventExtensions", 1, fix(noNew)},
		m{"isFrozen", 1, is(noNew | noDelete | noWrite)},
		m{"isSealed", 1, is(noNew | noDelete)},
		m{"isExtensible", 1, func(_ any, a []any) any {
			o, ok := arg(a, 0).(*Object)
			return ok && o.fixed&noNew == 0
		}},
		m{"is", 2, func(_ any, a []any) any { return alike(arg(a, 0), arg(a, 1), false) }},
		m{"hasOwn", 2, func(_ any, a []any) any {
			_, ok := in.own(in.objectOf(arg(a, 0)), in.key(arg(a, 1)))
			return ok
		}},
		m{"groupBy", 2, func(_ any, a []any) any {
			r := in.object()
			r.proto = nil
			in.hold(r)
			i := 0.0
			in.each(arg(a, 0), "", func(v any) bool {
				key := in.key(in.call(arg(a, 1), nil, v, i))
				i++
				l, ok := in.get(r, key).(*Object)
				if !ok {
					l = in.array(nil)
					in.charge(80)
					r.put(key, l, fAll)
				}
				in.append(l, v)
				return true
			})
			in.release(1)
			return r
		}},
	)
}

func (in *Interp) setProto(o *Object, v any) {
	switch v := v.(type) {
	case nullT:
		o.proto = nil
	case *Object:
		for x, n := v, 0; x != nil && n < 1000; x, n = x.proto, n+1 {
			if x == o {
				panic(in.typeError("Cyclic __proto__ value"))
			}
		}
		o.proto = v
	}
}

func (in *Interp) functions() {
	p := &in.p
	in.methods(in.global, "-", m{"eval", 1, func(_ any, a []any) any {
		s, ok := arg(a, 0).(string)
		if !ok {
			return arg(a, 0)
		}
		return in.evaluate(s, "")
	}})
	in.methods(p.function, "-", // which leave the stack before what they call is on it
		m{"call", 1, func(this any, a []any) any {
			return in.call(this, arg(a, 0), a[min(1, len(a)):]...)
		}},
		m{"apply", 2, func(this any, a []any) any {
			var l []any
			if o, ok := arg(a, 1).(*Object); ok {
				l = in.items(o)
			} else if !nullish(arg(a, 1)) {
				panic(in.typeError("CreateListFromArrayLike called on non-object"))
			}
			return in.call(this, arg(a, 0), l...)
		}})
	in.methods(p.function, "Function",
		m{"bind", 1, func(this any, a []any) any {
			o, ok := this.(*Object)
			if !ok || in.function(o) == nil {
				panic(in.typeError("Bind must be called on a function"))
			}
			f := in.function(o)
			in.sized(6 + len(f.name))
			b := in.func_("bound "+f.name, max(0, f.length-max(0, len(a)-1)), nil)
			x := b.in.(*fn)
			x.bound, x.this = o, arg(a, 0)
			if len(a) > 1 {
				in.charge(16 * len(a))
				x.args = slices.Clone(a[1:])
			}
			return b
		}},
		m{"toString", 0, func(this any, _ []any) any {
			o, _ := this.(*Object)
			if o == nil || in.function(o) == nil {
				panic(in.typeError("Function.prototype.toString requires that 'this' be a Function"))
			}
			return in.sourceOf(in.function(o))
		}},
	)
	p.function.put(key{y: p.hasInstance}, nil, 0)
	build := func(head string) func(a []any, _ *Object) any {
		return func(a []any, _ *Object) any {
			var ps []string
			body := ""
			for i, v := range a {
				if s := in.str(v); i < len(a)-1 {
					ps = append(ps, s)
				} else {
					body = s
				}
			}
			n := 2 * len(body)
			for _, s := range ps {
				n += 2*len(s) + 1
			}
			in.sized(n)
			src := "(" + head + " anonymous(" + strings.Join(ps, ",") + "\n) {\n" + body + "\n})"
			return in.evaluate(src, "")
		}
	}
	for _, x := range []struct {
		name, head string
		p          **Object
	}{{"Function", "function", &p.function}, {"AsyncFunction", "async function", &p.asyncFunction}, {"GeneratorFunction", "function*", &p.generatorFunction}, {"AsyncGeneratorFunction", "async function*", &p.asyncGeneratorFunction}} {
		if *x.p == nil {
			*x.p = in.proto(p.function, "Object")
			(*x.p).put(key{y: p.tag}, x.name, fConf)
		}
		f := build(x.head)
		c := in.class(x.name, 1, *x.p, f, func(_ any, a []any) any { return f(a, nil) })
		if x.name != "Function" {
			in.global.drop(in.global.find(k(x.name)))
			c.proto = in.get(in.global, k("Function")).(*Object)
		}
	}
	// Iterators.
	self := func(this any, _ []any) any { return this }
	p.iter, p.asyncIter = in.proto(p.object, "Object"), in.proto(p.object, "Object")
	p.iter.put(key{y: p.iterator}, in.func_("[Symbol.iterator]", 0, self), fHid)
	p.asyncIter.put(key{y: p.asyncIterator}, in.func_("[Symbol.asyncIterator]", 0, self), fHid)
	p.generator, p.asyncGenerator = in.proto(p.iter, "Object"), in.proto(p.asyncIter, "Object")
	p.generator.put(key{y: p.tag}, "Generator", fConf)
	p.asyncGenerator.put(key{y: p.tag}, "AsyncGenerator", fConf)
	p.generatorFunction.put(k("prototype"), p.generator, fConf)
	step := func(how int) func(any, []any) any {
		return func(this any, a []any) any {
			o, _ := this.(*Object)
			if o == nil {
				panic(in.typeError("next method called on incompatible receiver " + plain(this)))
			}
			co, ok := o.in.(*coro)
			if !ok {
				panic(in.typeError("next method called on incompatible receiver " + in.brief(o)))
			}
			if co.async {
				return in.ask(co, how, arg(a, 0))
			}
			v, sig := in.resume(co, how, arg(a, 0))
			return in.result(v, sig == returned)
		}
	}
	for _, g := range []*Object{p.generator, p.asyncGenerator} {
		in.methods(g, "", m{"next", 1, step(send)}, m{"return", 1, step(ends)}, m{"throw", 1, step(throws)})
	}
}

// walk is an iterator of ours: next gives a value until ok is false. of is what it goes through.
func (in *Interp) walk(tag string, of any, next func() (v any, ok bool)) *Object {
	o := in.object()
	p := in.walks[tag]
	if p == nil {
		p = in.proto(in.p.iter, "Object")
		p.put(key{y: in.p.tag}, tag, fConf)
		in.methods(p, "", m{"next", 0, func(this any, _ []any) any {
			o, _ := this.(*Object)
			if o != nil {
				if w, ok := o.in.(*walker); ok && !w.end {
					v, ok := w.next()
					w.end = !ok
					return in.result(v, !ok)
				}
			}
			return in.result(nil, true)
		}})
		in.walks[tag] = p
		in.p.all = append(in.p.all, p)
	}
	o.proto, o.in = p, &walker{of: of, next: next}
	return o
}

type walker struct {
	of   any
	next func() (any, bool)
	end  bool
	// Those of a Map and a Set are shown with what is still to come, up to a number.
	rest  func(most int) []any
	pairs bool
}

func (x *walker) weigh(w *weigher) { w.n += 120; w.add(x.of) }

// items are the elements of an array, or of what looks like one.
func (in *Interp) items(v any) []any {
	o := in.objectOf(v)
	if o.isArray() {
		if !slices.Contains(o.arr, any(hole)) {
			return o.arr
		}
		in.charge(16 * len(o.arr))
		l := slices.Clone(o.arr)
		for i := range l {
			if l[i] == hole {
				l[i] = nil
			}
		}
		return l
	}
	n := max(0, in.int(in.get(o, k("length")), 0))
	if n > maxSlots {
		panic(in.rangeError("Invalid array length"))
	}
	in.charge(16 * n)
	l := make([]any, 0, min(n, 1024))
	for i := range n {
		l = append(l, in.element(o, float64(i)))
	}
	return l
}

// from makes an index that may count from the end one from the beginning.
func (in *Interp) from(v any, n, def int) int {
	if v == nil {
		return def
	}
	i := in.int(v, 0)
	if i < 0 {
		return max(0, n+i)
	}
	return min(i, n)
}

func (in *Interp) fnArg(v any) any {
	if !callable(v) {
		s := callSite(v)
		if in.major() == "18" {
			if s = plain(v); isObject(v) {
				s = in.brief2(v)
			}
		}
		panic(in.typeError(s + " is not a function"))
	}
	return v
}

// shownText is a value in an error: a text as it is.
func (in *Interp) shownText(v any) string {
	if s, ok := v.(string); ok {
		return s[:min(len(s), 1000)]
	}
	return in.brief2(v)
}

// callback is fnArg as node itself says it.
func (in *Interp) callback(v any) any {
	if !callable(v) {
		panic(in.argType(`"callback"`, "of type function", v))
	}
	return v
}

func (in *Interp) arrays() {
	p := &in.p
	array := func(a []any) any {
		o := in.array(nil)
		if f, ok := arg(a, 0).(float64); ok && len(a) == 1 {
			if f < 0 || f != float64(uint32(f)) {
				panic(in.rangeError("Invalid array length"))
			}
			in.stretch(o, int(f))
			return o
		}
		in.append(o, a...)
		return o
	}
	c := in.class("Array", 1, p.array, func(a []any, _ *Object) any { return array(a) }, func(_ any, a []any) any { return array(a) })
	in.methods(c, "Array",
		m{"isArray", 1, func(_ any, a []any) any { return in.isArray(arg(a, 0)) }},
		m{"of", 0, func(_ any, a []any) any {
			o := in.array(nil)
			in.append(o, a...)
			return o
		}},
		m{"from", 1, func(_ any, a []any) any {
			o := in.array(nil)
			in.hold(o)
			f := arg(a, 1)
			if f != nil {
				in.fnArg(f)
			}
			put := func(v any) bool {
				if f != nil {
					v = in.call(f, arg(a, 2), v, float64(len(o.arr)))
				}
				in.append(o, v)
				return true
			}
			v := arg(a, 0)
			if nullish(v) {
				panic(in.typeError(callSite(v) + " is not iterable (cannot read property Symbol(Symbol.iterator))"))
			}
			if _, ok := v.(string); ok || !nullish(in.member(v, p.iterator)) {
				in.each(v, "", put)
			} else if isObject(v) {
				n := max(0, in.int(in.get(v, k("length")), 0))
				for i := range n {
					in.step(1)
					put(in.element(v, float64(i)))
				}
			}
			in.release(1)
			return o
		}},
	)
	// through calls f for each element that there is, until stop is true.
	through := func(this any, a []any, f func(i int, v, r any) (stop bool)) {
		o := in.objectOf(this)
		cb := in.fnArg(arg(a, 0))
		l := o.arr
		if !o.isArray() {
			l = in.items(o)
			in.hold(in.array(l))
			defer in.release(1)
		}
		n := len(l)
		for i := 0; i < n; i++ {
			if o.isArray() {
				if l = o.arr; i >= len(l) {
					break
				}
			}
			v := l[i]
			if v == hole {
				continue
			}
			in.step(1)
			if f(i, v, in.call(cb, arg(a, 1), v, float64(i), o)) {
				break
			}
		}
	}
	find := func(back, index bool) func(any, []any) any {
		return func(this any, a []any) any {
			l := in.items(this)
			f := in.fnArg(arg(a, 0))
			for j := range l {
				i := j
				if back {
					i = len(l) - 1 - j
				}
				if truth(in.call(f, arg(a, 1), l[i], float64(i), this)) {
					if index {
						return float64(i)
					}
					return l[i]
				}
			}
			if index {
				return -1.0
			}
			return nil
		}
	}
	reduce := func(back bool) func(any, []any) any {
		return func(this any, a []any) any {
			l := in.items(this)
			f := in.fnArg(arg(a, 0))
			var acc any
			i := 0
			if len(a) > 1 {
				acc = a[1]
			} else {
				if len(l) == 0 {
					panic(in.typeError("Reduce of empty array with no initial value"))
				}
				if acc = l[0]; back {
					acc = l[len(l)-1]
				}
				i = 1
			}
			for ; i < len(l); i++ {
				j := i
				if back {
					j = len(l) - 1 - i
				}
				acc = in.call(f, nil, acc, l[j], float64(j), this)
			}
			return acc
		}
	}
	each := func(kind int) func(any, []any) any {
		return func(this any, _ []any) any {
			o := in.objectOf(this)
			i := 0
			return in.walk("Array Iterator", o, func() (any, bool) {
				n := len(o.arr)
				if !o.isArray() {
					n = in.int(in.get(o, k("length")), 0)
				}
				if i >= n {
					return nil, false
				}
				i++
				switch kind {
				case 0:
					return float64(i - 1), true
				case 1:
					return in.element(o, float64(i-1)), true
				}
				return in.array([]any{float64(i - 1), in.element(o, float64(i-1))}), true
			})
		}
	}
	values := in.func_("values", 0, each(1))
	mine := func(this any) *Object {
		o := in.objectOf(this)
		if !o.isArray() {
			panic(in.typeError("this is not an array"))
		}
		if o.fixed&noNew != 0 {
			panic(in.typeError("Cannot add property " + strconv.Itoa(len(o.arr)) + ", object is not extensible"))
		}
		return o
	}
	splice := func(o *Object, a []any) *Object {
		n := len(o.arr)
		at := in.from(arg(a, 0), n, 0)
		count := 0
		if len(a) == 1 {
			count = n - at
		} else if len(a) > 1 {
			count = max(0, min(in.int(a[1], 0), n-at))
		}
		out := in.array(nil)
		in.append(out, o.arr[at:at+count]...)
		more := a[min(2, len(a)):]
		in.grow(0, len(more))
		in.step((n - at) / 32)
		o.arr = slices.Replace(o.arr, at, at+count, more...)
		return out
	}
	sort := func(o *Object, f any) {
		if f != nil && !callable(f) {
			s := "The comparison function must be either a function or undefined"
			if in.major() != "18" {
				s += ": " + in.shownText(f)
			}
			panic(in.typeError(s))
		}
		in.charge(32 * len(o.arr))
		l := in.array(slices.Clone(o.arr))
		in.hold(l)
		rank := func(v any) int {
			switch v {
			case nil:
				return 1
			case hole:
				return 2
			}
			return 0
		}
		words := map[any]string{}
		text := func(v any) string {
			if s, ok := v.(string); ok {
				return s
			}
			s, ok := words[v]
			if !ok {
				s = in.str(v)
				in.charge(len(s) + 64)
				words[v] = s
			}
			return s
		}
		slices.SortStableFunc(l.arr, func(x, y any) int {
			in.step(1)
			if d := rank(x) - rank(y); d != 0 || rank(x) != 0 {
				return d
			}
			if f != nil {
				r := in.num(in.call(f, nil, x, y))
				switch {
				case r < 0:
					return -1
				case r > 0:
					return 1
				}
				return 0
			}
			return strings.Compare(text(x), text(y))
		})
		in.release(1)
		o.arr = l.arr
	}
	copied := func(this any) *Object {
		o := in.array(nil)
		in.append(o, in.items(this)...)
		return o
	}
	var flat func(out *Object, l []any, depth int)
	flat = func(out *Object, l []any, depth int) {
		in.deep()
		for _, v := range l {
			if o, ok := v.(*Object); ok && o.isArray() && depth > 0 {
				flat(out, o.arr, depth-1)
			} else if v != hole {
				in.append(out, v)
			}
		}
		in.nest--
	}
	in.methods(p.array, "Array",
		m{"at", 1, func(this any, a []any) any {
			l := in.items(this)
			i := in.int(arg(a, 0), 0)
			if i < 0 {
				i += len(l)
			}
			if i < 0 || i >= len(l) {
				return nil
			}
			return l[i]
		}},
		m{"concat", 1, func(this any, a []any) any {
			if nullish(this) {
				panic(in.typeError("Array.prototype.concat called on null or undefined"))
			}
			o := in.array(nil)
			for _, v := range append([]any{this}, a...) {
				if x, ok := v.(*Object); ok && x.isArray() {
					in.append(o, x.arr...)
				} else {
					in.append(o, v)
				}
			}
			return o
		}},
		m{"push", 1, func(this any, a []any) any {
			o := in.objectOf(this)
			if !o.isArray() {
				n := in.int(in.get(o, k("length")), 0)
				for i, v := range a {
					in.set(o, k(strconv.Itoa(n+i)), v)
				}
				in.set(o, k("length"), float64(n+len(a)))
				return float64(n + len(a))
			}
			mine(o)
			in.append(o, a...)
			return float64(len(o.arr))
		}},
		m{"pop", 0, func(this any, _ []any) any {
			o := mine(this)
			if len(o.arr) == 0 {
				return nil
			}
			v := o.arr[len(o.arr)-1]
			o.arr[len(o.arr)-1] = nil
			o.arr = o.arr[:len(o.arr)-1]
			if v == hole {
				return nil
			}
			return v
		}},
		m{"shift", 0, func(this any, _ []any) any {
			o := mine(this)
			if len(o.arr) == 0 {
				return nil
			}
			v := o.arr[0]
			o.arr[0] = nil
			o.arr = o.arr[1:]
			if v == hole {
				return nil
			}
			return v
		}},
		m{"unshift", 1, func(this any, a []any) any {
			o := mine(this)
			in.grow(0, len(o.arr)+len(a))
			o.arr = append(slices.Clone(a), o.arr...)
			return float64(len(o.arr))
		}},
		m{"splice", 2, func(this any, a []any) any { return splice(mine(this), a) }},
		m{"toSpliced", 2, func(this any, a []any) any {
			o := copied(this)
			splice(o, a)
			return o
		}},
		m{"slice", 2, func(this any, a []any) any {
			o, l := in.array(nil), []any(nil)
			if x := in.objectOf(this); x.isArray() {
				l = x.arr
			} else {
				l = in.items(x)
			}
			i, j := in.from(arg(a, 0), len(l), 0), in.from(arg(a, 1), len(l), len(l))
			if i < j {
				in.append(o, l[i:j]...)
			}
			return o
		}},
		m{"reverse", 0, func(this any, _ []any) any {
			o := in.objectOf(this)
			in.step(len(o.arr) / 16)
			slices.Reverse(o.arr)
			return o
		}},
		m{"toReversed", 0, func(this any, _ []any) any {
			o := copied(this)
			slices.Reverse(o.arr)
			return o
		}},
		m{"sort", 1, func(this any, a []any) any {
			o := in.objectOf(this)
			sort(o, arg(a, 0))
			return o
		}},
		m{"toSorted", 1, func(this any, a []any) any {
			o := copied(this)
			sort(o, arg(a, 0))
			return o
		}},
		m{"with", 2, func(this any, a []any) any {
			o := copied(this)
			i := in.int(arg(a, 0), 0)
			if i < 0 {
				i += len(o.arr)
			}
			if i < 0 || i >= len(o.arr) {
				panic(in.rangeError("Invalid index : " + number(in.num(arg(a, 0)))))
			}
			o.arr[i] = arg(a, 1)
			return o
		}},
		m{"join", 1, func(this any, a []any) any {
			sep := ","
			if v := arg(a, 0); v != nil {
				sep = in.str(v)
			}
			return in.joined(in.objectOf(this), sep)
		}},
		m{"toString", 0, func(this any, _ []any) any { return in.joined(in.objectOf(this), ",") }},
		m{"toLocaleString", 0, func(this any, _ []any) any {
			o := in.array(nil)
			for _, v := range in.items(this) {
				if !nullish(v) {
					v = in.call(in.get(v, k("toLocaleString")), v)
				}
				in.append(o, v)
			}
			return in.joined(o, ",")
		}},
		m{"indexOf", 1, func(this any, a []any) any {
			l := in.items(this)
			for i := in.from(arg(a, 1), len(l), 0); i < len(l); i++ {
				in.step(1)
				if same(l[i], arg(a, 0)) {
					return float64(i)
				}
			}
			return -1.0
		}},
		m{"lastIndexOf", 1, func(this any, a []any) any {
			for i, v := range slices.Backward(in.items(this)) {
				in.step(1)
				if same(v, arg(a, 0)) {
					return float64(i)
				}
			}
			return -1.0
		}},
		m{"includes", 1, func(this any, a []any) any {
			for _, v := range in.items(this) {
				in.step(1)
				if alike(v, arg(a, 0), true) {
					return true
				}
			}
			return false
		}},
		m{"forEach", 1, func(this any, a []any) any {
			through(this, a, func(int, any, any) bool { return false })
			return nil
		}},
		m{"map", 1, func(this any, a []any) any {
			o := in.array(nil)
			in.hold(o)
			through(this, a, func(i int, _, r any) bool {
				in.stretch(o, i)
				in.append(o, r)
				return false
			})
			if x, ok := this.(*Object); ok && x.isArray() {
				in.stretch(o, len(x.arr))
			}
			in.release(1)
			return o
		}},
		m{"filter", 1, func(this any, a []any) any {
			o := in.array(nil)
			in.hold(o)
			through(this, a, func(_ int, v, r any) bool {
				if truth(r) {
					in.append(o, v)
				}
				return false
			})
			in.release(1)
			return o
		}},
		m{"some", 1, func(this any, a []any) (r any) {
			r = false
			through(this, a, func(_ int, _, x any) bool {
				if truth(x) {
					r = true
				}
				return truth(x)
			})
			return r
		}},
		m{"every", 1, func(this any, a []any) (r any) {
			r = true
			through(this, a, func(_ int, _, x any) bool {
				if !truth(x) {
					r = false
				}
				return !truth(x)
			})
			return r
		}},
		m{"find", 1, find(false, false)},
		m{"findIndex", 1, find(false, true)},
		m{"findLast", 1, find(true, false)},
		m{"findLastIndex", 1, find(true, true)},
		m{"reduce", 1, reduce(false)},
		m{"reduceRight", 1, reduce(true)},
		m{"fill", 1, func(this any, a []any) any {
			o := in.objectOf(this)
			i, j := in.from(arg(a, 1), len(o.arr), 0), in.from(arg(a, 2), len(o.arr), len(o.arr))
			in.step(len(o.arr) / 16)
			for ; i < j; i++ {
				o.arr[i] = arg(a, 0)
			}
			return o
		}},
		m{"flat", 0, func(this any, a []any) any {
			o := in.array(nil)
			flat(o, in.items(this), in.int(arg(a, 0), 1))
			return o
		}},
		m{"flatMap", 1, func(this any, a []any) any {
			o := in.array(nil)
			in.hold(o)
			through(this, a, func(_ int, _, r any) bool {
				flat(o, []any{r}, 1)
				return false
			})
			in.release(1)
			return o
		}},
		m{"copyWithin", 2, func(this any, a []any) any {
			o := in.objectOf(this)
			n := len(o.arr)
			to, i, j := in.from(arg(a, 0), n, 0), in.from(arg(a, 1), n, 0), in.from(arg(a, 2), n, n)
			in.step(n / 16)
			if i < j {
				copy(o.arr[to:], o.arr[i:j])
			}
			return o
		}},
		m{"keys", 0, each(0)}, m{"entries", 0, each(2)},
	)
	p.array.put(k("values"), values, fHid)
	p.array.put(key{y: p.iterator}, values, fHid)
}

func (in *Interp) joined(o *Object, sep string) string {
	for _, x := range in.joins {
		if x == o {
			return ""
		}
	}
	l := in.items(o)
	in.joins = append(in.joins, o)
	n := len(in.joins)
	in.deep()
	b := in.build()
	for i, v := range l {
		if i > 0 {
			_, _ = b.WriteString(sep)
		}
		if s, ok := v.(string); ok {
			_, _ = b.WriteString(s)
		} else if !nullish(v) {
			_, _ = b.WriteString(in.str(v))
		}
		in.step(1)
	}
	in.nest--
	in.joins = in.joins[:n-1]
	return fixPairs(in.built(b))
}

func (in *Interp) isArray(v any) bool {
	o, _ := v.(*Object)
	for x := proxyOf(o); x != nil; x = proxyOf(o) {
		o = x.target
	}
	return o != nil && o.isArray()
}

func (in *Interp) reflect() {
	r := in.object()
	r.put(key{y: in.p.tag}, "Reflect", fConf)
	in.global.put(k("Reflect"), r, fHid)
	o := in.get(in.global, k("Object")).(*Object)
	for _, s := range []string{"getPrototypeOf", "getOwnPropertyDescriptor", "isExtensible"} {
		r.put(k(s), in.get(o, k(s)), fHid)
	}
	in.methods(r, "-", m{"apply", 3, func(_ any, a []any) any { return in.call(arg(a, 0), arg(a, 1), in.items(arg(a, 2))...) }})
	in.methods(r, "Reflect",
		m{"construct", 2, func(_ any, a []any) any {
			c := in.objectOf(arg(a, 0))
			t := c
			if x, ok := arg(a, 2).(*Object); ok {
				t = x
			}
			return in.construct(c, in.items(arg(a, 1)), t)
		}},
		m{"get", 2, func(_ any, a []any) any {
			o := in.objectOf(arg(a, 0))
			if len(a) > 2 {
				return in.getFor(o, in.key(a[1]), a[2])
			}
			return in.get(o, in.key(arg(a, 1)))
		}},
		m{"set", 3, func(_ any, a []any) any {
			in.set(in.objectOf(arg(a, 0)), in.key(arg(a, 1)), arg(a, 2))
			return true
		}},
		m{"has", 2, func(_ any, a []any) any { return in.has(in.objectOf(arg(a, 0)), in.key(arg(a, 1))) }},
		m{"ownKeys", 1, func(_ any, a []any) any {
			if !isObject(arg(a, 0)) {
				panic(in.typeError("Reflect.ownKeys called on non-object"))
			}
			return in.list(in.objectOf(arg(a, 0)), true, true, in.keyValue)
		}},
		m{"deleteProperty", 2, func(_ any, a []any) any { return in.remove(arg(a, 0), in.key(arg(a, 1))) }},
		m{"defineProperty", 3, func(_ any, a []any) any {
			_, bad := in.protect(func() { in.defineBy(in.objectOf(arg(a, 0)), in.key(arg(a, 1)), arg(a, 2)) })
			return !bad
		}},
		m{"setPrototypeOf", 2, func(_ any, a []any) any {
			in.setProto(in.objectOf(arg(a, 0)), arg(a, 1))
			return true
		}},
	)
}

// newError makes an error. proto is its class.
func (in *Interp) newError(proto *Object, msg string) *Object {
	in.charge(400 + len(msg))
	o := &Object{class: "Error", proto: proto}
	o.put(k("stack"), "", fHid)
	o.put(k("message"), msg, fHid)
	in.stack(o, nil)
	return o
}

// stack writes down where an error was made.
func (in *Interp) stack(o, skip *Object) {
	limit := 10
	if c, ok := in.get(in.global, k("Error")).(*Object); ok {
		if f, ok := in.get(c, k("stackTraceLimit")).(float64); ok {
			limit = max(0, min(200, int(f)))
		}
	}
	in.traces = limit
	s := in.trace(limit, skip)
	in.charge(len(s) + 100)
	o.put(k("stack"), traced(s), fHid)
}

func (in *Interp) headline(o *Object) string {
	name, msg := in.str(in.get(o, k("name"))), in.str(in.get(o, k("message")))
	switch {
	case msg == "":
		return name
	case name == "":
		return msg
	}
	return in.join(in.join(name, ": "), msg)
}

func (in *Interp) errors() {
	p := &in.p
	p.err = in.proto(p.object, "Error")
	p.err.put(k("name"), "Error", fHid)
	p.err.put(k("message"), "", fHid)
	in.methods(p.err, "Error", m{"toString", 0, func(this any, _ []any) any { return in.headline(in.objectOf(this)) }})
	var base *Object
	for _, x := range []struct {
		name string
		p    **Object
	}{{"Error", &p.err}, {"TypeError", &p.typeError}, {"RangeError", &p.rangeError}, {"SyntaxError", &p.syntaxError}, {"ReferenceError", &p.referenceError}, {"EvalError", &p.evalE}, {"URIError", &p.uriE}, {"AggregateError", &p.aggregate}} {
		if *x.p == nil {
			*x.p = in.proto(p.err, "Object")
			(*x.p).put(k("name"), x.name, fHid)
			(*x.p).put(k("message"), "", fHid)
		}
		proto := *x.p
		var c *Object
		build := func(a []any, target *Object) any {
			if target != nil && target != c {
				if q, ok := in.get(target, k("prototype")).(*Object); ok {
					proto = q
				}
			}
			defer func(q *Object) { proto = q }(*x.p)
			var list any
			if x.name == "AggregateError" {
				list = arg(a, 0)
				a = a[min(1, len(a)):]
			}
			in.charge(400)
			o := &Object{class: "Error", proto: proto}
			o.put(k("stack"), "", fHid)
			if v := arg(a, 0); v != nil {
				o.put(k("message"), in.str(v), fHid)
			}
			if c, ok := arg(a, 1).(*Object); ok && in.has(c, k("cause")) {
				o.put(k("cause"), in.get(c, k("cause")), fHid)
			}
			if list != nil {
				l := in.array(nil)
				in.each(list, "", func(v any) bool { in.append(l, v); return true })
				o.put(k("errors"), l, fHid)
			}
			in.nats = in.nats[:len(in.nats)-1]
			skip := target
			if skip == c {
				skip = nil
			}
			in.stack(o, skip)
			in.nats = append(in.nats, native{c, in.f, nil, true})
			return o
		}
		c = in.class(x.name, 1, proto, build, func(_ any, a []any) any { return build(a, nil) })
		if x.name == "Error" {
			base = c
			c.put(k("stackTraceLimit"), 10.0, fAll)
			in.methods(c, "Error", m{"captureStackTrace", 2, func(_ any, a []any) any {
				o, ok := arg(a, 0).(*Object)
				if !ok {
					panic(in.typeError("Invalid object passed to captureStackTrace"))
				}
				skip, _ := arg(a, 1).(*Object)
				in.nats = in.nats[:len(in.nats)-1]
				in.stack(o, skip)
				in.nats = append(in.nats, native{c, in.f, nil, true})
				return nil
			}})
		} else {
			c.proto = base
		}
	}
}

// table is a Map or a Set: a list in the order of making, with an index.
type (
	table struct {
		m    map[any]int
		l    []entry
		gone int
		its  []*int // where those are that go through it
	}
	entry struct {
		k, v any
		gone bool
	}
	bigKey string
)

func (t *table) key(v any) any {
	switch x := v.(type) {
	case float64:
		if x != x {
			return bigKey("NaN")
		}
		if x == 0 {
			return 0.0
		}
	case *big.Int:
		return bigKey(x.Text(62))
	}
	return v
}

func (in *Interp) put(t *table, k, v any) {
	q := t.key(k)
	if i, ok := t.m[q]; ok {
		t.l[i].v = v
		return
	}
	in.charge(112)
	if t.m == nil {
		t.m = map[any]int{}
	}
	t.m[q] = len(t.l)
	t.l = append(t.l, entry{k: k, v: v})
}

func (in *Interp) take(t *table, k any) bool {
	q := t.key(k)
	i, ok := t.m[q]
	if !ok {
		return false
	}
	delete(t.m, q)
	t.l[i] = entry{gone: true}
	if t.gone++; t.gone > 64 && t.gone > len(t.l)*3/4 && len(t.its) < 32 {
		in.step(len(t.l) / 4)
		for _, at := range t.its {
			before := 0
			for _, e := range t.l[:min(*at, len(t.l))] {
				if !e.gone {
					before++
				}
			}
			*at = before
		}
		n := 0
		for _, e := range t.l {
			if !e.gone {
				t.m[t.key(e.k)] = n
				t.l[n] = e
				n++
			}
		}
		clear(t.l[n:])
		t.l, t.gone = t.l[:n], 0
	}
	return true
}

func (in *Interp) tableOf(this any, class, method string) *table {
	if o, ok := this.(*Object); ok {
		if t, ok := o.in.(*table); ok {
			return t
		}
	}
	panic(in.typeError("Method " + class + ".prototype." + method + " called on incompatible receiver " + in.brief2(this)))
}

func (in *Interp) collections() {
	for _, x := range []struct {
		name string
		p    **Object
		set  bool
		weak bool
	}{{"Map", &in.p.maps, false, false}, {"Set", &in.p.sets, true, false}, {"WeakMap", &in.p.weakMap, false, true}, {"WeakSet", &in.p.weakSet, true, true}} {
		proto := in.proto(in.p.object, "Object")
		*x.p = proto
		adder := "set"
		if x.set {
			adder = "add"
		}
		c := in.class(x.name, 0, proto, func(a []any, _ *Object) any {
			o := &Object{class: x.name, proto: proto, in: &table{}}
			in.charge(240)
			if v := arg(a, 0); !nullish(v) {
				in.hold(o)
				t := o.in.(*table)
				in.each(v, "", func(v any) bool {
					if x.set {
						in.put(t, v, v)
						return true
					}
					if !isObject(v) {
						panic(in.typeError("Iterator value " + plain(v) + " is not an entry object"))
					}
					in.put(t, in.element(v, 0.0), in.element(v, 1.0))
					return true
				})
				in.release(1)
			}
			return o
		}, func(any, []any) any { panic(in.typeError("Constructor " + x.name + " requires 'new'")) })
		self := func(this any, s string) *table { return in.tableOf(this, x.name, s) }
		walk := func(kind int) func(any, []any) any {
			return func(this any, _ []any) any {
				t := self(this, "entries")
				i := 0
				t.its = append(t.its, &i)
				w := in.walk(x.name+" Iterator", this, func() (any, bool) {
					for i < len(t.l) && t.l[i].gone {
						i++
					}
					if i >= len(t.l) {
						t.its = slices.DeleteFunc(t.its, func(p *int) bool { return p == &i })
						return nil, false
					}
					e := t.l[i]
					i++
					switch kind {
					case 0:
						return e.k, true
					case 1:
						return e.v, true
					}
					return in.array([]any{e.k, e.v}), true
				})
				w.in.(*walker).rest = func(most int) (l []any) {
					for j := i; j < len(t.l) && len(l) < most; j++ {
						switch e := t.l[j]; {
						case e.gone:
						case kind == 2:
							l = append(l, in.array([]any{e.k, e.v}))
						case kind == 1:
							l = append(l, e.v)
						default:
							l = append(l, e.k)
						}
					}
					return l
				}
				w.in.(*walker).pairs = kind == 2
				return w
			}
		}
		in.methods(proto, x.name,
			m{"has", 1, func(this any, a []any) any {
				t := self(this, "has")
				_, ok := t.m[t.key(arg(a, 0))]
				return ok
			}},
			m{"delete", 1, func(this any, a []any) any { return in.take(self(this, "delete"), arg(a, 0)) }},
			m{adder, 2, func(this any, a []any) any {
				t := self(this, adder)
				if x.weak && !isObject(arg(a, 0)) {
					panic(in.typeError("Invalid value used " + map[bool]string{true: "in weak set", false: "as weak map key"}[x.set]))
				}
				if v := arg(a, 0); x.set {
					in.put(t, v, v)
				} else {
					in.put(t, v, arg(a, 1))
				}
				return this
			}},
		)
		if !x.set {
			in.methods(proto, x.name, m{"get", 1, func(this any, a []any) any {
				t := self(this, "get")
				if i, ok := t.m[t.key(arg(a, 0))]; ok {
					return t.l[i].v
				}
				return nil
			}})
		}
		proto.put(key{y: in.p.tag}, x.name, fConf)
		if x.weak {
			continue
		}
		in.methods(proto, x.name,
			m{"clear", 0, func(this any, _ []any) any {
				t := self(this, "clear")
				for i := range t.l {
					t.l[i] = entry{gone: true}
				}
				t.m, t.gone = nil, len(t.l)
				return nil
			}},
			m{"forEach", 1, func(this any, a []any) any {
				t := self(this, "forEach")
				for i := 0; i < len(t.l); i++ {
					if e := t.l[i]; !e.gone {
						in.call(arg(a, 0), arg(a, 1), e.v, e.k, this)
					}
				}
				return nil
			}},
			m{"entries", 0, walk(2)}, m{"keys", 0, walk(0)}, m{"values", 0, walk(1)},
		)
		in.getter(proto, "size", func(this any, _ []any) any { return float64(len(self(this, "size").m)) })
		all := in.get(proto, k("entries"))
		if x.set {
			all = in.get(proto, k("values"))
			sets := func(name string, f func(a, b *table, out *table) any) m {
				return m{name, 1, func(this any, a []any) any {
					out := &Object{class: "Set", proto: proto, in: &table{}}
					in.charge(240)
					if r := f(self(this, name), self(arg(a, 0), name), out.in.(*table)); r != nil {
						return r
					}
					return out
				}}
			}
			has := func(t *table, v any) bool { _, ok := t.m[t.key(v)]; return ok }
			some := func(from, other, out *table, want bool) {
				for _, e := range from.l {
					in.step(1)
					if !e.gone && has(other, e.k) == want {
						in.put(out, e.k, e.k)
					}
				}
			}
			none := &table{}
			in.methods(proto, x.name,
				sets("union", func(a, b, out *table) any { some(a, none, out, false); some(b, none, out, false); return nil }),
				sets("intersection", func(a, b, out *table) any { some(a, b, out, true); return nil }),
				sets("difference", func(a, b, out *table) any { some(a, b, out, false); return nil }),
				sets("symmetricDifference", func(a, b, out *table) any { some(a, b, out, false); some(b, a, out, false); return nil }),
				sets("isSubsetOf", func(a, b, out *table) any { some(a, b, out, false); return len(out.m) == 0 }),
				sets("isSupersetOf", func(a, b, out *table) any { some(b, a, out, false); return len(out.m) == 0 }),
				sets("isDisjointFrom", func(a, b, out *table) any { some(a, b, out, true); return len(out.m) == 0 }),
			)
		} else {
			in.methods(c, "Map", m{"groupBy", 2, func(_ any, a []any) any {
				o := &Object{class: "Map", proto: proto, in: &table{}}
				t := o.in.(*table)
				in.hold(o)
				i := 0.0
				in.each(arg(a, 0), "", func(v any) bool {
					g := in.call(arg(a, 1), nil, v, i)
					i++
					if j, ok := t.m[t.key(g)]; ok {
						in.append(t.l[j].v.(*Object), v)
					} else {
						in.put(t, g, in.array([]any{v}))
					}
					return true
				})
				in.release(1)
				return o
			}})
		}
		proto.put(key{y: in.p.iterator}, all, fHid)
	}
	ref := in.proto(in.p.object, "Object")
	in.p.ref = ref
	in.class("WeakRef", 1, ref, func(a []any, _ *Object) any {
		if !isObject(arg(a, 0)) {
			panic(in.typeError("WeakRef: " + map[bool]string{true: "target must be an object", false: "invalid target"}[in.major() == "18"]))
		}
		o := in.object()
		o.proto = ref
		o.put(key{s: "target", y: private}, arg(a, 0), 0)
		return o
	}, nil)
	in.methods(ref, "WeakRef", m{"deref", 0, func(this any, _ []any) any { return in.get(this, key{s: "target", y: private}) }})
	fin := in.proto(in.p.object, "Object")
	in.class("FinalizationRegistry", 1, fin, func([]any, *Object) any {
		o := in.object()
		o.proto = fin
		return o
	}, nil)
	nothing := func(any, []any) any { return nil }
	in.methods(fin, "", m{"register", 2, nothing}, m{"unregister", 1, nothing})
}

func (in *Interp) promises() {
	proto := in.proto(in.p.object, "Object")
	in.p.promise = proto
	c := in.class("Promise", 1, proto, func(a []any, _ *Object) any {
		if !callable(arg(a, 0)) {
			panic(in.typeError("Promise resolver " + in.brief2(arg(a, 0)) + " is not a function"))
		}
		o := in.promise()
		in.hold(o)
		ok, bad := in.settlers(o)
		if err, failed := in.protect(func() { in.call(a[0], nil, ok, bad) }); failed {
			in.call(bad, nil, err)
		}
		in.release(1)
		return o
	}, func(any, []any) any { panic(in.typeError("Promise constructor cannot be invoked without 'new'")) })
	proto.put(key{y: in.p.tag}, "Promise", fConf)
	then := func(this, ok, bad any) *Object {
		o, p := in.isPromise(this)
		if p == nil {
			panic(in.typeError("Method Promise.prototype.then called on incompatible receiver " + in.brief2(this)))
		}
		q := in.promise()
		if o.proto != proto {
			q.proto = o.proto
		}
		in.then(o, wait{ok: ok, bad: bad, p: q})
		return q
	}
	in.methods(proto, "Promise",
		m{"then", 2, func(this any, a []any) any { return then(this, arg(a, 0), arg(a, 1)) }},
		m{"catch", 1, func(this any, a []any) any { return in.call(in.get(this, k("then")), this, nil, arg(a, 0)) }},
		m{"finally", 1, func(this any, a []any) any {
			f := arg(a, 0)
			pass := func(bad bool) *Object {
				return in.func_("", 1, func(_ any, a []any) any {
					v := arg(a, 0)
					p := in.promiseOf(in.call(f, nil))
					q := in.promise()
					back := in.func_("", 0, func(any, []any) any {
						if bad {
							panic(thrown{v})
						}
						return v
					})
					back.in.(*fn).this = v
					in.then(p, wait{ok: back, p: q})
					return q
				})
			}
			return then(this, pass(false), pass(true))
		}},
	)
	in.p.then = in.get(proto, k("then"))
	// all is what the four ways to wait for many have in common: each settled one is put into a list or ends it.
	all := func(name string, on func(state int, v any, i int, l *Object, end func(state int, v any)), last func(l *Object, end func(state int, v any))) m {
		return m{name, 1, func(_ any, a []any) any {
			r := in.promise()
			l := in.array(nil)
			end := func(state int, v any) {
				if state == kept {
					in.resolve(r, v)
				} else {
					in.settle(r, state, v)
				}
			}
			left, i := 1, 0
			in.hold(r)
			in.hold(l)
			if err, bad := in.protect(func() {
				in.each(arg(a, 0), "", func(v any) bool {
					at := i
					i++
					left++
					in.append(l, nil)
					p := in.promiseOf(v)
					react := func(state int) *Object {
						f := in.func_("", 1, func(_ any, a []any) any {
							on(state, arg(a, 0), at, l, end)
							if left--; left == 0 {
								last(l, end)
							}
							return nil
						})
						f.in.(*fn).this, f.in.(*fn).home = l, r
						return f
					}
					in.then(p, wait{ok: react(kept), bad: react(broken)})
					return true
				})
			}); bad {
				in.settle(r, broken, err)
			}
			in.release(2)
			if left--; left == 0 {
				last(l, end)
			}
			return r
		}}
	}
	done := func(l *Object, end func(int, any)) { end(kept, l) }
	in.methods(c, "Promise",
		m{"resolve", 1, func(this any, a []any) any {
			if !isObject(this) {
				panic(in.typeError("PromiseResolve called on non-object"))
			}
			return in.promiseOf(arg(a, 0))
		}},
		m{"reject", 1, func(_ any, a []any) any {
			p := in.promise()
			in.settle(p, broken, arg(a, 0))
			return p
		}},
		m{"withResolvers", 0, func(any, []any) any {
			o, p := in.object(), in.promise()
			ok, bad := in.settlers(p)
			o.put(k("promise"), p, fAll)
			o.put(k("resolve"), ok, fAll)
			o.put(k("reject"), bad, fAll)
			return o
		}},
		all("all", func(state int, v any, i int, l *Object, end func(int, any)) {
			if l.arr[i] = v; state == broken {
				end(broken, v)
			}
		}, done),
		all("allSettled", func(state int, v any, i int, l *Object, _ func(int, any)) {
			o := in.object()
			if state == kept {
				o.put(k("status"), "fulfilled", fAll)
				o.put(k("value"), v, fAll)
			} else {
				o.put(k("status"), "rejected", fAll)
				o.put(k("reason"), v, fAll)
			}
			l.arr[i] = o
		}, done),
		all("race", func(state int, v any, _ int, _ *Object, end func(int, any)) { end(state, v) }, func(*Object, func(int, any)) {}),
		all("any", func(state int, v any, i int, l *Object, end func(int, any)) {
			if l.arr[i] = v; state == kept {
				end(kept, v)
			}
		}, func(l *Object, end func(int, any)) {
			e := in.newError(in.p.aggregate, "All promises were rejected")
			e.put(k("errors"), l, fHid)
			end(broken, e)
		}),
	)
}

func (in *Interp) numbers() {
	p := &in.p
	p.num, p.boolean, p.bigint, p.symbol = in.proto(p.object, "Number"), in.proto(p.object, "Boolean"), in.proto(p.object, "BigInt"), in.proto(p.object, "Symbol")
	p.num.in, p.boolean.in = 0.0, false
	inner := func(this any, want string) any {
		if o, ok := this.(*Object); ok {
			this = o.in
		}
		if kind(this) != want {
			name, method := map[string]string{"number": "Number", "boolean": "Boolean", "bigint": "BigInt", "symbol": "Symbol"}[want], "valueOf"
			if n := len(in.nats); n > 0 {
				method = cmp.Or(in.function(in.nats[n-1].o).name, method)
			}
			panic(in.typeError(name + ".prototype." + method + " requires that 'this' be a " + name))
		}
		return this
	}
	digits := func(v any, least, most int, what string) int {
		n := in.int(v, 0)
		if n < least || n > most {
			panic(in.rangeError(what + " argument must be between " + strconv.Itoa(least) + " and " + strconv.Itoa(most)))
		}
		return n
	}
	exponent := func(s string) string { // Go has at least two digits there
		m, e, ok := strings.Cut(s, "e")
		if !ok {
			return s
		}
		return m + "e" + e[:1] + strings.TrimLeft(e[1:len(e)-1], "0") + e[len(e)-1:]
	}
	in.methods(p.num, "Number",
		m{"toString", 1, func(this any, a []any) any {
			f := inner(this, "number").(float64)
			base := in.int(arg(a, 0), 10)
			if base < 2 || base > 36 {
				panic(in.rangeError("toString() radix argument must be between 2 and 36"))
			}
			return inBase(f, base)
		}},
		m{"toLocaleString", 0, func(this any, a []any) any { return in.grouped(inner(this, "number").(float64), arg(a, 1)) }},
		m{"valueOf", 0, func(this any, _ []any) any { return inner(this, "number") }},
		m{"toFixed", 1, func(this any, a []any) any {
			f := inner(this, "number").(float64)
			n := digits(arg(a, 0), 0, 100, "toFixed() digits")
			if math.Abs(f) >= 1e21 || f != f {
				return number(f)
			}
			return fixed(f, n)
		}},
		m{"toPrecision", 1, func(this any, a []any) any {
			f := inner(this, "number").(float64)
			if arg(a, 0) == nil || f != f || math.IsInf(f, 0) {
				return number(f)
			}
			n := digits(a[0], 1, 100, "toPrecision()")
			e := 0
			if f != 0 {
				s := strconv.FormatFloat(f, 'e', n-1, 64)
				e, _ = strconv.Atoi(s[strings.IndexByte(s, 'e')+1:])
			}
			if e < -6 || e >= n {
				return exponent(strconv.FormatFloat(f, 'e', n-1, 64))
			}
			return strconv.FormatFloat(f, 'f', max(0, n-1-e), 64)
		}},
		m{"toExponential", 1, func(this any, a []any) any {
			n := -1
			if arg(a, 0) != nil {
				n = digits(a[0], 0, 100, "toExponential()")
			}
			return exponent(strconv.FormatFloat(inner(this, "number").(float64), 'e', n, 64))
		}},
	)
	toNumber := func(a []any) any {
		if len(a) == 0 {
			return 0.0
		}
		v := in.prim(a[0], "number")
		if b, ok := v.(*big.Int); ok {
			f, _ := new(big.Float).SetInt(b).Float64()
			return f
		}
		return in.num(v)
	}
	box := func(class string, proto **Object, f func(a []any) any) (func(a []any, _ *Object) any, func(_ any, a []any) any) {
		return func(a []any, _ *Object) any {
			o := in.object()
			o.class, o.proto, o.in = class, *proto, f(a)
			return o
		}, func(_ any, a []any) any { return f(a) }
	}
	ctor, call := box("Number", &p.num, toNumber)
	c := in.class("Number", 1, p.num, ctor, call)
	for name, v := range map[string]float64{"MAX_SAFE_INTEGER": 1<<53 - 1, "MIN_SAFE_INTEGER": -(1<<53 - 1), "MAX_VALUE": math.MaxFloat64, "MIN_VALUE": 5e-324, "EPSILON": 0x1p-52, "POSITIVE_INFINITY": math.Inf(1), "NEGATIVE_INFINITY": math.Inf(-1), "NaN": math.NaN()} {
		c.put(k(name), v, 0)
	}
	parseInt := m{"parseInt", 2, func(_ any, a []any) any {
		s := trim(in.str(arg(a, 0)))
		base := in.int(arg(a, 1), 0)
		sign := 1.0
		if s != "" && (s[0] == '-' || s[0] == '+') {
			if s[0] == '-' {
				sign = -1
			}
			s = s[1:]
		}
		if (base == 0 || base == 16) && len(s) > 1 && s[0] == '0' && s[1]|0x20 == 'x' {
			s, base = s[2:], 16
		}
		if base == 0 {
			base = 10
		}
		n := 0
		for n < len(s) && digit(s[n]) < base {
			n++
		}
		if n == 0 || base < 2 || base > 36 {
			return math.NaN()
		}
		if in.step(n / 64); base == 10 {
			f, _ := strconv.ParseFloat(s[:n], 64)
			return sign * f
		}
		f := 0.0
		for i := range n {
			f = f*float64(base) + float64(digit(s[i]))
		}
		return sign * f
	}}
	parseFloat := m{"parseFloat", 1, func(_ any, a []any) any {
		s := trim(in.str(arg(a, 0)))
		n := 0
		if n < len(s) && (s[n] == '-' || s[n] == '+') {
			n++
		}
		if strings.HasPrefix(s[n:], "Infinity") {
			return parse(s[:n+8])
		}
		dot, seen := false, false
		for ; n < len(s); n++ {
			if s[n] >= '0' && s[n] <= '9' {
				seen = true
			} else if s[n] == '.' && !dot {
				dot = true
			} else {
				break
			}
		}
		if !seen {
			return math.NaN()
		}
		if n < len(s) && s[n]|0x20 == 'e' {
			e := n + 1
			if e < len(s) && (s[e] == '-' || s[e] == '+') {
				e++
			}
			for e < len(s) && s[e] >= '0' && s[e] <= '9' {
				e++
				n = e
			}
		}
		return parse(s[:n])
	}}
	in.methods(c, "Number", parseInt, parseFloat,
		m{"isInteger", 1, func(_ any, a []any) any {
			f, ok := arg(a, 0).(float64)
			return ok && f == math.Trunc(f) && !math.IsInf(f, 0)
		}},
		m{"isSafeInteger", 1, func(_ any, a []any) any {
			f, ok := arg(a, 0).(float64)
			return ok && f == math.Trunc(f) && math.Abs(f) < 1<<53
		}},
		m{"isFinite", 1, func(_ any, a []any) any {
			f, ok := arg(a, 0).(float64)
			return ok && f == f && !math.IsInf(f, 0)
		}},
		m{"isNaN", 1, func(_ any, a []any) any { f, ok := arg(a, 0).(float64); return ok && f != f }},
	)
	in.global.put(k("parseInt"), in.get(c, k("parseInt")), fHid)
	in.global.put(k("parseFloat"), in.get(c, k("parseFloat")), fHid)
	in.methods(in.global, "",
		m{"isNaN", 1, func(_ any, a []any) any { f := in.num(arg(a, 0)); return f != f }},
		m{"isFinite", 1, func(_ any, a []any) any { f := in.num(arg(a, 0)); return f == f && !math.IsInf(f, 0) }},
	)
	ctor, call = box("Boolean", &p.boolean, func(a []any) any { return truth(arg(a, 0)) })
	in.class("Boolean", 1, p.boolean, ctor, call)
	in.methods(p.boolean, "Boolean",
		m{"toString", 0, func(this any, _ []any) any { return plain(inner(this, "boolean")) }},
		m{"valueOf", 0, func(this any, _ []any) any { return inner(this, "boolean") }})
	c = in.class("BigInt", 1, p.bigint, nil, func(_ any, a []any) any {
		switch v := in.prim(arg(a, 0), "number").(type) {
		case *big.Int:
			return v
		case float64:
			if v != math.Trunc(v) || math.IsInf(v, 0) {
				panic(in.rangeError("The number " + number(v) + " cannot be converted to a BigInt because it is not an integer"))
			}
			b, _ := big.NewFloat(v).Int(nil)
			return b
		case bool:
			return big.NewInt(int64(in.num(v)))
		case string:
			b, ok := in.bigOf(v)
			if !ok {
				panic(in.fail(p.syntaxError, "Cannot convert "+v+" to a BigInt"))
			}
			return b
		default:
			panic(in.typeError("Cannot convert " + plain(v) + " to a BigInt"))
		}
	})
	wrap := func(signed bool) func(any, []any) any {
		return func(_ any, a []any) any {
			n := in.int(arg(a, 0), 0)
			b, ok := arg(a, 1).(*big.Int)
			if !ok || n < 0 || n > maxBig {
				panic(in.typeError("Cannot convert " + plain(arg(a, 1)) + " to a BigInt"))
			}
			in.charge(n/8 + 64)
			mod := new(big.Int).Lsh(big.NewInt(1), uint(n))
			r := new(big.Int).Mod(b, mod)
			if signed && n > 0 && r.Bit(n-1) == 1 {
				r.Sub(r, mod)
			}
			return r
		}
	}
	in.methods(c, "BigInt", m{"asUintN", 2, wrap(false)}, m{"asIntN", 2, wrap(true)})
	in.methods(p.bigint, "BigInt",
		m{"toString", 0, func(this any, a []any) any {
			base := in.int(arg(a, 0), 10)
			if base < 2 || base > 36 {
				panic(in.rangeError("toString() radix argument must be between 2 and 36"))
			}
			return in.bigText(inner(this, "bigint").(*big.Int), base)
		}},
		m{"toLocaleString", 0, func(this any, _ []any) any {
			return thousands(in.bigText(inner(this, "bigint").(*big.Int), 10))
		}},
		m{"valueOf", 0, func(this any, _ []any) any { return inner(this, "bigint") }})
	p.bigint.put(key{y: p.tag}, "BigInt", fConf)
	c = in.class("Symbol", 0, p.symbol, nil, func(_ any, a []any) any {
		in.charge(48)
		s := ""
		if v := arg(a, 0); v != nil {
			s = in.str(v)
		}
		return &Symbol{s}
	})
	for _, s := range []*Symbol{p.iterator, p.asyncIterator, p.hasInstance, p.toPrimitive, p.tag} {
		c.put(k(strings.TrimPrefix(s.desc, "Symbol.")), s, 0)
	}
	for _, s := range []string{"species", "match", "matchAll", "replace", "search", "split", "isConcatSpreadable", "unscopables", "dispose", "asyncDispose"} {
		y := &Symbol{"Symbol." + s}
		c.put(k(s), y, 0)
		if s == "match" || s == "matchAll" || s == "replace" || s == "search" || s == "split" { // what a text does with an expression, the other way round
			f := in.func_("[Symbol."+s+"]", 1, func(this any, a []any) any {
				return in.call(in.get(p.str, k(s)), in.str(arg(a, 0)), append([]any{this}, a[min(1, len(a)):]...)...)
			})
			in.laterRegex = append(in.laterRegex, prop{k: key{y: y}, v: f, f: fHid})
		}
	}
	in.methods(c, "Symbol",
		m{"for", 1, func(_ any, a []any) any { return in.shared(in.str(arg(a, 0))) }},
		m{"keyFor", 1, func(_ any, a []any) any {
			in.step(1 + len(p.symbols)/8)
			for s, y := range p.symbols {
				if y == arg(a, 0) {
					return s
				}
			}
			return nil
		}})
	in.methods(p.symbol, "Symbol",
		m{"toString", 0, func(this any, _ []any) any { return plain(inner(this, "symbol")) }},
		m{"valueOf", 0, func(this any, _ []any) any { return inner(this, "symbol") }})
	in.getter(p.symbol, "description", func(this any, _ []any) any { return inner(this, "symbol").(*Symbol).desc })
	p.symbol.put(key{y: p.tag}, "Symbol", fConf)

	x := in.object()
	x.put(key{y: p.tag}, "Math", fConf)
	in.global.put(k("Math"), x, fHid)
	for name, v := range map[string]float64{"PI": math.Pi, "E": math.E, "LN2": math.Ln2, "LN10": math.Ln10, "LOG2E": math.Log2E, "LOG10E": math.Log10E, "SQRT2": math.Sqrt2, "SQRT1_2": math.Sqrt2 / 2} {
		x.put(k(name), v, 0)
	}
	for name, f := range map[string]func(float64) float64{"abs": math.Abs, "ceil": math.Ceil, "floor": math.Floor, "trunc": math.Trunc, "sqrt": math.Sqrt, "cbrt": math.Cbrt, "sin": math.Sin, "cos": math.Cos, "tan": math.Tan, "asin": math.Asin, "acos": math.Acos, "atan": math.Atan, "sinh": math.Sinh, "cosh": math.Cosh, "tanh": math.Tanh, "asinh": math.Asinh, "acosh": math.Acosh, "atanh": math.Atanh, "exp": math.Exp, "expm1": math.Expm1, "log": math.Log, "log2": math.Log2, "log10": math.Log10, "log1p": math.Log1p,
		"fround": func(f float64) float64 { return float64(float32(f)) },
		"round": func(f float64) float64 {
			if math.Abs(f) >= 1<<52 || f != f {
				return f
			}
			return math.Copysign(math.Floor(f+0.5), f)
		},
		"sign": func(f float64) float64 {
			if f == 0 || f != f {
				return f
			}
			return math.Copysign(1, f)
		},
		"clz32": func(f float64) float64 {
			n := 32.0
			for u := uint32Of(f); u > 0; u >>= 1 {
				n--
			}
			return n
		},
	} {
		in.methods(x, "Math", m{name, 1, func(_ any, a []any) any { return f(in.num(arg(a, 0))) }})
	}
	least := func(start float64, better func(a, b float64) float64) func(any, []any) any {
		return func(_ any, a []any) any {
			r := start
			for _, v := range a {
				in.step(1)
				r = better(r, in.num(v))
			}
			return r
		}
	}
	in.methods(x, "Math",
		m{"max", 2, least(math.Inf(-1), math.Max)}, m{"min", 2, least(math.Inf(1), math.Min)}, m{"hypot", 2, least(0, math.Hypot)},
		m{"pow", 2, func(_ any, a []any) any {
			r, _ := quickly(bPow, in.num(arg(a, 0)), in.num(arg(a, 1)))
			return r
		}},
		m{"atan2", 2, func(_ any, a []any) any { return math.Atan2(in.num(arg(a, 0)), in.num(arg(a, 1))) }},
		m{"imul", 2, func(_ any, a []any) any {
			return float64(int32Of(in.num(arg(a, 0))) * int32Of(in.num(arg(a, 1))))
		}},
		m{"random", 0, func(any, []any) any { return float64(in.random()>>11) / (1 << 53) }},
	)
}

// fixed is f with n digits behind the point, a half away from zero.
func fixed(f float64, n int) string {
	s := strconv.FormatFloat(f, 'f', n, 64)
	x := new(big.Float).SetPrec(2000).SetFloat64(math.Abs(f))
	scale := new(big.Float).SetPrec(2000).SetInt(new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(n)), nil))
	x.Mul(x, scale)
	whole, _ := x.Int(nil)
	if rest := new(big.Float).SetPrec(2000).Sub(x, new(big.Float).SetInt(whole)); rest.Cmp(big.NewFloat(0.5)) != 0 {
		if f != 0 && strings.Trim(s, "-0.") == "" && f > 0 {
			return strings.TrimPrefix(s, "-")
		}
		return s
	}
	d := new(big.Int).Add(whole, big.NewInt(1)).String()
	if len(d) <= n {
		d = strings.Repeat("0", n+1-len(d)) + d //nolint:revive // a hundred at most
	}
	if n > 0 {
		d = d[:len(d)-n] + "." + d[len(d)-n:]
	}
	if f < 0 {
		d = "-" + d
	}
	return d
}

func inBase(f float64, base int) string {
	if base == 10 || f != f || math.IsInf(f, 0) {
		return number(f)
	}
	whole, part := math.Modf(math.Abs(f))
	b, _ := big.NewFloat(whole).Int(nil)
	s := b.Text(base)
	if part > 0 {
		s += "."
		delta := math.Max(math.Nextafter(math.Abs(f), math.Inf(1))-math.Abs(f), 5e-324) / 2
		for range 1100 {
			part *= float64(base)
			delta *= float64(base)
			d := math.Floor(part)
			if part -= d; part > 0.5 && part+delta > 1 {
				d++
				part = 0
			}
			s += strconv.FormatInt(int64(d), base)
			if part < delta || part == 0 {
				break
			}
		}
	}
	if f < 0 {
		s = "-" + s
	}
	return s
}

func thousands(s string) string {
	sign := ""
	if strings.HasPrefix(s, "-") {
		sign, s = "-", s[1:]
	}
	b := []byte(s)
	if len(b) > 1<<16 {
		return sign + s
	}
	for i := len(b) - 3; i > 0; i -= 3 {
		b = slices.Insert(b, i, ',')
	}
	return sign + string(b)
}

func (in *Interp) grouped(f float64, options any) string {
	if f != f {
		return "NaN"
	}
	least, most := 0, 3
	before, after := "", ""
	if o, ok := options.(*Object); ok {
		switch in.get(o, k("style")) {
		case "percent":
			f, most, after = f*100, 0, "%"
		case "currency":
			c := in.str(in.get(o, k("currency")))
			if len(c) != 3 {
				panic(in.rangeError("Invalid currency code : " + c))
			}
			c = strings.ToUpper(c)
			s, ok := map[string]string{"USD": "$", "EUR": "€", "GBP": "£", "JPY": "¥", "AUD": "A$", "CAD": "CA$", "CNY": "CN¥", "INR": "₹", "KRW": "₩"}[c]
			if !ok {
				s = c + "\u00a0"
			}
			before, least, most = s, 2, 2
			if c == "JPY" || c == "KRW" {
				least, most = 0, 0
			}
		}
		least = max(0, min(20, in.int(in.get(o, k("minimumFractionDigits")), least)))
		most = max(least, min(20, in.int(in.get(o, k("maximumFractionDigits")), max(most, least))))
	}
	whole, part, _ := strings.Cut(fixed(f, most), ".")
	for len(part) > least && strings.HasSuffix(part, "0") {
		part = part[:len(part)-1]
	}
	if whole = thousands(whole); part != "" {
		whole += "." + part
	}
	if neg := strings.HasPrefix(whole, "-"); neg && before != "" {
		return "-" + before + whole[1:] + after
	}
	return before + whole + after
}

func upper(s string) string { return strings.ReplaceAll(strings.ToUpper(s), "ß", "SS") }
