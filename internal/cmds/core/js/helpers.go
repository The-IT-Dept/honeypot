package js

// iterators are the methods that all iterators have since V8 12.2, and the class of that name. Those of 18 have none.
func (in *Interp) iterators() {
	proto := in.p.iter
	var c *Object
	c = in.class("Iterator", 0, proto, func(_ []any, target *Object) any {
		if target != nil && target != c {
			return in.object()
		}
		panic(in.typeError("Abstract class Iterator not directly constructable"))
	}, func(any, []any) any { panic(in.typeError("Constructor Iterator requires 'new'")) })
	// Both are accessors, so that classes that were written before it could still set their own: an iterator therefore
	// shows as "Object [Array Iterator] {}", with no name of a class.
	for _, x := range []struct {
		k    key
		name string
		v    any
	}{{kConstructor, "constructor", c}, {key{y: in.p.tag}, "[Symbol.toStringTag]", "Iterator"}} {
		in.access(proto, x.k, in.func_("get "+x.name, 0, func(any, []any) any { return x.v }), 'g', fConf)
		in.access(proto, x.k, in.func_("set "+x.name, 1, func(this any, a []any) any {
			o, ok := this.(*Object)
			if !ok || o == proto {
				panic(in.typeError("Cannot assign to read only property '" + x.name + "' of object '[object Object]'"))
			}
			in.define(o, prop{k: x.k, v: arg(a, 0), f: fAll}, true)
			return nil
		}), 's', fConf)
	}
	in.methods(c, "Iterator", m{"from", 1, func(_ any, a []any) any {
		it := in.iterate(arg(a, 0), "", false)
		return in.walk("Wrap for valid Iterator", it, func() (any, bool) { return in.next(it) })
	}})
	source := func(this any) *iter {
		if !isObject(this) {
			panic(in.typeError("Iterator helper called on non-object"))
		}
		return &iter{o: this, next: in.get(this, k("next"))}
	}
	number := func(v any) int {
		f := in.num(v)
		if f != f || f < 0 {
			panic(in.rangeError(in.inspect(v, 0) + " must be positive"))
		}
		return int(min(f, 1<<53))
	}
	// lazy is a method that gives another iterator; whole is one that goes through all there is.
	lazy := func(name string, make func(it *iter, v any) func() (any, bool)) m {
		return m{name, 1, func(this any, a []any) any {
			it := source(this)
			next := make(it, arg(a, 0))
			return in.walk("Iterator Helper", in.array([]any{it.o, arg(a, 0)}), func() (any, bool) {
				in.step(1)
				return next()
			})
		}}
	}
	whole := func(name string, f func(it *iter, a []any) any) m {
		return m{name, 1, func(this any, a []any) any { return f(source(this), a) }}
	}
	// until calls f for each value and stops when it says so.
	until := func(it *iter, v any, f func(x, r any) bool) {
		g := in.fnArg(v)
		for i := 0; ; i++ {
			in.step(1)
			x, ok := in.next(it)
			if !ok {
				return
			}
			if f(x, in.call(g, nil, x, float64(i))) {
				in.close(it)
				return
			}
		}
	}
	in.methods(proto, "Iterator",
		lazy("map", func(it *iter, v any) func() (any, bool) {
			f, i := in.fnArg(v), -1
			return func() (any, bool) {
				x, ok := in.next(it)
				if i++; !ok {
					return nil, false
				}
				return in.call(f, nil, x, float64(i)), true
			}
		}),
		lazy("filter", func(it *iter, v any) func() (any, bool) {
			f, i := in.fnArg(v), -1
			return func() (any, bool) {
				for {
					in.step(1)
					x, ok := in.next(it)
					if i++; !ok {
						return nil, false
					}
					if truth(in.call(f, nil, x, float64(i))) {
						return x, true
					}
				}
			}
		}),
		lazy("take", func(it *iter, v any) func() (any, bool) {
			n := number(v)
			return func() (any, bool) {
				if n--; n < 0 {
					in.close(it)
					return nil, false
				}
				return in.next(it)
			}
		}),
		lazy("drop", func(it *iter, v any) func() (any, bool) {
			n := number(v)
			return func() (any, bool) {
				for ; n > 0; n-- {
					in.step(1)
					if _, ok := in.next(it); !ok {
						return nil, false
					}
				}
				return in.next(it)
			}
		}),
		lazy("flatMap", func(it *iter, v any) func() (any, bool) {
			f, i := in.fnArg(v), -1
			var part *iter
			return func() (any, bool) {
				for {
					in.step(1)
					if part != nil {
						if x, ok := in.next(part); ok {
							return x, true
						}
					}
					x, ok := in.next(it)
					if i++; !ok {
						return nil, false
					}
					part = in.iterate(in.call(f, nil, x, float64(i)), "", false)
				}
			}
		}),
		whole("toArray", func(it *iter, _ []any) any {
			o := in.array(nil)
			in.hold(o)
			defer in.release(1)
			for {
				in.step(1)
				x, ok := in.next(it)
				if !ok {
					return o
				}
				in.append(o, x)
			}
		}),
		whole("forEach", func(it *iter, a []any) any {
			until(it, arg(a, 0), func(any, any) bool { return false })
			return nil
		}),
		whole("some", func(it *iter, a []any) any {
			yes := false
			until(it, arg(a, 0), func(_, r any) bool { yes = truth(r); return yes })
			return yes
		}),
		whole("every", func(it *iter, a []any) any {
			yes := true
			until(it, arg(a, 0), func(_, r any) bool { yes = truth(r); return !yes })
			return yes
		}),
		whole("find", func(it *iter, a []any) any {
			var found any
			until(it, arg(a, 0), func(x, r any) bool {
				if truth(r) {
					found = x
				}
				return truth(r)
			})
			return found
		}),
		whole("reduce", func(it *iter, a []any) any {
			f := in.fnArg(arg(a, 0))
			v, ok := arg(a, 1), len(a) > 1
			if !ok {
				if v, ok = in.next(it); !ok {
					panic(in.typeError("Reduce of a done iterator with no initial value"))
				}
			}
			for i := 0; ; i++ {
				in.step(1)
				x, more := in.next(it)
				if !more {
					return v
				}
				v = in.call(f, nil, v, x, float64(i))
			}
		}),
	)
}
