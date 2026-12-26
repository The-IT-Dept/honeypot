package js

import "slices"

// A proxy is an object of the class Proxy that has this inside: on its own, or in the function that it is if what it stands
// for is one.
type proxy struct {
	target, by *Object // by has the traps, and is nil once the proxy was revoked
}

func (x *proxy) weigh(w *weigher) {
	w.n += 48
	w.add(x.target)
	w.add(x.by)
}

func proxyOf(o *Object) *proxy {
	if o == nil || o.class != "Proxy" {
		return nil
	}
	switch x := o.in.(type) {
	case *proxy:
		return x
	case *fn:
		return x.proxy
	}
	return nil
}

// trap is the function for one of the things that are done to objects, or nil where the target answers itself.
func (in *Interp) trap(x *proxy, name string) any {
	if x.by == nil {
		panic(in.typeError("Cannot perform '" + name + "' on a proxy that has been revoked"))
	}
	f := in.get(x.by, k(name))
	if nullish(f) {
		return nil
	}
	if !callable(f) {
		panic(in.typeError(in.brief2(f) + " returned for property '" + name + "' of object '#<Object>' is not a function"))
	}
	return f
}

func (in *Interp) refused(what string, k key) thrown {
	return in.typeError("'" + what + "' on proxy: trap returned falsish for property '" + name(k) + "'")
}

func (in *Interp) proxyOwn(x *proxy, q key) (prop, bool) {
	in.deep()
	defer func() { in.nest-- }()
	if f := in.trap(x, "getOwnPropertyDescriptor"); f != nil {
		d, ok := in.call(f, x.by, x.target, in.keyValue(q)).(*Object)
		if !ok {
			return prop{}, false
		}
		t := &Object{class: "Object"}
		in.defineBy(t, q, d)
		return in.own(t, q)
	}
	return in.own(x.target, q)
}

func (in *Interp) proxyGet(x *proxy, q key, this any) any {
	in.deep()
	defer func() { in.nest-- }()
	if f := in.trap(x, "get"); f != nil {
		return in.call(f, x.by, x.target, in.keyValue(q), this)
	}
	return in.getFor(x.target, q, this)
}

func (in *Interp) proxySet(x *proxy, q key, v, this any, strict bool) {
	in.deep()
	defer func() { in.nest-- }()
	if f := in.trap(x, "set"); f != nil {
		if !truth(in.call(f, x.by, x.target, in.keyValue(q), v, this)) && strict {
			panic(in.refused("set", q))
		}
		return
	}
	in.set(x.target, q, v)
}

func (in *Interp) proxyHas(x *proxy, q key) bool {
	in.deep()
	defer func() { in.nest-- }()
	if f := in.trap(x, "has"); f != nil {
		return truth(in.call(f, x.by, x.target, in.keyValue(q)))
	}
	return in.has(x.target, q)
}

func (in *Interp) proxyRemove(x *proxy, q key, strict bool) bool {
	in.deep()
	defer func() { in.nest-- }()
	if f := in.trap(x, "deleteProperty"); f != nil {
		ok := truth(in.call(f, x.by, x.target, in.keyValue(q)))
		if !ok && strict {
			panic(in.refused("deleteProperty", q))
		}
		return ok
	}
	return in.remove(x.target, q)
}

func (in *Interp) proxyDefine(x *proxy, q key, d any) {
	in.deep()
	defer func() { in.nest-- }()
	if f := in.trap(x, "defineProperty"); f != nil {
		if !truth(in.call(f, x.by, x.target, in.keyValue(q), d)) {
			panic(in.refused("defineProperty", q))
		}
		return
	}
	in.defineBy(x.target, q, d)
}

func (in *Interp) proxyKeys(x *proxy, hidden, symbols bool) (l []key) {
	in.deep()
	defer func() { in.nest-- }()
	f := in.trap(x, "ownKeys")
	if f == nil {
		return in.keys(x.target, hidden, symbols)
	}
	all := in.items(in.call(f, x.by, x.target))
	in.charge(24 * len(all))
	for _, v := range all {
		q := in.key(v)
		if q.y != nil && !symbols {
			continue
		}
		if !hidden {
			if p, ok := in.proxyOwn(x, q); !ok || p.f&fEnum == 0 {
				continue
			}
		}
		l = append(l, q)
	}
	return l
}

func (in *Interp) proxies() {
	build := func(a []any) *Object {
		t, ok := arg(a, 0).(*Object)
		by, is := arg(a, 1).(*Object)
		if !ok || !is {
			panic(in.typeError("Cannot create proxy with a non-object as target or handler"))
		}
		in.charge(400)
		x := &proxy{t, by}
		o := &Object{class: "Proxy", proto: t.proto, in: x}
		g := in.function(t)
		if g == nil {
			return o
		}
		f := &fn{proxy: x, noName: true}
		f.native = func(this any, a []any) any {
			if h := in.trap(x, "apply"); h != nil {
				return in.call(h, x.by, x.target, this, in.array(slices.Clone(a)))
			}
			return in.call(x.target, this, a...)
		}
		if g.ctor != nil || g.c != nil && !g.c.arrow || g.bound != nil {
			f.ctor = func(a []any, target *Object) any {
				if h := in.trap(x, "construct"); h != nil {
					r := in.call(h, x.by, x.target, in.array(slices.Clone(a)), target)
					if !isObject(r) {
						panic(in.typeError("proxy [[Construct]] must return an object"))
					}
					return r
				}
				if target == o {
					target = x.target
				}
				return in.construct(x.target, a, target)
			}
		}
		o.in = f
		return o
	}
	c := in.func_("Proxy", 2, func(any, []any) any { panic(in.typeError("Constructor Proxy requires 'new'")) })
	c.in.(*fn).ctor = func(a []any, _ *Object) any { return build(a) }
	in.global.put(k("Proxy"), c, fHid)
	in.methods(c, "Proxy", m{"revocable", 2, func(_ any, a []any) any {
		o := build(a)
		r := in.object()
		r.put(k("proxy"), o, fAll)
		r.put(k("revoke"), in.func_("", 0, func(any, []any) any { proxyOf(o).by = nil; return nil }), fAll)
		return r
	}})
}
