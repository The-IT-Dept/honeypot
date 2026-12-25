package js

import "strings"

const (
	pending = iota
	kept
	rejected
)

// promise is settled at once, or never: nothing in here takes time.
type promise struct {
	state   int
	v       any
	handled bool // somebody waits for it, so that its failure is not the script's
	then    []func()
}

func (m *vm) settle(p *promise, state int, v any) {
	if p.state != pending {
		return
	}
	if q, ok := v.(*promise); ok && state == kept {
		if q != p {
			m.when(q, func() { m.settle(p, q.state, q.v) })
		}
		return
	}
	if p.state, p.v = state, v; state == rejected {
		m.loose = append(m.loose, p)
	}
	for _, f := range p.then {
		f()
	}
	p.then = nil
}

func (m *vm) when(p *promise, f func()) {
	m.grow(64)
	if p.handled = true; p.state == pending {
		p.then = append(p.then, f)
		return
	}
	f()
}

// promised is what an async function gives.
func (m *vm) promised(f func() any) (p *promise) {
	m.grow(64)
	p = &promise{}
	depth := m.depth
	defer func() {
		switch x := recover().(type) {
		case nil:
		case thrown:
			m.depth = depth
			m.settle(p, rejected, x.v)
		default:
			panic(x)
		}
	}()
	m.settle(p, kept, f())
	return p
}

func (m *vm) await(v any) any {
	p, ok := v.(*promise)
	if !ok {
		return v
	}
	if p.handled = true; p.state == rejected {
		panic(thrown{p.v})
	}
	return p.v
}

func (m *vm) promiseMember(p *promise, k string) any {
	next := func(to func(state int, v any) any) *promise {
		q := &promise{}
		m.when(p, func() {
			r := m.promised(func() any { return to(p.state, p.v) })
			m.when(r, func() { m.settle(q, r.state, r.v) })
		})
		return q
	}
	run := func(f any, state int, v any) any {
		if _, ok := f.(*function); ok {
			return m.call(f, []any{v})
		} else if state == rejected {
			panic(thrown{v})
		}
		return v
	}
	switch k {
	case "then", "catch":
		return native(func(l []any) any {
			good, bad := arg(l, 0), arg(l, 1)
			if k == "catch" {
				good, bad = nil, good
			}
			return next(func(state int, v any) any {
				if state == rejected {
					return run(bad, state, v)
				}
				return run(good, state, v)
			})
		})
	case "finally":
		return native(func(l []any) any {
			return next(func(state int, v any) any {
				m.call(arg(l, 0), nil)
				return run(nil, state, v)
			})
		})
	}
	return nil
}

func (m *vm) promises() any {
	return m.class("Promise", func(l []any) any {
		p := &promise{}
		end := func(state int) *function {
			return native(func(l []any) any { m.settle(p, state, arg(l, 0)); return nil })
		}
		r := m.promised(func() any { return m.call(arg(l, 0), []any{end(kept), end(rejected)}) })
		if r.handled = true; r.state == rejected {
			m.settle(p, rejected, r.v)
		}
		return p
	}, "resolve", func(l []any) any {
		return m.promised(func() any { return arg(l, 0) })
	}, "reject", func(l []any) any {
		return m.promised(func() any { panic(thrown{arg(l, 0)}) })
	}, "all,allSettled,race,any", func(l []any, how string) any {
		return m.promised(func() any {
			out := &list{}
			for _, v := range m.items(arg(l, 0)) {
				m.more(4)
				p, ok := v.(*promise)
				if !ok {
					p = &promise{state: kept, v: v}
				}
				switch p.handled = true; {
				case how == "allSettled" && p.state == rejected:
					out.l = append(out.l, fields("status", "rejected", "reason", p.v))
				case how == "allSettled":
					out.l = append(out.l, fields("status", "fulfilled", "value", p.v))
				case how == "any" && p.state != kept, how == "race" && p.state == pending:
				case how == "any", how == "race":
					return m.await(p)
				default:
					out.l = append(out.l, m.await(p))
				}
			}
			return out
		})
	})
}

// class is a function that makes something, with others that belong to it: their names, and func([]any) any or one that
// is told by which of the names it was called.
func (m *vm) class(name string, f func([]any) any, kv ...any) *function {
	c := &function{native: f, name: name, props: map[string]any{}}
	for i := 0; i+1 < len(kv); i += 2 {
		names, _ := kv[i].(string)
		for n := range strings.SplitSeq(names, ",") {
			switch g := kv[i+1].(type) {
			case func([]any) any:
				c.props[n] = &function{native: g, name: n}
			case func([]any, string) any:
				c.props[n] = &function{native: func(l []any) any { return g(l, n) }, name: n}
			default:
				c.props[n] = g
			}
		}
	}
	return c
}
