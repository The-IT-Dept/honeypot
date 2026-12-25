package js

import (
	"slices"
	"strconv"
)

// loop runs a for: over the values of something, over its keys, or with a condition.
func (m *vm) loop(live bool) {
	m.at++
	m.take("await")
	head := m.at
	m.skip()
	body := m.at
	m.statement(false)
	after := m.at
	if !live {
		return
	}
	defer func() { m.at = after }()
	m.at = head + 1
	if m.is("var") || m.is("let") || m.is("const") {
		m.at++
	}
	if t := m.tok(); t.kind == word || t.s == "{" || t.s == "[" {
		p := m.pattern(false)
		if in := m.is("in"); in || m.is("of") {
			m.at++
			v := m.expr(true)
			var l []any
			if in {
				for _, k := range m.keysOf(v) {
					l = append(l, k)
				}
			} else {
				l = slices.Clone(m.items(v))
			}
			for _, w := range l {
				m.bind(p, w, m.vars)
				if m.round(body) {
					return
				}
			}
			return
		}
	}
	m.at = head + 1
	m.statement(true) // with its semicolon
	for test := m.at; ; {
		if m.at = test; !m.is(";") && !truth(m.expr(true)) {
			return
		}
		m.want(";")
		next := m.at
		if m.round(body) {
			return
		}
		if m.at = next; !m.is(")") {
			m.expr(true)
		}
	}
}

// round runs the body of a loop once, and reports whether it was left.
func (m *vm) round(body int) bool {
	m.step()
	m.at = body
	m.statement(true)
	left := m.jump == 'b'
	m.jump = 0
	return left
}

func (m *vm) while(live bool) {
	m.at++
	test := m.at
	m.skip()
	body := m.at
	m.statement(false)
	after := m.at
	for live {
		if m.at = test + 1; !truth(m.expr(true)) || m.round(body) {
			break
		}
	}
	m.at = after
}

func (m *vm) do(live bool) {
	m.at++
	body := m.at
	m.statement(false)
	m.want("while")
	test := m.at
	m.skip()
	m.take(";")
	after := m.at
	for live && !m.round(body) {
		if m.at = test + 1; !truth(m.expr(true)) {
			break
		}
	}
	m.at = after
}

// choose is a switch.
func (m *vm) choose(live bool) {
	m.at++
	m.want("(")
	v := m.expr(live)
	m.want(")")
	open := m.at
	m.skip()
	after := m.at
	if !live {
		return
	}
	defer func() { m.at, m.jump = after, map[byte]byte{'c': 'c'}[m.jump] }()
	other := -1
	for on, from := false, open+1; ; {
		for m.at = from; m.at < after-1; {
			switch {
			case m.take("case"):
				w := m.expr(!on)
				m.want(":")
				on = on || m.same(v, w, true)
			case m.is("default") && m.toks[m.at+1].s == ":":
				if m.at += 2; other < 0 {
					other = m.at
				}
			default:
				if m.statement(on); m.jump != 0 {
					return
				}
			}
		}
		if on || other < 0 {
			return
		}
		on, from = true, other
	}
}

// items are the values that a loop over v goes through.
func (m *vm) items(v any) []any {
	switch v := v.(type) {
	case *list:
		return v.l
	case *set:
		return v.items(m)
	case string:
		m.more(len(v))
		l := make([]any, 0, len(v))
		for _, c := range v {
			l = append(l, string(c))
		}
		return l
	case buffer:
		m.more(len(v))
		l := make([]any, len(v))
		for i := range len(v) {
			l[i] = float64(v[i])
		}
		return l
	case *object:
		if n, ok := v.m["length"].(float64); ok && n >= 0 && n < 10000 {
			m.more(int(n))
			l := make([]any, int(n))
			for i := range l {
				l[i] = v.m[strconv.Itoa(i)]
			}
			return l
		}
	}
	panic(thrown{m.newError([]any{"undefined is not iterable"})})
}

func (m *vm) keysOf(v any) (l []string) {
	switch v := v.(type) {
	case *object:
		return slices.Clone(v.keys)
	case *list:
		m.more(len(v.l))
		for i := range v.l {
			l = append(l, strconv.Itoa(i))
		}
	case string:
		m.more(len(v))
		for i := range len(v) {
			l = append(l, strconv.Itoa(i))
		}
	}
	return l
}
