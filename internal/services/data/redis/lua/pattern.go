package lua

import "strings"

// matcher is Lua's own pattern matching.
type matcher struct {
	vm   *VM
	s, p string
	caps [][2]int // start and length; a length of -1 is still open, -2 is a position
	deep int
}

func class(c, k byte) bool {
	letter, digit := c|0x20 >= 'a' && c|0x20 <= 'z', c >= '0' && c <= '9'
	r := false
	switch k | 0x20 {
	case 'a':
		r = letter
	case 'c':
		r = c < ' ' || c == 0x7f
	case 'd':
		r = digit
	case 'l':
		r = c >= 'a' && c <= 'z'
	case 'p':
		r = c > ' ' && c < 0x7f && !letter && !digit
	case 's':
		r = c == ' ' || c >= '\t' && c <= '\r'
	case 'u':
		r = c >= 'A' && c <= 'Z'
	case 'w':
		r = letter || digit
	case 'x':
		r = digit || c|0x20 >= 'a' && c|0x20 <= 'f'
	case 'z':
		r = c == 0
	default:
		return k == c
	}
	return r != (k >= 'A' && k <= 'Z')
}

// item is the end of the single thing at p, such as %a, [^x-y] or a letter.
func (m *matcher) item(p int) int {
	switch m.p[p] {
	case '%':
		if p+1 >= len(m.p) {
			m.vm.Fail("malformed pattern (ends with '%%')")
		}
		return p + 2
	case '[':
		i := p + 1
		if i < len(m.p) && m.p[i] == '^' {
			i++
		}
		for first := true; ; first = false {
			if i >= len(m.p) {
				m.vm.Fail("malformed pattern (missing ']')")
			}
			if m.p[i] == ']' && !first {
				return i + 1
			}
			if m.p[i] == '%' {
				i++
			}
			i++
		}
	}
	return p + 1
}

func (m *matcher) single(s, p, end int) bool {
	if s >= len(m.s) {
		return false
	}
	c := m.s[s]
	switch m.p[p] {
	case '.':
		return true
	case '%':
		return class(c, m.p[p+1])
	case '[':
		p++
		not := m.p[p] == '^'
		if not {
			p++
		}
		for end--; p < end; p++ {
			switch {
			case m.p[p] == '%' && p+1 < end:
				if p++; class(c, m.p[p]) {
					return !not
				}
			case p+2 < end && m.p[p+1] == '-':
				if m.p[p] <= c && c <= m.p[p+2] {
					return !not
				}
				p += 2
			case m.p[p] == c:
				return !not
			}
		}
		return not
	}
	return m.p[p] == c
}

// match returns where a match of the pattern from p that starts at s ends, or -1.
func (m *matcher) match(s, p int) int {
	if m.deep++; m.deep > 200 {
		m.vm.Fail("pattern too complex")
	}
	defer func() { m.deep-- }()
	for p < len(m.p) {
		m.vm.spend(1, 0)
		switch {
		case m.p[p] == '(':
			n := -1
			if p+1 < len(m.p) && m.p[p+1] == ')' {
				n = -2
				p++
			}
			m.caps = append(m.caps, [2]int{s, n})
			if r := m.match(s, p+1); r >= 0 {
				return r
			}
			m.caps = m.caps[:len(m.caps)-1]
			return -1
		case m.p[p] == ')':
			i := len(m.caps) - 1
			for i >= 0 && m.caps[i][1] != -1 {
				i--
			}
			if i < 0 {
				m.vm.Fail("invalid pattern capture")
			}
			m.caps[i][1] = s - m.caps[i][0]
			if r := m.match(s, p+1); r >= 0 {
				return r
			}
			m.caps[i][1] = -1
			return -1
		case m.p[p] == '$' && p+1 == len(m.p):
			if s == len(m.s) {
				return s
			}
			return -1
		case m.p[p] == '%' && p+1 < len(m.p) && m.p[p+1] == 'b':
			if p+3 >= len(m.p) {
				m.vm.Fail("unbalanced pattern")
			}
			if s >= len(m.s) || m.s[s] != m.p[p+2] {
				return -1
			}
			n, i := 1, s+1
			for ; i < len(m.s) && n > 0; i++ {
				switch m.s[i] { // the closing one first, as they may be the same
				case m.p[p+3]:
					n--
				case m.p[p+2]:
					n++
				}
			}
			if m.vm.spend((i-s)/8, 0); n > 0 {
				return -1
			}
			s, p = i, p+4
			continue
		case m.p[p] == '%' && p+1 < len(m.p) && m.p[p+1] >= '1' && m.p[p+1] <= '9':
			i := int(m.p[p+1] - '1')
			if i >= len(m.caps) || m.caps[i][1] < 0 {
				m.vm.Fail("invalid capture index")
			}
			c := m.s[m.caps[i][0] : m.caps[i][0]+m.caps[i][1]]
			m.vm.over(c)
			if !strings.HasPrefix(m.s[s:], c) {
				return -1
			}
			s, p = s+len(c), p+2
			continue
		}
		end := m.item(p)
		var q byte
		if end < len(m.p) {
			q = m.p[end]
		}
		switch q {
		case '?':
			if m.single(s, p, end) {
				if r := m.match(s+1, end+1); r >= 0 {
					return r
				}
			}
			p = end + 1
		case '*', '+':
			i := 0
			for m.single(s+i, p, end) {
				i++
			}
			m.vm.spend(1+i/8, 0)
			least := 0
			if q == '+' {
				least = 1
			}
			for ; i >= least; i-- {
				if r := m.match(s+i, end+1); r >= 0 {
					return r
				}
			}
			return -1
		case '-':
			for {
				if r := m.match(s, end+1); r >= 0 {
					return r
				}
				if !m.single(s, p, end) {
					return -1
				}
				s++
			}
		default:
			if !m.single(s, p, end) {
				return -1
			}
			s, p = s+1, end
		}
	}
	return s
}

// got returns what was captured, or all of the match if nothing was.
func (m *matcher) got(s, e int, all bool) []any {
	if len(m.caps) == 0 && all {
		return []any{m.s[s:e]}
	}
	var out []any
	for _, c := range m.caps {
		switch c[1] {
		case -1:
			m.vm.Fail("unfinished capture")
		case -2:
			out = append(out, float64(c[0]+1))
		default:
			out = append(out, m.s[c[0]:c[0]+c[1]])
		}
	}
	return out
}

// from looks for the pattern at or after s.
func (m *matcher) from(s int) (int, int) {
	p := 0
	if strings.HasPrefix(m.p, "^") {
		p = 1
	}
	for ; s <= len(m.s); s++ {
		m.caps = m.caps[:0]
		if e := m.match(s, p); e >= 0 {
			return s, e
		}
		if p == 1 {
			break
		}
	}
	return -1, -1
}

func (vm *VM) find(a []any, f string) []any {
	m := &matcher{vm: vm, s: vm.string(a, 0, f), p: vm.string(a, 1, f)}
	i, _ := span(vm.opt(a, 2, 1), -1, len(m.s))
	if n := vm.opt(a, 2, 1); n > len(m.s) {
		i = len(m.s)
	}
	vm.spend(len(m.p)/16, 0)
	if f == "find" && (truth(arg(a, 3)) || !strings.ContainsAny(m.p, "^$*+?.([%-")) {
		vm.spend(1+len(m.s)/16, 0)
		j := strings.Index(m.s[i:], m.p)
		if j < 0 {
			return []any{nil}
		}
		return []any{float64(i + j + 1), float64(i + j + len(m.p))}
	}
	s, e := m.from(i)
	if s < 0 {
		return []any{nil}
	}
	if f == "find" {
		return append([]any{float64(s + 1), float64(e)}, m.got(s, e, false)...)
	}
	return m.got(s, e, true)
}

func gmatch(vm *VM, a []any) []any {
	m := &matcher{vm: vm, s: vm.string(a, 0, "gmatch"), p: vm.string(a, 1, "gmatch")}
	at := 0
	return []any{Native(func(vm *VM, _ []any) []any {
		m.vm = vm
		s, e := -1, -1
		if at <= len(m.s) {
			s, e = m.from(at)
		}
		if s < 0 {
			at = len(m.s) + 1
			return []any{nil}
		}
		if at = e; s == e {
			at++
		}
		return m.got(s, e, true)
	})}
}

func gsub(vm *VM, a []any) []any {
	m := &matcher{vm: vm, s: vm.string(a, 0, "gsub"), p: vm.string(a, 1, "gsub")}
	most := vm.opt(a, 3, len(m.s)+1)
	by := arg(a, 2)
	switch by.(type) {
	case string, float64, *Table, *closure, Native:
	default:
		vm.bad(2, "gsub", "string/function/table", a)
	}
	var b strings.Builder
	n, at := 0, 0
	p := 0
	if strings.HasPrefix(m.p, "^") {
		p = 1
	}
	for n < most {
		m.caps = m.caps[:0]
		e := m.match(at, p)
		if e >= 0 {
			n++
			before := b.Len()
			m.replace(&b, by, at, e)
			vm.spend(1+(b.Len()-before)/256, b.Len()-before)
		}
		if e > at {
			at = e
		} else if at < len(m.s) {
			b.WriteByte(m.s[at])
			at++
		} else {
			break
		}
		if p == 1 {
			break
		}
	}
	b.WriteString(m.s[min(at, len(m.s)):])
	vm.spend(b.Len()/256, b.Len())
	return []any{b.String(), float64(n)}
}

func (m *matcher) replace(b *strings.Builder, by any, s, e int) {
	var v any
	switch by := by.(type) {
	case *Table:
		v = by.Get(m.got(s, e, true)[0])
	case string, float64:
		t := text(by)
		for i := 0; i < len(t); i++ {
			switch {
			case t[i] != '%' || i+1 >= len(t):
				b.WriteByte(t[i])
				continue
			case t[i+1] == '0':
				m.vm.spend(0, e-s)
				b.WriteString(m.s[s:e])
			case t[i+1] >= '1' && t[i+1] <= '9':
				c := m.got(s, e, true)
				if int(t[i+1]-'1') >= len(c) {
					m.vm.Fail("invalid capture index")
				}
				b.WriteString(text(c[t[i+1]-'1']))
			default:
				b.WriteByte(t[i+1])
			}
			i++
			m.vm.spend(1, e-s)
		}
		return
	default:
		v = one(m.vm.call(by, m.got(s, e, true)))
	}
	if !truth(v) {
		v = m.s[s:e]
	}
	b.WriteString(text(v))
}
