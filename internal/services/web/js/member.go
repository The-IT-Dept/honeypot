package js

import (
	"math"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// set is a Set, or a Map if it has values.
type set struct {
	keys   []any
	values []any
	at     map[string]int
	pairs  bool
}

func (m *vm) setKey(v any) string {
	switch v.(type) {
	case *list, *object, *function, *regex, *set, *promise:
		return "" // each is only itself: see where
	}
	return m.typeOf(v) + m.str(v)
}

func (s *set) where(m *vm, k any) int {
	if n := m.setKey(k); n != "" {
		if i, ok := s.at[n]; ok {
			return i
		}
		return -1
	}
	m.over(16 * len(s.keys))
	return slices.Index(s.keys, k)
}

func (s *set) add(m *vm, k, v any) {
	i := s.where(m, k)
	if i < 0 {
		m.grow(64)
		i = len(s.keys)
		s.keys, s.values = append(s.keys, k), append(s.values, nil)
		if n := m.setKey(k); n != "" {
			s.at[n] = i
		}
	}
	s.values[i] = v
}

func (s *set) items(m *vm) []any {
	if !s.pairs {
		return s.keys
	}
	m.more(4 * len(s.keys))
	l := make([]any, len(s.keys))
	for i, k := range s.keys {
		l[i] = &list{l: []any{k, s.values[i]}}
	}
	return l
}

func (m *vm) setMember(s *set, k string) any {
	switch k {
	case "size":
		return float64(len(s.keys))
	case "add", "set":
		return native(func(l []any) any { s.add(m, arg(l, 0), arg(l, 1)); return s })
	case "has":
		return native(func(l []any) any { return s.where(m, arg(l, 0)) >= 0 })
	case "get":
		return native(func(l []any) any {
			if i := s.where(m, arg(l, 0)); i >= 0 {
				return s.values[i]
			}
			return nil
		})
	case "delete":
		return native(func(l []any) any {
			i := s.where(m, arg(l, 0))
			if i < 0 {
				return false
			}
			m.over(16 * len(s.keys))
			s.keys, s.values = slices.Delete(s.keys, i, i+1), slices.Delete(s.values, i, i+1)
			s.at = map[string]int{}
			for i, k := range s.keys {
				if n := m.setKey(k); n != "" {
					s.at[n] = i
				}
			}
			return true
		})
	case "forEach":
		return native(func(l []any) any {
			m.more(len(s.keys))
			for i, k := range slices.Clone(s.keys) {
				v := k
				if s.pairs && i < len(s.values) {
					v = s.values[i]
				}
				m.call(arg(l, 0), []any{v, k})
			}
			return nil
		})
	case "keys", "values", "entries":
		return native(func([]any) any {
			m.more(len(s.keys))
			switch {
			case k == "entries":
				return &list{l: slices.Clone(s.items(m))}
			case k == "values" && s.pairs:
				return &list{l: slices.Clone(s.values)}
			}
			return &list{l: slices.Clone(s.keys)}
		})
	}
	return nil
}

func (m *vm) member(v any, k string) any {
	switch v := v.(type) {
	case *object:
		if w, ok := v.m[k]; ok {
			return w
		}
		switch {
		case k == "default" && v.module:
			return v
		case k == "toString":
			return native(func([]any) any { return m.str(v) })
		case k == "hasOwnProperty":
			return native(func(l []any) any { _, ok := v.m[m.str(arg(l, 0))]; return ok })
		case k == "constructor":
			return m.lookup("Object")
		}
		return nil
	case *function:
		if w, ok := v.props[k]; ok {
			return w
		}
		switch k {
		case "name":
			return v.name
		case "length":
			return float64(len(v.params))
		case "toString":
			return native(func([]any) any { return m.str(v) })
		case "call", "bind", "apply":
			return native(func(l []any) any {
				this, rest := arg(l, 0), l[min(1, len(l)):]
				if a, ok := arg(rest, 0).(*list); ok && k == "apply" {
					rest = a.l
				}
				if k == "bind" {
					return native(func(more []any) any {
						m.more(len(rest) + len(more))
						return m.callOn(this, v, append(slices.Clone(rest), more...))
					})
				}
				return m.callOn(this, v, rest)
			})
		case "constructor":
			return m.lookup("Function")
		}
		return nil
	case *list:
		return m.listMember(v, k)
	case *set:
		return m.setMember(v, k)
	case *regex:
		return m.regexMember(v, k)
	case *promise:
		return m.promiseMember(v, k)
	case nil:
		panic(thrown{m.newError([]any{"Cannot read properties of undefined (reading '" + k + "')"})})
	case bool:
		if k == "toString" {
			return native(func([]any) any { return m.str(v) })
		}
		return nil
	case float64:
		switch k {
		case "toString":
			return native(func(l []any) any {
				if b := m.count(arg(l, 0)); b >= 2 && b <= 36 && b != 10 {
					return strconv.FormatInt(int64(v), b)
				}
				return m.str(v)
			})
		case "toFixed":
			return native(func(l []any) any {
				n := 0
				if len(l) > 0 {
					n = max(0, min(m.count(l[0]), 100))
				}
				return strconv.FormatFloat(v, 'f', n, 64)
			})
		}
		return nil
	}
	return m.stringMember(v, k)
}

// count is a number that says how many, or where.
func (m *vm) count(v any) int {
	n := m.num(v)
	if math.IsNaN(n) {
		return 0
	}
	return int(max(-1e9, min(n, 1e9)))
}

// place is an argument that counts from the end when it is negative.
func (m *vm) place(l []any, i, or, size int) int {
	if i >= len(l) || l[i] == nil {
		return or
	}
	at := m.count(l[i])
	if at < 0 {
		at += size
	}
	return max(0, min(at, size))
}

func (m *vm) listMember(v *list, k string) any {
	if i, err := strconv.Atoi(k); err == nil {
		if i < 0 {
			return nil
		}
		return arg(v.l, i)
	}
	if v.more != nil {
		if w, ok := v.more.m[k]; ok {
			return w
		}
	}
	each := func(f any, do func(i int, w, got any) bool) {
		for i := 0; i < len(v.l); i++ {
			w := v.l[i]
			if !do(i, w, m.call(f, []any{w, float64(i), v})) {
				return
			}
		}
	}
	switch k {
	case "length":
		return float64(len(v.l))
	case "join":
		return native(func(l []any) any {
			sep := ","
			if len(l) > 0 && l[0] != nil {
				sep = m.str(l[0])
			}
			return m.join(v, sep)
		})
	case "reverse":
		return native(func([]any) any { m.over(16 * len(v.l)); slices.Reverse(v.l); return v })
	case "map", "forEach", "filter", "flatMap":
		return native(func(l []any) any {
			out := &list{}
			m.more(len(v.l))
			each(arg(l, 0), func(_ int, w, x any) bool {
				a, many := x.(*list)
				switch {
				case k == "flatMap" && many:
					m.more(len(a.l))
					out.l = append(out.l, a.l...)
				case k == "map" || k == "flatMap":
					out.l = append(out.l, x)
				case k == "filter" && truth(x):
					out.l = append(out.l, w)
				}
				return true
			})
			if k == "forEach" {
				return nil
			}
			return out
		})
	case "some", "every", "find", "findIndex":
		return native(func(l []any) any {
			var got any
			switch k {
			case "some":
				got = false
			case "every":
				got = true
			case "findIndex":
				got = -1.0
			}
			each(arg(l, 0), func(i int, w, x any) bool {
				if truth(x) == (k == "every") {
					return true
				}
				got = map[string]any{"some": true, "every": false, "find": w, "findIndex": float64(i)}[k]
				return false
			})
			return got
		})
	case "reduce":
		return native(func(l []any) any {
			sum, from := arg(l, 1), 0
			if len(l) < 2 {
				if len(v.l) == 0 {
					panic(thrown{m.newError([]any{"Reduce of empty array with no initial value"})})
				}
				sum, from = v.l[0], 1
			}
			for i := from; i < len(v.l); i++ {
				sum = m.call(arg(l, 0), []any{sum, v.l[i], float64(i), v})
			}
			return sum
		})
	case "includes", "indexOf":
		return native(func(l []any) any {
			for i, w := range v.l {
				m.over(16)
				if m.same(w, arg(l, 0), true) {
					if k == "includes" {
						return true
					}
					return float64(i)
				}
			}
			if k == "includes" {
				return false
			}
			return -1.0
		})
	case "concat":
		return native(func(l []any) any {
			m.more(len(v.l) + len(l))
			out := &list{l: slices.Clone(v.l)}
			for _, w := range l {
				if a, ok := w.(*list); ok {
					m.more(len(a.l))
					out.l = append(out.l, a.l...)
				} else {
					out.l = append(out.l, w)
				}
			}
			return out
		})
	case "flat":
		return native(func([]any) any {
			out := &list{}
			for _, w := range v.l {
				a, ok := w.(*list)
				if !ok {
					a = &list{l: []any{w}}
				}
				m.more(len(a.l))
				out.l = append(out.l, a.l...)
			}
			return out
		})
	case "slice":
		return native(func(l []any) any {
			from := m.place(l, 0, 0, len(v.l))
			to := max(from, m.place(l, 1, len(v.l), len(v.l)))
			m.more(to - from)
			return &list{l: slices.Clone(v.l[from:to])}
		})
	case "splice":
		return native(func(l []any) any {
			from := m.place(l, 0, 0, len(v.l))
			n := len(v.l) - from
			if len(l) > 1 {
				n = max(0, min(m.count(l[1]), n))
			}
			m.more(len(v.l) + len(l))
			out := &list{l: slices.Clone(v.l[from : from+n])}
			v.l = slices.Concat(v.l[:from], l[min(2, len(l)):], v.l[from+n:])
			return out
		})
	case "push", "unshift":
		return native(func(l []any) any {
			if m.more(len(l)); k == "push" {
				v.l = append(v.l, l...)
			} else {
				m.more(len(v.l))
				v.l = slices.Concat(l, v.l)
			}
			return float64(len(v.l))
		})
	case "pop", "shift":
		return native(func([]any) any {
			if len(v.l) == 0 {
				return nil
			}
			i := 0
			if k == "pop" {
				i = len(v.l) - 1
			}
			w := v.l[i]
			if i == 0 {
				v.l = v.l[1:]
			} else {
				v.l = v.l[:i]
			}
			return w
		})
	case "sort":
		return native(func(l []any) any {
			f, given := arg(l, 0).(*function)
			slices.SortStableFunc(v.l, func(a, b any) int {
				m.over(32)
				if given {
					n := m.num(m.call(f, []any{a, b}))
					return map[bool]int{true: 1}[n > 0] - map[bool]int{true: 1}[n < 0]
				}
				return strings.Compare(m.str(a), m.str(b))
			})
			return v
		})
	case "fill":
		return native(func(l []any) any {
			for i := range v.l {
				v.l[i] = arg(l, 0)
			}
			return v
		})
	case "keys", "entries", "values":
		return native(func([]any) any {
			m.more(4 * len(v.l))
			out := &list{}
			for i, w := range v.l {
				switch k {
				case "keys":
					w = float64(i)
				case "entries":
					w = &list{l: []any{float64(i), w}}
				}
				out.l = append(out.l, w)
			}
			return out
		})
	case "at":
		return native(func(l []any) any {
			i := m.count(arg(l, 0))
			if i < 0 {
				i += len(v.l)
			}
			if i < 0 {
				return nil
			}
			return arg(v.l, i)
		})
	case "toString":
		return native(func([]any) any { return m.str(v) })
	case "constructor":
		return m.lookup("Array")
	}
	return nil
}

func (m *vm) stringMember(v any, k string) any {
	s := m.str(v)
	_, raw := v.(buffer)
	again := func(t string) any { // a part of a buffer is one
		if raw {
			return buffer(t)
		}
		return t
	}
	span := func(l []any) (int, int) {
		from := m.place(l, 0, 0, len(s))
		return from, max(from, m.place(l, 1, len(s), len(s)))
	}
	if i, err := strconv.Atoi(k); err == nil {
		if i < 0 || i >= len(s) {
			return nil
		}
		if raw {
			return float64(s[i])
		}
		return s[i : i+1]
	}
	if raw {
		switch k {
		case "map", "forEach", "join", "reduce", "filter", "reverse", "fill":
			return m.listMember(&list{l: m.items(v)}, k)
		case "byteLength":
			return float64(len(s))
		case "readUInt8":
			return native(func(l []any) any { return m.stringMember(v, strconv.Itoa(m.place(l, 0, 0, len(s)))) })
		case "equals":
			return native(func(l []any) any { return s == m.str(arg(l, 0)) })
		}
	}
	switch k {
	case "length":
		return float64(len(s))
	case "toString", "valueOf":
		return native(func(l []any) any {
			if raw && len(l) > 0 {
				return m.text(encode(s, m.str(l[0])))
			}
			return s
		})
	case "trim":
		return native(func([]any) any { return strings.TrimSpace(s) })
	case "trimEnd", "trimRight":
		return native(func([]any) any { return strings.TrimRight(s, " \t\r\n\v\f") })
	case "trimStart", "trimLeft":
		return native(func([]any) any { return strings.TrimLeft(s, " \t\r\n\v\f") })
	case "toLowerCase":
		return native(func([]any) any { return m.text(strings.ToLower(s)) })
	case "toUpperCase":
		return native(func([]any) any { return m.text(strings.ToUpper(s)) })
	case "slice", "subarray":
		return native(func(l []any) any { a, b := span(l); return again(s[a:b]) })
	case "substring", "substr":
		return native(func(l []any) any {
			if k == "substr" {
				a := m.place(l, 0, 0, len(s))
				b := len(s)
				if len(l) > 1 {
					b = max(a, min(len(s), a+max(0, m.count(l[1]))))
				}
				return s[a:b]
			}
			at := func(i, or int) int {
				if i >= len(l) || l[i] == nil {
					return or
				}
				return max(0, min(m.count(l[i]), len(s)))
			}
			a, b := at(0, 0), at(1, len(s))
			return s[min(a, b):max(a, b)]
		})
	case "split":
		return native(func(l []any) any {
			out := &list{}
			switch r, ok := arg(l, 0).(*regex); {
			case len(l) == 0 || l[0] == nil:
				out.l = []any{s}
			case ok:
				at := 0
				for _, g := range m.find(r, s, -1) {
					if g[1] > g[0] {
						out.l = append(out.l, s[at:g[0]])
						at = g[1]
					}
				}
				out.l = append(out.l, s[at:])
			default:
				sep := m.str(l[0])
				if m.more(strings.Count(s, sep) + 1); sep == "" {
					m.grow(4 * len(s))
				}
				for _, p := range strings.Split(s, sep) {
					out.l = append(out.l, p)
				}
			}
			if n := m.count(arg(l, 1)); arg(l, 1) != nil && n >= 0 && n < len(out.l) {
				out.l = out.l[:n]
			}
			return out
		})
	case "replace", "replaceAll":
		return native(func(l []any) any { return m.replace(s, arg(l, 0), arg(l, 1), k == "replaceAll") })
	case "match", "matchAll", "search":
		return native(func(l []any) any {
			r, ok := arg(l, 0).(*regex)
			if !ok {
				r = m.regex(m.str(arg(l, 0)), "")
			}
			n := 1
			if k == "matchAll" || k == "match" && r.all() {
				n = -1
			}
			found := m.find(r, s, n)
			if k == "search" {
				if len(found) == 0 {
					return -1.0
				}
				return float64(found[0][0])
			}
			out := &list{}
			for _, at := range found {
				if k == "matchAll" {
					out.l = append(out.l, m.match(r, s, at))
				} else if n < 0 {
					out.l = append(out.l, s[at[0]:at[1]])
				} else {
					return m.match(r, s, at)
				}
			}
			if k == "match" && len(found) == 0 {
				return nil
			}
			return out
		})
	case "concat":
		return native(func(l []any) any {
			b := m.build()
			_, _ = b.WriteString(s)
			for _, w := range l {
				_, _ = b.WriteString(m.str(w))
			}
			return m.text(b.String())
		})
	case "includes":
		return native(func(l []any) any { return strings.Contains(s, m.str(arg(l, 0))) })
	case "startsWith":
		return native(func(l []any) any { return strings.HasPrefix(s, m.str(arg(l, 0))) })
	case "endsWith":
		return native(func(l []any) any { return strings.HasSuffix(s, m.str(arg(l, 0))) })
	case "indexOf":
		return native(func(l []any) any {
			from := min(len(s), max(0, m.count(arg(l, 1))))
			if i := strings.Index(s[from:], m.str(arg(l, 0))); i >= 0 {
				return float64(from + i)
			}
			return -1.0
		})
	case "lastIndexOf":
		return native(func(l []any) any { return float64(strings.LastIndex(s, m.str(arg(l, 0)))) })
	case "charAt", "at":
		return native(func(l []any) any {
			i := m.num(arg(l, 0))
			if math.IsNaN(i) {
				i = 0
			}
			if i < 0 && k == "at" {
				i += float64(len(s))
			}
			if i < 0 || i >= float64(len(s)) {
				return ""
			}
			return s[int(i) : int(i)+1]
		})
	case "charCodeAt", "codePointAt":
		return native(func(l []any) any {
			i := m.num(arg(l, 0))
			if math.IsNaN(i) {
				i = 0
			}
			if i < 0 || i >= float64(len(s)) {
				return math.NaN()
			}
			if c, n := utf8.DecodeRuneInString(s[int(i):]); n > 1 {
				return float64(c)
			}
			return float64(s[int(i)])
		})
	case "repeat":
		return native(func(l []any) any {
			n := m.num(arg(l, 0))
			if !(n >= 0) {
				panic(thrown{m.newError([]any{"Invalid count value: " + m.str(arg(l, 0))})})
			}
			b := m.build()
			b.Repeat(s, int(min(n, 1e9)))
			return m.text(b.String())
		})
	case "padStart", "padEnd":
		return native(func(l []any) any {
			n, with := m.count(arg(l, 0))-len(s), " "
			if len(l) > 1 {
				with = m.str(l[1])
			}
			if n <= 0 || with == "" {
				return s
			}
			b := m.build()
			b.Repeat(with, n/len(with)+1)
			if pad := m.text(b.String())[:n]; k == "padStart" {
				return m.text(pad + s)
			} else { //nolint:revive // the two belong together
				return m.text(s + pad)
			}
		})
	case "constructor":
		return m.lookup("String")
	}
	return nil
}

func decodeURI(s string) string {
	if t, err := url.PathUnescape(s); err == nil {
		return t
	}
	return s
}
