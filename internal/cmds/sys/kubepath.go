package sys

import (
	"encoding/json"
	"maps"
	"slices"
	"strconv"
	"strings"
)

// pathWork is how many values one template may touch, and pathOut how much it may print. Ranges in ranges would
// otherwise multiply without end.
const (
	pathWork = 200_000
	pathOut  = 4 << 20
)

type pathTemplate struct {
	left int
	out  strings.Builder
}

// jsonPath fills in the template of -o jsonpath=. bad is what is wrong with it.
func jsonPath(v any, f string) (s, bad string) {
	t := &pathTemplate{left: pathWork}
	parts, bad := pathParts(f)
	if bad == "" {
		_, bad = t.run(parts, v, 0)
	}
	return t.out.String(), bad
}

// pathParts cuts a template into its texts, which begin with "=", and what is in its braces.
func pathParts(f string) (l []string, bad string) {
	if !strings.Contains(f, "{") {
		f = "{" + f + "}"
	}
	for f != "" && len(l) < 256 {
		i := strings.IndexByte(f, '{')
		if i < 0 {
			return append(l, "="+f), ""
		}
		if i > 0 {
			l = append(l, "="+f[:i])
		}
		end, quote := -1, byte(0)
		for j := i + 1; j < len(f) && end < 0; j++ {
			switch c := f[j]; {
			case quote != 0 && c == '\\':
				j++
			case quote != 0:
				if c == quote {
					quote = 0
				}
			case c == '"' || c == '\'':
				quote = c
			case c == '}':
				end = j
			}
		}
		if end < 0 {
			return nil, "unclosed action"
		}
		l = append(l, strings.TrimSpace(f[i+1:end]))
		f = f[end+1:]
	}
	return l, ""
}

// run fills in parts for v up to the end of the range they are in, and says how many that were.
func (t *pathTemplate) run(parts []string, v any, deep int) (n int, bad string) {
	for n < len(parts) {
		x := parts[n]
		n++
		switch {
		case t.left <= 0 || t.out.Len() > pathOut:
			return len(parts), ""
		case strings.HasPrefix(x, "="):
			t.out.WriteString(x[1:])
		case x == "end":
			if deep == 0 {
				return n, "not in range, nothing to end"
			}
			return n, ""
		case x == "range" || strings.HasPrefix(x, "range "):
			if deep > 8 {
				return n, "too many ranges"
			}
			l, bad := t.find(v, v, strings.TrimSpace(strings.TrimPrefix(x, "range")))
			if bad != "" {
				return n, bad
			}
			skip := pathEnd(parts[n:])
			for _, y := range l {
				if _, bad = t.run(parts[n:n+skip], y, deep+1); bad != "" {
					return n, bad
				}
			}
			n += skip
		default:
			for _, e := range pathWords(x) {
				if e[0] == '"' || e[0] == '\'' {
					t.out.WriteString(strings.NewReplacer(`\n`, "\n", `\t`, "\t", `\"`, `"`, `\'`, `'`, `\\`, `\`).Replace(strings.Trim(e, e[:1])))
					continue
				}
				l, bad := t.find(v, v, e)
				if bad != "" {
					return n, bad
				}
				for i, y := range l {
					if i > 0 {
						t.out.WriteByte(' ')
					}
					if t.out.WriteString(pathText(y)); t.out.Len() > pathOut {
						return len(parts), ""
					}
				}
			}
		}
	}
	return n, ""
}

// pathEnd is how many parts a range has, with its end.
func pathEnd(parts []string) int {
	deep := 1
	for i, x := range parts {
		if strings.HasPrefix(x, "range") {
			deep++
		} else if x == "end" {
			if deep--; deep == 0 {
				return i + 1
			}
		}
	}
	return len(parts)
}

func pathText(v any) string {
	switch v := v.(type) {
	case string:
		return v
	case nil:
		return ""
	}
	b, _ := json.Marshal(v)
	return string(b)
}

// pathWords cuts what is in braces at its spaces, but for those in quotes and brackets.
func pathWords(s string) (l []string) {
	start, deep, quote := -1, 0, byte(0)
	for i := 0; i <= len(s); i++ {
		if i == len(s) || s[i] == ' ' && deep == 0 && quote == 0 {
			if start >= 0 {
				l = append(l, s[start:i])
			}
			start = -1
			continue
		}
		if start < 0 {
			start = i
		}
		switch c := s[i]; {
		case quote != 0:
			switch c {
			case '\\':
				i = min(i+1, len(s)-1)
			case quote:
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '[':
			deep++
		case c == ']':
			deep--
		}
	}
	return l
}

// find follows a path from v. whole is what $ stands for.
func (t *pathTemplate) find(v, whole any, f string) (at []any, bad string) {
	at = []any{v}
	if rest, ok := strings.CutPrefix(f, "$"); ok {
		at, f = []any{whole}, rest
	} else {
		f = strings.TrimPrefix(f, "@")
	}
	for steps := 0; f != "" && steps < 32; steps++ {
		var next []any
		switch {
		case strings.HasPrefix(f, ".."):
			for _, x := range at {
				next = t.under(x, next, 0)
			}
			f = f[1:]
			if strings.HasPrefix(f, ".[") {
				f = f[1:]
			}
		case f[0] == '[':
			end := pathClose(f)
			if end < 0 {
				return nil, "unterminated array"
			}
			in := strings.TrimSpace(f[1:end])
			f = f[end+1:]
			for _, x := range at {
				next = t.index(next, x, whole, in)
			}
		default:
			f = strings.TrimPrefix(f, ".")
			var name strings.Builder
			for f != "" && f[0] != '.' && f[0] != '[' {
				if f[0] == '\\' && len(f) > 1 {
					f = f[1:]
				}
				name.WriteByte(f[0])
				f = f[1:]
			}
			if name.Len() == 0 {
				continue
			}
			for _, x := range at {
				next = t.field(next, x, name.String())
			}
		}
		if at = next; len(at) == 0 {
			return nil, ""
		}
	}
	return at, ""
}

func (t *pathTemplate) field(l []any, v any, name string) []any {
	if t.left--; t.left < 0 {
		return l
	}
	switch v := v.(type) {
	case map[string]any:
		if name == "*" {
			for _, k := range slices.Sorted(maps.Keys(v)) {
				l = append(l, v[k])
			}
		} else if x, ok := v[name]; ok {
			l = append(l, x)
		}
	case []any:
		if name == "*" {
			t.left -= len(v)
			l = append(l, v...)
		}
	}
	return l
}

// under adds v and everything in it.
func (t *pathTemplate) under(v any, l []any, deep int) []any {
	if t.left--; t.left < 0 || deep > 64 {
		return l
	}
	l = append(l, v)
	switch v := v.(type) {
	case map[string]any:
		for _, k := range slices.Sorted(maps.Keys(v)) {
			l = t.under(v[k], l, deep+1)
		}
	case []any:
		for _, x := range v {
			l = t.under(x, l, deep+1)
		}
	}
	return l
}

// pathClose is where the bracket that f begins with ends.
func pathClose(f string) int {
	deep, quote := 0, byte(0)
	for i := range len(f) {
		switch c := f[i]; {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '[':
			deep++
		case c == ']':
			if deep--; deep == 0 {
				return i
			}
		}
	}
	return -1
}

// index is what is in brackets: a name, numbers, a slice, or a question.
func (t *pathTemplate) index(l []any, v, whole any, in string) []any {
	if q, ok := strings.CutPrefix(in, "?("); ok {
		items, _ := v.([]any)
		for _, x := range items {
			if t.left--; t.left > 0 && t.holds(x, whole, strings.TrimSuffix(q, ")")) {
				l = append(l, x)
			}
		}
		return l
	}
	if in == "" || in == "*" {
		return t.field(l, v, "*")
	}
	if in[0] == '\'' || in[0] == '"' {
		return t.field(l, v, strings.Trim(in, `'"`))
	}
	items, _ := v.([]any)
	number := func(s string, usual int) int {
		n, err := strconv.Atoi(strings.TrimSpace(s))
		if err != nil {
			return usual
		}
		if n < 0 {
			n += len(items)
		}
		return min(max(n, 0), len(items))
	}
	for _, s := range strings.Split(in, ",")[:min(16, 1+strings.Count(in, ","))] {
		if a, b, ok := strings.Cut(s, ":"); ok {
			b, _, _ = strings.Cut(b, ":")
			if i, j := number(a, 0), number(b, len(items)); i < j {
				if t.left -= j - i; t.left < 0 {
					return l
				}
				l = append(l, items[i:j]...)
			}
		} else if i := number(s, len(items)); i < len(items) {
			if t.left--; t.left < 0 { // [0,0][0,0][0,0] is eight of them
				return l
			}
			l = append(l, items[i])
		}
	}
	return l
}

// holds answers a question such as @.type=="Opaque", or whether there is such a field.
func (t *pathTemplate) holds(x, whole any, q string) bool {
	one := func(s string) (string, bool) {
		if s = strings.TrimSpace(s); s != "" && (s[0] == '"' || s[0] == '\'') {
			return strings.Trim(s, s[:1]), true
		}
		if s != "" && (s[0] == '@' || s[0] == '$') {
			l, _ := t.find(x, whole, s)
			if len(l) == 0 {
				return "", false
			}
			text := pathText(l[0])
			t.left -= len(text) / 64 // it may be the whole of everything, once for each
			return text, true
		}
		return s, true
	}
	for _, op := range []string{"==", "!=", ">=", "<=", ">", "<"} {
		a, b, ok := strings.Cut(q, op)
		if !ok {
			continue
		}
		l, has := one(a)
		r, has2 := one(b)
		if !has || !has2 {
			return op == "!=" && has != has2
		}
		m, err := strconv.ParseFloat(l, 64)
		n, err2 := strconv.ParseFloat(r, 64)
		c := strings.Compare(l, r)
		if err == nil && err2 == nil {
			c = 0
			if m != n {
				c = pick(m > n, 1, -1)
			}
		}
		return map[string]bool{"==": c == 0, "!=": c != 0, ">=": c >= 0, "<=": c <= 0, ">": c > 0, "<": c < 0}[op]
	}
	_, ok := one(q)
	return ok
}
