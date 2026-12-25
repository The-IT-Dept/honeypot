package js

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/the-it-dept/honeypot/internal/rxsize"
)

type regex struct {
	re     *regexp.Regexp
	source string
	flags  string
	at     int // lastIndex
}

// forGo says what Go writes in another way. What it does not have at all, such as looking ahead, is not understood.
var forGo = strings.NewReplacer(`\/`, "/", `[^]`, `[\s\S]`, `(?<=`, `(?<=`, `(?<!`, `(?<!`, `(?<`, `(?P<`, `\\`, `\\`)

func (m *vm) regex(pat, flags string) *regex {
	m.grow(64 * len(pat))
	body := forGo.Replace(pat)
	opts := ""
	for _, c := range flags {
		if strings.ContainsRune("ims", c) && !strings.ContainsRune(opts, c) {
			opts += string(c)
		}
	}
	if opts != "" {
		body = "(?" + opts + ")" + body
	}
	re, err := rxsize.Compile(body)
	if err != nil {
		panic(fault{"the expression " + pat[:min(len(pat), 200)]})
	}
	return &regex{re: re, source: pat, flags: flags}
}

// of is what is to be found: an expression, or text that means itself.
func (m *vm) of(v any) *regex {
	if r, ok := v.(*regex); ok {
		return r
	}
	return m.regex(regexp.QuoteMeta(m.str(v)), "")
}

func (r *regex) all() bool { return strings.Contains(r.flags, "g") }

// find is where the first n matches are, or all of them.
func (m *vm) find(r *regex, s string, n int) [][]int {
	s = rxsize.Within(r.re, s)
	m.over(len(s))
	n, _ = rxsize.Ask(r.re, s, n)
	l := r.re.FindAllStringSubmatchIndex(s, n)
	if len(l) > 0 {
		m.more(len(l) * (2 + len(l[0])))
	}
	return l
}

func (m *vm) match(r *regex, s string, at []int) any {
	groups := &object{}
	out := &object{keys: []string{}, m: map[string]any{}}
	l := &list{}
	for i := 0; i+1 < len(at); i += 2 {
		var v any
		if at[i] >= 0 {
			v = s[at[i]:at[i+1]]
		}
		l.l = append(l.l, v)
		if n := r.re.SubexpNames()[i/2]; n != "" {
			groups.set(n, v)
		}
	}
	l.more = out
	out.set("index", float64(at[0]))
	out.set("input", s)
	out.set("groups", groups)
	return l
}

func (m *vm) regexMember(r *regex, k string) any {
	switch k {
	case "test", "exec":
		return native(func(l []any) any {
			s := m.str(arg(l, 0))
			from := 0
			if r.all() {
				from = min(r.at, len(s))
			}
			found := m.find(r, s[from:], 1)
			if len(found) == 0 {
				r.at = 0
				if k == "test" {
					return false
				}
				return nil
			}
			at := found[0]
			for i := range at {
				if at[i] >= 0 {
					at[i] += from
				}
			}
			if r.at = at[1]; at[1] == at[0] {
				r.at++
			}
			if k == "test" {
				return true
			}
			return m.match(r, s, at)
		})
	case "source":
		return r.source
	case "flags":
		return r.flags
	case "lastIndex":
		return float64(r.at)
	case "toString":
		return native(func([]any) any { return m.str(r) })
	}
	return nil
}

func (m *vm) replace(s string, old, with any, all bool) any {
	r := m.of(old)
	n := 1
	if all || r.all() {
		n = -1
	}
	b := m.build()
	at := 0
	text := ""
	f, call := with.(*function)
	if !call {
		text = m.str(with)
	}
	for _, g := range m.find(r, s, n) {
		_, _ = b.WriteString(s[at:g[0]])
		at = g[1]
		part := func(i int) string {
			if 2*i+1 < len(g) && g[2*i] >= 0 {
				return s[g[2*i]:g[2*i+1]]
			}
			return ""
		}
		if call {
			var args []any
			for i := range len(g) / 2 {
				args = append(args, part(i))
			}
			_, _ = b.WriteString(m.str(m.call(f, append(args, float64(g[0]), s))))
			continue
		}
		for t := text; ; {
			m.step()
			i := strings.IndexByte(t, '$')
			if i < 0 || i+1 == len(t) {
				_, _ = b.WriteString(t)
				break
			}
			_, _ = b.WriteString(t[:i])
			switch c := t[i+1]; {
			case c == '$':
				_ = b.WriteByte('$')
			case c == '&':
				_, _ = b.WriteString(part(0))
			case c >= '1' && c <= '9' && int(c-'0') < len(g)/2:
				n, _ := strconv.Atoi(t[i+1 : i+2])
				_, _ = b.WriteString(part(n))
			default:
				_, _ = b.WriteString(t[i : i+2])
			}
			t = t[i+2:]
		}
	}
	_, _ = b.WriteString(s[at:])
	return m.text(b.String())
}
