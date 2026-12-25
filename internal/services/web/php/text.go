package php

import (
	"encoding/json"
	"fmt"
	"regexp"
	"regexp/syntax"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/rxsize"
)

// maxSearch is how many bytes times steps of a pattern one search may take: about a second.
const maxSearch = 32 << 20

// expression is a compiled pattern and the number of steps in it. Matching takes up to that many for each byte.
type expression struct {
	*regexp.Regexp
	size int
}

// find gives the first n matches of a pattern. One search cannot be stopped, so a text that could take too long for the
// size of the pattern is refused before; and each match may read the text to its end, so many of them are gone through
// first, where it is possible to stop between two. The time it takes counts as steps of the script.
func (m *vm) find(re *expression, s string, n int) [][]int {
	if len(s)*re.size > maxSearch {
		m.step(maxSteps + 1)
	}
	last := time.Now()
	pay := func() {
		now := time.Now()
		m.step(1 + int(now.Sub(last)/(100*time.Nanosecond)))
		last = now
	}
	if n != 1 {
		re.ReplaceAllStringFunc(s, func(string) string {
			m.charge(24 + 16*(re.NumSubexp()+1))
			pay()
			return ""
		})
	}
	found := re.FindAllStringSubmatchIndex(s, n)
	pay()
	return found
}

// pattern compiles a Perl pattern. What Go's engine does not know (looking back, references) is an error to it, as a
// bad pattern is to PHP.
func (m *vm) pattern(s string) *expression {
	m.step(len(s))
	s = strings.TrimLeft(s, blanks)
	if len(s) < 2 || len(s) > 8192 {
		return nil
	}
	last := s[0]
	if i := strings.IndexByte("([{<", last); i >= 0 {
		last = ")]}>"[i]
	}
	end := strings.LastIndexByte(s, last)
	if end < 1 {
		return nil
	}
	body, flags := s[1:end], ""
	for _, c := range s[end+1:] {
		switch c {
		case 'i', 'm', 's', 'U':
			flags += string(c)
		case 'x':
			body = regexp.MustCompile(`\s+|#[^\n]*`).ReplaceAllString(body, "")
		}
	}
	if flags != "" {
		body = "(?" + flags + ")" + body
	}
	m.charge(len(body) * 64)
	tree, err := rxsize.Parse(body, syntax.Perl)
	if err != nil {
		return nil
	}
	prog, err := syntax.Compile(tree.Simplify())
	if err != nil {
		return nil
	}
	m.step(len(prog.Inst))
	m.charge(len(prog.Inst) * 64)
	re, err := rxsize.Compile(body)
	if err != nil {
		return nil
	}
	return &expression{re, len(prog.Inst)}
}

func (m *vm) groups(re *expression, s string, at []int) *Array {
	out, names := &Array{}, re.SubexpNames()
	m.charge(len(at) * 48)
	for i := 0; i+1 < len(at); i += 2 {
		v := ""
		if at[i] >= 0 {
			v = s[at[i]:at[i+1]]
		}
		if names[i/2] != "" {
			out.Set(names[i/2], v)
		}
		out.Set(int64(i/2), v)
	}
	return out
}

func pregMatch(m *vm, a args) any {
	re := m.pattern(a.str(0))
	if re == nil {
		return false
	}
	s := a.str(1)
	found := m.find(re, s, 1)
	if found == nil {
		a.set(2, &Array{})
		return int64(0)
	}
	a.set(2, m.groups(re, s, found[0]))
	return int64(1)
}

func pregMatchAll(m *vm, a args) any {
	re := m.pattern(a.str(0))
	if re == nil {
		return false
	}
	s := a.str(1)
	found := m.find(re, s, 10000)
	sets, by := &Array{}, &Array{}
	for _, n := range re.SubexpNames() {
		if n != "" {
			by.Set(n, &Array{})
		}
		by.push(&Array{})
	}
	for _, at := range found {
		g := m.groups(re, s, at)
		sets.push(g)
		g.each(func(k, v any) bool {
			if l, ok := by.get(k); ok {
				l.(*Array).push(v)
			}
			return true
		})
	}
	if a.int(3, 1)&2 != 0 {
		by = sets
	}
	a.set(2, by)
	return int64(len(found))
}

// part is a piece of what replaces a match: text, or one of the groups.
type part struct {
	text  string
	group int
}

func (m *vm) parts(s string) (l []part) {
	at := 0
	for _, i := range backReference.FindAllStringIndex(s, rxsize.Most(3, -1)) {
		m.charge(2 * 32)
		k, _ := strconv.Atoi(strings.Trim(s[i[0]:i[1]], `\${}`))
		l = append(l, part{s[at:i[0]], -1}, part{"", k})
		at = i[1]
	}
	return append(l, part{s[at:], -1})
}

var backReference = regexp.MustCompile(`\\(\d{1,2})|\$(\d{1,2})|\$\{(\d{1,2})\}`)

func pregReplace(m *vm, a args) any {
	patterns := []any{a.any(0)}
	if l, ok := a.any(0).(*Array); ok {
		patterns = l.values()
	}
	with, many := a.any(1).(*Array)
	_, call := a.any(1).(*closure)
	limit := int(a.int(3, -1))
	s := m.str(a.any(2))
	for i, p := range patterns {
		re := m.pattern(m.str(p))
		if re == nil {
			return nil
		}
		to := a.any(1)
		if many && !call {
			if to, _ = with.get(int64(0)); typeName(to) == "object" {
				to, call = a.any(1), true // [$object, "method"]
			} else {
				to, _ = with.get(int64(i))
			}
		}
		name := m.str1(to)
		byName := !call && m.funcs[lower(name)] != nil
		var parts []part
		if !call && !byName {
			parts = m.parts(name)
		}
		b := m.build()
		at := 0
		for n, g := range m.find(re, s, 100000) {
			if n == limit {
				break
			}
			b.WriteString(s[at:g[0]])
			at = g[1]
			if call || byName {
				b.WriteString(m.str(m.apply(to, m.groups(re, s, g))))
				continue
			}
			for _, p := range parts {
				if k := p.group; k < 0 {
					_, _ = b.WriteString(p.text)
				} else if 2*k+1 < len(g) && g[2*k] >= 0 {
					_, _ = b.WriteString(s[g[2*k]:g[2*k+1]])
				}
			}
		}
		_, _ = b.WriteString(s[at:])
		s = m.text(b.String())
	}
	return s
}

// str1 is str for what may be a closure.
func (m *vm) str1(v any) string {
	if typeName(v) == "object" {
		return ""
	}
	return m.str(v)
}

func pregSplit(m *vm, a args) any {
	re := m.pattern(a.str(0))
	if re == nil {
		return false
	}
	n := int(a.int(2, -1))
	if n == 0 {
		n = -1
	}
	s := a.str(1)
	m.find(re, s, -1)
	l := re.Split(s, n)
	if a.int(3, 0)&1 != 0 {
		kept := l[:0]
		for _, s := range l {
			if s != "" {
				kept = append(kept, s)
			}
		}
		l = kept
	}
	return m.list(l)
}

// json writes a value as json_encode does.
func (m *vm) json(b *budget.Text, v any, how int64, depth int) {
	m.step(1)
	if depth > 64 || b.Len() > maxString {
		b.WriteString("null")
		return
	}
	gap := func(d int) string {
		if how&128 == 0 {
			return ""
		}
		return "\n" + strings.Repeat("    ", d)
	}
	var a *Array
	list := false
	switch v := v.(type) {
	case nil:
		b.WriteString("null")
		return
	case bool:
		_, _ = fmt.Fprint(b, v)
		return
	case string:
		quoteJSON(b, v, how)
		return
	case *Array:
		a, list = v, true
		n := int64(0)
		v.each(func(k, _ any) bool { list = list && k == n; n++; return list })
	case *object:
		a = v.props
	case int64, float64:
		b.WriteString(exact(v))
		return
	default:
		b.WriteString("{}")
		return
	}
	marks := "{}"
	if list {
		marks = "[]"
	}
	b.WriteByte(marks[0])
	first := true
	a.each(func(k, v any) bool {
		if !first {
			b.WriteByte(',')
		}
		first = false
		b.WriteString(gap(depth + 1))
		if !list {
			quoteJSON(b, str(k), how)
			_ = b.WriteByte(':')
			if how&128 != 0 {
				b.WriteByte(' ')
			}
		}
		m.json(b, v, how, depth+1)
		return true
	})
	if !first {
		b.WriteString(gap(depth))
	}
	b.WriteByte(marks[1])
}

func quoteJSON(b *budget.Text, s string, how int64) {
	b.WriteByte('"')
	for _, c := range s {
		switch {
		case c == '"' || c == '\\' || c == '/' && how&64 == 0:
			b.WriteString(`\` + string(c))
		case c == '\n':
			b.WriteString(`\n`)
		case c == '\r':
			b.WriteString(`\r`)
		case c == '\t':
			b.WriteString(`\t`)
		case c >= 0x10000 && how&256 == 0:
			c -= 0x10000
			fmt.Fprintf(b, `\u%04x\u%04x`, 0xd800+c>>10, 0xdc00+c&0x3ff)
		case c < 0x20 || c >= utf8.RuneSelf && how&256 == 0:
			fmt.Fprintf(b, `\u%04x`, c)
		default:
			_, _ = b.WriteRune(c)
		}
	}
	b.WriteByte('"')
}

func jsonDecode(m *vm, a args) any {
	s := a.str(0)
	m.charge(len(s) * 8)
	d := json.NewDecoder(strings.NewReader(s))
	d.UseNumber()
	v, ok := m.fromJSON(d, truth(a.any(1)), 0)
	if !ok || d.InputOffset() < int64(len(strings.TrimRight(s, blanks))) {
		return nil
	}
	return v
}

func (m *vm) fromJSON(d *json.Decoder, arrays bool, depth int) (any, bool) {
	m.step(1)
	t, err := d.Token()
	if err != nil || depth > 256 {
		return nil, false
	}
	switch t := t.(type) {
	case json.Number:
		if i, err := t.Int64(); err == nil {
			return i, true
		}
		f, _ := t.Float64()
		return f, true
	case json.Delim:
		out := &Array{}
		for d.More() {
			var k any
			if t == '{' {
				if k, err = d.Token(); err != nil {
					return nil, false
				}
			}
			v, ok := m.fromJSON(d, arrays, depth+1)
			if !ok {
				return nil, false
			}
			if t == '{' {
				out.Set(k, v)
			} else {
				out.push(v)
			}
		}
		if _, err = d.Token(); err != nil {
			return nil, false
		}
		if t == '{' && !arrays {
			return &object{class: m.class("stdClass", nil), props: out, id: m.id()}, true
		}
		return out, true
	}
	return t, true // a string, a bool or nil
}

func (m *vm) serialize(b *budget.Text, v any, depth int) {
	m.step(1)
	if depth > 64 || b.Len() > maxString {
		b.WriteString("N;")
		return
	}
	inside := func(a *Array) {
		fmt.Fprintf(b, "%d:{", a.len())
		a.each(func(k, v any) bool {
			m.serialize(b, k, depth+1)
			m.serialize(b, v, depth+1)
			return true
		})
		b.WriteString("}")
	}
	switch v := v.(type) {
	case bool:
		n := 0
		if v {
			n = 1
		}
		fmt.Fprintf(b, "b:%d;", n)
	case int64:
		fmt.Fprintf(b, "i:%d;", v)
	case float64:
		b.WriteString("d:" + exact(v) + ";")
	case string:
		fmt.Fprintf(b, "s:%d:\"%s\";", len(v), v)
	case *Array:
		b.WriteString("a:")
		inside(v)
	case *object:
		fmt.Fprintf(b, "O:%d:\"%s\":", len(v.class.name), v.class.name)
		inside(v.props)
	default:
		b.WriteString("N;")
	}
}

// reader reads what serialize wrote. Classes the script does not have become plain objects.
type reader struct {
	m *vm
	s string
}

func (u *reader) until(mark string) (string, bool) {
	t, rest, ok := strings.Cut(u.s, mark)
	if ok {
		u.s = rest
	}
	return t, ok
}

func (u *reader) length() (int, bool) {
	t, ok := u.until(":")
	n, err := strconv.Atoi(t)
	return n, ok && err == nil && n >= 0 && n <= len(u.s)
}

func (u *reader) value(depth int) (any, bool) {
	u.m.step(1)
	if len(u.s) < 2 || depth > 64 {
		return nil, false
	}
	kind := u.s[0]
	if kind == 'N' {
		u.s = u.s[2:]
		return nil, true
	}
	u.s = u.s[2:]
	name := ""
	switch kind {
	case 'b', 'i', 'd':
		t, ok := u.until(";")
		v, _ := numeric(t)
		switch kind {
		case 'b':
			return truth(v), ok
		case 'd':
			return float(v), ok
		}
		return integer(v), ok
	case 's', 'O':
		n, ok := u.length()
		if !ok || len(u.s) < n+3 {
			return nil, false
		}
		t := u.s[1 : n+1]
		u.s = u.s[n+3:]
		if kind == 's' {
			return u.m.text(t), true
		}
		name = t
	case 'a':
	default:
		return nil, false
	}
	n, ok := u.length()
	if !ok || !strings.HasPrefix(u.s, "{") {
		return nil, false
	}
	u.s = u.s[1:]
	a := &Array{}
	for range n {
		k, ok := u.value(depth + 1)
		v, ok2 := u.value(depth + 1)
		if !ok || !ok2 {
			return nil, false
		}
		u.m.charge(64)
		if s, isS := k.(string); isS { // of a private or protected property only the name
			k = s[strings.LastIndexByte(s, 0)+1:]
		}
		a.Set(k, v)
	}
	if !strings.HasPrefix(u.s, "}") {
		return nil, false
	}
	u.s = u.s[1:]
	if kind == 'a' {
		return a, true
	}
	c := u.m.classes[lower(name)]
	if c == nil {
		c = &class{name: name}
	}
	o := &object{class: c, props: a, id: u.m.id()}
	if f := u.m.method(c, "__wakeup"); f != nil {
		u.m.call(f, o, nil)
	}
	return o, true
}
