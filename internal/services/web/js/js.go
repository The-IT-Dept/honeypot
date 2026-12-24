// Package js evaluates the few lines of JavaScript that exploits for Node programs carry: they take a function from
// child_process or fs, call it with strings that are more or less disguised, and throw or return what it gave. It knows
// that much of the language. A script reaches only what Env gives it, and its steps and strings are bounded.
package js

import (
	"encoding/base64"
	"encoding/hex"
	"math"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// Env is the world of a script.
type Env struct {
	Run   func(line string) (out string, status int)
	Read  func(path string) ([]byte, bool)
	Write func(path string, data []byte) bool
	Vars  map[string]string // process.env
	Host  string
	PID   int
}

// A value is nil, bool, float64, string, buffer, *list, *object or *function.
type (
	buffer string // bytes that toString turns into text
	list   struct{ l []any }
	object struct {
		keys []string
		m    map[string]any
	}
	function struct {
		native func(args []any) any
		params []string
		from   int // of its body, among the tokens
		block  bool
		vars   map[string]any
	}
)

// Thrown is what a script threw: its message, and the digest if it had one. Next.js sends the digest to the client.
type Thrown struct {
	Message, Digest string
	Digested        bool
}

type (
	fault  struct{ why string } // what this package does not know, or a mistake of the script
	thrown struct{ v any }
	result struct{ v any }
)

const (
	maxSteps  = 100_000
	maxString = 1 << 20
	maxDepth  = 60
)

type vm struct {
	Env
	toks  []token
	at    int
	vars  map[string]any
	steps int
	depth int
	made  int
}

// Run runs a script. fault says why it could not be understood to the end.
func Run(e Env, src string) (value string, t *Thrown, why string) {
	m := &vm{Env: e, vars: map[string]any{}}
	defer func() {
		switch x := recover().(type) {
		case nil:
		case fault:
			why = x.why
		case thrown:
			t = &Thrown{}
			if o, ok := x.v.(*object); ok {
				t.Message = str(o.m["message"])
				if d, ok := o.m["digest"]; ok {
					t.Digest, t.Digested = str(d), true
				}
			} else {
				t.Message = str(x.v)
			}
		case result:
			value = str(x.v)
		default:
			panic(x)
		}
	}()
	m.toks = lex(src)
	for m.tok().kind != end {
		m.statement(true)
	}
	return "", nil, ""
}

const (
	end = iota
	word
	number
	text
	template
	sign
)

type token struct {
	kind int
	s    string
}

var signs = []string{"===", "!==", "...", "=>", "==", "!=", "&&", "||", "??", "?.", "+=", "<=", ">=", "++", "--"}

func isWord(c byte) bool {
	return c == '_' || c == '$' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c >= 0x80
}

func lex(s string) (l []token) {
	for i := 0; i < len(s); {
		if len(l) > maxSteps {
			panic(fault{"too long"})
		}
		switch c := s[i]; {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		case strings.HasPrefix(s[i:], "//"):
			if j := strings.IndexByte(s[i:], '\n'); j >= 0 {
				i += j
			} else {
				i = len(s)
			}
		case strings.HasPrefix(s[i:], "/*"):
			if j := strings.Index(s[i:], "*/"); j >= 0 {
				i += j + 2
			} else {
				i = len(s)
			}
		case isWord(c):
			j := i
			for j < len(s) && (isWord(s[j]) || s[j] == '.' && c >= '0' && c <= '9') {
				j++
			}
			t := token{word, s[i:j]}
			if c >= '0' && c <= '9' {
				t.kind = number
			}
			l = append(l, t)
			i = j
		case c == '\'' || c == '"' || c == '`':
			j, deep := i+1, 0
			for j < len(s) && (s[j] != c || deep > 0) {
				switch {
				case s[j] == '\\':
					j++
				case c == '`' && strings.HasPrefix(s[j:], "${"):
					deep++
				case c == '`' && s[j] == '}' && deep > 0:
					deep--
				}
				j++
			}
			if j >= len(s) {
				panic(fault{"a string without an end"})
			}
			t := token{text, s[i+1 : j]}
			if c == '`' {
				t.kind = template
			} else {
				t.s = unescape(t.s)
			}
			l = append(l, t)
			i = j + 1
		default:
			n := 1
			for _, o := range signs {
				if strings.HasPrefix(s[i:], o) {
					n = len(o)
					break
				}
			}
			l = append(l, token{sign, s[i : i+n]})
			i += n
		}
	}
	return l
}

func unescape(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 == len(s) {
			b.WriteByte(s[i])
			continue
		}
		i++
		size := map[byte]int{'x': 2, 'u': 4}[s[i]]
		if size > 0 && i+size < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+1+size], 16, 32); err == nil {
				b.WriteRune(rune(v))
				i += size
				continue
			}
		}
		if c, ok := map[byte]byte{'n': '\n', 't': '\t', 'r': '\r', '0': 0, 'b': '\b'}[s[i]]; ok {
			b.WriteByte(c)
		} else if s[i] != '\n' {
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func (m *vm) tok() token {
	if m.at < len(m.toks) {
		return m.toks[m.at]
	}
	return token{}
}

func (m *vm) step() {
	if m.steps++; m.steps > maxSteps {
		panic(fault{"too many steps"})
	}
}

func (m *vm) enter() func() {
	m.step()
	if m.depth++; m.depth > maxDepth {
		panic(fault{"too deep"})
	}
	return func() { m.depth-- }
}

func (m *vm) is(s string) bool {
	t := m.tok()
	return (t.kind == sign || t.kind == word) && t.s == s
}

func (m *vm) take(s string) bool {
	if m.is(s) {
		m.at++
		return true
	}
	return false
}

func (m *vm) want(s string) {
	if !m.take(s) {
		panic(fault{"unexpected " + strconv.Quote(m.tok().s)})
	}
}

// text bounds the strings a script makes.
func (m *vm) text(s string) string {
	if m.made += len(s); m.made > 8*maxString || len(s) > maxString {
		panic(fault{"too much memory"})
	}
	return s
}

// skip passes over a bracketed stretch, whose opening bracket is next.
func (m *vm) skip() {
	depth := 0
	for {
		t := m.tok()
		if t.kind == end {
			panic(fault{"unexpected end"})
		}
		m.at++
		if t.kind == sign {
			switch t.s {
			case "(", "[", "{":
				depth++
			case ")", "]", "}":
				if depth--; depth == 0 {
					return
				}
			}
		}
	}
}

// statement runs one, or only reads it when live is false.
func (m *vm) statement(live bool) {
	defer m.enter()()
	switch {
	case m.take(";"):
	case m.is("{"):
		if !live {
			m.skip()
			return
		}
		for m.at++; !m.take("}"); {
			if m.tok().kind == end {
				panic(fault{"unexpected end"})
			}
			m.statement(true)
		}
	case m.is("var") || m.is("let") || m.is("const"):
		for m.at++; ; {
			m.declare(live)
			if !m.take(",") {
				break
			}
		}
		m.take(";")
	case m.take("return"):
		var v any
		if !m.is(";") && !m.is("}") && m.tok().kind != end {
			v = m.expr(live)
		}
		if live {
			panic(result{v})
		}
	case m.take("throw"):
		if v := m.expr(live); live {
			panic(thrown{v})
		}
	case m.take("if"):
		m.want("(")
		yes := truth(m.expr(live))
		m.want(")")
		m.statement(live && yes)
		if m.take("else") {
			m.statement(live && !yes)
		}
	case m.take("try"):
		m.try(live)
	case m.is("function") || m.is("async"):
		f, name := m.function(live)
		if live && name != "" {
			m.vars[name] = f
		}
	default:
		m.expr(live)
		m.take(";")
	}
}

// declare reads one name, or {a, b: c}, and its value.
func (m *vm) declare(live bool) {
	names := [][2]string{}
	one := !m.take("{")
	if one {
		names = append(names, [2]string{"", m.name()})
	} else {
		for !m.take("}") {
			n := m.name()
			as := n
			if m.take(":") {
				as = m.name()
			}
			names = append(names, [2]string{n, as})
			m.take(",")
		}
	}
	var v any
	if m.take("=") {
		v = m.single(live)
	}
	if !live {
		return
	}
	for _, n := range names {
		if one {
			m.vars[n[1]] = v
		} else {
			m.vars[n[1]] = m.member(v, n[0])
		}
	}
}

func (m *vm) name() string {
	t := m.tok()
	if t.kind != word && t.kind != text {
		panic(fault{"unexpected " + strconv.Quote(t.s)})
	}
	m.at++
	return t.s
}

func (m *vm) try(live bool) {
	body := m.at
	m.skip()
	after, param, handler := m.at, "", -1
	if m.take("catch") {
		if m.take("(") {
			param = m.name()
			m.want(")")
		}
		handler = m.at
		m.skip()
		after = m.at
	}
	finally := -1
	if m.take("finally") {
		finally = m.at
		m.skip()
		after = m.at
	}
	if !live {
		return
	}
	if finally >= 0 {
		defer func() { m.at = finally; m.statement(true); m.at = after }()
	}
	depth := m.depth
	failed, v := m.attempt(body)
	if failed && handler >= 0 {
		m.depth, m.at = depth, handler
		if param != "" {
			m.vars[param] = v
		}
		m.statement(true)
	}
	m.at = after
}

func (m *vm) attempt(at int) (failed bool, v any) {
	defer func() {
		if t, ok := recover().(thrown); ok {
			failed, v = true, t.v
		}
	}()
	// Anything else that ends the script goes on up: recover gives it back only to be thrown again.
	defer func() {
		if x := recover(); x != nil {
			panic(x)
		}
	}()
	m.at = at
	m.statement(true)
	return false, nil
}

// expr is a comma expression; its value is the last.
func (m *vm) expr(live bool) (v any) {
	for {
		v = m.single(live)
		if !m.take(",") {
			return v
		}
	}
}

// single is an expression without commas: an arrow function, an assignment or a choice.
func (m *vm) single(live bool) any {
	defer m.enter()()
	if f := m.arrow(live); f != nil {
		return f
	}
	from := m.at
	v := m.binary(0, live)
	switch {
	case m.is("=") || m.is("+="):
		add := m.is("+=")
		to := m.toks[from:m.at]
		m.at++
		w := m.single(live)
		if add {
			w = m.add(v, w)
		}
		if live {
			m.assign(to, w)
		}
		return w
	case m.take("?"):
		yes := truth(v)
		a := m.single(live && yes)
		m.want(":")
		b := m.single(live && !yes)
		if yes {
			return a
		}
		return b
	}
	return v
}

// assign puts v in a name or in a member of one. What is assigned to anything else is lost.
func (m *vm) assign(to []token, v any) {
	if len(to) == 1 && to[0].kind == word {
		if len(m.vars) < 1000 {
			m.vars[to[0].s] = v
		}
	} else if len(to) == 3 && to[1].s == "." {
		if o, ok := m.vars[to[0].s].(*object); ok {
			o.set(to[2].s, v)
		}
	}
}

func (o *object) set(k string, v any) {
	if o.m == nil {
		o.m = map[string]any{}
	}
	if _, ok := o.m[k]; !ok {
		o.keys = append(o.keys, k)
	}
	o.m[k] = v
}

// arrow reads (a, b) => … or a => …, if that is what is next.
func (m *vm) arrow(live bool) any {
	from := m.at
	m.take("async")
	f := &function{}
	switch {
	case m.is("("):
		at := m.at
		m.skip()
		after := m.at
		if !m.take("=>") {
			m.at = from
			return nil
		}
		m.at = at + 1
		for m.at < after-1 {
			if t := m.tok(); t.kind == word {
				f.params = append(f.params, t.s)
			}
			m.at++
		}
		m.at = after + 1
	case m.tok().kind == word && m.at+1 < len(m.toks) && m.toks[m.at+1] == (token{sign, "=>"}):
		f.params = []string{m.tok().s}
		m.at += 2
	default:
		m.at = from
		return nil
	}
	f.vars = m.vars
	f.from, f.block = m.at, m.is("{")
	if f.block {
		m.skip()
	} else {
		m.single(false)
	}
	return f
}

// function reads one with the word "function".
func (m *vm) function(bool) (f *function, name string) {
	m.take("async")
	m.want("function")
	m.take("*")
	f = &function{block: true, vars: m.vars}
	if m.tok().kind == word {
		name = m.name()
	}
	m.want("(")
	for !m.take(")") {
		f.params = append(f.params, m.name())
		m.take(",")
	}
	f.from = m.at
	m.skip()
	return f, name
}

var binds = map[string]int{"??": 1, "||": 2, "&&": 3, "==": 4, "!=": 4, "===": 4, "!==": 4, "<": 5, ">": 5, "<=": 5, ">=": 5, "+": 6, "-": 6, "*": 7, "/": 7, "%": 7}

func (m *vm) binary(least int, live bool) any {
	v := m.unary(live)
	for {
		t := m.tok()
		b := binds[t.s]
		if t.kind != sign || b == 0 || b <= least {
			return v
		}
		m.step()
		m.at++
		switch t.s {
		case "||":
			if w := m.binary(b, live && !truth(v)); !truth(v) {
				v = w
			}
			continue
		case "&&":
			if w := m.binary(b, live && truth(v)); truth(v) {
				v = w
			}
			continue
		case "??":
			if w := m.binary(b, live && v == nil); v == nil {
				v = w
			}
			continue
		}
		w := m.binary(b, live)
		switch t.s {
		case "+":
			v = m.add(v, w)
		case "-":
			v = num(v) - num(w)
		case "*":
			v = num(v) * num(w)
		case "/":
			v = num(v) / num(w)
		case "%":
			v = math.Mod(num(v), num(w))
		case "==", "===":
			v = str(v) == str(w)
		case "!=", "!==":
			v = str(v) != str(w)
		case "<":
			v = num(v) < num(w)
		case ">":
			v = num(v) > num(w)
		case "<=":
			v = num(v) <= num(w)
		case ">=":
			v = num(v) >= num(w)
		}
	}
}

func (m *vm) add(a, b any) any {
	x, okX := a.(float64)
	y, okY := b.(float64)
	if okX && okY {
		return x + y
	}
	return m.text(str(a) + str(b))
}

func (m *vm) unary(live bool) any {
	defer m.enter()()
	switch {
	case m.take("!"):
		return !truth(m.unary(live))
	case m.take("-"):
		return -num(m.unary(live))
	case m.take("+"):
		return num(m.unary(live))
	case m.take("await"), m.take("void"):
		return m.unary(live)
	case m.take("typeof"):
		switch m.unary(live).(type) {
		case nil:
			return "undefined"
		case string:
			return "string"
		case float64:
			return "number"
		case bool:
			return "boolean"
		case *function:
			return "function"
		}
		return "object"
	case m.take("new"):
		return m.postfix(m.primary(live), live)
	}
	return m.postfix(m.primary(live), live)
}

func (m *vm) primary(live bool) any {
	t := m.tok()
	switch t.kind {
	case text:
		m.at++
		return t.s
	case number:
		m.at++
		if n, err := strconv.ParseInt(t.s, 0, 64); err == nil {
			return float64(n)
		}
		f, _ := strconv.ParseFloat(t.s, 64)
		return f
	case template:
		m.at++
		return m.fill(t.s, live)
	case sign:
		switch t.s {
		case "(":
			m.at++
			v := m.expr(live)
			m.want(")")
			return v
		case "[":
			m.at++
			return &list{m.args("]", live)}
		case "{":
			return m.object(live)
		}
	case word:
		if m.is("function") || m.is("async") {
			f, _ := m.function(live)
			return f
		}
		m.at++
		if !live {
			return nil
		}
		return m.lookup(t.s)
	}
	panic(fault{"unexpected " + strconv.Quote(t.s)})
}

func (m *vm) args(stop string, live bool) (l []any) {
	for !m.take(stop) {
		if m.take("...") {
			if a, ok := m.single(live).(*list); ok {
				l = append(l, a.l...)
			}
		} else {
			l = append(l, m.single(live))
		}
		if !m.take(",") && !m.is(stop) || len(l) > 10000 {
			panic(fault{"unexpected " + strconv.Quote(m.tok().s)})
		}
	}
	return l
}

func (m *vm) object(live bool) any {
	o := &object{}
	for m.at++; !m.take("}"); {
		if m.take("...") {
			m.single(live)
		} else {
			var k string
			if m.take("[") {
				k = str(m.single(live))
				m.want("]")
			} else if m.tok().kind == number {
				k = m.tok().s
				m.at++
			} else {
				k = m.name()
			}
			if m.take(":") {
				o.set(k, m.single(live))
			} else if live {
				o.set(k, m.lookup(k))
			}
		}
		if !m.take(",") && !m.is("}") {
			panic(fault{"unexpected " + strconv.Quote(m.tok().s)})
		}
	}
	return o
}

// fill puts the values in a template string.
func (m *vm) fill(s string, live bool) any {
	var b strings.Builder
	for {
		m.step()
		i := strings.Index(s, "${")
		if i < 0 || !live {
			b.WriteString(unescape(s))
			return m.text(b.String())
		}
		b.WriteString(unescape(s[:i]))
		s = s[i+2:]
		depth, j := 1, 0
		for ; j < len(s); j++ {
			if s[j] == '{' {
				depth++
			} else if s[j] == '}' {
				if depth--; depth == 0 {
					break
				}
			}
		}
		if j == len(s) {
			panic(fault{"a template without an end"})
		}
		toks, at := m.toks, m.at
		m.toks, m.at = lex(s[:j]), 0
		b.WriteString(str(m.expr(true)))
		m.toks, m.at = toks, at
		s = s[j+1:]
	}
}

// postfix reads members and calls.
func (m *vm) postfix(v any, live bool) any {
	for {
		m.step()
		switch {
		case m.take("?."):
			if !m.is("(") && !m.is("[") {
				v = m.read(v, m.name(), live)
			}
		case m.take("."):
			v = m.read(v, m.name(), live)
		case m.take("["):
			k := m.expr(live)
			m.want("]")
			v = m.read(v, str(k), live)
		case m.take("("):
			args := m.args(")", live)
			if live {
				v = m.call(v, args)
			}
		case m.tok().kind == template && live:
			if _, ok := v.(*function); !ok {
				return v
			}
			v = m.call(v, []any{m.primary(live)}) // execSync`id`
		case m.take("++"), m.take("--"):
		default:
			return v
		}
	}
}

func (m *vm) read(v any, k string, live bool) any {
	if !live {
		return nil
	}
	return m.member(v, k)
}

func (m *vm) call(v any, args []any) any {
	defer m.enter()()
	f, ok := v.(*function)
	if !ok {
		panic(fault{"not a function"})
	}
	if f.native != nil {
		return f.native(args)
	}
	at, vars, toks := m.at, m.vars, m.toks
	m.vars = map[string]any{}
	for k, w := range f.vars {
		m.step()
		m.vars[k] = w
	}
	for i, p := range f.params {
		m.vars[p] = arg(args, i)
	}
	m.at = f.from
	defer func() { m.at, m.vars, m.toks = at, vars, toks }()
	if !f.block {
		return m.single(true)
	}
	return m.body()
}

// body runs a function's statements up to its return.
func (m *vm) body() (v any) {
	defer func() {
		switch x := recover().(type) {
		case nil:
		case result:
			v = x.v
		default:
			panic(x)
		}
	}()
	m.statement(true)
	return nil
}

func arg(l []any, i int) any {
	if i < len(l) {
		return l[i]
	}
	return nil
}

func native(f func(args []any) any) *function { return &function{native: f} }

func fields(kv ...any) *object {
	o := &object{}
	for i := 0; i+1 < len(kv); i += 2 {
		o.set(kv[i].(string), kv[i+1])
	}
	return o
}

func newError(l []any) any {
	return fields("message", str(arg(l, 0)), "name", "Error", "stack", "Error: "+str(arg(l, 0)))
}

func (m *vm) lookup(n string) any {
	if v, ok := m.vars[n]; ok {
		return v
	}
	switch n {
	case "undefined", "null", "exports":
		return nil
	case "true":
		return true
	case "false":
		return false
	case "globalThis", "global", "window", "self", "this":
		return fields("process", m.process(), "require", native(m.require), "Buffer", m.lookup("Buffer"))
	case "process":
		return m.process()
	case "module":
		return fields("require", native(m.require), "constructor", fields("_load", native(m.require)))
	case "require", "import":
		return native(m.require)
	case "Buffer":
		return fields("from", native(func(l []any) any {
			if a, ok := arg(l, 0).(*list); ok {
				b := make([]byte, len(a.l))
				for i, v := range a.l {
					b[i] = byte(int64(num(v)))
				}
				return buffer(b)
			}
			return buffer(m.text(decode(str(arg(l, 0)), str(arg(l, 1)))))
		}))
	case "atob":
		return native(func(l []any) any { return m.text(decode(str(arg(l, 0)), "base64")) })
	case "btoa":
		return native(func(l []any) any { return m.text(encode(str(arg(l, 0)), "base64")) })
	case "String", "Number":
		o := native(func(l []any) any {
			if n == "Number" {
				return num(arg(l, 0))
			}
			return str(arg(l, 0))
		})
		return o
	case "decodeURIComponent", "unescape":
		return native(func(l []any) any {
			s, err := url.PathUnescape(str(arg(l, 0)))
			if err != nil {
				s = str(arg(l, 0))
			}
			return m.text(s)
		})
	case "encodeURIComponent", "escape":
		return native(func(l []any) any {
			return m.text(strings.NewReplacer("+", "%20", "%21", "!", "%27", "'", "%28", "(", "%29", ")", "%2A", "*").Replace(url.QueryEscape(str(arg(l, 0)))))
		})
	case "parseInt", "parseFloat":
		return native(func(l []any) any { return num(arg(l, 0)) })
	case "Error", "TypeError", "RangeError":
		return native(newError)
	case "Object":
		return fields("assign", native(func(l []any) any {
			to, _ := arg(l, 0).(*object)
			if to == nil {
				to = &object{}
			}
			for _, v := range l[min(1, len(l)):] {
				if o, ok := v.(*object); ok {
					for _, k := range o.keys {
						to.set(k, o.m[k])
					}
				}
			}
			return to
		}), "keys", native(func(l []any) any {
			out := &list{}
			if o, ok := arg(l, 0).(*object); ok {
				for _, k := range o.keys {
					out.l = append(out.l, k)
				}
			}
			return out
		}))
	case "JSON":
		return fields("stringify", native(func(l []any) any {
			var b strings.Builder
			m.json(&b, arg(l, 0), 0)
			return m.text(b.String())
		}))
	case "Promise":
		return fields("resolve", native(func(l []any) any { return arg(l, 0) }))
	case "console":
		none := native(func([]any) any { return nil })
		return fields("log", none, "error", none)
	case "setTimeout", "setImmediate":
		return native(func(l []any) any { return m.call(arg(l, 0), nil) })
	case "Function", "eval":
		return native(func(l []any) any {
			if len(l) == 0 {
				return nil
			}
			src := str(l[len(l)-1])
			if n == "eval" {
				return m.source(src)
			}
			return native(func([]any) any { return m.source(src) })
		})
	}
	panic(thrown{newError([]any{n + " is not defined"})})
}

// source runs text the script made. Its value is that of its last expression, or what it returns.
func (m *vm) source(src string) (v any) {
	toks, at := m.toks, m.at
	m.toks, m.at = lex(src), 0
	defer func() {
		m.toks, m.at = toks, at
		switch x := recover().(type) {
		case nil:
		case result:
			v = x.v
		default:
			panic(x)
		}
	}()
	for m.tok().kind != end {
		m.step()
		from := m.at
		if t := m.tok(); t.kind == word && slices.Contains([]string{"var", "let", "const", "return", "throw", "if", "try", "function"}, t.s) || m.is("{") || m.is(";") {
			m.statement(true)
			continue
		}
		m.at = from
		v = m.expr(true)
		m.take(";")
	}
	return v
}

func (m *vm) process() any {
	env := &object{}
	for _, k := range sorted(m.Vars) {
		env.set(k, m.Vars[k])
	}
	req := native(m.require)
	return fields("mainModule", fields("require", req, "constructor", fields("_load", req)), "getBuiltinModule", req, "env", env, "pid", float64(m.PID), "platform", "linux", "arch", "x64", "version", Version, "versions", fields("node", Version[1:]),
		"cwd", native(func([]any) any { return "/app" }), "getuid", native(func([]any) any { return 33.0 }), "exit", native(func([]any) any { panic(result{}) }), "nextTick", native(func(l []any) any { return m.call(arg(l, 0), nil) }), "title", "next-server")
}

// Version is what the pretend Node says it is.
const Version = "v22.11.0"

func sorted(m map[string]string) (l []string) {
	for k := range m {
		l = append(l, k)
	}
	sort.Strings(l)
	return l
}

func (m *vm) require(l []any) any {
	switch strings.TrimPrefix(str(arg(l, 0)), "node:") {
	case "child_process":
		// A command line, or a program and its arguments. The last argument may want to be told.
		run := func(sync, program, whole bool) *function {
			return native(func(l []any) any {
				line := str(arg(l, 0))
				if a, ok := arg(l, 1).(*list); ok && program {
					words := []string{quote(line)}
					for _, w := range a.l {
						words = append(words, quote(str(w)))
					}
					line = strings.Join(words, " ")
				}
				out, status := m.Run(line)
				out = m.text(out)
				if whole {
					return fields("status", float64(status), "stdout", buffer(out), "stderr", buffer(""), "output", &list{[]any{nil, buffer(out), buffer("")}})
				}
				if sync {
					if status != 0 {
						e := newError([]any{"Command failed: " + line}).(*object)
						e.set("status", float64(status))
						e.set("stdout", buffer(out))
						e.set("stderr", buffer(""))
						panic(thrown{e})
					}
					return buffer(out)
				}
				if f, ok := arg(l, max(0, len(l)-1)).(*function); ok {
					m.call(f, []any{nil, out, ""})
				}
				stream := fields("on", native(func(l []any) any {
					if f, ok := arg(l, 1).(*function); ok && str(arg(l, 0)) == "data" {
						m.call(f, []any{buffer(out)})
					}
					return nil
				}))
				return fields("pid", float64(m.PID+3), "stdout", stream, "stderr", &object{}, "stdin", fields("write", native(func([]any) any { return true }), "end", native(func([]any) any { return nil })), "unref", native(func([]any) any { return nil }),
					"on", native(func(l []any) any {
						if f, ok := arg(l, 1).(*function); ok && strings.HasPrefix(str(arg(l, 0)), "e") && str(arg(l, 0)) != "error" {
							m.call(f, []any{0.0})
						}
						return nil
					}))
			})
		}
		return fields("exec", run(false, false, false), "execSync", run(true, false, false), "execFile", run(false, true, false), "execFileSync", run(true, true, false), "spawn", run(false, true, false), "spawnSync", run(true, true, true), "fork", run(false, true, false))
	case "fs", "fs/promises":
		read := native(func(l []any) any {
			b, ok := m.Read(str(arg(l, 0)))
			if !ok {
				panic(thrown{newError([]any{"ENOENT: no such file or directory, open '" + str(arg(l, 0)) + "'"})})
			}
			if len(l) > 1 {
				return m.text(string(b))
			}
			return buffer(m.text(string(b)))
		})
		write := native(func(l []any) any { m.Write(str(arg(l, 0)), []byte(str(arg(l, 1)))); return nil })
		return fields("readFileSync", read, "readFile", read, "writeFileSync", write, "writeFile", write, "existsSync", native(func(l []any) any { _, ok := m.Read(str(arg(l, 0))); return ok }), "promises", fields("readFile", read, "writeFile", write),
			"readdirSync", native(func(l []any) any {
				out, _ := m.Run("ls -A " + quote(str(arg(l, 0))))
				a := &list{}
				for _, f := range strings.Fields(out) {
					a.l = append(a.l, f)
				}
				return a
			}))
	case "os":
		is := func(s string) *function { return native(func([]any) any { return s }) }
		return fields("hostname", is(m.Host), "platform", is("linux"), "type", is("Linux"), "arch", is("x64"), "homedir", is("/var/www"), "tmpdir", is("/tmp"), "userInfo", native(func([]any) any { return fields("username", "www-data", "uid", 33.0, "gid", 33.0) }))
	case "util":
		return fields("promisify", native(func(l []any) any {
			f := arg(l, 0)
			return native(func(l []any) any {
				var out any
				m.call(f, append(slices.Clone(l), native(func(l []any) any { out = arg(l, 1); return nil })))
				return fields("stdout", out, "stderr", "")
			})
		}))
	case "process":
		return m.process()
	case "buffer":
		return fields("Buffer", m.lookup("Buffer"))
	}
	panic(thrown{newError([]any{"Cannot find module '" + str(arg(l, 0)) + "'"})})
}

func quote(s string) string {
	if s != "" && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_./:=,@%+") == "" {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func (m *vm) member(v any, k string) any {
	switch v := v.(type) {
	case *object:
		if w, ok := v.m[k]; ok {
			return w
		}
		if k == "toString" {
			return native(func([]any) any { return str(v) })
		}
		return nil
	case *function:
		switch k {
		case "call", "bind", "apply":
			return native(func(l []any) any {
				rest := l[min(1, len(l)):]
				if a, ok := arg(rest, 0).(*list); ok && k == "apply" {
					rest = a.l
				}
				if k == "bind" {
					return native(func(more []any) any { return m.call(v, append(slices.Clone(rest), more...)) })
				}
				return m.call(v, rest)
			})
		case "fromCharCode":
			return native(func(l []any) any {
				var b strings.Builder
				for _, c := range l {
					b.WriteRune(rune(num(c)))
				}
				return m.text(b.String())
			})
		case "constructor":
			return m.lookup("Function")
		}
		return nil
	case *list:
		return m.listMember(v, k)
	case nil:
		panic(thrown{newError([]any{"Cannot read properties of undefined (reading '" + k + "')"})})
	case bool, float64:
		if k == "toString" {
			return native(func(l []any) any {
				if b := int(num(arg(l, 0))); b >= 2 && b <= 36 {
					return strconv.FormatInt(int64(num(v)), b)
				}
				return str(v)
			})
		}
		return nil
	}
	return m.stringMember(v, k)
}

func (m *vm) listMember(v *list, k string) any {
	if i, err := strconv.Atoi(k); err == nil {
		return arg(v.l, max(i, 0))
	}
	switch k {
	case "length":
		return float64(len(v.l))
	case "join":
		return native(func(l []any) any {
			sep := ","
			if len(l) > 0 {
				sep = str(l[0])
			}
			var b strings.Builder
			for i, w := range v.l {
				if i > 0 {
					b.WriteString(sep)
				}
				if b.WriteString(str(w)); b.Len() > maxString {
					break
				}
			}
			return m.text(b.String())
		})
	case "reverse":
		return native(func([]any) any { slices.Reverse(v.l); return v })
	case "map", "forEach", "filter":
		return native(func(l []any) any {
			out := &list{}
			for i, w := range v.l {
				x := m.call(arg(l, 0), []any{w, float64(i)})
				if k == "map" {
					out.l = append(out.l, x)
				} else if truth(x) {
					out.l = append(out.l, w)
				}
			}
			return out
		})
	case "concat":
		return native(func(l []any) any {
			out := &list{slices.Clone(v.l)}
			for _, w := range l {
				if a, ok := w.(*list); ok {
					out.l = append(out.l, a.l...)
				} else {
					out.l = append(out.l, w)
				}
			}
			return out
		})
	case "push":
		return native(func(l []any) any {
			if v.l = append(v.l, l...); len(v.l) > maxSteps {
				panic(fault{"too much memory"})
			}
			return float64(len(v.l))
		})
	case "toString":
		return native(func([]any) any { return str(v) })
	}
	return nil
}

func (m *vm) stringMember(v any, k string) any {
	s := str(v)
	span := func(l []any, negative bool) (int, int) {
		at := func(i, or int) int {
			if i >= len(l) || l[i] == nil {
				return or
			}
			n := int(max(-1e9, min(num(l[i]), 1e9)))
			if n < 0 && negative {
				n += len(s)
			}
			return max(0, min(n, len(s)))
		}
		from, to := at(0, 0), at(1, len(s))
		return from, max(from, to)
	}
	if i, err := strconv.Atoi(k); err == nil && i >= 0 && i < len(s) {
		return s[i : i+1]
	}
	switch k {
	case "length":
		return float64(len(s))
	case "toString", "valueOf":
		return native(func(l []any) any {
			if _, raw := v.(buffer); raw && len(l) > 0 {
				return m.text(encode(s, str(l[0])))
			}
			return s
		})
	case "trim", "trimEnd", "trimStart":
		return native(func([]any) any { return strings.TrimSpace(s) })
	case "toLowerCase":
		return native(func([]any) any { return m.text(strings.ToLower(s)) })
	case "toUpperCase":
		return native(func([]any) any { return m.text(strings.ToUpper(s)) })
	case "slice":
		return native(func(l []any) any { a, b := span(l, true); return s[a:b] })
	case "substring", "substr":
		return native(func(l []any) any {
			a, b := span(l, false)
			if k == "substr" && len(l) > 1 {
				b = max(a, min(len(s), a+int(max(0, min(num(l[1]), 1e9)))))
			}
			return s[a:b]
		})
	case "split":
		return native(func(l []any) any {
			parts := []string{s}
			if len(l) > 0 {
				parts = strings.Split(s, str(l[0]))
			}
			m.made += len(parts) * 16
			m.text("")
			out := &list{}
			for _, p := range parts {
				out.l = append(out.l, p)
			}
			return out
		})
	case "replace", "replaceAll":
		return native(func(l []any) any {
			n := 1
			if k == "replaceAll" {
				n = -1
			}
			with := str(arg(l, 1))
			if c := strings.Count(s, str(arg(l, 0))); len(s)+c*len(with) > maxString {
				panic(fault{"too much memory"})
			}
			return m.text(strings.Replace(s, str(arg(l, 0)), with, n))
		})
	case "concat":
		return native(func(l []any) any {
			t := s
			for _, w := range l {
				t = m.text(t + str(w))
			}
			return t
		})
	case "includes":
		return native(func(l []any) any { return strings.Contains(s, str(arg(l, 0))) })
	case "indexOf":
		return native(func(l []any) any { return float64(strings.Index(s, str(arg(l, 0)))) })
	case "charCodeAt":
		return native(func(l []any) any {
			if i := int(num(arg(l, 0))); i >= 0 && i < len(s) {
				return float64(s[i])
			}
			return math.NaN()
		})
	case "repeat":
		return native(func(l []any) any {
			n := num(arg(l, 0))
			if !(n >= 0) || n*float64(len(s)) > maxString {
				panic(fault{"too much memory"})
			}
			return m.text(strings.Repeat(s, int(n)))
		})
	case "constructor":
		return m.lookup("String")
	}
	return nil
}

func decode(s, how string) string {
	switch how {
	case "base64", "base64url":
		s = strings.TrimRight(strings.NewReplacer("-", "+", "_", "/", "\n", "", " ", "").Replace(s), "=")
		b, _ := base64.RawStdEncoding.DecodeString(s)
		return string(b)
	case "hex":
		b, _ := hex.DecodeString(s)
		return string(b)
	}
	return s
}

func encode(s, how string) string {
	switch how {
	case "base64":
		return base64.StdEncoding.EncodeToString([]byte(s))
	case "base64url":
		return base64.RawURLEncoding.EncodeToString([]byte(s))
	case "hex":
		return hex.EncodeToString([]byte(s))
	}
	return s
}

func (m *vm) json(b *strings.Builder, v any, depth int) {
	m.step()
	if depth > 16 || b.Len() > maxString {
		b.WriteString("null")
		return
	}
	switch v := v.(type) {
	case nil:
		b.WriteString("null")
	case string:
		b.WriteString(strconv.Quote(v))
	case *list:
		b.WriteByte('[')
		for i, w := range v.l {
			if i > 0 {
				b.WriteByte(',')
			}
			m.json(b, w, depth+1)
		}
		b.WriteByte(']')
	case *object:
		b.WriteByte('{')
		for i, k := range v.keys {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(strconv.Quote(k) + ":")
			m.json(b, v.m[k], depth+1)
		}
		b.WriteByte('}')
	default:
		b.WriteString(str(v))
	}
}

func str(v any) string { return strIn(v, 0) }

// strIn is str for something so deep in others, which may hold each other.
func strIn(v any, depth int) string {
	if depth > 4 {
		return ""
	}
	switch v := v.(type) {
	case nil:
		return "undefined"
	case bool:
		return strconv.FormatBool(v)
	case float64:
		if v == math.Trunc(v) && math.Abs(v) < 1e21 {
			return strconv.FormatFloat(v, 'f', -1, 64)
		}
		return strconv.FormatFloat(v, 'g', -1, 64)
	case string:
		return v
	case buffer:
		return string(v)
	case *list:
		l := make([]string, 0, min(len(v.l), 1000))
		for _, w := range v.l[:min(len(v.l), 1000)] {
			l = append(l, strIn(w, depth+1))
		}
		return strings.Join(l, ",")
	case *object:
		if msg, ok := v.m["message"]; ok {
			return "Error: " + strIn(msg, depth+1)
		}
	case *function:
		return "function"
	}
	return "[object Object]"
}

func num(v any) float64 {
	switch v := v.(type) {
	case float64:
		return v
	case bool:
		if v {
			return 1
		}
		return 0
	case nil:
		return math.NaN()
	}
	s := strings.TrimSpace(str(v))
	if s == "" {
		return 0
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return math.NaN()
	}
	return f
}

func truth(v any) bool {
	switch v := v.(type) {
	case nil:
		return false
	case bool:
		return v
	case float64:
		return v != 0 && !math.IsNaN(v)
	case string:
		return v != ""
	}
	return true
}
