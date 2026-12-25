// Package js evaluates the few lines of JavaScript that exploits for Node programs carry: they take a function from
// child_process or fs, call it with strings that are more or less disguised, and throw or return what it gave. It knows
// that much of the language. A script reaches only what Env gives it, and its steps and strings are bounded.
package js

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
)

// Env is the world of a script.
type Env struct {
	Run func(line string) (out string, status int)
	// Within is Run for execSync and its like, which end a command that takes too long or says too much: why is then
	// ETIMEDOUT or ENOBUFS. Without it they use Run.
	Within func(line string, wait time.Duration, most int) (out string, status int, why string)
	// Start is Run for exec and spawn, which do not wait: what the command said at once. Without it they use Run.
	Start func(line string) (out string, status int)
	Read  func(path string) ([]byte, bool)
	Write func(path string, data []byte) bool
	Disk  Disk              // the rest of fs, for scripts that look round; without it Read has to do
	Vars  map[string]string // process.env
	Host  string
	PID   int
	Dir   string // where it runs: /app
	User  string // www-data
	UID   int    // 33, unless there is a User
	Addr  string // of the network interface, with its MAC
	MAC   string
	Node  Node // which one runs it; without it, that of the images
}

// Node is a release of Node's, as process tells of it, and where it lies.
type Node struct{ Version, V8, OpenSSL, LTS, Path string }

// The one of the official images, and the package of Ubuntu 24.04.
var (
	image  = Node{"v22.11.0", "12.4.254.21-node.21", "3.0.15+quic", "Jod", "/usr/local/bin/node"}
	Ubuntu = Node{"v18.19.1", "10.2.154.26-node.28", "3.0.13", "Hydrogen", "/usr/bin/node"}
)

// Disk is what fs has besides reading and writing whole files.
type Disk interface {
	Stat(path string) (size int64, dir, ok bool)
	List(path string) ([]string, bool)
	Writable(path string) bool
	Append(path string, data []byte) bool
	Remove(path string) bool
	Mkdir(path string) bool
	Chmod(path string, mode int) bool
}

// A value is nil, bool, float64, string, buffer, *list, *object, *function, *regex, *set or *promise.
type (
	buffer string // bytes that toString turns into text
	list   struct {
		l    []any
		more *object // what else it has: where a match was
	}
	object struct {
		keys   []string
		m      map[string]any
		module bool // whose default is itself
	}
	function struct {
		native func(args []any) any
		name   string
		props  map[string]any
		params []pattern
		toks   []token
		from   int // of its body, among the tokens
		block  bool
		whole  bool // the body is all of the tokens
		arrow  bool
		async  bool
		vars   *scope
	}
	// scope is what names mean inside one call.
	scope struct {
		m  map[string]any
		up *scope
	}
	// pattern is a name, or the names in {a, b: c} or [a, b].
	pattern struct {
		name string
		kind byte // '{', '[' or none
		of   []pattern
		keys []string
		rest bool
		def  int // where among the tokens its default is, if it has one
	}
	// ref is the variable or the member that was read last, for whoever assigns to it.
	ref struct {
		on   any
		key  string
		name bool
		end  int // the token after it
	}
)

func (s *scope) find(n string) *scope {
	for ; s != nil; s = s.up {
		if _, ok := s.m[n]; ok {
			return s
		}
	}
	return nil
}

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
	maxSteps  = 300_000
	maxString = 1 << 20
	maxDepth  = 60
)

type vm struct {
	Env
	toks    []token
	at      int
	vars    *scope
	root    *scope
	singles map[string]any // what there is one of: process, a module
	last    ref
	jump    byte // 'b' or 'c' after break or continue, until the loop sees it
	loose   []*promise
	done    *settled
	steps   int
	depth   int
	made    int
	went    int // bytes gone over since the last look at the context
	inside  int
	ctx     context.Context
	meter   budget.Meter
}

// maxTime is what a script may take. A server function has as long, and those that attackers send take none.
const maxTime = 10 * time.Second

// Run runs a script. why says why it could not be understood to the end.
func Run(ctx context.Context, e Env, src string) (value string, t *Thrown, why string) {
	budget.Work(ctx, maxTime, func(ctx context.Context) {
		if run := e.Run; run != nil {
			e.Run = func(line string) (string, int) { defer budget.Away(ctx)(); return run(line) }
		}
		if run := e.Within; run != nil {
			e.Within = func(line string, wait time.Duration, most int) (string, int, string) {
				defer budget.Away(ctx)()
				return run(line, wait, most)
			}
		}
		m := &vm{Env: e, ctx: ctx, vars: &scope{m: map[string]any{}}, singles: map[string]any{}}
		m.root = m.vars
		value, t, why = m.run(src)
	})
	return value, t, why
}

// said gives the values of a script their text, which may be too long as well.
func (m *vm) said(v ...any) (l []string, why string) {
	defer func() {
		switch x := recover().(type) {
		case nil:
		case fault:
			why = x.why
		case thrown:
			why = "Invalid string length"
		default:
			panic(x)
		}
	}()
	for _, x := range v {
		l = append(l, m.str(x))
	}
	return l, ""
}

// settled is what the script gave the functions it was called with: the body of a server function is run as the then of
// a promise, so its arguments are resolve and reject.
type settled struct {
	v   any
	bad bool
}

func (m *vm) run(src string) (value string, t *Thrown, why string) {
	defer func() {
		x := recover()
		if m.done != nil && (x == nil || isThrown(x)) {
			if x = any(result{m.done.v}); m.done.bad {
				x = thrown{m.done.v}
			}
		}
		if r, ok := x.(result); ok || x == nil { // a promise that nobody waits for
			if p, ok := r.v.(*promise); ok {
				p.handled = true
				if x = any(result{p.v}); p.state == rejected {
					x = thrown{p.v}
				}
			}
			for _, p := range m.loose {
				if !p.handled && m.done == nil {
					x = thrown{p.v}
					break
				}
			}
		}
		switch x := x.(type) {
		case nil:
		case fault:
			why = x.why
		case thrown:
			t = m.threw(x.v)
		case result:
			l, short := m.said(x.v)
			if why = short; short == "" {
				value = l[0]
			}
		default:
			panic(x)
		}
	}()
	settle := func(bad bool) *function {
		return native(func(l []any) any {
			if m.done == nil {
				m.done = &settled{arg(l, 0), bad}
			}
			return nil
		})
	}
	m.vars.m["arguments"] = &list{l: []any{settle(false), settle(true)}}
	m.toks = m.lex(src)
	for m.tok().kind != end {
		m.statement(true)
	}
	return "", nil, ""
}

func isThrown(x any) bool { _, ok := x.(thrown); return ok }

func (m *vm) threw(v any) *Thrown {
	t := &Thrown{}
	say := []any{v}
	if o, ok := v.(*object); ok {
		say[0] = o.m["message"]
		if d, ok := o.m["digest"]; ok {
			say = append(say, d)
		}
	}
	l, short := m.said(say...)
	if short != "" {
		t.Message = "RangeError: " + short
		return t
	}
	if t.Message = l[0]; len(l) > 1 {
		t.Digest, t.Digested = l[1], true
	}
	return t
}

const (
	end = iota
	word
	number
	text
	template
	expression // a regular one: its flags, a slash and the pattern
	sign
)

type token struct {
	kind int
	s    string
}

var signs = []string{">>>=", "===", "!==", "...", ">>>", "**=", "<<=", ">>=", "&&=", "||=", "??=", "=>", "==", "!=", "&&", "||", "??", "?.", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<=", ">=", "<<", ">>", "**", "++", "--"}

func isWord(c byte) bool {
	return c == '_' || c == '$' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c >= 0x80
}

func (m *vm) lex(s string) (l []token) {
	m.over(len(s))
	for i := 0; i < len(s); {
		if len(l) > maxSteps {
			panic(fault{"too long"})
		}
		if len(l)&1023 == 1023 {
			m.over(16 << 10)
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
		case c == '/' && !ends(l):
			j := pastRegex(s, i)
			k := j
			for k < len(s) && isWord(s[k]) {
				k++
			}
			l = append(l, token{expression, s[j:k] + s[i:j-1]})
			i = k
		case isWord(c) || c == '.' && i+1 < len(s) && s[i+1] >= '0' && s[i+1] <= '9':
			j, digit := i, c == '.' || c >= '0' && c <= '9'
			for j < len(s) && (isWord(s[j]) || digit && (s[j] == '.' || s[j] == '-' && s[j-1] == 'e' && !strings.HasPrefix(s[i:], "0x"))) {
				j++
			}
			t := token{word, s[i:j]}
			if digit {
				t.kind = number
			}
			l = append(l, t)
			i = j
		case c == '\'' || c == '"' || c == '`':
			j := i + 1
			if c == '`' {
				j = pastTemplate(s, j, 0) - 1
			}
			for j < len(s) && s[j] != c {
				if s[j] == '\\' {
					j++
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
					if n = len(o); o == "?." && i+2 < len(s) && s[i+2] >= '0' && s[i+2] <= '9' { // a?.5:1
						n = 1
					}
					break
				}
			}
			l = append(l, token{sign, s[i : i+n]})
			i += n
		}
	}
	return l
}

// ends reports whether the last token ends a value, after which a slash divides.
func ends(l []token) bool {
	if len(l) == 0 {
		return false
	}
	switch t := l[len(l)-1]; t.kind {
	case sign:
		return t.s == ")" || t.s == "]" || t.s == "}"
	case word:
		return !slices.Contains([]string{"return", "typeof", "case", "in", "of", "delete", "void", "throw", "else", "do", "await"}, t.s)
	}
	return true
}

// pastRegex is where the flags of the expression at i begin.
func pastRegex(s string, i int) int {
	class := false
	for j := i + 1; j < len(s) && s[j] != '\n'; j++ {
		switch s[j] {
		case '\\':
			j++
		case '[':
			class = true
		case ']':
			class = false
		case '/':
			if !class {
				return j + 1
			}
		}
	}
	panic(fault{"an expression without an end"})
}

// pastTemplate is where the template whose text begins at i is over, and pastValue the same for a ${…} in it.
func pastTemplate(s string, i, depth int) int {
	for ; i < len(s); i++ {
		switch {
		case s[i] == '\\':
			i++
		case s[i] == '`':
			return i + 1
		case strings.HasPrefix(s[i:], "${"):
			i = pastValue(s, i+2, depth+1) - 1
		}
	}
	panic(fault{"a template without an end"})
}

func pastValue(s string, i, depth int) int {
	if depth > maxDepth {
		panic(fault{"too deep"})
	}
	for deep := 1; i < len(s); i++ {
		switch c := s[i]; c {
		case '{':
			deep++
		case '}':
			if deep--; deep == 0 {
				return i + 1
			}
		case '`':
			i = pastTemplate(s, i+1, depth+1) - 1
		case '\'', '"':
			for i++; i < len(s) && s[i] != c; i++ {
				if s[i] == '\\' {
					i++
				}
			}
		}
	}
	panic(fault{"a template without an end"})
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
		if n := strings.IndexByte(s[i:min(len(s), i+10)], '}'); s[i] == 'u' && n > 0 && s[i+1] == '{' {
			if v, err := strconv.ParseUint(s[i+2:i+n], 16, 32); err == nil {
				b.WriteRune(rune(v))
				i += n
				continue
			}
		}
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
	m.over(64)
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
	if len(s) > maxString {
		panic(thrown{m.newError([]any{"Invalid string length"})})
	}
	m.grow(len(s))
	return s
}

// grow counts what a script makes, whether it still holds it or not.
func (m *vm) grow(n int) {
	m.over(n)
	if m.made += n; m.made > 8*maxString || !m.meter.Take(m.ctx, n) {
		panic(fault{"too much memory"})
	}
}

// more counts places in lists.
func (m *vm) more(n int) { m.grow(16 * n) }

// build makes a string that may turn out too long in the making.
func (m *vm) build() *budget.Text {
	return budget.NewText(m.ctx, maxString, func(err error) {
		if errors.Is(err, budget.ErrLong) {
			panic(thrown{m.newError([]any{"Invalid string length"})})
		}
		panic(fault{"stopped"})
	})
}

// over is for work that is one step and yet goes over n bytes or tokens.
func (m *vm) over(n int) {
	if m.went += n; m.went > 64<<10 || budget.Tight() {
		if m.went = 0; budget.Rest(m.ctx) != nil {
			panic(fault{"stopped"})
		}
	}
}

// skip passes over a bracketed stretch, whose opening bracket is next.
func (m *vm) skip() {
	depth := 0
	for {
		t := m.tok()
		if t.kind == end {
			panic(fault{"unexpected end"})
		}
		m.over(16)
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
		from := m.at
		if !live {
			m.skip()
			return
		}
		for m.at++; !m.take("}"); {
			if m.tok().kind == end {
				panic(fault{"unexpected end"})
			}
			if m.statement(true); m.jump != 0 {
				m.at = from
				m.skip()
				return
			}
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
	case m.is("function") || m.is("async") && m.at+1 < len(m.toks) && m.toks[m.at+1].s == "function":
		f, name := m.function(live)
		if live && name != "" {
			m.set(m.vars, name, f)
		}
	case m.is("for"):
		m.loop(live)
	case m.is("while"):
		m.while(live)
	case m.is("do"):
		m.do(live)
	case m.is("switch"):
		m.choose(live)
	case m.is("break") || m.is("continue"):
		if live {
			m.jump = m.tok().s[0]
		}
		m.at++
		m.take(";")
	case m.tok().kind == word && slices.Contains(unknown, m.tok().s):
		panic(fault{"Unexpected token '" + m.tok().s + "'"}) // and no variable that somebody forgot to declare
	default:
		m.expr(live)
		m.take(";")
	}
}

// unknown are the statements that this package does not know.
var unknown = []string{"class", "export", "with"}

// declare reads one name, or several in {a, b: c} or [a, b], and its value.
func (m *vm) declare(live bool) {
	p := m.pattern(false)
	var v any
	if m.take("=") {
		v = m.single(live)
	}
	if live {
		m.bind(p, v, m.vars)
	}
}

// pattern reads what a value is taken apart with. choice allows for a default.
func (m *vm) pattern(choice bool) (p pattern) {
	defer m.enter()()
	p.rest = m.take("...")
	switch {
	case m.is("{") || m.is("["):
		p.kind = m.tok().s[0]
		stop := map[byte]string{'{': "}", '[': "]"}[p.kind]
		for m.at++; !m.take(stop); m.take(",") {
			k := ""
			switch {
			case p.kind == '{' && !m.is("..."):
				if k = m.name(); !m.take(":") {
					m.at-- // it is the name of the variable as well
				}
			case p.kind == '[' && m.take(","): // a hole
				m.at--
				p.of, p.keys = append(p.of, pattern{}), append(p.keys, "")
				continue
			}
			p.of, p.keys = append(p.of, m.pattern(true)), append(p.keys, k)
		}
	default:
		p.name = m.name()
	}
	if choice && m.take("=") {
		p.def = m.at
		m.single(false)
	}
	return p
}

// bind gives the names in p their parts of v.
func (m *vm) bind(p pattern, v any, in *scope) {
	m.step()
	if v == nil && p.def > 0 {
		at := m.at
		m.at = p.def
		v = m.single(true)
		m.at = at
	}
	switch p.kind {
	case '{':
		for i, q := range p.of {
			if !q.rest {
				m.bind(q, m.member(v, p.keys[i]), in)
				continue
			}
			rest := &object{}
			if o, ok := v.(*object); ok {
				m.more(4 * len(o.keys))
				for _, k := range o.keys {
					if !slices.Contains(p.keys, k) {
						rest.set(k, o.m[k])
					}
				}
			}
			m.bind(q, rest, in)
		}
	case '[':
		l := m.items(v)
		for i, q := range p.of {
			if q.rest {
				rest := l[min(i, len(l)):]
				m.more(len(rest))
				m.bind(q, &list{l: slices.Clone(rest)}, in)
			} else {
				m.bind(q, arg(l, i), in)
			}
		}
	default:
		m.set(in, p.name, v)
	}
}

// set gives a name a value in s.
func (m *vm) set(s *scope, n string, v any) {
	if _, ok := s.m[n]; !ok {
		m.grow(64 + len(n))
		if len(s.m) >= 1000 {
			return
		}
	}
	s.m[n] = v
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
			p := m.pattern(false)
			param = p.name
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
	depth, vars, toks := m.depth, m.vars, m.toks
	failed, v := m.attempt(body)
	if failed && handler >= 0 {
		m.depth, m.at, m.vars, m.toks = depth, handler, vars, toks
		if param != "" {
			m.set(m.vars, param, v)
		}
		m.statement(true)
	}
	m.at = after
}

func (m *vm) attempt(at int) (failed bool, v any) {
	defer func() {
		switch x := recover().(type) {
		case nil:
		case thrown:
			failed, v = true, x.v
		default: // a return, or the end of the script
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
	if m.is("{") || m.is("[") { // [a, b] = [b, a]
		if m.skip(); m.is("=") {
			m.at = from
			p := m.pattern(false)
			m.want("=")
			v := m.single(live)
			if live {
				m.bind(p, v, m.vars)
			}
			return v
		}
		m.at = from
	}
	v := m.binary(0, live)
	t := m.tok()
	if t.kind != sign {
		return v
	}
	if t.s == "?" {
		m.at++
		yes := truth(v)
		a := m.single(live && yes)
		m.want(":")
		b := m.single(live && !yes)
		if yes {
			return a
		}
		return b
	}
	op, ok := strings.CutSuffix(t.s, "=")
	if !ok || t.s == "==" || t.s == "===" || t.s == "<=" || t.s == ">=" || t.s == "!=" || t.s == "!==" {
		return v
	}
	to, at := m.last, m.at
	m.at++
	switch op {
	case "&&", "||", "??":
		need := map[string]bool{"&&": truth(v), "||": !truth(v), "??": v == nil}[op]
		w := m.single(live && need)
		if !need {
			return v
		}
		v = w
	case "":
		v = m.single(live)
	default:
		w := m.single(live)
		if live {
			v = m.operate(op, v, w)
		}
	}
	if live && to.end == at {
		m.assign(to, v)
	}
	return v
}

// assign puts v in a variable or in a member of something.
func (m *vm) assign(to ref, v any) {
	if to.name {
		s := m.vars.find(to.key)
		if s == nil {
			s = m.root
		}
		m.set(s, to.key, v)
		return
	}
	switch on := to.on.(type) {
	case *object:
		m.grow(64)
		on.set(to.key, v)
	case *function:
		if m.grow(64); on.props == nil {
			on.props = map[string]any{}
		}
		on.props[to.key] = v
	case *list:
		i, err := strconv.Atoi(to.key)
		if to.key == "length" {
			on.l = on.l[:max(0, min(len(on.l), m.count(v)))]
		} else if err == nil && i >= 0 && i < len(on.l)+10000 {
			if n := i + 1 - len(on.l); n > 0 {
				m.more(n)
				on.l = append(on.l, make([]any, n)...)
			}
			on.l[i] = v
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
	f := &function{arrow: true}
	if m.is("async") && m.at+1 < len(m.toks) && m.toks[m.at+1].s != "=>" {
		m.at++
		f.async = true
	}
	switch {
	case m.is("("):
		at := m.at
		m.skip()
		if !m.is("=>") {
			m.at = from
			return nil
		}
		m.at = at
		f.params = m.parameters()
		m.want("=>")
	case m.tok().kind == word && m.at+1 < len(m.toks) && m.toks[m.at+1] == (token{sign, "=>"}):
		f.params = []pattern{{name: m.tok().s}}
		m.at += 2
	default:
		m.at = from
		return nil
	}
	f.vars, f.toks = m.vars, m.toks
	f.from, f.block = m.at, m.is("{")
	if f.block {
		m.skip()
	} else {
		m.single(false)
	}
	return f
}

func (m *vm) parameters() (l []pattern) {
	m.want("(")
	for !m.take(")") {
		l = append(l, m.pattern(true))
		if !m.take(",") && !m.is(")") {
			panic(fault{"unexpected " + strconv.Quote(m.tok().s)})
		}
	}
	return l
}

// function reads one with the word "function".
func (m *vm) function(bool) (f *function, name string) {
	async := m.take("async")
	m.want("function")
	m.take("*")
	if m.tok().kind == word {
		name = m.name()
	}
	f = m.rest()
	f.async = async
	return f, name
}

// rest reads the parameters and the body.
func (m *vm) rest() *function {
	f := &function{block: true, vars: m.vars, toks: m.toks, params: m.parameters()}
	f.from = m.at
	m.skip()
	return f
}

var binds = map[string]int{"??": 1, "||": 2, "&&": 3, "|": 4, "^": 5, "&": 6, "==": 7, "!=": 7, "===": 7, "!==": 7, "<": 8, ">": 8, "<=": 8, ">=": 8, "instanceof": 8, "in": 8, "<<": 9, ">>": 9, ">>>": 9, "+": 10, "-": 10, "*": 11, "/": 11, "%": 11, "**": 12}

func (m *vm) binary(least int, live bool) any {
	v := m.unary(live)
	for {
		t := m.tok()
		b := binds[t.s]
		if t.kind != sign && t.kind != word || b == 0 || b <= least {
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
		if w := m.binary(b, live); live {
			v = m.operate(t.s, v, w)
		}
	}
}

func (m *vm) operate(op string, v, w any) any {
	switch op {
	case "+":
		return m.add(v, w)
	case "==", "===":
		return m.same(v, w, op == "===")
	case "!=", "!==":
		return !m.same(v, w, op == "!==")
	case "instanceof":
		return m.kindOf(v, w)
	case "in":
		return slices.Contains(m.keysOf(w), m.str(v))
	case "<", ">", "<=", ">=":
		if a, ok := v.(string); ok {
			if b, ok := w.(string); ok {
				m.over(min(len(a), len(b)))
				c := strings.Compare(a, b)
				return op == "<" && c < 0 || op == ">" && c > 0 || op == "<=" && c <= 0 || op == ">=" && c >= 0
			}
		}
	}
	a, b := m.num(v), m.num(w)
	switch op {
	case "-":
		return a - b
	case "*":
		return a * b
	case "/":
		return a / b
	case "%":
		return math.Mod(a, b)
	case "**":
		return math.Pow(a, b)
	case "<":
		return a < b
	case ">":
		return a > b
	case "<=":
		return a <= b
	case ">=":
		return a >= b
	}
	x, y := whole(a), whole(b)
	switch op {
	case "&":
		x &= y
	case "|":
		x |= y
	case "^":
		x ^= y
	case "<<":
		x <<= uint32(y) & 31
	case ">>":
		x >>= uint32(y) & 31
	case ">>>":
		return float64(uint32(x) >> (uint32(y) & 31))
	}
	return float64(x)
}

// whole is what the operators on bits make of a number.
func whole(f float64) int32 {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return 0
	}
	return int32(uint32(int64(math.Mod(f, 1<<32))))
}

func (m *vm) same(a, b any, strict bool) bool {
	if a == nil || b == nil {
		return a == b
	}
	switch a.(type) {
	case *list, *object, *function, *regex, *set, *promise:
		switch b.(type) {
		case *list, *object, *function, *regex, *set, *promise:
			return a == b
		}
		if strict {
			return false
		}
		return m.str(a) == m.str(b)
	}
	_, textA := a.(string)
	_, textB := b.(string)
	if textA && textB {
		return a == b
	}
	if strict && m.typeOf(a) != m.typeOf(b) {
		return false
	}
	if n, ok := a.(float64); ok {
		return n == m.num(b)
	}
	if n, ok := b.(float64); ok {
		return n == m.num(a)
	}
	return m.str(a) == m.str(b)
}

func (m *vm) add(a, b any) any {
	plain := func(v any) bool {
		switch v.(type) {
		case nil, bool, float64:
			return true
		}
		return false
	}
	if plain(a) && plain(b) {
		return m.num(a) + m.num(b)
	}
	t := m.build()
	_, _ = t.WriteString(m.str(a))
	_, _ = t.WriteString(m.str(b))
	return m.text(t.String())
}

func (m *vm) unary(live bool) any {
	defer m.enter()()
	switch {
	case m.take("!"):
		return !truth(m.unary(live))
	case m.take("-"):
		return -m.num(m.unary(live))
	case m.take("+"):
		return m.num(m.unary(live))
	case m.take("~"):
		return float64(^whole(m.num(m.unary(live))))
	case m.take("await"):
		v := m.unary(live)
		if live {
			return m.await(v)
		}
		return nil
	case m.take("void"):
		m.unary(live)
		return nil
	case m.take("delete"):
		if m.unary(live); live && m.last.end == m.at {
			if o, ok := m.last.on.(*object); ok {
				m.over(16 * len(o.keys))
				delete(o.m, m.last.key)
				o.keys = slices.DeleteFunc(o.keys, func(k string) bool { return k == m.last.key })
			}
		}
		return true
	case m.is("++") || m.is("--"):
		by := map[string]float64{"++": 1, "--": -1}[m.tok().s]
		m.at++
		v := m.unary(live)
		if to := m.last; live && to.end == m.at {
			v = m.num(v) + by
			m.assign(to, v)
		}
		return v
	case m.take("typeof"):
		if t := m.tok(); live && t.kind == word && (m.at+1 >= len(m.toks) || !slices.Contains([]string{".", "?.", "[", "(", "=>"}, m.toks[m.at+1].s)) && !slices.Contains([]string{"function", "async", "new", "await", "typeof"}, t.s) {
			if _, ok := m.known(t.s); !ok {
				m.at++
				return "undefined"
			}
		}
		return m.typeOf(m.unary(live))
	case m.take("new"):
		return m.make(live)
	}
	return m.postfix(m.primary(live), live)
}

func (m *vm) typeOf(v any) string {
	switch v.(type) {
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
}

// make is what comes after new: a name with members, and maybe arguments.
func (m *vm) make(live bool) any {
	v := m.primary(live)
	for m.take(".") {
		v = m.read(v, m.name(), live)
	}
	var args []any
	if m.take("(") {
		args = m.args(")", live)
	}
	if !live {
		return m.postfix(nil, false)
	}
	f, ok := v.(*function)
	if !ok {
		panic(thrown{m.newError([]any{"not a constructor"})})
	}
	made := &object{}
	if w := m.callOn(made, f, args); f.native != nil {
		v = w
	} else if v = made; w != nil && m.typeOf(w) == "object" {
		v = w
	}
	return m.postfix(v, live)
}

func (m *vm) primary(live bool) any {
	t := m.tok()
	switch t.kind {
	case text:
		m.at++
		return t.s
	case number:
		m.at++
		s := strings.TrimSuffix(strings.ReplaceAll(t.s, "_", ""), "n")
		if n, err := strconv.ParseInt(s, 0, 64); err == nil {
			return float64(n)
		}
		f, _ := strconv.ParseFloat(s, 64)
		return f
	case expression:
		m.at++
		flags, pat, _ := strings.Cut(t.s, "/")
		if !live {
			return nil
		}
		return m.regex(pat, flags)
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
			return &list{l: m.args("]", live)}
		case "{":
			return m.object(live)
		}
	case word:
		if m.is("function") || m.is("async") && m.at+1 < len(m.toks) && m.toks[m.at+1].s == "function" {
			f, name := m.function(live)
			if name != "" { // it knows itself by that name
				f.vars = &scope{m: map[string]any{name: f}, up: m.vars}
			}
			return f
		}
		m.at++
		if !live {
			return nil
		}
		v := m.lookup(t.s)
		m.last = ref{key: t.s, name: true, end: m.at}
		return v
	}
	panic(fault{"unexpected " + strconv.Quote(t.s)})
}

func (m *vm) args(stop string, live bool) (l []any) {
	for !m.take(stop) {
		if m.take("...") {
			if v := m.single(live); live {
				a := m.items(v)
				m.more(len(a))
				l = append(l, a...)
			}
		} else if stop == "]" && m.is(",") { // a hole
			l = append(l, nil)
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
			if from, ok := m.single(live).(*object); ok && live {
				m.more(4 * len(from.keys))
				for _, k := range from.keys {
					o.set(k, from.m[k])
				}
			}
		} else {
			var k string
			next := token{}
			if m.at+1 < len(m.toks) {
				next = m.toks[m.at+1]
			}
			is := ""
			if (m.is("get") || m.is("async") || m.is("set")) && (next.kind == word || next.kind == text) {
				is = m.name()
			}
			if m.take("[") {
				k = m.str(m.single(live))
				m.want("]")
			} else if m.tok().kind == number {
				k = m.tok().s
				m.at++
			} else {
				k = m.name()
			}
			if m.is("(") {
				f := m.rest()
				f.async = is == "async"
				var v any = f
				if is == "get" && live {
					v = m.call(f, nil)
				}
				if live && is != "set" {
					m.grow(64)
					o.set(k, v)
				}
			} else if m.take(":") {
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
	b := m.build()
	for {
		m.step()
		m.over(len(s))
		i := strings.Index(s, "${")
		if i < 0 || !live {
			b.WriteString(unescape(s))
			return m.text(b.String())
		}
		b.WriteString(unescape(s[:i]))
		j := pastValue(s, i+2, 0)
		toks, at := m.toks, m.at
		m.toks, m.at = m.lex(s[i+2:j-1]), 0
		b.WriteString(m.str(m.expr(true)))
		m.toks, m.at = toks, at
		s = s[j:]
	}
}

// postfix reads members and calls.
func (m *vm) postfix(v any, live bool) any {
	var on any // what v is a member of
	for {
		m.step()
		member := func(k string) {
			if live {
				on, v = v, m.member(v, k)
				m.last = ref{on: on, key: k, end: m.at}
			}
		}
		switch {
		case m.take("?."):
			if live && v == nil { // and the rest is not looked at
				live = false
			}
			if !m.is("(") && !m.is("[") {
				member(m.name())
			}
		case m.take("."):
			member(m.name())
		case m.take("["):
			k := m.expr(live)
			m.want("]")
			if live {
				member(m.str(k))
			}
		case m.take("("):
			args := m.args(")", live)
			if live {
				v, on = m.callOn(on, v, args), nil
			}
			m.last.end = -1
		case m.tok().kind == template && live:
			if _, ok := v.(*function); !ok {
				return v
			}
			v, on = m.callOn(on, v, []any{m.primary(live)}), nil // execSync`id`
		case m.is("++") || m.is("--"):
			if m.last.end != m.at {
				m.at++
				return v
			}
			by := map[string]float64{"++": 1, "--": -1}[m.tok().s]
			m.at++
			if live {
				v = m.num(v)
				m.assign(m.last, m.num(v)+by)
			}
			return v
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

func (m *vm) call(v any, args []any) any { return m.callOn(nil, v, args) }

func (m *vm) callOn(this, v any, args []any) any {
	defer m.enter()()
	f, ok := v.(*function)
	if !ok {
		panic(thrown{m.newError([]any{"not a function"})})
	}
	if f.native != nil {
		return f.native(args)
	}
	at, vars, toks, last := m.at, m.vars, m.toks, m.last
	defer func() { m.at, m.vars, m.toks, m.last = at, vars, toks, last }()
	m.grow(64)
	m.toks, m.vars = f.toks, &scope{m: map[string]any{}, up: f.vars}
	if !f.arrow {
		m.vars.m["arguments"] = &list{l: args}
		if this != nil {
			m.vars.m["this"] = this
		}
	}
	for i, p := range f.params {
		if p.rest {
			rest := args[min(i, len(args)):]
			m.more(len(rest))
			m.bind(p, &list{l: slices.Clone(rest)}, m.vars)
			break
		}
		m.bind(p, arg(args, i), m.vars)
	}
	m.at = f.from
	if f.async {
		return m.promised(func() any { return m.body(f) })
	}
	return m.body(f)
}

// body runs a function's statements up to its return.
func (m *vm) body(f *function) (v any) {
	if !f.block && !f.whole {
		return m.single(true)
	}
	defer func() {
		switch x := recover().(type) {
		case nil:
		case result:
			v = x.v
		default:
			panic(x)
		}
	}()
	if !f.whole {
		m.statement(true)
		return nil
	}
	for m.tok().kind != end {
		m.statement(true)
	}
	return nil
}

func arg(l []any, i int) any {
	if i >= 0 && i < len(l) {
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

// source runs text the script made. Its value is that of its last expression, or what it returns.
func (m *vm) source(src string) (v any) {
	toks, at := m.toks, m.at
	m.toks, m.at = m.lex(src), 0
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
		if t := m.tok(); t.kind == word && slices.Contains([]string{"var", "let", "const", "return", "throw", "if", "try", "function", "for", "while", "do", "switch"}, t.s) || m.is("{") || m.is(";") {
			m.statement(true)
			continue
		}
		m.at = from
		v = m.expr(true)
		m.take(";")
	}
	return v
}

func quote(s string) string {
	if s != "" && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_./:=,@%+") == "" {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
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

// json lays v out, with unit for each level if there is one.
func (m *vm) json(b *budget.Text, v any, depth int, unit string) {
	m.step()
	if depth > 16 {
		_, _ = b.WriteString("null")
		return
	}
	line := func(depth int) {
		if unit != "" {
			_ = b.WriteByte('\n')
			b.Repeat(unit, depth)
		}
	}
	switch v := v.(type) {
	case nil, *function, *promise:
		_, _ = b.WriteString("null")
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) {
			_, _ = b.WriteString("null")
			return
		}
		_, _ = b.WriteString(m.str(v))
	case bool:
		_, _ = b.WriteString(m.str(v))
	case string:
		m.quoted(b, v)
	case buffer:
		m.json(b, fields("type", "Buffer", "data", &list{l: m.items(v)}), depth, unit)
	case *list:
		_ = b.WriteByte('[')
		for i, w := range v.l {
			if i > 0 {
				_ = b.WriteByte(',')
			}
			line(depth + 1)
			m.json(b, w, depth+1, unit)
		}
		if len(v.l) > 0 {
			line(depth)
		}
		_ = b.WriteByte(']')
	case *object:
		if f, ok := v.m["toJSON"].(*function); ok {
			m.json(b, m.call(f, nil), depth+1, unit)
			return
		}
		_, sound := v.m["stack"]
		_ = b.WriteByte('{')
		n := 0
		for _, k := range v.keys {
			if _, ok := v.m[k].(*function); ok || sound && (k == "stack" || k == "message" || k == "name") { // an error shows only what was added
				continue
			}
			if n++; n > 1 {
				_ = b.WriteByte(',')
			}
			line(depth + 1)
			m.quoted(b, k)
			_ = b.WriteByte(':')
			if unit != "" {
				_ = b.WriteByte(' ')
			}
			m.json(b, v.m[k], depth+1, unit)
		}
		if n > 0 {
			line(depth)
		}
		_ = b.WriteByte('}')
	default:
		_, _ = b.WriteString("{}")
	}
}

func (m *vm) quoted(b *budget.Text, s string) {
	m.over(len(s))
	_ = b.WriteByte('"')
	from := 0
	for i := range len(s) {
		c := s[i]
		if c >= ' ' && c != '"' && c != '\\' {
			continue
		}
		_, _ = b.WriteString(s[from:i])
		from = i + 1
		if e, ok := map[byte]string{'"': `\"`, '\\': `\\`, '\n': `\n`, '\r': `\r`, '\t': `\t`, '\b': `\b`, '\f': `\f`}[c]; ok {
			_, _ = b.WriteString(e)
		} else {
			_, _ = b.WriteString(`\u00` + hex.EncodeToString([]byte{c}))
		}
	}
	_, _ = b.WriteString(s[from:])
	_ = b.WriteByte('"')
}

// str is what String gives.
func (m *vm) str(v any) string {
	switch v := v.(type) {
	case nil:
		return "undefined"
	case bool:
		return strconv.FormatBool(v)
	case float64:
		switch {
		case v == 0: // of either sign
			return "0"
		case math.IsInf(v, 0):
			return map[bool]string{true: "Infinity", false: "-Infinity"}[v > 0]
		case math.Abs(v) < 1e21 && (v == math.Trunc(v) || math.Abs(v) > 1e-6):
			return strconv.FormatFloat(v, 'f', -1, 64)
		}
		return strconv.FormatFloat(v, 'g', -1, 64)
	case string:
		return v
	case buffer:
		return string(v)
	case *list:
		return m.join(v, ",")
	case *object:
		if msg, ok := v.m["message"]; ok && m.inside < maxInside {
			m.inside++
			defer func() { m.inside-- }()
			name := "Error"
			if n, ok := v.m["name"].(string); ok {
				name = n
			}
			return m.text(name + ": " + m.str(msg))
		}
		if v.m["stack"] == nil && m.inside < maxInside {
			if f, ok := v.m["toString"].(*function); ok {
				m.inside++
				defer func() { m.inside-- }()
				return m.text(m.str(m.call(f, nil)))
			}
		}
	case *function:
		return "function"
	case *regex:
		return m.text("/" + v.source + "/" + v.flags)
	case *promise:
		return "[object Promise]"
	}
	return "[object Object]"
}

// maxInside is how deep lists and errors may hold each other before one of them is taken to hold itself.
const maxInside = 24

// join is what a list is as text: empty where it is inside itself.
func (m *vm) join(v *list, sep string) string {
	if m.inside >= maxInside {
		return ""
	}
	m.inside++
	defer func() { m.inside-- }()
	b := m.build()
	for i, w := range v.l {
		m.over(16)
		if i > 0 {
			_, _ = b.WriteString(sep)
		}
		if w != nil {
			_, _ = b.WriteString(m.str(w))
		}
	}
	return m.text(b.String())
}

func (m *vm) num(v any) float64 {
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
	s := strings.TrimSpace(m.str(v))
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
