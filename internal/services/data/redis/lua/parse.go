// Package lua runs the Lua 5.1 scripts that Redis takes, within a budget of steps and of bytes. It has no way to reach
// anything but the functions it is given.
package lua

import (
	"fmt"
	"math"
	"strconv"
	"strings"
)

// An expression or a statement. line is where it starts.
type (
	constant struct{ v any }
	varargs  struct{}
	name     struct{ s string }
	index    struct {
		of, key expr
		line    int
	}
	call struct {
		f      expr
		method string
		args   []expr
		line   int
	}
	function struct {
		params []string
		rest   bool
		body   []stmt
	}
	binary struct {
		op   string
		a, b expr
		line int
	}
	unary struct {
		op   string
		a    expr
		line int
	}
	paren struct{ e expr } // cuts several values to one
	table struct{ keys, vals []expr }

	local struct {
		names, _ []string
		vals     []expr
	}
	assign struct {
		to, vals []expr
		line     int
	}
	do    struct{ body []stmt }
	while struct {
		cond expr
		body []stmt
		line int
	}
	repeat struct {
		body []stmt
		cond expr
		line int
	}
	branch struct {
		conds  []expr
		bodies [][]stmt // one more than conds if there is an else
	}
	count struct {
		v              string
		from, to, step expr
		body           []stmt
		line           int
	}
	each struct {
		names []string
		in    []expr
		body  []stmt
		line  int
	}
	ret      struct{ vals []expr }
	stop     struct{}
	localFun struct {
		name string
		f    *function
	}
	expr any
	stmt any
)

// Error is what a script failed with: a string, mostly, or whatever error() was given.
type Error struct{ Value any }

func (e *Error) Error() string { return text(e.Value) }

func fail(format string, a ...any) *Error { return &Error{fmt.Sprintf(format, a...)} }

type token struct {
	kind byte // 'n' name, 'k' keyword or symbol, 's' string, 'd' number, 0 end
	s    string
	n    float64
	line int
}

type parser struct {
	src   string
	pos   int
	start int // of the token
	line  int
	tok   token
	depth int
	read  int // tokens
}

const keywords = " and break do else elseif end false for function if in local nil not or repeat return then true until while "

func (p *parser) near() string {
	if p.tok.kind == 0 {
		return "'<eof>'"
	}
	return "'" + p.src[p.start:p.pos] + "'"
}

func (p *parser) bad(msg string) {
	panic(fail("user_script:%d: %s near %s", p.tok.line, msg, p.near()))
}

// maxTokens is the length of a script. The real one has a limit for each function, which is of the same order.
const maxTokens = 1 << 18

// next reads a token.
func (p *parser) next() {
	if p.read++; p.read > maxTokens {
		p.bad("constant table overflow")
	}
	s := p.src
	for {
		for p.pos < len(s) && strings.IndexByte(" \t\r\n", s[p.pos]) >= 0 {
			if s[p.pos] == '\n' {
				p.line++
			}
			p.pos++
		}
		if !strings.HasPrefix(s[p.pos:], "--") {
			break
		}
		p.pos += 2
		if _, ok := p.long(); ok {
			continue
		}
		if i := strings.IndexByte(s[p.pos:], '\n'); i >= 0 {
			p.pos += i
		} else {
			p.pos = len(s)
		}
	}
	p.tok = token{line: p.line}
	if p.pos >= len(s) {
		return
	}
	start := p.pos
	p.start = start
	c := s[p.pos]
	letter := func(c byte) bool { return c == '_' || c|0x20 >= 'a' && c|0x20 <= 'z' }
	digit := func(c byte) bool { return c >= '0' && c <= '9' }
	switch {
	case letter(c):
		for p.pos < len(s) && (letter(s[p.pos]) || digit(s[p.pos])) {
			p.pos++
		}
		p.tok.kind, p.tok.s = 'n', s[start:p.pos]
		if strings.Contains(keywords, " "+p.tok.s+" ") {
			p.tok.kind = 'k'
		}
	case digit(c) || c == '.' && p.pos+1 < len(s) && digit(s[p.pos+1]):
		for p.pos < len(s) && (letter(s[p.pos]) || digit(s[p.pos]) || s[p.pos] == '.' || (s[p.pos] == '-' || s[p.pos] == '+') && s[p.pos-1]|0x20 == 'e' && !strings.HasPrefix(s[start:], "0x")) {
			p.pos++
		}
		n, ok := toNumber(s[start:p.pos])
		p.tok.kind, p.tok.s, p.tok.n = 'd', s[start:p.pos], n
		if !ok {
			p.bad("malformed number")
		}
	case c == '"' || c == '\'':
		p.quoted(c)
	default:
		if t, ok := p.long(); ok {
			p.tok.kind, p.tok.s = 's', t
			return
		}
		for _, op := range []string{"...", "..", "==", "~=", "<=", ">="} {
			if strings.HasPrefix(s[p.pos:], op) {
				p.pos += len(op)
				p.tok.kind, p.tok.s = 'k', op
				return
			}
		}
		p.pos++
		p.tok.kind, p.tok.s = 'k', s[start:p.pos]
		if strings.IndexByte("+-*/%^#<>=(){}[];:,.", c) < 0 {
			p.bad("unexpected symbol")
		}
	}
}

// long reads [[text]] or [==[text]==].
func (p *parser) long() (string, bool) {
	s := p.src[p.pos:]
	if s == "" || s[0] != '[' {
		return "", false
	}
	n := 1
	for n < len(s) && s[n] == '=' {
		n++
	}
	if n >= len(s) || s[n] != '[' {
		return "", false
	}
	end := "]" + s[1:n] + "]"
	i := strings.Index(s[n+1:], end)
	if i < 0 {
		p.tok = token{line: p.line}
		p.bad("unfinished long string")
	}
	t := s[n+1 : n+1+i]
	p.pos += n + 1 + i + len(end)
	p.line += strings.Count(t, "\n")
	return strings.TrimPrefix(t, "\n"), true
}

func (p *parser) quoted(q byte) {
	s := p.src
	var b strings.Builder
	start := p.pos
	for p.pos++; ; p.pos++ {
		if p.pos >= len(s) || s[p.pos] == '\n' {
			if p.tok.kind, p.tok.s = 's', s[start:min(p.pos, len(s))]; p.pos >= len(s) {
				p.tok.kind = 0
			}
			p.bad("unfinished string")
		}
		c := s[p.pos]
		if c == q {
			break
		}
		if c != '\\' || p.pos+1 >= len(s) {
			b.WriteByte(c)
			continue
		}
		p.pos++
		switch c = s[p.pos]; {
		case c >= '0' && c <= '9':
			n, i := 0, 0
			for ; i < 3 && p.pos+i < len(s) && s[p.pos+i] >= '0' && s[p.pos+i] <= '9'; i++ {
				n = n*10 + int(s[p.pos+i]-'0')
			}
			p.pos += i - 1
			b.WriteByte(byte(n))
		case strings.IndexByte("abfnrtv", c) >= 0:
			b.WriteByte("\a\b\f\n\r\t\v"[strings.IndexByte("abfnrtv", c)])
		default:
			if c == '\n' {
				p.line++
			}
			b.WriteByte(c)
		}
	}
	p.pos++
	p.tok.kind, p.tok.s = 's', b.String()
}

func toNumber(s string) (float64, bool) {
	if len(s) > 4096 { // which would take long, each time that it is used as one
		return 0, false
	}
	s = strings.TrimSpace(s)
	low := strings.ToLower(s)
	if h, ok := strings.CutPrefix(strings.TrimPrefix(low, "-"), "0x"); ok {
		n, err := strconv.ParseUint(h, 16, 64)
		if low[0] == '-' {
			return -float64(n), err == nil
		}
		return float64(n), err == nil
	}
	if strings.ContainsAny(low, "_px") {
		return 0, false
	}
	n, err := strconv.ParseFloat(s, 64)
	return n, err == nil || math.IsInf(n, 0) && s != "" && low[0] != 'i' && err != nil && strings.Contains(err.Error(), "range")
}

func (p *parser) is(s string) bool { return p.tok.kind == 'k' && p.tok.s == s }

func (p *parser) take(s string) bool {
	if p.is(s) {
		p.next()
		return true
	}
	return false
}

func (p *parser) want(s string) {
	if !p.take(s) {
		p.bad("'" + s + "' expected")
	}
}

// closing is want for what ends something that began on a line.
func (p *parser) closing(s, opened string, line int) {
	if !p.is(s) && line != p.tok.line {
		p.bad("'" + s + "' expected (to close '" + opened + "' at line " + strconv.Itoa(line) + ")")
	}
	p.want(s)
}

func (p *parser) ident() string {
	if p.tok.kind != 'n' {
		p.bad("<name> expected")
	}
	s := p.tok.s
	p.next()
	return s
}

const maxNest = 100

func (p *parser) nest() func() {
	if p.depth++; p.depth > maxNest {
		p.bad("chunk has too many syntax levels")
	}
	return func() { p.depth-- }
}

func (p *parser) block() (out []stmt) {
	defer p.nest()()
	for {
		switch {
		case p.tok.kind == 0, p.is("end"), p.is("else"), p.is("elseif"), p.is("until"):
			return out
		case p.take("return"):
			r := ret{}
			if p.tok.kind != 0 && !p.is("end") && !p.is("else") && !p.is("elseif") && !p.is("until") && !p.is(";") {
				r.vals = p.exprs()
			}
			p.take(";")
			return append(out, r)
		case p.take("break"):
			p.take(";")
			return append(out, stop{})
		}
		out = append(out, p.statement())
		p.take(";")
	}
}

func (p *parser) statement() stmt {
	line := p.tok.line
	switch {
	case p.take("do"):
		b := p.block()
		p.closing("end", "do", line)
		return do{b}
	case p.take("while"):
		c := p.expr(0)
		p.want("do")
		b := p.block()
		p.closing("end", "while", line)
		return while{c, b, line}
	case p.take("repeat"):
		b := p.block()
		p.closing("until", "repeat", line)
		return repeat{b, p.expr(0), line}
	case p.take("if"):
		var b branch
		for {
			b.conds = append(b.conds, p.expr(0))
			p.want("then")
			b.bodies = append(b.bodies, p.block())
			if !p.take("elseif") {
				break
			}
		}
		if p.take("else") {
			b.bodies = append(b.bodies, p.block())
		}
		p.closing("end", "if", line)
		return b
	case p.take("for"):
		n := []string{p.ident()}
		if p.take("=") {
			c := count{v: n[0], line: line, step: constant{1.0}}
			c.from = p.expr(0)
			p.want(",")
			c.to = p.expr(0)
			if p.take(",") {
				c.step = p.expr(0)
			}
			p.want("do")
			c.body = p.block()
			p.closing("end", "for", line)
			return c
		}
		for p.take(",") {
			n = append(n, p.ident())
		}
		if !p.is("in") {
			p.bad("'=' or 'in' expected")
		}
		p.next()
		e := each{names: n, in: p.exprs(), line: line}
		p.want("do")
		e.body = p.block()
		p.closing("end", "for", line)
		return e
	case p.take("function"):
		var to expr = name{p.ident()}
		self := false
		for p.is(".") || p.is(":") {
			self = p.is(":")
			p.next()
			if to = (index{to, constant{p.ident()}, line}); self {
				break
			}
		}
		f := p.function()
		if self {
			f.params = append([]string{"self"}, f.params...)
		}
		return assign{[]expr{to}, []expr{f}, line}
	case p.take("local"):
		if p.take("function") {
			n := p.ident()
			return localFun{n, p.function()}
		}
		l := local{names: []string{p.ident()}}
		for p.take(",") {
			l.names = append(l.names, p.ident())
		}
		if p.take("=") {
			l.vals = p.exprs()
		}
		return l
	}
	e := p.suffixed()
	if c, ok := e.(call); ok && !p.is("=") && !p.is(",") {
		return c
	}
	to := []expr{e}
	for p.take(",") {
		to = append(to, p.suffixed())
	}
	p.want("=")
	for _, e := range to {
		switch e.(type) {
		case name, index:
		default:
			p.bad("syntax error")
		}
	}
	return assign{to, p.exprs(), line}
}

func (p *parser) exprs() []expr {
	l := []expr{p.expr(0)}
	for p.take(",") {
		l = append(l, p.expr(0))
	}
	return l
}

func (p *parser) function() *function {
	f, line := &function{}, p.tok.line
	p.want("(")
	for !p.is(")") {
		if p.take("...") {
			f.rest = true
			break
		}
		f.params = append(f.params, p.ident())
		if !p.take(",") {
			break
		}
	}
	p.closing(")", "(", line)
	f.body = p.block()
	p.closing("end", "function", line)
	return f
}

// The binding of an operator to its left and right.
var binding = map[string][2]int{"or": {1, 1}, "and": {2, 2}, "<": {3, 3}, ">": {3, 3}, "<=": {3, 3}, ">=": {3, 3}, "~=": {3, 3}, "==": {3, 3}, "..": {5, 4}, "+": {6, 6}, "-": {6, 6}, "*": {7, 7}, "/": {7, 7}, "%": {7, 7}, "^": {10, 9}}

const unaryBinding = 8

func (p *parser) expr(limit int) expr {
	defer p.nest()()
	var e expr
	line := p.tok.line
	if op := p.tok.s; p.tok.kind == 'k' && (op == "not" || op == "-" || op == "#") {
		p.next()
		e = unary{op, p.expr(unaryBinding), line}
	} else {
		e = p.simple()
	}
	for p.tok.kind == 'k' {
		op := p.tok.s
		b, ok := binding[op]
		if !ok || b[0] <= limit {
			break
		}
		line := p.tok.line
		p.next()
		e = binary{op, e, p.expr(b[1]), line}
	}
	return e
}

func (p *parser) simple() expr {
	t := p.tok
	switch {
	case t.kind == 's':
		p.next()
		return constant{t.s}
	case t.kind == 'd':
		p.next()
		return constant{t.n}
	case p.take("nil"):
		return constant{nil}
	case p.take("true"):
		return constant{true}
	case p.take("false"):
		return constant{false}
	case p.take("..."):
		return varargs{}
	case p.is("{"):
		return p.table()
	case p.take("function"):
		return p.function()
	}
	return p.suffixed()
}

func (p *parser) table() expr {
	var t table
	line := p.tok.line
	p.want("{")
	for !p.is("}") {
		var k expr
		switch {
		case p.take("["):
			k = p.expr(0)
			p.want("]")
			p.want("=")
		case p.tok.kind == 'n':
			was := *p
			n := p.ident()
			if p.take("=") {
				k = constant{n}
			} else {
				*p = was
			}
		}
		t.keys, t.vals = append(t.keys, k), append(t.vals, p.expr(0))
		if !p.take(",") && !p.take(";") {
			break
		}
	}
	p.closing("}", "{", line)
	return t
}

func (p *parser) suffixed() expr {
	var e expr
	line := p.tok.line
	switch {
	case p.take("("):
		e = paren{p.expr(0)}
		p.closing(")", "(", line)
	case p.tok.kind == 'n':
		e = name{p.ident()}
	default:
		p.bad("unexpected symbol")
	}
	for {
		line = p.tok.line
		switch {
		case p.take("."):
			e = index{e, constant{p.ident()}, line}
		case p.take("["):
			e = index{e, p.expr(0), line}
			p.want("]")
		case p.take(":"):
			m := p.ident()
			e = call{e, m, p.args(), line}
		case p.is("("), p.is("{"), p.tok.kind == 's':
			e = call{e, "", p.args(), line}
		default:
			return e
		}
	}
}

func (p *parser) args() []expr {
	line := p.tok.line
	switch {
	case p.tok.kind == 's':
		s := p.tok.s
		p.next()
		return []expr{constant{s}}
	case p.is("{"):
		return []expr{p.table()}
	}
	p.want("(")
	if p.take(")") {
		return nil
	}
	l := p.exprs()
	p.closing(")", "(", line)
	return l
}

// Compile parses a script. The error is in Redis's words.
func Compile(src string) (s *Script, err error) {
	defer func() {
		if r := recover(); r != nil {
			e, ok := r.(*Error)
			if !ok {
				panic(r)
			}
			err = e
		}
	}()
	p := &parser{src: src, line: 1}
	p.next()
	b := p.block()
	if p.tok.kind != 0 {
		p.bad("'<eof>' expected")
	}
	return &Script{&function{body: b, rest: true}}, nil
}

// Script is one that has been parsed.
type Script struct{ f *function }
