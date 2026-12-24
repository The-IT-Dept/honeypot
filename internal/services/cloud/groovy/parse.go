// Package groovy runs the part of Groovy that people type into script consoles: sums, strings, lists, closures, files and
// processes. All of it happens in Go values, and whatever touches a machine goes through Host, which is a pretend one.
package groovy

import (
	"math/big"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

type tokenKind byte

const (
	tEnd tokenKind = iota
	tLine
	tName
	tNumber
	tText // parts holds it
	tOp
)

type token struct {
	kind  tokenKind
	s     string
	v     any
	parts []part
	line  int
	pos   int  // in the source
	space bool // before it
	tight bool // nothing after it
}

// part is a piece of a string: text, or an expression whose value stands there.
type part struct {
	text string
	expr string
	is   bool // expr
}

// syntaxError is where the compiler stopped: at the pos-th byte of the source.
type syntaxError struct {
	pos int
	msg string
}

// giveUp ends a run at something that this package does not know. The rest is for the caller to guess.
type giveUp struct{ why string }

const (
	maxSource = 128 << 10
	maxDeep   = 120
)

var operators = strings.Fields("<=> === !== ==~ **= <<= >>= ... ..< ?. *. .& :: ++ -- += -= *= /= %= == != <= >= && || ?: << >> ** =~ -> .. + - * / % = < > ! ~ ? : . , ; ( ) [ ] { } & | ^ @")

func lex(src string, line int) (out []token) {
	var open []byte
	i := 0
	bad := func(msg string) { panic(syntaxError{i, msg}) }
	value := func() bool { // whether what comes before ends an operand, so that a slash divides
		if len(out) == 0 {
			return false
		}
		switch t := out[len(out)-1]; t.kind {
		case tNumber, tText:
			return true
		case tName:
			return !strings.Contains(" return println print in case ", " "+t.s+" ")
		case tOp:
			return t.s == ")" || t.s == "]" || t.s == "}"
		}
		return false
	}
	for i < len(src) {
		c := src[i]
		space := i == 0 || strings.IndexByte(" \t\n(", src[i-1]) >= 0
		add := func(t token, n int) {
			t.line, t.pos, t.space = line, i, space
			i += n
			t.tight = i < len(src) && strings.IndexByte(" \t\r\n", src[i]) < 0
			out = append(out, t)
		}
		switch {
		case c == '\n':
			if n := len(open); n == 0 || open[n-1] == '{' {
				add(token{kind: tLine, s: "\n"}, 1)
			} else {
				i++
			}
			line++
		case c == ' ' || c == '\t' || c == '\r' || c == '\f':
			i++
		case c == '\\' && i+1 < len(src) && src[i+1] == '\n':
			i += 2
			line++
		case strings.HasPrefix(src[i:], "//") || c == '#' && i == 0:
			if n := strings.IndexByte(src[i:], '\n'); n >= 0 {
				i += n
			} else {
				i = len(src)
			}
		case strings.HasPrefix(src[i:], "/*"):
			n := strings.Index(src[i+2:], "*/")
			if n < 0 {
				bad("unexpected char: 0xFFFF")
			}
			line += strings.Count(src[i:i+n+4], "\n")
			i += n + 4
		case c == '"' || c == '\'' || c == '/' && !value():
			parts, n := text(src[i:])
			if n < 0 {
				if i += strings.IndexByte(src[i:]+"\n", '\n'); i < len(src) {
					bad("expecting anything but ''\\n''; got it anyway")
				}
				bad("unexpected char: 0xFFFF")
			}
			was := line
			line += strings.Count(src[i:i+n], "\n")
			add(token{kind: tText, parts: parts, s: src[i : i+n]}, n)
			out[len(out)-1].line = was
		case c >= '0' && c <= '9':
			v, n := number(src[i:])
			add(token{kind: tNumber, v: v, s: src[i : i+n]}, n)
		default:
			if r, _ := utf8.DecodeRuneInString(src[i:]); r == '_' || r == '$' || unicode.IsLetter(r) {
				n := 0
				for n < len(src)-i {
					r, w := utf8.DecodeRuneInString(src[i+n:])
					if r != '_' && r != '$' && !unicode.IsLetter(r) && !unicode.IsDigit(r) {
						break
					}
					n += w
				}
				add(token{kind: tName, s: src[i : i+n]}, n)
				continue
			}
			op := ""
			for _, o := range operators {
				if strings.HasPrefix(src[i:], o) {
					op = o
					break
				}
			}
			switch op {
			case "":
				r, _ := utf8.DecodeRuneInString(src[i:])
				bad("unexpected char: '" + string(r) + "'")
			case "(", "[", "{":
				if open = append(open, op[0]); len(open) > maxDeep {
					bad("unexpected token: " + op)
				}
			case ")", "]", "}":
				if len(open) > 0 {
					open = open[:len(open)-1]
				}
			}
			add(token{kind: tOp, s: op}, len(op))
		}
	}
	return append(out, token{kind: tEnd, line: line, pos: len(src)})
}

// text reads a string literal: its parts, and how long it is in the source, or -1 if it does not end.
func text(s string) (parts []part, n int) {
	q := s[:1]
	if strings.HasPrefix(s, strings.Repeat(q, 3)) && q != "/" {
		q = s[:3]
	}
	var b strings.Builder
	i := len(q)
	for i < len(s) {
		switch c := s[i]; {
		case strings.HasPrefix(s[i:], q):
			return append(parts, part{text: b.String()}), i + len(q)
		case c == '\n' && len(q) == 1 && q != "/":
			return nil, -1
		case c == '\\' && i+1 < len(s) && q == "/":
			if s[i+1] != '/' {
				b.WriteByte('\\')
			}
			b.WriteByte(s[i+1])
			i += 2
		case c == '\\' && i+1 < len(s):
			i += 2
			switch e := s[i-1]; e {
			case 'n', 'r', 't', 'b', 'f':
				b.WriteByte("\n\r\t\b\f"[strings.IndexByte("nrtbf", e)])
			case '\n':
			case 'u':
				if i+4 <= len(s) {
					if v, err := strconv.ParseUint(s[i:i+4], 16, 16); err == nil {
						b.WriteRune(rune(v))
						i += 4
					}
				}
			case '0', '1', '2', '3', '4', '5', '6', '7':
				j := i
				for j < len(s) && j < i+2 && s[j] >= '0' && s[j] <= '7' {
					j++
				}
				v, _ := strconv.ParseUint(s[i-1:j], 8, 16)
				b.WriteRune(rune(v))
				i = j
			default:
				b.WriteByte(e)
			}
		case c == '$' && q[0] != '\'' && i+1 < len(s) && s[i+1] == '{':
			deep, j := 0, i+1
			for ; j < len(s); j++ {
				if s[j] == '{' {
					deep++
				} else if s[j] == '}' {
					if deep--; deep == 0 {
						break
					}
				} else if s[j] == '"' || s[j] == '\'' {
					_, k := text(s[j:])
					if k < 0 {
						return nil, -1
					}
					j += k - 1
				}
			}
			if j >= len(s) {
				return nil, -1
			}
			parts = append(parts, part{text: b.String()}, part{expr: s[i+2 : j], is: true})
			b.Reset()
			i = j + 1
		case c == '$' && q[0] != '\'' && i+1 < len(s) && (s[i+1] == '_' || unicode.IsLetter(rune(s[i+1]))):
			j := i + 1
			word := func() {
				for j < len(s) && (s[j] == '_' || s[j] < 0x80 && (unicode.IsLetter(rune(s[j])) || unicode.IsDigit(rune(s[j])))) {
					j++
				}
			}
			word()
			for j+1 < len(s) && s[j] == '.' && s[j+1] < 0x80 && unicode.IsLetter(rune(s[j+1])) {
				j++
				word()
			}
			parts = append(parts, part{text: b.String()}, part{expr: s[i+1 : j], is: true})
			b.Reset()
			i = j
		default:
			b.WriteByte(c)
			i++
		}
	}
	return nil, -1
}

func number(s string) (v any, n int) {
	digits := func(set string) {
		for n < len(s) && strings.IndexByte(set, s[n]) >= 0 {
			n++
		}
	}
	base, from := 10, 0
	if len(s) > 1 && s[0] == '0' && strings.IndexByte("xXbB", s[1]) >= 0 {
		base, from, n = map[byte]int{'x': 16, 'b': 2}[s[1]|0x20], 2, 2
		digits("0123456789abcdefABCDEF_")
	} else {
		digits("0123456789_")
		whole := true
		if n+1 < len(s) && s[n] == '.' && s[n+1] >= '0' && s[n+1] <= '9' {
			whole = false
			n++
			digits("0123456789_")
		}
		if n+1 < len(s) && s[n]|0x20 == 'e' && strings.IndexByte("0123456789+-", s[n+1]) >= 0 {
			whole = false
			n += 2
			digits("0123456789")
		}
		if n < len(s) && strings.IndexByte("dDfF", s[n]) >= 0 {
			f, _ := strconv.ParseFloat(strings.ReplaceAll(s[:n], "_", ""), 64)
			return f, n + 1
		}
		if !whole {
			t := strings.ReplaceAll(s[:n], "_", "")
			f, err := strconv.ParseFloat(t, 64)
			if err != nil || f > 1e30 || f != 0 && f < 1e-30 || len(t) > 60 { // Rat would write it out
				return f, n
			}
			r, _ := new(big.Rat).SetString(t)
			m, e, _ := strings.Cut(strings.ToLower(t), "e")
			_, after, _ := strings.Cut(m, ".")
			x, _ := strconv.Atoi(e)
			return dec{r, len(after) - x}, n
		}
	}
	t := strings.ReplaceAll(s[from:n], "_", "")
	x, err := strconv.ParseInt(t, base, 64)
	if err != nil {
		if len(t) > 400 {
			t = t[:400]
		}
		b, ok := new(big.Int).SetString(t, base)
		if !ok {
			b = new(big.Int)
		}
		return b, n
	}
	if n < len(s) && strings.IndexByte("lLgGiI", s[n]) >= 0 {
		n++
		if strings.IndexByte("lL", s[n-1]) >= 0 {
			return x, n
		}
	}
	if x == int64(int32(x)) {
		return int32(x), n
	}
	return x, n
}

// node is a piece of the program.
type node struct {
	k    string // what it is: "call", "if", or an operator
	s    string // a name
	a    []*node
	v    any
	line int
}

type parser struct {
	t    []token
	i    int
	deep int
}

func parse(src string, line int) *node {
	p := &parser{t: lex(src, line)}
	b := p.block("")
	if p.cur().kind != tEnd {
		p.want("EOF")
	}
	return b
}

func (p *parser) cur() token  { return p.t[p.i] }
func (p *parser) next() token { t := p.t[p.i]; p.i = min(p.i+1, len(p.t)-1); return t }
func (p *parser) at(n int) token {
	return p.t[min(p.i+n, len(p.t)-1)]
}
func (p *parser) is(s string) bool {
	t := p.cur()
	return (t.kind == tOp || t.kind == tName) && t.s == s
}
func (p *parser) take(s string) bool {
	if p.is(s) {
		p.next()
		return true
	}
	return false
}
func (p *parser) need(s string) {
	if !p.take(s) {
		p.want("'" + s + "'")
	}
}
func (p *parser) want(s string) {
	t := p.cur()
	panic(syntaxError{t.pos, "expecting " + s + ", found '" + strings.ReplaceAll(t.s, "\n", "\\n") + "'"})
}
func (p *parser) bad() {
	t := p.cur()
	panic(syntaxError{t.pos, "unexpected token: " + strings.ReplaceAll(t.s, "\n", "\\n")})
}
func (p *parser) lines() {
	for p.cur().kind == tLine || p.is(";") {
		p.next()
	}
}
func (p *parser) blank() {
	for p.cur().kind == tLine {
		p.next()
	}
}

func (p *parser) enter() func() {
	if p.deep++; p.deep > maxDeep*4 {
		panic(giveUp{"too deep"})
	}
	return func() { p.deep-- }
}

// block reads statements up to end, which it leaves.
func (p *parser) block(end string) *node {
	defer p.enter()()
	b := &node{k: "block", line: p.cur().line}
	for {
		p.lines()
		if p.cur().kind == tEnd || end != "" && p.is(end) || end == "case" && (p.is("}") || p.is("default")) {
			return b
		}
		b.a = append(b.a, p.statement())
		if t := p.cur(); t.kind != tLine && t.kind != tEnd && !p.is(";") && !p.is("}") {
			if end == "" {
				p.want("EOF")
			}
			p.want("'}'")
		}
	}
}

// body is a block in braces, or one statement.
func (p *parser) body() *node {
	p.blank()
	if p.take("{") {
		b := p.block("}")
		p.need("}")
		return b
	}
	return &node{k: "block", a: []*node{p.statement()}, line: p.cur().line}
}

const primitives = " def var int long short byte char boolean float double void final "

// typed returns how many tokens from the n-th on name a type, if a name comes behind them.
func (p *parser) typed(n int) int {
	from := n
	for p.at(n).kind == tName && p.at(n).s == "final" {
		n++
	}
	t := p.at(n)
	if t.kind != tName {
		return 0
	}
	last := t.s
	for n++; p.at(n).s == "." && p.at(n+1).kind == tName; n += 2 {
		last = p.at(n + 1).s
	}
	if !strings.Contains(primitives, " "+last+" ") && !unicode.IsUpper(rune(last[0])) {
		return 0
	}
	if p.at(n).s == "<" {
		for deep := 0; ; n++ {
			switch p.at(n).s {
			case "<":
				deep++
			case ">":
				deep--
			case ">>":
				deep -= 2
			case ",", "?", ".", "extends", "[", "]":
			default:
				if p.at(n).kind != tName {
					return 0
				}
			}
			if deep <= 0 {
				n++
				break
			}
		}
	}
	for p.at(n).s == "[" && p.at(n+1).s == "]" {
		n += 2
	}
	if p.at(n).kind == tName && !strings.Contains(" in as instanceof ", " "+p.at(n).s+" ") {
		return n - from
	}
	if last == "def" && p.at(n).s == "(" {
		return n - from
	}
	return 0
}

func (p *parser) statement() *node {
	defer p.enter()()
	t := p.cur()
	mk := func(k string, a ...*node) *node { return &node{k: k, a: a, line: t.line} }
	if t.kind == tOp && t.s == "@" { // an annotation
		p.next()
		p.postfix(p.primary())
		p.blank()
		return p.statement()
	}
	if t.kind == tName {
		switch t.s {
		case "import", "package":
			var b strings.Builder
			for p.next(); p.cur().kind != tLine && p.cur().kind != tEnd && !p.is(";"); p.next() {
				b.WriteString(p.cur().s)
			}
			n := mk("block")
			n.s = b.String()
			return n
		case "class", "interface", "enum", "trait", "abstract", "public", "private", "protected", "synchronized", "do":
			if t.s != "public" && t.s != "private" && t.s != "protected" || p.at(1).s == "class" {
				panic(giveUp{t.s})
			}
			p.next()
			return p.statement()
		case "static":
			p.next()
			return p.statement()
		case "if":
			p.next()
			p.need("(")
			c := p.expr()
			p.need(")")
			n := mk("if", c, p.body())
			at := p.i
			p.lines()
			if p.take("else") {
				n.a = append(n.a, p.body())
			} else {
				p.i = at
			}
			return n
		case "while":
			p.next()
			p.need("(")
			c := p.expr()
			p.need(")")
			if p.take(";") {
				return mk("while", c, mk("block"))
			}
			return mk("while", c, p.body())
		case "for":
			p.next()
			p.need("(")
			at := p.i
			p.i += p.typed(0)
			if v := p.next(); v.kind == tName && (p.is("in") || p.is(":")) {
				p.next()
				l := p.expr()
				p.need(")")
				n := mk("for", l, p.body())
				n.s = v.s
				return n
			}
			p.i = at
			part := func(end string) *node {
				if p.take(end) {
					return mk("block")
				}
				s := p.statement()
				p.need(end)
				return s
			}
			first := part(";")
			cond := mk("const")
			cond.v = true
			if !p.take(";") {
				cond = p.expr()
				p.need(";")
			}
			step := part(")")
			return mk("loop", first, cond, step, p.body())
		case "switch":
			p.next()
			p.need("(")
			n := mk("switch", p.expr())
			p.need(")")
			p.blank()
			p.need("{")
			for p.lines(); !p.take("}"); p.lines() {
				c := mk("case")
				if !p.take("default") {
					p.need("case")
					c.a = append(c.a, p.expr())
				}
				p.need(":")
				c.a = append(c.a, p.block("case"))
				n.a = append(n.a, c)
			}
			return n
		case "try":
			p.next()
			if p.is("(") {
				panic(giveUp{"try with resources"})
			}
			n := mk("try", p.body())
			for {
				at := p.i
				p.lines()
				if p.take("catch") {
					p.need("(")
					c := mk("catch")
					for !p.is(")") { // the types, then the name
						if p.cur().kind == tEnd {
							p.bad()
						}
						c.s = p.next().s
					}
					p.next()
					c.a = []*node{p.body()}
					n.a = append(n.a, c)
				} else if p.take("finally") {
					c := mk("finally", p.body())
					n.a = append(n.a, c)
				} else {
					p.i = at
					return n
				}
			}
		case "return", "throw":
			p.next()
			n := mk(t.s)
			if k := p.cur(); k.kind != tLine && k.kind != tEnd && !p.is(";") && !p.is("}") {
				n.a = []*node{p.expr()}
			} else if t.s == "throw" {
				p.bad()
			}
			return n
		case "break", "continue":
			p.next()
			return mk(t.s)
		case "assert":
			p.next()
			n := mk("assert", p.expr())
			if p.take(":") {
				p.expr()
			}
			return n
		}
		if n := p.typed(0); n > 0 {
			return p.declare(n)
		}
	}
	return p.command(p.expr())
}

// declare reads "String a = 1, b" or a method.
func (p *parser) declare(n int) *node {
	kind := p.at(n - 1).s
	if n > 1 && kind == "]" {
		kind = "[]"
	}
	t := p.cur()
	p.i += n
	if p.take("(") { // def (a, b) = list
		d := &node{k: "unpack", line: t.line}
		for !p.take(")") {
			p.i += p.typed(0)
			v := p.next()
			if v.kind != tName {
				p.bad()
			}
			d.a = append(d.a, &node{k: "name", s: v.s, line: v.line})
			p.take(",")
		}
		p.need("=")
		d.a = append(d.a, p.expr())
		return d
	}
	if p.at(1).s == "(" && !p.at(1).space { // a method
		f := &node{k: "method", s: p.next().s, line: t.line}
		p.next()
		f.a = p.params(")")
		p.blank()
		p.need("{")
		f.a = append(f.a, p.block("}"))
		p.need("}")
		return f
	}
	d := &node{k: "defs", line: t.line}
	for {
		v := p.next()
		if v.kind != tName {
			p.bad()
		}
		x := &node{k: "def", s: v.s, line: v.line, v: kind}
		if p.take("=") {
			p.blank()
			x.a = []*node{p.command(p.expr())}
		}
		d.a = append(d.a, x)
		if !p.take(",") {
			break
		}
		p.blank()
	}
	if len(d.a) == 1 {
		return d.a[0]
	}
	return d
}

func (p *parser) params(end string) (l []*node) {
	for {
		p.blank()
		if p.take(end) {
			return l
		}
		if end == ")" || p.typed(0) > 0 {
			p.i += p.typed(0)
		}
		v := p.next()
		if v.kind != tName {
			p.bad()
		}
		x := &node{k: "param", s: v.s, line: v.line}
		if p.take("=") {
			x.a = []*node{p.ternary()}
		}
		l = append(l, x)
		if !p.take(",") && !p.is(end) {
			p.bad()
		}
	}
}

// command makes a call of "println x" and "p.waitForProcessOutput out, err".
func (p *parser) command(n *node) *node {
	if n.k != "name" && n.k != "get" {
		return n
	}
	t := p.cur()
	starts := t.kind == tText || t.kind == tNumber || t.kind == tName && !strings.Contains(" in as instanceof else catch finally while ", " "+t.s+" ") ||
		t.kind == tOp && t.space && ((t.s == "-" || t.s == "!") && t.tight || t.s == "(" && p.cast())
	if !starts {
		return n
	}
	return p.callOf(n, p.list(func() bool {
		k := p.cur()
		return k.kind == tLine || k.kind == tEnd || p.is(";") || p.is("}") || p.is(")")
	}))
}

func (p *parser) callOf(n *node, args []*node) *node {
	c := &node{k: "call", s: n.s, line: n.line}
	if n.k == "get" {
		c.k, c.v = "method call", n.v
		args = append([]*node{n.a[0]}, args...)
	}
	c.a = args
	return c
}

// list reads arguments up to the end, which it leaves.
func (p *parser) list(end func() bool) (l []*node) {
	var named *node
	for !end() {
		if t := p.cur(); (t.kind == tName || t.kind == tText) && p.at(1).s == ":" { // name: value
			if named == nil {
				named = &node{k: "map", line: t.line}
			}
			p.next()
			p.next()
			named.a = append(named.a, p.key(t), p.expr())
		} else {
			if p.is("*") {
				panic(giveUp{"spread"})
			}
			l = append(l, p.expr())
		}
		p.blankIn(end)
		if !p.take(",") {
			break
		}
		p.blank()
	}
	if named != nil {
		l = append([]*node{named}, l...)
	}
	return l
}

func (p *parser) blankIn(end func() bool) {
	if !end() {
		p.blank()
	}
}

func (p *parser) key(t token) *node {
	if t.kind == tText {
		return p.string(t)
	}
	return &node{k: "const", v: t.s, line: t.line}
}

func (p *parser) string(t token) *node {
	if len(t.parts) == 1 {
		return &node{k: "const", v: t.parts[0].text, line: t.line}
	}
	n := &node{k: "text", line: t.line}
	for _, x := range t.parts {
		if x.is {
			defer p.enter()()
			if p.deep > maxDeep {
				panic(giveUp{"too deep"})
			}
			q := &parser{t: lex(x.expr, t.line), deep: p.deep + 10}
			b := q.block("")
			if q.cur().kind != tEnd {
				q.bad()
			}
			n.a = append(n.a, b)
		} else if x.text != "" {
			n.a = append(n.a, &node{k: "const", v: x.text, line: t.line})
		}
	}
	return n
}

func (p *parser) expr() *node {
	defer p.enter()()
	l := p.ternary()
	t := p.cur()
	if t.kind == tOp && strings.HasSuffix(t.s, "=") && strings.Contains(" = += -= *= /= %= **= <<= >>= ", " "+t.s+" ") {
		if l.k != "name" && l.k != "get" && l.k != "index" {
			p.bad()
		}
		p.next()
		p.blank()
		r := p.command(p.expr())
		return &node{k: "set", s: strings.TrimSuffix(t.s, "="), a: []*node{l, r}, line: t.line}
	}
	return l
}

func (p *parser) ternary() *node {
	c := p.binary(0)
	t := p.cur()
	at := p.i
	p.blank()
	switch {
	case p.take("?:"):
		p.blank()
		return &node{k: "?:", a: []*node{c, p.ternary()}, line: t.line}
	case p.take("?"):
		p.blank()
		a := p.expr()
		p.blank()
		p.need(":")
		p.blank()
		return &node{k: "?", a: []*node{c, a, p.expr()}, line: t.line}
	}
	p.i = at
	return c
}

var levels = []string{" || ", " && ", " | ", " ^ ", " & ", " == != <=> =~ ==~ === !== ", " < > <= >= in instanceof as ", " << >> .. ..< ", " + - ", " * / % ", " ** "}

func (p *parser) binary(level int) *node {
	if level == len(levels) {
		return p.unary()
	}
	l := p.binary(level + 1)
	for {
		at := p.i
		if p.cur().kind == tLine { // "&&" may begin the next line
			p.blank()
			if s := p.cur().s; p.cur().kind != tOp || s != "&&" && s != "||" {
				p.i = at
				return l
			}
		}
		t := p.cur()
		if t.kind != tOp && t.kind != tName || !strings.Contains(levels[level], " "+t.s+" ") {
			p.i = at
			return l
		}
		p.next()
		p.blank()
		n := &node{k: t.s, line: t.line}
		if t.s == "as" || t.s == "instanceof" {
			n.a, n.s = []*node{l}, p.typeName()
		} else {
			n.a = []*node{l, p.binary(level + 1)}
		}
		l = n
	}
}

// typeName reads a.b.C<D>[] and returns "C" or "C[]".
func (p *parser) typeName() string {
	t := p.next()
	if t.kind != tName {
		p.i--
		p.bad()
	}
	s := t.s
	for p.is(".") && p.at(1).kind == tName {
		p.next()
		s = p.next().s
	}
	if p.is("<") {
		for !p.take(">") {
			if p.next().kind == tEnd {
				p.bad()
			}
		}
	}
	for p.is("[") && p.at(1).s == "]" {
		p.next()
		p.next()
		s += "[]"
	}
	return s
}

// cast reports whether a type in brackets comes next, and something that it applies to.
func (p *parser) cast() bool {
	n := 1
	for p.at(n).kind == tName && p.at(n+1).s == "." {
		n += 2
	}
	last := p.at(n)
	for n++; p.at(n).s == "[" && p.at(n+1).s == "]"; n += 2 {
	}
	if last.kind != tName || p.at(n).s != ")" || !strings.Contains(primitives, " "+last.s+" ") && !unicode.IsUpper(rune(last.s[0])) {
		return false
	}
	a := p.at(n + 1)
	return a.kind == tName && a.s != "as" && a.s != "in" && a.s != "instanceof" || a.kind == tText || a.kind == tNumber || a.kind == tOp && (a.s == "(" || a.s == "[")
}

func (p *parser) unary() *node {
	defer p.enter()()
	t := p.cur()
	if t.kind == tOp {
		switch t.s {
		case "!", "-", "+", "~", "++", "--":
			p.next()
			return &node{k: "u" + t.s, a: []*node{p.unary()}, line: t.line}
		case "(":
			if p.cast() {
				p.next()
				s := p.typeName()
				p.need(")")
				return &node{k: "as", s: s, a: []*node{p.unary()}, line: t.line, v: true}
			}
		}
	}
	return p.postfix(p.primary())
}

func (p *parser) primary() *node {
	t := p.next()
	switch t.kind {
	case tNumber:
		return &node{k: "const", v: t.v, line: t.line}
	case tText:
		return p.string(t)
	case tName:
		switch t.s {
		case "true", "false":
			return &node{k: "const", v: t.s == "true", line: t.line}
		case "null":
			return &node{k: "const", line: t.line}
		case "new":
			return p.create(t)
		}
		return &node{k: "name", s: t.s, line: t.line}
	case tOp:
		switch t.s {
		case "(":
			e := p.command(p.expr())
			p.blank()
			p.need(")")
			return &node{k: "group", a: []*node{e}, line: t.line}
		case "[":
			if p.take(":") {
				p.need("]")
				return &node{k: "map", line: t.line}
			}
			n := &node{k: "list", line: t.line}
			for !p.take("]") {
				if k := p.cur(); (k.kind == tName || k.kind == tText || k.kind == tNumber) && p.at(1).s == ":" {
					n.k = "map"
					p.next()
					p.next()
					if k.kind == tNumber {
						n.a = append(n.a, &node{k: "const", v: k.v, line: k.line})
					} else {
						n.a = append(n.a, p.key(k))
					}
				} else if n.k == "map" {
					p.bad()
				}
				n.a = append(n.a, p.expr())
				if !p.take(",") && !p.is("]") {
					p.bad()
				}
			}
			return n
		case "{":
			f := &node{k: "closure", line: t.line}
			at := p.i
			for deep := 0; p.cur().kind == tName || p.cur().kind == tLine && deep == 0 || p.is(",") || p.is("[") || p.is("]") || p.is(".") || p.is("<") || p.is(">"); p.next() {
				deep++
			}
			has := p.is("->")
			p.i = at
			if has {
				f.a = p.params("->")
				f.s = "->"
			}
			f.a = append(f.a, p.block("}"))
			p.need("}")
			return f
		}
	}
	p.i = max(p.i-1, 0)
	p.bad()
	return nil
}

// create reads what comes after "new".
func (p *parser) create(t token) *node {
	n := &node{k: "new", line: t.line}
	at := p.i
	n.s = p.typeName()
	for i := at; i < p.i; i++ {
		if p.t[i].kind == tName || p.t[i].s == "." {
			n.v = str2(n.v) + p.t[i].s
		}
	}
	switch {
	case strings.HasSuffix(n.s, "[]"):
		n.k = "list"
		p.blank()
		p.need("{")
		p.blank()
		n.a = p.list(func() bool { return p.is("}") })
		p.blank()
		p.need("}")
	case p.take("["):
		n.k, n.a = "array", []*node{p.expr()}
		p.need("]")
	default:
		p.need("(")
		n.a = p.list(func() bool { return p.is(")") })
		p.need(")")
		if p.is("{") {
			panic(giveUp{"an anonymous class"})
		}
	}
	return n
}

func str2(v any) string { s, _ := v.(string); return s }

func (p *parser) postfix(n *node) *node {
	for {
		t := p.cur()
		if t.kind == tLine { // a chain goes on at the next line
			at := p.i
			p.blank()
			if s := p.cur(); s.kind != tOp || s.s != "." && s.s != "?." && s.s != "*." {
				p.i = at
				return n
			}
			t = p.cur()
		}
		if t.kind != tOp {
			return n
		}
		switch t.s {
		case ".", "?.", "*.":
			p.next()
			p.blank()
			m := p.next()
			g := &node{k: "get", line: t.line, v: t.s, a: []*node{n}}
			switch m.kind {
			case tName:
				g.s = m.s
			case tText:
				g.s = m.parts[0].text
			default:
				p.i = max(p.i-1, 0)
				p.bad()
			}
			n = g
		case "(":
			if n.k != "name" && n.k != "get" && n.k != "group" && n.k != "closure" && n.k != "call" && n.k != "method call" {
				return n
			}
			if t.space && (n.k == "group" || n.k == "name" && p.cast()) {
				return n
			}
			p.next()
			args := p.list(func() bool { return p.is(")") })
			p.need(")")
			if n.k == "name" || n.k == "get" {
				n = p.callOf(n, args)
			} else {
				n = &node{k: "method call", s: "call", v: ".", a: append([]*node{n}, args...), line: t.line}
			}
		case "{": // a closure as the last argument
			switch n.k {
			case "name", "get":
				n = p.callOf(n, []*node{p.primary()})
			case "call", "method call":
				n.a = append(n.a, p.primary())
			default:
				return n
			}
		case "[":
			p.next() // of "println [1]" too, which is the mistake that Groovy makes
			i := p.expr()
			if p.is(":") {
				panic(syntaxError{p.t[p.i-1].pos, "You tried to use a map entry for an index operation, this is not allowed. Maybe something should be set in parentheses or a comma is missing?\n"})
			}
			if p.is(",") {
				i = &node{k: "list", a: []*node{i}, line: t.line}
				for p.take(",") {
					i.a = append(i.a, p.expr())
				}
			}
			p.need("]")
			n = &node{k: "index", a: []*node{n, i}, line: t.line}
		case "++", "--":
			p.next()
			n = &node{k: "p" + t.s, a: []*node{n}, line: t.line}
		default:
			return n
		}
	}
}
