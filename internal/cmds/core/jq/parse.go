package jq

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// node is a part of a program. What a, b and c are depends on op.
type node struct {
	op      op
	s       string // a name, or an operator
	v       any
	a, b, c *node
	l       []*node // arguments, entries of an object, pieces of a string, patterns
	f       *function
	at      int
}

type op uint8

const (
	opIdentity  op = iota
	opLiteral      // v
	opFormat       // @s
	opString       // l are literals and what is interpolated, s the format
	opIndex        // a[b]
	opSlice        // a[b:c]
	opEach         // a[]
	opArray        // [a]
	opObject       // l is key, value, key, value
	opVar          // $s
	opCall         // s(l)
	opPipe         // a | b
	opComma        // a, b
	opBinary       // a s b
	opNeg          // -a
	opAnd          // a and b
	opOr           // a or b
	opAlt          // a // b
	opAssign       // a s b
	opIf           // if a then b else c
	opTry          // try a catch b
	opReduce       // reduce a as l (b; c)
	opForeach      // foreach a as l (b; c; l of f)
	opBind         // a as l | b
	opLabel        // label $s | a
	opBreak        // break $s
	opDef          // f, then a
	opRecurse      // ..
	opPatVar       // a pattern: $s, and with a pattern of its own when a is not nil
	opPatArray     // [l]
	opPatObject    // {l: key, pattern}
)

// function is a definition.
type function struct {
	name   string // with the number of parameters
	params []string
	body   *node
}

type token struct {
	k    byte // i a name, f a field, n a number, s a string, @ a format, k a keyword, 0 the end, or the sign itself
	s    string
	v    any
	l    []*node // of a string
	bad  *badSyntax
	at   int
	last int  // where the token before it is
	bare bool // nothing between it and what is before
}

// text is what a string is made of, unless that made no sense.
func (t token) text() []*node {
	if t.bad != nil {
		panic(t.bad)
	}
	return t.l
}

var keywords = strings.Fields("module def if then elif else end as reduce foreach try catch label import include and or __loc__")

type parser struct {
	src   string
	at    int
	piece int // where the last thing begins that jq's lexer took for one: blanks, comments and parts of strings are, too
	toks  []token
	i     int
	deep  int

	inText  bool  // of what is interpolated in a string
	open    []int // the ifs and trys that want more
	first   int   // the token that begins the program, after what it includes
	other   *badSyntax
	missing string // the last module that it wants, which jq looks for first
	key     int    // where the first key of an object is, while the parser is at one
}

// badSyntax is a complaint about a program.
type badSyntax struct {
	text string
	at   int // where in the program, -1 for nowhere
	more *badSyntax
}

// tell describes the complaints as jq does, with as many blanks after the line as there are characters before the place.
func (b *badSyntax) tell(src string) string {
	var out strings.Builder
	n := 0
	for ; b != nil; b = b.more {
		if n++; b.at < 0 {
			out.WriteString("jq: error: " + b.text + "\n")
			continue
		}
		at := min(b.at, len(src))
		from := strings.LastIndexByte(src[:at], '\n') + 1
		line, _, _ := strings.Cut(src[from:], "\n")
		if out.Len() > 64<<10 {
			continue
		}
		fmt.Fprintf(&out, "jq: error: %s at <top-level>, line %d:\n%s%*s\n", b.text, 1+strings.Count(src[:at], "\n"), line, at-from, "")
	}
	fmt.Fprintf(&out, "jq: %d compile error%s\n", n, pick(n == 1, "", "s"))
	return out.String()
}

func (p *parser) fail(t token, expecting string) {
	what := ""
	switch t.k {
	case 0:
		what = "end of file"
	case 'i':
		what = "IDENT"
	case 'f':
		what = "FIELD"
	case 'n':
		what = "LITERAL"
	case 's':
		what = "QQSTRING_START"
	case '@':
		what = "FORMAT"
	case '!':
		what = "INVALID_CHARACTER"
	case '$':
		what = "'$'"
		if t.s != "$" {
			what = "BINDING"
		}
	default:
		if what = t.s; len(t.s) == 1 {
			what = "'" + t.s + "'"
		}
	}
	if expecting != "" {
		expecting = ", expecting " + expecting
	}
	bad := &badSyntax{text: "syntax error, unexpected " + what + expecting + " (Unix shell quoting issues?)", at: t.at}
	if t.k == 0 && t.last < t.at {
		bad.at = t.last
	}
	if bad.more = p.other; bad.more != nil {
		panic(bad)
	}
	if p.key > 0 && slices.ContainsFunc(p.toks[p.i:], func(t token) bool { return t.k == ':' }) {
		bad.more = &badSyntax{text: "May need parentheses around object key expression", at: p.key}
	} else if n := len(p.open); n > 0 {
		bad.more = &badSyntax{text: "Possibly unterminated '" + p.toks[p.open[n-1]].s + "' statement", at: p.toks[p.open[n-1]].at}
	}
	panic(bad)
}

func isLetter(c byte) bool { return c == '_' || c|0x20 >= 'a' && c|0x20 <= 'z' }
func isDigit(c byte) bool  { return c >= '0' && c <= '9' }

func (p *parser) lex() {
	name := func(i int) int {
		for i < len(p.src) && (isLetter(p.src[i]) || isDigit(p.src[i])) {
			i++
		}
		return i
	}
	var in []byte // the brackets that are open
	for {
		from := p.at
		for p.at < len(p.src) && strings.IndexByte(" \t\r\n#", p.src[p.at]) >= 0 {
			if p.piece = from; p.src[p.at] == '#' {
				p.piece = p.at
				n := strings.IndexByte(p.src[p.at:], '\n')
				if n < 0 {
					n = len(p.src) - p.at
				}
				p.at += n
				continue
			}
			p.at++
		}
		t := token{at: p.at, bare: from == p.at, last: p.piece}
		if p.at >= len(p.src) {
			p.toks = append(p.toks, t)
			return
		}
		if len(p.toks) > 200_000 {
			panic(tooBig)
		}
		rest := p.src[p.at:]
		c := rest[0]
		next := byte(0)
		if len(rest) > 1 {
			next = rest[1]
		}
		end := p.at + 1
		switch {
		case c == '"':
			p.at++
			t.k = 's'
			t.l, t.bad = p.str()
			p.piece = max(p.at-1, 0)
			if p.toks = append(p.toks, t); t.bad != nil {
				p.toks = append(p.toks, token{at: len(p.src)})
				return
			}
			continue
		case c == '.' && isLetter(next):
			end = name(p.at + 1)
			t.k, t.s = 'f', p.src[p.at+1:end]
		case isDigit(c) || c == '.' && isDigit(next):
			for end < len(p.src) && (isDigit(p.src[end]) || p.src[end] == '.' && c != '.' && strings.IndexByte(p.src[p.at:end], '.') < 0) {
				end++
			}
			if end < len(p.src) && p.src[end]|0x20 == 'e' {
				j := end + 1
				if j < len(p.src) && (p.src[j] == '+' || p.src[j] == '-') {
					j++
				}
				if j < len(p.src) && isDigit(p.src[j]) {
					for end = j; end < len(p.src) && isDigit(p.src[end]); {
						end++
					}
				}
			}
			t.k, t.v = 'n', parseNumber(p.src[p.at:end])
		case isLetter(c):
			for end = name(p.at); strings.HasPrefix(p.src[end:], "::") && end+2 < len(p.src) && isLetter(p.src[end+2]); {
				end = name(end + 2)
			}
			t.k, t.s = 'i', p.src[p.at:end]
			if slices.Contains(keywords, t.s) {
				t.k = 'k'
			}
		case c == '$' && isLetter(next):
			end = name(p.at + 1)
			t.k, t.s = '$', p.src[p.at+1:end]
		case c == '@' && (isLetter(next) || isDigit(next)):
			end = name(p.at + 1)
			t.k, t.s = '@', p.src[p.at+1:end]
		default:
			t.k, t.s = c, string(c)
			for _, x := range []string{"?//=", "?//", "//=", "|=", "+=", "-=", "*=", "/=", "%=", "==", "!=", "<=", ">=", "//", ".."} {
				if strings.HasPrefix(rest, x) && (x != "?//=") {
					t.k, t.s = 'o', x
					end = p.at + len(x)
					break
				}
			}
			if t.k != 'o' && strings.IndexByte(".[]{}():;,|?=<>+-*/%$", c) < 0 {
				t.k = '!'
			}
			switch c {
			case '(', '[', '{':
				in = append(in, c)
			case ')', ']', '}':
				switch n := len(in); {
				case n > 0 && (in[n-1] == '(') == (c == ')') && (in[n-1] == '[') == (c == ']'):
					in = in[:n-1]
				case n == 0 && c == ')' && p.inText: // the end of what is interpolated in a string
					p.at++
					p.toks = append(p.toks, token{at: t.at, last: p.piece})
					return
				default:
					t.k = '!'
				}
			}
		}
		p.at, p.piece = end, t.at
		p.toks = append(p.toks, t)
	}
}

var escapes = regexp.MustCompile(`(\\[^u(]|\\u[a-zA-Z0-9]{0,4})+`)

// str reads the rest of a string whose quote was read.
func (p *parser) str() (l []*node, bad *badSyntax) {
	defer func() {
		if r := recover(); r != nil {
			ok := false
			if bad, ok = r.(*badSyntax); !ok {
				panic(r)
			}
		}
	}()
	start := p.at
	flush := func(end int) {
		if end <= start {
			return
		}
		v, bad := unquote(p.src[start:end])
		if bad != "" { // jq has the escapes that follow each other as one piece
			at := start
			run := escapes.FindStringIndex(p.src[at:end])
			for run != nil {
				if _, bad = unquote(p.src[at+run[0] : at+run[1]]); bad != "" {
					break
				}
				at += run[1]
				run = escapes.FindStringIndex(p.src[at:end])
			}
			piece := `"`
			if run != nil {
				piece += p.src[at+run[0] : at+run[1]]
				at += run[0]
			}
			piece += `"`
			panic(&badSyntax{text: fmt.Sprintf("%s at line 1, column %d (while parsing '%s')", bad, len(piece), piece), at: at})
		}
		l = append(l, &node{op: opLiteral, v: v})
	}
	for p.at < len(p.src) {
		switch p.src[p.at] {
		case '"':
			flush(p.at)
			p.at++
			return l, nil
		case '\\':
			if p.at+1 < len(p.src) && p.src[p.at+1] == '(' {
				flush(p.at)
				if p.deep > 40 {
					panic(tooBig)
				}
				q := &parser{src: p.src, at: p.at + 2, deep: p.deep + 1, inText: true}
				q.lex()
				n := q.pipe()
				if q.t().k != 0 || p.src[q.at-1] != ')' {
					q.fail(q.t(), "")
				}
				l = append(l, &node{op: opPipe, a: &node{}, b: n})
				p.at = q.at
				start = p.at
				continue
			}
			p.at++
		}
		p.at++
	}
	if p.at > len(p.src) { // a backslash with nothing after it
		p.fail(token{k: '!', at: len(p.src) - 1}, "QQSTRING_TEXT or QQSTRING_INTERP_START or QQSTRING_END")
	}
	last := start - 1
	if start < len(p.src) {
		last = start + max(0, strings.LastIndexByte(p.src[start:], '\\'))
	}
	p.fail(token{at: len(p.src), last: last}, "QQSTRING_TEXT or QQSTRING_INTERP_START or QQSTRING_END")
	return nil, nil
}

func (p *parser) t() token { return p.toks[p.i] }

func (p *parser) is(s string) bool {
	t := p.t()
	return t.s == s && t.k != 'i' && t.k != 'f' && t.k != '@' && t.k != 's' && (t.k != '$' || s == "$")
}

func (p *parser) take(s string) bool {
	if p.is(s) {
		p.i++
		return true
	}
	return false
}

func (p *parser) want(s, expecting string) {
	if !p.take(s) {
		p.fail(p.t(), expecting)
	}
}

func (p *parser) whole() *node {
	for p.is("import") || p.is("include") || p.is("module") {
		p.module()
	}
	p.first = p.i
	p.given()
	n := p.pipe()
	if p.t().k != 0 {
		p.fail(p.t(), "end of file")
	}
	return n
}

// given makes sure that there is more than definitions.
func (p *parser) given() {
	if len(p.toks) == p.i+1 {
		panic(&badSyntax{text: "Top-level program not given (try \".\")", at: -1})
	}
}

// module reads what a program includes, which is never there.
func (p *parser) module() {
	t := p.t()
	if p.i++; t.s != "module" {
		x := p.t()
		if x.k == '@' {
			p.i++
			x = p.t()
		}
		if x.k != 's' {
			p.fail(x, "FORMAT or QQSTRING_START")
		}
		p.i++
		name := ""
		for _, n := range x.text() {
			if n.op != opLiteral {
				panic(&badSyntax{text: "Import path must be constant", at: x.at})
			}
			name += n.v.(string)
		}
		if t.s == "import" {
			p.want("as", "as")
			if x := p.t(); x.k != 'i' && x.k != '$' && x.k != 'k' {
				p.fail(x, "IDENT or BINDING")
			}
			p.i++
		}
		p.missing = name
	}
	if !p.is(";") {
		if n := p.postfix(); n.op != opObject && n.op != opLiteral || slices.ContainsFunc(n.l, func(n *node) bool { return n.op != opLiteral && n.op != opString }) {
			panic(&badSyntax{text: "Module metadata must be constant", at: 0})
		} else if n.op != opObject {
			panic(&badSyntax{text: "Module metadata must be an object", at: 0})
		}
	}
	p.want(";", "")
}

func pick[T any](c bool, a, b T) T {
	if c {
		return a
	}
	return b
}

func (p *parser) deeper() func() {
	if p.deep++; p.deep > 2000 {
		panic(tooBig)
	}
	return func() { p.deep-- }
}

func (p *parser) pipe() *node {
	defer p.deeper()()
	if p.is("def") {
		whole := p.i == p.first && !p.inText
		f := p.def()
		if whole {
			p.first = p.i
			p.given()
		}
		return &node{op: opDef, f: f, a: p.pipe()}
	}
	n := p.binary(1)
	if at := p.t().at; p.take("|") {
		return &node{op: opPipe, a: n, b: p.pipe(), at: at}
	}
	return n
}

func (p *parser) def() *function {
	p.want("def", "")
	t := p.t()
	if t.k != 'i' && t.k != 'k' {
		p.fail(t, "IDENT")
	}
	p.i++
	f := &function{name: t.s}
	if p.take("(") {
		for {
			t := p.t()
			switch t.k {
			case 'i', 'k':
				f.params = append(f.params, t.s)
			case '$':
				f.params = append(f.params, "$"+t.s)
			default:
				p.fail(t, "IDENT or BINDING")
			}
			p.i++
			if !p.take(";") {
				break
			}
		}
		p.want(")", "';' or ')'")
	}
	p.want(":", pick(f.params == nil, "'(' or ':'", "':'"))
	f.name = fmt.Sprintf("%s/%d", f.name, len(f.params))
	f.body = p.pipe()
	p.want(";", "")
	return f
}

var levels = map[string]int{",": 1, "//": 2, "=": 3, "|=": 3, "+=": 3, "-=": 3, "*=": 3, "/=": 3, "%=": 3, "//=": 3, "or": 4, "and": 5, "==": 6, "!=": 6, "<": 6, "<=": 6, ">": 6, ">=": 6, "+": 7, "-": 7, "*": 8, "/": 8, "%": 8}

func (p *parser) binary(least int) *node {
	defer p.deeper()()
	n := p.unary()
	last := 0
	for {
		t := p.t()
		level := levels[t.s]
		if level < least || level == 0 || !p.is(t.s) {
			return n
		}
		if (level == 3 || level == 6) && last == level { // a == b == c
			p.fail(t, "")
		}
		last = level
		p.i++
		next := level + 1
		if level == 2 {
			next = level
		}
		b := p.binary(next)
		x := &node{op: opBinary, s: t.s, a: n, b: b, at: t.at}
		switch t.s {
		case ",":
			x.op = opComma
		case "//":
			x.op = opAlt
		case "or":
			x.op = opOr
		case "and":
			x.op = opAnd
		}
		if level == 3 {
			x.op = opAssign
		}
		n = x
	}
}

func (p *parser) unary() *node {
	t := p.t()
	switch {
	case p.take("-"):
		return &node{op: opNeg, a: p.binary(8), at: t.at}
	case p.take("label"):
		x := p.t()
		if x.k != '$' || x.s == "$" {
			p.fail(x, "BINDING")
		}
		p.i++
		p.want("|", "'|'")
		return &node{op: opLabel, s: x.s, a: p.pipe()}
	case p.is("def"):
		f := p.def()
		return &node{op: opDef, f: f, a: p.pipe()}
	}
	if p.is("if") || p.is("reduce") || p.is("foreach") || p.is("try") { // not terms: nothing can be taken from them
		n := p.term()
		for p.take("?") {
			n = &node{op: opTry, a: n, at: t.at}
		}
		return n
	}
	n := p.postfix()
	if p.take("as") {
		x := &node{op: opBind, a: n, l: p.patterns(), at: t.at}
		p.want("|", "'|'")
		x.b = p.pipe()
		return x
	}
	return n
}

func (p *parser) patterns() []*node {
	l := []*node{p.pattern()}
	for p.take("?//") {
		l = append(l, p.pattern())
	}
	return l
}

func (p *parser) pattern() *node {
	defer p.deeper()()
	t := p.t()
	switch {
	case t.k == '$' && t.s != "$":
		p.i++
		return &node{op: opPatVar, s: t.s}
	case p.take("["):
		n := &node{op: opPatArray}
		for {
			n.l = append(n.l, p.pattern())
			if !p.take(",") {
				break
			}
		}
		p.want("]", "',' or ']'")
		return n
	case p.take("{"):
		n := &node{op: opPatObject}
		for {
			k := p.t()
			var key, sub *node
			switch k.k {
			case '$':
				p.i++
				key = &node{op: opPatVar, s: k.s}
				if p.take(":") {
					sub = p.pattern()
				}
			case 'i', 'k':
				p.i++
				key = &node{op: opLiteral, v: k.s}
			case 's':
				p.i++
				key = &node{op: opString, l: k.l}
			case '(':
				p.i++
				key = p.pipe()
				p.want(")", "")
			default:
				p.fail(k, "")
			}
			if k.k != '$' {
				p.want(":", "':'")
				sub = p.pattern()
			}
			n.l = append(n.l, key, sub)
			if !p.take(",") {
				break
			}
		}
		p.want("}", "',' or '}'")
		return n
	}
	p.fail(t, "BINDING or '[' or '{'")
	return nil
}

// postfix is a term and all that follows it.
func (p *parser) postfix() *node {
	n := p.term()
	for {
		t := p.t()
		switch {
		case t.k == 'f':
			p.i++
			n = &node{op: opIndex, a: n, b: &node{op: opLiteral, v: t.s}, at: t.at}
		case p.take("."):
			if s := p.quoted(); s != nil {
				n = &node{op: opIndex, a: n, b: s, at: t.at}
			} else if !p.is("[") {
				p.fail(p.t(), "FORMAT or QQSTRING_START or '['")
			}
		case p.take("["):
			n = p.bracket(n, t)
		case p.take("?"):
			n = &node{op: opTry, a: n, at: t.at}
		default:
			return n
		}
	}
}

func (p *parser) bracket(n *node, t token) *node {
	if p.take("]") {
		return &node{op: opEach, a: n, at: t.at}
	}
	if p.take(":") {
		x := &node{op: opSlice, a: n, c: p.pipe(), at: t.at}
		p.want("]", "")
		return x
	}
	k := p.pipe()
	if p.take(":") {
		x := &node{op: opSlice, a: n, b: k, at: t.at}
		if !p.is("]") {
			x.c = p.pipe()
		}
		p.want("]", "")
		return x
	}
	p.want("]", "")
	return &node{op: opIndex, a: n, b: k, at: t.at}
}

// quoted is the string that may be here, with its format.
func (p *parser) quoted() *node {
	t := p.t()
	if t.k == '@' && p.toks[p.i+1].k == 's' {
		p.i++
	}
	if x := p.t(); x.k == 's' {
		p.i++
		return &node{op: opString, s: pick(t.k == '@', t.s, ""), l: x.text(), at: t.at}
	}
	return nil
}

func (p *parser) term() *node {
	t := p.t()
	p.i++
	switch t.k {
	case 'n':
		return &node{op: opLiteral, v: t.v}
	case 's':
		return &node{op: opString, l: t.text()}
	case '@':
		if x := p.t(); x.k == 's' {
			p.i++
			return &node{op: opString, s: t.s, l: x.text(), at: t.at}
		}
		return &node{op: opFormat, s: t.s, at: t.at}
	case 'f':
		return &node{op: opIndex, a: &node{}, b: &node{op: opLiteral, v: t.s}, at: t.at}
	case '$':
		if t.s == "$" {
			break
		}
		if t.s == "__loc__" {
			o := newObject()
			o.put("file", "<top-level>")
			o.put("line", float64(1+strings.Count(p.src[:t.at], "\n")))
			return &node{op: opLiteral, v: o}
		}
		return &node{op: opVar, s: t.s, at: t.at}
	case 'i':
		n := &node{op: opCall, s: t.s, at: t.at}
		if t.s == "break" {
			x := p.t()
			if x.k != '$' {
				p.other = &badSyntax{text: "break requires a label to break to", at: t.at}
				p.fail(x, "BINDING")
			}
			p.i++
			return &node{op: opBreak, s: x.s, at: t.at}
		}
		if p.take("(") {
			for {
				n.l = append(n.l, p.pipe())
				if !p.take(";") {
					break
				}
			}
			p.want(")", "';' or ')'")
		}
		if v, ok := map[string]any{"null": nil, "true": true, "false": false}[n.s]; ok && n.l == nil {
			return &node{op: opLiteral, v: v}
		}
		n.s = fmt.Sprintf("%s/%d", n.s, len(n.l))
		return n
	}
	p.i--
	switch {
	case p.take("."):
		if s := p.quoted(); s != nil {
			return &node{op: opIndex, a: &node{}, b: s, at: t.at}
		}
		return &node{at: t.at}
	case p.take(".."):
		return &node{op: opRecurse, at: t.at}
	case p.take("("):
		n := p.pipe()
		p.want(")", "")
		return n
	case p.take("["):
		if p.take("]") {
			return &node{op: opLiteral, v: list()}
		}
		n := &node{op: opArray, a: p.pipe()}
		p.want("]", "")
		return n
	case p.take("{"):
		return p.object()
	case p.take("if"):
		return p.cond()
	case p.take("try"):
		n := &node{op: opTry, a: p.postTry(), at: t.at}
		if p.take("catch") {
			p.open = append(p.open, p.i-2)
			p.toks[p.i-2] = token{s: "try", at: t.at}
			n.b = p.postTry()
			p.open = p.open[:len(p.open)-1]
		}
		return n
	case p.is("reduce"), p.is("foreach"):
		p.i++
		n := &node{op: opReduce, a: p.postfix(), at: t.at}
		p.want("as", "FIELD or as or '.' or '['")
		n.l = p.patterns()
		p.want("(", "'('")
		n.b = p.pipe()
		p.want(";", "")
		n.c = p.pipe()
		if t.s == "foreach" {
			n.op = opForeach
			if p.take(";") {
				n.f = &function{body: p.pipe()}
			}
		}
		p.want(")", "")
		return n
	}
	if t.s == "$" {
		p.i++
		p.fail(p.t(), "'$'")
	}
	p.fail(t, pick(p.i == p.first && !p.inText, "end of file", ""))
	return nil
}

func (p *parser) postTry() *node {
	defer p.deeper()()
	if t := p.t(); p.take("-") {
		return &node{op: opNeg, a: p.postTry(), at: t.at}
	}
	return p.postfix()
}

func (p *parser) cond() *node {
	defer p.deeper()()
	from := p.i - 1
	p.toks[from].s = "if"
	n := &node{op: opIf, a: p.pipe()}
	p.want("then", "")
	p.open = append(p.open, from)
	defer func() { p.open = p.open[:len(p.open)-1] }()
	n.b = p.pipe()
	switch {
	case p.take("elif"):
		n.c = p.cond()
		return n
	case p.take("else"):
		n.c = p.pipe()
	default:
		n.c = &node{}
	}
	p.want("end", "")
	return n
}

func (p *parser) object() *node {
	n := &node{op: opObject}
	first := 0
	for !p.take("}") {
		if outer := p.key; len(n.l) == 0 {
			p.key = p.t().at
			defer func() { p.key = outer }()
		} else {
			p.key = first
			if p.want(",", "'}'"); p.take("}") {
				break
			}
		}
		first = p.key
		t := p.t()
		var k *node
		alone := (*node)(nil) // what it is worth without a value
		switch {
		case t.k == 'i' || t.k == 'k':
			p.i++
			k = &node{op: opLiteral, v: t.s}
			alone = &node{op: opIndex, a: &node{}, b: k, at: t.at}
		case t.k == 'n':
			p.fail(t, "")
		case t.k == 's' || t.k == '@':
			k = p.term()
			alone = &node{op: opIndex, a: &node{}, b: k, at: t.at}
		case t.k == '$' && t.s != "$":
			alone = p.term()
			k = &node{op: opLiteral, v: t.s}
		case p.take("("):
			k = p.pipe()
			p.want(")", "")
			if k.op == opLiteral {
				k.at = t.at
			}
		default:
			p.fail(t, "")
		}
		if p.take(":") || alone == nil {
			if alone == nil && p.toks[p.i-1].s != ":" {
				p.want(":", "':'")
			}
			alone = p.objectValue()
		}
		n.l = append(n.l, k, alone)
	}
	return n
}

// objectValue is a pipe of terms: a sum needs brackets.
func (p *parser) objectValue() *node {
	defer p.deeper()()
	n := &node{op: opNeg, at: p.t().at}
	switch {
	case p.take("-"):
		n.a = p.postfix()
	case p.is("if"), p.is("reduce"), p.is("foreach"), p.is("try"), p.is("label"), p.is("def"):
		p.fail(p.t(), "")
	default:
		n = p.postfix()
	}
	if p.take("|") {
		return &node{op: opPipe, a: n, b: p.objectValue()}
	}
	return n
}
