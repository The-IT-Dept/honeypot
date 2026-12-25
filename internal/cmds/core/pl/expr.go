package pl

import (
	"strconv"
	"strings"
)

// Expressions, from what binds least.

func (p *parser) expr() *node {
	defer p.enter()()
	x := p.andExpr()
	for {
		switch {
		case p.take("or"):
			x = p.op("or", "||", x, p.andExpr())
		case p.take("xor"):
			x = p.at("xor", x, p.andExpr())
		default:
			return x
		}
	}
}

func (p *parser) andExpr() *node {
	x := p.notExpr()
	for p.take("and") {
		x = p.op("and", "&&", x, p.notExpr())
	}
	return x
}

func (p *parser) notExpr() *node {
	if p.peek("not") && !p.fatAfter(3) {
		p.i += 3
		defer p.enter()()
		return p.at("not", p.notExpr())
	}
	return p.comma()
}

// fatAfter says whether => follows n bytes on, which makes a string of the word before it.
func (p *parser) fatAfter(n int) bool {
	j := p.i + n
	for j < len(p.src) && strings.IndexByte(" \t\n\r", p.src[j]) >= 0 {
		j++
	}
	return strings.HasPrefix(p.src[j:], "=>")
}

func (p *parser) comma() *node {
	x := p.assign()
	if !p.peek(",") && !p.peek("=>") {
		return x
	}
	n := p.at("list", x)
	for p.take(",") || p.take("=>") {
		if p.peek(",") {
			continue
		}
		if p.ends() && !p.fatAfter(len(p.nextWord())) {
			break
		}
		n.a = append(n.a, p.assign())
	}
	return n
}

var assignOps = []string{"**=", "||=", "&&=", "//=", "<<=", ">>=", "+=", "-=", "*=", "/=", ".=", "%=", "x=", "&=", "|=", "^="}

func (p *parser) assign() *node {
	defer p.enter()()
	x := p.ternary()
	p.space()
	r := p.src[p.i:]
	if strings.HasPrefix(r, "=") && !strings.HasPrefix(r, "==") && !strings.HasPrefix(r, "=~") && !strings.HasPrefix(r, "=>") {
		p.i++
		p.assignable(x)
		return p.at("assign", x, p.assign())
	}
	for _, o := range assignOps {
		if strings.HasPrefix(r, o) && !strings.HasPrefix(r, "x==") && !strings.HasPrefix(r, "x=>") && !strings.HasPrefix(r, "x=~") {
			p.i += len(o)
			p.assignable(x)
			return p.op("opassign", o[:len(o)-1], x, p.assign())
		}
	}
	return x
}

// assignable complains about what nothing can be put into.
func (p *parser) assignable(x *node) {
	if x.k == "c" || x.k == "bin" || x.k == "i" {
		what := map[string]string{"c": "constant item", "bin": "operator", "i": "string"}[x.k]
		if x.k == "bin" {
			if what = map[string]string{"+": "addition (+)", "-": "subtraction (-)", "*": "multiplication (*)", ".": "concatenation (.) or string", "==": "numeric eq (==)", "eq": "string eq"}[x.s]; what == "" {
				return
			}
		}
		end := p.i
		for end < len(p.src) && end < p.i+30 && p.src[end] != ';' && p.src[end] != ')' && p.src[end] != '\n' {
			end++
		}
		if end < len(p.src) && p.src[end] != '\n' {
			end++
		}
		p.later("Can't modify %s in scalar assignment at %s line %d, near \"%s\"", what, p.file, p.line(), strings.TrimLeft(p.src[p.i:end], " "))
	}
}

func (p *parser) ternary() *node {
	c := p.binary(1)
	if p.space(); p.next(0) != '?' {
		return c
	}
	p.i++
	x := p.assign()
	p.want(":")
	return p.at("tern", c, x, p.assign())
}

// Levels of the binary operators.
const (
	lRange = 1 + iota
	lOr
	lAnd
	lBitOr
	lBitAnd
	lEqual
	lLess
	lNamed // what the argument of a named operator binds at least as well as
	lShift
	lAdd
	lMul
	lBind
	lUnary
)

var opLevels = map[string]int{"..": lRange, "...": lRange, "||": lOr, "//": lOr, "&&": lAnd, "|": lBitOr, "^": lBitOr, "&": lBitAnd, "==": lEqual, "!=": lEqual, "<=>": lEqual, "eq": lEqual, "ne": lEqual, "cmp": lEqual, "~~": lEqual,
	"<": lLess, ">": lLess, "<=": lLess, ">=": lLess, "lt": lLess, "gt": lLess, "le": lLess, "ge": lLess, "isa": lLess, "<<": lShift, ">>": lShift, "+": lAdd, "-": lAdd, ".": lAdd, "*": lMul, "/": lMul, "%": lMul, "x": lMul, "=~": lBind, "!~": lBind}

// operator is the binary operator at this place, or "".
func (p *parser) operator() string {
	p.space()
	c := p.next(0)
	if letter(c) {
		w := p.nextWord()
		if c == 'x' && w != "x" {
			if n := strings.TrimLeft(w[1:], "0123456789"); n != "" {
				return ""
			}
			w = "x"
		}
		if opLevels[w] == 0 || p.fatAfter(len(w)) || w == "x" && p.next(1) == '=' && p.next(2) != '=' && p.next(2) != '~' {
			return ""
		}
		return w
	}
	r := p.src[p.i:min(p.i+4, len(p.src))]
	for n := min(3, len(r)); n > 0; n-- {
		o := r[:n]
		if opLevels[o] == 0 {
			continue
		}
		if n < len(r) && r[n] == '=' && strings.Contains(" || // && | ^ & << >> + - . * / % ", " "+o+" ") || strings.HasPrefix(r, "**") {
			return ""
		}
		return o
	}
	return ""
}

func (p *parser) binary(level int) *node {
	defer p.enter()()
	x := p.unary()
	for {
		o := p.operator()
		l := opLevels[o]
		if l < level || o == "" {
			return x
		}
		p.i += len(o)
		if o == "isa" {
			p.space()
			if w := p.ident(); w != "" {
				x = p.op("bin", o, x, p.constant(w))
				continue
			}
		}
		y := p.binary(l + 1)
		switch o {
		case "||":
			x = p.op("or", o, x, y)
		case "&&":
			x = p.op("and", o, x, y)
		case "//":
			x = p.op("dor", o, x, y)
		case "..", "...":
			x = p.op("range", o, x, y)
			x.i = p.in.flip()
		case "~~":
			panic(giveUp{"~~"})
		case "=~", "!~":
			switch {
			case (y.k == "match" || y.k == "subst" || y.k == "tr") && y.a[0] == nil:
				y.a[0] = x
				x = y
			default:
				m := p.at("match", x, y)
				m.v = &pattern{}
				x = m
			}
			if o == "!~" {
				x = p.at("not", x)
			}
		default:
			x = p.op("bin", o, x, y)
			x.v = p.integer
			if l == lEqual || l == lLess { // these do not chain
				if n := p.operator(); opLevels[n] == l && l == lEqual && (n == "<=>" || n == "cmp" || o == "<=>" || o == "cmp") {
					p.fail()
				} else if opLevels[n] == l {
					return p.chain(x, n)
				}
			}
		}
	}
}

// chain reads what follows a < b when that is another comparison: a < b <= c.
func (p *parser) chain(x *node, o string) *node {
	l := opLevels[o]
	for opLevels[o] == l && o != "" {
		p.i += len(o)
		y := p.binary(l + 1)
		x = p.op("and", "&&", x, p.op("bin", o, x.last(), y))
		o = p.operator()
	}
	return x
}

func (n *node) last() *node { return n.a[len(n.a)-1] }

func (p *parser) unary() *node {
	defer p.enter()()
	p.space()
	c, d := p.next(0), p.next(1)
	switch {
	case c == 0 && p.i >= len(p.src):
		p.fail()
	case c == '+' && d == '+', c == '-' && d == '-':
		p.i += 2
		return p.op("pre", p.src[p.i-1:p.i], p.unary())
	case c == '!' && d != '~':
		p.i++
		return p.at("not", p.unary())
	case c == '~' && d != '~':
		p.i++
		return p.at("inv", p.unary())
	case c == '\\':
		p.i++
		return p.at("ref", p.unary())
	case c == '-' && letter(d) && !word(p.next(2)) && strings.IndexByte("edfrwxszlopSbcugkRWXOtTBAMC", d) >= 0 && !p.fatAfter(2):
		p.i += 2
		n := p.op("filetest", string([]byte{d}))
		if p.ends() || strings.IndexByte("?=,.|&", p.next(0)) >= 0 && p.next(0) != 0 || p.operator() != "" && strings.IndexByte("<$@%-/&", p.next(0)) < 0 {
			if d == 't' {
				n.a = []*node{p.op("*", "main::STDIN")}
			} else {
				v := p.at("$")
				p.resolve(v, "$", "_")
				n.a = []*node{v}
			}
			return n
		}
		if w := p.nextWord(); w != "" && !strings.Contains(w, "::") && w == strings.ToUpper(w) && !digit(w[0]) && (w == "_" || !p.declared(w)) && p.src[min(p.i+len(w), len(p.src)-1)] != '(' {
			p.i += len(w)
			if n.a = []*node{p.op("*", p.handleName(w))}; w == "_" {
				n.a = nil
			}
			return n
		}
		n.a = []*node{p.unary()}
		return n
	case c == '-':
		p.i++
		if letter(d) {
			at := p.i
			if w := p.ident(); !p.declared(w) && p.next(0) != '(' && builtins[w] == nil && !strings.HasPrefix(p.src[p.i:], "::") && quoteWords[w] == 0 {
				return p.constant("-" + w)
			}
			p.i = at
		}
		return p.at("neg", p.power())
	case c == '+':
		p.i++
		return p.unary()
	}
	return p.power()
}

func (p *parser) power() *node {
	x := p.postfix(p.term())
	p.space()
	if r := p.src[p.i:]; strings.HasPrefix(r, "++") || strings.HasPrefix(r, "--") {
		p.i += 2
		x = p.op("post", r[:1], x)
	}
	if p.peek("**") && !p.peek("**=") {
		p.i += 2
		return p.op("bin", "**", x, p.unary())
	}
	return x
}

// postfix reads the subscripts and calls after a term.
func (p *parser) postfix(x *node) *node {
	for {
		p.space()
		r := p.src[p.i:]
		sub := x.k == "el" || x.k == "hel" || x.k == "callref" && x.i == 0
		arrow := strings.HasPrefix(r, "->")
		if arrow {
			r = strings.TrimLeft(r[2:], " \t\n\r")
		} else if !sub || r == "" || strings.IndexByte("[{(", r[0]) < 0 {
			return x
		}
		if arrow {
			p.i = len(p.src) - len(r)
		}
		if r == "" {
			p.fail()
		}
		switch {
		case r[0] == '[':
			p.i++
			x = p.at("el", p.at("@*", x), p.expr())
			p.want("]")
		case r[0] == '{':
			p.i++
			x = p.at("hel", p.at("%*", x), p.key())
		case r[0] == '(':
			p.i++
			x = p.at("callref", x, p.args(")"))
		case strings.HasPrefix(r, "@*"):
			p.i += 2
			x = p.at("@*", x)
		case strings.HasPrefix(r, "%*"):
			p.i += 2
			x = p.at("%*", x)
		case strings.HasPrefix(r, "$*"):
			p.i += 2
			x = p.at("$*", x)
		case strings.HasPrefix(r, "$#*"):
			p.i += 3
			x = p.at("$#", p.at("@*", x))
		case strings.HasPrefix(r, "@["):
			p.i += 2
			x = p.at("slice", p.at("@*", x), p.args("]"))
		case strings.HasPrefix(r, "@{"):
			p.i += 2
			x = p.at("hslice", p.at("%*", x), p.args("}"))
		case letter(r[0]) || r[0] == '$':
			n := p.op("method", "", x, nil)
			if r[0] == '$' {
				p.i++
				v := p.variable("$")
				p.named1(v, "$")
				n.a = append(n.a, v)
			} else {
				n.s = p.ident()
			}
			n.v = p.pkg
			if p.next(0) == '(' {
				p.i++
				n.a[1] = p.args(")")
			}
			x = n
		default:
			p.fail()
		}
	}
}

// args reads a list up to its closing bracket.
func (p *parser) args(end string) *node {
	n := p.at("list")
	if p.take(end) {
		return n
	}
	for p.take(",") {
	}
	if p.take(end) {
		return n
	}
	x := p.expr()
	p.want(end)
	if x.k == "list" {
		return x
	}
	n.a = []*node{x}
	return n
}

// key reads the subscript of a hash, where a bare word is a string.
func (p *parser) key() *node {
	p.space()
	j := p.i
	if j < len(p.src) && p.src[j] == '-' {
		j++
	}
	k := j
	for k < len(p.src) && word(p.src[k]) {
		k++
	}
	e := k
	for e < len(p.src) && strings.IndexByte(" \t\n\r", p.src[e]) >= 0 {
		e++
	}
	if k > j && letter(p.src[j]) && e < len(p.src) && p.src[e] == '}' {
		n := p.constant(p.src[p.i:k])
		p.i = e + 1
		return n
	}
	x := p.expr()
	p.want("}")
	if x.k == "list" { // $h{1,2}
		sep := p.at("$")
		p.resolve(sep, "$", ";")
		x = p.op("fn", "join", append([]*node{sep}, x.a...)...)
	}
	return x
}

// variable reads what comes after a sigil: a name, or what leads to the variable.
func (p *parser) variable(sigil string) *node {
	n := p.at(sigil)
	if sigil == "$" || sigil == "@" {
		p.blanks()
	}
	c := p.next(0)
	switch {
	case c == 0:
		p.fail()
	case c == '{':
		p.i++
		p.space()
		j := p.i
		if p.next(0) == '^' {
			p.i++
			name := "^" + p.nextWord()
			p.i += len(name) - 1
			p.want("}")
			n.s = "main::" + name
			return n
		}
		if name := p.ident(); name != "" && p.peek("}") {
			p.i++
			n.v = name
			return n
		} else if name != "" && p.inText && (p.next(0) == '[' || p.next(0) == '{') && builtins[name] == nil { // "${name[1]}"
			n.v = name
			x := p.subscript(n, sigil)
			p.want("}")
			return x
		}
		if d := p.nextWord(); d != "" && strings.Trim(d, "0123456789") == "" && p.src[min(len(p.src)-1, p.i+len(d))] == '}' {
			p.i += len(d) + 1
			n.v = d
			return n
		}
		if strings.IndexByte("&`'+!@/\\,;.0$<>()[]?|\"-:~=%", p.next(0)) >= 0 && p.next(1) == '}' {
			n.v = p.src[p.i : p.i+1]
			p.i += 2
			return n
		}
		for p.i = j - 1; p.src[p.i] != '{'; p.i-- { // there may be a space
		}
		inText := p.inText
		p.inText = false
		b := p.block()
		p.inText = inText
		if len(b.a) == 1 && b.i == 0 && strings.Contains(" $ el hel ref call callref method @* assign tern or i c my [] {} $* fn ", " "+b.a[0].k+" ") {
			b = b.a[0]
		} else {
			b = p.at("do", b)
		}
		n.k, n.a, n.v = sigil+"*", []*node{b}, p.refs
		return n
	case c == '$' && (word(p.next(1)) || p.next(1) == '$' || p.next(1) == '{' || p.next(1) == ':' && p.next(2) == ':'):
		p.i++
		x := p.variable("$")
		p.named1(x, "$")
		n.k, n.a, n.v = sigil+"*", []*node{x}, p.refs
		return n
	case digit(c):
		j := p.i
		for digit(p.next(0)) {
			p.i++
		}
		n.v = p.src[j:p.i]
	case word(c), c == ':' && p.next(1) == ':' && word(p.next(2)):
		if c == ':' {
			p.i += 2
			n.v = "main::" + p.ident()
		} else {
			n.v = p.ident()
		}
	case c == '^' && p.next(1) >= 'A' && p.next(1) <= '_':
		n.v = p.src[p.i : p.i+2]
		p.i += 2
	case sigil == "$" && strings.IndexByte("&`'+!@/\\,;.$<>()[]?|\"-:~=%", c) >= 0, sigil == "@" && (c == '-' || c == '+'), sigil == "%" && (c == '+' || c == '!' || c == '-'):
		n.v = p.src[p.i : p.i+1]
		p.i++
	default:
		p.fail()
	}
	return n
}

func (p *parser) blanks() {
	for !p.inText && (p.next(0) == ' ' || p.next(0) == '\t') {
		p.i++
	}
}

// named1 gives a variable that is not of something else its place.
func (p *parser) named1(n *node, sigil string) {
	if s, ok := n.v.(string); ok && n.a == nil {
		n.v = nil
		switch sigil + s {
		case "%SIG":
			p.in.allSignals()
		case "%!":
			p.in.allErrors()
		}
		p.resolve(n, sigil, s)
	}
}

// subscript reads the first subscript of a variable, which says what kind it is.
func (p *parser) subscript(x *node, sigil string) *node {
	simple := x.a == nil || x.k[0] != sigil[0] || len(x.k) == 1
	if !p.inText {
		j := p.i
		if p.blanks(); p.next(0) != '[' && p.next(0) != '{' {
			p.i = j
		}
	}
	as := func(k string) {
		if x.k == "el" || x.k == "hel" {
			return
		}
		if simple {
			p.named1(x, k)
		} else {
			x.k = k + "*"
		}
	}
	switch p.next(0) {
	case '[':
		p.i++
		as("@")
		if sigil == "@" {
			return p.at("slice", x, p.inner("]"))
		}
		inText := p.inText
		p.inText = false
		x = p.at("el", x, p.expr())
		p.inText = inText
		p.want("]")
	case '{':
		p.i++
		as("%")
		if sigil == "@" {
			return p.at("hslice", x, p.inner("}"))
		}
		inText := p.inText
		p.inText = false
		x = p.at("hel", x, p.key())
		p.inText = inText
	default:
		p.named1(x, sigil)
	}
	return x
}

func (p *parser) inner(end string) *node {
	inText := p.inText
	p.inText = false
	defer func() { p.inText = inText }()
	return p.args(end)
}

// dollar reads what a $ starts, with its first subscript.
func (p *parser) dollar() *node {
	p.i++
	if p.next(0) == '#' && (word(p.next(1)) || p.next(1) == '{' || p.next(1) == '$' || p.next(1) == ':') {
		p.i++
		x := p.variable("@")
		p.named1(x, "@")
		return p.at("$#", x)
	}
	return p.subscript(p.variable("$"), "$")
}

func (p *parser) term() *node {
	defer p.enter()()
	p.space()
	if p.i >= len(p.src) {
		p.fail()
	}
	c, d := p.src[p.i], p.next(1)
	switch {
	case c == '$':
		return p.dollar()
	case c == '@':
		p.i++
		return p.subscript(p.variable("@"), "@")
	case c == '%' && (word(d) || strings.IndexByte("{$:+!^- ", d) >= 0):
		p.i++
		x := p.variable("%")
		if n := p.next(0); (n == '{' || n == '[') && x.k != "%*" { // %h{...} gives keys and values
			k := map[byte]string{'{': "%", '[': "@"}[n]
			p.named1(x, k)
			p.i++
			return p.op("kvslice", k, x, p.args(map[byte]string{'{': "}", '[': "]"}[n]))
		}
		p.named1(x, "%")
		return x
	case c == '&' && d != '&':
		return p.ampersand()
	case c == '*' && (letter(d) || d == '{' || d == '$' || d == ':'):
		p.i++
		x := p.variable("*")
		if s, ok := x.v.(string); ok && x.a == nil {
			x.v, x.s = nil, p.full(s)
		}
		if x.k == "*" && p.next(0) == '{' {
			p.i++
			return p.at("globpart", x, p.key())
		}
		return x
	case c == '(':
		p.i++
		l := p.args(")")
		if p.space(); p.next(0) == '[' {
			p.i++
			return p.at("lslice", l, p.args("]"))
		}
		return p.at("paren", l)
	case c == '[':
		p.i++
		return p.at("[]", p.args("]"))
	case c == '{':
		p.i++
		return p.at("{}", p.args("}"))
	case c == '"', c == '\'', c == '`':
		return p.quoted(c, string([]byte{c}))
	case c == '/':
		return p.regex("m")
	case c == '?':
		p.fail()
	case c == '<':
		return p.angle()
	case digit(c) || c == '.' && digit(d):
		return p.number()
	case c == 'v' && digit(d) && !word(p.src[min(len(p.src)-1, p.i+len(p.nextWord()))]) && strings.Trim(p.nextWord()[1:], "0123456789") == "" && !p.fatAfter(len(p.nextWord())):
		p.i++
		return p.vstring()
	case letter(c), c == ':' && d == ':' && letter(p.next(2)):
		return p.word()
	case c == '-':
		return p.unary()
	}
	p.fail()
	return nil
}

func (p *parser) ampersand() *node {
	p.i++
	p.space()
	var n *node
	if p.next(0) == '$' || p.next(0) == '{' {
		var x *node
		if p.next(0) == '{' {
			x = p.at("do", p.block())
		} else {
			p.i++
			x = p.variable("$")
			p.named1(x, "$")
		}
		n = p.at("callref", x, nil)
	} else {
		name := p.ident()
		if strings.HasPrefix(p.src[p.i:], "::") {
			p.i += 2
			name = "main::" + p.ident()
		}
		if name == "" {
			p.fail()
		}
		n = p.op("call", p.full(name), nil)
	}
	n.i = 1 // with an ampersand
	if p.peek("(") {
		p.i++
		n.a[len(n.a)-1] = p.args(")")
	}
	return n
}

func (p *parser) vstring() *node {
	var b []byte
	for {
		n := 0
		for digit(p.next(0)) {
			n = min(n*10+int(p.next(0)-'0'), 1<<20)
			p.i++
		}
		b = append(b, chr(int64(n))...)
		if p.next(0) != '.' || !digit(p.next(1)) {
			break
		}
		p.i++
	}
	return p.constant(string(b))
}

func (p *parser) number() *node {
	r := p.src[p.i:]
	j := 0
	if len(r) > 1 && r[0] == '0' && (r[1]|0x20 == 'x' || r[1]|0x20 == 'b' || r[1]|0x20 == 'o' || digit(r[1]) || r[1] == '_') {
		for j = 1; j < len(r) && word(r[j]); j++ {
		}
		s := strings.ReplaceAll(r[:j], "_", "")
		v, err := strconv.ParseUint(s, 0, 64)
		if err != nil {
			p.i += j
			if len(s) > 1 && digit(s[1]) {
				p.bad("Illegal octal digit '%s' at %s line %d, at end of line", strings.TrimLeft(s, "01234567")[:1], p.file, p.line())
			}
			p.fail()
		}
		p.i += j
		return p.constant(unsigned(v))
	}
	float := false
	for ; j < len(r); j++ {
		if c := r[j]; c == '.' && !float && !strings.HasPrefix(r[j:], "..") && (j+1 >= len(r) || !letter(r[j+1]) || r[j+1]|0x20 == 'e') {
			float = true
		} else if c|0x20 == 'e' && j+1 < len(r) && (digit(r[j+1]) || j+2 < len(r) && (r[j+1] == '-' || r[j+1] == '+') && digit(r[j+2])) {
			float = true
			j++
		} else if !digit(c) && c != '_' {
			break
		}
	}
	if strings.Count(r[:j], ".") == 1 && j+1 < len(r) && r[j] == '.' && digit(r[j+1]) { // 127.0.0.1 without quotes
		return p.vstring()
	}
	s := strings.ReplaceAll(r[:j], "_", "")
	p.i += j
	n, _ := parseNum(s)
	if f, ok := n.(float64); ok {
		n = whole(f)
	}
	return p.constant(n)
}

// angle is <FH>, <$fh>, <> or a pattern for file names.
func (p *parser) angle() *node {
	if r := p.src[p.i:]; strings.HasPrefix(r, "<<") && len(r) > 3 && (r[2] == '"' || r[2] == '\'' || r[2] == '~' || letter(r[2])) {
		d := &heredoc{n: p.at("c")}
		p.i += 2
		if p.src[p.i] == '~' {
			d.indent = true
			p.i++
		}
		if c := p.src[p.i]; c == '"' || c == '\'' {
			s, _ := p.delimited()
			d.end, d.raw = s, c == '\''
		} else {
			d.end = p.nextWord()
			p.i += len(d.end)
		}
		p.docs = append(p.docs, d)
		return d.n
	}
	j := strings.IndexByte(p.src[p.i:], '>')
	if strings.HasPrefix(p.src[p.i:], "<<>>") {
		p.i += 4
		return p.op("read", "")
	}
	if j < 0 {
		p.bad("Unterminated <> operator at %s line %d.", p.file, p.line())
	}
	s := p.src[p.i+1 : p.i+j]
	line := p.line()
	p.i += j + 1
	name := strings.TrimPrefix(s, "$")
	for i := range len(name) {
		if !word(name[i]) && name[i] != ':' {
			return p.op("fn", "glob", p.inside(s, line, false))
		}
	}
	n := p.op("read", s)
	switch {
	case name != s:
		x := p.at("$")
		p.resolve(x, "$", name)
		n.a = []*node{x}
	case s == "STDIN" || s != "":
		n.a = []*node{p.op("*", p.handleName(s))}
	}
	return n
}

// handleName is the whole name of a file handle.
func (p *parser) handleName(s string) string { return p.full(s) }

// hashAhead guesses, as Perl does, whether a { where either could be starts a hash and not a block.
func (p *parser) hashAhead() bool {
	j := p.i + 1
	skip := func() {
		for j < len(p.src) && strings.IndexByte(" \t\n\r", p.src[j]) >= 0 {
			j++
		}
	}
	skip()
	if j >= len(p.src) {
		return false
	}
	switch c := p.src[j]; {
	case c == '}':
		return true
	case c == '"' || c == '\'':
		for j++; j < len(p.src) && p.src[j] != c; j++ {
			if p.src[j] == '\\' {
				j++
			}
		}
		j++
	case word(c):
		for j < len(p.src) && word(p.src[j]) {
			j++
		}
	default:
		return false
	}
	skip()
	return j < len(p.src) && (p.src[j] == ',' || strings.HasPrefix(p.src[j:], "=>"))
}
