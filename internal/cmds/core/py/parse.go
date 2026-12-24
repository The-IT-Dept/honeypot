package py

import (
	"strings"
)

// node is a piece of the program. a holds its parts, x what does not fit there.
type node struct {
	k         string
	s         string
	v         any
	a         []*node
	x         any
	line      int
	c0, c1    int
	m0, m1    int // the operator, for the marks under a line
	multiline bool
}

type params struct {
	names    []string
	defs     []*node // nil where there is no default
	star, kw string
	only     int // from here on by keyword only
}

type handler struct {
	typ  *node
	name string
	body *node
}

type parser struct {
	l        *lexer
	i        int
	depth    int
	fn       []*node // the functions being read, to know a generator
	loops    int
	colon    bool // what is being read has to have a colon next
	removing bool // names are read for del
}

func (p *parser) t() tok { return p.l.toks[p.i] }

func (p *parser) next() tok {
	t := p.l.toks[p.i]
	if t.k != 0 {
		p.i++
	}
	return t
}

func (p *parser) is(s string) bool {
	t := p.t()
	return (t.k == 'o' || t.k == 'k') && t.s == s
}

func (p *parser) take(s string) bool {
	if p.is(s) {
		p.i++
		return true
	}
	return false
}

func (p *parser) fail() {
	t := p.t()
	switch t.k {
	case '>':
		panic(&syntaxError{"IndentationError", "unexpected indent", t.line, len(p.l.lines[t.line-1]), len(p.l.lines[t.line-1])})
	case 0, '\n', '<':
		bad(t.line, t.c0, t.c0+1, "invalid syntax")
	}
	bad(t.line, t.c0, t.c1, "invalid syntax")
}

func (p *parser) want(s string) tok {
	if !p.is(s) {
		if t := p.t(); s == ":" && (p.colon || t.k == '\n' || t.k == 0) {
			bad(t.line, t.c0, max(t.c1, t.c0+1), "expected ':'")
		}
		p.fail()
	}
	return p.next()
}

func (p *parser) name() string {
	if p.t().k != 'n' {
		p.fail()
	}
	return p.next().s
}

func (p *parser) enter() func() {
	if p.depth++; p.depth > 150 {
		t := p.t()
		bad(t.line, t.c0, t.c1, "too many statically nested blocks")
	}
	return func() { p.depth-- }
}

func (p *parser) at(k string) *node {
	t := p.t()
	return &node{k: k, line: t.line, c0: t.c0, c1: t.c1}
}

// done sets the end of a node at the last token read.
func (p *parser) done(n *node) *node {
	if p.i > 0 {
		t := p.l.toks[p.i-1]
		if n.c1 = t.c1; t.line != n.line {
			n.multiline = true
		}
	}
	return n
}

func parse(src string) (*node, []string) {
	p := &parser{l: lex(src)}
	b := &node{k: "block"}
	for p.t().k != 0 {
		b.a = append(b.a, p.stmt()...)
	}
	return b, p.l.lines
}

func (p *parser) block(what string, line int) *node {
	defer p.enter()()
	p.colon = what == "function definition" || strings.HasPrefix(what, "'try") || strings.HasPrefix(what, "'else") || strings.HasPrefix(what, "'finally")
	p.want(":")
	p.colon = false
	b := p.at("block")
	if p.t().k != '\n' {
		b.a = p.simple()
		return b
	}
	p.next()
	if p.t().k != '>' {
		t := p.t()
		if t.k == 0 || t.k == '<' {
			panic(&syntaxError{"IndentationError", "expected an indented block after " + what + " on line " + pyInt(line), max(1, t.line), t.c0, t.c1})
		}
		panic(&syntaxError{"IndentationError", "expected an indented block after " + what + " on line " + pyInt(line), t.line, t.c0, t.c0 + 1})
	}
	p.next()
	for p.t().k != '<' && p.t().k != 0 {
		b.a = append(b.a, p.stmt()...)
	}
	p.next()
	return b
}

func (p *parser) stmt() []*node {
	defer p.enter()()
	n := p.at("")
	t := p.t()
	if t.k == '>' {
		p.fail()
	}
	if t.k == 'k' || t.s == "@" && t.k == 'o' {
		switch t.s {
		case "if":
			return []*node{p.ifStmt()}
		case "while":
			p.next()
			n.k = "while"
			c := p.condition(n.c0 + 6)
			n.a = []*node{c, p.loop("'while' statement", t.line), p.orElse()}
			return []*node{n}
		case "for":
			p.next()
			n.k = "for"
			to := p.targets()
			p.want("in")
			it := p.exprs()
			n.a = []*node{to, it, p.loop("'for' statement", t.line), p.orElse()}
			return []*node{n}
		case "def":
			return []*node{p.def()}
		case "class":
			p.next()
			n.k, n.s = "class", p.name()
			if p.take("(") {
				for !p.is(")") {
					n.a = append(n.a, p.arg())
					if !p.take(",") {
						break
					}
				}
				p.want(")")
			}
			loops := p.loops
			p.loops = 0
			n.x = p.block("class definition", t.line)
			p.loops = loops
			return []*node{n}
		case "@":
			p.next()
			d := p.named()
			p.end()
			s := p.stmt()
			if len(s) != 1 || s[0].k != "def" && s[0].k != "class" && s[0].k != "decorated" {
				p.fail()
			}
			n.k, n.s, n.a = "decorated", s[0].s, []*node{d, s[0]}
			return []*node{n}
		case "try":
			return []*node{p.try()}
		case "with":
			p.next()
			n.k = "with"
			paren := p.is("(") && p.withParen()
			for {
				i := &node{k: "item", a: []*node{p.expr(), nil}}
				if p.take("as") {
					i.a[1] = p.target()
				}
				if n.a = append(n.a, i); !p.take(",") || paren && p.is(")") {
					break
				}
			}
			if paren {
				p.want(")")
			}
			n.x = p.block("'with' statement", t.line)
			return []*node{n}
		case "async":
			p.next()
			return p.stmt()
		}
	}
	return p.simple()
}

// withParen looks whether the parenthesis after with holds items, not an expression, and takes it if so.
func (p *parser) withParen() bool {
	depth := 0
	for j := p.i; j < len(p.l.toks); j++ {
		switch t := p.l.toks[j]; {
		case t.k == 'o' && strings.Contains("([{", t.s):
			depth++
		case t.k == 'o' && strings.Contains(")]}", t.s):
			if depth--; depth == 0 {
				return false
			}
		case t.k == 'k' && t.s == "as" && depth == 1:
			p.next()
			return true
		}
	}
	return false
}

// condition reads what if and while test, which starts at a column.
func (p *parser) condition(at int) *node {
	c := p.named()
	if t := p.t(); p.take("=") {
		p.expr()
		bad(t.line, at, p.l.toks[p.i-1].c1, "invalid syntax. Maybe you meant '==' or ':=' instead of '='?")
	}
	return c
}

func (p *parser) loop(what string, line int) *node {
	p.loops++
	defer func() { p.loops-- }()
	return p.block(what, line)
}

// bound collects the names that running a node gives a value, which are local to the function it is in.
func bound(n *node, to map[string]bool) {
	var names func(n *node)
	names = func(n *node) {
		switch {
		case n == nil:
		case n.k == "name":
			to[n.s] = true
		case n.k == "tuple" || n.k == "list" || n.k == "star":
			for _, x := range n.a {
				names(x)
			}
		}
	}
	if n == nil {
		return
	}
	switch n.k {
	case "assign":
		for _, t := range n.a[1:] {
			names(t)
		}
	case "aug", "for", "del":
		names(n.a[0])
	case "item":
		names(n.a[1])
	case "walrus":
		to[n.s] = true
	case "import", "from":
		for _, a := range n.a {
			name, _ := a.v.(string)
			first, _, _ := strings.Cut(a.s, ".")
			to[or(name, first)] = true
		}
	case "def", "class", "decorated":
		to[n.s] = true
		return
	case "lambda", "gen", "listcomp", "setcomp", "dictcomp":
		return
	case "global", "nonlocal":
		for _, x := range n.x.([]string) {
			to[" "+x] = true
		}
	}
	for _, x := range n.a {
		bound(x, to)
	}
	switch x := n.x.(type) {
	case *node:
		bound(x, to)
	case []handler:
		for _, h := range x {
			if h.name != "" {
				to[h.name] = true
			}
			bound(h.body, to)
		}
	}
}

func (p *parser) ifStmt() *node {
	defer p.enter()()
	n := p.at("if")
	word := p.next()
	c := p.condition(n.c0 + len(word.s) + 1)
	n.a = []*node{c, p.block("'"+word.s+"' statement", word.line), nil}
	if p.is("elif") {
		n.a[2] = p.ifStmt()
	} else {
		n.a[2] = p.orElse()
	}
	return n
}

func (p *parser) orElse() *node {
	if line := p.t().line; p.take("else") {
		return p.block("'else' statement", line)
	}
	return nil
}

func (p *parser) try() *node {
	n := p.at("try")
	p.next()
	n.a = []*node{p.block("'try' statement", n.line), nil, nil}
	var hs []handler
	for line := p.t().line; p.take("except"); line = p.t().line {
		p.take("*")
		h := handler{}
		if !p.is(":") && p.t().k != '\n' {
			first := p.t()
			if h.typ = p.exprs(); h.typ.k == "tuple" && first.s != "(" {
				bad(first.line, first.c0, p.l.toks[p.i-1].c1, "multiple exception types must be parenthesized")
			}
			if p.take("as") {
				h.name = p.name()
			}
		}
		h.body = p.block("'except' statement", line)
		hs = append(hs, h)
	}
	n.x = hs
	n.a[1] = p.orElse()
	if line := p.t().line; p.take("finally") {
		n.a[2] = p.block("'finally' statement", line)
	} else if hs == nil {
		t := p.t()
		bad(t.line, t.c0, max(t.c1, t.c0+1), "expected 'except' or 'finally' block")
	}
	return n
}

func (p *parser) def() *node {
	n := p.at("def")
	p.next()
	n.s = p.name()
	p.want("(")
	n.x = p.params(")")
	p.want(")")
	if p.take("->") {
		p.expr()
	}
	p.fn = append(p.fn, n)
	loops := p.loops
	p.loops = 0
	n.a = []*node{p.block("function definition", n.line)}
	p.loops = loops
	p.fn = p.fn[:len(p.fn)-1]
	return n
}

func (p *parser) params(end string) *params {
	r := &params{only: -1}
	for !p.is(end) {
		switch {
		case p.take("**"):
			r.kw = p.name()
		case p.take("*"):
			if r.only = len(r.names); !p.is(",") {
				r.star = p.name()
			}
		case p.take("/"):
		default:
			name := p.t()
			r.names = append(r.names, p.name())
			if n := len(r.defs); n > 0 && r.defs[n-1] != nil && r.only < 0 && !p.is("=") && (!p.is(":") || end != ")") {
				bad(name.line, name.c0, name.c1, "parameter without a default follows parameter with a default")
			}
			r.defs = append(r.defs, nil)
			if end == ")" && p.take(":") {
				p.expr()
			}
			if p.take("=") {
				r.defs[len(r.defs)-1] = p.expr()
			}
		}
		if end == ")" && p.take(":") {
			p.expr()
		}
		if !p.take(",") {
			break
		}
	}
	return r
}

func (p *parser) end() {
	if p.t().k != '\n' && p.t().k != 0 {
		p.fail()
	}
	p.next()
}

// simple reads statements on one line.
func (p *parser) simple() []*node {
	var l []*node
	for {
		l = append(l, p.small())
		if !p.take(";") || p.t().k == '\n' {
			break
		}
	}
	p.end()
	return l
}

var augmented = map[string]string{"+=": "+", "-=": "-", "*=": "*", "/=": "/", "//=": "//", "%=": "%", "**=": "**", "&=": "&", "|=": "|", "^=": "^", ">>=": ">>", "<<=": "<<"}

func (p *parser) small() *node {
	n := p.at("")
	t := p.t()
	last := func() bool { return p.t().k == '\n' || p.t().k == 0 || p.is(";") }
	if t.k == 'k' {
		switch t.s {
		case "pass", "break", "continue":
			p.next()
			if n.k = t.s; p.loops == 0 && t.s != "pass" {
				bad(t.line, t.c0, t.c1, "%s", map[bool]string{true: "'break' outside loop", false: "'continue' not properly in loop"}[t.s == "break"])
			}
			return n
		case "return", "raise":
			p.next()
			if n.k = t.s; !last() {
				if t.s == "raise" {
					n.a = []*node{p.expr()}
				} else {
					n.a = []*node{p.exprs()}
				}
				if t.s == "raise" && p.take("from") {
					n.a = append(n.a, p.expr())
				}
			}
			if t.s == "return" && len(p.fn) == 0 {
				p.done(n)
				bad(n.line, n.c0, n.c1, "'return' outside function")
			}
			return p.done(n)
		case "assert":
			p.next()
			n.k, n.a = "assert", []*node{p.expr()}
			if p.take(",") {
				n.a = append(n.a, p.expr())
			}
			return p.done(n)
		case "del":
			p.next()
			p.removing = true
			n.k, n.a = "del", []*node{p.targets()}
			p.removing = false
			return p.done(n)
		case "global", "nonlocal":
			p.next()
			n.k = t.s
			names := []string{p.name()}
			for p.take(",") {
				names = append(names, p.name())
			}
			n.x = names
			return n
		case "import":
			p.next()
			n.k = "import"
			for {
				i := &node{k: "alias", s: p.dotted()}
				if p.take("as") {
					i.v = p.name()
				}
				if n.a = append(n.a, i); !p.take(",") {
					return p.done(n)
				}
			}
		case "from":
			p.next()
			n.k = "from"
			for p.take(".") || p.take("...") {
				n.s += "."
			}
			if !p.is("import") {
				n.s += p.dotted()
			}
			p.want("import")
			if p.take("*") {
				return p.done(n)
			}
			paren := p.take("(")
			for {
				i := &node{k: "alias", s: p.name()}
				if p.take("as") {
					i.v = p.name()
				}
				if n.a = append(n.a, i); !p.take(",") || paren && p.is(")") {
					break
				}
			}
			if paren {
				p.want(")")
			}
			return p.done(n)
		}
	}
	if t.k == 'n' && (t.s == "match" || t.s == "type" || t.s == "async") && p.l.toks[p.i+1].line == t.line && strings.IndexByte("n0sf", p.l.toks[p.i+1].k) >= 0 { // newer statements
		panic(giveUp{})
	}
	x := p.exprs()
	if x.k == "name" && (x.s == "print" || x.s == "exec") && !last() && (p.t().k == 's' || p.t().k == 'n' || p.t().k == '0' || p.t().k == 'f') {
		start := p.t()
		for !last() {
			start = p.next()
		}
		bad(x.line, x.c0, start.c1, "Missing parentheses in call to '%s'. Did you mean %s(...)?", x.s, x.s)
	}
	if t := p.t(); t.k == 'o' && augmented[t.s] != "" {
		p.next()
		n.k, n.s, n.a = "aug", augmented[t.s], []*node{x, p.exprs()}
		n.m0, n.m1 = t.c0, t.c1
		p.assignable(x)
		return p.done(n)
	}
	if p.is(":") && (x.k == "name" || x.k == "attr" || x.k == "index") { // an annotation
		p.next()
		p.expr()
		if !p.take("=") {
			n.k = "pass"
			return n
		}
		n.k, n.a = "assign", []*node{p.exprs(), x}
		return p.done(n)
	}
	if !p.is("=") {
		n.k, n.a = "expr", []*node{x}
		return p.done(n)
	}
	n.k, n.a = "assign", []*node{nil, x}
	for p.take("=") {
		p.assignable(n.a[len(n.a)-1])
		n.a = append(n.a, p.exprs())
	}
	n.a[0], n.a = n.a[len(n.a)-1], n.a[:len(n.a)-1]
	return p.done(n)
}

func (p *parser) assignable(x *node) {
	what := map[string]string{"call": "function call", "const": "literal", "bin": "expression", "cmp": "comparison", "bool": "expression", "fstr": "f-string expression", "tern": "conditional expression", "lambda": "lambda"}[x.k]
	switch x.k {
	case "name", "attr", "index", "star":
		return
	case "tuple", "list":
		for _, y := range x.a {
			p.assignable(y)
		}
		return
	case "const":
		if x.v == nil || x.v == true || x.v == false {
			what = repr(x.v)
			bad(x.line, x.c0, x.c1, "cannot assign to %s", what)
		}
	}
	if what == "" {
		what = "expression"
	}
	if p.removing {
		bad(x.line, x.c0, x.c1, "cannot delete %s", what)
	}
	bad(x.line, x.c0, x.c1, "cannot assign to %s here. Maybe you meant '==' instead of '='?", what)
}

func (p *parser) dotted() string {
	s := p.name()
	for p.take(".") {
		s += "." + p.name()
	}
	return s
}

func (p *parser) target() *node {
	x := p.unary()
	p.assignable(x)
	return x
}

func (p *parser) targets() *node {
	n := p.at("tuple")
	for {
		if p.is("*") {
			s := p.at("star")
			p.next()
			s.a = []*node{p.target()}
			n.a = append(n.a, s)
		} else {
			n.a = append(n.a, p.target())
		}
		if !p.take(",") {
			break
		}
		if p.is("in") || p.is("=") {
			return n
		}
	}
	if len(n.a) == 1 && n.a[0].k != "star" {
		return n.a[0]
	}
	return n
}

// exprs is an expression or a tuple without its parentheses.
func (p *parser) exprs() *node {
	n := p.at("tuple")
	if p.is("yield") {
		p.next()
		n.k = "yield"
		if len(p.fn) == 0 {
			bad(n.line, n.c0, n.c1, "'yield' outside function")
		}
		p.fn[len(p.fn)-1].v = true
		if p.take("from") {
			n.s = "from"
		}
		if p.t().k != '\n' && !p.is(")") && !p.is(";") {
			n.a = []*node{p.exprs()}
		}
		return p.done(n)
	}
	x := p.item()
	if !p.is(",") {
		return x
	}
	n.a = []*node{x}
	for p.take(",") {
		if t := p.t(); t.k == '\n' || t.k == 0 || t.k == 'o' && strings.Contains(")]}=:;", t.s) {
			break
		}
		n.a = append(n.a, p.item())
	}
	return p.done(n)
}

func (p *parser) item() *node {
	if p.is("*") {
		n := p.at("star")
		p.next()
		n.a = []*node{p.binary(3)}
		return p.done(n)
	}
	return p.named()
}

func (p *parser) named() *node {
	x := p.expr()
	if x.k == "name" && p.take(":=") {
		n := *x
		n.k, n.a = "walrus", []*node{p.expr()}
		return p.done(&n)
	}
	return x
}

func (p *parser) expr() *node {
	defer p.enter()()
	n := p.at("tern")
	if p.is("lambda") {
		p.next()
		n.k, n.s = "lambda", "<lambda>"
		n.x = p.params(":")
		if !p.is(":") {
			p.fail()
		}
		p.next()
		r := p.at("return")
		p.fn = append(p.fn, n)
		r.a = []*node{p.expr()}
		p.fn = p.fn[:len(p.fn)-1]
		n.a = []*node{{k: "block", a: []*node{r}}}
		return p.done(n)
	}
	x := p.binary(0)
	if !p.take("if") {
		return x
	}
	c := p.binary(0)
	if !p.is("else") {
		p.done(n)
		bad(n.line, n.c0, n.c1, "expected 'else' after 'if' expression")
	}
	p.next()
	n.a = []*node{c, x, p.expr()}
	return p.done(n)
}

// levels are the binary operators, loosest first. Comparisons are level 3 and not at 2.
var levels = [][]string{{"or"}, {"and"}, nil, nil, {"|"}, {"^"}, {"&"}, {"<<", ">>"}, {"+", "-"}, {"*", "/", "//", "%", "@"}}

func (p *parser) binary(level int) *node {
	defer p.enter()()
	n := p.at("")
	switch {
	case level == len(levels):
		return p.unary()
	case level == 2:
		if p.take("not") {
			n.k, n.a = "not", []*node{p.binary(2)}
			return p.done(n)
		}
		return p.binary(3)
	case level == 3:
		x := p.binary(4)
		n.k, n.a = "cmp", []*node{x}
		var os []string
		for {
			t := p.t()
			op := ""
			switch {
			case t.k == 'o' && strings.Contains(" == != < > <= >= ", " "+t.s+" "):
				op = t.s
			case p.is("in"):
				op = "in"
			case p.is("is"):
				op = "is"
			case p.is("not") && p.l.toks[p.i+1].s == "in" && p.l.toks[p.i+1].k == 'k':
				p.next()
				op = "not in"
			}
			if op == "" {
				break
			}
			if n.m0 == 0 {
				n.m0, n.m1 = t.c0, p.t().c1
			}
			p.next()
			if op == "is" && p.take("not") {
				op = "is not"
			}
			os = append(os, op)
			n.a = append(n.a, p.binary(4))
		}
		if os == nil {
			return x
		}
		n.x = os
		return p.done(n)
	}
	x := p.binary(level + 1)
	for {
		op := ""
		for _, o := range levels[level] {
			if p.is(o) {
				op = o
			}
		}
		if op == "" {
			return x
		}
		t := p.next()
		b := *n
		b.k, b.s, b.m0, b.m1 = "bin", op, t.c0, t.c1
		if level < 2 {
			b.k = "bool"
		}
		b.a = []*node{x, p.binary(level + 1)}
		x = p.done(&b)
	}
}

func (p *parser) unary() *node {
	defer p.enter()()
	n := p.at("un")
	if p.is("-") || p.is("+") || p.is("~") {
		n.s = p.next().s
		n.a = []*node{p.unary()}
		return p.done(n)
	}
	p.take("await")
	x := p.postfix()
	if t := p.t(); p.take("**") {
		n.k, n.s, n.m0, n.m1 = "bin", "**", t.c0, t.c1
		n.a = []*node{x, p.unary()}
		return p.done(n)
	}
	return x
}

func (p *parser) arg() *node {
	n := p.at("arg")
	switch {
	case p.take("**"):
		n.k, n.a = "kwstar", []*node{p.expr()}
	case p.is("*"):
		return p.item()
	case p.t().k == 'n' && p.l.toks[p.i+1].s == "=" && p.l.toks[p.i+1].k == 'o':
		n.k, n.s = "kw", p.next().s
		p.next()
		n.a = []*node{p.expr()}
	default:
		x := p.named()
		if p.is("for") || p.is("async") {
			return p.comp("gen", x, nil, n)
		}
		return x
	}
	return p.done(n)
}

func (p *parser) postfix() *node {
	n := p.at("")
	x := p.atom()
	for {
		b := *n
		b.m0 = p.t().c0
		switch {
		case p.take("("):
			b.k, b.a = "call", []*node{x}
			for !p.is(")") {
				before := p.i
				a := p.arg()
				if n := len(b.a); n > 1 && b.a[n-1].k == "kw" && a.k != "kw" && a.k != "kwstar" && a.k != "star" {
					t := p.t()
					bad(t.line, t.c0, t.c1, "positional argument follows keyword argument")
				}
				b.a = append(b.a, a)
				if !p.take(",") {
					if !p.is(")") && before < p.i {
						f, t := p.l.toks[before], p.t()
						if t.k == 'n' || t.k == 's' || t.k == '0' {
							bad(f.line, f.c0, t.c1, "invalid syntax. Perhaps you forgot a comma?")
						}
					}
					break
				}
			}
			p.want(")")
		case p.take("["):
			b.k, b.a = "index", []*node{x, p.subscript()}
			p.want("]")
		case p.take("."):
			b.k, b.a, b.s = "attr", []*node{x}, p.name()
		default:
			return x
		}
		x = p.done(&b)
		x.m1 = x.c1
	}
}

func (p *parser) subscript() *node {
	one := func() *node {
		n := p.at("slice")
		n.a = make([]*node, 3)
		stop := func() bool { return p.is(":") || p.is("]") || p.is(",") }
		if !stop() {
			n.a[0] = p.named()
		}
		if !p.is(":") {
			return n.a[0]
		}
		for i := 1; i < 3 && p.take(":"); i++ {
			if !stop() {
				n.a[i] = p.expr()
			}
		}
		return n
	}
	x := one()
	if x == nil {
		p.fail()
	}
	if !p.is(",") {
		return x
	}
	n := &node{k: "tuple", a: []*node{x}, line: x.line}
	for p.take(",") && !p.is("]") {
		if x = one(); x == nil {
			p.fail()
		}
		n.a = append(n.a, x)
	}
	return n
}

type clause struct {
	to, in *node
	ifs    []*node
}

func (p *parser) comp(kind string, x, val, n *node) *node {
	n.k, n.a = kind, []*node{x, val}
	var cs []clause
	for p.is("for") || p.is("async") {
		p.take("async")
		p.want("for")
		c := clause{to: p.targets()}
		p.want("in")
		c.in = p.binary(0)
		for p.take("if") {
			c.ifs = append(c.ifs, p.binary(0))
		}
		cs = append(cs, c)
	}
	n.x = cs
	return p.done(n)
}

func (p *parser) atom() *node {
	defer p.enter()()
	n := p.at("const")
	t := p.t()
	switch t.k {
	case 'n':
		p.next()
		n.k, n.s = "name", t.s
		return n
	case '0':
		p.next()
		n.v = t.v
		return n
	case 's', 'f':
		return p.str()
	case 'k':
		switch t.s {
		case "None", "True", "False":
			p.next()
			if t.s != "None" {
				n.v = t.s == "True"
			}
			return n
		}
	case 'o':
		switch t.s {
		case "...":
			p.next()
			n.v = ellipsis{}
			return n
		case "(":
			p.next()
			if p.take(")") {
				n.k = "tuple"
				return p.done(n)
			}
			x := p.exprs()
			if p.is("for") || p.is("async") {
				x = p.comp("gen", x, nil, n)
			}
			p.want(")")
			if x.k == "tuple" {
				x.c0 = n.c0
				p.done(x)
			}
			return x
		case "[":
			p.next()
			n.k = "list"
			for !p.is("]") {
				x := p.item()
				if p.is("for") || p.is("async") {
					p.comp("listcomp", x, nil, n)
					break
				}
				if n.a = append(n.a, x); !p.take(",") {
					break
				}
			}
			p.want("]")
			return p.done(n)
		case "{":
			p.next()
			n.k = "dict"
			for !p.is("}") {
				if p.take("**") {
					n.a = append(n.a, nil, p.binary(3))
				} else {
					x := p.item()
					if len(n.a) == 0 && !p.is(":") {
						n.k = "set"
					}
					if n.k == "set" {
						if p.is("for") {
							p.comp("setcomp", x, nil, n)
							break
						}
						n.a = append(n.a, x)
					} else {
						if !p.is(":") {
							t := p.l.toks[p.i-1]
							bad(t.line, t.c1-1, t.c1, "':' expected after dictionary key")
						}
						p.next()
						v := p.expr()
						if p.is("for") {
							p.comp("dictcomp", x, v, n)
							break
						}
						n.a = append(n.a, x, v)
					}
				}
				if !p.take(",") {
					break
				}
			}
			p.want("}")
			return p.done(n)
		}
	}
	p.fail()
	return nil
}

// str reads adjacent literals as one.
func (p *parser) str() *node {
	n := p.at("const")
	s, bytes := "", p.t().bytes
	var parts []*node
	for p.t().k == 's' || p.t().k == 'f' {
		t := p.next()
		if t.bytes != bytes {
			bad(n.line, n.c0, t.c1, "cannot mix bytes and nonbytes literals")
		}
		if t.k == 's' {
			s += t.s
			parts = append(parts, &node{k: "const", v: t.s})
			continue
		}
		n.k = "fstr"
		parts = append(parts, p.fstring(t.s, t.ok, t, 0)...)
	}
	p.done(n)
	if n.k == "fstr" {
		n.a = parts
	} else if n.v = s; bytes {
		n.v = Bytes(s)
	}
	return n
}

// fstring splits the body of an f-string into constants and fields.
func (p *parser) fstring(s string, raw bool, t tok, depth int) (l []*node) {
	if depth > 3 {
		bad(t.line, t.c0, t.c1, "f-string: expressions nested too deeply")
	}
	lit := ""
	flush := func() {
		if lit != "" {
			if !raw {
				lit = unescape(lit, false, t.line, t.c0)
			}
			l = append(l, &node{k: "const", v: lit})
			lit = ""
		}
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c == '{' || c == '}') && i+1 < len(s) && s[i+1] == c && depth == 0 {
			lit += string(c)
			i++
			continue
		}
		if c == '}' {
			bad(t.line, t.c0, t.c1, "f-string: single '}' is not allowed")
		}
		if c != '{' {
			lit += string([]byte{c})
			continue
		}
		flush()
		j, open := i+1, 0
		var q byte
		for ; j < len(s); j++ {
			c := s[j]
			if q != 0 {
				if c == q {
					q = 0
				}
				continue
			}
			if c == '"' || c == '\'' {
				q = c
			} else if strings.IndexByte("([{", c) >= 0 {
				open++
			} else if open > 0 && strings.IndexByte(")]}", c) >= 0 {
				open--
			} else if open == 0 && (c == '}' || c == ':' || c == '!' && j+1 < len(s) && s[j+1] != '=') {
				break
			}
		}
		if j >= len(s) {
			bad(t.line, t.c0, t.c1, "f-string: expecting '}'")
		}
		src := s[i+1 : j]
		if strings.TrimSpace(src) == "" {
			bad(t.line, t.c0, t.c1, "f-string: valid expression required before '%c'", s[j])
		}
		f := &node{k: "field", line: t.line}
		if e := strings.TrimRight(src, " "); strings.HasSuffix(e, "=") && !strings.HasSuffix(e, "==") {
			l = append(l, &node{k: "const", v: src})
			src = e[:len(e)-1]
			f.s = "r"
		}
		sub := &parser{l: lex("(" + src + ")"), fn: p.fn, depth: p.depth, loops: p.loops}
		x := sub.exprs()
		if sub.t().k != '\n' {
			bad(t.line, t.c0, t.c1, "f-string: invalid syntax")
		}
		relocate(x, t)
		if s[j] == '!' && j+2 < len(s) {
			f.s = s[j+1 : j+2]
			j += 2
		}
		var spec *node
		if s[j] == ':' {
			k, open := j+1, 0
			for ; k < len(s) && (s[k] != '}' || open > 0); k++ {
				switch s[k] {
				case '{':
					open++
				case '}':
					open--
				}
			}
			spec = &node{k: "fstr", a: p.fstring(s[j+1:k], raw, t, depth+1)}
			if j = k; f.s == "r" && strings.HasSuffix(strings.TrimRight(s[i+1:j], " "), "=") {
				f.s = ""
			}
		}
		if j >= len(s) || s[j] != '}' {
			bad(t.line, t.c0, t.c1, "f-string: expecting '}'")
		}
		f.a = []*node{x, spec}
		l = append(l, f)
		i = j
	}
	flush()
	return l
}

func relocate(n *node, t tok) {
	if n == nil {
		return
	}
	n.line, n.c0, n.c1, n.m0, n.m1 = t.line, t.c0, t.c1, 0, 0
	for _, c := range n.a {
		relocate(c, t)
	}
}
