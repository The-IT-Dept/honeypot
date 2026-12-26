package js

import (
	"slices"
	"strings"
)

// The kinds of nodes.
const (
	nConst    = iota // v
	nTemplate        // l what is filled in, t the texts
	nTagged          // a the function, b the template
	nRegex           // s, t[0] the flags
	nIdent
	nThis
	nSuper
	nTarget
	nMeta
	nArray  // l, with nil for holes
	nObject // l of nProp
	nProp   // s or a the name, b the value, k 'v' 'g' 's' 'm' or '.'
	nFunc
	nClass // s, a what it extends, l of nMember
	nMember
	nUnary
	nUpdate // s, a, k is 1 before the operand
	nBinary
	nLogic
	nAssign
	nCond
	nCall // a, l, k is 1 for ?.
	nNew
	nDot   // a.s
	nIndex // a[b]
	nPrivate
	nPrivateIn
	nChain // a, where ?. ends
	nSeq
	nSpread
	nYield
	nAwait
	nImport
	nParen // while it may still be the head of an arrow function
	nArrayPat
	nObjectPat
	nDefault // a = b
	nVar     // s, l of nDecl
	nDecl
	nExpr
	nBlock
	nIf
	nFor
	nForIn
	nForOf
	nWhile
	nDo
	nReturn
	nBreak
	nContinue
	nThrow
	nTry
	nSwitch
	nCase
	nLabel
	nEmpty
	nImportDecl
	nExport
)

type node struct {
	op         int
	at, to     int
	from       int // where the expression starts that a call has at its end
	s          string
	v          any
	a, b, c, d *node
	l          []*node
	t          []any
	fn         *fnode
	k          byte
	static     bool
	funcs      bool // there are functions in it, which may hold on to its variables
}

type fnode struct {
	name                                       string
	params, body                               []*node
	at, to                                     int
	arrow, async, gen, method, strict          bool
	short                                      bool // the body is an expression
	args, plain, class, derived, field, module bool
}

type parser struct {
	in     *Interp
	src    *source
	i      int // where to read on
	t      token
	last   int // where the token before ended
	n      int
	depth  int
	fn     *fnode
	made   int // functions so far
	cover  int // where {a = 1} was, which only a pattern may have
	noIn   bool
	module bool
	// wrapped is that of a file, which is the body of a function to node.
	wrapped bool
	labels  []string
	loops   int
	breaks  int
	ends    bool // the body that was read has a bracket behind it
}

const maxNest = 700

func (p *parser) node(op, at int) *node {
	p.in.charge(208)
	p.in.fixed += 208
	return &node{op: op, at: at}
}

func (p *parser) deeper() func() {
	if p.depth++; p.depth > maxNest {
		panic(p.in.rangeError("Maximum call stack size exceeded"))
	}
	return func() { p.depth-- }
}

// parse reads a whole program.
func (in *Interp) parse(src *source, module bool, params ...string) (f *fnode, err *syntax) {
	fixed := in.fixed
	defer func() {
		in.fixed = fixed // the nodes are garbage once there is code
		if x := recover(); x != nil {
			s, ok := x.(syntax)
			if !ok {
				panic(x)
			}
			f, err = nil, &s
		}
	}()
	p := &parser{in: in, src: src, module: module, wrapped: len(params) > 0, cover: -1}
	f = &fnode{to: len(src.text), strict: module, async: module, module: module, plain: true}
	for _, s := range params {
		n := p.node(nIdent, 0)
		n.s = s
		f.params = append(f.params, n)
	}
	p.fn = f
	p.next()
	f.body = p.body(tEnd)
	return f, nil
}

func (p *parser) is(s string) bool {
	return p.t.s == s && (p.t.kind == tPunct || p.t.kind == tWord && !p.t.esc)
}
func (p *parser) named(s string) bool { return p.t.kind == tName && p.t.s == s && !p.t.esc }

func (p *parser) take(s string) bool {
	if p.is(s) {
		p.next()
		return true
	}
	return false
}

func (p *parser) want(s string) {
	if !p.take(s) {
		panic(p.unexpected())
	}
}

func (p *parser) unexpected() syntax {
	t := p.t
	switch t.kind {
	case tEnd:
		return p.bad("Unexpected end of input", t.at, t.at)
	case tNum:
		return p.bad("Unexpected number", t.at, t.to)
	case tStr:
		return p.bad("Unexpected string", t.at, t.to)
	case tTemplate:
		return p.bad("Unexpected template string", t.at, t.to)
	case tName, tPrivate:
		if t.s == "let" || t.s == "static" || t.s == "yield" {
			return p.bad("Unexpected strict mode reserved word", t.at, t.to)
		}
		return p.bad(p.stray(t.s), t.at, t.to)
	}
	return p.bad("Unexpected token '"+t.s+"'", t.at, t.to)
}

func (p *parser) semi() {
	if p.take(";") || p.is("}") || p.t.kind == tEnd || p.t.nl {
		return
	}
	panic(p.unexpected())
}

// peek is the token after this one.
func (p *parser) peek() token {
	i := p.i
	t := p.scan()
	p.i = i
	return t
}

func (p *parser) body(end int) (l []*node) {
	first := true
	for {
		if end == tEnd && p.t.kind == tEnd || end != tEnd && p.is("}") {
			return l
		}
		if first && p.t.kind == tStr {
			if t := p.src.text[p.t.at:p.t.to]; (t == `"use strict"` || t == `'use strict'`) && !p.fn.strict {
				p.fn.strict = true
			}
		} else {
			first = false
		}
		l = append(l, p.statement())
	}
}

func (p *parser) isLet() bool {
	if !p.named("let") {
		return false
	}
	t := p.peek()
	return t.kind == tName || t.kind == tPunct && (t.s == "[" || t.s == "{")
}

func (p *parser) statement() *node {
	defer p.deeper()()
	at := p.t.at
	switch {
	case p.is("{"):
		return p.block()
	case p.is(";"):
		p.next()
		return p.node(nEmpty, at)
	case p.is("var"), p.is("const"), p.isLet():
		n := p.vars(false)
		p.semi()
		return n
	case p.is("function"):
		return p.function(true)
	case p.named("async"):
		if t := p.peek(); t.kind == tWord && t.s == "function" && !t.nl {
			return p.function(true)
		}
	case p.is("class"):
		return p.class(true)
	case p.is("if"):
		p.next()
		n := p.node(nIf, at)
		p.want("(")
		n.a = p.expr()
		p.want(")")
		n.b = p.statement()
		if p.take("else") {
			n.c = p.statement()
		}
		return n
	case p.is("for"):
		return p.loop()
	case p.is("while"):
		p.next()
		n := p.node(nWhile, at)
		made := p.made
		p.want("(")
		n.a = p.expr()
		p.want(")")
		n.b = p.inside()
		n.funcs = p.made > made
		return n
	case p.is("do"):
		p.next()
		n := p.node(nDo, at)
		made := p.made
		n.b = p.inside()
		p.want("while")
		p.want("(")
		n.a = p.expr()
		p.want(")")
		p.take(";")
		n.funcs = p.made > made
		return n
	case p.is("return"):
		if p.top() && !p.wrapped {
			panic(p.bad("Illegal return statement", at, p.t.to))
		}
		p.next()
		n := p.node(nReturn, at)
		if !p.is(";") && !p.is("}") && p.t.kind != tEnd && !p.t.nl {
			n.a = p.expr()
		}
		p.semi()
		return n
	case p.is("break"), p.is("continue"):
		n := p.node(nBreak, at)
		word := p.t
		if p.is("continue") {
			n.op = nContinue
		}
		p.next()
		if p.t.kind == tName && !p.t.nl {
			n.s = p.t.s
			if !slices.Contains(p.labels, n.s) {
				panic(p.bad("Undefined label '"+n.s+"'", p.t.at, p.t.to))
			}
			p.next()
		} else if p.loops == 0 && (n.op == nContinue || p.breaks == 0) {
			panic(p.bad(map[bool]string{true: "Illegal continue statement: no surrounding iteration statement", false: "Illegal break statement"}[n.op == nContinue], word.at, word.to))
		}
		p.semi()
		return n
	case p.is("throw"):
		p.next()
		if p.t.nl {
			panic(p.bad("Illegal newline after throw", p.t.at, p.t.to))
		}
		n := p.node(nThrow, at)
		n.a = p.expr()
		p.semi()
		return n
	case p.is("try"):
		p.next()
		n := p.node(nTry, at)
		n.a = p.block()
		if p.take("catch") {
			if p.take("(") {
				n.b = p.target()
				p.want(")")
			}
			n.c = p.block()
		}
		if p.take("finally") {
			n.d = p.block()
		}
		if n.c == nil && n.d == nil {
			panic(p.bad("Missing catch or finally after try", p.t.at, p.t.to))
		}
		return n
	case p.is("switch"):
		p.next()
		n := p.node(nSwitch, at)
		p.want("(")
		n.a = p.expr()
		p.want(")")
		p.want("{")
		p.breaks++
		for !p.take("}") {
			c := p.node(nCase, p.t.at)
			if p.take("case") {
				c.a = p.expr()
			} else {
				p.want("default")
			}
			p.want(":")
			for !p.is("case") && !p.is("default") && !p.is("}") {
				c.l = append(c.l, p.statement())
			}
			n.l = append(n.l, c)
		}
		p.breaks--
		return n
	case p.is("debugger"):
		p.next()
		p.semi()
		return p.node(nEmpty, at)
	case p.is("import"):
		if t := p.peek(); t.kind != tPunct || t.s != "(" && t.s != "." {
			return p.imports()
		}
	case p.is("export"):
		return p.exports()
	case p.is("with"):
		if p.fn.strict {
			panic(p.bad("Strict mode code may not include a with statement", p.t.at, p.t.to))
		}
		p.in.unknown("with")
		panic(p.unexpected())
	case p.t.kind == tName:
		if t := p.peek(); t.kind == tPunct && t.s == ":" {
			n := p.node(nLabel, at)
			n.s = p.t.s
			p.next()
			p.next()
			p.labels = append(p.labels, n.s)
			n.a = p.statement()
			p.labels = p.labels[:len(p.labels)-1]
			return n
		}
	}
	n := p.node(nExpr, at)
	n.a = p.expr()
	if p.t.kind != tPunct && !p.t.nl && p.t.kind != tEnd && n.a.op == nIdent && n.a.s == "await" {
		panic(syntax{msg: "await is only valid in async functions and the top level bodies of modules", at: n.a.at, to: n.a.at + 5, module: true})
	}
	p.semi()
	return n
}

func (p *parser) inside() *node {
	p.loops++
	defer func() { p.loops-- }()
	return p.statement()
}

func (p *parser) block() *node {
	n := p.node(nBlock, p.t.at)
	p.want("{")
	for !p.is("}") {
		if p.t.kind == tEnd {
			panic(p.unexpected())
		}
		n.l = append(n.l, p.statement())
	}
	p.next()
	return n
}

func (p *parser) vars(loop bool) *node {
	n := p.node(nVar, p.t.at)
	n.s = p.t.s
	p.next()
	for {
		d := p.node(nDecl, p.t.at)
		d.a = p.target()
		if p.take("=") {
			d.b = p.assign()
			nameIt(d.b, d.a)
		} else if !loop || !p.is("in") && !p.named("of") {
			if d.a.op != nIdent {
				panic(p.bad("Missing initializer in destructuring declaration", d.at, p.last))
			}
			if n.s == "const" {
				panic(p.bad("Missing initializer in const declaration", p.t.at, p.t.to))
			}
		}
		n.l = append(n.l, d)
		if !p.take(",") {
			return n
		}
	}
}

// nameIt gives a function without a name that of what it is put in.
func nameIt(v, to *node) {
	if to.op == nIdent {
		nameAs(v, to.s)
	}
}

func nameAs(v *node, s string) {
	switch {
	case v == nil:
	case v.op == nFunc && v.fn.name == "":
		v.s = s
	case v.op == nClass && v.s == "":
		v.t = []any{s}
	}
}

func (p *parser) loop() *node {
	at := p.t.at
	made := p.made
	p.next()
	wait := false
	if p.named("await") {
		if !p.fn.async {
			panic(syntax{msg: "Unexpected reserved word", at: p.t.at, to: p.t.at + 5, module: p.top()})
		}
		wait = true
		p.next()
	}
	p.want("(")
	var first *node
	p.noIn = true
	switch {
	case p.is(";"):
	case p.is("var"), p.is("const"), p.isLet():
		first = p.vars(true)
	default:
		first = p.expr()
	}
	p.noIn = false
	if p.is("in") || p.named("of") {
		n := p.node(nForIn, at)
		if p.named("of") {
			n.op = nForOf
		}
		p.next()
		if first.op != nVar {
			first = p.pattern(first)
		} else if len(first.l) != 1 {
			panic(p.bad("Invalid left-hand side in for-loop: Must have a single binding.", first.at, p.last))
		}
		n.a = first
		if n.static = wait; n.op == nForOf {
			n.b = p.assign()
		} else {
			n.b = p.expr()
		}
		p.want(")")
		n.c = p.inside()
		n.funcs = p.made > made
		return n
	}
	n := p.node(nFor, at)
	if n.a = first; first != nil && first.op != nVar {
		p.real()
	}
	p.want(";")
	if !p.is(";") {
		n.b = p.expr()
	}
	p.want(";")
	if !p.is(")") {
		n.c = p.expr()
	}
	p.want(")")
	n.d = p.inside()
	n.funcs = p.made > made
	return n
}

// real fails for {a = 1}, once it is clear that it is no pattern.
func (p *parser) real() {
	if p.cover >= 0 {
		panic(p.bad("Invalid shorthand property initializer", p.cover, p.cover+1))
	}
}

func (p *parser) expr() *node {
	n := p.assign()
	if !p.is(",") {
		return n
	}
	s := p.node(nSeq, n.at)
	s.l = append(s.l, n)
	for p.take(",") {
		s.l = append(s.l, p.assign())
	}
	return s
}

const assigns = " = += -= *= /= %= **= <<= >>= >>>= &= |= ^= &&= ||= ??= "

func (p *parser) assign() *node {
	defer p.deeper()()
	at := p.t.at
	if p.named("yield") && p.fn.gen {
		n := p.node(nYield, at)
		p.next()
		if p.t.nl || p.is(")") || p.is("]") || p.is("}") || p.is(",") || p.is(";") || p.is(":") || p.t.kind == tEnd || p.is("in") {
			return n
		}
		if p.is("*") {
			n.k = '*'
			p.next()
		}
		n.a = p.assign()
		return n
	}
	if p.named("async") {
		if t := p.peek(); !t.nl && t.kind == tName {
			i, old := p.i, p.t
			p.next()
			x := p.ident()
			if p.is("=>") {
				return p.arrow([]*node{x}, at, true)
			}
			p.i, p.t = i, old
		}
	}
	cover := p.cover
	p.cover = -1
	n := p.cond()
	if p.is("=>") && !p.t.nl {
		switch {
		case n.op == nIdent:
			p.cover = cover
			return p.arrow([]*node{n}, at, false)
		case n.op == nParen:
			p.cover = cover
			return p.arrow(n.l, at, false)
		case n.op == nCall && n.a.op == nIdent && n.a.s == "async" && n.a.to == 5:
			p.cover = cover
			return p.arrow(n.l, at, true)
		}
		panic(p.bad("Malformed arrow function parameter list", at, p.last))
	}
	if n.op == nParen {
		n = p.unparen(n)
	}
	if p.t.kind == tPunct && strings.HasSuffix(p.t.s, "=") && strings.Contains(assigns, " "+p.t.s+" ") {
		a := p.node(nAssign, p.t.at)
		a.s = p.t.s
		switch {
		case a.s == "=" && (n.op == nArray || n.op == nObject):
			p.cover = -1
			n = p.pattern(n)
		case n.op != nIdent && n.op != nDot && n.op != nIndex && n.op != nPrivate:
			panic(p.bad("Invalid left-hand side in assignment", at, p.last))
		}
		p.next()
		a.a = n
		a.b = p.assign()
		nameIt(a.b, n)
		n = a
	}
	if p.cover < 0 {
		p.cover = cover
	}
	return n
}

// unparen is what was in brackets when no arrow follows.
func (p *parser) unparen(n *node) *node {
	if len(n.l) == 0 || n.static {
		panic(p.unexpected())
	}
	p.real()
	if len(n.l) == 1 {
		x := n.l[0]
		if x.op == nSpread {
			panic(p.bad("Unexpected token '...'", x.at, x.at+3))
		}
		if x.op == nArray || x.op == nObject || x.op == nFunc || x.op == nClass || x.op == nChain { // no pattern, and not named after its variable
			s := p.node(nSeq, x.at)
			s.l = []*node{x}
			return s
		}
		return x
	}
	s := p.node(nSeq, n.at)
	s.l = n.l
	return s
}

func (p *parser) arrow(params []*node, at int, async bool) *node {
	n := p.node(nFunc, at)
	f := &fnode{arrow: true, async: async, strict: p.fn.strict, at: at}
	for i, x := range params {
		if x.op == nSpread {
			if i != len(params)-1 {
				panic(p.bad("Rest parameter must be last formal parameter", x.at, x.to))
			}
			r := p.node(nSpread, x.at)
			r.a = p.pattern(x.a)
			f.params = append(f.params, r)
			continue
		}
		f.params = append(f.params, p.pattern(x))
	}
	p.cover = -1
	n.fn = f
	p.want("=>")
	p.function2(f, func() {
		if p.is("{") {
			p.next()
			f.body = p.body(tPunct)
			f.to = p.t.to
			p.ends = true
			return
		}
		f.short = true
		f.body = []*node{p.assign()}
		f.to = p.last
	})
	return n
}

// function2 reads what is inside a function.
func (p *parser) function2(f *fnode, read func()) {
	outer, labels, loops, breaks, ends, noIn := p.fn, p.labels, p.loops, p.breaks, p.ends, p.noIn
	p.fn, p.labels, p.loops, p.breaks, p.ends = f, nil, 0, 0, false
	if !f.arrow || !f.short {
		p.noIn = false
	}
	read()
	last := p.ends
	p.fn, p.labels, p.loops, p.breaks, p.ends, p.noIn = outer, labels, loops, breaks, ends, noIn
	p.made++
	if f.arrow {
		outer.args = outer.args || f.args
	}
	if last {
		p.want("}")
	}
}

// pattern makes what was read as an expression into what is assigned to.
func (p *parser) pattern(n *node) *node {
	defer p.deeper()()
	switch n.op {
	case nIdent, nDot, nIndex, nPrivate, nArrayPat, nObjectPat, nDefault:
		return n
	case nParen:
		return p.pattern(p.unparen(n))
	case nAssign:
		if n.s == "=" {
			x := *n
			x.op, x.a = nDefault, p.pattern(n.a)
			nameIt(x.b, x.a)
			return &x
		}
	case nArray:
		x := *n
		x.op, x.l = nArrayPat, slices.Clone(n.l)
		for i, e := range x.l {
			switch {
			case e == nil:
			case e.op == nSpread:
				r := *e
				r.a = p.pattern(e.a)
				x.l[i] = &r
			default:
				x.l[i] = p.pattern(e)
			}
		}
		return &x
	case nObject:
		x := *n
		x.op, x.l = nObjectPat, slices.Clone(n.l)
		for i, e := range x.l {
			if e.k != 'v' && e.k != '.' {
				panic(p.bad("Invalid destructuring assignment target", e.at, e.at+1))
			}
			r := *e
			r.b = p.pattern(e.b)
			x.l[i] = &r
		}
		return &x
	}
	panic(p.bad("Invalid destructuring assignment target", n.at, max(n.to, p.last)))
}

// target is a name or a pattern in a declaration.
func (p *parser) target() *node {
	if p.is("[") || p.is("{") {
		n := p.primary()
		p.cover = -1
		return p.pattern(n)
	}
	return p.ident()
}

func (p *parser) ident() *node {
	if p.t.kind != tName || p.fn.strict && (p.t.s == "let" || p.t.s == "static" || p.t.s == "yield") {
		panic(p.unexpected())
	}
	n := p.node(nIdent, p.t.at)
	n.s, n.to = p.t.s, p.t.to
	p.next()
	return n
}

var levels = map[string]int{
	"??": 1, "||": 1, "&&": 2, "|": 3, "^": 4, "&": 5, "==": 6, "!=": 6, "===": 6, "!==": 6, "<": 7, ">": 7, "<=": 7, ">=": 7, "instanceof": 7, "in": 7,
	"<<": 8, ">>": 8, ">>>": 8, "+": 9, "-": 9, "*": 10, "/": 10, "%": 10, "**": 11,
}

func (p *parser) cond() *node {
	n := p.binary(1)
	if !p.is("?") {
		return n
	}
	if n.op == nParen {
		n = p.unparen(n)
	}
	p.next()
	c := p.node(nCond, n.at)
	c.a = n
	noIn := p.noIn
	p.noIn = false
	c.b = p.assign()
	p.noIn = noIn
	p.want(":")
	c.c = p.assign()
	return c
}

func (p *parser) binary(least int) *node {
	var n *node
	if p.t.kind == tPrivate {
		n = p.node(nPrivateIn, p.t.at)
		n.s = p.t.s
		p.next()
		p.want("in")
		n.a = p.binary(8)
	} else {
		n = p.unary()
	}
	for {
		lv := 0
		if p.t.kind == tPunct || p.t.kind == tWord && !p.t.esc {
			lv = levels[p.t.s]
		}
		if lv < least || lv == 0 || p.noIn && p.t.s == "in" {
			return n
		}
		if n.op == nParen {
			n = p.unparen(n)
		}
		b := p.node(nBinary, p.t.at)
		b.s = p.t.s
		p.next()
		if lv == 11 {
			if n.op == nUnary {
				panic(p.bad("Unary operator used immediately before exponentiation expression. Parenthesis must be used to disambiguate operator precedence", n.at, p.last))
			}
			b.b = p.binary(11)
		} else {
			b.b = p.binary(lv + 1)
		}
		if b.b.op == nParen {
			b.b = p.unparen(b.b)
		}
		if b.a = n; b.s == "&&" || b.s == "||" || b.s == "??" {
			b.op = nLogic
		}
		n = b
	}
}

func (p *parser) unary() *node {
	defer p.deeper()()
	at := p.t.at
	single := func() *node {
		n := p.unary()
		if n.op == nParen {
			n = p.unparen(n)
		}
		return n
	}
	if p.t.kind == tPunct && (p.t.s == "!" || p.t.s == "-" || p.t.s == "+" || p.t.s == "~") || p.is("typeof") || p.is("void") || p.is("delete") {
		n := p.node(nUnary, at)
		n.s = p.t.s
		p.next()
		if n.a = single(); n.s == "delete" && n.a.op == nIdent && p.fn.strict {
			panic(p.bad("Delete of an unqualified identifier in strict mode.", n.a.at, n.a.to))
		}
		return n
	}
	if p.is("++") || p.is("--") {
		n := p.node(nUpdate, at)
		n.s, n.k = p.t.s, 1
		p.next()
		if n.a = single(); n.a.op != nIdent && n.a.op != nDot && n.a.op != nIndex && n.a.op != nPrivate {
			panic(p.bad("Invalid left-hand side expression in prefix operation", n.a.at, p.last))
		}
		return n
	}
	if p.named("await") {
		if p.fn.async {
			n := p.node(nAwait, at)
			p.next()
			n.a = single()
			return n
		}
		if t := p.peek(); !t.nl && (t.kind == tName || t.kind == tWord && t.s != "in" && t.s != "instanceof" || t.kind == tStr || t.kind == tNum) || t.s == "(" && p.top() {
			panic(syntax{msg: "await is only valid in async functions and the top level bodies of modules", at: at, to: at + 5, module: p.top()})
		}
	}
	n := p.postfix()
	if (p.is("++") || p.is("--")) && !p.t.nl {
		if n.op != nIdent && n.op != nDot && n.op != nIndex && n.op != nPrivate {
			panic(p.bad("Invalid left-hand side expression in postfix operation", n.at, p.last))
		}
		u := p.node(nUpdate, p.t.at)
		u.s, u.a = p.t.s, n
		p.next()
		return u
	}
	return n
}

// stray is what is said of a name where none belongs.
func (p *parser) stray(name string) string {
	if p.in.major() == "18" {
		return "Unexpected identifier"
	}
	return "Unexpected identifier '" + name + "'"
}

// top reports whether this is outside all functions.
func (p *parser) top() bool { return p.fn.plain && p.fn.at == 0 && p.fn.to == len(p.src.text) }

func (p *parser) postfix() *node {
	at := p.t.at
	var n *node
	switch {
	case p.is("new"):
		n = p.make()
	case p.is("super"):
		p.next()
		n = p.node(nSuper, at)
		if !p.is("(") && !p.is(".") && !p.is("[") || p.fn.plain {
			panic(p.bad("'super' keyword unexpected here", at, at+5))
		}
	case p.is("import"):
		p.next()
		if p.take(".") {
			p.next()
			if n = p.node(nMeta, at); !p.module {
				panic(syntax{msg: "Cannot use 'import.meta' outside a module", at: at, to: at + 6, module: true})
			}
			break
		}
		n = p.node(nImport, at)
		p.want("(")
		n.a = p.assign()
		if p.take(",") && !p.is(")") {
			p.assign()
			p.take(",")
		}
		p.want(")")
	default:
		n = p.primary()
	}
	return p.tail(n, at, true)
}

// tail reads the members, calls and templates that follow.
func (p *parser) tail(n *node, at int, calls bool) *node {
	chain, called := false, n.op == nCall
	for {
		called = called || n.op == nCall
		if n.op == nParen {
			if p.is("=>") || !p.is(".") && !p.is("(") && !p.is("[") && !p.is("?.") && p.t.kind != tTemplate && !p.is("++") && !p.is("--") {
				return n
			}
			n = p.unparen(n)
		}
		var x *node
		switch {
		case p.is("."), calls && p.is("?."):
			opt, dot := p.is("?."), p.t.at
			p.next()
			if opt {
				chain = true
				if p.is("(") || p.is("[") {
					if x = p.link(n, at); x == nil {
						return n
					}
					x.k = 1
					break
				}
				if p.t.kind == tTemplate {
					panic(p.bad("Invalid tagged template on optional chain", p.t.at, p.t.to))
				}
			}
			if x = p.node(nDot, p.t.at); called || chain { // where V8 puts it behind a call
				x.at = dot
			}
			if p.t.kind == tPrivate {
				x.op = nPrivate
			} else if p.t.kind != tName && p.t.kind != tWord {
				panic(p.unexpected())
			}
			x.a, x.s = n, p.t.s
			if opt {
				x.k = 1
			}
			p.next()
		case p.is("["), calls && p.is("("):
			x = p.link(n, at)
		case p.t.kind == tTemplate:
			x = p.node(nTagged, at)
			x.a, x.b = n, p.template(true)
		default:
			if chain {
				x = p.node(nChain, at)
				x.a = n
				return x
			}
			return n
		}
		n = x
		n.to = p.last
	}
}

func (p *parser) link(n *node, at int) *node {
	noIn := p.noIn
	p.noIn = false
	defer func() { p.noIn = noIn }()
	if p.is("[") {
		x := p.node(nIndex, p.t.at)
		p.next()
		x.a, x.b = n, p.expr()
		p.want("]")
		return x
	}
	x := p.node(nCall, at)
	x.from = at
	// A trace has the name of what is called, or where the arguments are if it has none.
	switch c := p.src.text[p.last-1]; {
	case strings.IndexByte(")]}'\"`", c) >= 0 || n.op == nPrivate || n.op == nThis:
		x.at = p.t.at
	case n.op == nDot:
		x.at = p.last - len(n.s)
	}
	x.a = n
	if n.op == nIdent && n.s == "async" {
		n.to = 5 // it may be async (a) => b
	} else {
		n.to = p.last
	}
	cover := p.cover
	x.l = p.args()
	if !p.is("=>") {
		p.real()
		p.cover = cover
	}
	return x
}

func (p *parser) args() (l []*node) {
	p.want("(")
	for !p.is(")") {
		if p.is("...") {
			s := p.node(nSpread, p.t.at)
			p.next()
			s.a = p.assign()
			l = append(l, s)
		} else {
			l = append(l, p.assign())
		}
		if !p.take(",") && !p.is(")") {
			if p.t.kind == tEnd || p.t.kind != tPunct || p.t.s == ";" || p.t.s == "}" || p.t.s == "{" || p.t.s == "]" || p.t.s == ":" {
				panic(p.bad("missing ) after argument list", p.t.at, p.t.to))
			}
			panic(p.unexpected())
		}
	}
	p.next()
	return l
}

func (p *parser) make() *node {
	at := p.t.at
	p.next()
	if p.take(".") {
		if !p.named("target") {
			panic(p.unexpected())
		}
		p.next()
		return p.node(nTarget, at)
	}
	n := p.node(nNew, at)
	n.from = at
	from := p.t.at
	if p.is("new") {
		n.a = p.make()
	} else {
		n.a = p.primary()
	}
	n.a = p.tail(n.a, from, false)
	if n.a.op == nParen {
		n.a = p.unparen(n.a)
	}
	n.a.to = p.last
	if p.is("(") {
		noIn := p.noIn
		p.noIn = false
		n.l = p.args()
		p.noIn = noIn
	}
	return n
}

func (p *parser) template(tagged bool) *node {
	n := p.node(nTemplate, p.t.at)
	for {
		cooked, raw, end := p.chunk()
		if cooked == nil && !tagged {
			panic(p.bad("Invalid escape sequence in template", n.at, p.i))
		}
		if n.t = append(n.t, cooked); tagged {
			n.t = append(n.t, raw)
		}
		if end {
			p.t.to = p.i
			p.next()
			return n
		}
		p.next()
		noIn := p.noIn
		p.noIn = false
		n.l = append(n.l, p.expr())
		p.noIn = noIn
		if !p.is("}") {
			panic(p.unexpected())
		}
		p.i = p.t.at + 1
	}
}

func (p *parser) primary() *node {
	at, t := p.t.at, p.t
	switch t.kind {
	case tNum, tStr:
		n := p.node(nConst, at)
		if n.v = t.v; t.kind == tStr {
			n.v = t.s
		}
		p.next()
		return n
	case tTemplate:
		return p.template(false)
	case tName:
		if t.s == "async" && !t.esc {
			if q := p.peek(); q.kind == tWord && q.s == "function" && !q.nl {
				return p.function(false)
			}
		}
		if t.s == "arguments" {
			p.fn.args = true
		}
		return p.ident()
	case tWord:
		switch t.s {
		case "this":
			p.next()
			return p.node(nThis, at)
		case "null", "true", "false":
			n := p.node(nConst, at)
			if n.v = any(null); t.s != "null" {
				n.v = t.s == "true"
			}
			p.next()
			return n
		case "function":
			return p.function(false)
		case "class":
			return p.class(false)
		}
	case tPunct:
		switch t.s {
		case "(":
			n := p.node(nParen, at)
			p.next()
			noIn := p.noIn
			p.noIn = false
			defer func() { p.noIn = noIn }()
			for !p.is(")") {
				n.static = false
				if p.is("...") {
					s := p.node(nSpread, p.t.at)
					p.next()
					s.a = p.target()
					n.l = append(n.l, s)
					n.static = true
				} else {
					n.l = append(n.l, p.assign())
				}
				if !p.is(")") {
					p.want(",")
					n.static = true
				}
			}
			p.next()
			n.to = p.last
			if !p.is("=>") && len(n.l) == 0 {
				panic(p.unexpected())
			}
			return n
		case "[":
			n := p.node(nArray, at)
			p.next()
			noIn := p.noIn
			p.noIn = false
			for !p.is("]") {
				switch {
				case p.is(","):
					n.l = append(n.l, nil)
				case p.is("..."):
					s := p.node(nSpread, p.t.at)
					p.next()
					s.a = p.assign()
					n.l = append(n.l, s)
				default:
					n.l = append(n.l, p.assign())
				}
				if !p.is("]") {
					p.want(",")
				}
			}
			p.noIn = noIn
			p.next()
			n.to = p.last
			return n
		case "{":
			return p.object()
		case "/", "/=":
			n := p.node(nRegex, at)
			body, flags := p.regex()
			n.s, n.t = body, []any{flags}
			if _, err := p.in.pattern(body, flags); err != "" {
				panic(p.bad("Invalid regular expression: /"+body+"/"+flags+": "+err, at, p.i))
			}
			p.next()
			return n
		}
	}
	panic(p.unexpected())
}

// propName reads the name of a property: into s, or into a if it is an expression.
func (p *parser) propName(n *node) {
	switch t := p.t; {
	case t.kind == tName || t.kind == tWord || t.kind == tStr:
		n.s = t.s
	case t.kind == tPrivate:
		n.s, n.k = t.s, '#'
	case t.kind == tNum:
		if isBig(t.v) {
			n.s = plain(t.v)
		} else {
			n.s = number(t.v.(float64))
		}
	case p.is("["):
		p.next()
		n.a = p.assign()
		if !p.is("]") {
			panic(p.unexpected())
		}
	default:
		panic(p.unexpected())
	}
	p.next()
}

// after reports whether the token after get, set, async or static begins a name.
func (p *parser) after() bool {
	t := p.peek()
	return t.kind != tPunct && t.kind != tEnd && t.kind != tTemplate || t.kind == tPunct && (t.s == "[" || t.s == "*" && p.t.s != "get" && p.t.s != "set")
}

func (p *parser) object() *node {
	n := p.node(nObject, p.t.at)
	p.next()
	noIn := p.noIn
	p.noIn = false
	defer func() { p.noIn = noIn }()
	for !p.is("}") {
		x := p.node(nProp, p.t.at)
		x.k = 'v'
		if p.is("...") {
			p.next()
			x.k, x.b = '.', p.assign()
		} else {
			async, gen, kind := false, false, byte(0)
			if (p.named("get") || p.named("set")) && p.after() {
				kind = p.t.s[0]
				p.next()
			} else if p.named("async") && p.after() && !p.peek().nl {
				async = true
				p.next()
			}
			if p.take("*") {
				gen = true
			}
			name := p.t
			p.propName(x)
			if x.k == '#' {
				panic(p.bad(p.stray(name.s), name.at, name.to))
			}
			switch {
			case kind != 0:
				x.b = p.method(x, false, false)
				if x.b.s = "get " + x.s; kind == 's' {
					x.b.s = "set " + x.s
				}
				x.k = kind
			case async || gen || p.is("("):
				x.b = p.method(x, async, gen)
				x.k = 'm'
			case p.take(":"):
				x.b = p.assign()
				if x.a == nil {
					nameAs(x.b, x.s)
				}
			case name.kind == tName:
				v := p.node(nIdent, name.at)
				v.s, v.to = name.s, name.to
				if name.s == "arguments" {
					p.fn.args = true
				}
				x.b = v
				if p.is("=") {
					if p.cover < 0 {
						p.cover = p.t.at
					}
					cover := p.cover
					d := p.node(nAssign, p.t.at)
					d.s = "="
					p.next()
					d.a, d.b = v, p.assign()
					nameIt(d.b, v)
					x.b = d
					p.cover = cover
				}
			default:
				panic(p.unexpected())
			}
		}
		n.l = append(n.l, x)
		if !p.is("}") {
			if !p.is(",") {
				panic(p.unexpected())
			}
			p.next()
		}
	}
	p.next()
	n.to = p.last
	return n
}

func (p *parser) method(x *node, async, gen bool) *node {
	n := p.node(nFunc, x.at)
	n.fn = &fnode{method: true, async: async, gen: gen, strict: p.fn.strict, at: x.at}
	n.s = x.s
	p.rest(n.fn)
	return n
}

// rest reads the parameters and the body.
func (p *parser) rest(f *fnode) {
	p.function2(f, func() {
		p.want("(")
		for !p.is(")") {
			if p.is("...") {
				r := p.node(nSpread, p.t.at)
				p.next()
				r.a = p.target()
				f.params = append(f.params, r)
				if !p.is(")") {
					panic(p.bad("Rest parameter must be last formal parameter", p.t.at, p.t.to))
				}
				break
			}
			x := p.target()
			if p.is("=") {
				d := p.node(nDefault, p.t.at)
				p.next()
				d.a, d.b = x, p.assign()
				nameIt(d.b, x)
				x = d
			}
			f.params = append(f.params, x)
			if !p.is(")") {
				if !p.is(",") {
					panic(p.bad("missing ) after formal parameters", p.t.at, p.t.to))
				}
				p.next()
			}
		}
		p.next()
		p.want("{")
		f.body = p.body(tPunct)
		f.to = p.t.to
		p.ends = true
	})
}

func (p *parser) function(statement bool) *node {
	n := p.node(nFunc, p.t.at)
	f := &fnode{strict: p.fn.strict, at: p.t.at, plain: true}
	n.fn = f
	if p.named("async") {
		f.async = true
		p.next()
	}
	p.want("function")
	if p.take("*") {
		f.gen = true
	}
	if p.t.kind == tName {
		f.name, n.s = p.t.s, p.t.s
		p.next()
	} else if statement {
		if p.is("(") {
			panic(p.bad("Function statements require a function name", p.t.at, p.t.to))
		}
		panic(p.unexpected())
	}
	n.static = statement
	p.rest(f)
	return n
}

func (p *parser) class(statement bool) *node {
	n := p.node(nClass, p.t.at)
	p.next()
	strict := p.fn.strict
	p.fn.strict = true
	defer func() { p.fn.strict = strict }()
	if p.t.kind == tName {
		n.s = p.t.s
		p.next()
	} else if statement {
		panic(p.unexpected())
	}
	n.static = statement
	if p.take("extends") {
		n.a = p.postfix()
		if n.a.op == nParen {
			n.a = p.unparen(n.a)
		}
	}
	p.made++ // its methods see its name
	p.want("{")
	for !p.is("}") {
		if p.take(";") {
			continue
		}
		m := p.node(nMember, p.t.at)
		if p.named("static") {
			if t := p.peek(); t.kind == tPunct && t.s == "{" {
				p.next()
				b := p.node(nFunc, p.t.at)
				b.fn = &fnode{method: true, strict: true, at: m.at, field: true}
				p.function2(b.fn, func() {
					p.next()
					b.fn.body = p.body(tPunct)
					b.fn.to = p.t.to
					p.ends = true
				})
				m.static, m.k, m.b = true, '{', b
				n.l = append(n.l, m)
				continue
			}
			if p.after() || p.peek().kind == tPunct && p.peek().s == "*" {
				m.static = true
				p.next()
			}
		}
		async, gen, kind := false, false, byte(0)
		if (p.named("get") || p.named("set")) && p.after() {
			kind = p.t.s[0]
			p.next()
		} else if p.named("async") && p.after() && !p.peek().nl {
			async = true
			p.next()
		}
		if p.take("*") {
			gen = true
		}
		p.propName(m)
		m.funcs = m.k == '#' // its name is private
		if kind != 0 || async || gen || p.is("(") {
			m.k = 'm'
			m.b = p.method(m, async, gen)
			switch {
			case kind != 0:
				m.k = kind
				m.b.s = map[byte]string{'g': "get ", 's': "set "}[kind] + m.s
			case !m.static && m.s == "constructor" && m.a == nil:
				m.k = 'c'
				m.b.fn.class, m.b.fn.derived = true, n.a != nil
			}
		} else {
			m.k = 'f'
			f := &fnode{method: true, strict: true, at: m.at, field: true, short: true, to: p.last}
			if p.is("=") {
				p.next()
				b := p.node(nFunc, m.at)
				b.fn = f
				p.function2(f, func() {
					v := p.assign()
					if m.a == nil {
						nameAs(v, m.s)
					}
					f.body = []*node{v}
					f.to = p.last
				})
				m.b = b
			}
			p.semi()
		}
		n.l = append(n.l, m)
	}
	n.to = p.t.to
	p.next()
	return n
}

// moduleOnly fails outside of a module.
func (p *parser) moduleOnly(msg string) {
	if p.module && p.depth > 1 { // only where nothing is around it
		p.next()
		panic(p.unexpected())
	}
	if !p.module {
		panic(syntax{msg: msg, at: p.t.at, to: p.t.to, module: true})
	}
}

// imports reads an import declaration: l are nDecl with s the name there and a the name here.
func (p *parser) imports() *node {
	p.moduleOnly("Cannot use import statement outside a module")
	n := p.node(nImportDecl, p.t.at)
	p.next()
	add := func(name string, to *node) {
		d := p.node(nDecl, to.at)
		d.s, d.a = name, to
		n.l = append(n.l, d)
	}
	if p.t.kind != tStr {
		if p.t.kind == tName {
			add("default", p.ident())
			if !p.take(",") && !p.named("from") {
				panic(p.unexpected())
			}
		}
		if p.take("*") {
			if !p.named("as") {
				panic(p.unexpected())
			}
			p.next()
			add("*", p.ident())
		} else if p.is("{") {
			p.names(func(name string, at, to int, as string) {
				x := p.node(nIdent, at)
				x.s, x.to = as, to
				add(name, x)
			})
		}
		if !p.named("from") {
			panic(p.unexpected())
		}
		p.next()
	}
	p.from(n)
	return n
}

func (p *parser) from(n *node) {
	if p.t.kind != tStr {
		panic(p.unexpected())
	}
	n.s = p.t.s
	p.next()
	if (p.named("assert") || p.is("with")) && !p.t.nl {
		p.next()
		p.object()
	}
	p.semi()
}

func (p *parser) names(f func(name string, at, to int, as string)) {
	p.want("{")
	for !p.is("}") {
		t := p.t
		if t.kind != tName && t.kind != tWord && t.kind != tStr {
			panic(p.unexpected())
		}
		p.next()
		as := t
		if p.named("as") {
			p.next()
			as = p.t
			p.next()
		}
		f(t.s, as.at, as.to, as.s)
		if !p.is("}") {
			p.want(",")
		}
	}
	p.next()
}

// exports reads an export: b what is declared or the default, or l of nDecl with s the name there and v the one here.
func (p *parser) exports() *node {
	p.moduleOnly("Unexpected token 'export'")
	n := p.node(nExport, p.t.at)
	p.next()
	switch {
	case p.take("default"):
		n.k = 'd'
		if p.is("function") || p.is("class") || p.named("async") && p.peek().s == "function" {
			if p.is("class") {
				n.b = p.class(false)
			} else {
				n.b = p.function(false)
			}
			nameAs(n.b, "default")
			if n.b.op == nFunc && n.b.fn.name != "" || n.b.op == nClass && n.b.s != "" {
				n.b.static = true
			}
			return n
		}
		n.b = p.assign()
		nameAs(n.b, "default")
		p.semi()
	case p.take("*"):
		n.k = '*'
		if p.named("as") {
			p.next()
			n.v = p.t.s
			p.next()
		}
		if !p.named("from") {
			panic(p.unexpected())
		}
		p.next()
		p.from(n)
	case p.is("{"):
		p.names(func(name string, at, _ int, as string) {
			d := p.node(nDecl, at)
			d.s, d.v = as, name
			n.l = append(n.l, d)
		})
		if p.named("from") {
			p.next()
			p.from(n)
			n.k = 'f'
			return n
		}
		p.semi()
	default:
		n.b = p.statement()
	}
	return n
}
