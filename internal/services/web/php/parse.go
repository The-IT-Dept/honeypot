package php

import (
	"strings"
)

// op says what a node is.
type op int

const (
	opNone op = iota
	// Expressions.
	opConst    // v
	opVar      // s
	opVarVar   // kids[0] names it
	opIndex    // kids: of what, which; the second is nil for []
	opProp     // kids: of what, its name
	opStatic   // s::$kids[0]
	opClassVal // s::name in v
	opName     // a constant, s
	opJoin     // strings
	opShell    // backquotes
	opArray    // kids are opPair
	opPair     // kids: key or nil, value; s "..." spreads
	opCall     // kids: what, then arguments
	opMethod   // kids: object, name, then arguments
	opStaticCall
	opNew
	opAssign // kids: to, value
	opAssignOp
	opRef
	opStep // ++ and --, s "++x" or "x++"
	opBinary
	opAnd
	opOr
	opCoalesce
	opIf3
	opNot
	opNegate
	opInvert
	opCast
	opSilence
	opIsset
	opEmpty
	opExit
	opPrint
	opInclude
	opClosure
	opInstanceof
	opThrow
	opClone
	opMatch
	// Statements.
	opEcho
	opBlock
	opIf
	opWhile
	opDo
	opFor
	opForeach
	opSwitch
	opBreak
	opContinue
	opReturn
	opFunction
	opClass
	opTry
	opGlobal
	opStaticVar
	opUnset
)

type node struct {
	op   op
	s    string
	v    any
	kids []*node
	f    *function
	c    *class
}

type param struct {
	name   string
	byRef  bool
	rest   bool // ...$x
	prop   bool // of a constructor, that is a property too
	preset *node
}

type function struct {
	name   string
	params []param
	uses   []param
	arrow  bool
	static bool
	body   *node
	class  *class
}

type class struct {
	name, parent string
	consts       map[string]*node
	props        []*node // opAssign of a name to a value; s "static"
	statics      map[string]*slot
	methods      map[string]*function
}

// parser reads source into nodes. It gives up with a panic of fatal, which Run catches.
type parser struct {
	lexer
	depth int
	step  func(n int)
}

const maxDepth = 200

func (p *parser) enter() {
	p.step(1)
	if p.depth++; p.depth > maxDepth {
		panic(fatal{"Maximum function nesting level reached"})
	}
}

func (p *parser) leave() { p.depth-- }

func (p *parser) wrong() {
	panic(fatal{"syntax error, unexpected '" + p.tok.s + "'"})
}

func (p *parser) want(s string) {
	if !p.is(s) {
		p.wrong()
	}
	p.next()
}

func (p *parser) take(s string) bool {
	if p.is(s) {
		p.next()
		return true
	}
	return false
}

func (p *parser) takeWord(s string) bool {
	if p.word(s) {
		p.next()
		return true
	}
	return false
}

// semicolon ends a statement. The end of the source does too, as eval's callers often forget.
func (p *parser) semicolon() {
	if p.tok.kind != end && !p.is("}") {
		p.want(";")
	}
}

func (p *parser) program() *node {
	b := &node{op: opBlock}
	for p.next(); p.tok.kind != end; {
		b.kids = append(b.kids, p.statement())
	}
	return b
}

// block reads a statement, or what stands between ":" and one of the closing words.
func (p *parser) block(closing ...string) *node {
	if !p.take(":") {
		return p.statement()
	}
	b := &node{op: opBlock}
	for {
		for _, w := range closing {
			if p.word(w) {
				if strings.HasPrefix(strings.ToLower(w), "end") {
					p.next()
					p.semicolon()
				}
				return b
			}
		}
		if p.tok.kind == end {
			p.wrong()
		}
		b.kids = append(b.kids, p.statement())
	}
}

func (p *parser) paren() *node {
	p.want("(")
	e := p.expr(0)
	p.want(")")
	return e
}

func (p *parser) statement() *node {
	p.enter()
	defer p.leave()
	if p.tok.kind == inline {
		n := &node{op: opEcho, kids: []*node{{op: opConst, v: p.tok.s}}}
		p.next()
		return n
	}
	if p.take(";") {
		return &node{op: opNone}
	}
	if p.take("{") {
		b := &node{op: opBlock}
		for !p.take("}") {
			if p.tok.kind == end {
				p.wrong()
			}
			b.kids = append(b.kids, p.statement())
		}
		return b
	}
	if p.is("=") { // <?=
		return p.echo()
	}
	if p.tok.kind == name {
		if n := p.keyword(strings.ToLower(p.tok.s)); n != nil {
			return n
		}
	}
	e := p.expr(0)
	p.semicolon()
	return e
}

func (p *parser) echo() *node {
	n := &node{op: opEcho}
	for p.next(); ; p.next() {
		n.kids = append(n.kids, p.expr(0))
		if !p.is(",") {
			break
		}
	}
	p.semicolon()
	return n
}

// keyword reads the statement that a word begins, if it begins one.
func (p *parser) keyword(w string) *node {
	switch w {
	case "echo":
		return p.echo()
	case "if":
		return p.ifElse()
	case "while":
		p.next()
		return &node{op: opWhile, kids: []*node{p.paren(), p.block("endwhile")}}
	case "do":
		p.next()
		body := p.statement()
		if !p.takeWord("while") {
			p.wrong()
		}
		n := &node{op: opDo, kids: []*node{p.paren(), body}}
		p.semicolon()
		return n
	case "for":
		p.next()
		p.want("(")
		n := &node{op: opFor}
		for _, stop := range []string{";", ";", ")"} {
			l := &node{op: opBlock}
			for !p.take(stop) {
				l.kids = append(l.kids, p.expr(0))
				if !p.take(",") && !p.is(stop) {
					p.wrong()
				}
			}
			n.kids = append(n.kids, l)
		}
		n.kids = append(n.kids, p.block("endfor"))
		return n
	case "foreach":
		p.next()
		p.want("(")
		n := &node{op: opForeach, kids: []*node{p.expr(0), nil, nil, nil}}
		if !p.takeWord("as") {
			p.wrong()
		}
		target := func() *node {
			if p.take("&") {
				n.s = "&"
			}
			return p.expr(0)
		}
		v := target()
		if p.take("=>") {
			n.kids[1], v = v, target()
		}
		n.kids[2] = v
		p.want(")")
		n.kids[3] = p.block("endforeach")
		return n
	case "switch":
		return p.switchCase()
	case "break", "continue":
		n := &node{op: opBreak, v: int64(1)}
		if w == "continue" {
			n.op = opContinue
		}
		if p.next(); p.tok.kind == number {
			n.v = p.tok.v
			p.next()
		}
		p.semicolon()
		return n
	case "return":
		n := &node{op: opReturn}
		if p.next(); !p.is(";") && !p.is("}") && p.tok.kind != end {
			n.kids = []*node{p.expr(0)}
		}
		p.semicolon()
		return n
	case "function":
		save := p.lexer
		p.next()
		p.take("&")
		if p.tok.kind != name { // a closure, as an expression
			p.lexer = save
			return nil
		}
		f := p.function()
		return &node{op: opFunction, f: f}
	case "abstract", "final", "readonly", "class", "interface", "trait":
		for !p.word("class") && !p.word("interface") && !p.word("trait") {
			if p.next(); p.tok.kind != name {
				p.wrong()
			}
		}
		p.next()
		return &node{op: opClass, c: p.class()}
	case "try":
		return p.try()
	case "global":
		n := &node{op: opGlobal}
		for p.next(); p.tok.kind == variable; {
			n.kids = append(n.kids, &node{op: opVar, s: p.tok.s})
			p.next()
			p.take(",")
		}
		p.semicolon()
		return n
	case "static":
		save := p.lexer
		if p.next(); p.tok.kind != variable {
			p.lexer = save
			return nil
		}
		n := &node{op: opStaticVar}
		for p.tok.kind == variable {
			v := &node{op: opVar, s: p.tok.s, v: &slot{}}
			if p.next(); p.take("=") {
				v.kids = []*node{p.expr(0)}
			}
			n.kids = append(n.kids, v)
			p.take(",")
		}
		p.semicolon()
		return n
	case "unset":
		p.next()
		n := &node{op: opUnset, kids: p.args()}
		p.semicolon()
		return n
	case "namespace", "use", "declare":
		for p.next(); !p.is(";") && !p.is("{") && p.tok.kind != end; {
			p.next()
		}
		if !p.is("{") {
			p.semicolon()
		}
		return &node{op: opNone}
	}
	return nil
}

func (p *parser) ifElse() *node {
	p.next()
	n := &node{op: opIf, kids: []*node{p.paren(), nil}}
	colon := p.is(":")
	n.kids[1] = p.block("elseif", "else", "endif")
	switch {
	case p.word("elseif"):
		n.kids = append(n.kids, p.ifElse())
	case p.word("else"):
		p.next()
		if p.word("if") && !colon {
			n.kids = append(n.kids, p.ifElse())
		} else {
			n.kids = append(n.kids, p.block("endif"))
		}
	}
	return n
}

func (p *parser) switchCase() *node {
	p.next()
	n := &node{op: opSwitch, kids: []*node{p.paren()}}
	stop := "}"
	if p.take(":") {
		stop = "endswitch"
	} else {
		p.want("{")
	}
	for !p.is(stop) && !p.word(stop) {
		c := &node{op: opBlock, kids: []*node{nil}} // the first is what it is for; nil is default
		switch {
		case p.takeWord("case"):
			c.kids[0] = p.expr(0)
		case p.takeWord("default"):
		default:
			p.wrong()
		}
		if !p.take(":") {
			p.want(";")
		}
		for !p.word("case") && !p.word("default") && !p.is(stop) && !p.word(stop) {
			if p.tok.kind == end {
				p.wrong()
			}
			c.kids = append(c.kids, p.statement())
		}
		n.kids = append(n.kids, c)
	}
	p.next()
	return n
}

func (p *parser) try() *node {
	p.next()
	n := &node{op: opTry, kids: []*node{p.statement(), nil}}
	for p.takeWord("catch") {
		p.want("(")
		c := &node{op: opBlock, v: []string{}}
		var types []string
		for p.tok.kind == name {
			types = append(types, strings.ToLower(p.tok.s))
			p.next()
			p.take("|")
		}
		if c.v = types; p.tok.kind == variable {
			c.s = p.tok.s
			p.next()
		}
		p.want(")")
		c.kids = []*node{p.statement()}
		n.kids = append(n.kids, c)
	}
	if p.takeWord("finally") {
		n.kids[1] = p.statement()
	}
	return n
}

// kind skips a declared type.
func (p *parser) kind() {
	for p.is("?") || p.is("|") || p.tok.kind == name {
		p.next()
	}
}

// function reads from the name, or from the parenthesis if it has none, to the end of the body.
func (p *parser) function() *function {
	f := &function{}
	if p.tok.kind == name {
		f.name = p.tok.s
		p.next()
	}
	f.params = p.params()
	if p.takeWord("use") {
		f.uses = p.params()
	}
	if p.take(":") {
		p.kind()
	}
	if p.is("{") {
		f.body = p.statement()
	} else {
		p.semicolon() // an abstract one
		f.body = &node{op: opNone}
	}
	return f
}

func (p *parser) params() (l []param) {
	p.want("(")
	for !p.take(")") {
		a := param{}
		for p.word("public") || p.word("private") || p.word("protected") || p.word("readonly") {
			a.prop = true
			p.next()
		}
		p.kind()
		a.byRef = p.take("&")
		a.rest = p.take("...")
		if p.tok.kind != variable {
			p.wrong()
		}
		a.name = p.tok.s
		if p.next(); p.take("=") {
			a.preset = p.expr(0)
		}
		l = append(l, a)
		if !p.take(",") && !p.is(")") {
			p.wrong()
		}
	}
	return l
}

// class reads from the name to the end of the body.
func (p *parser) class() *class {
	c := &class{consts: map[string]*node{}, statics: map[string]*slot{}, methods: map[string]*function{}}
	if p.tok.kind == name && !p.word("extends") && !p.word("implements") {
		c.name = p.tok.s
		p.next()
	}
	if p.takeWord("extends") {
		c.parent = p.tok.s
		p.next()
	}
	for p.tok.kind == name || p.is(",") { // implements
		p.next()
	}
	p.want("{")
	for !p.take("}") {
		static, isConst := false, false
		for p.tok.kind == name && !p.word("function") {
			static = static || p.word("static")
			isConst = isConst || p.word("const")
			save := p.tok
			if p.next(); isConst && p.is("=") {
				p.next()
				c.consts[save.s] = p.expr(0)
				if p.take(",") {
					continue
				}
				break
			}
		}
		if p.is("?") {
			p.kind()
		}
		switch {
		case p.takeWord("function"):
			p.take("&")
			if p.tok.kind != name {
				p.wrong()
			}
			f := p.function()
			f.static, f.class = static, c
			c.methods[strings.ToLower(f.name)] = f
			continue
		case p.tok.kind == variable:
			for p.tok.kind == variable {
				n := &node{op: opAssign, s: p.tok.s, kids: []*node{{op: opConst}}}
				if p.next(); p.take("=") {
					n.kids[0] = p.expr(0)
				}
				if static {
					c.statics[n.s] = &slot{v: n} // evaluated when the class is declared
				} else {
					c.props = append(c.props, n)
				}
				p.take(",")
			}
		case !isConst:
			p.wrong()
		}
		p.semicolon()
	}
	return c
}

// Operators between two operands, by how tightly they bind.
var binds = map[string]int{"or": 1, "xor": 2, "and": 3, "??": 7, "||": 8, "&&": 9, "|": 10, "^": 11, "&": 12,
	"==": 13, "!=": 13, "<>": 13, "===": 13, "!==": 13, "<=>": 13, "<": 14, "<=": 14, ">": 14, ">=": 14,
	".": 15, "<<": 16, ">>": 16, "+": 17, "-": 17, "*": 18, "/": 18, "%": 18, "instanceof": 20, "**": 21}

const (
	bindTernary = 6
	bindUnary   = 19
)

// expr reads an expression whose operators bind at least as tightly as least.
func (p *parser) expr(least int) *node {
	p.enter()
	defer p.leave()
	l := p.unary()
	for {
		o := strings.ToLower(p.tok.s)
		if p.tok.kind != sign && p.tok.kind != name {
			return l
		}
		if o == "?" && p.tok.kind == sign && least <= bindTernary {
			p.next()
			n := &node{op: opIf3, kids: []*node{l, nil, nil}}
			if !p.take(":") {
				n.kids[1] = p.expr(bindTernary)
				p.want(":")
			}
			n.kids[2] = p.expr(bindTernary + 1)
			l = n
			continue
		}
		b := binds[o]
		if b == 0 || b < least {
			return l
		}
		p.next()
		if o == "instanceof" {
			n := &node{op: opInstanceof, kids: []*node{l}}
			if p.tok.kind == name {
				n.s = p.tok.s
				p.next()
			} else {
				n.kids = append(n.kids, p.unary())
			}
			l = n
			continue
		}
		next := b + 1
		if o == "**" || o == "??" {
			next = b // to the right
		}
		r := p.expr(next)
		n := &node{op: opBinary, s: o, kids: []*node{l, r}}
		switch o {
		case "&&", "and":
			n.op = opAnd
		case "||", "or":
			n.op = opOr
		case "??":
			n.op = opCoalesce
		}
		l = n
	}
}

func (p *parser) unary() *node {
	p.enter()
	defer p.leave()
	one := func(o op, s string) *node {
		p.next()
		return &node{op: o, s: s, kids: []*node{p.expr(bindUnary)}}
	}
	if p.tok.kind == sign {
		switch s := p.tok.s; s {
		case "!":
			return one(opNot, "")
		case "-":
			return one(opNegate, "")
		case "+":
			p.next()
			return &node{op: opBinary, s: "+", kids: []*node{{op: opConst, v: int64(0)}, p.expr(bindUnary)}}
		case "~":
			return one(opInvert, "")
		case "@":
			return one(opSilence, "")
		case "&":
			return one(opRef, "")
		case "++", "--":
			p.next()
			return &node{op: opStep, s: s + "x", kids: []*node{p.unary()}}
		case "(int)", "(bool)", "(float)", "(string)", "(array)", "(object)", "(unset)":
			return one(opCast, s[1:len(s)-1])
		case "...":
			p.next()
			return &node{op: opPair, s: "...", kids: []*node{nil, p.expr(0)}}
		}
	}
	e := p.postfix(p.primary())
	if p.tok.kind != sign {
		return e
	}
	switch s := p.tok.s; s {
	case "=":
		p.next()
		if p.take("&") {
			return &node{op: opAssign, s: "&", kids: []*node{e, p.expr(bindTernary)}}
		}
		return &node{op: opAssign, kids: []*node{e, p.expr(bindTernary)}}
	case "+=", "-=", "*=", "/=", ".=", "%=", "&=", "|=", "^=", "<<=", ">>=", "**=", "??=":
		p.next()
		return &node{op: opAssignOp, s: strings.TrimSuffix(s, "="), kids: []*node{e, p.expr(bindTernary)}}
	case "++", "--":
		p.next()
		return &node{op: opStep, s: "x" + s, kids: []*node{e}}
	}
	return e
}

func (p *parser) args() (l []*node) {
	p.want("(")
	for !p.take(")") {
		if p.tok.kind == name { // name: value
			save := p.lexer
			if p.next(); !p.is(":") {
				p.lexer = save
			} else {
				p.next()
			}
		}
		l = append(l, p.expr(0))
		if !p.take(",") && !p.is(")") {
			p.wrong()
		}
	}
	return l
}

// member is what follows -> or ::.
func (p *parser) member() *node {
	switch {
	case p.tok.kind == name:
		n := &node{op: opConst, v: p.tok.s}
		p.next()
		return n
	case p.tok.kind == variable:
		n := &node{op: opVar, s: p.tok.s}
		p.next()
		return n
	case p.take("{"):
		n := p.expr(0)
		p.want("}")
		return n
	}
	p.wrong()
	return nil
}

func (p *parser) postfix(e *node) *node {
	for p.tok.kind == sign {
		p.step(1)
		switch p.tok.s {
		case "[":
			p.next()
			n := &node{op: opIndex, kids: []*node{e, nil}}
			if !p.take("]") {
				n.kids[1] = p.expr(0)
				p.want("]")
			}
			e = n
		case "->", "?->":
			p.next()
			m := p.member()
			if p.is("(") {
				e = &node{op: opMethod, kids: append([]*node{e, m}, p.args()...)}
			} else {
				e = &node{op: opProp, kids: []*node{e, m}}
			}
		case "::":
			p.next()
			n := &node{op: opClassVal, kids: []*node{e}}
			if e.op == opName {
				n.s = e.s
			}
			switch {
			case p.tok.kind == variable:
				n.op, n.v = opStatic, p.tok.s
				if p.next(); p.is("(") { // C::$f()
					n.op = opStaticCall
					n.kids = append([]*node{e, {op: opVar, s: n.v.(string)}}, p.args()...)
				}
			case p.tok.kind == name || p.is("{"):
				m := p.member()
				if p.is("(") {
					n.op, n.kids = opStaticCall, append([]*node{e, m}, p.args()...)
				} else {
					n.v = str(m.v)
				}
			default:
				p.wrong()
			}
			e = n
		case "(":
			e = &node{op: opCall, kids: append([]*node{e}, p.args()...)}
		default:
			return e
		}
	}
	return e
}

func (p *parser) pairs(stop string) *node {
	n := &node{op: opArray}
	for !p.take(stop) {
		if p.is(",") { // list(, $a)
			p.next()
			n.kids = append(n.kids, nil)
			continue
		}
		e := p.expr(0)
		switch {
		case p.take("=>"):
			e = &node{op: opPair, kids: []*node{e, p.expr(0)}}
		case e.op != opPair:
			e = &node{op: opPair, kids: []*node{nil, e}}
		}
		n.kids = append(n.kids, e)
		if !p.take(",") && !p.is(stop) {
			p.wrong()
		}
	}
	return n
}

func (p *parser) primary() *node {
	t := p.tok
	switch t.kind {
	case variable:
		p.next()
		return &node{op: opVar, s: t.s}
	case number:
		p.next()
		return &node{op: opConst, v: t.v}
	case text:
		p.next()
		return &node{op: opConst, v: t.s}
	case template:
		p.next()
		return p.fill(t.s, t.quote)
	case ticks:
		p.next()
		return &node{op: opShell, kids: []*node{p.fill(t.s, t.quote)}}
	case name:
		return p.named(strings.ToLower(t.s))
	case sign:
		switch t.s {
		case "(":
			return p.paren()
		case "[":
			p.next()
			return p.pairs("]")
		case "$":
			if p.next(); p.take("{") {
				n := &node{op: opVarVar, kids: []*node{p.expr(0)}}
				p.want("}")
				return n
			}
			return &node{op: opVarVar, kids: []*node{p.primary()}}
		}
	}
	p.wrong()
	return nil
}

// named reads an expression that begins with a word.
func (p *parser) named(w string) *node {
	t := p.tok
	p.next()
	one := func(o op, s string, least int) *node { return &node{op: o, s: s, kids: []*node{p.expr(least)}} }
	switch w {
	case "array":
		if p.take("(") {
			return p.pairs(")")
		}
	case "list":
		p.want("(")
		return p.pairs(")")
	case "isset":
		return &node{op: opIsset, kids: p.args()}
	case "empty":
		return &node{op: opEmpty, kids: []*node{p.paren()}}
	case "exit", "die":
		n := &node{op: opExit}
		if p.is("(") {
			n.kids = p.args()
		}
		return n
	case "print":
		return one(opPrint, "", bindTernary)
	case "include", "include_once", "require", "require_once":
		return one(opInclude, w, bindTernary)
	case "throw":
		return one(opThrow, "", 0)
	case "clone":
		return one(opClone, "", bindUnary)
	case "new":
		return p.newObject()
	case "static":
		if p.takeWord("function") || p.word("fn") {
			if p.takeWord("fn") {
				return p.arrow()
			}
			return p.closure()
		}
	case "function":
		return p.closure()
	case "fn":
		if p.is("(") || p.is("&") {
			return p.arrow()
		}
	case "match":
		if p.is("(") {
			return p.match()
		}
	case "true":
		return &node{op: opConst, v: true}
	case "false":
		return &node{op: opConst, v: false}
	case "null":
		return &node{op: opConst}
	}
	return &node{op: opName, s: t.s}
}

func (p *parser) closure() *node {
	p.take("&")
	return &node{op: opClosure, f: p.function()}
}

func (p *parser) arrow() *node {
	p.take("&")
	f := &function{arrow: true, params: p.params()}
	if p.take(":") {
		p.kind()
	}
	p.want("=>")
	f.body = &node{op: opReturn, kids: []*node{p.expr(bindTernary)}}
	return &node{op: opClosure, f: f}
}

func (p *parser) match() *node {
	n := &node{op: opMatch, kids: []*node{p.paren()}}
	p.want("{")
	for !p.take("}") {
		arm := &node{op: opBlock, kids: []*node{nil}} // the result, then what it is for
		if !p.takeWord("default") {
			for !p.is("=>") {
				arm.kids = append(arm.kids, p.expr(0))
				if !p.take(",") && !p.is("=>") {
					p.wrong()
				}
			}
		}
		p.want("=>")
		arm.kids[0] = p.expr(0)
		n.kids = append(n.kids, arm)
		if !p.take(",") && !p.is("}") {
			p.wrong()
		}
	}
	return n
}

func (p *parser) newObject() *node {
	n := &node{op: opNew, kids: []*node{nil}}
	switch {
	case p.takeWord("class"):
		var args []*node
		if p.is("(") {
			args = p.args()
		}
		n.c = p.class()
		n.c.name = "class@anonymous"
		n.kids = append(n.kids, args...)
		return n
	case p.tok.kind == name:
		n.s = p.tok.s
		p.next()
	case p.tok.kind == variable:
		n.kids[0] = &node{op: opVar, s: p.tok.s}
		p.next()
	default:
		n.kids[0] = p.primary()
	}
	if p.is("(") {
		n.kids = append(n.kids, p.args()...)
	}
	return n
}

// fill reads the variables in a double-quoted string, and its backslashes.
func (p *parser) fill(s string, quote byte) *node {
	n := &node{op: opJoin}
	var b strings.Builder
	add := func(e *node) {
		if b.Len() > 0 {
			n.kids = append(n.kids, &node{op: opConst, v: b.String()})
			b.Reset()
		}
		n.kids = append(n.kids, e)
	}
	for s != "" {
		p.step(1)
		i := strings.IndexAny(s, `\${`)
		if i < 0 {
			break
		}
		b.WriteString(s[:i])
		s = s[i:]
		switch {
		case s[0] == '\\':
			t, k := escape(s, quote)
			b.WriteString(t)
			s = s[k:]
		case strings.HasPrefix(s, "{$") || strings.HasPrefix(s, "${"):
			k := braces(s[strings.IndexByte(s, '{'):]) + strings.IndexByte(s, '{')
			if k < 3 || k > len(s) || s[k-1] != '}' {
				p.wrong()
			}
			in := s[1 : k-1]
			if s[0] == '$' {
				if in = s[2 : k-1]; span(in, isName) == len(in) {
					in = "$" + in
				} else {
					in = "${" + in + "}"
				}
			}
			q := &parser{lexer: lexer{src: in, code: true}, depth: p.depth, step: p.step}
			q.next()
			add(q.expr(0))
			s = s[k:]
		case s[0] == '$' && len(s) > 1 && isName(s[1]) && !isDigit(s[1]):
			k := 1 + span(s[1:], isName)
			e := &node{op: opVar, s: s[1:k]}
			s = s[k:]
			if strings.HasPrefix(s, "[") {
				if j := strings.IndexByte(s, ']'); j > 1 {
					e = &node{op: opIndex, kids: []*node{e, simpleKey(s[1:j])}}
					s = s[j+1:]
				}
			} else if strings.HasPrefix(s, "->") && len(s) > 2 && isName(s[2]) {
				j := 2 + span(s[2:], isName)
				e = &node{op: opProp, kids: []*node{e, {op: opConst, v: s[2:j]}}}
				s = s[j:]
			}
			add(e)
		default:
			b.WriteByte(s[0])
			s = s[1:]
		}
	}
	b.WriteString(s)
	if b.Len() > 0 || len(n.kids) == 0 {
		n.kids = append(n.kids, &node{op: opConst, v: b.String()})
	}
	return n
}

// simpleKey is what stands in the brackets of "$x[key]", without quotes.
func simpleKey(k string) *node {
	if k[0] == '$' {
		return &node{op: opVar, s: k[1:]}
	}
	return &node{op: opConst, v: key(strings.Trim(k, `'"`))}
}
