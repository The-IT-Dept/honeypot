package awk

import "strings"

// The tree. Expressions and statements are walked as they are.
type (
	expr interface{}

	numLit   float64
	strLit   string
	regexLit string
	varRef   struct {
		name  string
		local int // index in the frame, or -1
		cell  *cell
		sp    special
	}
	fieldRef struct{ i expr }
	indexRef struct {
		arr *varRef
		sub []expr
	}
	unary struct { // "-", "+", "!"
		op string
		x  expr
	}
	binary struct {
		op   string
		x, y expr
	}
	ternary struct{ c, x, y expr }
	assign  struct {
		op string // "" for =, else the arithmetic operator
		to expr
		x  expr
	}
	incDec struct {
		by   float64
		post bool
		to   expr
	}
	inExpr struct {
		sub []expr
		arr *varRef
	}
	group struct{ list []expr } // (a, b): only valid before "in" and after print
	call  struct {
		fn   *function
		name string
		args []expr
		line int
	}
	builtin struct {
		name string
		args []expr
	}
	getline struct {
		cmd, file expr
		to        expr
	}
)

type (
	stmt interface{}

	exprStmt  struct{ x expr }
	printStmt struct {
		format bool
		args   []expr
		op     string // "", ">", ">>", "|"
		dest   expr
	}
	ifStmt struct {
		c         expr
		then, alt stmt
	}
	loopStmt struct {
		init stmt
		c    expr
		post stmt
		body stmt
		do   bool
	}
	forIn struct {
		v    expr
		arr  *varRef
		body stmt
	}
	block []stmt
	jump  struct {
		kind ctl
		x    expr
	}
	deleteStmt struct {
		arr *varRef
		sub []expr
	}
)

type rule struct {
	begin, end bool
	pat, pat2  expr
	body       block // nil prints the record
	on         bool  // inside a range
}

type function struct {
	name   string
	params []string
	body   block
	ok     bool
}

type program struct {
	rules   []*rule
	funcs   map[string]*function
	globals map[string]*varRef
}

type parser struct {
	lex    lexer
	t      token
	prog   *program
	locals map[string]int
	noIn   bool
	noGt   bool // a '>' is a redirection
	depth  int
	calls  []*call
	loops  int
	begin  bool // in BEGIN or END, where there is no next
}

const maxDepth = 400

func (p *parser) enter() {
	if p.depth++; p.depth > maxDepth {
		fail(2, "line %d: program is nested too deeply", p.t.line)
	}
}

func (p *parser) advance() { p.t = p.lex.next() }

func (p *parser) is(s string) bool {
	return (p.t.kind == tOp || p.t.kind == tKeyword) && p.t.text == s
}

func (p *parser) accept(s string) bool {
	if p.is(s) {
		p.advance()
		return true
	}
	return false
}

func (p *parser) bad() {
	if p.t.kind == tEOF {
		fail(2, "line %d: syntax error at or near end of file", p.t.line)
	}
	fail(2, "line %d: syntax error at or near %s", p.t.line, p.near())
}

func (p *parser) near() string {
	if p.t.kind == tNewline {
		return "end of line"
	}
	return p.t.text
}

func (p *parser) want(s string) {
	if !p.accept(s) {
		if p.t.kind == tEOF {
			fail(2, "line %d: missing %s near end of file", p.t.line+1, s)
		}
		if s == ")" {
			fail(2, "line %d: missing ) near %s", p.t.line, p.near())
		}
		p.bad()
	}
}

func (p *parser) newlines() {
	for p.t.kind == tNewline {
		p.advance()
	}
}

func (p *parser) skip() {
	for p.t.kind == tNewline || p.is(";") {
		p.advance()
	}
}

func parse(src string) *program {
	p := &parser{lex: lexer{src: src, line: 1}, prog: &program{funcs: map[string]*function{}, globals: map[string]*varRef{}}}
	p.advance()
	for p.skip(); p.t.kind != tEOF; p.skip() {
		p.item()
	}
	for _, c := range p.calls {
		if !c.fn.ok {
			fail(2, "line %d: function %s never defined", p.t.line+1, c.name) // which mawk finds out at the end
		}
		if len(c.args) > len(c.fn.params) {
			fail(2, "line %d: too many arguments in call to %s", c.line, c.name)
		}
	}
	return p.prog
}

func (p *parser) item() {
	if p.accept("function") || p.accept("func") {
		if p.t.kind != tName && p.t.kind != tFunc {
			p.bad()
		}
		f := p.fn(p.t.text)
		if f.ok {
			p.bad()
		}
		p.advance()
		p.want("(")
		p.locals = map[string]int{}
		for !p.accept(")") {
			if p.t.kind != tName {
				p.bad()
			}
			p.locals[p.t.text] = len(f.params)
			f.params = append(f.params, p.t.text)
			p.advance()
			if p.accept(",") {
				p.newlines()
			} else if !p.is(")") {
				p.bad()
			}
		}
		p.newlines()
		f.ok = true
		f.body = p.block()
		p.locals = nil
		return
	}
	if p.is("}") {
		fail(2, "line %d: extra '}'\nawk: line %d: syntax error at or near end of line", p.t.line, p.t.line)
	}
	r := &rule{}
	defer func() { p.begin = false }()
	switch {
	case p.accept("BEGIN"):
		r.begin, p.begin = true, true
	case p.accept("END"):
		r.end, p.begin = true, true
	case !p.is("{"):
		r.pat = p.expr()
		if p.accept(",") {
			p.newlines()
			r.pat2 = p.expr()
		}
	}
	if p.is("{") {
		if r.body = p.block(); r.body == nil {
			r.body = block{}
		}
	} else if r.begin || r.end {
		p.bad()
	}
	p.prog.rules = append(p.prog.rules, r)
}

func (p *parser) fn(name string) *function {
	f := p.prog.funcs[name]
	if f == nil {
		f = &function{name: name}
		p.prog.funcs[name] = f
	}
	return f
}

func (p *parser) block() block {
	p.want("{")
	var b block
	for p.skip(); !p.is("}"); p.skip() {
		if p.t.kind == tEOF {
			fail(2, "line %d: missing } near end of file", p.t.line+1)
		}
		b = append(b, p.stmt())
	}
	p.advance()
	return b
}

// end takes what finishes a simple statement.
func (p *parser) end() {
	if p.t.kind == tNewline || p.is(";") {
		p.advance()
	} else if !p.is("}") && p.t.kind != tEOF {
		p.bad()
	}
}

// body is the statement of an if or a loop, which may be empty.
func (p *parser) body() stmt {
	if p.accept(";") {
		return block{}
	}
	p.newlines()
	if p.is("}") {
		return block{}
	}
	return p.stmt()
}

func (p *parser) loop() stmt {
	p.loops++
	defer func() { p.loops-- }()
	return p.body()
}

func (p *parser) stmt() stmt {
	p.enter()
	defer func() { p.depth-- }()
	switch {
	case p.is("{"):
		return p.block()
	case p.accept("if"):
		p.want("(")
		s := &ifStmt{c: p.expr()}
		p.want(")")
		s.then = p.body()
		save, t := p.lex, p.t
		p.skip()
		if p.accept("else") {
			s.alt = p.body()
		} else {
			p.lex, p.t = save, t
		}
		return s
	case p.accept("while"):
		p.want("(")
		s := &loopStmt{c: p.expr()}
		p.want(")")
		s.body = p.loop()
		return s
	case p.accept("do"):
		s := &loopStmt{do: true, body: p.loop()}
		p.skip()
		p.want("while")
		p.want("(")
		s.c = p.expr()
		p.want(")")
		p.end()
		return s
	case p.accept("for"):
		return p.forStmt()
	case p.is(";"):
		p.advance()
		return block{}
	}
	s := p.simple()
	p.end()
	return s
}

func (p *parser) forStmt() stmt {
	p.want("(")
	s := &loopStmt{}
	if !p.is(";") {
		save, t := p.lex, p.t
		if p.t.kind == tName {
			v := p.variable(p.t.text)
			p.advance()
			if p.accept("in") && p.t.kind == tName {
				arr := p.variable(p.t.text)
				p.advance()
				if p.accept(")") {
					return &forIn{v: v, arr: arr, body: p.loop()}
				}
			}
			p.lex, p.t = save, t
		}
		s.init = p.simple()
	}
	p.want(";")
	p.newlines()
	if !p.is(";") {
		s.c = p.expr()
	}
	p.want(";")
	p.newlines()
	if !p.is(")") {
		s.post = p.simple()
	}
	p.want(")")
	s.body = p.loop()
	return s
}

func (p *parser) simple() stmt {
	ends := func() bool { return p.t.kind == tNewline || p.t.kind == tEOF || p.is(";") || p.is("}") }
	switch {
	case p.is("print") || p.is("printf"):
		s := &printStmt{format: p.t.text == "printf"}
		p.advance()
		was := p.noGt
		p.noGt = true
		if !ends() && !p.is(">") && !p.is(">>") && !p.is("|") {
			s.args = p.list()
			if g, ok := s.args[0].(*group); ok && len(s.args) == 1 {
				s.args = g.list
			}
		}
		if p.is(">") || p.is(">>") || p.is("|") {
			s.op = p.t.text
			p.advance()
			s.dest = p.concat(true)
		}
		p.noGt = was
		if s.format && len(s.args) == 0 {
			fail(2, "line %d: no arguments in call to printf", p.t.line)
		}
		return s
	case p.accept("delete"):
		if p.t.kind != tName {
			p.bad()
		}
		s := &deleteStmt{arr: p.variable(p.t.text)}
		p.advance()
		if p.accept("[") {
			s.sub = p.list()
			p.want("]")
		}
		return s
	case p.is("break"), p.is("continue"), p.is("next"), p.is("nextfile"):
		word := p.t.text
		if word == "break" || word == "continue" {
			if p.loops == 0 {
				fail(2, "line %d: %s statement outside of loop", p.t.line, word)
			}
		} else if p.begin || p.locals != nil {
			fail(2, "line %d: improper use of %s", p.t.line, word)
		}
		p.advance()
		return &jump{kind: map[string]ctl{"break": ctlBreak, "continue": ctlContinue, "next": ctlNext, "nextfile": ctlNextFile}[word]}
	case p.is("exit") || p.is("return"):
		s := &jump{kind: ctlExit}
		if p.t.text == "return" {
			if p.locals == nil {
				fail(2, "line %d: return outside function body", p.t.line)
			}
			s.kind = ctlReturn
		}
		p.advance()
		if !ends() {
			s.x = p.expr()
		}
		return s
	}
	return &exprStmt{p.expr()}
}

func (p *parser) list() []expr {
	l := []expr{p.expr()}
	for p.accept(",") {
		p.newlines()
		l = append(l, p.expr())
	}
	return l
}

func (p *parser) variable(name string) *varRef {
	if i, ok := p.locals[name]; ok {
		return &varRef{name: name, local: i}
	}
	v := p.prog.globals[name]
	if v == nil {
		v = &varRef{name: name, local: -1, cell: &cell{}, sp: specials[name]}
		p.prog.globals[name] = v
	}
	return v
}

func lvalue(x expr) bool {
	switch x.(type) {
	case *varRef, *fieldRef, *indexRef:
		return true
	}
	return false
}

func (p *parser) expr() expr {
	p.enter()
	defer func() { p.depth-- }()
	x := p.ternary()
	if p.t.kind == tOp && lvalue(x) {
		switch p.t.text {
		case "=", "+=", "-=", "*=", "/=", "%=", "^=":
			op := strings.TrimSuffix(p.t.text, "=")
			p.advance()
			p.newlines()
			return &assign{op: op, to: x, x: p.expr()}
		}
	}
	return x
}

func (p *parser) ternary() expr {
	c := p.or()
	if !p.accept("?") {
		return c
	}
	p.newlines()
	t := &ternary{c: c, x: p.expr()}
	p.newlines()
	p.want(":")
	p.newlines()
	t.y = p.expr()
	return t
}

func (p *parser) or() expr {
	x := p.and()
	for p.accept("||") {
		p.newlines()
		x = &binary{"||", x, p.and()}
	}
	return x
}

func (p *parser) and() expr {
	x := p.in()
	for p.accept("&&") {
		p.newlines()
		x = &binary{"&&", x, p.in()}
	}
	return x
}

func (p *parser) in() expr {
	x := p.match()
	for !p.noIn && p.accept("in") {
		if p.t.kind != tName {
			p.bad()
		}
		sub := []expr{x}
		if g, ok := x.(*group); ok {
			sub = g.list
		}
		x = &inExpr{sub: sub, arr: p.variable(p.t.text)}
		p.advance()
	}
	return x
}

func (p *parser) match() expr {
	x := p.compare()
	for p.is("~") || p.is("!~") {
		op := p.t.text
		p.advance()
		x = &binary{op, x, p.compare()}
	}
	return x
}

func (p *parser) compare() expr {
	x := p.concat(false)
	for {
		switch {
		case p.is("<") || p.is("<=") || p.is("==") || p.is("!=") || p.is(">=") || p.is(">") && !p.noGt:
			op := p.t.text
			p.advance()
			x = &binary{op, x, p.concat(false)}
		case p.is("|") && p.peekGetline():
			p.advance()
			p.advance()
			x = &getline{cmd: x, to: p.optLvalue()}
		default:
			return x
		}
	}
}

func (p *parser) peekGetline() bool {
	l := p.lex
	defer func() { p.lex = l }()
	t := p.lex.next()
	return t.kind == tKeyword && t.text == "getline"
}

func (p *parser) optLvalue() expr {
	if p.t.kind == tName || p.is("$") {
		x := p.postfix(true)
		if lvalue(x) {
			return x
		}
		p.bad()
	}
	return nil
}

// starts reports whether the token can begin an operand of a concatenation.
func (p *parser) starts() bool {
	switch p.t.kind {
	case tNumber, tString, tName, tFunc:
		return true
	case tOp:
		switch p.t.text {
		case "$", "!", "(", "-", "+", "++", "--":
			return true
		}
	}
	return false
}

// concat parses a concatenation; dest means the target of a print, where it stops before a comparison anyway.
func (p *parser) concat(dest bool) expr {
	x := p.add()
	if dest {
		return x
	}
	for p.starts() && !p.is("+") && !p.is("-") {
		x = &binary{" ", x, p.add()}
	}
	return x
}

func (p *parser) add() expr {
	x := p.mul()
	for p.is("+") || p.is("-") {
		op := p.t.text
		p.advance()
		x = &binary{op, x, p.mul()}
	}
	return x
}

func (p *parser) mul() expr {
	x := p.unary()
	for p.is("*") || p.is("/") || p.is("%") {
		op := p.t.text
		p.advance()
		x = &binary{op, x, p.unary()}
	}
	return x
}

func (p *parser) unary() expr {
	p.enter()
	defer func() { p.depth-- }()
	if p.is("!") || p.is("-") || p.is("+") {
		op := p.t.text
		p.advance()
		return &unary{op, p.unary()}
	}
	return p.power()
}

func (p *parser) power() expr {
	x := p.postfix(false)
	if p.accept("^") {
		p.enter()
		defer func() { p.depth-- }()
		var y expr
		if p.is("-") || p.is("+") || p.is("!") {
			op := p.t.text
			p.advance()
			y = &unary{op, p.power()}
		} else {
			y = p.power()
		}
		return &binary{"^", x, y}
	}
	return x
}

func (p *parser) postfix(bare bool) expr {
	x := p.primary()
	if !bare && lvalue(x) {
		if p.accept("++") {
			return &incDec{1, true, x}
		}
		if p.accept("--") {
			return &incDec{-1, true, x}
		}
	}
	return x
}

func (p *parser) primary() expr {
	p.enter()
	defer func() { p.depth-- }()
	t := p.t
	switch t.kind {
	case tNumber:
		p.advance()
		return numLit(t.num)
	case tString:
		p.advance()
		return strLit(t.text)
	case tName:
		p.advance()
		if builtins[t.text] != 0 {
			if t.text == "length" {
				if p.is("(") {
					return p.builtin(t.text)
				}
				return &builtin{name: "length"}
			}
			if p.is("(") {
				return p.builtin(t.text)
			}
			p.bad()
		}
		v := p.variable(t.text)
		if p.accept("[") {
			was := p.noIn
			p.noIn = false
			x := &indexRef{arr: v, sub: p.list()}
			p.noIn = was
			p.want("]")
			return x
		}
		return v
	case tFunc:
		p.advance()
		if builtins[t.text] != 0 {
			return p.builtin(t.text)
		}
		c := &call{fn: p.fn(t.text), name: t.text, line: t.line, args: p.args()}
		p.calls = append(p.calls, c)
		return c
	case tKeyword:
		if p.accept("getline") {
			g := &getline{to: p.optLvalue()}
			if p.accept("<") {
				g.file = p.postfix(false)
			}
			return g
		}
	case tOp:
		switch t.text {
		case "/", "/=":
			if t.text == "/=" {
				p.lex.i--
			}
			re := p.lex.regex()
			if _, err := compile(re); err != nil {
				fail(2, "line %d: %s", t.line, err)
			}
			p.advance()
			return regexLit(re)
		case "$":
			p.advance()
			if p.is("++") || p.is("--") || p.is("-") || p.is("+") {
				return &fieldRef{p.unary()}
			}
			return &fieldRef{p.primary()}
		case "++", "--":
			p.advance()
			by := 1.0
			if t.text == "--" {
				by = -1
			}
			x := p.primary()
			if !lvalue(x) {
				p.bad()
			}
			return &incDec{by, false, x}
		case "(":
			p.advance()
			in, gt := p.noIn, p.noGt
			p.noIn, p.noGt = false, false
			l := p.list()
			p.noIn, p.noGt = in, gt
			p.want(")")
			if len(l) > 1 {
				return &group{l}
			}
			return &group1{l[0]}
		}
	}
	p.bad()
	return nil
}

// group1 is a parenthesised expression, which is not an lvalue or a bare regular expression to match on.
type group1 struct{ x expr }

func (p *parser) args() []expr {
	p.want("(")
	in, gt := p.noIn, p.noGt
	p.noIn, p.noGt = false, false
	defer func() { p.noIn, p.noGt = in, gt }()
	var l []expr
	for !p.is(")") {
		if p.is("}") || p.t.kind == tNewline {
			break // a parenthesis is missing
		}
		l = append(l, p.expr())
		if !p.accept(",") {
			break
		}
		p.newlines()
	}
	p.want(")")
	return l
}

func (p *parser) builtin(name string) expr {
	line := p.t.line
	b := &builtin{name: name, args: p.args()}
	lim := builtins[name]
	if name == "split" && len(b.args) == 0 {
		fail(2, "line %d: syntax error at or near )", line)
	}
	if n := len(b.args); n < lim/16 || n > lim%16 {
		fail(2, "line %d: wrong number of arguments in call to %s", line, name)
	}
	return b
}
