package py

import (
	"slices"
	"strconv"
	"strings"
)

type parser struct {
	l     *lexer
	toks  []tok
	i     int
	depth int
	file  *source
	lazy  bool // bodies of functions are left for later
	inner int  // how deep in functions
	cost  int  // nodes made
}

func (p *parser) t() *tok {
	for p.i >= len(p.toks) {
		p.more()
	}
	return &p.toks[p.i]
}

func (p *parser) more() {
	if p.l == nil {
		p.toks = append(p.toks, tok{k: tEnd})
		return
	}
	p.l.out = p.toks
	p.l.next()
	p.toks, p.l.out = p.l.out, nil
}

func (p *parser) peek(n int) *tok {
	for p.i+n >= len(p.toks) {
		if len(p.toks) > 0 && p.toks[len(p.toks)-1].k == tEnd {
			return &p.toks[len(p.toks)-1]
		}
		p.more()
	}
	return &p.toks[p.i+n]
}

func (p *parser) next() tok {
	t := *p.t()
	if t.k != tEnd {
		p.i++
	}
	return t
}

func (p *parser) is(s string) bool {
	t := p.t()
	return t.s == s && (t.k == tOp || t.kw)
}

func (p *parser) take(s string) bool {
	if p.is(s) {
		p.i++
		return true
	}
	return false
}

// soft is a word that is a keyword only here.
func (p *parser) soft(s string) bool { t := p.t(); return t.k == tName && !t.kw && t.s == s }

func (p *parser) fail() {
	t := p.t()
	switch t.k {
	case tIndent:
		text := p.l.lineText(t.line)
		end := len(text) - len(strings.TrimLeft(text, " \t\f")) - 1
		panic(&syntaxError{kind: "IndentationError", msg: "unexpected indent", line: t.line, eline: t.line, c0: end, c1: end})
	case tEnd, tNewline, tDedent:
		if p.l != nil && p.l.field == 0 && t.k != tNewline {
			panic(&syntaxError{kind: "SyntaxError", msg: "invalid syntax", line: t.line, eline: t.line, c0: t.c0, c1: t.c0 + 1, atEnd: true})
		}
		wrong(t.line, t.c0, t.c0+1, "invalid syntax")
	}
	if p.i > 0 && p.l != nil {
		p.sweep()
	}
	wrong(t.line, t.c0, t.c1, "invalid syntax")
}

// sweep reads on, for a mistake of the lexer's is told of before one of the parser's.
func (p *parser) sweep() {
	at := p.i
	line := p.t().line
	defer func() {
		if r := recover(); r != nil {
			if e, ok := r.(*syntaxError); ok && strings.HasSuffix(e.msg, "was never closed") && line <= e.line {
				p.i = at // it is not told of then
				return
			}
			panic(r)
		}
	}()
	for n := 0; n < 200_000; n++ {
		t := p.peek(n)
		if t.k == tEnd {
			break
		}
		if t.line > line+200 {
			break
		}
	}
	p.i = at
}

func (p *parser) badAt(n *Node, format string, a ...any) {
	panic(&syntaxError{kind: "SyntaxError", msg: sprintf(format, a...), line: int(n.at.line), c0: int(n.at.c0), eline: int(n.at.eline), c1: int(n.at.c1)})
}

// lateAt is for a mistake that CPython finds after it has parsed all, and can only show if there is a file.
func (p *parser) lateAt(n *Node, format string, a ...any) {
	panic(&syntaxError{kind: "SyntaxError", msg: sprintf(format, a...), line: int(n.at.line), c0: int(n.at.c0), eline: int(n.at.eline), c1: int(n.at.c1), noText: true})
}

func (p *parser) want(s string) tok {
	if !p.is(s) {
		p.fail()
	}
	return p.next()
}

func (p *parser) name() string {
	t := p.t()
	if t.k != tName || t.kw {
		p.fail()
	}
	p.i++
	p.file.cost(32)
	return t.s
}

func (p *parser) enter() {
	if p.depth++; p.depth > 1500 {
		panic(&syntaxError{kind: "RecursionError", msg: "maximum recursion depth exceeded during compilation"})
	}
}
func (p *parser) leave() { p.depth-- }

// tall is for what the program writes one after the other and the tree has one below the other: n is how many there are.
func (p *parser) tall(n int) {
	if n > 9990 {
		p.depth = 1500
		p.enter()
	}
}

func (p *parser) node(k kind) *Node {
	t := p.t()
	p.spend()
	return &Node{k: k, at: place{line: int32(t.line), c0: int32(t.c0), eline: int32(t.eline), c1: int32(t.c1)}}
}

// spend counts the parts of a program: one of more than so many would take the memory of others.
func (p *parser) spend() {
	p.file.cost(240)
	if p.cost++; p.cost > 200_000 {
		n := p.t().line
		panic(&syntaxError{kind: "MemoryError", line: n, eline: n})
	}
}

// from makes a node that begins where x does.
func (p *parser) from(k kind, x *Node) *Node {
	p.spend()
	return &Node{k: k, at: place{line: x.at.line, c0: x.at.c0, eline: x.at.eline, c1: x.at.c1}}
}

// done sets the end of a node at the last token read.
func (p *parser) done(n *Node) *Node {
	if p.i > 0 {
		t := &p.toks[p.i-1]
		n.at.eline, n.at.c1 = int32(t.eline), int32(t.c1)
	}
	return n
}

func (p *parser) module() *Node {
	b := &Node{k: kModule, at: place{line: 1, eline: 1}}
	for p.t().k != tEnd {
		p.trim()
		b.l = p.stmt(b.l)
	}
	return b
}

// trim forgets the tokens that were read.
func (p *parser) trim() {
	if p.i > 256 && p.l != nil {
		p.toks = append(p.toks[:0], p.toks[p.i-1:]...)
		p.i = 1
	}
}

func (p *parser) block(what string, line int) []*Node {
	p.enter()
	defer p.leave()
	if !p.is(":") {
		t := p.t()
		if t.k == tOp && t.s == "=" && (strings.HasPrefix(what, "'if") || strings.HasPrefix(what, "'while") || strings.HasPrefix(what, "'elif")) {
			p.fail()
		}
		if t.k == tNewline || t.k == tEnd || strings.HasPrefix(what, "function") || strings.HasPrefix(what, "'try") || strings.HasPrefix(what, "'else") || strings.HasPrefix(what, "'finally") {
			wrong(t.line, t.c0, max(t.c1, t.c0+1), "expected ':'")
		}
		p.fail()
	}
	p.next()
	if p.t().k != tNewline {
		return p.simple(nil)
	}
	p.next()
	p.indented(what, line)
	p.next()
	var l []*Node
	for p.t().k != tDedent && p.t().k != tEnd {
		p.trim()
		l = p.stmt(l)
	}
	p.next()
	return l
}

// atLast moves a mistake at the end of the source to the end of its last line.
func (p *parser) atLast(e *syntaxError) bool {
	if t := p.t(); t.k != tEnd || t.c0 != 0 || t.line < 2 || p.l == nil {
		return false
	}
	e.line--
	e.eline = e.line
	e.c0 = len(p.l.lineText(e.line))
	e.c1 = e.c0
	return true
}

// indented fails unless a block begins here.
func (p *parser) indented(what string, line int) {
	if t := p.t(); t.k != tIndent {
		e := &syntaxError{kind: "IndentationError", msg: "expected an indented block after " + what + " on line " + strconv.Itoa(line), line: max(1, t.line), eline: t.line, c0: t.c0, c1: t.c0 + 1, atEnd: t.k == tEnd}
		if t.k == tEnd || t.k == tDedent {
			if e.c1 = t.c1; !p.atLast(e) && t.k == tDedent {
				e.c0 = -1
			}
		} else {
			e.c1 = t.c1
			if p.peek(0).k == tName {
				e.c1 = t.c0 + len(t.s)
			}
		}
		panic(e)
	}
}

func (p *parser) stmt(to []*Node) []*Node {
	p.enter()
	defer p.leave()
	n := p.node(kNone)
	t := *p.t()
	if t.k == tIndent {
		p.fail()
	}
	if t.k == tOp && t.s == "@" {
		var ds []*Node
		for p.take("@") {
			ds = append(ds, p.named())
			p.newline()
		}
		if !p.is("def") && !p.is("class") && !p.is("async") {
			p.fail()
		}
		l := p.stmt(nil)
		if l[0].k != kFunctionDef && l[0].k != kClassDef {
			p.fail()
		}
		l[0].m = ds
		return append(to, l[0])
	}
	if t.k == tName {
		switch t.s {
		case "if":
			return append(to, p.ifStmt())
		case "while":
			p.next()
			n.k, n.a = kWhile, p.condition()
			n.l = p.block("'while' statement", t.line)
			n.m = p.orElse()
			return append(to, p.done(n))
		case "for":
			return append(to, p.forStmt(n, 0))
		case "def":
			return append(to, p.def(n, 0))
		case "class":
			return append(to, p.class(n))
		case "try":
			return append(to, p.try())
		case "with":
			return append(to, p.with(n, 0))
		case "async":
			p.next()
			switch {
			case p.is("def"):
				return append(to, p.def(n, 1))
			case p.is("for"):
				return append(to, p.forStmt(n, 1))
			case p.is("with"):
				return append(to, p.with(n, 1))
			}
			p.fail()
		case "match":
			if p.isMatch() {
				return append(to, p.match())
			}
		case "else", "elif", "except", "finally":
			p.fail()
		}
	}
	return p.simple(to)
}

func (p *parser) forStmt(n *Node, async int) *Node {
	line := p.next().line
	n.k, n.n = kFor, async
	n.a = p.targets()
	if !p.is("in") {
		p.fail()
	}
	p.next()
	n.b = p.exprs()
	n.l = p.block("'for' statement", line)
	n.m = p.orElse()
	return p.done(n)
}

func (p *parser) with(n *Node, async int) *Node {
	line := p.next().line
	n.k, n.n = kWith, async
	paren := p.is("(") && p.withParen()
	for {
		i := p.node(kWithItem)
		i.a = p.expr()
		if p.take("as") {
			i.b = p.target()
		}
		if n.o = append(n.o, i); !p.take(",") || paren && p.is(")") {
			break
		}
	}
	if paren {
		p.want(")")
	}
	n.l = p.block("'with' statement", line)
	return p.done(n)
}

// withParen looks whether the parenthesis after with holds items, not an expression, and takes it if so.
func (p *parser) withParen() bool {
	depth := 0
	for j := 0; ; j++ {
		switch t := p.peek(j); {
		case t.k == tEnd:
			return false
		case t.k == tOp && (t.s == "(" || t.s == "[" || t.s == "{"):
			depth++
		case t.k == tOp && (t.s == ")" || t.s == "]" || t.s == "}"):
			if depth--; depth == 0 {
				return false
			}
		case t.kw && t.s == "as" && depth == 1:
			p.next()
			return true
		}
	}
}

// condition reads what if and while test.
func (p *parser) condition() *Node {
	c := p.named()
	if p.is("=") {
		if c.k == kName || c.k == kAttribute || c.k == kSubscript {
			p.next()
			p.expr()
			p.done(c)
			p.badAt(c, "invalid syntax. Maybe you meant '==' or ':=' instead of '='?")
		}
		p.assignable(c, "assign to")
	}
	return c
}

func (p *parser) ifStmt() *Node {
	p.enter()
	defer p.leave()
	n := p.node(kIf)
	word := p.next()
	n.a = p.condition()
	n.l = p.block("'"+word.s+"' statement", word.line)
	if p.is("elif") {
		n.m = []*Node{p.ifStmt()}
	} else {
		n.m = p.orElse()
	}
	return p.done(n)
}

func (p *parser) orElse() []*Node {
	if line := p.t().line; p.take("else") {
		return p.block("'else' statement", line)
	}
	return nil
}

func (p *parser) try() *Node {
	n := p.node(kTry)
	line := p.next().line
	n.l = p.block("'try' statement", line)
	for p.is("except") {
		h := p.node(kHandler)
		line := p.next().line
		star := p.take("*")
		what := "'except' statement"
		if star {
			n.n = 1
			what = "'except*' statement"
		}
		if !p.is(":") && p.t().k != tNewline {
			if h.a = p.expr(); p.is(",") {
				for p.take(",") {
					if p.is(":") {
						break
					}
					p.expr()
				}
				x := p.done(p.from(kTuple, h.a))
				p.badAt(x, "multiple exception types must be parenthesized")
			}
			if p.take("as") {
				h.s = p.name()
			}
		}
		h.l = p.block(what, line)
		n.o = append(n.o, p.done(h))
	}
	if n.o != nil {
		n.m = p.orElse()
	}
	if line := p.t().line; p.take("finally") {
		n.x = p.block("'finally' statement", line)
	} else if n.o == nil {
		t := p.t()
		e := &syntaxError{kind: "SyntaxError", msg: "expected 'except' or 'finally' block", line: t.line, eline: t.line, c0: t.c0, c1: max(t.c1, t.c0+1), atEnd: t.k == tEnd}
		p.atLast(e)
		panic(e)
	}
	return p.done(n)
}

func (p *parser) typeParams() (l []*Node) {
	if !p.take("[") {
		return nil
	}
	for !p.is("]") {
		n := p.node(kTypeVar)
		if p.take("**") {
			n.k = kParamSpec
		} else if p.take("*") {
			n.k = kTypeVarTuple
		}
		n.s = p.name()
		if p.take(":") {
			n.a = p.expr()
		}
		if l = append(l, p.done(n)); !p.take(",") {
			break
		}
	}
	p.want("]")
	return l
}

func (p *parser) def(n *Node, async int) *Node {
	line := p.next().line
	n.k, n.n = kFunctionDef, async
	n.s = p.name()
	n.o = p.typeParams()
	if !p.is("(") {
		t := p.t()
		wrong(t.line, t.c0, max(t.c1, t.c0+1), "expected '('")
	}
	p.next()
	args := p.params(")")
	n.x = args
	p.want(")")
	if p.take("->") {
		n.a = p.exprs()
	}
	if p.lazy && p.inner == 0 && n.o == nil && p.is(":") && p.peek(1).k == tNewline && p.i+2 >= len(p.toks) {
		l := p.l
		n.lazy = &lazyBody{off: l.i, line: l.line, start: l.start, indent: slices.Clone(l.indent), narrow: slices.Clone(l.narrow)}
		l.skip(l.indent[len(l.indent)-1])
		p.toks = p.toks[:0]
		p.i = 0
		p.toks = append(p.toks, tok{k: tNewline, line: l.line, eline: l.line})
		p.i = 1
		return n
	}
	p.inner++
	n.l = p.block("function definition", line)
	p.inner--
	return p.done(n)
}

func (p *parser) class(n *Node) *Node {
	line := p.next().line
	n.k, n.s = kClassDef, p.name()
	n.o = p.typeParams()
	parts := &classParts{}
	n.x = parts
	if p.take("(") {
		call := &Node{}
		p.args(call)
		parts.bases, parts.keywords = call.l, call.m
	}
	n.l = p.block("class definition", line)
	return p.done(n)
}

func (p *parser) params(end string) *arguments {
	r := &arguments{}
	seen := map[string]bool{}
	name := func() *Node {
		a := p.node(kArg)
		if p.is("(") {
			p.fail()
		}
		if a.s = p.name(); seen[a.s] {
			p.lateAt(a, "duplicate argument '%s' in function definition", a.s)
		}
		seen[a.s] = true
		if end == ")" && p.take(":") {
			if p.is("*") {
				s := p.node(kStarred)
				p.next()
				s.a = p.expr()
				a.a = p.done(s)
			} else {
				a.a = p.expr()
			}
		}
		return p.done(a)
	}
	starred := false
	for !p.is(end) {
		switch {
		case p.is("**"):
			p.next()
			r.kw = name()
			if p.is("=") {
				t := p.t()
				wrong(t.line, t.c0, t.c1, "var-keyword argument cannot have default value")
			}
			p.take(",")
			if !p.is(end) {
				t := p.t()
				if t.k == tName && !t.kw || t.s == "*" || t.s == "**" || t.s == "/" {
					wrong(t.line, t.c0, t.c1, "arguments cannot follow var-keyword argument")
				}
				p.fail()
			}
			return r
		case p.is("*"):
			t := p.next()
			if starred {
				wrong(t.line, t.c0, t.c1, "* argument may appear only once")
			}
			if starred = true; !p.is(",") {
				if p.is(end) {
					wrong(t.line, t.c0, t.c1, "named arguments must follow bare *")
				}
				r.star = name()
			} else if q := p.peek(1); q.s == end || q.s == "**" {
				wrong(t.line, t.c0, t.c1, "named arguments must follow bare *")
			}
		case p.is("/"):
			t := p.next()
			if len(r.pos) == 0 {
				wrong(t.line, t.c0, t.c1, "at least one argument must precede /")
			}
			r.only = len(r.pos)
		default:
			a := name()
			if p.take("=") {
				if p.is(")") || p.is(",") {
					t := p.toks[p.i-1]
					wrong(t.line, t.c0, t.c1, "expected default value expression")
				}
				a.b = p.expr()
			} else if n := len(r.pos); n > 0 && r.pos[n-1].b != nil && !starred {
				p.badAt(a, "parameter without a default follows parameter with a default")
			}
			if starred {
				r.kwonly = append(r.kwonly, a)
			} else {
				r.pos = append(r.pos, a)
			}
		}
		if !p.take(",") {
			break
		}
	}
	return r
}

func (p *parser) newline() {
	if k := p.t().k; k != tNewline && k != tEnd {
		p.fail()
	}
	p.next()
}

// simple reads the statements of one line.
func (p *parser) simple(l []*Node) []*Node {
	for {
		l = append(l, p.small())
		if !p.take(";") || p.t().k == tNewline {
			break
		}
	}
	p.newline()
	return l
}

func augmented(s string) bool {
	switch s {
	case "+=", "-=", "*=", "/=", "//=", "%=", "**=", "&=", "|=", "^=", ">>=", "<<=", "@=":
		return true
	}
	return false
}

func (p *parser) last() bool { k := p.t().k; return k == tNewline || k == tEnd || p.is(";") }

func (p *parser) small() *Node {
	n := p.node(kNone)
	t := *p.t()
	if t.kw {
		switch t.s {
		case "pass", "break", "continue":
			p.next()
			n.k = map[string]kind{"pass": kPass, "break": kBreak, "continue": kContinue}[t.s]
			return n
		case "return":
			p.next()
			if n.k = kReturn; !p.last() {
				n.a = p.exprs()
			}
			return p.done(n)
		case "raise":
			p.next()
			if n.k = kRaise; !p.last() {
				if n.a = p.expr(); p.take("from") {
					n.b = p.expr()
				}
			}
			return p.done(n)
		case "assert":
			p.next()
			if n.k, n.a = kAssert, p.expr(); p.take(",") {
				n.b = p.expr()
			}
			return p.done(n)
		case "del":
			p.next()
			n.k = kDelete
			x := p.exprs()
			if n.l = []*Node{x}; x.k == kTuple && !x.paren {
				n.l = x.l
			}
			for _, x := range n.l {
				p.assignable(x, "delete")
			}
			return p.done(n)
		case "global", "nonlocal":
			p.next()
			if n.k = kGlobal; t.s == "nonlocal" {
				n.k = kNonlocal
			}
			names := []string{p.name()}
			for p.take(",") {
				names = append(names, p.name())
			}
			n.x = names
			return p.done(n)
		case "import":
			p.next()
			n.k = kImport
			for {
				a := p.node(kAlias)
				if a.s = p.dotted(); p.take("as") {
					a.v = p.name()
				}
				if n.o = append(n.o, p.done(a)); !p.take(",") {
					return p.done(n)
				}
			}
		case "from":
			return p.fromStmt(n)
		}
	}
	if t.k == tName && t.s == "type" && !t.kw {
		if q := p.peek(1); q.k == tName && !q.kw {
			if r := p.peek(2); r.k == tOp && (r.s == "=" || r.s == "[") {
				p.next()
				n.k, n.a = kTypeAlias, p.node(kName)
				n.a.s = p.name()
				n.o = p.typeParams()
				p.want("=")
				n.b = p.expr()
				return p.done(n)
			}
		}
	}
	first := p.i
	x := p.exprs()
	if x.k == kNamedExpr && !x.paren {
		t := p.toks[first+1]
		wrong(t.line, t.c0, t.c1, "invalid syntax")
	}
	if x.k == kName && (x.s == "print" || x.s == "exec") && !p.last() {
		if q := p.t(); q.k == tStr || q.k == tNum || q.k == tFstr || q.k == tName && !q.kw {
			for !p.last() {
				p.next()
			}
			p.done(x)
			p.badAt(x, "Missing parentheses in call to '%s'. Did you mean %s(...)?", x.s, x.s)
		}
	}
	if q := *p.t(); q.k == tOp && augmented(q.s) {
		if x.k != kName && x.k != kAttribute && x.k != kSubscript {
			p.badAt(x, "'%s' is an illegal expression for augmented assignment", describe(x))
		}
		p.next()
		n.k, n.s, n.a, n.b = kAugAssign, q.s[:len(q.s)-1], x, p.exprs()
		return p.done(n)
	}
	if p.is(":") && x.k != kTuple && x.k != kConstant {
		if x.k == kList {
			p.badAt(x, "only single target (not list) can be annotated")
		}
		if x.k != kName && x.k != kAttribute && x.k != kSubscript {
			p.badAt(x, "illegal target for annotation")
		}
		p.next()
		n.k, n.a, n.b = kAnnAssign, x, p.expr()
		if x.k == kName && !x.paren {
			n.n = 1
		}
		if p.take("=") {
			n.c = p.exprs()
		}
		return p.done(n)
	}
	if !p.is("=") {
		if p.is(":=") || !p.last() && (x.k == kName || x.k == kConstant || x.k == kCall) {
			p.fail()
		}
		n.k, n.a = kExpr, x
		return p.done(n)
	}
	n.k = kAssign
	for p.take("=") {
		p.assignable(x, "assign to")
		n.l = append(n.l, x)
		if p.last() {
			p.fail()
		}
		x = p.exprs()
	}
	n.a = x
	return p.done(n)
}

func (p *parser) fromStmt(n *Node) *Node {
	p.next()
	n.k = kImportFrom
	for {
		if p.take(".") {
			n.n++
		} else if p.take("...") {
			n.n += 3
		} else {
			break
		}
	}
	if !p.is("import") {
		n.s = p.dotted()
	}
	p.want("import")
	if p.is("*") {
		a := p.node(kAlias)
		a.s = "*"
		p.next()
		n.o = []*Node{a}
		return p.done(n)
	}
	paren := p.take("(")
	for {
		a := p.node(kAlias)
		if p.t().k == tNewline {
			t := p.t()
			wrong(t.line, t.c0, t.c0+1, "invalid syntax")
		}
		if a.s = p.name(); p.take("as") {
			a.v = p.name()
		}
		if n.o = append(n.o, p.done(a)); !p.take(",") || paren && p.is(")") {
			break
		}
		if p.t().k == tNewline {
			t := p.t()
			wrong(t.line, t.c0, t.c0+1, "trailing comma not allowed without surrounding parentheses")
		}
	}
	if paren {
		p.want(")")
	}
	return p.done(n)
}

// describe is what the messages about a wrong target call it.
func describe(x *Node) string {
	switch x.k {
	case kConstant:
		switch x.v {
		case None:
			return "None"
		case true:
			return "True"
		case false:
			return "False"
		case Ellipsis:
			return "ellipsis"
		}
		return "literal"
	case kCall:
		return "function call"
	case kBinOp, kBoolOp, kUnaryOp:
		return "expression"
	case kCompare:
		return "comparison"
	case kJoinedStr:
		return "f-string expression"
	case kIfExp:
		return "conditional expression"
	case kLambda:
		return "lambda"
	case kGeneratorExp:
		return "generator expression"
	case kListComp:
		return "list comprehension"
	case kSetComp:
		return "set comprehension"
	case kDictComp:
		return "dict comprehension"
	case kDict:
		return "dict literal"
	case kSet:
		return "set display"
	case kAwait:
		return "await expression"
	case kYield, kYieldFrom:
		return "yield expression"
	case kNamedExpr:
		return "named expression"
	case kTuple:
		return "tuple"
	case kList:
		return "list"
	case kStarred:
		return "starred"
	case kName:
		return "name"
	}
	return "expression"
}

func (p *parser) assignable(x *Node, how string) {
	switch x.k {
	case kAttribute, kSubscript:
		return
	case kName:
		if x.s == "__debug__" {
			p.badAt(x, "cannot %s __debug__", map[bool]string{true: "delete", false: "assign to"}[how == "delete"])
		}
		return
	case kStarred:
		if how == "delete" {
			p.badAt(x, "cannot delete starred")
		}
		p.assignable(x.a, how)
		return
	case kTuple, kList:
		if how != "delete" {
			how = "bind" // one among others, which nobody compares
		}
		for _, y := range x.l {
			p.assignable(y, how)
		}
		return
	}
	if how == "delete" {
		p.badAt(x, "cannot delete %s", describe(x))
	}
	if x.k == kConstant && (x.v == None || x.v == true || x.v == false) || x.k == kYield || x.k == kYieldFrom {
		tail := ""
		if x.k != kConstant {
			tail = " here. Maybe you meant '==' instead of '='?"
			if x.k == kYield || x.k == kYieldFrom {
				p.badAt(x, "assignment to yield expression not possible")
			}
		}
		p.badAt(x, "cannot assign to %s%s", describe(x), tail)
	}
	if how == "bind" {
		p.badAt(x, "cannot assign to %s", describe(x))
	}
	p.badAt(x, "cannot assign to %s here. Maybe you meant '==' instead of '='?", describe(x))
}

func (p *parser) dotted() string {
	l := []string{p.name()}
	n := len(l[0])
	for p.take(".") {
		l = append(l, p.name())
		n += 1 + len(l[len(l)-1])
	}
	p.file.cost(n)
	return strings.Join(l, ".")
}

func (p *parser) target() *Node {
	x := p.primary()
	p.assignable(x, "bind")
	return x
}

// targets are those of a for.
func (p *parser) targets() *Node {
	n := p.node(kTuple)
	for {
		if p.is("*") {
			s := p.node(kStarred)
			p.next()
			s.a = p.target()
			n.l = append(n.l, p.done(s))
		} else {
			x := p.binary(4)
			p.assignable(x, "bind")
			n.l = append(n.l, x)
		}
		if !p.take(",") {
			if len(n.l) == 1 && n.l[0].k != kStarred {
				return n.l[0]
			}
			return p.done(n)
		}
		if p.is("in") || p.is("=") {
			return p.done(n)
		}
	}
}

func (p *parser) yield() *Node {
	p.enter()
	defer p.leave()
	n := p.node(kYield)
	p.next()
	if p.take("from") {
		n.k, n.a = kYieldFrom, p.expr()
	} else if !p.last() && !p.is(")") && !p.is("]") && !p.is("}") && !p.is("=") {
		n.a = p.exprs()
	}
	return p.done(n)
}

// exprs is an expression, or a tuple without its parentheses.
func (p *parser) exprs() *Node {
	if p.is("yield") {
		return p.yield()
	}
	x := p.item()
	if !p.is(",") {
		if x.k == kStarred {
			if p.is("=") {
				p.lateAt(x, "starred assignment target must be in a list or tuple")
			}
			p.lateAt(x, "can't use starred expression here")
		}
		return x
	}
	n := p.from(kTuple, x)
	n.l = []*Node{x}
	for p.take(",") {
		if t := p.t(); t.k == tNewline || t.k == tEnd || t.k == tOp && (t.s == ")" || t.s == "]" || t.s == "}" || t.s == "=" || t.s == ":" || t.s == ";") {
			break
		}
		n.l = append(n.l, p.item())
	}
	return p.done(n)
}

func (p *parser) item() *Node {
	if p.is("*") {
		n := p.node(kStarred)
		p.next()
		n.a = p.binary(4)
		return p.done(n)
	}
	return p.named()
}

func (p *parser) named() *Node {
	x := p.expr()
	if p.is(":=") {
		if x.k != kName {
			p.badAt(x, "cannot use assignment expressions with %s", describe(x))
		}
		p.next()
		n := p.from(kNamedExpr, x)
		n.a, n.b = x, p.expr()
		return p.done(n)
	}
	return x
}

func (p *parser) expr() *Node {
	p.enter()
	defer p.leave()
	if p.is("lambda") {
		n := p.node(kLambda)
		p.next()
		n.x = p.params(":")
		p.want(":")
		n.a = p.expr()
		return p.done(n)
	}
	x := p.binary(0)
	if !p.is("if") {
		return x
	}
	p.next()
	n := p.from(kIfExp, x)
	n.b, n.a = x, p.binary(0)
	if !p.is("else") {
		if t := p.t(); t.kw && t.s == "else" || t.k == tOp && (t.s == ":" || t.s == "=") {
			p.fail()
		}
		p.done(n)
		p.badAt(n, "expected 'else' after 'if' expression")
	}
	p.next()
	n.c = p.expr()
	return p.done(n)
}

// level is how tightly a binary operator binds: 4 is |, and 0 to 3 are or, and, not and comparisons.
func level(s string) int {
	switch s {
	case "|":
		return 4
	case "^":
		return 5
	case "&":
		return 6
	case "<<", ">>":
		return 7
	case "+", "-":
		return 8
	case "*", "/", "//", "%", "@":
		return 9
	}
	return -1
}

func (p *parser) binary(lv int) *Node {
	p.enter()
	defer p.leave()
	switch lv {
	case 0, 1:
		word := [...]string{"or", "and"}[lv]
		x := p.binary(lv + 1)
		if !p.is(word) {
			return x
		}
		n := p.from(kBoolOp, x)
		n.s, n.l = word, []*Node{x}
		for p.take(word) {
			n.l = append(n.l, p.binary(lv+1))
		}
		return p.done(n)
	case 2:
		if p.is("not") {
			n := p.node(kUnaryOp)
			p.next()
			n.s, n.a = "not", p.binary(2)
			return p.done(n)
		}
		return p.binary(3)
	case 3:
		return p.compare()
	}
	x := p.unary()
	for n := 0; ; n++ {
		p.tall(n)
		t := *p.t()
		if t.k != tOp {
			return x
		}
		l := level(t.s)
		if l < lv {
			return x
		}
		p.next()
		n := p.from(kBinOp, x)
		n.at.op, n.at.opEnd, n.at.opLine = int32(t.c0), int32(t.c1), int32(t.line)
		n.s, n.a = t.s, x
		if l == 9 {
			n.b = p.unary()
		} else {
			n.b = p.binary(l + 1)
		}
		x = p.done(n)
	}
}

func (p *parser) compare() *Node {
	x := p.binary(4)
	var ops []string
	var n *Node
	for {
		t := *p.t()
		op := ""
		switch {
		case t.k == tOp && (t.s == "==" || t.s == "!=" || t.s == "<" || t.s == ">" || t.s == "<=" || t.s == ">="):
			op = t.s
		case t.kw && (t.s == "in" || t.s == "is"):
			op = t.s
		case t.kw && t.s == "not" && p.peek(1).kw && p.peek(1).s == "in":
			p.next()
			op = "not in"
		}
		if op == "" {
			break
		}
		if n == nil {
			n = p.from(kCompare, x)
			n.a = x
		}
		p.next()
		if op == "is" && p.take("not") {
			op = "is not"
		}
		ops = append(ops, op)
		n.l = append(n.l, p.binary(4))
	}
	if n == nil {
		return x
	}
	n.x = ops
	return p.done(n)
}

func (p *parser) unary() *Node {
	t := p.t()
	if t.k == tOp && (t.s == "-" || t.s == "+" || t.s == "~") {
		p.enter()
		defer p.leave()
		n := p.node(kUnaryOp)
		n.s = p.next().s
		n.a = p.unary()
		return p.done(n)
	}
	x := p.primary()
	if t := *p.t(); t.is("**") {
		p.enter()
		defer p.leave()
		p.next()
		n := p.from(kBinOp, x)
		n.at.op, n.at.opEnd, n.at.opLine = int32(t.c0), int32(t.c1), int32(t.line)
		n.s, n.a, n.b = "**", x, p.unary()
		return p.done(n)
	}
	return x
}

// args reads the arguments of a call into l and m, up to the parenthesis.
func (p *parser) args(to *Node) {
	open := p.toks[p.i-1]
	seen := map[string]bool{}
	for !p.is(")") {
		t := *p.t()
		q := p.peek(1)
		switch {
		case p.is("**"):
			n := p.node(kKeyword)
			p.next()
			n.a = p.expr()
			to.m = append(to.m, p.done(n))
		case t.k == tName && !t.kw && q.k == tOp && q.s == "=":
			n := p.node(kKeyword)
			n.s = p.name()
			p.next()
			if p.is(")") || p.is(",") {
				wrong(t.line, t.c0, q.c1, "expected argument value expression")
			}
			n.a = p.expr()
			if seen[n.s] {
				p.done(n)
				p.lateAt(n, "keyword argument repeated: %s", n.s)
			}
			seen[n.s] = true
			to.m = append(to.m, p.done(n))
		default:
			first := p.i
			x := p.item()
			if p.is("for") || p.is("async") && p.peek(1).s == "for" {
				g := p.from(kGeneratorExp, x)
				g.a = x
				p.generators(g)
				alone := len(to.l) == 0 && len(to.m) == 0 && !p.is(",")
				if !alone && (len(to.l) > 0 || len(to.m) > 0 || !p.peek(1).is(")")) {
					p.badAt(p.done(g), "Generator expression must be parenthesized")
				}
				g.at.line, g.at.c0 = int32(open.line), int32(open.c0)
				g.at.eline, g.at.c1 = int32(p.t().eline), int32(p.t().c1)
				x = g
			} else if p.is("=") {
				if x.k == kConstant && describe(x) != "literal" {
					p.next()
					p.badAt(p.done(p.from(kName, x)), "cannot assign to %s", describe(x))
				}
				p.next()
				p.badAt(p.done(p.from(kName, x)), "expression cannot contain assignment, perhaps you meant \"==\"?")
			} else if !p.is(",") && !p.is(")") {
				t := *p.t()
				if t.k == tName && !t.kw || t.k == tNum || t.k == tStr || t.k == tFstr || t.kw && (t.s == "None" || t.s == "True" || t.s == "False" || t.s == "lambda" || t.s == "not") {
					p.sweep()
					f := p.toks[first]
					p.expr()
					y := p.toks[p.i-1]
					panic(&syntaxError{kind: "SyntaxError", msg: "invalid syntax. Perhaps you forgot a comma?", line: f.line, c0: f.c0, eline: y.eline, c1: y.c1})
				}
			}
			if len(to.m) > 0 && x.k == kStarred && to.m[len(to.m)-1].s == "" {
				c := p.toks[first-1]
				wrong(c.line, c.c0, p.toks[p.i-1].c1, "iterable argument unpacking follows keyword argument unpacking")
			}
			if len(to.m) > 0 && x.k != kStarred {
				if to.m[len(to.m)-1].s == "" {
					p.badAt(x, "positional argument follows keyword argument unpacking")
				}
				t := p.toks[p.i]
				wrong(t.line, t.c0, t.c1, "positional argument follows keyword argument")
			}
			to.l = append(to.l, x)
		}
		if !p.take(",") {
			break
		}
	}
	if !p.is(")") {
		p.fail()
	}
	p.next()
}

func (t *tok) is(s string) bool { return t.k == tOp && t.s == s }

func (p *parser) primary() *Node {
	if p.is("await") {
		p.enter()
		defer p.leave()
		n := p.node(kAwait)
		p.next()
		n.a = p.primary()
		return p.done(n)
	}
	x := p.atom()
	for n := 0; ; n++ {
		p.tall(n)
		t := *p.t()
		if t.k != tOp {
			return x
		}
		switch t.s {
		case "(":
			n := p.from(kCall, x)
			n.a = x
			p.next()
			p.args(n)
			x = p.done(n)
		case "[":
			n := p.from(kSubscript, x)
			n.at.op, n.at.opEnd, n.at.opLine = int32(t.c0), int32(t.c1), int32(t.line)
			p.next()
			n.a, n.b = x, p.subscript()
			if !p.is("]") {
				if q := p.t(); q.k == tName && !q.kw || q.k == tNum || q.k == tStr {
					p.sweep()
					f := n.b
					p.expr()
					p.badAt(p.done(p.from(kName, f)), "invalid syntax. Perhaps you forgot a comma?")
				}
			}
			p.want("]")
			x = p.done(n)
		case ".":
			n := p.from(kAttribute, x)
			p.next()
			n.a, n.s = x, p.name()
			x = p.done(n)
		default:
			return x
		}
	}
}

func (p *parser) subscript() *Node {
	one := func() *Node {
		stop := func() bool { return p.is(":") || p.is("]") || p.is(",") }
		n := p.node(kSlice)
		if !stop() {
			if n.a = p.item(); !p.is(":") {
				return n.a
			}
		}
		if !p.is(":") {
			p.fail()
		}
		for i := 0; i < 2 && p.take(":"); i++ {
			if !stop() {
				if i == 0 {
					n.b = p.expr()
				} else {
					n.c = p.expr()
				}
			}
		}
		return p.done(n)
	}
	x := one()
	if !p.is(",") {
		if x.k != kStarred {
			return x
		}
		n := p.from(kTuple, x)
		n.l = []*Node{x}
		return p.done(n)
	}
	n := p.from(kTuple, x)
	n.l = []*Node{x}
	for p.take(",") && !p.is("]") {
		n.l = append(n.l, one())
	}
	return p.done(n)
}

// generators reads the for clauses of a comprehension.
func (p *parser) generators(n *Node) {
	if n.a.k == kStarred {
		p.badAt(n.a, "iterable unpacking cannot be used in comprehension")
	}
	for p.is("for") || p.is("async") && p.peek(1).s == "for" {
		c := p.node(kComprehension)
		if p.take("async") {
			c.n = 1
		}
		p.next()
		c.a = p.targets()
		p.want("in")
		c.b = p.binary(0)
		for p.take("if") {
			c.l = append(c.l, p.cond())
		}
		n.o = append(n.o, p.done(c))
	}
	p.done(n)
}

// cond is a condition of a comprehension, which may be a walrus but not a ternary.
func (p *parser) cond() *Node {
	x := p.binary(0)
	if x.k == kName && p.is(":=") {
		p.next()
		n := p.from(kNamedExpr, x)
		n.a, n.b = x, p.expr()
		return p.done(n)
	}
	return x
}

func (p *parser) atom() *Node {
	p.enter()
	defer p.leave()
	n := p.node(kConstant)
	t := *p.t()
	switch t.k {
	case tName:
		if !t.kw {
			p.i++
			n.k, n.s = kName, t.s
			return n
		}
		switch t.s {
		case "None":
			n.v = None
		case "True":
			n.v = true
		case "False":
			n.v = false
		default:
			p.fail()
		}
		p.i++
		return n
	case tNum:
		p.i++
		n.v = t.v
		return n
	case tStr, tFstr:
		return p.str()
	case tOp:
		switch t.s {
		case "...":
			p.i++
			n.v = Ellipsis
			return n
		case "(":
			return p.group(n)
		case "[":
			p.next()
			n.k = kList
			for !p.is("]") {
				x := p.item()
				if n.l = append(n.l, x); len(n.l) == 1 && (p.is("for") || p.is("async")) {
					n.k, n.a, n.l = kListComp, x, nil
					p.generators(n)
					break
				}
				if !p.take(",") {
					p.comma("]", x)
					break
				}
			}
			p.want("]")
			return p.done(n)
		case "{":
			return p.braces(n)
		}
	}
	p.fail()
	return nil
}

// comma complains about two items that have none between them.
func (p *parser) comma(end string, x *Node) {
	t := *p.t()
	if p.is(end) || t.k == tOp || t.kw && t.s != "None" && t.s != "True" && t.s != "False" {
		return
	}
	if t.k == tName || t.k == tNum || t.k == tStr || t.k == tFstr {
		p.sweep()
		p.expr()
		p.badAt(p.done(p.from(kName, x)), "invalid syntax. Perhaps you forgot a comma?")
	}
}

func (p *parser) group(n *Node) *Node {
	p.next()
	if p.take(")") {
		n.k, n.paren = kTuple, true
		return p.done(n)
	}
	if p.is("yield") {
		x := p.yield()
		p.want(")")
		x.paren = true
		return x
	}
	x := p.item()
	switch {
	case p.is("for") || p.is("async"):
		n.k, n.a = kGeneratorExp, x
		p.generators(n)
		p.want(")")
		return p.done(n)
	case p.is(","):
		n.k, n.l, n.paren = kTuple, []*Node{x}, true
		for p.take(",") {
			if p.is(")") {
				break
			}
			n.l = append(n.l, p.item())
		}
		p.comma(")", n.l[len(n.l)-1])
		p.want(")")
		return p.done(n)
	case x.k == kStarred:
		p.badAt(x, "cannot use starred expression here")
	}
	p.comma(")", x)
	p.want(")")
	x.paren = true
	return x
}

func (p *parser) braces(n *Node) *Node {
	p.next()
	n.k = kDict
	for !p.is("}") {
		if t := *p.t(); p.take("**") {
			n.l, n.m = append(n.l, nil), append(n.m, p.binary(4))
			if p.is("for") || p.is("async") {
				wrong(t.line, t.c0, t.c1, "dict unpacking cannot be used in dict comprehension")
			}
		} else {
			x := p.item()
			if len(n.l) == 0 && !p.is(":") {
				n.k = kSet
			}
			if n.k == kSet {
				if n.l = append(n.l, x); len(n.l) == 1 && (p.is("for") || p.is("async")) {
					n.k, n.a, n.l = kSetComp, x, nil
					p.generators(n)
					break
				}
				if !p.is(",") {
					p.comma("}", x)
				}
			} else {
				if !p.is(":") {
					t := p.toks[p.i-1]
					wrong(t.line, t.c1-1, t.c1, "':' expected after dictionary key")
				}
				c := p.next()
				if p.is("}") || p.is(",") {
					wrong(c.line, c.c0, c.c1, "expression expected after dictionary key and ':'")
				}
				v := p.expr()
				if p.is("for") || p.is("async") {
					n.k, n.a, n.b = kDictComp, x, v
					p.generators(n)
					break
				}
				n.l, n.m = append(n.l, x), append(n.m, v)
				if !p.is(",") {
					p.comma("}", v)
				}
			}
		}
		if !p.take(",") {
			break
		}
	}
	p.want("}")
	return p.done(n)
}

// str reads adjacent literals as one.
func (p *parser) str() *Node {
	n := p.node(kConstant)
	bytes := p.t().bytes
	var parts []*Node
	var text strings.Builder
	first := *p.t()
	only := p.peek(1).k != tStr && p.peek(1).k != tFstr
	if only && first.k == tStr {
		p.i++
		if n.v = first.s; bytes {
			n.v = Bytes(first.s)
		}
		return n
	}
	fields := false
	flush := func() {
		if text.Len() > 0 {
			c := *n
			c.v = text.String()
			parts = append(parts, &c)
			text.Reset()
		}
	}
	for p.t().k == tStr || p.t().k == tFstr {
		t := p.next()
		if t.bytes != bytes {
			p.done(n)
			p.badAt(n, "cannot mix bytes and nonbytes literals")
		}
		p.file.cost(3*(t.end-t.start) + 64)
		if t.k == tStr {
			text.WriteString(t.s)
			continue
		}
		fields = true
		for _, f := range t.parts {
			if !f.field {
				text.WriteString(f.text)
				continue
			}
			flush()
			parts = append(parts, p.field(f))
		}
	}
	p.done(n)
	if !fields {
		if n.v = text.String(); bytes {
			n.v = Bytes(text.String())
		}
		return n
	}
	flush()
	n.k, n.l = kJoinedStr, parts
	return n
}

func (p *parser) field(f fpart) *Node {
	p.file.cost(480)
	q := &parser{toks: f.toks, depth: p.depth, file: p.file, inner: p.inner + 1}
	n := &Node{k: kFormattedValue, at: place{line: int32(f.tok.line), eline: int32(f.tok.eline), c0: int32(f.tok.c0), c1: int32(f.tok.c1)}}
	n.a = q.exprs()
	if t := q.t(); t.k != tNewline {
		if t.k == tName || t.k == tNum || t.k == tStr {
			q.expr()
			q.badAt(q.done(q.from(kName, n.a)), "invalid syntax. Perhaps you forgot a comma?")
		}
		wrong(t.line, t.c0, t.c1, "f-string: expecting '=', or '!', or ':', or '}'")
	}
	p.cost += q.cost
	n.n = int(f.conv)
	if f.has {
		n.b = &Node{k: kJoinedStr, at: n.at}
		for _, s := range f.spec {
			if s.field {
				n.b.l = append(n.b.l, p.field(s))
			} else {
				n.b.l = append(n.b.l, &Node{k: kConstant, v: s.text, at: n.at})
			}
		}
	}
	return n
}
