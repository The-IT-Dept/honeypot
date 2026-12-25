package cc

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"unicode/utf8"
)

type nop uint8

const (
	nBad nop = iota
	nNum
	nReal
	nText // the address of a string
	nVar
	nMember // of a, at i
	nDeref
	nAddr
	nBin
	nNeg
	nNot
	nFlip
	nCast
	nSet   // a = b
	nSetOp // a op= b, worked out as c.t
	nPost  // the same, but it is the old value
	nCond  // a ? b : c
	nAnd   // a && b
	nOr    // a || b
	nComma // a, b
	nCall  // a(l...)
	nBlock // ({ ... })
	nVaArg
	nMake // a compound literal: a is the variable, b sets it up
	nZero // of a struct
	nMissing
	sExpr
	sBlock
	sIf
	sLoop // while a, for ;a;b, do while: c is the body
	sSwitch
	sCase
	sLabel
	sGoto
	sJump // a computed goto
	sBreak
	sContinue
	sReturn
	sInit // of a variable: l are the parts
	sRoom // for an array of a length that is worked out
	sAsm
)

// node is a part of a function.
type node struct {
	op      nop
	paren   bool
	null    bool // a constant 0 that may be a pointer
	post    bool // of a loop: the condition comes after the body
	t       *typ
	a, b, c *node
	l       []*node
	i       int64
	f       float64
	s       *sym
	word    string
	at      place
	lo, hi  int32 // columns of the whole, on the line of at
}

// nodeSize is of a node, of the copy of it that is often made, and of a type of its own.
const nodeSize = 400

func (n *node) marks() []place {
	if n.hi <= n.lo {
		return []place{n.at}
	}
	return []place{{n.at.file, n.at.line, n.lo, n.hi - n.lo}}
}

func (p *parser) node(op nop, t *typ, at place) *node {
	if p.nodes++; p.nodes > maxNodes {
		panic(errTooLarge)
	}
	p.take(nodeSize)
	p.step(100)
	return &node{op: op, t: t, at: at, lo: at.col, hi: at.col + at.n}
}

func (n *node) span(from, to *node) *node {
	if from.at.line == n.at.line && from.at.file == n.at.file {
		n.lo = min(n.lo, from.lo)
	}
	if to.at.line == n.at.line && to.at.file == n.at.file {
		n.hi = max(n.hi, to.hi)
	}
	return n
}

func (p *parser) bad(at place) *node { return p.node(nBad, badT, at) }

func (p *parser) num(v int64, t *typ, at place) *node {
	n := p.node(nNum, t, at)
	n.i = t.norm(v)
	return n
}

func (n *node) isBad() bool { return n.op == nBad || n.t == badT }

// expression is one with commas.
func (p *parser) expression() *node {
	n := p.assign()
	for p.is(",") {
		at := p.tok.at
		p.advance()
		b := p.value(p.assign())
		x := p.node(nComma, b.t, at).span(n, b)
		x.a, x.b = n, b
		n = x
	}
	return n
}

func (p *parser) deeper() func() {
	if p.depth++; p.depth > maxNesting {
		panic(errTooLarge)
	}
	return func() { p.depth-- }
}

var sets = map[string]string{"=": "=", "+=": "+", "-=": "-", "*=": "*", "/=": "/", "%=": "%", "&=": "&", "|=": "|", "^=": "^", "<<=": "<<", ">>=": ">>"}

func (p *parser) assign() *node {
	defer p.deeper()()
	n := p.conditional()
	op := ""
	if p.tok.kind == punct {
		op = sets[p.tok.s]
	}
	if op == "" {
		return n
	}
	at := p.tok.at
	p.advance()
	b := p.assign()
	if n.isBad() || b.isBad() {
		return p.bad(at)
	}
	if op != "=" {
		return p.setOp(nSetOp, op, n, p.value(b), at)
	}
	if !p.settable(n, at, "assignment") {
		return p.bad(at)
	}
	b = p.converted(b, n.t, at, "assignment", nil, 0)
	x := p.node(nSet, n.t.plain(), at).span(n, b)
	x.a, x.b = n, b
	return x
}

func (n *node) place() bool {
	switch n.op {
	case nVar, nDeref, nText, nMake:
		return true
	case nMember:
		return n.a.place() || n.a.t.kind == kStruct
	}
	return false
}

// settable complains if n cannot be assigned to.
func (p *parser) settable(n *node, at place, what string) bool {
	switch {
	case !n.place() || n.op == nVar && n.s.what != isVar:
		p.say(at, "error", map[string]string{"assignment": "lvalue required as left operand of assignment", "increment": "lvalue required as increment operand", "decrement": "lvalue required as decrement operand"}[what])
	case n.t.kind == kArray:
		p.say(at, "error", "assignment to expression with array type")
	case n.t.con || n.op == nMember && n.a.t.con:
		what := map[string]string{"assignment": "assignment of", "increment": "increment of", "decrement": "decrement of"}[what]
		switch n.op {
		case nVar:
			p.sayf(at, "%s read-only variable ‘%s’", what, n.s.name)
		case nMember:
			p.sayf(at, "%s member ‘%s’ in read-only object", what, n.word)
		default:
			p.sayf(at, "%s read-only location ‘%s’", what, n.text())
		}
	case n.t.kind == kVoid:
		p.say(at, "error", "invalid use of void expression")
	default:
		return true
	}
	return false
}

// text is n as messages write it. Both sides of an expression can be the same one, so it is given up when it gets long.
func (n *node) text() string {
	var w []byte
	n.write(&w)
	return string(w)
}

func (n *node) write(w *[]byte) {
	say := func(l ...any) {
		for _, x := range l {
			switch x := x.(type) {
			case *node:
				x.write(w)
			case string:
				if *w = append(*w, x...); len(*w) > maxWord {
					panic(errTooLarge)
				}
			}
		}
	}
	switch n.op {
	case nVar:
		say(n.s.name)
	case nNum:
		say(strconv.FormatInt(n.i, 10))
	case nDeref:
		if a := n.a; a.op == nBin && a.word == "+" && a.a.op == nAddr {
			i := a.b
			for i.op == nCast || i.op == nBin && i.word == "*" {
				i = i.a
			}
			say(a.a.a, "[", i, "]")
		} else if a.op == nBin {
			say("*(", a, ")")
		} else {
			say("*", a)
		}
	case nAddr:
		if n.word != "" {
			say("&")
		}
		say(n.a)
	case nMember:
		if n.a.op == nDeref {
			say(n.a.a, "->", n.word)
		} else {
			say(n.a, ".", n.word)
		}
	case nBin:
		say(n.a, " ", n.word, " ", n.b)
	case nCast:
		say(n.a)
	case nCall:
		say(n.a, "(...)")
	default:
		say("<expression>")
	}
}

func (p *parser) setOp(kind nop, op string, n, b *node, at place) *node {
	if !p.settable(n, at, pick(kind == nPost || b.word == "step", pick(op == "+", "increment", "decrement"), "assignment")) {
		return p.bad(at)
	}
	x := p.node(kind, n.t.plain(), at).span(n, b)
	x.a, x.word = n, op
	if n.t.kind == kPtr {
		if !b.t.whole() || op != "+" && op != "-" {
			p.sayf(at, "invalid operands to binary %s (have %s and %s)", op, n.t.told(), b.t.told())
			return p.bad(at)
		}
		x.b, x.c = p.scaled(b, n.t.of, at), p.node(nZero, longT, at)
		return x
	}
	r := p.binary(op, p.value(n), b, at)
	if r.isBad() {
		return r
	}
	t := r.t
	if op == "<<" || op == ">>" {
		b = p.cast(b, intT)
	} else {
		t = p.usual(p.value(n).t, b.t)
		b = p.cast(b, t)
	}
	x.b, x.c = b, p.node(nZero, t, at)
	return x
}

// touched is told of a variable whose address is wanted: it cannot be in a register.
func touched(n *node) {
	for n.op == nMember {
		n = n.a
	}
	if n.op == nVar {
		n.s.addr = true
	}
}

// value is what an expression is worth: arrays and functions become pointers.
func (p *parser) value(n *node) *node {
	if n.isBad() {
		return n
	}
	switch n.t.kind {
	case kArray:
		touched(n)
		x := p.node(nAddr, pointer(n.t.of), n.at).span(n, n)
		x.a, x.paren = n, n.paren
		if n.op == nText {
			n.t = pointer(n.t.of)
			return n
		}
		return x
	case kFunc:
		x := p.node(nAddr, pointer(n.t), n.at).span(n, n)
		x.a = n
		return x
	}
	if n.op == nVar && n.s.what == isVar {
		n.s.read = true
	}
	if n.t.con || n.t.tight {
		c := *n
		c.t = n.t.plain()
		return &c
	}
	return n
}

func (p *parser) conditional() *node {
	defer p.deeper()()
	n := p.binaries(1)
	if !p.is("?") {
		return n
	}
	at := p.tok.at
	p.advance()
	c := p.truth(n)
	var a *node
	if p.is(":") {
		a = p.value(n)
	} else {
		a = p.value(p.expression())
	}
	colon := p.tok.at
	if !p.want(":", "expected ‘:’") {
		return p.bad(at)
	}
	b := p.value(p.conditional())
	if a.isBad() || b.isBad() || c.isBad() {
		return p.bad(at)
	}
	var t *typ
	switch {
	case a.t.arith() && b.t.arith():
		t = p.usual(a.t, b.t)
		a, b = p.cast(a, t), p.cast(b, t)
	case a.t.kind == kVoid || b.t.kind == kVoid:
		t = voidT
	case a.t.kind == kStruct && p.same(a.t, b.t):
		t = a.t
	case a.t.kind == kPtr && b.null, a.t.kind == kPtr && b.t.kind == kPtr && b.t.of.kind != kVoid && (p.same(a.t, b.t) || a.t.of.kind != kVoid):
		if !b.null && !p.same(a.t, b.t) {
			p.warn(colon, "incompatible-pointer-types", "pointer type mismatch in conditional expression")
			t = voidPtr
			break
		}
		t = a.t
	case b.t.kind == kPtr && a.null:
		t = b.t
	case a.t.kind == kPtr && b.t.kind == kPtr:
		t = voidPtr
	case a.t.kind == kPtr && b.t.whole():
		p.warn(colon, "int-conversion", "pointer/integer type mismatch in conditional expression")
		t = a.t
	case b.t.kind == kPtr && a.t.whole():
		p.warn(colon, "int-conversion", "pointer/integer type mismatch in conditional expression")
		t = b.t
	default:
		p.sayf(at, "type mismatch in conditional expression")
		return p.bad(at)
	}
	if c.op == nNum && a.op == nNum && b.op == nNum {
		r := *pick(c.i != 0, a, b)
		r.t, r.null = t, false
		return &r
	}
	x := p.node(nCond, t, at).span(n, b)
	x.a, x.b, x.c = c, p.as(a, t), p.as(b, t)
	return x
}

// as is n with another type of the same shape.
func (p *parser) as(n *node, t *typ) *node {
	if t.kind == kVoid || t.kind == kStruct || p.same(n.t, t) {
		return n
	}
	return p.cast(n, t)
}

func (p *parser) binaries(least int) *node {
	defer p.deeper()()
	n := p.castExpr()
	for p.tok.kind == punct {
		op := p.tok.s
		w := binding[op]
		if w <= 1 || w <= least {
			return n
		}
		at := p.tok.at
		p.advance()
		b := p.binaries(w)
		if n.isBad() || b.isBad() {
			n = p.bad(at)
			continue
		}
		if op == "&&" || op == "||" {
			a, b := p.truth(n), p.truth(b)
			if a.isBad() || b.isBad() {
				n = p.bad(at)
				continue
			}
			x := p.node(pick(op == "&&", nAnd, nOr), intT, at).span(n, b)
			x.a, x.b = a, b
			if a.op == nNum && (b.op == nNum || (a.i != 0) == (op == "||")) {
				x = p.num(flag(a.i != 0 && (op == "||" || b.i != 0) || op == "||" && b.i != 0), intT, at)
			}
			n = x
			continue
		}
		n = p.binary(op, p.value(n), p.value(b), at)
	}
	return n
}

func (p *parser) promoted(t *typ) *typ {
	if t.kind < kInt && t.kind != kVoid {
		return intT
	}
	return t.plain()
}

// usual is the type two numbers are brought to.
func (p *parser) usual(a, b *typ) *typ {
	if a.floating() || b.floating() {
		for _, k := range []*typ{ldoubleT, doubleT} {
			if a.kind == k.kind || b.kind == k.kind {
				return k
			}
		}
		return floatT
	}
	a, b = p.promoted(a), p.promoted(b)
	if a.kind < b.kind {
		a, b = b, a
	}
	t := a
	if a.size == b.size && b.unsigned() && !a.unsigned() {
		t = pick(a.kind == kLLong, ullongT, ulongT)
	}
	if t.enum != "" {
		return uintT
	}
	return t
}

func (p *parser) cast(n *node, t *typ) *node {
	if n.isBad() || n.t == t {
		return n
	}
	if n.op == nNum || n.op == nReal {
		x := *n
		x.null = n.null && (t.kind == kPtr && t.of.kind == kVoid || t.whole())
		x.t = t
		switch {
		case t.kind == kVoid || t.wide():
		case n.op == nNum && t.floating():
			x.op, x.f = nReal, float64(n.i)
			if n.t.unsigned() {
				x.f = float64(uint64(n.i))
			}
			if t.kind == kFloat {
				x.f = float64(float32(x.f))
			}
			return &x
		case n.op == nReal && t.floating():
			if t.kind == kFloat {
				x.f = float64(float32(x.f))
			}
			return &x
		case n.op == nReal && t.kind == kBool:
			x.op, x.i = nNum, flag(n.f != 0)
			return &x
		case n.op == nReal && t.whole():
			x.op, x.i = nNum, t.norm(toInt(n.f, t.unsigned() && t.size == 8))
			return &x
		case t.scalar():
			x.i = t.norm(n.i)
			return &x
		}
	}
	x := p.node(nCast, t, n.at).span(n, n)
	x.a = n
	return x
}

// toInt is a double as the processor makes a long of it.
func toInt(f float64, u bool) int64 {
	if u && f >= 1<<63 {
		if f >= 1<<64 {
			return 0
		}
		return int64(uint64(f))
	}
	if f != f || f >= 1<<63 || f < -(1<<63) {
		return math.MinInt64
	}
	return int64(f)
}

// scaled is how many bytes n of something are.
func (p *parser) scaled(n *node, of *typ, at place) *node {
	n = p.cast(n, longT)
	if of.kind == kArray && of.vla != nil {
		return p.times(n, p.sizeOf(of, at), at)
	}
	return p.times(n, p.num(max(of.width(), 1), longT, at), at)
}

func (p *parser) times(a, b *node, at place) *node {
	if b.op == nNum && b.i == 1 {
		return a
	}
	if a.op == nNum && b.op == nNum {
		return p.num(a.i*b.i, longT, at)
	}
	x := p.node(nBin, longT, at)
	x.word, x.a, x.b = "*", a, p.cast(b, longT)
	return x
}

func (p *parser) binary(op string, a, b *node, at place) *node {
	if a.isBad() || b.isBad() {
		return p.bad(at)
	}
	make := func(t *typ, a, b *node) *node {
		x := p.node(nBin, t, at).span(a, b)
		x.word, x.a, x.b = op, a, b
		return x
	}
	fail := func() *node {
		p.sayf(at, "invalid operands to binary %s (have %s and %s)", op, a.t.told(), b.t.told())
		return p.bad(at)
	}
	compare := binding[op] == 7 || binding[op] == 8
	pa, pb := a.t.kind == kPtr, b.t.kind == kPtr
	switch {
	case a.t.kind == kVoid || b.t.kind == kVoid:
		p.say(pick(a.t.kind == kVoid, a, b).at, "error", "void value not ignored as it ought to be")
		return p.bad(at)
	case op == "+" && pa && b.t.whole(), op == "-" && pa && b.t.whole():
		if !p.pointee(a, at) {
			return p.bad(at)
		}
		x := make(a.t, a, p.scaled(b, a.t.of, at))
		return x
	case op == "+" && pb && a.t.whole():
		x := make(b.t, b, p.scaled(a, b.t.of, at))
		return x
	case op == "-" && pa && pb:
		if !p.same(a.t.of.plain(), b.t.of.plain()) {
			return fail()
		}
		x := make(longT, p.cast(a, longT), p.cast(b, longT))
		if w := max(a.t.of.width(), 1); w > 1 {
			y := p.node(nBin, longT, at)
			y.word, y.a, y.b = "/", x, p.num(w, longT, at)
			x = y
		}
		return x.span(a, b)
	case compare && (pa || pb):
		switch {
		case pa && pb:
			if !p.same(a.t.of.plain(), b.t.of.plain()) && a.t.of.kind != kVoid && b.t.of.kind != kVoid && !a.null && !b.null {
				p.warned(at, "compare-distinct-pointer-types", "comparison of distinct pointer types lacks a cast", hint{marks: []place{at}})
			}
		case pa && !b.null && b.t.whole(), pb && !a.null && a.t.whole():
			p.warn(at, "int-conversion", "comparison between pointer and integer")
		case !a.t.whole() && !b.t.whole() || a.t.floating() || b.t.floating() || a.t.kind == kStruct || b.t.kind == kStruct:
			return fail()
		}
		return p.folded(make(intT, p.cast(a, ulongT), p.cast(b, ulongT)))
	case !a.t.arith() || !b.t.arith():
		return fail()
	case op == "%" || op == "&" || op == "|" || op == "^" || op == "<<" || op == ">>":
		if !a.t.whole() || !b.t.whole() {
			return fail()
		}
	}
	if op == "<<" || op == ">>" {
		t := p.promoted(a.t)
		if b.op == nNum && !b.t.wide() {
			if b.i < 0 {
				p.warn(at, "shift-count-negative", pick(op == "<<", "left", "right")+" shift count is negative")
			} else if b.i >= t.size*8 {
				p.warn(at, "shift-count-overflow", pick(op == "<<", "left", "right")+" shift count >= width of type")
			}
		}
		return p.folded(make(t, p.cast(a, t), p.cast(b, intT)))
	}
	if (op == "/" || op == "%") && b.op == nNum && b.i == 0 {
		p.warn(at, "div-by-zero", "division by zero")
	}
	t := p.usual(a.t, b.t)
	if compare && p.extra && binding[op] == 8 && t.whole() && t.unsigned() && t.size >= 4 {
		if s := pick(a.t.unsigned(), b, a); !s.t.unsigned() && s.t.size >= 4 && (s.op != nNum || s.i < 0) {
			p.warn(at, "sign-compare", worded("comparison of integer expressions of different signedness: %s and %s", a.t.told(), b.t.told()))
		}
	}
	return p.folded(make(pick(compare, intT, t), p.cast(a, t), p.cast(b, t)))
}

// pointee complains about counting what has no size.
func (p *parser) pointee(a *node, at place) bool {
	if a.t.of.kind == kStruct && !a.t.of.complete() {
		p.sayf(at, "invalid use of undefined type ‘%s %s’", a.t.of.rec.word, a.t.of.rec.tag)
		return false
	}
	return true
}

func (p *parser) folded(x *node) *node {
	t := x.a.t
	if x.a.op == nNum && x.b.op == nNum && !t.wide() {
		v, ok := fold(x.word, t, x.a.i, x.b.i)
		if !ok {
			return x
		}
		if x.t.whole() && !t.unsigned() && t.kind == kInt && (x.word == "*" && x.a.i*x.b.i != v || x.word == "+" && x.a.i+x.b.i != v || x.word == "-" && x.a.i-x.b.i != v) {
			var full int64
			switch x.word {
			case "*":
				full = x.a.i * x.b.i
			case "+":
				full = x.a.i + x.b.i
			default:
				full = x.a.i - x.b.i
			}
			_ = full
			p.warned(x.at, "overflow", worded("integer overflow in expression of type ‘int’ results in ‘%d’", v), hint{marks: x.marks()})
		}
		n := *x
		n.op, n.a, n.b, n.i = nNum, nil, nil, x.t.norm(v)
		return &n
	}
	if x.a.op == nReal && x.b.op == nReal {
		a, b := x.a.f, x.b.f
		n := *x
		n.op, n.a, n.b = nNum, nil, nil
		switch x.word {
		case "+":
			n.f = a + b
		case "-":
			n.f = a - b
		case "*":
			n.f = a * b
		case "/":
			n.f = a / b
		case "<":
			n.i = flag(a < b)
		case ">":
			n.i = flag(a > b)
		case "<=":
			n.i = flag(a <= b)
		case ">=":
			n.i = flag(a >= b)
		case "==":
			n.i = flag(a == b)
		case "!=":
			n.i = flag(a != b)
		}
		if x.t.floating() {
			if n.op = nReal; x.t.kind == kFloat {
				n.f = float64(float32(n.f))
			}
		}
		return &n
	}
	return x
}

// truth is an expression as a condition.
func (p *parser) truth(n *node) *node {
	n = p.value(n)
	switch {
	case n.isBad():
		return n
	case n.t.kind == kVoid:
		p.say(n.at, "error", "void value not ignored as it ought to be")
		return p.bad(n.at)
	case !n.t.scalar():
		p.sayf(n.at, "used %s type value where scalar is required", pick(n.t.kind == kStruct, n.t.rec0(), "array"))
		return p.bad(n.at)
	case n.op == nReal:
		return p.num(flag(n.f != 0), intT, n.at)
	case n.op == nSet && p.all && !n.paren:
		p.warned(n.at, "parentheses", "suggest parentheses around assignment used as truth value", hint{marks: n.marks()})
	}
	return n
}

func (t *typ) rec0() string {
	if t.rec == nil {
		return ""
	}
	return t.rec.word
}

func (p *parser) castExpr() *node {
	if p.is("(") && p.typeAt(p.peek()) {
		at := p.tok.at
		p.advance()
		t := p.typeName()
		p.closing(")", at)
		if p.is("{") {
			return p.postfix(p.compound(t, at))
		}
		n := p.value(p.castExpr())
		if n.isBad() {
			return n
		}
		x := p.castTo(n, t, at)
		if n.at.line == at.line {
			x.lo, x.hi = at.col, max(x.hi, n.hi)
		}
		return x
	}
	return p.unary()
}

func (p *parser) castTo(n *node, t *typ, at place) *node {
	switch {
	case t.kind == kVoid:
		x := p.node(nCast, voidT, at)
		x.a = n
		return x
	case t.kind == kStruct:
		if n.t.kind == kStruct && p.same(n.t, t) {
			return n
		}
		if t.rec.word == "union" {
			for _, f := range t.rec.fields {
				if p.same(f.t.plain(), n.t) {
					return p.compoundOf(t, &ini{at: at, l: []*ini{{at: at, x: n, by: []by{{name: f.name}}}}}, at)
				}
			}
		}
		p.say(at, "error", "conversion to non-scalar type requested")
		return p.bad(at)
	case n.t.kind == kStruct:
		if t.kind == kPtr {
			p.say(at, "error", "cannot convert to a pointer type")
		} else {
			p.sayf(at, "aggregate value used where an %s was expected", pick(t.floating(), "floating-point", "integer"))
		}
		return p.bad(at)
	case n.t.kind == kVoid:
		p.say(n.at, "error", "void value not ignored as it ought to be")
		return p.bad(at)
	case t.kind == kArray:
		p.say(at, "error", "cast specifies array type")
		return p.bad(at)
	case t.kind == kFunc:
		p.say(at, "error", "cast specifies function type")
		return p.bad(at)
	case t.kind == kPtr && n.t.floating():
		p.say(at, "error", "cannot convert to a pointer type")
		return p.bad(at)
	case n.t.kind == kPtr && t.floating():
		p.say(at, "error", "pointer value used where a floating-point was expected")
		return p.bad(at)
	case t.kind == kPtr && n.t.whole() && n.t.size < 8 && n.op != nNum:
		p.warn(at, "int-to-pointer-cast", "cast to pointer from integer of different size")
	case n.t.kind == kPtr && t.whole() && t.size < 8 && t.kind != kBool:
		p.warn(at, "pointer-to-int-cast", "cast from pointer to integer of different size")
	}
	x := p.cast(n, t.plain())
	if x == n || x.op != nCast {
		c := *x
		c.t, c.at = t.plain(), at
		if x.op == nVar || x.op == nMember || x.op == nDeref {
			y := p.node(nCast, t.plain(), at)
			y.a = x
			return y
		}
		x = &c
	}
	x.at = at
	return x
}

func (p *parser) unary() *node {
	defer p.deeper()()
	at := p.tok.at
	if p.tok.kind == name && !p.known(p.tok.s) {
		switch p.tok.s {
		case "sizeof", "_Alignof", "__alignof__", "__alignof":
			word := p.tok.s
			p.advance()
			var t *typ
			var n *node
			end := p.tok.at
			if p.is("(") && p.typeAt(p.peek()) {
				open := p.tok.at
				p.advance()
				t = p.typeName()
				end = p.tok.at
				p.closing(")", open)
				if p.is("{") {
					n = p.postfix(p.compound(t, at))
					t = n.t
				}
			} else {
				n = p.unary()
				if n.isBad() {
					return n
				}
				t, end = n.t, n.at
			}
			r := p.sizeOf(t, at)
			if word != "sizeof" {
				r = p.num(t.edge(), sizeType, at)
			} else if n != nil && n.op == nMember && n.b != nil {
				p.say(at, "error", "‘sizeof’ applied to a bit-field")
			}
			if end.line == at.line {
				r.hi = max(r.hi, end.col+end.n)
			}
			return r
		case "__extension__":
			p.advance()
			return p.castExpr()
		case "__real__", "__imag__":
			p.lacks("complex numbers")
			p.advance()
			return p.castExpr()
		}
	}
	if p.tok.kind != punct {
		return p.postfix(p.primary())
	}
	op := p.tok.s
	switch op {
	case "++", "--":
		p.advance()
		n := p.unary()
		if n.isBad() {
			return n
		}
		one := p.num(1, intT, at)
		one.word = "step"
		return p.setOp(nSetOp, op[:1], n, one, at)
	case "&&":
		p.advance()
		if p.tok.kind != name {
			p.fail("expected identifier")
			return p.bad(at)
		}
		if p.fn == nil {
			p.sayf(at, "label ‘%s’ referenced outside of any function", p.tok.s)
			return p.bad(at)
		}
		if p.fn.places == nil {
			p.fn.places = map[string]int64{}
		}
		if p.fn.places[p.tok.s] == 0 {
			p.fn.places[p.tok.s] = 0x401000 + int64(len(p.fn.places))*16
			p.gotos = append(p.gotos, token{s: p.tok.s, at: p.tok.at})
		}
		x := p.num(p.fn.places[p.tok.s], voidPtr, at)
		p.advance()
		return x
	case "+", "-", "~", "!", "&", "*":
	default:
		return p.postfix(p.primary())
	}
	p.advance()
	n := p.castExpr()
	if n.isBad() {
		return n
	}
	switch op {
	case "&":
		if n.op == nVar && n.s.what == isFunc {
			x := p.node(nAddr, pointer(n.t), at).span(n, n)
			x.a, x.word = n, "&"
			return x
		}
		if !n.place() {
			p.say(at, "error", "lvalue required as unary ‘&’ operand")
			return p.bad(at)
		}
		if n.op == nMember && n.b != nil {
			p.sayf(at, "cannot take address of bit-field ‘%s’", n.word)
			return p.bad(at)
		}
		if n.op == nDeref {
			c := *n.a
			c.t = pointer(n.t)
			return &c
		}
		if n.op == nVar && n.s.register {
			p.sayf(at, "address of register variable ‘%s’ requested", n.s.name)
			return p.bad(at)
		}
		touched(n)
		if n.op == nVar {
			n.s.read = true
		}
		x := p.node(nAddr, pointer(n.t), at).span(n, n)
		x.a, x.word = n, "&"
		return x
	case "*":
		n = p.value(n)
		return p.deref(n, at, "unary *")
	case "!":
		n = p.value(n)
		if !n.t.scalar() {
			p.say(at, "error", "wrong type argument to unary exclamation mark")
			return p.bad(at)
		}
		c := p.truth(n)
		if c.op == nNum {
			return p.num(flag(c.i == 0), intT, at)
		}
		x := p.node(nNot, intT, at).span(n, n)
		x.a = c
		return x
	}
	n = p.value(n)
	if !n.t.arith() || op == "~" && !n.t.whole() {
		p.sayf(at, "wrong type argument to %s", map[string]string{"-": "unary minus", "+": "unary plus", "~": "bit-complement"}[op])
		return p.bad(at)
	}
	t := p.promoted(n.t)
	n = p.cast(n, t)
	switch {
	case op == "+":
		return n
	case n.op == nReal:
		c := *n
		c.f, c.at, c.lo = -n.f, at, at.col
		return &c
	case n.op == nNum && !t.wide():
		c := *n
		c.i, c.null, c.at, c.lo = t.norm(pick(op == "-", -n.i, ^n.i)), false, at, at.col
		if op == "-" && n.i == 0 {
			c.null = n.null
		}
		return &c
	}
	x := p.node(pick(op == "-", nNeg, nFlip), t, at).span(n, n)
	x.a = n
	return x
}

func (p *parser) deref(n *node, at place, what string) *node {
	if n.isBad() {
		return n
	}
	if n.t.kind != kPtr {
		p.sayf(at, "invalid type argument of %s (have %s)", what, n.t.told())
		return p.bad(at)
	}
	switch {
	case n.t.of.kind == kVoid:
		m := p.node(nDeref, voidT, at).span(n, n)
		p.warned(at, "", "dereferencing ‘void *’ pointer", hint{marks: m.marks()})
		m.a = n
		return m
	case n.t.of.kind == kFunc:
		return n
	case !n.t.of.complete() && n.t.of.kind == kStruct:
		p.sayf(at, "invalid use of undefined type ‘%s %s’", n.t.of.rec.word, n.t.of.rec.tag)
		return p.bad(at)
	}
	if n.op == nAddr && n.a.t.kind != kArray && p.same(n.a.t, n.t.of) {
		return n.a
	}
	x := p.node(nDeref, n.t.of, at).span(n, n)
	x.a = n
	return x
}

// sizeOf is sizeof.
func (p *parser) sizeOf(t *typ, at place) *node {
	switch {
	case t.kind == kVoid || t.kind == kFunc:
		return p.num(1, sizeType, at)
	case t.kind == kArray && t.vla != nil:
		return p.cast(p.times(p.cast(t.vla, longT), p.cast(p.sizeOf(t.of, at), longT), at), sizeType)
	case t.kind == kArray && t.of.kind == kArray && t.of.vla != nil:
		return p.cast(p.times(p.num(t.n, longT, at), p.cast(p.sizeOf(t.of, at), longT), at), sizeType)
	case !t.complete():
		if t.kind == kStruct {
			p.sayf(at, "invalid application of ‘sizeof’ to incomplete type ‘%s’", t.bare())
		} else {
			p.sayf(at, "invalid application of ‘sizeof’ to incomplete type ‘%s’", t.bare())
		}
		return p.bad(at)
	}
	return p.num(t.width(), sizeType, at)
}

func (p *parser) member(n *node, field string, at place) *node {
	if n.t.kind != kStruct {
		if n.t.kind == kPtr && n.t.of.kind == kStruct {
			if n.op == nVar {
				p.show(at, "error", worded("‘%s’ is a pointer; did you mean to use ‘->’?", n.text()), hint{marks: []place{at}, put: "->", at: at})
			} else {
				p.show(at, "error", worded("‘%s’ is a pointer; did you mean to use ‘->’?", n.text()), hint{marks: []place{at}, put: "->", at: at})
			}
			return p.bad(at)
		}
		p.sayf(at, "request for member ‘%s’ in something not a structure or union", field)
		return p.bad(at)
	}
	if !n.t.complete() {
		p.sayf(at, "invalid use of undefined type ‘%s %s’", n.t.rec.word, n.t.rec.tag)
		return p.bad(at)
	}
	f, off, ok := p.inside(n.t.rec, field)
	if !ok {
		names := func() (l []string) {
			for _, f := range n.t.rec.fields {
				l = append(l, f.name)
			}
			return l
		}
		if s := p.nearest(field, names); s != "" {
			to := p.before
			p.show(at, "error", worded("‘%s’ has no member named ‘%s’; did you mean ‘%s’?", n.t.bare(), field, s), hint{marks: []place{pick(at.line == to.line, to, at)}, put: s, at: pick(at.line == to.line, to, at)})
			return p.bad(at)
		}
		p.sayf(at, "‘%s’ has no member named ‘%s’", n.t.bare(), field)
		return p.bad(at)
	}
	x := p.node(nMember, f.t, at).span(n, n)
	x.a, x.i, x.word = n, off, field
	if n.t.con {
		x.t = f.t.constant()
	}
	if f.width > 0 {
		x.b = p.num(f.bit<<8|f.width, longT, at)
	}
	return x
}

// inside looks for a member, also in those without a name. A struct can have the same one inside it many times, and that
// another, so those that were looked through are not again.
func (p *parser) inside(r *record, name string) (field, int64, bool) {
	return p.among(r, name, map[*record]bool{})
}

func (p *parser) among(r *record, name string, done map[*record]bool) (field, int64, bool) {
	p.step(4 * len(r.fields))
	for _, f := range r.fields {
		if f.name == name && name != "" {
			return f, f.at, true
		}
		if f.name == "" && f.t.kind == kStruct && !done[f.t.rec] {
			if g, at, ok := p.among(f.t.rec, name, done); ok {
				return g, f.at + at, true
			}
			done[f.t.rec] = true
		}
	}
	return field{}, 0, false
}

func (p *parser) postfix(n *node) *node {
	for p.tok.kind == punct {
		at := p.tok.at
		switch p.tok.s {
		case "[":
			p.advance()
			i := p.expression()
			end := p.tok.at
			p.closing("]", at)
			if n.isBad() || i.isBad() {
				n = p.bad(at)
				continue
			}
			a, b := p.value(n), p.value(i)
			if a.t.kind != kPtr && b.t.kind == kPtr {
				a, b = b, a
			}
			if a.t.kind != kPtr {
				p.say(at, "error", "subscripted value is neither array nor pointer nor vector")
				n = p.bad(at)
				continue
			}
			if !b.t.whole() {
				p.say(at, "error", "array subscript is not an integer")
				n = p.bad(at)
				continue
			}
			x := p.deref(p.binary("+", a, b, at), at, "array indexing")
			if n = x; end.line == at.line && !x.isBad() {
				c := *x
				c.hi = max(c.hi, end.col+1)
				n = &c
			}
		case "(":
			n = p.call(n)
		case ".", "->":
			op := p.tok.s
			p.advance()
			if p.tok.kind != name {
				p.fail("expected identifier")
				return p.bad(at)
			}
			field, end := p.tok.s, p.tok.at
			p.before = end
			p.advance()
			if n.isBad() {
				continue
			}
			if op == "->" {
				v := p.value(n)
				if v.t.kind == kPtr && v.t.of.kind != kStruct {
					p.sayf(at, "request for member ‘%s’ in something not a structure or union", field)
					n = p.bad(at)
					continue
				}
				if n = p.deref(v, at, "‘->’"); n.isBad() {
					continue
				}
			}
			if n = p.member(n, field, at); end.line == at.line {
				n.hi = max(n.hi, end.col+end.n)
			}
		case "++", "--":
			op := p.tok.s
			p.advance()
			if !n.isBad() {
				one := p.num(1, intT, at)
				n = p.setOp(nPost, op[:1], n, one, at)
			}
		default:
			return n
		}
	}
	return n
}

func (p *parser) call(f *node) *node {
	open := p.tok.at
	p.advance()
	var args []*node
	if !p.is(")") {
		for {
			args = append(args, p.assign())
			if !p.is(",") {
				break
			}
			p.advance()
		}
	}
	end := p.tok.at
	p.closing(")", open)
	if f.isBad() {
		return f
	}
	at := f.at
	name := ""
	if f.op == nVar {
		name = f.s.name
	}
	bad := false
	for i, a := range args {
		if args[i] = p.value(a); a.isBad() {
			bad = true
		} else if a.t.kind == kVoid {
			p.say(a.at, "error", "invalid use of void expression")
			bad = true
		}
	}
	v := p.value(f)
	if v.t.kind != kPtr || v.t.of.kind != kFunc {
		p.sayf(at, "called object %sis not a function or function pointer", pick(name != "", "‘"+name+"’ ", ""))
		if name != "" {
			p.note(f.s.at, "declared here")
		}
		return p.bad(at)
	}
	t := v.t.of
	told := func() {
		if f.op == nVar {
			p.note(f.s.at, "declared here")
		}
	}
	if !t.old {
		if len(args) < len(t.params) || len(args) > len(t.params) && !t.dots {
			p.sayf(at, "too %s arguments to function%s", pick(len(args) < len(t.params), "few", "many"), pick(name != "", " ‘"+name+"’", " ‘"+f.text()+"’"))
			told()
			return p.bad(at)
		}
	}
	if bad {
		return p.bad(at)
	}
	for i, a := range args {
		if i < len(t.params) && !t.old {
			args[i] = p.converted(a, t.params[i].t, a.at, "argument", f, i+1)
			continue
		}
		if a.t.kind == kFloat {
			a = p.cast(a, doubleT)
		} else if a.t.whole() {
			a = p.cast(a, p.promoted(a.t))
		}
		args[i] = a
	}
	if t.of.kind == kStruct && !t.of.complete() {
		p.sayf(at, "invalid use of undefined type ‘%s %s’", t.of.rec.word, t.of.rec.tag)
		return p.bad(at)
	}
	x := p.node(nCall, t.of.plain(), at)
	x.lo = f.lo
	if x.a, x.l = v, args; end.line == at.line {
		x.hi = max(x.hi, end.col+1)
	}
	if name != "" && f.s.fixed {
		p.checked(f, x)
		if y := p.mathed(name, x); y != nil {
			return y
		}
	}
	return x
}

// converted is n as it is when it is stored in something of type t.
func (p *parser) converted(n *node, t *typ, at place, how string, f *node, arg int) *node {
	n = p.value(n)
	if n.isBad() {
		return n
	}
	from, to := n.t, t.plain()
	name := func() string {
		if f == nil {
			return ""
		}
		return f.text()
	}
	warn := func(flag, makes string) {
		var m string
		switch how {
		case "argument":
			m = worded("passing argument %d of ‘%s’ %s", arg, name(), makes)
		case "return":
			m = worded("returning %s from a function with return type %s %s", from.told(), to.told(), makes)
		default:
			m = worded("%s %s %s from %s %s", how, pick(how == "assignment", "to", "of"), to.told(), from.told(), makes)
		}
		h := hint{marks: n.marks()}
		at := at
		if how == "assignment" {
			h.marks = []place{at}
		} else {
			at = n.at
		}
		if how != "argument" {
			p.warned(at, flag, m, h)
			return
		}
		if p.warned(at, flag, m, hint{marks: n.marks()}) {
			l := p.line(at)
			if pad := blanks(column(l, at.col) - 1); l != "" && len(l) <= maxLine {
				name := from.bare()
				if u := from.unalias().full(); u != name {
					name += " {aka " + u + "}"
				}
				fmt.Fprintf(p.out, "      | %s|\n      | %s%s\n", pad, pad, name)
			}
			if f.op == nVar && f.s.t.kind == kFunc && !f.s.fixed && arg <= len(f.s.t.params) {
				q := f.s.t.params[arg-1]
				p.note(q.at, "expected %s but argument is of type %s", t.told(), from.told())
			}
		}
	}
	incompatible := func() *node {
		switch how {
		case "argument":
			p.sayf(n.at, "incompatible type for argument %d of ‘%s’", arg, name())
			if f.op == nVar && !f.s.fixed && arg <= len(f.s.t.params) {
				p.note(f.s.t.params[arg-1].at, "expected %s but argument is of type %s", t.told(), from.told())
			}
		case "return":
			p.sayf(n.at, "incompatible types when returning type %s but %s was expected", from.told(), to.told())
		case "initialization":
			if to.kind == kStruct || from.kind == kStruct && to.kind == kPtr {
				p.sayf(n.at, "%s", pick(to.kind == kStruct && from.kind != kStruct, "invalid initializer", "incompatible types when initializing type "+to.told()+" using type "+from.told()))
			} else {
				p.sayf(n.at, "incompatible types when initializing type %s using type %s", to.told(), from.told())
			}
		default:
			p.sayf(at, "incompatible types when assigning to type %s from type %s", to.told(), from.told())
		}
		return p.bad(at)
	}
	switch {
	case from.kind == kVoid:
		p.say(pick(how == "assignment", at, n.at), "error", "void value not ignored as it ought to be")
		return p.bad(at)
	case to.kind == kVoid:
		p.say(at, "error", "invalid use of void expression")
		return p.bad(at)
	case to.arith() && from.arith():
		if n.op == nNum && n.t.whole() && to.whole() && to.kind != kBool && !to.wide() && !from.wide() {
			if w := to.norm(n.i); w != n.i && to.size != from.size && uint64(n.i) >= 1<<(to.size*8) && (n.i >= 0 || n.i < -(1<<(to.size*8-1))) {
				p.warned(n.at, "overflow", worded("overflow in conversion from %s to %s changes value from ‘%d’ to ‘%d’", from.told(), to.told(), n.i, w), hint{marks: n.marks()})
			}
		}
		return p.cast(n, to)
	case to.kind == kBool && from.kind == kPtr:
		return p.cast(n, to)
	case to.kind == kPtr && from.kind == kPtr:
		a, b := to.of, from.of
		switch {
		case n.null:
		case a.kind == kVoid || b.kind == kVoid || p.same(a.plain(), b.plain()):
			if b.con && !a.con && b.kind != kFunc && a.kind != kFunc {
				var m string
				switch how {
				case "argument":
					m = worded("passing argument %d of ‘%s’ discards ‘const’ qualifier from pointer target type", arg, name())
				case "return":
					m = "return discards ‘const’ qualifier from pointer target type"
				default:
					m = how + " discards ‘const’ qualifier from pointer target type"
				}
				p.warned(pick(how == "assignment", at, n.at), "discarded-qualifiers", m, hint{marks: pick(how == "assignment", []place{at}, n.marks())})
			}
		case a.whole() && b.whole() && a.size == b.size && a.kind != kBool && b.kind != kBool && a.enum == b.enum:
			if p.all && a.size > 1 || p.pedantic || p.all && a.size == 1 {
				m := map[string]string{"argument": worded("pointer targets in passing argument %d of ‘%s’ differ in signedness", arg, name()), "return": "pointer targets in returning " + from.told() + " from a function with return type " + to.told() + " differ in signedness"}[how]
				if m == "" {
					m = "pointer targets in " + how + pick(how == "assignment", " from ", " of ") + pick(how == "assignment", from, to).told() + pick(how == "assignment", " to ", " from ") + pick(how == "assignment", to, from).told() + " differ in signedness"
				}
				p.warned(pick(how == "assignment", at, n.at), "pointer-sign", m, hint{marks: pick(how == "assignment", []place{at}, n.marks())})
			}
		case how == "argument":
			warn("incompatible-pointer-types", "from incompatible pointer type")
		case how == "return":
			p.warned(n.at, "incompatible-pointer-types", worded("returning %s from a function with incompatible return type %s", from.told(), to.told()), hint{marks: n.marks()})
		default:
			p.warned(pick(how == "assignment", at, n.at), "incompatible-pointer-types", worded("%s %s %s from incompatible pointer type %s", how, pick(how == "assignment", "to", "of"), to.told(), from.told()), hint{marks: pick(how == "assignment", []place{at}, n.marks())})
		}
		return p.cast(n, to)
	case to.kind == kPtr && from.whole():
		if !n.null {
			warn("int-conversion", "makes pointer from integer without a cast")
		}
		return p.cast(p.cast(n, longT), to)
	case to.whole() && from.kind == kPtr:
		warn("int-conversion", "makes integer from pointer without a cast")
		return p.cast(p.cast(n, longT), to)
	case to.kind == kStruct && p.same(from, to):
		return n
	}
	return incompatible()
}

func (p *parser) primary() *node {
	t := p.tok
	switch t.kind {
	case number:
		p.advance()
		return p.numeral(t)
	case letter:
		p.advance()
		s, _ := p.unquote(t.s)
		if s == "" {
			p.say(t.at, "error", "empty character constant")
			return p.bad(t.at)
		}
		if t.s[0] != '\'' {
			r, _ := utf8.DecodeLastRuneInString(s)
			return p.num(int64(r), pick(t.s[0] == 'U', uintT, intT), t.at)
		}
		if len(s) > 1 {
			v := int64(0)
			for _, c := range []byte(s) {
				v = v<<8 | int64(c)
			}
			return p.num(v, intT, t.at)
		}
		return p.num(int64(int8(s[0])), intT, t.at)
	case text:
		return p.string()
	case name:
		if !p.known(t.s) || strings.HasPrefix(t.s, "__") {
			if n := p.special(t); n != nil {
				return n
			}
		}
		if reserved[t.s] && !p.known(t.s) {
			break
		}
		p.advance()
		s := p.find(t.s)
		if s == nil {
			if p.is("(") {
				s = p.implied(t)
			} else {
				return p.undeclared(t)
			}
		}
		if s.what == isType {
			p.fail0("expected expression", t)
			return p.bad(t.at)
		}
		s.used = true
		if s.what == isNumber {
			return p.num(s.value, s.t, t.at)
		}
		n := p.node(nVar, s.t, t.at)
		n.s = s
		return n
	case punct:
		if t.s != "(" {
			break
		}
		p.advance()
		if p.is("{") {
			return p.blockValue(t)
		}
		n := p.expression()
		end := p.tok.at
		p.closing(")", t.at)
		if n.isBad() {
			return n
		}
		c := *n
		if c.paren = true; c.at.line == t.at.line {
			c.lo = t.at.col
		}
		if c.at.line == end.line {
			c.hi = max(c.hi, end.col+1)
		}
		return &c
	}
	p.fail("expected expression")
	return p.bad(t.at)
}

// lexed tells of what is wrong with a constant by itself, once, when it is first read.
func (p *parser) lexed(t token) {
	switch {
	case t.kind == number && strings.ContainsAny(t.s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_.") || t.kind == number && len(t.s) > 1 && (t.s[0] == '0' || len(t.s) > 18):
		p.telling = true
		p.numeral(t)
		p.telling = false
	case t.kind == letter && t.s[0] == '\'' && len(t.s) > 3:
		if s, _ := p.unquote(t.s); len(s) > 1 {
			p.warn(t.at, "multichar", pick(len(s) > 4, "character constant too long for its type", "multi-character character constant"))
		}
	}
}

func (p *parser) complain(t token, level, msg string) {
	if p.telling && level == "warning" {
		p.warn(t.at, "", msg)
	} else if p.telling {
		p.say(t.at, level, msg)
	}
}

func (p *parser) numeral(t token) *node {
	s := t.s
	low := lowered(s)
	hex := strings.HasPrefix(low, "0x")
	if strings.Contains(s, ".") || !hex && strings.ContainsAny(low, "e") && !strings.HasPrefix(low, "0b") || hex && strings.Contains(low, "p") {
		end := len(low)
		for end > 0 && strings.IndexByte(pick(hex, "lLfF", "flqwd"), low[end-1]) >= 0 && (!hex || strings.Contains(low, "p")) {
			end--
		}
		num, tail := low[:end], low[end:]
		f, err := strconv.ParseFloat(num, 64)
		if e, ok := err.(*strconv.NumError); ok && e.Err == strconv.ErrRange { //nolint:errorlint // ParseFloat returns nothing else
			err = nil
		}
		if err != nil {
			i := 0
			for i < len(s) && (digit(s[i]) || s[i] == '.') {
				i++
			}
			p.complain(t, "error", "invalid suffix \""+s[i:]+"\" on floating constant")
			return p.bad(t.at)
		}
		ty := doubleT
		switch tail {
		case "":
		case "f":
			ty, f = floatT, float64(float32(f))
		case "l", "w", "q":
			ty = ldoubleT
		default:
			p.complain(t, "error", "invalid suffix \""+s[end:]+"\" on floating constant")
			return p.bad(t.at)
		}
		n := p.node(nReal, ty, t.at)
		n.f = f
		return n
	}
	v, ty, bad := wholeNumber(s)
	if bad != "" {
		if strings.HasPrefix(bad, "integer constant is too large") {
			p.complain(t, "warning", bad)
		} else {
			p.complain(t, "error", bad)
			return p.bad(t.at)
		}
	}
	n := p.num(v, ty, t.at)
	n.null = v == 0
	return n
}

func (p *parser) string() *node {
	at := p.tok.at
	b := p.text(maxText)
	wide := byte(0)
	for p.tok.kind == text {
		if c := p.tok.s[0]; c != '"' && !strings.HasPrefix(p.tok.s, "u8") {
			wide = c
		}
		s, bad := p.unquote(p.tok.s)
		if bad != 0 {
			p.warn(p.tok.at, "", worded("unknown escape sequence: '\\%c'", bad))
		}
		b.WriteString(s)
		p.advance()
	}
	of := charT
	if wide != 0 {
		of = pick(wide == 'u', ushortT, pick(wide == 'U', uintT, intT))
		narrow := b.String()
		b = p.text(maxText)
		for _, r := range narrow {
			b.WriteByte(byte(r))
			b.WriteByte(byte(r >> 8))
			if wide != 'u' {
				b.WriteByte(byte(r >> 16))
				b.WriteByte(byte(r >> 24))
			}
		}
	}
	s := p.kept(b)
	if p.size += len(s); p.size > maxText {
		panic(errTooLarge)
	}
	n := p.node(nText, array(of, int64(len(s))/of.size+1), at)
	n.word = s
	n.s = p.literal(s, int(of.size))
	return n
}

// blockValue is a statement in parentheses, which is worth its last expression.
func (p *parser) blockValue(open token) *node {
	if p.fn == nil {
		p.say(p.tok.at, "error", "braced-group within expression allowed only inside a function")
		panic(stopped{})
	}
	b := p.block(true)
	p.closing(")", open.at)
	x := p.node(nBlock, voidT, open.at)
	x.a = b
	if n := len(b.l); n > 0 && b.l[n-1].op == sExpr && b.l[n-1].a != nil {
		last := p.value(b.l[n-1].a)
		b.l[n-1].a = last
		x.t = last.t
		if last.isBad() {
			return p.bad(open.at)
		}
	}
	return x
}

// maxGuess is how many letters may be compared for all the names that a source has got wrong. Each of them is held against all
// that there are.
const maxGuess = 100_000_000

// nearest is the name of a list that s may have been meant to be, and none when that has been asked too often.
func (p *parser) nearest(s string, list func() []string) string {
	if p.guessed > maxGuess {
		return ""
	}
	l := list()
	p.step(16 * len(l))
	p.guessed += 16 * len(l)
	return nearest(s, l, func(cells int) bool {
		p.step(cells)
		p.guessed += cells
		return p.guessed <= maxGuess
	})
}

// nearest is the name that s may have been meant to be, as gcc finds it. on hears how much each comparison took, and says
// whether to go on.
func nearest(s string, l []string, on func(cells int) bool) string {
	best, at := "", 1<<30
	for _, o := range l {
		if o == "" || o == s {
			continue
		}
		long, short := max(len(o), len(s)), min(len(o), len(s))
		cut := 2 * max(long/3, 1)
		if long < 2 {
			cut = 0
		} else if long-short > 1 {
			cut = 2 * ((long + 2) / 3)
		}
		if 2*(long-short) > cut || 2*(long-short) >= at || long > maxNear {
			continue
		}
		if d := distance(s, o); d < at && d <= cut {
			best, at = o, d
		}
		if !on(len(s) * len(o)) {
			break
		}
	}
	return best
}

// maxNear is the length of the longest name that is held against others.
const maxNear = 100

func distance(a, b string) int {
	var rows [3][maxNear + 1]int
	prev2, prev, next := &rows[0], &rows[1], &rows[2]
	for j := range len(b) + 1 {
		prev[j] = 2 * j
	}
	for i := 1; i <= len(a); i++ {
		next[0] = 2 * i
		for j := 1; j <= len(b); j++ {
			cost := 2
			if a[i-1] == b[j-1] {
				cost = 0
			} else if a[i-1]|0x20 == b[j-1]|0x20 && alpha(a[i-1]) {
				cost = 1
			}
			next[j] = min(prev[j-1]+cost, prev[j]+2, next[j-1]+2)
			if i > 1 && j > 1 && a[i-1] == b[j-2] && a[i-2] == b[j-1] {
				next[j] = min(next[j], prev2[j-2]+2)
			}
		}
		prev2, prev, next = prev, next, prev2
	}
	return prev[len(b)]
}

// lowered is strings.ToLower for a number, which no more than maxWord letters make.
func lowered(s string) string { return strings.ToLower(s) }

// blanks are what stands before a mark, in a line of at most maxLine letters.
func blanks(n int) string { return strings.Repeat(" ", max(0, min(n, 8*maxLine))) }
