package shell

import (
	"context"
	"math"
	"strconv"
	"strings"
)

// Arithmetic as bash's expr.c does it: the text is evaluated as it is read, 64 bits wide, and an error shows the whole
// expression and what was left of it.

type arithTok uint8

const (
	aEnd arithTok = iota
	aStr
	aNum
	aEqEq
	aNeq
	aLeq
	aGeq
	aLand
	aLor
	aShl
	aShr
	aAssign // op=
	aPower
	aPreInc
	aPreDec
	aPostInc
	aPostDec
	aOp // a single character, in ch
)

type lvalue struct {
	name  string
	index string // evaluated only by whoever stores
	elem  bool
	at    *word // the index once it has been evaluated, which happens only once
}

type arithmetic struct {
	r      *runner
	ctx    context.Context
	depth  int
	s      string
	tp     int // where to read on
	last   int // where the last token began, -1 before the first
	cur    arithTok
	ch     byte // for aOp
	prev   arithTok
	op     byte // of an aAssign
	val    int64
	str    string
	lv     lvalue
	noeval int
}

type arithError struct {
	expr, msg, tok string
	quiet          bool // it has been reported
}

// evaluate works out an expression whose $ expansions are done.
func (r *runner) evaluate(ctx context.Context, s string) (n int64, e *arithError) {
	return r.evaluateAt(ctx, s, 0)
}

func (r *runner) evaluateAt(ctx context.Context, s string, depth int) (n int64, e *arithError) {
	if len(s) > maxValue/4 {
		return 0, &arithError{expr: s[:64], msg: "expression recursion level exceeded", tok: ""}
	}
	a := &arithmetic{r: r, ctx: ctx, depth: depth, s: s, last: -1}
	defer func() {
		if v := recover(); v != nil {
			x, ok := v.(*arithError)
			if !ok {
				panic(v)
			}
			n, e = 0, x
		}
	}()
	if strings.TrimSpace(s) == "" && !r.dash {
		return 0, nil
	}
	a.read()
	if n = a.comma(); a.cur != aEnd {
		a.fail("syntax error in expression")
	}
	return n, nil
}

func (a *arithmetic) fail(msg string) {
	tok := ""
	if a.last >= 0 && a.last < len(a.s) {
		tok = a.s[a.last:]
	}
	expr := a.s
	if !a.r.dash {
		expr = strings.TrimLeft(expr, " \t\n")
	}
	panic(&arithError{expr: expr, msg: msg, tok: tok})
}

func (a *arithmetic) is(c byte) bool { return a.cur == aOp && a.ch == c }

func space(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\r' }

// read takes the next token.
func (a *arithmetic) read() {
	s, p := a.s, a.tp
	for p < len(s) && space(s[p]) {
		p++
	}
	if p >= len(s) {
		a.prev, a.cur, a.tp = a.cur, aEnd, p
		return
	}
	a.last = p
	c := s[p]
	switch {
	case c == '_' || c|0x20 >= 'a' && c|0x20 <= 'z':
		from := p
		for p < len(s) && nameByte(s[p]) {
			p++
		}
		a.lv = lvalue{name: s[from:p]}
		if p < len(s) && s[p] == '[' && !a.r.dash {
			end := closeBracket(s, p)
			if end < 0 {
				a.tp = p
				a.fail("bad array subscript")
			}
			a.lv.elem, a.lv.index = true, s[p+1:end]
			p = end + 1
		}
		a.str = s[from:p]
		a.tp = p
		// Whether it is assigned to decides whether its value is needed.
		q := p
		for q < len(s) && space(s[q]) {
			q++
		}
		assigned := q < len(s) && s[q] == '=' && (q+1 == len(s) || s[q+1] != '=')
		a.val = 0
		if !assigned || a.cur == aPreInc || a.cur == aPreDec {
			a.val = a.value(a.lv)
		}
		a.prev, a.cur = a.cur, aStr
		return
	case c >= '0' && c <= '9':
		from := p
		for p < len(s) && (nameByte(s[p]) || s[p] == '#' || s[p] == '@') {
			p++
		}
		a.tp = p
		a.val = a.number(s[from:p])
		a.prev, a.cur = a.cur, aNum
		return
	}
	p++
	two := byte(0)
	if p < len(s) {
		two = s[p]
	}
	plain := a.r.dash && !a.r.ash // busybox knows these
	kind := aOp
	three := p+1 < len(s) && s[p+1] == '='
	switch {
	case c == '=' && two == '=':
		kind = aEqEq
	case c == '!' && two == '=':
		kind = aNeq
	case c == '>' && two == '=':
		kind = aGeq
	case c == '<' && two == '=':
		kind = aLeq
	case (c == '<' || c == '>') && two == c:
		kind = aShl
		if c == '>' {
			kind = aShr
		}
		if three {
			a.op, kind = c, aAssign
			p++
		}
	case c == '&' && two == '&':
		kind = aLand
	case c == '|' && two == '|':
		kind = aLor
	case c == '*' && two == '*' && !plain:
		kind = aPower
	case (c == '+' || c == '-') && two == c && plain:
		p--
	case (c == '+' || c == '-') && two == c && a.cur == aStr:
		kind = aPostInc
		if c == '-' {
			kind = aPostDec
		}
	case (c == '+' || c == '-') && two == c && a.cur == aNum && (a.prev == aPreInc || a.prev == aPreDec):
		a.fail(string(c) + string(c) + ": assignment requires lvalue")
	case (c == '+' || c == '-') && two == c:
		q := p + 1
		for q < len(s) && space(s[q]) {
			q++
		}
		if q < len(s) && (s[q] == '_' || s[q]|0x20 >= 'a' && s[q]|0x20 <= 'z') {
			kind = aPreInc
			if c == '-' {
				kind = aPreDec
			}
		} else {
			p--
		}
	case two == '=' && strings.IndexByte("*/%+-&^|", c) >= 0:
		a.op, kind = c, aAssign
	case strings.IndexByte("=><+-*/%!()&|^~?:,", c) < 0:
		a.tp = p
		if a.cur == aStr || a.cur == aNum || a.is(')') {
			a.fail("syntax error: invalid arithmetic operator")
		}
		a.fail("syntax error: operand expected")
	default:
		p--
	}
	a.tp = p + 1
	a.prev, a.cur, a.ch = a.cur, kind, c
}

// closeBracket finds the ] of the [ at i, or -1.
func closeBracket(s string, i int) int {
	depth := 0
	for ; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '[':
			depth++
		case ']':
			if depth--; depth == 0 {
				return i
			}
		case '\'', '"':
			j := strings.IndexByte(s[i+1:], s[i])
			if j < 0 {
				return -1
			}
			i += j + 1
		}
	}
	return -1
}

// number reads 12, 0x1f, 017 and base#digits.
func (a *arithmetic) number(s string) int64 {
	if a.r.dash && (!a.r.ash || !strings.ContainsRune(s, '#')) {
		n, rest := saturated(s)
		a.tp -= len(rest)
		return n
	}
	bad := func(msg string) { // the expression is cut off after the number
		a.s = a.s[:a.tp]
		a.fail(msg)
	}
	base, based := int64(10), false
	if len(s) > 1 && s[0] == '0' {
		base, based, s = 8, true, s[1:]
		if s[0]|0x20 == 'x' {
			base, s = 16, s[1:]
		}
	}
	var n int64
	for i, c := range []byte(s) {
		d := int64(0)
		switch {
		case c == '#':
			switch {
			case based:
				bad("invalid number")
			case n < 2 || n > 64:
				bad("invalid arithmetic base")
			case i+1 == len(s):
				bad("invalid integer constant")
			}
			base, based, n = n, true, 0
			continue
		case c >= '0' && c <= '9':
			d = int64(c - '0')
		case c >= 'a' && c <= 'z':
			d = int64(c-'a') + 10
		case c >= 'A' && c <= 'Z':
			if d = int64(c-'A') + 36; base <= 36 {
				d -= 26
			}
		case c == '@':
			d = 62
		case c == '_':
			d = 63
		}
		if d >= base {
			bad("value too great for base")
		}
		n = n*base + d
	}
	return n
}

// saturated reads a number as strtoimax does, and returns what follows it.
func saturated(s string) (int64, string) {
	n, neg, over, _, rest := magnitude(s)
	switch {
	case neg && (over || n > 1<<63):
		return math.MinInt64, rest
	case neg:
		return -int64(n), rest
	case over || n > math.MaxInt64:
		return math.MaxInt64, rest
	}
	return int64(n), rest
}

// value is a variable's, which is itself an expression.
func (a *arithmetic) value(l lvalue) int64 {
	if a.noeval > 0 {
		return 0
	}
	if l.elem {
		l.at = a.r.evaluated(a.ctx, l)
		a.lv.at = l.at
	}
	s, set := a.r.element(a.ctx, l)
	if a.r.stopped(a.ctx) {
		panic(&arithError{quiet: true})
	}
	if !set {
		if a.r.opts.nounset {
			a.r.unbound(l.name)
			panic(&arithError{quiet: true})
		}
		return 0
	}
	if s == "" {
		return 0
	}
	if a.r.dash {
		n, rest := saturated(s)
		if strings.TrimSpace(rest) != "" || n == math.MaxInt64 {
			a.r.errorf("Illegal number: %s", s)
			a.r.discard(2)
			panic(&arithError{quiet: true})
		}
		return n
	}
	if a.depth > 1000 {
		a.fail("expression recursion level exceeded")
	}
	if a.r.b != nil && !a.r.b.step(a.ctx, 1) { // the line has been killed, and says so itself
		panic(&arithError{quiet: true})
	}
	n, e := a.r.evaluateAt(a.ctx, s, a.depth+1)
	if e != nil {
		panic(e)
	}
	return n
}

func (a *arithmetic) store(l lvalue, n int64) {
	if a.noeval == 0 && !a.r.setElement(a.ctx, l, strconv.FormatInt(n, 10)) {
		panic(&arithError{quiet: true})
	}
}

func (a *arithmetic) comma() int64 {
	if a.depth++; a.depth > maxNest {
		a.fail("expression recursion level exceeded")
	}
	defer func() { a.depth-- }()
	n := a.assign()
	for a.is(',') && !a.r.dash {
		a.read()
		n = a.assign()
	}
	return n
}

func (a *arithmetic) assign() int64 {
	n := a.choice()
	if !a.is('=') && a.cur != aAssign {
		return n
	}
	op := byte(0)
	if a.cur == aAssign {
		op = a.op
	}
	if a.prev != aStr {
		a.fail("attempted assignment to non-variable")
	}
	l := a.lv
	a.read()
	m := a.assign()
	if op == 0 {
		n = m
	} else {
		if (op == '/' || op == '%') && m == 0 {
			if a.noeval == 0 {
				a.fail("division by 0")
			}
			m = 1
		}
		n = compute(op, n, m)
	}
	a.store(l, n)
	return n
}

func compute(op byte, x, y int64) int64 {
	switch op {
	case '*':
		return x * y
	case '/':
		if y == -1 {
			return -x
		}
		return x / y
	case '%':
		if y == -1 {
			return 0
		}
		return x % y
	case '+':
		return x + y
	case '-':
		return x - y
	case '<':
		return x << (uint64(y) & 63)
	case '>':
		return x >> (uint64(y) & 63)
	case '&':
		return x & y
	case '^':
		return x ^ y
	}
	return x | y
}

func (a *arithmetic) choice() int64 {
	if a.depth++; a.depth > maxNest {
		a.fail("expression recursion level exceeded")
	}
	defer func() { a.depth-- }()
	c := a.or()
	if !a.is('?') {
		return c
	}
	quiet := func(b bool, f func() int64) int64 {
		if b {
			a.noeval++
			defer func() { a.noeval-- }()
		}
		return f()
	}
	x := quiet(c == 0, func() int64 {
		a.read()
		if a.cur == aEnd || a.is(':') {
			a.fail("expression expected")
		}
		return a.comma()
	})
	if !a.is(':') {
		a.fail("`:' expected for conditional expression")
	}
	y := quiet(c != 0, func() int64 {
		a.read()
		if a.cur == aEnd {
			a.fail("expression expected")
		}
		return a.choice()
	})
	if c != 0 {
		return x
	}
	return y
}

func (a *arithmetic) or() int64 {
	x := a.and()
	for a.cur == aLor {
		if x != 0 {
			a.noeval++
		}
		skip := x != 0
		a.read()
		y := a.and()
		if skip {
			a.noeval--
		}
		x = truth(x != 0 || y != 0)
		a.prev = aNum
	}
	return x
}

func (a *arithmetic) and() int64 {
	x := a.binary(0)
	for a.cur == aLand {
		skip := x == 0
		if skip {
			a.noeval++
		}
		a.read()
		y := a.binary(0)
		if skip {
			a.noeval--
		}
		x = truth(x != 0 && y != 0)
		a.prev = aNum
	}
	return x
}

func truth(b bool) int64 {
	if b {
		return 1
	}
	return 0
}

// level is how tightly the current operator binds, from | up to *, or -1.
func (a *arithmetic) level() int {
	switch a.cur {
	case aEqEq, aNeq:
		return 3
	case aLeq, aGeq:
		return 4
	case aShl, aShr:
		return 5
	case aOp:
		switch a.ch {
		case '|':
			return 0
		case '^':
			return 1
		case '&':
			return 2
		case '<', '>':
			return 4
		case '+', '-':
			return 6
		case '*', '/', '%':
			return 7
		}
	}
	return -1
}

func (a *arithmetic) binary(level int) int64 {
	if level > 7 {
		return a.power()
	}
	x := a.binary(level + 1)
	for a.level() == level {
		kind, op := a.cur, a.ch
		at := a.tp
		a.read()
		y := a.binary(level + 1)
		switch kind {
		case aEqEq:
			x = truth(x == y)
		case aNeq:
			x = truth(x != y)
		case aLeq:
			x = truth(x <= y)
		case aGeq:
			x = truth(x >= y)
		default:
			switch {
			case level == 4 && op == '<':
				x = truth(x < y)
			case level == 4:
				x = truth(x > y)
			case (op == '/' || op == '%') && y == 0:
				if a.noeval == 0 {
					for at < len(a.s) && space(a.s[at]) {
						at++
					}
					a.last = at
					a.fail("division by 0")
				}
				x = 0
			default:
				x = compute(op, x, y)
			}
		}
		a.prev = aNum
	}
	return x
}

func (a *arithmetic) power() int64 {
	if a.depth++; a.depth > maxNest {
		a.fail("expression recursion level exceeded")
	}
	defer func() { a.depth-- }()
	x := a.unary()
	if a.cur != aPower {
		return x
	}
	a.read()
	n := a.power()
	a.prev = aNum
	if n < 0 {
		a.fail("exponent less than 0")
	}
	r := int64(1)
	for ; n > 0; n >>= 1 {
		if n&1 != 0 {
			r *= x
		}
		x *= x
	}
	return r
}

func (a *arithmetic) unary() int64 {
	if a.depth++; a.depth > maxNest {
		a.fail("expression recursion level exceeded")
	}
	defer func() { a.depth-- }()
	if a.cur == aOp {
		switch c := a.ch; c {
		case '!', '~', '-', '+':
			a.read()
			n := a.unary()
			a.prev = aNum
			switch c {
			case '!':
				return truth(n == 0)
			case '~':
				return ^n
			case '-':
				return -n
			}
			return n
		}
	}
	return a.primary()
}

func (a *arithmetic) primary() int64 {
	switch {
	case a.cur == aPreInc || a.cur == aPreDec:
		by := int64(1)
		if a.cur == aPreDec {
			by = -1
		}
		a.read()
		if a.cur != aStr {
			a.fail("identifier expected after pre-increment or pre-decrement")
		}
		n := a.val + by
		a.store(a.lv, n)
		a.prev, a.cur = aNum, aNum // so that --x=7 is an error
		a.read()
		return n
	case a.is('('):
		a.read()
		n := a.comma()
		if !a.is(')') {
			a.fail("missing `)'")
		}
		a.read()
		return n
	case a.cur == aNum:
		n := a.val
		a.read()
		return n
	case a.cur == aStr:
		n, l := a.val, a.lv
		a.read()
		if a.cur == aPostInc || a.cur == aPostDec {
			by := int64(1)
			if a.cur == aPostDec {
				by = -1
			}
			a.store(l, n+by)
			a.prev, a.cur = aNum, aNum
			a.read()
			return n
		}
		a.lv = l // reading on may have looked at another name
		return n
	}
	a.fail("syntax error: operand expected")
	return 0
}
