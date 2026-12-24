package core

import (
	"context"
	"fmt"
	"io"
	"math/big"
	"strconv"
	"strings"

	"github.com/the-it-dept/honeypot/internal/cmds/core/rx"
	"github.com/the-it-dept/honeypot/internal/shell"
)

func init() {
	bin(factor, "factor")
	bin(expr, "expr")
}

func factor(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "h,exponents", 1)
	if f == nil {
		return st
	}
	o := stdout(p)
	defer o.flush()
	status := 0
	one := func(s string) {
		was := s
		s = strings.TrimLeft(s, " ")
		n, ok := new(big.Int).SetString(strings.TrimPrefix(s, "+"), 10)
		if !ok || n.Sign() < 0 || len(s) > 40 {
			o.flush()
			status = errf(p, "%s is not a valid positive integer", curly(was))
			return
		}
		o.s(n.String(), ":")
		l := primes(ctx, n)
		for i := 0; i < len(l); i++ {
			o.s(" ", l[i].String())
			if f.has("h") {
				same := 1
				for i+1 < len(l) && l[i+1].Cmp(l[i]) == 0 {
					i++
					same++
				}
				if same > 1 {
					o.f("^%d", same)
				}
			}
		}
		o.s("\n")
	}
	for _, a := range f.args {
		one(a)
	}
	if len(f.args) == 0 {
		l := newLines(ctx, p.Stdin, o)
		for b, _, ok := l.next(); ok; b, _, ok = l.next() {
			for _, w := range strings.Fields(string(b)) {
				one(w)
			}
		}
	}
	return status
}

// primes factors n: small primes by division, the rest by Pollard's method, for as long as ctx allows.
func primes(ctx context.Context, n *big.Int) []*big.Int {
	var l []*big.Int
	n = new(big.Int).Set(n)
	d, m := new(big.Int), new(big.Int)
	for q := int64(2); q < 50_000 && n.Cmp(big.NewInt(1)) > 0; q++ {
		for d.SetInt64(q); m.Mod(n, d).Sign() == 0 && n.Sign() > 0; {
			l = append(l, big.NewInt(q))
			n.Div(n, d)
		}
		if q > 2 {
			q++
		}
	}
	todo := []*big.Int{n}
	for len(todo) > 0 {
		x := todo[len(todo)-1]
		todo = todo[:len(todo)-1]
		if x.Cmp(big.NewInt(1)) <= 0 {
			continue
		}
		var q *big.Int
		if !x.ProbablyPrime(20) {
			q = pollard(ctx, x)
		}
		if q == nil {
			l = append(l, x)
			continue
		}
		todo = append(todo, q, new(big.Int).Div(x, q))
	}
	for i := range l { // few enough for the simplest sort
		for j := i; j > 0 && l[j].Cmp(l[j-1]) < 0; j-- {
			l[j], l[j-1] = l[j-1], l[j]
		}
	}
	return l
}

func pollard(ctx context.Context, n *big.Int) *big.Int {
	if r := new(big.Int).Sqrt(n); new(big.Int).Mul(r, r).Cmp(n) == 0 {
		return r
	}
	one := big.NewInt(1)
	for c := int64(1); c < 20; c++ {
		x, y, d := big.NewInt(2), big.NewInt(2), big.NewInt(1)
		step := func(v *big.Int) { v.Mul(v, v).Add(v, big.NewInt(c)).Mod(v, n) }
		for i := 0; d.Cmp(one) == 0; i++ {
			if i&1023 == 0 && ctx.Err() != nil || i > 3_000_000 {
				return nil
			}
			step(x)
			step(y)
			step(y)
			d.GCD(nil, nil, new(big.Int).Abs(new(big.Int).Sub(x, y)), n)
		}
		if d.Cmp(n) != 0 {
			return d
		}
	}
	return nil
}

type exprError string

type exprParser struct {
	a     []string
	i     int
	depth int
}

func (e *exprParser) fail(format string, a ...any) { panic(exprError(fmt.Sprintf(format, a...))) }

func (e *exprParser) next() string {
	if e.i >= len(e.a) {
		if e.i == 0 {
			e.fail("missing operand")
		}
		e.fail("syntax error: missing argument after %s", curly(e.a[e.i-1]))
	}
	e.i++
	return e.a[e.i-1]
}

var exprLevels = [][]string{{"|"}, {"&"}, {"<", "<=", "=", "==", "!=", ">=", ">"}, {"+", "-"}, {"*", "/", "%"}, {":"}}

func null(s string) bool {
	return s == "" || strings.Trim(strings.TrimPrefix(s, "-"), "0") == "" && s != "-"
}

func (e *exprParser) eval(level int) string {
	if e.depth++; e.depth > 2000 {
		e.fail("syntax error: expression too long")
	}
	defer func() { e.depth-- }()
	if level == len(exprLevels) {
		return e.primary()
	}
	x := e.eval(level + 1)
	for e.i < len(e.a) {
		op := e.a[e.i]
		found := false
		for _, o := range exprLevels[level] {
			found = found || o == op
		}
		if !found {
			break
		}
		e.i++
		x = e.apply(op, x, e.eval(level+1))
	}
	return x
}

func (e *exprParser) apply(op, x, y string) string {
	b2s := func(b bool) string {
		if b {
			return "1"
		}
		return "0"
	}
	switch op {
	case "|":
		if !null(x) {
			return x
		}
		if null(y) {
			return "0"
		}
		return y
	case "&":
		if null(x) || null(y) {
			return "0"
		}
		return x
	case ":":
		return e.match(x, y)
	}
	a, ok1 := new(big.Int).SetString(x, 10)
	b, ok2 := new(big.Int).SetString(y, 10)
	if strings.IndexByte("<=!>", op[0]) >= 0 {
		c := strings.Compare(x, y)
		if ok1 && ok2 {
			c = a.Cmp(b)
		}
		switch op {
		case "<":
			return b2s(c < 0)
		case "<=":
			return b2s(c <= 0)
		case "=", "==":
			return b2s(c == 0)
		case "!=":
			return b2s(c != 0)
		case ">":
			return b2s(c > 0)
		}
		return b2s(c >= 0)
	}
	if !ok1 || !ok2 {
		e.fail("non-integer argument")
	}
	switch op {
	case "+":
		return a.Add(a, b).String()
	case "-":
		return a.Sub(a, b).String()
	case "*":
		return a.Mul(a, b).String()
	}
	if b.Sign() == 0 {
		e.fail("division by zero")
	}
	if op == "/" {
		return a.Quo(a, b).String()
	}
	return a.Rem(a, b).String()
}

func (e *exprParser) match(s, pat string) string {
	re, err := rx.Compile("^\\("+strings.TrimPrefix(pat, "^")+"\\)", rx.Basic, rx.Options{Groups: 2, Escapes: true})
	if err != nil {
		e.fail("%s", err)
	}
	m := re.FindStringSubmatch(s)
	if re.Groups > 1 {
		if len(m) > 2 {
			return m[2]
		}
		return ""
	}
	if m == nil {
		return "0"
	}
	return strconv.Itoa(len([]rune(m[0])))
}

func (e *exprParser) primary() string {
	t := e.next()
	switch t {
	case "(":
		x := e.eval(0)
		if e.i >= len(e.a) {
			e.fail("syntax error: expecting ')' after %s", curly(e.a[e.i-1]))
		}
		if e.a[e.i] != ")" {
			e.fail("syntax error: expecting ')' instead of %s", curly(e.a[e.i]))
		}
		e.i++
		return x
	case ")":
		e.fail("syntax error: unexpected ')'")
	case "+":
		return e.next()
	case "length":
		return strconv.Itoa(len([]rune(e.primary())))
	case "match":
		s := e.primary()
		return e.match(s, e.primary())
	case "index":
		s := []rune(e.primary())
		set := e.primary()
		for i, c := range s {
			if strings.ContainsRune(set, c) {
				return strconv.Itoa(i + 1)
			}
		}
		return "0"
	case "substr":
		s := []rune(e.primary())
		from, e1 := strconv.Atoi(e.primary())
		n, e2 := strconv.Atoi(e.primary())
		if e1 != nil || e2 != nil || from < 1 || n < 1 || from > len(s) {
			return ""
		}
		return string(s[from-1 : min(len(s), from-1+min(n, len(s)))])
	}
	return t
}

func expr(_ context.Context, p *shell.Proc) (status int) {
	args := p.Args
	if len(args) == 1 && (args[0] == "--help" || args[0] == "--version") {
		_, st := parse(p, "", 2)
		return st
	}
	if len(args) > 0 && args[0] == "--" {
		args = args[1:]
	}
	defer func() {
		if r := recover(); r != nil {
			m, ok := r.(exprError)
			if !ok {
				panic(r)
			}
			errf(p, "%s", string(m))
			if m == "missing operand" {
				warn(p, "Try '%s --help' for more information.", p.Name)
			}
			status = 2
		}
	}()
	e := &exprParser{a: args}
	total := 0
	for _, a := range args {
		total += len(a)
	}
	if total > maxLine {
		e.fail("syntax error: expression too long")
	}
	v := e.eval(0)
	if e.i < len(e.a) {
		e.fail("syntax error: unexpected argument %s", curly(e.a[e.i]))
	}
	_, _ = io.WriteString(p.Stdout, v+"\n")
	if null(v) {
		return 1
	}
	return 0
}
