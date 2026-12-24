package core

import (
	"context"
	"fmt"
	"math"
	"math/big"
	"strconv"
	"strings"

	"github.com/the-it-dept/honeypot/internal/shell"
)

func init() { bin(bc, "bc") }

const maxDigits = 5000 // of a number, and of scale

// dec is a decimal number: n / 10^scale.
type dec struct {
	n     *big.Int
	scale int
}

type bcError string

type bcalc struct {
	ctx   context.Context
	o     *out
	vars  map[string]dec
	maths bool // -l

	toks  []string
	i     int
	depth int
	pc    int // how much byte code bc would have made of the line so far, which its errors name
}

func bc(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "l,mathlib q,quiet s,standard w,warn i,interactive", 1)
	if f == nil {
		return st
	}
	c := &bcalc{ctx: ctx, o: stdout(p), maths: f.has("l"), vars: map[string]dec{"scale": whole(0), "ibase": whole(10), "obase": whole(10)}}
	if c.maths {
		c.vars["scale"] = whole(20)
	}
	defer c.o.flush()
	if p.IsTTY(0) && p.IsTTY(1) && !f.has("q") {
		c.o.s("bc 1.07.1\nCopyright 1991-1994, 1997, 1998, 2000, 2004, 2006, 2008, 2012-2017 Free Software Foundation, Inc.\n",
			"This is free software with ABSOLUTELY NO WARRANTY.\nFor details type `warranty'. \n")
	}
	quit := false
	for _, n := range append(f.args, "-") {
		r, err := open(ctx, p, n)
		if err != nil {
			c.o.flush()
			warn(p, "File %s is unavailable.", n)
			return 1
		}
		l := newLines(ctx, r, c.o)
		where := n
		if n == "-" {
			where = "(standard_in)"
		}
		row, comment := 0, false
		for b, _, ok := l.next(); ok && !quit; b, _, ok = l.next() {
			row++
			s := string(b)
			for { // comments may run over lines
				if comment {
					_, rest, found := strings.Cut(s, "*/")
					if !found {
						s = ""
						break
					}
					s, comment = rest, false
				}
				head, tail, found := strings.Cut(s, "/*")
				if !found {
					break
				}
				before, rest, closed := strings.Cut(tail, "*/")
				if _ = before; !closed {
					s, comment = head, true
					break
				}
				s = head + " " + rest
			}
			s, _, _ = strings.Cut(s, "#")
			if msg := c.line(s, &quit); msg != "" {
				c.o.flush()
				if strings.HasPrefix(msg, "Runtime") {
					warn(p, "%s", msg)
				} else {
					warn(p, "%s %d: %s", where, row, msg)
				}
			}
		}
		if quit {
			break
		}
	}
	return 0
}

func whole(n int64) dec { return dec{big.NewInt(n), 0} }

func pow10(n int) *big.Int { return new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(n)), nil) }

// to changes the scale, cutting digits off rather than rounding.
func (d dec) to(scale int) dec {
	switch {
	case scale > d.scale:
		return dec{new(big.Int).Mul(d.n, pow10(scale-d.scale)), scale}
	case scale < d.scale:
		return dec{new(big.Int).Quo(d.n, pow10(d.scale-scale)), scale}
	}
	return d
}

func (d dec) float() float64 {
	f, _ := new(big.Rat).SetFrac(d.n, pow10(d.scale)).Float64()
	return f
}

func (d dec) String() string {
	if d.n.Sign() == 0 {
		return "0"
	}
	s := new(big.Int).Abs(d.n).String()
	if d.scale > 0 {
		if len(s) < d.scale {
			s = strings.Repeat("0", d.scale-len(s)) + s
		}
		s = s[:len(s)-d.scale] + "." + s[len(s)-d.scale:]
	}
	if d.n.Sign() < 0 {
		return "-" + s
	}
	return s
}

func (c *bcalc) fail(format string, a ...any) { panic(bcError(fmt.Sprintf(format, a...))) }

func (c *bcalc) line(s string, quit *bool) (msg string) {
	defer func() {
		if r := recover(); r != nil {
			e, ok := r.(bcError)
			if !ok {
				panic(r)
			}
			msg = string(e)
		}
	}()
	c.lex(s)
	for c.i < len(c.toks) && c.ctx.Err() == nil && c.o.ok {
		switch t := c.peek(); {
		case t == ";":
			c.i++
			continue
		case t == "quit" || t == "halt":
			*quit = true
			return ""
		case t[0] == '"':
			c.i++
			c.o.s(t[1:])
			c.pc += len(t) + 1
		case t == "print":
			for c.i++; ; c.i++ {
				if t := c.peek(); t != "" && t[0] == '"' {
					c.i++
					c.o.s(strings.NewReplacer(`\n`, "\n", `\t`, "\t", `\\`, `\`).Replace(t[1:]))
				} else {
					v, _ := c.expr()
					c.o.s(c.show(v))
				}
				if c.peek() != "," {
					break
				}
			}
		default:
			v, assigned := c.expr()
			if c.pc++; !assigned {
				t := c.show(v)
				for len(t) > 69 {
					c.o.s(t[:68], "\\\n")
					t = t[68:]
				}
				c.o.s(t, "\n")
			}
		}
		if t := c.peek(); t != "" && t != ";" {
			c.fail("syntax error")
		}
	}
	return ""
}

func (c *bcalc) lex(s string) {
	c.toks, c.i, c.depth, c.pc = c.toks[:0], 0, 0, 0
	for i := 0; i < len(s); {
		j := i + 1
		switch ch := s[i]; {
		case ch == ' ' || ch == '\t' || ch == '\r':
			i++
			continue
		case ch >= '0' && ch <= '9' || ch >= 'A' && ch <= 'F' || ch == '.':
			for j < len(s) && (s[j] >= '0' && s[j] <= '9' || s[j] >= 'A' && s[j] <= 'F' || s[j] == '.') {
				j++
			}
		case ch >= 'a' && ch <= 'z':
			for j < len(s) && (s[j] >= 'a' && s[j] <= 'z' || s[j] >= '0' && s[j] <= '9' || s[j] == '_') {
				j++
			}
		case ch == '"':
			e := strings.IndexByte(s[j:], '"')
			if e < 0 {
				c.fail("syntax error")
			}
			c.toks = append(c.toks, s[i:j+e])
			i = j + e + 1
			continue
		case strings.IndexByte("+-*/%^<>=!&|", ch) >= 0:
			if j < len(s) && (s[j] == '=' || (ch == '+' || ch == '-' || ch == '&' || ch == '|') && s[j] == ch) {
				j++
			}
		case strings.IndexByte("(),;", ch) >= 0:
		default:
			c.fail("illegal character: %s", s[i:j])
		}
		c.toks = append(c.toks, s[i:j])
		i = j
	}
}

func (c *bcalc) peek() string {
	if c.i < len(c.toks) {
		return c.toks[c.i]
	}
	return ""
}

func (c *bcalc) scale() int { return int(c.vars["scale"].n.Int64()) }

func bcName(t string) bool { return t != "" && t[0] >= 'a' && t[0] <= 'z' }

// expr reads an assignment or a comparison.
func (c *bcalc) expr() (v dec, assigned bool) {
	if t := c.peek(); bcName(t) && c.i+1 < len(c.toks) {
		op := c.toks[c.i+1]
		if op == "=" || len(op) == 2 && op[1] == '=' && strings.IndexByte("+-*/%^", op[0]) >= 0 {
			c.i += 2
			if op != "=" {
				c.pc += 2
			}
			v, _ = c.expr()
			if c.pc += 2; op != "=" {
				v = c.op(op[:1], c.get(t), v)
			}
			c.set(t, v)
			return v, true
		}
	}
	return c.logic(0), false
}

func (c *bcalc) get(name string) dec {
	if v, ok := c.vars[name]; ok {
		return v
	}
	return whole(0)
}

func (c *bcalc) set(name string, v dec) {
	switch name {
	case "scale", "ibase", "obase":
		lo, hi := int64(2), int64(16)
		if name == "scale" {
			lo, hi = 0, maxDigits
		}
		n := v.to(0).n
		if n.Cmp(big.NewInt(lo)) < 0 {
			n = big.NewInt(lo)
		} else if n.Cmp(big.NewInt(hi)) > 0 {
			n = big.NewInt(hi)
		}
		v = dec{n, 0}
	}
	if len(c.vars) > 1000 {
		c.vars = map[string]dec{"scale": c.vars["scale"], "ibase": c.vars["ibase"], "obase": c.vars["obase"]}
	}
	c.vars[name] = v
}

var bcLevels = [][]string{{"||"}, {"&&"}, {"<", "<=", ">", ">=", "==", "!="}, {"+", "-"}, {"*", "/", "%"}}

func (c *bcalc) logic(level int) dec {
	if c.depth++; c.depth > 2000 {
		c.fail("syntax error")
	}
	defer func() { c.depth-- }()
	if level == len(bcLevels) {
		return c.power()
	}
	v := c.logic(level + 1)
	for {
		t, found := c.peek(), false
		for _, o := range bcLevels[level] {
			found = found || o == t
		}
		if !found || c.ctx.Err() != nil {
			return v
		}
		c.i++
		v = c.op(t, v, c.logic(level+1))
	}
}

func (c *bcalc) power() dec {
	neg := false
	for c.peek() == "-" {
		neg = !neg
		c.i++
	}
	v := c.atom()
	if c.peek() == "^" {
		c.i++
		if c.depth++; c.depth > 2000 {
			c.fail("syntax error")
		}
		e := c.power()
		c.depth--
		if neg { // bc binds the sign first
			c.pc++
			v, neg = dec{new(big.Int).Neg(v.n), v.scale}, false
		}
		v = c.op("^", v, e)
	}
	if neg {
		c.pc++
		v = dec{new(big.Int).Neg(v.n), v.scale}
	}
	return v
}

func (c *bcalc) op(op string, a, b dec) dec {
	truth := func(ok bool) dec {
		if ok {
			return whole(1)
		}
		return whole(0)
	}
	if a.n.BitLen() > 4*maxDigits || b.n.BitLen() > 4*maxDigits {
		c.fail("Runtime error (func=(main), adr=0): Out of memory")
	}
	s := max(a.scale, b.scale)
	c.pc++
	switch op {
	case "+":
		return dec{new(big.Int).Add(a.to(s).n, b.to(s).n), s}
	case "-":
		return dec{new(big.Int).Sub(a.to(s).n, b.to(s).n), s}
	case "*":
		return dec{new(big.Int).Mul(a.n, b.n), a.scale + b.scale}.to(min(a.scale+b.scale, max(c.scale(), s)))
	case "/", "%":
		if b.n.Sign() == 0 {
			c.fail("Runtime error (func=(main), adr=%d): %s by zero", c.pc, map[string]string{"/": "Divide", "%": "Modulo"}[op])
		}
		sc := c.scale()
		q := dec{new(big.Int).Quo(new(big.Int).Mul(a.n, pow10(sc+b.scale)), new(big.Int).Mul(b.n, pow10(a.scale))), sc}
		if op == "/" {
			return q
		}
		s = max(sc+b.scale, a.scale)
		m := dec{new(big.Int).Mul(q.n, b.n), sc + b.scale}
		return dec{new(big.Int).Sub(a.to(s).n, m.to(s).n), s}
	case "^":
		e := b.to(0).n
		if !e.IsInt64() || e.Int64() > 100_000 || e.Int64() < -100_000 || int64(a.n.BitLen())*max(e.Int64(), -e.Int64()) > 4*maxDigits {
			if a.n.CmpAbs(big.NewInt(1)) != 0 || a.scale != 0 || !e.IsInt64() {
				c.fail("Runtime error (func=(main), adr=0): exponent too large in raise")
			}
		}
		n := e.Int64()
		r := dec{new(big.Int).Exp(a.n, big.NewInt(max(n, -n)), nil), a.scale * int(min(max(n, -n), 100_000))}
		if n < 0 {
			return c.op("/", whole(1), r)
		}
		return r.to(min(r.scale, max(c.scale(), a.scale)))
	case "||":
		return truth(a.n.Sign() != 0 || b.n.Sign() != 0)
	case "&&":
		return truth(a.n.Sign() != 0 && b.n.Sign() != 0)
	}
	d := a.to(s).n.Cmp(b.to(s).n)
	return truth(op == "<" && d < 0 || op == "<=" && d <= 0 || op == ">" && d > 0 || op == ">=" && d >= 0 || op == "==" && d == 0 || op == "!=" && d != 0)
}

func (c *bcalc) atom() dec {
	t := c.peek()
	c.i++
	switch {
	case t == "(":
		v, _ := c.expr()
		if c.peek() != ")" {
			c.fail("syntax error")
		}
		c.i++
		return v
	case t == "!":
		if c.logic(3).n.Sign() == 0 {
			return whole(1)
		}
		return whole(0)
	case t != "" && (t[0] == '.' || t[0] >= '0' && t[0] <= '9' || t[0] >= 'A' && t[0] <= 'F'):
		if s := strings.TrimLeft(t, "0"); s == "" || s == "1" {
			c.pc++
		} else {
			c.pc += len(s) + 2
		}
		return c.number(t)
	case bcName(t) && c.peek() == "(":
		return c.call(t)
	case bcName(t):
		if n := c.peek(); n == "++" || n == "--" {
			c.i++
			c.pc += 3
			v := c.get(t)
			c.set(t, c.op(n[:1], v, whole(1)))
			return v
		}
		c.pc += 2
		return c.get(t)
	}
	c.fail("syntax error")
	return dec{}
}

func (c *bcalc) number(t string) dec {
	i, f, _ := strings.Cut(t, ".")
	if len(i)+len(f) > maxDigits || strings.Contains(f, ".") {
		c.fail("syntax error")
	}
	if ib := c.vars["ibase"].n; ib.Int64() != 10 {
		n := new(big.Int)
		for _, d := range i + f {
			n.Mul(n, ib)
			n.Add(n, big.NewInt(int64(strings.IndexRune("0123456789ABCDEF", d))))
		}
		if f == "" {
			return dec{n, 0}
		}
		den := new(big.Int).Exp(ib, big.NewInt(int64(len(f))), nil)
		return dec{n.Quo(n.Mul(n, pow10(len(f))), den), len(f)}
	}
	// A letter is worth its digit in any base.
	s := strings.Map(func(r rune) rune {
		if r >= 'A' {
			return '9'
		}
		return r
	}, i+f)
	if len(i) == 1 && f == "" && i[0] >= 'A' {
		return whole(int64(i[0]-'A') + 10)
	}
	n, _ := new(big.Int).SetString("0"+s, 10)
	return dec{n, len(f)}
}

func (c *bcalc) call(name string) dec {
	c.i++
	x, _ := c.expr()
	if c.peek() != ")" {
		c.fail("syntax error")
	}
	c.i++
	sc := c.scale()
	switch name {
	case "sqrt":
		if x.n.Sign() < 0 {
			c.fail("Runtime error (func=(main), adr=%d): Square root of a negative number", c.pc+2)
		}
		c.pc += 2
		s := max(sc, x.scale)
		return dec{new(big.Int).Sqrt(x.to(2 * s).n), s}
	case "length":
		return whole(int64(max(len(new(big.Int).Abs(x.n).String()), x.scale)))
	case "scale":
		return whole(int64(x.scale))
	}
	if !c.maths || !strings.Contains("s c a l e", name) || len(name) != 1 {
		c.fail("Runtime error (func=(main), adr=5): Function %s not defined.", name)
	}
	switch name {
	case "a": // enough digits for pi, which is what people ask for
		return atan(x, sc)
	case "e":
		return c.exp(x, min(sc, 1000)+10).to(sc)
	case "l":
		if x.n.Sign() <= 0 {
			break
		}
		// Newton's method from a float's worth of digits: each step doubles them.
		work := min(sc, 1000) + 10
		y := c.fromFloat(math.Log(x.float()), work)
		for have := 15; have < 2*work; have *= 2 {
			e := c.exp(y, work)
			top := new(big.Int).Sub(x.to(work).n, e.n)
			low := new(big.Int).Add(x.to(work).n, e.n)
			y.n.Add(y.n, top.Quo(top.Mul(top, pow10(work)).Lsh(top, 1), low))
		}
		return y.to(sc)
	}
	f := x.float()
	if name == "l" || f > 100 || f < -100 { // l of nothing is a huge negative number
		return c.fromFloat(map[string]float64{"s": math.Sin(f), "c": math.Cos(f)}[name], sc)
	}
	// The series starts with x or with 1.
	work := min(sc, 1000) + 60
	one := pow10(work)
	v := x.to(work).n
	sq := new(big.Int).Mul(v, v)
	term, n := new(big.Int).Set(v), int64(1)
	if name == "c" {
		term, n = new(big.Int).Set(one), 0
	}
	sum := new(big.Int).Set(term)
	div := new(big.Int).Mul(one, one)
	for term.Sign() != 0 && n < 5000 {
		term.Mul(term, sq)
		term.Quo(term, new(big.Int).Mul(div, big.NewInt((n+1)*(n+2)))).Neg(term)
		sum.Add(sum, term)
		n += 2
	}
	return dec{sum, work}.to(sc)
}

func (c *bcalc) fromFloat(v float64, scale int) dec {
	if math.IsInf(v, 0) || math.IsNaN(v) {
		v = 0
	}
	r, ok := new(big.Rat).SetString(strconv.FormatFloat(v, 'f', -1, 64))
	if !ok {
		return whole(0)
	}
	return dec{new(big.Int).Quo(new(big.Int).Mul(r.Num(), pow10(scale)), r.Denom()), scale}
}

// exp sums the series for a small part of x and squares the result back up.
func (c *bcalc) exp(x dec, work int) dec {
	if f := x.float(); f > 5000 || f < -5000 {
		c.fail("Runtime error (func=e, adr=0): exponent too large in raise")
	}
	const halvings = 16
	work += 10
	one := pow10(work)
	v := new(big.Int).Quo(x.to(work).n, big.NewInt(1<<halvings))
	sum, term := new(big.Int).Add(one, v), new(big.Int).Set(v)
	for n := int64(2); term.Sign() != 0 && n < 5000; n++ {
		term.Mul(term, v)
		term.Quo(term, new(big.Int).Mul(one, big.NewInt(n)))
		sum.Add(sum, term)
	}
	for range halvings {
		sum.Quo(sum.Mul(sum, sum), one)
	}
	return dec{sum, work}.to(work - 10)
}

// atan sums the series after halving the angle three times.
func atan(x dec, sc int) dec {
	work := min(sc, 1000) + 10
	one := pow10(work)
	v := new(big.Int).Set(x.to(work).n)
	mul := func(a, b *big.Int) *big.Int { m := new(big.Int).Mul(a, b); return m.Quo(m, one) }
	const halvings = 3
	for range halvings { // x / (1 + sqrt(1 + x²))
		r := new(big.Int).Add(one, mul(v, v))
		r.Sqrt(r.Mul(r, one)).Add(r, one)
		v.Quo(v.Mul(v, one), r)
	}
	sum, term, sq := new(big.Int).Set(v), new(big.Int).Set(v), mul(v, v)
	for n := int64(3); term.Sign() != 0 && n < 20_000; n += 2 {
		term = mul(term, sq)
		term.Neg(term)
		sum.Add(sum, new(big.Int).Quo(term, big.NewInt(n)))
	}
	return dec{sum.Lsh(sum, halvings), work}.to(sc)
}

func (c *bcalc) show(v dec) string {
	ob := int(c.vars["obase"].n.Int64())
	if ob == 10 {
		return v.String()
	}
	i := v.to(0)
	s := strings.ToUpper(i.n.Text(ob))
	if v.scale > 0 {
		f := new(big.Int).Abs(new(big.Int).Sub(v.n, i.to(v.scale).n))
		if s == "0" {
			s = ""
		}
		s += "."
		den, base := pow10(v.scale), big.NewInt(int64(ob))
		for n := 0; float64(n) < float64(v.scale)/math.Log10(float64(ob)); n++ {
			q := new(big.Int)
			q.QuoRem(f.Mul(f, base), den, f)
			s += strings.ToUpper(q.Text(ob))
		}
	}
	return s
}
