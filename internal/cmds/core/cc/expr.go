package cc

import "math"

func (p *parser) expression() expr {
	e := p.assignment()
	for p.got(",") {
		a, b := e, p.assignment()
		e = func(f *frame) val { a(f); return b(f) }
	}
	return e
}

var levels = map[string]int{"||": 1, "&&": 2, "|": 3, "^": 4, "&": 5, "==": 6, "!=": 6, "<": 7, ">": 7, "<=": 7, ">=": 7, "<<": 8, ">>": 8, "+": 9, "-": 9, "*": 10, "/": 10, "%": 10}

func (p *parser) assignment() expr {
	if p.depth++; p.depth > 60 {
		refuse()
	}
	defer func() { p.depth-- }()
	e, at := p.unary()
	if k := p.peek(); at != nil && k.kind == 'p' && k.text[len(k.text)-1] == '=' && levels[k.text] == 0 {
		p.i++
		from := p.assignment()
		if k.text == "=" {
			return func(f *frame) val {
				v := from(f)
				c := at(f)
				*c = v.as(c.t)
				return *c
			}
		}
		op := k.text[:len(k.text)-1]
		return func(f *frame) val {
			v := from(f)
			c := at(f)
			*c = binary(op, *c, v).as(c.t)
			return *c
		}
	}
	return p.choose(p.binary(1, e))
}

func (p *parser) ternary() expr {
	e, _ := p.unary()
	return p.choose(p.binary(1, e))
}

func (p *parser) choose(c expr) expr {
	if !p.got("?") {
		return c
	}
	a := p.expression()
	p.want(":")
	b := p.ternary()
	return func(f *frame) val {
		if c(f).truth() {
			return a(f)
		}
		return b(f)
	}
}

func (p *parser) binary(least int, a expr) expr {
	for {
		k := p.peek()
		n := levels[k.text]
		if k.kind != 'p' || n < least {
			return a
		}
		p.i++
		right, _ := p.unary()
		l, r, op := a, p.binary(n+1, right), k.text
		switch op {
		case "&&":
			a = func(f *frame) val { return yes(l(f).truth() && r(f).truth()) }
		case "||":
			a = func(f *frame) val { return yes(l(f).truth() || r(f).truth()) }
		default:
			a = func(f *frame) val { x := l(f); return binary(op, x, r(f)) }
		}
	}
}

func yes(b bool) val {
	if b {
		return integer(1)
	}
	return integer(0)
}

func binary(op string, a, b val) val {
	if a.t.ptr > 0 || b.t.ptr > 0 {
		return pointers(op, a, b)
	}
	if a.t.flt || b.t.flt {
		x, y := a.float(), b.float()
		r := val{t: tDouble}
		if a.t.size == 4 && b.t.size == 4 && a.t.flt && b.t.flt {
			r.t.size = 4
		}
		switch op {
		case "+":
			r.f = x + y
		case "-":
			r.f = x - y
		case "*":
			r.f = x * y
		case "/":
			r.f = x / y
		case "<":
			return yes(x < y)
		case ">":
			return yes(x > y)
		case "<=":
			return yes(x <= y)
		case ">=":
			return yes(x >= y)
		case "==":
			return yes(x == y)
		case "!=":
			return yes(x != y)
		default:
			refuse()
		}
		return r.as(r.t)
	}
	t := ctype{size: max(4, a.t.size, b.t.size)}
	t.uns = a.t.uns && a.t.size == t.size || b.t.uns && b.t.size == t.size
	if op == "<<" || op == ">>" {
		if t = a.t; t.size < 4 {
			t = tInt
		}
	}
	x, y := cut(a.i, t), cut(b.i, t)
	r := int64(0)
	switch op {
	case "+":
		r = x + y
	case "-":
		r = x - y
	case "*":
		r = x * y
	case "/", "%":
		if y == 0 {
			panic(fpe)
		}
		switch div := op == "/"; {
		case t.uns && div:
			r = int64(uint64(x) / uint64(y))
		case t.uns:
			r = int64(uint64(x) % uint64(y))
		case y == -1 && div:
			r = -x
		case y == -1:
		case div:
			r = x / y
		default:
			r = x % y
		}
	case "&":
		r = x & y
	case "|":
		r = x | y
	case "^":
		r = x ^ y
	case "<<":
		r = x << (uint64(y) & uint64(t.size*8-1))
	case ">>":
		if n := uint64(y) & uint64(t.size*8-1); t.uns {
			r = int64(uint64(x) >> n)
		} else {
			r = x >> n
		}
	case "==":
		return yes(x == y)
	case "!=":
		return yes(x != y)
	default:
		less, same := x < y, x == y
		if t.uns {
			less = uint64(x) < uint64(y)
		}
		switch op {
		case "<":
			return yes(less)
		case "<=":
			return yes(less || same)
		case ">":
			return yes(!less && !same)
		case ">=":
			return yes(!less)
		}
		refuse()
	}
	return val{i: cut(r, t), t: t}
}

func pointers(op string, a, b val) val {
	both := a.t.ptr > 0 && b.t.ptr > 0
	switch op {
	case "+":
		if a.t.ptr == 0 {
			a, b = b, a
		}
		if !both {
			a.i += b.i
			return a
		}
	case "-":
		if !both && a.t.ptr > 0 {
			a.i -= b.i
			return a
		} else if both {
			return val{i: a.i - b.i, t: tLong}
		}
	case "==":
		return yes(a.m == b.m && a.i == b.i)
	case "!=":
		return yes(a.m != b.m || a.i != b.i)
	case "<":
		return yes(a.i < b.i)
	case ">":
		return yes(a.i > b.i)
	case "<=":
		return yes(a.i <= b.i)
	case ">=":
		return yes(a.i >= b.i)
	}
	refuse()
	return val{}
}

// unary reads an operand; the second result is its place, if it has one.
func (p *parser) unary() (expr, ref) {
	if p.depth++; p.depth > 200 {
		refuse()
	}
	defer func() { p.depth-- }()
	k := p.peek()
	if k.kind == 'i' && k.text == "sizeof" {
		p.i++
		return p.sizeof(), nil
	}
	if k.kind != 'p' {
		return p.postfix()
	}
	switch k.text {
	case "(":
		p.i++
		t, ok := p.typ()
		if !ok {
			p.i--
			return p.postfix()
		}
		t = p.stars(t)
		p.want(")")
		e, _ := p.unary()
		return func(f *frame) val { return e(f).as(t) }, nil
	case "-", "+", "!", "~":
		p.i++
		e, _ := p.unary()
		switch k.text {
		case "-":
			return func(f *frame) val {
				v := e(f)
				if v.t.flt {
					v.f = -v.f
					return v
				}
				return binary("-", integer(0), v)
			}, nil
		case "!":
			return func(f *frame) val { return yes(!e(f).truth()) }, nil
		case "~":
			return func(f *frame) val { return binary("^", e(f), integer(-1)) }, nil
		}
		return e, nil
	case "*":
		p.i++
		e, _ := p.unary()
		at := func(f *frame) *val { return e(f).cell(0) }
		return func(f *frame) val { return *at(f) }, at
	case "&":
		p.i++
		start := p.i
		if t := p.peek(); t.kind == 'i' {
			if v, ok := p.find(t.text); ok && v.array {
				if p.i++; !p.at("[") {
					return func(f *frame) val { return val{m: f.at(v), t: pointer(v.t)} }, nil
				}
				p.i = start
			}
		}
		return p.address(), nil
	case "++", "--":
		p.i++
		_, at := p.unary()
		if at == nil {
			refuse()
		}
		op := k.text[:1]
		return func(f *frame) val {
			c := at(f)
			*c = binary(op, *c, integer(1)).as(c.t)
			return *c
		}, nil
	}
	refuse()
	return nil, nil
}

func pointer(t ctype) ctype { t.ptr++; return t }

// address is of a variable, or of an element.
func (p *parser) address() expr {
	k := p.peek()
	v, ok := p.find(k.text)
	if k.kind != 'i' || !ok {
		refuse()
	}
	p.i++
	if p.got("[") {
		i := p.expression()
		p.want("]")
		base := p.value(v)
		return func(f *frame) val { return binary("+", base(f), i(f).as(tLong)) }
	}
	return func(f *frame) val { return val{m: f.at(v), t: pointer(v.t)} }
}

// value is a variable's; an array's is where it starts.
func (p *parser) value(v variable) expr {
	if v.array {
		return func(f *frame) val { return val{m: f.at(v), t: pointer(v.t)} }
	}
	return func(f *frame) val { return f.at(v).v[0] }
}

func (p *parser) sizeof() expr {
	paren := p.got("(")
	n := 0
	if t, ok := p.typ(); ok && paren {
		n = p.stars(t).width()
	} else {
		stars := 0
		for p.got("*") {
			stars++
		}
		k := p.take()
		if v, ok := p.find(k.text); ok && k.kind == 'i' {
			t := v.t
			if n = v.t.width(); v.array {
				if t = pointer(t); stars == 0 && !p.at("[") {
					n *= v.length
				}
			}
			if p.got("[") {
				p.expression()
				p.want("]")
				stars++
			}
			if stars > int(t.ptr) {
				refuse()
			}
			if stars > 0 {
				t.ptr -= uint8(stars)
				n = t.width()
			}
		} else if k.kind == 's' {
			n = len(k.text) + 1
		} else {
			refuse()
		}
	}
	if paren {
		p.want(")")
	}
	return func(*frame) val { return val{i: int64(n), t: tULong} }
}

func (p *parser) postfix() (expr, ref) {
	var e expr
	var at ref
	switch k := p.take(); {
	case k.kind == 'n':
		e = func(*frame) val { return k.v }
	case k.kind == 's':
		v := text(k.text)
		e = func(*frame) val { return v }
	case k.text == "(" && k.kind == 'p':
		e = p.expression()
		p.want(")")
	case k.kind != 'i':
		refuse()
	case p.at("("):
		e = p.call(k.text)
	default:
		v, ok := p.find(k.text)
		if !ok {
			n, ok := known[k.text]
			if !ok {
				if k.text != "errno" && k.text != "M_PI" {
					refuse()
				}
				if k.text == "M_PI" {
					return func(*frame) val { return val{f: math.Pi, t: tDouble} }, nil
				}
				at = func(f *frame) *val { return &f.errno }
				return func(f *frame) val { return f.errno }, at
			}
			c := val{i: n, t: tInt}
			if n != int64(int32(n)) {
				c.t = tLong
			}
			return func(*frame) val { return c }, nil
		}
		if e = p.value(v); !v.array {
			at = func(f *frame) *val { return &f.at(v).v[0] }
		}
	}
	for {
		switch {
		case p.got("["):
			base, i := e, p.expression()
			p.want("]")
			at = func(f *frame) *val { b := base(f); return b.cell(i(f).i) }
			from := at
			e = func(f *frame) val { return *from(f) }
		case p.at("++"), p.at("--"):
			op, from := p.take().text[:1], at
			if from == nil {
				refuse()
			}
			at = nil
			e = func(f *frame) val {
				c := from(f)
				old := *c
				*c = binary(op, old, integer(1)).as(c.t)
				return old
			}
		case p.at("."), p.at("->"), p.at("("):
			refuse()
		default:
			return e, at
		}
	}
}

func (p *parser) call(name string) expr {
	p.want("(")
	var args []expr
	for !p.got(")") {
		if args = append(args, p.assignment()); !p.at(")") {
			p.want(",")
		}
	}
	lib := library[name]
	return func(f *frame) val {
		v := make([]val, len(args))
		for i, a := range args {
			v[i] = a(f)
		}
		if g := f.funcs[name]; g != nil && g.body != nil {
			return f.enter(g, v)
		}
		if lib == nil {
			f.missing(name)
		}
		return lib(f, list(v))
	}
}
