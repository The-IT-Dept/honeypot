package py

import "strings"

// isMatch looks whether the word match begins a match statement: there is an expression after it, a colon at the end of
// it, and case on the next line.
func (p *parser) isMatch() bool {
	if !p.soft("match") {
		return false
	}
	t := p.peek(1)
	if t.k == tNewline || t.k == tEnd || t.k == tOp && strings.Contains(" . = ) ] } , : ; == != ", " "+t.s+" ") || t.kw && strings.Contains(" in is and or if else for ", " "+t.s+" ") {
		return false
	}
	depth := 0
	for j := 1; ; j++ {
		switch t := p.peek(j); {
		case t.k == tNewline || t.k == tEnd:
			return false
		case t.k == tOp && (t.s == "(" || t.s == "[" || t.s == "{"):
			depth++
		case t.k == tOp && (t.s == ")" || t.s == "]" || t.s == "}"):
			depth--
		case t.k == tOp && t.s == ":" && depth == 0:
			return p.peek(j+1).k == tNewline && (p.peek(j+2).k == tIndent && p.peek(j+3).s == "case" || p.peek(j+2).s == "case" && p.peek(j+3).k != tNewline)
		}
	}
}

func (p *parser) match() *Node {
	n := p.node(kMatch)
	line := p.next().line
	n.a = p.exprs()
	p.want(":")
	p.newline()
	p.indented("'match' statement", line)
	p.next()
	for p.soft("case") {
		c := p.node(kMatchCase)
		line := p.next().line
		c.a = p.patterns()
		if p.take("if") {
			c.b = p.named()
		}
		c.l = p.block("'case' statement", line)
		n.o = append(n.o, c)
	}
	if p.t().k != tDedent && p.t().k != tEnd {
		p.fail()
	}
	p.next()
	return p.done(n)
}

// patterns is a pattern, or a sequence without its brackets.
func (p *parser) patterns() *Node {
	x := p.pattern()
	if !p.is(",") {
		return x
	}
	n := p.from(kMatchSequence, x)
	n.l = []*Node{x}
	for p.take(",") && !p.is(":") && !p.is("if") {
		n.l = append(n.l, p.pattern())
	}
	return p.done(n)
}

func (p *parser) pattern() *Node {
	p.enter()
	defer p.leave()
	n := p.node(kMatchStar)
	if p.take("*") {
		if n.s = p.name(); n.s == "_" {
			n.s = ""
		}
		return p.done(n)
	}
	x := p.closed()
	if p.is("|") {
		n.k, n.l = kMatchOr, []*Node{x}
		for p.take("|") {
			n.l = append(n.l, p.closed())
		}
		x = p.done(n)
	}
	if p.take("as") {
		a := p.from(kMatchAs, x)
		a.a, a.s = x, p.name()
		return p.done(a)
	}
	return x
}

func (p *parser) closed() *Node {
	n := p.node(kMatchValue)
	t := *p.t()
	switch {
	case t.k == tNum || t.is("-") || t.k == tStr || t.k == tFstr:
		n.a = p.binary(8)
		return p.done(n)
	case t.kw && (t.s == "None" || t.s == "True" || t.s == "False"):
		n.k, n.v = kMatchSingleton, p.atom().v
		return n
	case t.k == tName && !t.kw:
		x := p.node(kName)
		x.s = p.name()
		if !p.is(".") && !p.is("(") {
			if n.k = kMatchAs; t.s != "_" {
				n.s = t.s
			}
			return n
		}
		for p.take(".") {
			a := p.from(kAttribute, x)
			a.a, a.s = x, p.name()
			x = p.done(a)
		}
		if !p.take("(") {
			n.a = x
			return p.done(n)
		}
		n.k, n.a = kMatchClass, x
		var names []string
		for !p.is(")") {
			if q := p.peek(1); q.is("=") {
				names = append(names, p.name())
				p.next()
				n.m = append(n.m, p.pattern())
			} else {
				if names != nil {
					p.fail()
				}
				n.l = append(n.l, p.pattern())
			}
			if !p.take(",") {
				break
			}
		}
		n.x = names
		p.want(")")
		return p.done(n)
	case t.is("(") || t.is("["):
		p.next()
		end := map[string]string{"(": ")", "[": "]"}[t.s]
		comma := false
		for !p.is(end) {
			n.l = append(n.l, p.pattern())
			if comma = p.take(","); !comma {
				break
			}
		}
		p.want(end)
		if t.s == "(" && len(n.l) == 1 && !comma && n.l[0].k != kMatchStar {
			return n.l[0]
		}
		n.k = kMatchSequence
		return p.done(n)
	case t.is("{"):
		p.next()
		n.k = kMatchMapping
		for !p.is("}") {
			if p.take("**") {
				n.s = p.name()
			} else {
				k := p.closed()
				switch k.k {
				case kMatchSingleton:
					k = &Node{k: kConstant, v: k.v, at: k.at}
				case kMatchValue:
					k = k.a
				default:
					p.badAt(k, "invalid syntax")
				}
				p.want(":")
				n.l, n.m = append(n.l, k), append(n.m, p.pattern())
			}
			if !p.take(",") {
				break
			}
		}
		p.want("}")
		return p.done(n)
	}
	p.fail()
	return nil
}

// matcher compiles one pattern. on is how many values of its own are on the stack, and fails where to go from a pattern
// that does not fit, by how many are to be taken off there.
type matcher struct {
	c     *compiler
	on    int
	fails []int
}

func (m *matcher) fail(o op, n *Node) {
	for len(m.fails) <= m.on {
		m.fails = append(m.fails, m.c.label())
	}
	m.c.emit(o, m.fails[m.on], n)
}

// failed is where all that did not fit ends up, with nothing left on the stack.
func (m *matcher) failed(n *Node) {
	for i := len(m.fails) - 1; i >= 0; i-- {
		m.c.mark(m.fails[i])
		if i > 0 {
			m.c.emit(opPopTop, 0, n)
		}
	}
}

func (c *compiler) match(n *Node) {
	end := c.label()
	c.expr(n.a)
	for _, k := range n.o {
		next := c.label()
		c.emit(opCopy, 1, k)
		m := &matcher{c: c, on: 1}
		m.pattern(k.a)
		body := c.label()
		if k.b != nil {
			c.jumpIf(k.b, next, false)
		}
		c.emit(opJump, body, k)
		m.failed(k)
		c.emit(opJump, next, k)
		c.mark(body)
		c.emit(opPopTop, 0, k)
		c.body(k.l)
		c.emit(opJump, end, k)
		c.mark(next)
	}
	c.emit(opPopTop, 0, n)
	c.mark(end)
}

// pattern takes the value on top of the stack.
func (m *matcher) pattern(n *Node) {
	c := m.c
	switch n.k {
	case kMatchValue:
		c.expr(n.a)
		c.emit(opCompare, cmpEQ, n)
		m.on--
		m.fail(opJumpFalse, n)
	case kMatchSingleton:
		c.load(n.v, n)
		c.emit(opIs, 0, n)
		m.on--
		m.fail(opJumpFalse, n)
	case kMatchAs, kMatchStar:
		if n.a != nil {
			c.emit(opCopy, 1, n)
			m.on++
			m.pattern(n.a)
		}
		if n.s != "" {
			c.store(n.s, n)
		} else {
			c.emit(opPopTop, 0, n)
		}
		m.on--
	case kMatchOr:
		done := c.label()
		for _, x := range n.l {
			c.emit(opCopy, 1, x)
			k := &matcher{c: c, on: 1}
			k.pattern(x)
			c.emit(opJump, done, x)
			k.failed(x)
		}
		m.fail(opJump, n)
		c.mark(done)
		c.emit(opPopTop, 0, n)
		m.on--
	case kMatchSequence:
		c.emit(opMatchSequence, 0, n)
		m.fail(opJumpFalse, n)
		star := -1
		for i, x := range n.l {
			if x.k == kMatchStar {
				star = i
			}
		}
		c.emit(opGetLen, 0, n)
		if star < 0 {
			c.load(int64(len(n.l)), n)
			c.emit(opCompare, cmpEQ, n)
			m.fail(opJumpFalse, n)
			c.emit(opUnpack, len(n.l), n)
		} else {
			c.load(int64(len(n.l)-1), n)
			c.emit(opCompare, cmpGE, n)
			m.fail(opJumpFalse, n)
			c.emit(opUnpackEx, star|(len(n.l)-1-star)<<8, n)
		}
		m.all(n.l)
	case kMatchMapping:
		c.emit(opMatchMapping, 0, n)
		m.fail(opJumpFalse, n)
		if len(n.l) > 0 {
			c.emit(opGetLen, 0, n)
			c.load(int64(len(n.l)), n)
			c.emit(opCompare, cmpGE, n)
			m.fail(opJumpFalse, n)
		}
		for _, k := range n.l {
			c.expr(k)
		}
		c.emit(opBuildTuple, len(n.l), n)
		c.emit(opMatchKeys, 0, n)
		m.on += 2
		c.emit(opCopy, 1, n)
		m.fail(opJumpNone, n)
		c.emit(opUnpack, len(n.m), n)
		m.all(n.m)
		if n.s != "" {
			c.emit(opMatchRest, 0, n)
			c.store(n.s, n)
		} else {
			c.emit(opPopTop, 0, n)
			c.emit(opPopTop, 0, n)
		}
		m.on -= 2
	case kMatchClass:
		names := n.x.([]string)
		l := make([]Value, len(names))
		for i, s := range names {
			l[i] = s
		}
		c.expr(n.a)
		c.load(&Tuple{l: l}, n)
		c.emit(opMatchClass, len(n.l), n)
		c.emit(opCopy, 1, n)
		m.fail(opJumpNone, n)
		c.emit(opUnpack, len(n.l)+len(n.m), n)
		m.all(append(n.l[:len(n.l):len(n.l)], n.m...))
	}
}

// all matches the values that came of the one on top.
func (m *matcher) all(l []*Node) {
	m.on += len(l) - 1
	for _, x := range l {
		m.pattern(x)
	}
}

// matchOp does what the instructions of a match statement do.
func (t *Thread) matchOp(f *Frame, i instr) {
	s := f.stack
	n := len(s)
	top := s[n-1]
	switch i.op {
	case opMatchSequence:
		switch base(top).(type) {
		case *List, *Tuple, Range:
			f.stack = append(s, true)
		case string, Bytes, *ByteArray, *Dict, *Set, int64, float64, bool, noneT:
			f.stack = append(s, false)
		default:
			f.stack = append(s, t.isInstance(top, t.getattr(t.module("collections.abc"), "Sequence")))
		}
	case opMatchMapping:
		switch base(top).(type) {
		case *Dict, *mapProxy:
			f.stack = append(s, true)
		case *Object:
			f.stack = append(s, t.isInstance(top, t.getattr(t.module("collections.abc"), "Mapping")))
		default:
			f.stack = append(s, false)
		}
	case opGetLen:
		f.stack = append(s, int64(t.length(top)))
	case opMatchKeys:
		var out []Value
		for _, k := range top.(*Tuple).l {
			var v Value
			if d, ok := base(s[n-2]).(*Dict); ok {
				v, _ = t.get(d, k)
			} else {
				v = t.method(s[n-2], "get", k, Ellipsis)
				if v == Ellipsis {
					v = nil
				}
			}
			if v == nil {
				f.stack = t.push(s, None)
				return
			}
			out = t.push(out, v)
		}
		f.stack = append(s, &Tuple{l: out})
	case opMatchRest:
		d := NewDict()
		t.update(d, s[n-2])
		for _, k := range top.(*Tuple).l {
			t.del(d, k)
		}
		f.stack = append(s[:n-2], d)
	case opMatchClass:
		r := t.matchClass(s[n-3], s[n-2], top.(*Tuple).l, int(i.arg))
		f.stack = append(s[:n-3], r)
	}
}

func (t *Thread) matchClass(v, cls Value, names []Value, pos int) Value {
	c, ok := cls.(*Type)
	if !ok {
		t.raise(TypeError, "called match pattern must be a class")
	}
	if !t.isInstance(v, c) {
		return None
	}
	var out []Value
	if pos > 0 {
		args := t.attr(c, "__match_args__")
		if args == nil {
			switch c.layout {
			case intT, floatT, strT, bytesT, byteArrT, listT, tupleT, dictT, setT, frozenT:
				if pos > 1 {
					t.raise(TypeError, "%s() accepts 1 positional sub-pattern (%d given)", c.name, pos)
				}
				out = append(out, v)
			default:
				t.raise(TypeError, "%s() accepts 0 positional sub-patterns (%d given)", c.name, pos)
			}
		} else {
			l := t.tuple(args).l
			if pos > len(l) {
				t.raise(TypeError, "%s() accepts %d positional sub-pattern%s (%d given)", c.name, len(l), plural(len(l)), pos)
			}
			names = t.push(t.push([]Value(nil), l[:pos]...), names...)
		}
	}
	for _, k := range names {
		x := t.attr(v, t.str(k))
		if x == nil {
			return None
		}
		out = t.push(out, x)
	}
	return &Tuple{l: out}
}
