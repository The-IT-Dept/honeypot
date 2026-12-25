package pl

import (
	"fmt"
	"strings"
)

// ins is an instruction: what to do and with what.
type ins struct {
	f    func(in *Interp, i *ins)
	a, b int
	s    string
	x    any
}

// What the place that a value is for wants of it.
const (
	wVoid byte = iota
	wScalar
	wList
	wDyn // whatever the call of the sub is for
)

// compiler makes instructions of nodes. Each kind of context leaves something else on the stack: nothing, one value, or
// any number of values and variables; wDyn does what the frame that runs it is asked for.
type compiler struct {
	in    *Interp
	p     *proto
	depth int
	pr    *pragmas
	pkg   string // that of the instruction before
}

// compile makes a proto of what a sub consists of. A file and the text of an eval are subs as well.
func (in *Interp) compile(p *parser, body *node) *proto {
	c := in.compiler(p, body)
	c.block(body, wDyn)
	c.put(opRet)
	c.p.n, c.p.caps = p.fn.n, p.fn.caps
	p.fn.closed = true
	c.weighed(p)
	return c.p
}

// weighed notes how large a proto is, now that it is complete.
func (c *compiler) weighed(p *parser) {
	n := 200 + int64(cap(c.p.ins))*56
	if p.fn.once { // of what was read the names stay, for an eval may want them
		n += int64(p.nodes) * 16
	}
	c.p.size += n
	if ours(p.file) { // it is only so much, and all that a program forks have it in common
		c.p.size /= 8
	}
	c.in.fixed += c.p.size
	c.in.charge(int(n))
}

func (in *Interp) compiler(p *parser, body *node) *compiler {
	pr := &p.pragmas
	if b, ok := body.v.(*pragmas); ok {
		pr = b
	}
	return &compiler{in: in, p: &proto{fn: p.fn, file: p.file, pkg: pr.pkg}, pr: pr, pkg: pr.pkg}
}

// force has other pragmas count from here on.
func (c *compiler) force(pr *pragmas) {
	if c.pr = pr; pr.pkg != c.pkg {
		c.pkg = pr.pkg
		c.s(opPackage, pr.pkg)
	}
}

func (c *compiler) put(f func(*Interp, *ins)) *ins {
	c.p.ins = append(c.p.ins, ins{f: f})
	return &c.p.ins[len(c.p.ins)-1]
}

func (c *compiler) at() int { return len(c.p.ins) }

func (c *compiler) a(f func(*Interp, *ins), a int) { c.put(f).a = a }

func (c *compiler) s(f func(*Interp, *ins), s string) { c.put(f).s = s }

func (c *compiler) x(f func(*Interp, *ins), x any) { c.put(f).x = x }

// later puts an instruction whose place to go is not known yet, and gives what sets it.
func (c *compiler) later(f func(*Interp, *ins)) func() {
	i := c.at()
	c.put(f)
	return func() { c.p.ins[i].a = c.at() }
}

// block does the statements of a block. What the last of them gives is what the block gives, if anybody wants it.
func (c *compiler) block(n *node, w byte) {
	c.in.step(1)
	old := c.pr
	if pr, ok := n.v.(*pragmas); ok {
		c.force(pr)
	}
	defer c.force(old)
	if n.i == 1 {
		c.put(opScope)
	}
	for i, s := range n.a {
		if i == len(n.a)-1 {
			c.stmt(s, w)
		} else {
			c.stmt(s, wVoid)
		}
	}
	if len(n.a) == 0 {
		c.nothing(w)
	}
	if n.i == 1 {
		c.put(opUnscope).b = int(w)
	}
}

// nothing is what comes of something that gives nothing.
func (c *compiler) nothing(w byte) {
	switch w {
	case wScalar:
		c.x(opConst, nil)
	case wDyn:
		c.put(opNothing)
	}
}

func (c *compiler) line(n *node) { c.a(opLine, n.line) }

func (c *compiler) stmt(n *node, w byte) {
	c.line(n)
	switch n.k {
	case "pragma":
		c.force(n.v.(*pragmas))
		c.nothing(w)
	case "block":
		c.block(n, w)
	case "bare":
		l := c.enter(opLoop, n.s)
		c.block(n.a[0], w)
		next := c.at()
		if n.a[1] != nil {
			c.block(n.a[1], wVoid)
		}
		c.leave(l, next)
	case "if":
		c.cond(n, w)
	case "while":
		l := c.enter(opLoop, n.s)
		top := c.at()
		out := c.jump(n.a[0], false)
		l.redo = c.at()
		if n.a[1].k == "block" {
			c.block(n.a[1], wVoid)
		} else {
			c.expr(n.a[1], wVoid)
		}
		next := c.at()
		if n.a[2] != nil {
			c.block(n.a[2], wVoid)
		}
		c.a(opTick, top)
		out()
		c.leave(l, next)
		c.nothing(w)
	case "dowhile":
		top := c.at()
		c.expr(n.a[1], wVoid)
		out := c.jump(n.a[0], false)
		c.a(opTick, top)
		out()
		c.nothing(w)
	case "cfor":
		if n.a[0] != nil {
			c.expr(n.a[0], wVoid)
		}
		l := c.enter(opLoop, n.s)
		top := c.at()
		out := func() {}
		if n.a[1] != nil {
			out = c.jump(n.a[1], false)
		}
		l.redo = c.at()
		c.block(n.a[3], wVoid)
		next := c.at()
		if n.a[2] != nil {
			c.expr(n.a[2], wVoid)
		}
		c.a(opTick, top)
		out()
		c.leave(l, next)
		c.nothing(w)
	case "foreach":
		c.foreach(n)
		c.nothing(w)
	default:
		c.expr(n, w)
	}
}

// loopInfo is where the words that leave a round or a loop go on.
type loopInfo struct {
	label            string
	next, last, redo int
	v                *loopVar
}

type loopVar struct {
	slot int // or -1
	name string
}

// enter begins a loop, and leave ends it, with where next goes on.
func (c *compiler) enter(f func(*Interp, *ins), label string) *loopInfo {
	l := &loopInfo{label: label}
	c.x(f, l)
	l.redo = c.at()
	return l
}

func (c *compiler) leave(l *loopInfo, next int) {
	l.next = next
	c.put(opLeave)
	l.last = c.at()
}

func (c *compiler) foreach(n *node) {
	l := &loopInfo{label: n.s, v: &loopVar{slot: -1, name: "main::_"}}
	if v := n.a[0]; v != nil {
		if l.v.name = v.s; v.i > 0 {
			l.v.slot = v.i - 1
		}
	}
	list := n.a[1]
	for (list.k == "paren" || list.k == "list") && len(list.a) == 1 {
		list = list.a[0]
	}
	f := opForeach
	switch list.k {
	case "@", "@*":
		c.arr(list, true)
		f = opForArr
	case "range":
		c.expr(list.a[0], wScalar)
		c.expr(list.a[1], wScalar)
		f = opForRange
	default:
		c.put(opMark)
		c.lvlist(list)
	}
	c.x(f, l)
	top := c.at()
	c.put(opIter)
	l.redo = c.at()
	if n.a[2].k == "block" {
		c.block(n.a[2], wVoid)
	} else {
		c.expr(n.a[2], wVoid)
	}
	l.next = top
	if n.a[3] != nil {
		l.next = c.at()
		c.block(n.a[3], wVoid)
	}
	c.a(opTick, top)
	c.p.ins[top].a = c.at()
	c.put(opLeave)
	l.last = c.at()
}

func (c *compiler) cond(n *node, w byte) {
	if w == wVoid || n.a[2] != nil {
		no := c.jump(n.a[0], false)
		c.branch(n.a[1], w)
		if n.a[2] == nil {
			no()
			return
		}
		end := c.later(opJump)
		no()
		c.branch(n.a[2], w)
		end()
		return
	}
	// the condition is what an if without else gives when it is false
	c.expr(n.a[0], wScalar)
	no := c.later(opFalseKeep)
	c.branch(n.a[1], w)
	end := c.later(opJump)
	no()
	c.put(opSpread).b = int(w)
	end()
}

func (c *compiler) branch(n *node, w byte) {
	switch n.k {
	case "block":
		c.block(n, w)
	case "if":
		c.cond(n, w)
	default:
		c.expr(n, w)
	}
}

// jump compiles a condition, and leaves for the place that is set later when it is not as wanted.
func (c *compiler) jump(n *node, unless bool) func() {
	switch n.k {
	case "not":
		return c.jump(n.a[0], !unless)
	case "and", "or":
		if (n.k == "and") != unless {
			x, y := c.jump(n.a[0], unless), c.jump(n.a[1], unless)
			return func() { x(); y() }
		}
	case "paren":
		if len(n.a[0].a) == 1 {
			return c.jump(n.a[0].a[0], unless)
		}
	}
	c.expr(n, wScalar)
	if unless {
		return c.later(opTrue)
	}
	return c.later(opFalse)
}

// flat says whether a node gives one value whatever the context.
func flat(n *node) bool {
	switch n.k {
	case "c", "$", "el", "hel", "i", "bin", "not", "neg", "inv", "pre", "post", "opassign", "[]", "{}", "anon", "$#", "$*", "filetest", "joined", "print", "qr", "tr", "subst", "xor", "scalar":
		return n.k != "bin" || n.s != "x"
	}
	return false
}

func (c *compiler) expr(n *node, w byte) {
	if c.depth++; c.depth > 2000 {
		panic(outOfMemory{})
	}
	defer func() { c.depth-- }()
	c.in.step(1)
	if f := exprs[n.k]; f != nil {
		f(c, n, w)
		return
	}
	panic(giveUp{n.k + " " + n.s})
}

// one ends an expression that has left one value for a context that may want none.
func (c *compiler) one(w byte) {
	if w == wVoid {
		c.put(opPop)
	}
}

var exprs map[string]func(c *compiler, n *node, w byte)

func init() {
	exprs = map[string]func(c *compiler, n *node, w byte){
		"block": (*compiler).block, "if": (*compiler).cond,
		"c": func(c *compiler, n *node, w byte) {
			if w != wVoid {
				c.x(opConst, n.v)
			}
		},
		"$": func(c *compiler, n *node, w byte) {
			switch {
			case w == wVoid:
			case n.i > 0 && w == wList:
				c.a(opPadCell, n.i-1)
			case n.i > 0:
				c.a(opPad, n.i-1)
			case w == wList:
				c.s(opVarList, n.s)
			default:
				c.s(opVar, n.s)
			}
		},
		"@":  (*compiler).whole,
		"@*": (*compiler).whole,
		"%":  (*compiler).whole,
		"%*": (*compiler).whole,
		"$*": func(c *compiler, n *node, w byte) {
			c.deref(n, false)
			c.put(opGet)
			c.one(w)
		},
		"*":  func(c *compiler, n *node, w byte) { c.s(opGlob, n.s); c.one(w) },
		"**": func(c *compiler, n *node, w byte) { c.expr(n.a[0], wScalar); c.s(opGlobOf, c.pr.pkg); c.one(w) },
		"globpart": func(c *compiler, n *node, w byte) {
			c.expr(n.a[0], wScalar)
			c.expr(n.a[1], wScalar)
			c.put(opGlobPart)
			c.one(w)
		},
		"$#": func(c *compiler, n *node, w byte) { c.arr(n.a[0], false); c.put(opLast); c.one(w) },
		"el": func(c *compiler, n *node, w byte) {
			c.arr(n.a[0], true)
			if i, ok := n.a[1].v.(int64); ok && n.a[1].k == "c" {
				c.a(opElConst, int(i))
			} else {
				c.expr(n.a[1], wScalar)
				c.put(opEl)
			}
			c.p.ins[c.at()-1].b = int(w)
			c.one(w)
		},
		"hel": func(c *compiler, n *node, w byte) {
			c.hash(n.a[0], true)
			if n.a[1].k == "c" {
				c.s(opHelConst, c.in.str(n.a[1].v))
			} else {
				c.expr(n.a[1], wScalar)
				c.put(opHel)
			}
			c.p.ins[c.at()-1].b = int(w)
			c.one(w)
		},
		"slice":  func(c *compiler, n *node, w byte) { c.slices(n, w, false) },
		"hslice": func(c *compiler, n *node, w byte) { c.slices(n, w, false) },
		"kvslice": func(c *compiler, n *node, w byte) {
			if n.s == "%" {
				c.hash(n.a[0], false)
			} else {
				c.arr(n.a[0], false)
			}
			c.put(opMark)
			c.expr(n.a[1], wList)
			c.put(opKVSlice).b = int(w)
		},
		"lslice": func(c *compiler, n *node, w byte) {
			c.put(opMark)
			c.expr(n.a[0], wList)
			c.put(opMark)
			c.expr(n.a[1], wList)
			c.put(opListSlice).b = int(w)
		},
		"joined": func(c *compiler, n *node, w byte) {
			c.put(opMark)
			c.expr(n.a[0], wList)
			c.put(opJoined)
			c.one(w)
		},
		"paren": func(c *compiler, n *node, w byte) { c.expr(n.a[0], w) },
		"list": func(c *compiler, n *node, w byte) {
			if len(n.a) == 0 {
				c.nothing(w)
				return
			}
			if w == wDyn {
				c.both(n)
				return
			}
			for i, x := range n.a {
				if i < len(n.a)-1 && w == wScalar {
					c.expr(x, wVoid)
				} else {
					c.expr(x, w)
				}
			}
		},
		"scalar": func(c *compiler, n *node, w byte) { c.expr(n.a[0], wScalar); c.one(w) },
		"i": func(c *compiler, n *node, w byte) {
			for _, x := range n.a {
				c.expr(x, wScalar)
			}
			c.a(opConcat, len(n.a))
			c.one(w)
		},
		"my": func(c *compiler, n *node, w byte) {
			if n.v == nil && n.a[0].k == "$" {
				if n.s == "our" {
					c.expr(n.a[0], w)
				} else if c.mine(n); w != wVoid {
					c.a(opPadCell, n.a[0].i-1)
				}
				return
			}
			c.mine(n)
			for _, x := range n.a {
				if x.k != "fn" && w != wVoid {
					c.expr(x, w)
				}
			}
		},
		"local": func(c *compiler, n *node, w byte) {
			c.localize(n.a[0])
			c.expr(n.a[0], w)
		},
		"assign":   (*compiler).assign,
		"opassign": (*compiler).opAssign,
		"and":      func(c *compiler, n *node, w byte) { c.logic(n, w, opFalseKeep) },
		"or":       func(c *compiler, n *node, w byte) { c.logic(n, w, opTrueKeep) },
		"dor":      func(c *compiler, n *node, w byte) { c.logic(n, w, opDefinedKeep) },
		"xor": func(c *compiler, n *node, w byte) {
			c.expr(n.a[0], wScalar)
			c.expr(n.a[1], wScalar)
			c.put(opXor)
			c.one(w)
		},
		"not": func(c *compiler, n *node, w byte) {
			if l := n.a[0]; l.k == "paren" && len(l.a[0].a) == 0 {
				c.x(opConst, int64(1))
			} else {
				c.expr(l, wScalar)
				c.put(opNot)
			}
			c.one(w)
		},
		"tern": func(c *compiler, n *node, w byte) {
			no := c.jump(n.a[0], false)
			c.expr(n.a[1], w)
			end := c.later(opJump)
			no()
			c.expr(n.a[2], w)
			end()
		},
		"bin":   (*compiler).binary,
		"range": (*compiler).rangeOf,
		"neg":   func(c *compiler, n *node, w byte) { c.expr(n.a[0], wScalar); c.put(opNeg); c.one(w) },
		"inv":   func(c *compiler, n *node, w byte) { c.expr(n.a[0], wScalar); c.put(opInv); c.one(w) },
		"pre": func(c *compiler, n *node, w byte) {
			c.lval(n.a[0])
			i := c.put(opPre)
			i.s, i.b = n.s, int(w)
		},
		"post": func(c *compiler, n *node, w byte) {
			c.lval(n.a[0])
			i := c.put(opPost)
			i.s, i.b = n.s, int(w)
		},
		"ref": (*compiler).ref,
		"[]":  func(c *compiler, n *node, w byte) { c.put(opMark); c.expr(n.a[0], wList); c.put(opAnonArr); c.one(w) },
		"{}":  func(c *compiler, n *node, w byte) { c.put(opMark); c.expr(n.a[0], wList); c.put(opAnonHash); c.one(w) },
		"anon": func(c *compiler, n *node, w byte) {
			c.put(opClosure).x = n.v
			c.p.size += n.v.(*proto).size
			c.p.ins[c.at()-1].s = c.pr.pkg
			c.one(w)
		},
		"call": func(c *compiler, n *node, w byte) {
			c.put(opMark)
			share := 1
			if n.a[0] != nil {
				c.expr(n.a[0], wList)
				share = 0
			}
			i := c.put(opCall)
			i.s, i.a, i.b = n.s, share, int(w)
		},
		"callref": func(c *compiler, n *node, w byte) {
			c.expr(n.a[0], wScalar)
			c.put(opMark)
			share := 1
			if n.a[1] != nil {
				c.expr(n.a[1], wList)
				share = 0
			}
			i := c.put(opCallRef)
			i.a, i.b, i.s = share, int(w), c.pr.pkg
		},
		"gotocall": func(c *compiler, n *node, _ byte) { c.s(opGoto, n.s) },
		"gotocallref": func(c *compiler, n *node, _ byte) {
			c.expr(n.a[0], wScalar)
			c.s(opGoto, "")
		},
		"method": func(c *compiler, n *node, w byte) {
			dyn := 0
			if len(n.a) > 2 {
				c.expr(n.a[2], wScalar)
				dyn = 1
			}
			c.put(opMark)
			c.expr(n.a[0], wScalar)
			if n.a[1] != nil {
				c.expr(n.a[1], wList)
			}
			i := c.put(opMethod)
			i.s, i.a, i.b, i.x = n.s, dyn, int(w), n.v
		},
		"fn": (*compiler).fn,
		"filetest": func(c *compiler, n *node, w byte) {
			i := c.fileTest(n)
			i.s = n.s
			c.one(w)
		},
		"print": func(c *compiler, n *node, w byte) {
			c.put(opMark)
			has := 0
			if n.a[0] != nil {
				c.expr(n.a[0], wScalar)
				has = 1
			}
			if len(n.a[1].a) == 0 && n.s != "printf" {
				c.s(opVar, "main::_")
			}
			c.expr(n.a[1], wList)
			i := c.put(opPrint)
			i.s, i.a = n.s, has
			c.one(w)
		},
		"sort": (*compiler).sort,
		"map":  (*compiler).each,
		"grep": (*compiler).each,
		"do": func(c *compiler, n *node, w byte) {
			c.block(n.a[0], w)
		},
		"eval": func(c *compiler, n *node, w byte) {
			i := c.at()
			c.put(opEval).b = int(w)
			c.block(n.a[0], w)
			c.put(opEvalEnd)
			c.p.ins[i].a = c.at()
		},
		"evals": func(c *compiler, n *node, w byte) {
			c.expr(n.a[0], wScalar)
			i := c.put(opEvalText)
			i.x, i.b = n.v, int(w)
		},
		"return": func(c *compiler, n *node, _ byte) {
			c.put(opMark)
			if n.a[0] == nil {
				c.put(opNothing)
			} else {
				c.expr(n.a[0], wDyn)
			}
			c.put(opReturn)
		},
		"last": func(c *compiler, n *node, _ byte) { c.s(opLastLoop, n.s) },
		"next": func(c *compiler, n *node, _ byte) { c.s(opNext, n.s) },
		"redo": func(c *compiler, n *node, _ byte) { c.s(opRedo, n.s) },
		"match": func(c *compiler, n *node, w byte) {
			m := c.pattern(n, n.a[1])
			if n.a[0] != nil && m.all && simpleVar(n.a[0]) {
				c.lval(n.a[0])
			} else if n.a[0] != nil && m.all && n.a[0].k == "c" { // it has a place where the last match ended, too
				c.in.charge(72)
				c.in.consts = append(c.in.consts, &cell{v: n.a[0].v})
				c.a(opConstCell, len(c.in.consts)-1)
			} else {
				c.target(n.a[0], m.all)
			}
			c.regexOf(n.a[1], m)
			i := c.put(opMatch)
			i.x, i.b = m, int(w)
			if w == wVoid {
				i.b = int(wScalar)
				c.put(opPop)
			}
		},
		"qr": func(c *compiler, n *node, w byte) {
			m := c.pattern(n, n.a[1])
			c.regexOf(n.a[1], m)
			c.x(opQr, m)
			c.one(w)
		},
		"subst": func(c *compiler, n *node, w byte) {
			m := c.pattern(n, n.a[1])
			c.target(n.a[0], !m.ret)
			c.regexOf(n.a[1], m)
			if n.a[2].k == "c" {
				i := c.put(opSubst)
				i.x, i.s = m, c.in.str(n.a[2].v)
				c.one(w)
				return
			}
			at := c.at()
			c.put(opSubst).x = m
			end := c.later(opJump)
			c.p.ins[at].a = c.at()
			c.expr(n.a[2], wScalar)
			c.put(opDone)
			end()
			c.one(w)
		},
		"tr": func(c *compiler, n *node, w byte) {
			t := n.v.(*pattern).tr
			c.target(n.a[0], !t.ret && (!t.same || t.squeeze))
			c.x(opTr, t)
			c.one(w)
		},
		"read": func(c *compiler, n *node, w byte) {
			if len(n.a) > 0 {
				c.expr(n.a[0], wScalar)
			} else {
				c.x(opConst, nil)
			}
			i := c.put(opReadLine)
			i.b, i.s = int(w), n.s
		},
		"bt": func(c *compiler, n *node, w byte) {
			c.expr(n.a[0], wScalar)
			c.put(opBacktick).b = int(w)
		},
	}
}

func simpleVar(n *node) bool { return n.k == "$" || n.k == "el" || n.k == "hel" || n.k == "$*" }

// both compiles a list for a context that is only known when it runs.
func (c *compiler) both(n *node) {
	list := c.later(opIfList)
	c.expr(n, wScalar)
	end := c.later(opJump)
	list()
	c.expr(n, wList)
	end()
}

// whole is an array or a hash as a value.
func (c *compiler) whole(n *node, w byte) {
	if w == wVoid {
		return
	}
	if n.k[0] == '@' {
		c.arr(n, false)
		c.put(opArr).b = int(w)
		return
	}
	c.hash(n, false)
	c.put(opHash).b = int(w)
}

// arr leaves the array itself on the stack. make says that it is to come into being if the variable has nothing.
func (c *compiler) arr(n *node, make bool) {
	switch {
	case n.k == "@" && n.i > 0:
		c.a(opPadArr, n.i-1)
	case n.k == "@" && n.s == "main::_":
		c.put(opArgs)
	case n.k == "@":
		c.s(opGlobArr, n.s)
	case n.k == "@*":
		c.container(n, make, '@')
	case n.k == "my" && len(n.a) == 1:
		c.mine(n)
		c.arr(n.a[0], make)
	case n.k == "local":
		c.localize(n.a[0])
		c.arr(n.a[0], make)
	case n.k == "paren" && len(n.a[0].a) == 1:
		c.arr(n.a[0].a[0], make)
	default:
		c.expr(n, wScalar)
		c.derefs('@', make)
	}
}

func (c *compiler) hash(n *node, make bool) {
	switch {
	case n.k == "%" && n.i > 0:
		c.a(opPadHash, n.i-1)
	case n.k == "%":
		c.s(opGlobHash, n.s)
	case n.k == "%*":
		c.container(n, make, '%')
	case n.k == "my" && len(n.a) == 1:
		c.mine(n)
		c.hash(n.a[0], make)
	case n.k == "local":
		c.localize(n.a[0])
		c.hash(n.a[0], make)
	case n.k == "paren" && len(n.a[0].a) == 1:
		c.hash(n.a[0].a[0], make)
	default:
		c.expr(n, wScalar)
		c.derefs('%', make)
	}
}

// derefs follows the reference on the stack. The pragma is that of the place.
func (c *compiler) derefs(kind int, make bool) {
	i := c.put(opDeref)
	i.a, i.x, i.s = kind, c.pr.refs, c.pr.pkg
	if make {
		i.b = 1
	}
}

func (c *compiler) container(n *node, make bool, kind int) {
	if b := n.a[0]; make && (b.k == "$" || b.k == "el" || b.k == "hel" || b.k == "$*" || b.k == "my") {
		c.lval(b)
	} else {
		c.expr(b, wScalar)
	}
	c.derefs(kind, make)
}

// deref leaves the variable that a reference leads to.
func (c *compiler) deref(n *node, make bool) { c.container(n, make, '$') }

// lval leaves a variable on the stack, a new one if the expression is none.
func (c *compiler) lval(n *node) {
	switch n.k {
	case "$":
		if n.i > 0 {
			c.a(opPadCell, n.i-1)
		} else {
			c.s(opCell, n.s)
		}
	case "$*":
		c.deref(n, true)
	case "el":
		c.arr(n.a[0], true)
		c.expr(n.a[1], wScalar)
		c.put(opElCell)
	case "hel":
		c.hash(n.a[0], true)
		c.expr(n.a[1], wScalar)
		c.put(opHelCell)
	case "my":
		if len(n.a) == 1 && n.a[0].k == "$" {
			c.mine(n)
			c.lval(n.a[0])
			return
		}
		c.expr(n, wScalar)
		c.put(opTemp)
	case "local":
		c.localize(n.a[0])
		c.lval(n.a[0])
	case "paren":
		if l := n.a[0]; len(l.a) == 1 {
			c.lval(l.a[0])
			return
		}
		c.expr(n, wScalar)
		c.put(opTemp)
	case "assign", "opassign", "pre":
		if n.k != "assign" || !c.isList(n.a[0]) {
			c.assignTo(n, true)
			return
		}
		c.expr(n, wScalar)
		c.put(opTemp)
	case "tern":
		no := c.jump(n.a[0], false)
		c.lval(n.a[1])
		end := c.later(opJump)
		no()
		c.lval(n.a[2])
		end()
	case "$#":
		c.arr(n.a[0], true)
		c.put(opLastCell)
	case "fn":
		switch n.s {
		case "substr":
			if len(n.a) < 2 {
				break
			}
			c.lval(n.a[0])
			for _, x := range n.a[1:] {
				c.expr(x, wScalar)
			}
			c.a(opSubstrCell, len(n.a)-1)
			return
		case "vec":
			if len(n.a) == 3 {
				c.lval(n.a[0])
				c.expr(n.a[1], wScalar)
				c.expr(n.a[2], wScalar)
				c.put(opVecCell)
				return
			}
		case "pos":
			if len(n.a) == 0 {
				c.s(opCell, "main::_")
			} else {
				c.lval(n.a[0])
			}
			c.put(opPosCell)
			return
		}
		c.expr(n, wScalar)
		c.put(opTemp)
	default:
		c.expr(n, wScalar)
		c.put(opTemp)
	}
}

// lvlist leaves the variables that a list is made of, as far as it is made of any.
func (c *compiler) lvlist(n *node) {
	switch n.k {
	case "list":
		for _, x := range n.a {
			c.lvlist(x)
		}
	case "paren":
		c.lvlist(n.a[0])
	case "@", "@*":
		c.arr(n, true)
		c.put(opCells)
	case "%", "%*":
		c.hash(n, true)
		c.put(opValues)
	case "slice", "hslice":
		c.slices(n, wList, true)
	case "$", "$*", "el", "hel", "local", "assign", "opassign":
		if n.k == "assign" && c.isList(n.a[0]) {
			c.expr(n, wList)
			return
		}
		c.lval(n)
	case "my":
		c.mine(n)
		for _, x := range n.a {
			c.lvlist(x)
		}
	default:
		c.expr(n, wList)
	}
}

// mine makes new variables for my.
func (c *compiler) mine(n *node) {
	for _, v := range n.a {
		if v.i > 0 && n.s != "state" {
			i := c.put(opMy)
			i.a, i.b = v.i-1, int(v.k[0])
		}
	}
}

func (c *compiler) slices(n *node, w byte, vars bool) {
	f := opSlice
	if n.k == "slice" {
		c.arr(n.a[0], true)
	} else {
		c.hash(n.a[0], true)
		f = opHashSlice
	}
	c.put(opMark)
	c.expr(n.a[1], wList)
	i := c.put(f)
	if i.b = int(w); vars {
		i.a = 1
	}
}

// localize saves what is there, to come back at the end of the block.
func (c *compiler) localize(n *node) {
	switch n.k {
	case "$", "@", "%", "*":
		if n.i > 0 {
			panic(&syntax{text: "Can't localize lexical variable " + n.k + n.s + " at " + c.p.file + " line " + c.in.str(int64(n.line)) + "."})
		}
		i := c.put(opLocal)
		i.s, i.a = n.s, int(n.k[0])
	case "list":
		for _, x := range n.a {
			c.localize(x)
		}
	case "paren":
		c.localize(n.a[0])
	case "el":
		c.arr(n.a[0], true)
		c.expr(n.a[1], wScalar)
		c.put(opLocalEl)
	case "hel":
		c.hash(n.a[0], true)
		c.expr(n.a[1], wScalar)
		c.put(opLocalHel)
	case "hslice":
		c.hash(n.a[0], true)
		c.put(opMark)
		c.expr(n.a[1], wList)
		c.put(opLocalSlice)
	case "**":
		c.expr(n, wScalar)
		c.put(opLocalGlob)
	case "assign":
		c.localize(n.a[0])
	case "fn", "c":
	default:
		panic(giveUp{"local " + n.k})
	}
}

// isList says whether an assignment to n is one of a list.
func (c *compiler) isList(n *node) bool {
	switch n.k {
	case "my":
		return n.v != nil || n.a[0].k != "$"
	case "local":
		return c.isList(n.a[0])
	case "@", "%", "@*", "%*", "paren", "list", "slice", "hslice":
		return true
	}
	return false
}

func (c *compiler) assign(n *node, w byte) { c.assignTo(n, false); c.assigned(n, w) }

// assigned makes of the variables that an assignment has left what is wanted.
func (c *compiler) assigned(n *node, w byte) {
	if n.k == "assign" && c.isList(n.a[0]) {
		c.p.ins[c.at()-1].b = int(w)
		return
	}
	switch w {
	case wVoid:
		c.put(opPop)
	case wScalar, wDyn:
		c.put(opGet)
	}
}

func (c *compiler) assignTo(n *node, _ bool) {
	if n.k == "opassign" || n.k == "pre" {
		if n.k == "pre" {
			c.lval(n.a[0])
			i := c.put(opPre)
			i.s, i.b = n.s, int(wList)
			return
		}
		c.opAssignTo(n)
		return
	}
	l, r := n.a[0], n.a[1]
	if c.isList(l) {
		c.put(opMark)
		c.expr(r, wList)
		c.put(opMark)
		c.targets(l)
		c.put(opListAssign)
		return
	}
	if l.k == "my" && l.s == "state" {
		c.lval(l.a[0])
		skip := c.later(opInitialized)
		c.expr(r, wScalar)
		c.put(opAssignTo)
		skip()
		return
	}
	c.expr(r, wScalar)
	if l.k == "*" || l.k == "**" || l.k == "local" && (l.a[0].k == "*" || l.a[0].k == "**") {
		if l.k == "local" {
			c.localize(l.a[0])
			l = l.a[0]
		}
		c.expr(l, wScalar)
		c.put(opGlobAssign)
		return
	}
	c.lval(l)
	c.put(opAssign)
}

// targets leaves what a list is assigned to: variables, arrays and hashes, or nil for undef.
func (c *compiler) targets(n *node) {
	switch n.k {
	case "list":
		for _, x := range n.a {
			c.targets(x)
		}
	case "paren":
		c.targets(n.a[0])
	case "@", "@*":
		c.arr(n, true)
	case "%", "%*":
		c.hash(n, true)
	case "my":
		if n.s == "state" {
			panic(giveUp{"state (...) = "})
		}
		c.mine(n)
		for _, x := range n.a {
			c.targets(x)
		}
	case "local":
		c.localize(n.a[0])
		c.targets(n.a[0])
	case "slice", "hslice":
		c.slices(n, wList, true)
	case "fn":
		if n.s == "undef" && len(n.a) == 0 {
			c.x(opConst, nil)
			return
		}
		c.lval(n)
	case "*", "**":
		c.expr(n, wScalar)
	default:
		c.lval(n)
	}
}

func (c *compiler) opAssign(n *node, w byte) { c.opAssignTo(n); c.assigned(n, w) }

func (c *compiler) opAssignTo(n *node) {
	l, r := n.a[0], n.a[1]
	if l.k == "my" && l.v == nil && l.a[0].k == "$" || l.k != "@" && l.k != "@*" && l.k != "%" && l.k != "%*" && l.k != "my" && l.k != "paren" {
		c.lval(l)
	} else if n.s == "x" || n.s == "||" || n.s == "//" {
		x := &node{k: "assign", a: []*node{l, {k: "bin", s: "x", a: []*node{{k: "paren", a: []*node{l}}, r}}}}
		if n.s != "x" {
			x = &node{k: "if", a: []*node{{k: "not", a: []*node{l}}, {k: "assign", a: []*node{l, r}}, nil}}
			c.expr(x, wVoid)
			c.x(opConst, nil)
			return
		}
		c.assignTo(x, false)
		c.p.ins[c.at()-1].b = int(wScalar)
		return
	} else {
		panic(giveUp{n.s + "= of a list"})
	}
	if f := map[string]func(*Interp, *ins){"||": opTrueCell, "&&": opFalseCell, "//": opDefinedCell}[n.s]; f != nil {
		end := c.later(f)
		c.expr(r, wScalar)
		c.put(opAssignTo)
		end()
		return
	}
	c.expr(r, wScalar)
	i := c.put(opOpAssign)
	i.s, i.x = n.s, binaries[n.s]
}

func (c *compiler) logic(n *node, w byte, keep func(*Interp, *ins)) {
	if w == wVoid && n.k != "dor" {
		end := c.jump(n.a[0], n.k == "or")
		c.expr(n.a[1], wVoid)
		end()
		return
	}
	c.expr(n.a[0], wScalar)
	short := c.later(keep)
	c.expr(n.a[1], w)
	if flat(n.a[1]) || w == wScalar || w == wVoid {
		if w == wVoid {
			end := c.later(opJump)
			short()
			c.put(opPop)
			end()
			return
		}
		short()
		return
	}
	end := c.later(opJump)
	short()
	c.put(opSpread).b = int(w)
	end()
}

func (c *compiler) binary(n *node, w byte) {
	l := n.a[0]
	if n.s == "x" && (l.k == "paren" || l.k == "my" && l.v != nil) && w != wScalar {
		c.put(opMark)
		c.expr(l, wList)
		c.expr(n.a[1], wScalar)
		c.put(opRepeat).b = int(w)
		return
	}
	c.expr(l, wScalar)
	c.expr(n.a[1], wScalar)
	f := binaries[n.s]
	if n.v == true && strings.Contains("+-*/%", n.s) {
		f = binaries["i"+n.s]
	}
	i := c.put(opBin)
	i.s, i.x = n.s, f
	switch n.s {
	case "+":
		if n.v != true {
			i.f = opAdd
		}
	case "-":
		if n.v != true {
			i.f = opMinus
		}
	case ".":
		i.f, i.a = opConcat, 2
	case "<":
		i.f = opLess
	case "==":
		i.f = opEq
	}
	c.one(w)
}

func (c *compiler) rangeOf(n *node, w byte) {
	flip := func() {
		at := c.at()
		c.a(opFlip, n.i)
		c.edge(n.a[0])
		on := c.at()
		i := c.put(opFlipOn)
		i.a, i.s = n.i, n.s
		c.p.ins[at].b = c.at()
		c.edge(n.a[1])
		c.a(opFlipOff, n.i)
		c.p.ins[on].b = c.at()
	}
	list := func() {
		c.expr(n.a[0], wScalar)
		c.expr(n.a[1], wScalar)
		c.put(opRange)
	}
	switch w {
	case wList:
		list()
	case wDyn:
		l := c.later(opIfList)
		flip()
		end := c.later(opJump)
		l()
		list()
		end()
	default:
		flip()
		c.one(w)
	}
}

// edge is one side of a flip-flop, where a number stands for a line.
func (c *compiler) edge(n *node) {
	if _, ok := n.v.(int64); n.k == "c" && ok {
		c.s(opVar, "main::.")
		c.x(opConst, n.v)
		i := c.put(opBin)
		i.s, i.x = "==", binaries["=="]
		return
	}
	c.expr(n, wScalar)
}

func (c *compiler) ref(n *node, w byte) {
	switch x := n.a[0]; x.k {
	case "@", "@*":
		c.arr(x, true)
	case "%", "%*":
		c.hash(x, true)
	case "my":
		if x.v != nil {
			c.mine(x)
			for _, v := range x.a {
				c.ref(&node{k: "ref", a: []*node{v}}, w)
			}
			return
		}
		c.mine(x)
		c.ref(&node{k: "ref", a: x.a}, w)
		return
	case "local":
		c.localize(x.a[0])
		c.ref(&node{k: "ref", a: x.a}, w)
		return
	case "call":
		if x.i == 1 && x.a[0] == nil {
			c.s(opSub, x.s)
			break
		}
		c.put(opMark)
		c.expr(x, wList)
		c.put(opRefs).b = int(w)
		return
	case "callref":
		if x.i == 1 && x.a[1] == nil {
			c.expr(x.a[0], wScalar)
			c.derefs('&', false)
			break
		}
		c.lval(x)
		c.put(opRef)
	case "paren", "list":
		c.put(opMark)
		c.lvlist(x)
		c.put(opRefs).b = int(w)
		return
	case "*", "**":
		c.expr(x, wScalar)
		c.put(opGlobRef)
	default:
		c.lval(x)
		c.put(opRef)
	}
	c.one(w)
}

// matcher is what an instruction that matches knows.
type matcher struct {
	flags          string // those of the pattern itself
	all, keep, ret bool
	prog           *prog // of a pattern that is always the same
	empty          bool
}

func (c *compiler) pattern(n, re *node) *matcher {
	f := n.v.(*pattern).flags
	m := &matcher{all: strings.Contains(f, "g"), keep: strings.Contains(f, "c"), ret: strings.Contains(f, "r")}
	for _, x := range "msixn" {
		if strings.ContainsRune(f, x) {
			m.flags += string(x)
		}
	}
	if strings.Contains(f, "xx") {
		m.flags += "X"
	}
	if re.k == "c" && re.s != "bare" {
		s := c.in.str(re.v)
		m.empty = s == ""
		func() {
			defer func() {
				if e, ok := recover().(*died); ok {
					panic(&syntax{text: strings.TrimSuffix(c.in.str(e.v), c.in.where()) + fmt.Sprintf(" at %s line %d.", c.p.file, n.line), whole: true})
				} else if e != nil {
					panic(e)
				}
			}()
			m.prog = c.in.regex(s, m.flags)
			c.p.size += int64(m.prog.size())
		}()
	}
	return m
}

func (c *compiler) regexOf(re *node, m *matcher) {
	if m.prog == nil {
		c.expr(re, wScalar)
	}
}

// target is what a pattern is tried on: $_ if nothing is said.
func (c *compiler) target(n *node, change bool) {
	switch {
	case n == nil && change:
		c.s(opCell, "main::_")
	case n == nil:
		c.s(opVar, "main::_")
	case change:
		c.lval(n)
	default:
		c.expr(n, wScalar)
	}
}

func (c *compiler) each(n *node, w byte) {
	c.put(opMark)
	c.lvlist(n.a[1])
	c.put(opEach).s = n.s
	top := c.at()
	c.a(opEachNext, 0)
	body := func(w byte) {
		if n.a[0].k == "block" {
			c.block(n.a[0], w)
		} else {
			c.expr(n.a[0], w)
		}
	}
	if n.k == "map" {
		c.put(opMark)
		body(wList)
		c.a(opMapDone, top)
	} else {
		body(wScalar)
		c.a(opGrepDone, top)
	}
	c.p.ins[top].a = c.at()
	c.put(opEachEnd).b = int(w)
}

func (c *compiler) sort(n *node, w byte) {
	c.put(opMark)
	c.expr(n.a[1], wList)
	i := c.at()
	c.put(opSort).b = int(w)
	by := n.a[0]
	if by == nil {
		c.p.ins[i].s = "cmp"
		return
	}
	if by.k == "block" && len(by.a) == 1 {
		if x := by.a[0]; x.k == "bin" && (x.s == "cmp" || x.s == "<=>") && x.a[0].k == "$" && x.a[1].k == "$" && x.a[0].i == 0 && x.a[1].i == 0 {
			switch {
			case strings.HasSuffix(x.a[0].s, "::a") && strings.HasSuffix(x.a[1].s, "::b"):
				c.p.ins[i].s = x.s
				return
			case strings.HasSuffix(x.a[0].s, "::b") && strings.HasSuffix(x.a[1].s, "::a"):
				c.p.ins[i].s = "-" + x.s
				return
			}
		}
	}
	c.p.ins[i].x = c.pr.pkg
	end := c.later(opJump)
	c.p.ins[i].a = c.at()
	if by.k == "block" {
		c.block(by, wScalar)
	} else {
		c.expr(by, wScalar)
	}
	c.put(opDone)
	end()
}

func (c *compiler) fileTest(n *node) *ins {
	switch {
	case len(n.a) == 0:
		c.x(opConst, lastStat{})
	case n.a[0].k == "filetest":
		c.expr(n.a[0], wScalar)
		c.put(opTestAgain)
	default:
		c.expr(n.a[0], wScalar)
	}
	return c.put(opFileTest)
}

// fn calls one of Perl's own functions.
func (c *compiler) fn(n *node, w byte) {
	b := builtins[n.s]
	if b == nil {
		panic(giveUp{n.s})
	}
	if b.special != nil {
		b.special(c, n, w)
		return
	}
	marked := strings.ContainsAny(b.spec, "LM")
	if marked {
		c.put(opMark)
	}
	spec := strings.ReplaceAll(b.spec, ";", "")
	for i, x := range n.a {
		k := byte('L')
		if i < len(spec) {
			k = spec[i]
		} else if spec != "" && spec[len(spec)-1] == 'M' {
			k = 'M'
		}
		switch k {
		case 'S', '_':
			c.expr(x, wScalar)
		case 'A':
			c.arr(x, true)
		case 'H':
			if x.k == "@" || x.k == "@*" || x.k == "[]" {
				c.arr(x, false)
			} else {
				c.hash(x, false)
			}
		case 'C':
			c.lval(x)
		case 'M':
			c.lvlist(x)
		case 'F':
			if x.k == "$" || x.k == "my" && x.a[0].k == "$" {
				v := x
				if x.k == "my" {
					v = x.a[0]
				}
				c.s(opHandleName, "$"+v.s[strings.LastIndexByte(v.s, ':')+1:])
			}
			if x.k == "$" || x.k == "el" || x.k == "hel" || x.k == "my" && len(x.a) == 1 || x.k == "$*" || x.k == "local" && x.a[0].k != "*" {
				c.lval(x)
			} else {
				c.expr(x, wScalar)
			}
		default:
			c.expr(x, wList)
		}
	}
	argc := len(n.a)
	if len(n.a) == len(spec)-1 && strings.HasSuffix(spec, "_") {
		c.s(opVar, "main::_")
		argc++
	} else if len(n.a) == 0 && b.spec == "M" {
		c.s(opCell, "main::_")
	}
	i := c.put(opFn)
	i.x, i.b, i.s, i.a = b, int(w), n.s, argc
	if marked {
		i.a = -1
	}
	if n.i == 1 {
		i.s += "()"
	}
}
