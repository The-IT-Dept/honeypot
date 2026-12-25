package py

import (
	"math/big"
	"slices"
	"strings"
	"sync"
)

// compiler makes the code of one scope.
type compiler struct {
	s      *scope
	c      *Code
	labels []int32
	h      int16
	depth  int32 // of the stack between statements
	blocks []block
	future bool // annotations are kept as text
	konst  map[any]int32
	index  map[string]int32
	varAt  map[string]int32
	last   place
	lastAt int32
	shows  bool // the values of expressions are printed, as at a prompt
}

// block is something that break, continue or return leave.
type block struct {
	kind      byte // l loop, f for, t try, F try with finally, e the handler of a finally, w with, a async with, h except, v a value
	brk, cont int
	h         int16
	final     []*Node
	name      string
	node      *Node
	depth     int32
}

func parseSource(s *source, lazy bool) (*Node, *parser) {
	p := &parser{l: newLexer(s), file: s, lazy: lazy}
	return p.module(), p
}

// compile makes the code of a module. mode is that of the function compile(), or "cell" for one whose last value counts.
func compile(s *source, mode string) *Code {
	s.bare = mode != "exec"
	n, p := parseSource(s, s.lib)
	return compileNode(s, n, p, mode)
}

func compileNode(s *source, n *Node, _ *parser, mode string) *Code {
	m := newScope('m', n, s, nil)
	m.block(n.l)
	m.resolve()
	c := newCompiler(m, s, "<module>")
	c.c.first = 1
	for _, x := range n.l {
		if x.k == kImportFrom && x.s == "__future__" {
			for _, a := range x.o {
				c.future = c.future || a.s == "annotations"
			}
		}
	}
	c.shows = mode == "single"
	c.docstring(n.l)
	if hasAnnotations(n.l) {
		c.emit(opAnnotations, 0, n)
	}
	if mode == "cell" && len(n.l) > 0 && n.l[len(n.l)-1].k == kExpr {
		c.body(n.l[:len(n.l)-1])
		c.expr(n.l[len(n.l)-1].a)
		c.emit(opReturn, 0, n.l[len(n.l)-1])
	} else {
		c.body(n.l)
		c.none(nil)
		c.emit(opReturn, 0, nil)
	}
	return c.finish()
}

// compileExpr makes the code of a single expression.
func compileExpr(s *source) *Code {
	x, p := parseExpr(s)
	n := &Node{k: kModule, l: []*Node{{k: kExpr, a: x, at: x.at}}, at: place{line: 1, eline: 1}}
	return compileNode(p.file, n, p, "cell")
}

func parseExpr(s *source) (*Node, *parser) {
	s2 := &source{name: s.name, text: strings.TrimLeft(s.text, " \t"), lib: s.lib, warns: s.warns, t: s.t}
	p := &parser{l: newLexer(s2), file: s2}
	x := p.exprs()
	for p.t().k == tNewline {
		p.next()
	}
	if p.t().k != tEnd {
		p.fail()
	}
	return x, p
}

func newCompiler(s *scope, src *source, name string) *compiler {
	return &compiler{s: s, c: &Code{name: name, qual: name, src: src}, konst: map[any]int32{}, index: map[string]int32{}, varAt: map[string]int32{}, lastAt: -1}
}

func hasAnnotations(l []*Node) bool {
	for _, n := range l {
		switch n.k {
		case kAnnAssign:
			return true
		case kIf, kTry, kWith, kFor, kWhile:
			if hasAnnotations(n.l) || hasAnnotations(n.m) {
				return true
			}
			for _, h := range n.o {
				if hasAnnotations(h.l) {
					return true
				}
			}
			if f, ok := n.x.([]*Node); ok && hasAnnotations(f) {
				return true
			}
		}
	}
	return false
}

func docOf(l []*Node) (Value, bool) {
	if len(l) > 0 && l[0].k == kExpr && l[0].a.k == kConstant {
		if s, ok := l[0].a.v.(string); ok {
			return s, true
		}
	}
	return None, false
}

func (c *compiler) docstring(l []*Node) {
	if d, ok := docOf(l); ok && c.s.kind != 'f' {
		c.load(d, l[0])
		c.store("__doc__", l[0])
	}
}

func (c *compiler) emit(o op, arg int, n *Node) int {
	c.c.src.cost(60)
	pos := c.lastAt
	if n != nil {
		if pos < 0 || c.last != n.at {
			c.c.poss = append(c.c.poss, n.at)
			pos = int32(len(c.c.poss) - 1)
			c.last, c.lastAt = n.at, pos
		}
	}
	c.c.ins = append(c.c.ins, instr{op: o, h: c.h, arg: int32(arg), pos: max(pos, 0)})
	return len(c.c.ins) - 1
}

func (c *compiler) label() int {
	c.c.src.cost(12)
	c.labels = append(c.labels, -1)
	return len(c.labels) - 1
}

func (c *compiler) mark(l int) { c.labels[l] = int32(len(c.c.ins)) }

// handler makes what follows go to a label when it raises, with so much of the stack left.
func (c *compiler) handler(l int, depth int32) (back int16) {
	back = c.h
	c.c.src.cost(24)
	c.c.hs = append(c.c.hs, handler{int32(l), depth})
	c.h = int16(len(c.c.hs))
	return back
}

func (c *compiler) finish() *Code {
	k := c.c
	if len(k.poss) == 0 {
		k.poss = []place{{line: int32(max(1, k.first)), eline: int32(max(1, k.first))}}
	}
	for i := range k.ins {
		switch k.ins[i].op {
		case opJump, opJumpFalse, opJumpTrue, opJumpNone, opJumpNotNone, opFalseOrPop, opTrueOrPop, opForIter, opEndAsyncFor:
			k.ins[i].arg = c.labels[k.ins[i].arg]
		}
	}
	for i := range k.hs {
		k.hs[i].to = c.labels[k.hs[i].to]
	}
	return k
}

func (c *compiler) konstant(v Value) int {
	var key any
	switch x := v.(type) {
	case string, Bytes, bool, int64, noneT, ellipsis:
		key = x
	}
	if key != nil {
		if i, ok := c.konst[key]; ok {
			return int(i)
		}
	}
	c.c.src.cost(100)
	c.c.consts = append(c.c.consts, v)
	i := len(c.c.consts) - 1
	if key != nil {
		c.konst[key] = int32(i)
	}
	return i
}

func (c *compiler) load(v Value, n *Node) { c.emit(opLoadConst, c.konstant(v), n) }
func (c *compiler) none(n *Node)          { c.load(None, n) }

func (c *compiler) name(s string) int {
	if i, ok := c.index[s]; ok {
		return int(i)
	}
	c.c.src.cost(80)
	c.c.names = append(c.c.names, s)
	c.index[s] = int32(len(c.c.names) - 1)
	return len(c.c.names) - 1
}

// where says how a name is reached: 'l'ocal, 'd'eref, 'g'lobal, 'n'ame, or 'c' for a cell read in a class.
func (c *compiler) where(name string) (byte, int) {
	s := c.s
	i, own := c.varAt[name]
	c.c.src.look(len(s.free))
	switch {
	case s.globals[name]:
		return 'g', 0
	case slices.Contains(s.free, name):
		if s.kind == 'c' && !s.outer[name] && s.bound[name] {
			return 'n', 0
		}
		if s.kind == 'c' && !s.outer[name] {
			return 'c', int(i)
		}
		return 'd', int(i)
	case s.kind == 'm' || s.kind == 'c':
		return 'n', 0
	case s.cells[name]:
		return 'd', int(i)
	case s.bound[name] && !s.outer[name] && own:
		return 'l', int(i)
	}
	return 'g', 0
}

func (c *compiler) get(name string, n *Node) {
	name = c.c.src.mangle(c.s.class, name)
	switch w, i := c.where(name); w {
	case 'l':
		c.emit(opLoadFast, i, n)
	case 'd':
		c.emit(opLoadDeref, i, n)
	case 'c':
		c.emit(opLoadClassDeref, i, n)
	case 'n':
		c.emit(opLoadName, c.name(name), n)
	default:
		c.emit(opLoadGlobal, c.name(name)<<1, n)
	}
}

func (c *compiler) store(name string, n *Node) {
	name = c.c.src.mangle(c.s.class, name)
	switch w, i := c.where(name); w {
	case 'l':
		c.emit(opStoreFast, i, n)
	case 'd', 'c':
		c.emit(opStoreDeref, i, n)
	case 'n':
		c.emit(opStoreName, c.name(name), n)
	default:
		c.emit(opStoreGlobal, c.name(name), n)
	}
}

func (c *compiler) remove(name string, n *Node) {
	name = c.c.src.mangle(c.s.class, name)
	switch w, i := c.where(name); w {
	case 'l':
		c.emit(opDeleteFast, i, n)
	case 'd', 'c':
		c.emit(opDeleteDeref, i, n)
	case 'n':
		c.emit(opDeleteName, c.name(name), n)
	default:
		c.emit(opDeleteGlobal, c.name(name), n)
	}
}

func (c *compiler) body(l []*Node) {
	for _, n := range l {
		c.stmt(n)
	}
}

func (c *compiler) stmt(n *Node) {
	switch n.k {
	case kExpr:
		if c.shows && c.s.kind == 'm' {
			c.expr(n.a)
			c.emit(opPrintExpr, 0, n)
			return
		}
		if n.a.k == kConstant {
			return
		}
		c.expr(n.a)
		c.emit(opPopTop, 0, n)
	case kAssign:
		c.expr(n.a)
		for i, x := range n.l {
			if i < len(n.l)-1 {
				c.emit(opCopy, 1, n)
			}
			c.assign(x)
		}
	case kAugAssign:
		c.augAssign(n)
	case kAnnAssign:
		c.annAssign(n)
	case kReturn:
		if c.s.kind != 'f' {
			c.s.fail(n, "'return' outside function")
		}
		h := c.h
		if n.a != nil {
			if c.c.flags&flagAsyncGen != 0 {
				c.s.fail(n, "'return' with value in async generator")
			}
			c.expr(n.a)
			c.unwind(len(c.blocks), 0, true, n)
		} else {
			c.unwind(len(c.blocks), 0, false, n)
			c.none(n)
		}
		c.emit(opReturn, 0, n)
		c.h = h
	case kIf:
		next, end := c.label(), c.label()
		c.jumpIf(n.a, next, false)
		c.body(n.l)
		if n.m != nil {
			c.emit(opJump, end, nil)
		}
		c.mark(next)
		c.body(n.m)
		c.mark(end)
	case kWhile:
		c.while(n)
	case kFor:
		if n.n == 1 {
			c.asyncFor(n)
		} else {
			c.forLoop(n)
		}
	case kBreak, kContinue:
		i := len(c.blocks) - 1
		for i >= 0 && c.blocks[i].kind != 'l' && c.blocks[i].kind != 'f' {
			i--
		}
		if i < 0 {
			if n.k == kBreak {
				c.s.fail(n, "'break' outside loop")
			}
			c.s.fail(n, "'continue' not properly in loop")
		}
		b, h := c.blocks[i], c.h
		c.unwind(len(c.blocks), i+1, false, n)
		to := b.cont
		if n.k == kBreak {
			if to = b.brk; b.kind == 'f' {
				c.emit(opPopTop, 0, n)
			}
		}
		c.emit(opJump, to, n)
		c.h = h
	case kPass, kGlobal, kNonlocal:
		c.emit(opNop, 0, n)
	case kFunctionDef:
		for _, d := range n.m {
			c.expr(d)
		}
		c.generic(n, func(c *compiler) { c.function(n) })
		for _, d := range slices.Backward(n.m) {
			c.emit(opCall, 0, d)
		}
		c.store(n.s, n)
	case kClassDef:
		for _, d := range n.m {
			c.expr(d)
		}
		c.generic(n, func(c *compiler) { c.class(n) })
		for _, d := range slices.Backward(n.m) {
			c.emit(opCall, 0, d)
		}
		c.store(n.s, n)
	case kTypeAlias:
		c.typeAlias(n)
	case kImport:
		for _, a := range n.o {
			c.load(int64(0), n)
			c.none(n)
			c.emit(opImport, c.name(a.s), n)
			if as, ok := a.v.(string); ok {
				c.c.src.cost(16 * len(a.s))
				parts := strings.Split(a.s, ".")
				for _, p := range parts[1:] {
					c.emit(opImportFrom, c.name(p), n)
					c.emit(opSwap, 2, n)
					c.emit(opPopTop, 0, n)
				}
				c.store(as, n)
			} else {
				c.store(first(a.s), n)
			}
		}
	case kImportFrom:
		c.importFrom(n)
	case kRaise:
		k := 0
		if n.a != nil {
			c.expr(n.a)
			if k = 1; n.b != nil {
				c.expr(n.b)
				k = 2
			}
		}
		c.emit(opRaise, k, n)
	case kAssert:
		if n.a.k == kTuple && len(n.a.l) > 0 {
			c.c.src.warns.add(int(n.at.line), "assertion is always true, perhaps remove parentheses?")
		}
		end := c.label()
		c.jumpIf(n.a, end, true)
		c.emit(opAssertionError, 0, n)
		if n.b != nil {
			c.emit(opPushNull, 0, n)
			c.emit(opSwap, 2, n)
			c.expr(n.b)
			c.emit(opCall, 1, n)
		}
		c.emit(opRaise, 1, n.a)
		c.mark(end)
	case kDelete:
		for _, x := range n.l {
			c.delete(x)
		}
	case kWith:
		c.with(n, n.o)
	case kTry:
		if n.x != nil {
			c.tryFinally(n)
		} else {
			c.tryExcept(n)
		}
	case kMatch:
		c.match(n)
	default:
		c.emit(opIncompatible, 0, n)
	}
}

func (c *compiler) while(n *Node) {
	top, or, end := c.label(), c.label(), c.label()
	c.mark(top)
	c.blocks = append(c.blocks, block{kind: 'l', brk: end, cont: top, h: c.h})
	c.jumpIf(n.a, or, false)
	c.body(n.l)
	c.emit(opJump, top, nil)
	c.blocks = c.blocks[:len(c.blocks)-1]
	c.mark(or)
	c.body(n.m)
	c.mark(end)
}

func (c *compiler) forLoop(n *Node) {
	top, or, end := c.label(), c.label(), c.label()
	c.expr(n.b)
	c.emit(opGetIter, 0, n.b)
	c.mark(top)
	c.emit(opForIter, or, n.b)
	c.depth++
	c.blocks = append(c.blocks, block{kind: 'f', brk: end, cont: top, h: c.h})
	c.assign(n.a)
	c.body(n.l)
	c.emit(opJump, top, n.b)
	c.blocks = c.blocks[:len(c.blocks)-1]
	c.depth--
	c.mark(or)
	c.body(n.m)
	c.mark(end)
}

func (c *compiler) await(n *Node) {
	c.emit(opGetAwaitable, 0, n)
	c.none(n)
	c.emit(opYieldFrom, 1, n)
}

func (c *compiler) needAsync(n *Node, what string) {
	if f := c.s.function(); f.kind != 'f' || c.c.flags&(flagCoroutine|flagAsyncGen) == 0 {
		if f.kind != 'f' {
			c.s.fail(n, "'%s' outside function", what)
		}
		c.s.fail(n, "'%s' outside async function", what)
	}
}

func (c *compiler) asyncFor(n *Node) {
	c.needAsync(n, "async for")
	top, except, end := c.label(), c.label(), c.label()
	c.expr(n.b)
	c.emit(opGetAiter, 0, n.b)
	c.mark(top)
	h := c.handler(except, c.depth+1)
	c.emit(opGetAnext, 0, n.b)
	c.none(n.b)
	c.emit(opYieldFrom, 1, n.b)
	c.h = h
	c.depth++
	c.blocks = append(c.blocks, block{kind: 'f', brk: end, cont: top, h: c.h})
	c.assign(n.a)
	c.body(n.l)
	c.emit(opJump, top, n.b)
	c.blocks = c.blocks[:len(c.blocks)-1]
	c.depth--
	c.mark(except)
	or := c.label()
	c.emit(opEndAsyncFor, or, n.b)
	c.mark(or)
	c.body(n.m)
	c.mark(end)
}

// unwind leaves the blocks from up to to. keep says that there is a value on the stack which is wanted after it. What
// follows has the handler of the outermost of them; the caller puts back its own after the jump.
func (c *compiler) unwind(from, to int, keep bool, n *Node) {
	for i := from - 1; i >= to; i-- {
		b := c.blocks[i]
		blocks, depth := c.blocks, c.depth
		c.h = b.h
		switch b.kind {
		case 'f':
			if keep {
				c.emit(opSwap, 2, n)
			}
			c.emit(opPopTop, 0, n)
		case 'F':
			c.blocks, c.depth = c.blocks[:i:i], b.depth
			if keep {
				c.blocks = append(c.blocks, block{kind: 'v', h: c.h})
				c.depth++
			}
			c.body(b.final)
		case 'e':
			if keep {
				c.emit(opSwap, 2, n)
			}
			c.emit(opPopTop, 0, n)
			if keep {
				c.emit(opSwap, 2, n)
			}
			c.emit(opPopExcept, 0, n)
		case 'w', 'a':
			if keep {
				c.emit(opSwap, 2, n)
			}
			c.exitNone(b.node)
			if b.kind == 'a' {
				c.await(b.node)
			}
			c.emit(opPopTop, 0, n)
		case 'h':
			if keep {
				c.emit(opSwap, 2, n)
			}
			c.emit(opPopExcept, 0, n)
			if b.name != "" {
				c.forget(b.name, n)
			}
		case 'v':
			if keep {
				c.emit(opSwap, 2, n)
			}
			c.emit(opPopTop, 0, n)
		}
		c.blocks, c.depth = blocks, depth
	}
}

func (c *compiler) exitNone(n *Node) {
	c.none(n)
	c.none(n)
	c.none(n)
	c.emit(opCall, 2, n)
}

func (c *compiler) forget(name string, n *Node) {
	c.none(n)
	c.store(name, n)
	c.remove(name, n)
}

// cleanup is where an exception goes that is raised while another is handled: that one is put back.
func (c *compiler) cleanup(l int, h int16) {
	c.mark(l)
	c.h = h
	c.emit(opSwap, 2, nil)
	c.emit(opPopExcept, 0, nil)
	c.emit(opReraise, 0, nil)
}

func (c *compiler) tryFinally(n *Node) {
	final := n.x.([]*Node)
	handler, clean, end := c.label(), c.label(), c.label()
	h := c.handler(handler, c.depth)
	c.blocks = append(c.blocks, block{kind: 'F', h: h, final: final, depth: c.depth})
	if n.o != nil {
		c.tryExcept(n)
	} else {
		c.body(n.l)
	}
	c.blocks = c.blocks[:len(c.blocks)-1]
	c.h = h
	c.body(final)
	c.emit(opJump, end, nil)
	c.mark(handler)
	c.emit(opPushExc, 0, nil)
	c.handler(clean, c.depth+1)
	c.blocks = append(c.blocks, block{kind: 'e', h: h})
	c.depth += 2
	c.body(final)
	c.depth -= 2
	c.blocks = c.blocks[:len(c.blocks)-1]
	c.emit(opReraise, 0, nil)
	c.cleanup(clean, h)
	c.mark(end)
}

func (c *compiler) tryExcept(n *Node) {
	if n.n == 1 {
		c.tryStar(n)
		return
	}
	except, clean, end := c.label(), c.label(), c.label()
	h := c.handler(except, c.depth)
	c.blocks = append(c.blocks, block{kind: 't', h: h})
	c.body(n.l)
	c.blocks = c.blocks[:len(c.blocks)-1]
	c.h = h
	c.body(n.m)
	c.emit(opJump, end, nil)
	c.mark(except)
	c.emit(opPushExc, 0, nil)
	c.handler(clean, c.depth+1)
	inner := c.h
	for i, x := range n.o {
		next := c.label()
		if x.a != nil {
			c.expr(x.a)
			c.emit(opExcMatch, 0, x.a)
			c.emit(opJumpFalse, next, x.a)
		} else if i < len(n.o)-1 {
			c.s.fail(x, "default 'except:' must be last")
		}
		c.depth++
		if x.s == "" {
			c.emit(opPopTop, 0, x)
			c.blocks = append(c.blocks, block{kind: 'h', h: h})
			c.body(x.l)
			c.blocks = c.blocks[:len(c.blocks)-1]
			c.h = h
			c.emit(opPopExcept, 0, nil)
		} else {
			undo := c.label()
			c.store(x.s, x)
			c.handler(undo, c.depth)
			c.blocks = append(c.blocks, block{kind: 'h', h: h, name: x.s})
			c.body(x.l)
			c.blocks = c.blocks[:len(c.blocks)-1]
			c.h = h
			c.emit(opPopExcept, 0, nil)
			c.forget(x.s, nil)
			c.emit(opJump, end, nil)
			c.mark(undo)
			c.h = inner
			c.forget(x.s, nil)
			c.emit(opReraise, 0, nil)
		}
		c.depth--
		c.h = h
		c.emit(opJump, end, nil)
		c.h = inner
		c.mark(next)
	}
	c.emit(opReraise, 0, nil)
	c.cleanup(clean, h)
	c.mark(end)
}

// tryStar is try with except*. The stack in the handlers is [what was handled before, the whole exception, what is
// left of it, a list of what the handlers raised].
func (c *compiler) tryStar(n *Node) {
	except, clean, end := c.label(), c.label(), c.label()
	h := c.handler(except, c.depth)
	c.blocks = append(c.blocks, block{kind: 't', h: h})
	c.body(n.l)
	c.blocks = c.blocks[:len(c.blocks)-1]
	c.h = h
	c.body(n.m)
	c.emit(opJump, end, nil)
	c.mark(except)
	c.emit(opPushExc, 0, nil)
	c.handler(clean, c.depth+1)
	inner := c.h
	c.emit(opCopy, 1, nil)
	c.emit(opBuildList, 0, nil)
	for _, x := range n.o {
		next, undo, done := c.label(), c.label(), c.label()
		c.expr(x.a)
		c.emit(opEgMatch, 0, x.a) // [.. rest list match]
		c.emit(opCopy, 1, x.a)
		c.emit(opJumpNone, next, x.a)
		c.handler(undo, c.depth+4)
		if x.s != "" {
			c.store(x.s, x)
		} else {
			c.emit(opPopTop, 0, x)
		}
		c.depth += 4
		c.blocks = append(c.blocks, block{kind: 't', h: c.h})
		c.body(x.l)
		c.blocks = c.blocks[:len(c.blocks)-1]
		c.depth -= 4
		c.h = inner
		if x.s != "" {
			c.forget(x.s, nil)
		}
		c.emit(opJump, done, nil)
		c.mark(undo)
		if x.s != "" {
			c.forget(x.s, nil)
		}
		c.emit(opListAppend, 1, nil)
		c.emit(opJump, done, nil)
		c.mark(next)
		c.emit(opPopTop, 0, nil)
		c.mark(done)
	}
	raise := c.label()
	c.emit(opEgFinish, 0, nil) // [before, whole, what is to be raised or None]
	c.emit(opCopy, 1, nil)
	c.emit(opJumpNotNone, raise, nil)
	c.emit(opPopTop, 0, nil)
	c.emit(opPopTop, 0, nil)
	c.h = h
	c.emit(opPopExcept, 0, nil)
	c.emit(opJump, end, nil)
	c.h = inner
	c.mark(raise)
	c.emit(opReraise, 0, nil)
	c.cleanup(clean, h)
	c.mark(end)
}

func (c *compiler) with(n *Node, items []*Node) {
	i := items[0]
	final, clean, suppress, end := c.label(), c.label(), c.label(), c.label()
	c.expr(i.a)
	async := n.n == 1
	if async {
		c.needAsync(n, "async with")
		c.emit(opBeforeAsyncWith, 0, i.a)
		c.await(i.a)
	} else {
		c.emit(opBeforeWith, 0, i.a)
	}
	kind := byte('w')
	if async {
		kind = 'a'
	}
	h := c.handler(final, c.depth+1)
	inner := c.h
	if i.b != nil {
		c.assign(i.b)
	} else {
		c.emit(opPopTop, 0, i.a)
	}
	c.depth++
	c.blocks = append(c.blocks, block{kind: kind, h: h, node: i.a})
	if len(items) > 1 {
		c.with(n, items[1:])
	} else {
		c.body(n.l)
	}
	c.blocks = c.blocks[:len(c.blocks)-1]
	c.depth--
	c.h = h
	c.exitNone(i.a)
	if async {
		c.await(i.a)
	}
	c.emit(opPopTop, 0, i.a)
	c.emit(opJump, end, nil)
	c.mark(final)
	c.emit(opPushExc, 0, i.a)
	c.h = inner
	c.handler(clean, c.depth+2)
	c.emit(opWithExcept, 0, i.a)
	if async {
		c.await(i.a)
	}
	c.emit(opJumpTrue, suppress, i.a)
	c.emit(opReraise, 0, i.a)
	c.mark(suppress)
	c.emit(opPopTop, 0, i.a)
	c.h = h
	c.emit(opPopExcept, 0, i.a)
	c.emit(opPopTop, 0, i.a)
	c.emit(opJump, end, nil)
	c.cleanup(clean, h)
	c.mark(end)
}

func (c *compiler) importFrom(n *Node) {
	var names []Value
	for _, a := range n.o {
		names = append(names, a.s)
	}
	if n.s == "__future__" {
		for _, a := range n.o {
			if !slices.Contains([]string{"nested_scopes", "generators", "division", "absolute_import", "with_statement", "print_function", "unicode_literals", "barry_as_FLUFL", "generator_stop", "annotations"}, a.s) {
				if a.s == "braces" {
					c.s.fail(n, "not a chance")
				}
				c.s.fail(n, "future feature %s is not defined", a.s)
			}
		}
	}
	c.load(int64(n.n), n)
	c.load(NewTuple(names...), n)
	c.emit(opImport, c.name(n.s), n)
	if n.o[0].s == "*" {
		c.emit(opImportStar, 0, n)
		return
	}
	for _, a := range n.o {
		c.emit(opImportFrom, c.name(a.s), n)
		if as, ok := a.v.(string); ok {
			c.store(as, n)
		} else {
			c.store(a.s, n)
		}
	}
	c.emit(opPopTop, 0, n)
}

func (c *compiler) assign(n *Node) {
	switch n.k {
	case kName:
		c.store(n.s, n)
	case kAttribute:
		c.expr(n.a)
		c.emit(opStoreAttr, c.name(c.c.src.mangle(c.s.class, n.s)), n)
	case kSubscript:
		c.expr(n.a)
		c.expr(n.b)
		c.emit(opStoreSubscr, 0, n)
	case kTuple, kList:
		star := -1
		for i, x := range n.l {
			if x.k == kStarred {
				if star >= 0 {
					c.s.fail(n, "multiple starred expressions in assignment")
				}
				star = i
			}
		}
		if star >= 0 {
			c.emit(opUnpackEx, star|(len(n.l)-star-1)<<8, n)
		} else {
			c.emit(opUnpack, len(n.l), n)
		}
		for _, x := range n.l {
			if x.k == kStarred {
				x = x.a
			}
			c.assign(x)
		}
	case kStarred:
		c.s.fail(n, "starred assignment target must be in a list or tuple")
	default:
		c.emit(opIncompatible, 0, n)
	}
}

func (c *compiler) delete(n *Node) {
	switch n.k {
	case kName:
		c.remove(n.s, n)
	case kAttribute:
		c.expr(n.a)
		c.emit(opDeleteAttr, c.name(c.c.src.mangle(c.s.class, n.s)), n)
	case kSubscript:
		c.expr(n.a)
		c.expr(n.b)
		c.emit(opDeleteSubscr, 0, n)
	case kTuple, kList:
		for _, x := range n.l {
			c.delete(x)
		}
	}
}

func (c *compiler) augAssign(n *Node) {
	o := opOf[n.s] + inplace
	switch x := n.a; x.k {
	case kName:
		c.get(x.s, x)
		c.expr(n.b)
		c.emit(opBinary, o, n)
		c.store(x.s, x)
	case kAttribute:
		c.expr(x.a)
		c.emit(opCopy, 1, x)
		name := c.name(c.c.src.mangle(c.s.class, x.s))
		c.emit(opLoadAttr, name<<1, x)
		c.expr(n.b)
		c.emit(opBinary, o, n)
		c.emit(opSwap, 2, x)
		c.emit(opStoreAttr, name, x)
	case kSubscript:
		c.expr(x.a)
		c.expr(x.b)
		c.emit(opCopy, 2, x)
		c.emit(opCopy, 2, x)
		c.emit(opSubscr, 0, x)
		c.expr(n.b)
		c.emit(opBinary, o, n)
		c.emit(opSwap, 3, x)
		c.emit(opSwap, 2, x)
		c.emit(opStoreSubscr, 0, x)
	}
}

// text is what an annotation is with "from __future__ import annotations".
func (c *compiler) text(n *Node) string {
	c.c.src.look(len(c.c.src.text))
	from, to := c.offset(n.at.line, n.at.c0), c.offset(n.at.eline, n.at.c1)
	c.c.src.cost(18 * max(0, to-from))
	return strings.Join(strings.Fields(c.c.src.text[from:max(from, to)]), " ")
}

func (c *compiler) offset(line, col int32) int {
	at := 0
	for i := int32(1); i < line; i++ {
		j := strings.IndexByte(c.c.src.text[at:], '\n')
		if j < 0 {
			break
		}
		at += j + 1
	}
	return min(at+int(col), len(c.c.src.text))
}

func (c *compiler) annotation(n *Node) {
	if c.future {
		c.load(c.text(n), n)
		return
	}
	if n.k == kStarred {
		c.expr(n.a)
		c.emit(opUnpack, 1, n)
		return
	}
	c.expr(n)
}

func (c *compiler) annAssign(n *Node) {
	if n.c != nil {
		c.expr(n.c)
		c.assign(n.a)
	}
	switch {
	case n.n == 1 && c.s.kind != 'f':
		c.annotation(n.b)
		c.emit(opLoadName, c.name("__annotations__"), n)
		c.load(c.c.src.mangle(c.s.class, n.a.s), n)
		c.emit(opStoreSubscr, 0, n)
	case n.n == 0:
		if n.c == nil && n.a.k == kAttribute {
			c.expr(n.a.a)
			c.emit(opPopTop, 0, n)
		}
	}
}

// jumpIf goes to a label if n is as true as when.
func (c *compiler) jumpIf(n *Node, to int, when bool) {
	switch n.k {
	case kUnaryOp:
		if n.s == "not" {
			c.jumpIf(n.a, to, !when)
			return
		}
	case kBoolOp:
		if (n.s == "or") == when {
			for _, x := range n.l {
				c.jumpIf(x, to, when)
			}
			return
		}
		end := c.label()
		for _, x := range n.l[:len(n.l)-1] {
			c.jumpIf(x, end, !when)
		}
		c.jumpIf(n.l[len(n.l)-1], to, when)
		c.mark(end)
		return
	case kConstant:
		if v, ok := n.v.(bool); ok {
			if v == when {
				c.emit(opJump, to, n)
			}
			return
		}
	case kCompare:
		if ops := n.x.([]string); len(ops) == 1 && n.l[0].k == kConstant && n.l[0].v == None && (ops[0] == "is" || ops[0] == "is not") {
			c.expr(n.a)
			if (ops[0] == "is") == when {
				c.emit(opJumpNone, to, n)
			} else {
				c.emit(opJumpNotNone, to, n)
			}
			return
		}
	}
	c.expr(n)
	if when {
		c.emit(opJumpTrue, to, n)
	} else {
		c.emit(opJumpFalse, to, n)
	}
}

func (c *compiler) starred(l []*Node) bool {
	return slices.ContainsFunc(l, func(n *Node) bool { return n.k == kStarred })
}

// sequence leaves a list, a tuple or a set.
func (c *compiler) sequence(n *Node, l []*Node, build op) {
	if !c.starred(l) {
		if build == opBuildTuple && len(l) > 0 {
			if v := constants(l); v != nil {
				c.load(v, n)
				return
			}
		}
		for i := 0; i < len(l); i += 4000 {
			for _, x := range l[i:min(i+4000, len(l))] {
				c.expr(x)
			}
			if len(l) <= 4000 {
				break
			}
			switch k := min(i+4000, len(l)) - i; {
			case i == 0:
				c.emit(map[bool]op{true: opBuildSet, false: opBuildList}[build == opBuildSet], k, n)
			case build == opBuildSet:
				c.emit(opBuildSet, k, n)
				c.emit(opSetUpdate, 1, n)
			default:
				c.emit(opBuildList, k, n)
				c.emit(opListExtend, 1, n)
			}
		}
		if len(l) <= 4000 {
			c.emit(build, len(l), n)
		} else if build == opBuildTuple {
			c.emit(opListToTuple, 0, n)
		}
		return
	}
	if build == opBuildSet {
		c.emit(opBuildSet, 0, n)
	} else {
		c.emit(opBuildList, 0, n)
	}
	for _, x := range l {
		switch {
		case x.k == kStarred && build == opBuildSet:
			c.expr(x.a)
			c.emit(opSetUpdate, 1, x)
		case x.k == kStarred:
			c.expr(x.a)
			c.emit(opListExtend, 1, x)
		case build == opBuildSet:
			c.expr(x)
			c.emit(opSetAdd, 1, x)
		default:
			c.expr(x)
			c.emit(opListAppend, 1, x)
		}
	}
	if build == opBuildTuple {
		c.emit(opListToTuple, 0, n)
	}
}

// constants is a tuple of the constants in l, or nil if there is something else.
func constants(l []*Node) Value {
	out := make([]Value, len(l))
	for i, x := range l {
		switch x.k {
		case kConstant:
			out[i] = x.v
		case kTuple:
			v := constants(x.l)
			if v == nil {
				return nil
			}
			out[i] = v
		default:
			return nil
		}
	}
	return &Tuple{l: out}
}

func (c *compiler) expr(n *Node) {
	switch n.k {
	case kConstant:
		c.load(n.v, n)
	case kName:
		c.get(n.s, n)
	case kAttribute:
		c.expr(n.a)
		c.emit(opLoadAttr, c.name(c.c.src.mangle(c.s.class, n.s))<<1, n)
	case kSubscript:
		c.doubtItem(n)
		c.expr(n.a)
		c.expr(n.b)
		c.emit(opSubscr, 0, n)
	case kSlice:
		for _, x := range []*Node{n.a, n.b} {
			if x != nil {
				c.expr(x)
			} else {
				c.none(n)
			}
		}
		k := 2
		if n.c != nil {
			c.expr(n.c)
			k = 3
		}
		c.emit(opBuildSlice, k, n)
	case kCall:
		c.doubtCall(n)
		c.call(n)
	case kBinOp:
		c.expr(n.a)
		c.expr(n.b)
		c.emit(opBinary, opOf[n.s], n)
	case kUnaryOp:
		if n.s == "-" && n.a.k == kConstant {
			switch v := n.a.v.(type) {
			case int64:
				c.load(-v, n)
				return
			case float64:
				c.load(-v, n)
				return
			}
		}
		c.expr(n.a)
		c.emit(map[string]op{"-": opNeg, "+": opPos, "~": opInvert, "not": opNot}[n.s], 0, n)
	case kBoolOp:
		end := c.label()
		for i, x := range n.l {
			c.expr(x)
			if i < len(n.l)-1 {
				if n.s == "or" {
					c.emit(opTrueOrPop, end, n)
				} else {
					c.emit(opFalseOrPop, end, n)
				}
			}
		}
		c.mark(end)
	case kCompare:
		c.compare(n)
	case kIfExp:
		or, end := c.label(), c.label()
		c.jumpIf(n.a, or, false)
		c.expr(n.b)
		c.emit(opJump, end, n)
		c.mark(or)
		c.expr(n.c)
		c.mark(end)
	case kNamedExpr:
		c.expr(n.b)
		c.emit(opCopy, 1, n)
		c.store(n.a.s, n.a)
	case kTuple:
		c.sequence(n, n.l, opBuildTuple)
	case kList:
		c.sequence(n, n.l, opBuildList)
	case kSet:
		c.sequence(n, n.l, opBuildSet)
	case kDict:
		c.dict(n)
	case kLambda:
		c.lambda(n)
	case kListComp, kSetComp, kDictComp, kGeneratorExp:
		c.comprehension(n)
	case kJoinedStr:
		for _, x := range n.l {
			c.expr(x)
		}
		if len(n.l) != 1 {
			c.emit(opBuildString, len(n.l), n)
		}
	case kFormattedValue:
		c.expr(n.a)
		arg := map[int]int{'s': 1, 'r': 2, 'a': 3}[n.n]
		if n.b != nil {
			c.expr(n.b)
			arg |= 4
		}
		c.emit(opFormat, arg, n)
	case kAwait:
		c.needAsync(n, "await")
		c.expr(n.a)
		c.await(n)
	case kYield:
		if c.s.kind != 'f' {
			c.s.fail(n, "'yield' outside function")
		}
		if n.a != nil {
			c.expr(n.a)
		} else {
			c.none(n)
		}
		c.emit(opYield, 0, n)
	case kYieldFrom:
		if c.c.flags&flagAsyncGen != 0 || c.c.flags&flagCoroutine != 0 {
			c.s.fail(n, "'yield from' inside async function")
		}
		c.expr(n.a)
		c.emit(opYieldFromIter, 0, n)
		c.none(n)
		c.emit(opYieldFrom, 0, n)
	case kStarred:
		c.s.fail(n, "can't use starred expression here")
	default:
		c.emit(opIncompatible, 0, n)
	}
}

// literalType is the type of a display or a constant, or "".
func literalType(n *Node) string {
	switch n.k {
	case kConstant:
		switch n.v.(type) {
		case noneT:
			return "NoneType"
		case ellipsis:
			return "ellipsis"
		case bool:
			return "bool"
		case int64, *big.Int:
			return "int"
		case float64:
			return "float"
		case complex128:
			return "complex"
		case Bytes:
			return "bytes"
		}
		return "str"
	case kJoinedStr:
		return "str"
	case kTuple:
		return "tuple"
	case kList, kListComp:
		return "list"
	case kDict, kDictComp:
		return "dict"
	case kSet, kSetComp:
		return "set"
	case kLambda:
		return "function"
	case kGeneratorExp:
		return "generator"
	}
	return ""
}

func (c *compiler) doubtCall(n *Node) {
	if k := literalType(n.a); k != "" && n.a.k != kLambda && n.a.k != kGeneratorExp {
		c.c.src.warns.add(int(n.at.line), "'%s' object is not callable; perhaps you missed a comma?", k)
	}
}

func (c *compiler) doubtItem(n *Node) {
	k := literalType(n.a)
	switch k {
	case "":
	case "str", "bytes", "tuple", "list":
		if i := literalType(n.b); i != "" && i != "int" && i != "bool" {
			c.c.src.warns.add(int(n.at.line), "%s indices must be integers or slices, not %s; perhaps you missed a comma?", k, i)
		}
	case "dict":
	default:
		c.c.src.warns.add(int(n.at.line), "'%s' object is not subscriptable; perhaps you missed a comma?", k)
	}
}

func (c *compiler) doubtIs(n *Node, ops []string) {
	left := n.a
	doubt := func(x *Node) string {
		if k := literalType(x); x.k == kConstant && k != "NoneType" && k != "bool" && k != "ellipsis" || x.k == kTuple && k != "" && len(x.l) == 0 {
			return k
		}
		return ""
	}
	for i, o := range ops {
		k := doubt(left)
		if left = n.l[i]; k == "" {
			k = doubt(left)
		}
		if k != "" && o == "is" {
			c.c.src.warns.add(int(n.at.line), "\"is\" with '%s' literal. Did you mean \"==\"?", k)
		} else if k != "" && o == "is not" {
			c.c.src.warns.add(int(n.at.line), "\"is not\" with '%s' literal. Did you mean \"!=\"?", k)
		}
	}
}

func (c *compiler) compare(n *Node) {
	ops := n.x.([]string)
	c.doubtIs(n, ops)
	c.expr(n.a)
	one := func(o string, at *Node) {
		switch o {
		case "is", "is not":
			c.emit(opIs, map[bool]int{true: 1}[o == "is not"], at)
		case "in", "not in":
			c.emit(opContains, map[bool]int{true: 1}[o == "not in"], at)
		default:
			c.emit(opCompare, slices.Index(cmpSigns[:], o), at)
		}
	}
	if len(ops) == 1 {
		c.expr(n.l[0])
		one(ops[0], n)
		return
	}
	drop, end := c.label(), c.label()
	for i, o := range ops {
		c.expr(n.l[i])
		if i == len(ops)-1 {
			one(o, n)
			break
		}
		c.emit(opSwap, 2, n)
		c.emit(opCopy, 2, n)
		one(o, n)
		c.emit(opFalseOrPop, drop, n)
	}
	c.emit(opJump, end, n)
	c.mark(drop)
	c.emit(opSwap, 2, n)
	c.emit(opPopTop, 0, n)
	c.mark(end)
}

func (c *compiler) dict(n *Node) {
	c.emit(opBuildMap, 0, n)
	k := 0
	flush := func() {
		if k > 0 {
			c.emit(opBuildMap, k, n)
			c.emit(opDictUpdate, 1, n)
			k = 0
		}
	}
	if len(n.l) <= 500 && !slices.Contains(n.l, nil) {
		c.c.ins = c.c.ins[:len(c.c.ins)-1]
		for i, x := range n.l {
			c.expr(x)
			c.expr(n.m[i])
		}
		c.emit(opBuildMap, len(n.l), n)
		return
	}
	for i, x := range n.l {
		if x == nil {
			flush()
			c.expr(n.m[i])
			c.emit(opDictUpdate, 1, n.m[i])
			continue
		}
		c.expr(x)
		c.expr(n.m[i])
		if k++; k == 500 {
			flush()
		}
	}
	flush()
}

func (c *compiler) call(n *Node) {
	f := n.a
	if f.k == kAttribute && !c.starred(n.l) && !slices.ContainsFunc(n.m, func(k *Node) bool { return k.s == "" }) {
		c.expr(f.a)
		c.emit(opLoadAttr, c.name(c.c.src.mangle(c.s.class, f.s))<<1|1, f)
	} else if f.k == kName && c.isGlobal(f.s) {
		c.emit(opLoadGlobal, c.name(c.c.src.mangle(c.s.class, f.s))<<1|1, f)
	} else {
		c.emit(opPushNull, 0, f)
		c.expr(f)
	}
	c.arguments(n.l, n.m, 0, n)
}

func (c *compiler) isGlobal(name string) bool {
	w, _ := c.where(c.c.src.mangle(c.s.class, name))
	return w == 'g'
}

// arguments passes them, after so many that are on the stack already.
func (c *compiler) arguments(l, kws []*Node, had int, at *Node) {
	if !c.starred(l) && !slices.ContainsFunc(kws, func(k *Node) bool { return k.s == "" }) && len(l)+len(kws) < 4000 {
		for _, x := range l {
			c.expr(x)
		}
		if len(kws) > 0 {
			var names []string
			for _, k := range kws {
				c.expr(k.a)
				names = append(names, c.c.src.mangle(c.s.class, k.s))
			}
			c.c.kws = append(c.c.kws, names)
			c.emit(opKwNames, len(c.c.kws)-1, at)
		}
		c.emit(opCall, had+len(l)+len(kws), at)
		return
	}
	c.emit(opBuildList, had, at)
	for _, x := range l {
		if x.k == kStarred {
			c.expr(x.a)
			c.emit(opListExtend, 1|1<<8, x)
		} else {
			c.expr(x)
			c.emit(opListAppend, 1, x)
		}
	}
	c.emit(opListToTuple, 0, at)
	if len(kws) > 0 {
		c.emit(opBuildMap, 0, at)
		for _, k := range kws {
			if k.s == "" {
				c.expr(k.a)
				c.emit(opDictMerge, 1, at)
				continue
			}
			c.load(c.c.src.mangle(c.s.class, k.s), k)
			c.expr(k.a)
			c.emit(opBuildMap, 1, k)
			c.emit(opDictMerge, 1, at)
		}
		c.emit(opCallEx, 1, at)
		return
	}
	c.emit(opCallEx, 0, at)
}

func (c *compiler) qual(name string) string {
	switch c.s.kind {
	case 'm':
		return name
	case 'c':
		return c.c.qual + "." + name
	}
	if c.s.up != nil && c.s.up.kids[c.s.node] == c.s && c.s.node.k == kNone { // type parameters
		return strings.TrimSuffix(c.c.qual, c.c.name) + name
	}
	return c.c.qual + ".<locals>." + name
}

// inner makes the compiler of a scope inside this one.
func (c *compiler) inner(s *scope, name string, n *Node) *compiler {
	k := newCompiler(s, c.c.src, name)
	c.c.src.cost(600 + len(c.c.qual) + len(name))
	k.c.qual = c.qual(name)
	if c.s.globals[c.c.src.mangle(c.s.class, name)] {
		k.c.qual = name
	}
	k.c.first = int(n.at.line)
	k.future = c.future
	return k
}

// layout gives the variables of a function their places.
func (c *compiler) layout() {
	add := func(s string) {
		if _, ok := c.varAt[s]; !ok {
			c.c.src.cost(80)
			c.varAt[s] = int32(len(c.c.vars))
			c.c.vars = append(c.c.vars, s)
		}
	}
	for _, p := range c.s.params {
		add(c.c.src.mangle(c.s.class, p))
	}
	for _, s := range c.s.order {
		if !c.s.globals[s] && !c.s.outer[s] && !c.s.cells[s] {
			add(s)
		}
	}
	c.c.nlocals = len(c.c.vars)
	for _, s := range c.c.src.sorted(c.s.cells) {
		if c.s.cells[s] {
			add(s)
		}
	}
	c.c.nfree = len(c.s.free)
	c.c.src.cost(80 * len(c.s.free))
	for _, s := range c.s.free {
		c.varAt[s] = int32(len(c.c.vars))
		c.c.vars = append(c.c.vars, s)
	}
}

func (c *compiler) cells() {
	for _, s := range c.c.src.sorted(c.s.cells) {
		i := int(c.varAt[s])
		if i < c.c.params {
			c.c.cellParams = true
		}
		c.emit(opMakeCell, i, nil)
	}
}

func (c *compiler) shape(a *arguments) {
	k := c.c
	k.argc, k.posOnly, k.kwonly = len(a.pos), a.only, len(a.kwonly)
	k.params = k.argc + k.kwonly
	if a.star != nil {
		k.flags |= flagStar
		k.params++
	}
	if a.kw != nil {
		k.flags |= flagKw
		k.params++
	}
}

// make pushes the function of k, after what its defaults left on the stack.
func (c *compiler) make(k *compiler, flags int, n *Node) {
	if len(k.s.free) > 0 {
		for _, s := range k.s.free {
			c.emit(opLoadClosure, int(c.varAt[s]), n)
		}
		c.emit(opBuildTuple, len(k.s.free), n)
		flags |= 8
	}
	c.load(k.c, n)
	c.emit(opMakeFunction, flags, n)
}

func (c *compiler) defaults(a *arguments, n *Node) (flags int) {
	var defs []*Node
	for _, p := range a.pos {
		if p.b != nil {
			defs = append(defs, p.b)
		}
	}
	if defs != nil {
		c.sequence(n, defs, opBuildTuple)
		flags |= 1
	}
	k := 0
	for _, p := range a.kwonly {
		if p.b != nil {
			c.load(c.c.src.mangle(c.s.class, p.s), n)
			c.expr(p.b)
			k++
		}
	}
	if k > 0 {
		c.emit(opBuildMap, k, n)
		flags |= 2
	}
	return flags
}

func (c *compiler) function(n *Node) {
	a := n.x.(*arguments)
	flags := c.defaults(a, n)
	k := 0
	for _, p := range slices.Concat(a.pos, []*Node{a.star}, a.kwonly, []*Node{a.kw}) {
		if p != nil && p.a != nil {
			c.load(c.c.src.mangle(c.s.class, p.s), p)
			c.annotation(p.a)
			k++
		}
	}
	if n.a != nil {
		c.load("return", n.a)
		c.annotation(n.a)
		k++
	}
	if k > 0 {
		c.emit(opBuildMap, k, n)
		flags |= 4
	}
	s := c.s.kids[n]
	f := c.inner(s, n.s, n)
	if len(n.m) > 0 {
		f.c.first = int(n.m[0].at.line)
	}
	f.shape(a)
	if n.lazy != nil {
		if c.s.kind == 'c' {
			s.free = []string{"__class__"}
			c.s.cells["__class__"] = true
		}
		f.c.nfree = len(s.free)
		f.c.once = new(sync.Once)
		f.c.late = func() {
			body := n.lazy.read(c.c.src)
			n.l = body
			s.async = n.n == 1
			s.block(body)
			s.resolve()
			f.functionBody(n)
		}
	} else {
		f.functionBody(n)
	}
	c.make(f, flags, n)
}

// read parses the body that was left for later.
func (z *lazyBody) read(s *source) []*Node {
	l := newLexer(s)
	l.i, l.line, l.start, l.indent, l.narrow = z.off, z.line, z.start, z.indent, z.narrow
	p := &parser{l: l, file: s, inner: 1}
	p.toks = []tok{{k: tNewline, line: z.line}}
	p.i = 1
	if p.t().k != tIndent {
		p.fail()
	}
	p.next()
	var out []*Node
	for p.t().k != tDedent && p.t().k != tEnd {
		p.trim()
		out = p.stmt(out)
	}
	return out
}

func (c *compiler) functionBody(n *Node) {
	c.kindOf(n.n == 1)
	c.layout()
	c.c.doc = None
	l := n.l
	if d, ok := docOf(l); ok {
		c.c.doc = d
		l = l[1:]
	}
	c.cells()
	c.body(l)
	c.none(nil)
	c.emit(opReturn, 0, nil)
	c.finish()
}

func (c *compiler) kindOf(async bool) {
	switch {
	case async && c.s.yields:
		c.c.flags |= flagAsyncGen
	case async:
		c.c.flags |= flagCoroutine
	case c.s.yields:
		c.c.flags |= flagGenerator
	}
}

func (c *compiler) lambda(n *Node) {
	a := n.x.(*arguments)
	flags := c.defaults(a, n)
	f := c.inner(c.s.kids[n], "<lambda>", n)
	f.shape(a)
	f.kindOf(false)
	f.layout()
	f.c.doc = None
	f.cells()
	f.expr(n.a)
	f.emit(opReturn, 0, n.a)
	f.finish()
	c.make(f, flags, n)
}

func (c *compiler) comprehension(n *Node) {
	s := c.s.kids[n]
	name := map[kind]string{kListComp: "<listcomp>", kSetComp: "<setcomp>", kDictComp: "<dictcomp>", kGeneratorExp: "<genexpr>"}[n.k]
	s.params = []string{".0"}
	s.bound[".0"] = true
	f := c.inner(s, name, n)
	f.c.params, f.c.argc, f.c.posOnly = 1, 1, 1
	gen := n.k == kGeneratorExp
	switch {
	case gen && s.async:
		f.c.flags |= flagAsyncGen
	case gen:
		f.c.flags |= flagGenerator
	case s.async:
		f.c.flags |= flagCoroutine
	}
	f.c.hidden = !gen
	f.layout()
	f.cells()
	f.c.doc = None
	if !gen {
		f.emit(map[kind]op{kListComp: opBuildList, kSetComp: opBuildSet, kDictComp: opBuildMap}[n.k], 0, n)
		f.depth = 1
	}
	f.clause(n, 0)
	if gen {
		f.none(nil)
	}
	f.emit(opReturn, 0, n)
	f.finish()
	c.make(f, 0, n)
	c.expr(n.o[0].b)
	if n.o[0].n == 1 {
		c.emit(opGetAiter, 0, n.o[0].b)
	} else {
		c.emit(opGetIter, 0, n.o[0].b)
	}
	c.emit(opCall, 0, n)
	if s.async && !gen {
		if c.s.kind == 'm' || c.c.flags&(flagCoroutine|flagAsyncGen) == 0 {
			c.s.fail(n, "asynchronous comprehension outside of an asynchronous function")
		}
		c.await(n)
	}
}

func (c *compiler) clause(n *Node, i int) {
	g := n.o[i]
	if i == 0 {
		c.emit(opLoadFast, 0, g.b)
	} else {
		c.expr(g.b)
		if g.n == 1 {
			c.emit(opGetAiter, 0, g.b)
		} else {
			c.emit(opGetIter, 0, g.b)
		}
	}
	top, end := c.label(), c.label()
	except := c.label()
	c.mark(top)
	if g.n == 1 {
		h := c.handler(except, c.depth+1)
		c.emit(opGetAnext, 0, g.b)
		c.none(g.b)
		c.emit(opYieldFrom, 1, g.b)
		c.h = h
	} else {
		c.emit(opForIter, end, g.b)
	}
	c.depth++
	c.assign(g.a)
	for _, x := range g.l {
		c.jumpIf(x, top, false)
	}
	if i+1 < len(n.o) {
		c.clause(n, i+1)
	} else {
		c.expr(n.a)
		at := len(n.o) + 1
		switch n.k {
		case kGeneratorExp:
			c.emit(opYield, 0, n)
			c.emit(opPopTop, 0, n)
		case kListComp:
			c.emit(opListAppend, at, n)
		case kSetComp:
			c.emit(opSetAdd, at, n)
		default:
			c.expr(n.b)
			c.emit(opMapAdd, at, n)
		}
	}
	c.depth--
	c.emit(opJump, top, n)
	if g.n == 1 {
		c.mark(except)
		c.emit(opEndAsyncFor, end, g.b)
	}
	c.mark(end)
}

func (c *compiler) class(n *Node) {
	p := n.x.(*classParts)
	s := c.s.kids[n]
	bases := p.bases
	if n.o != nil {
		for _, t := range n.o {
			c.get(t.s, t)
		}
		c.emit(opBuildTuple, len(n.o), n)
		c.emit(opTypeVar, 'G', n)
		c.store(".value", n)
		bases = append(slices.Clone(bases), &Node{k: kName, s: ".value", at: n.at})
	}
	c.emit(opPushNull, 0, n)
	c.emit(opBuildClass, 0, n)
	k := c.inner(s, n.s, n)
	if len(n.m) > 0 {
		k.c.first = int(n.m[0].at.line)
	}
	k.c.class = true
	for _, x := range n.l {
		if hasLazy(x) {
			s.cells["__class__"] = true
		}
	}
	k.layout()
	k.cells()
	k.emit(opLoadName, k.name("__name__"), n)
	k.emit(opStoreName, k.name("__module__"), n)
	k.load(k.c.qual, n)
	k.emit(opStoreName, k.name("__qualname__"), n)
	if n.o != nil {
		var l []*Node
		for _, t := range n.o {
			l = append(l, &Node{k: kName, s: t.s, at: t.at})
		}
		for _, t := range l {
			k.get(t.s, t)
		}
		k.emit(opBuildTuple, len(l), n)
		k.emit(opStoreName, k.name("__type_params__"), n)
	}
	k.docstring(n.l)
	if hasAnnotations(n.l) {
		k.emit(opAnnotations, 0, n)
	}
	k.body(n.l)
	if s.cells["__class__"] {
		k.emit(opLoadClosure, int(k.varAt["__class__"]), nil)
		k.emit(opStoreName, k.name("__classcell__"), nil)
	}
	k.none(nil)
	k.emit(opReturn, 0, nil)
	k.finish()
	c.make(k, 0, n)
	c.load(n.s, n)
	c.arguments(bases, p.keywords, 2, n)
}

func hasLazy(n *Node) bool {
	if n == nil {
		return false
	}
	if n.k == kFunctionDef {
		return n.lazy != nil
	}
	if n.k == kIf || n.k == kTry || n.k == kWith || n.k == kFor || n.k == kWhile {
		if slices.ContainsFunc(n.l, hasLazy) || slices.ContainsFunc(n.m, hasLazy) {
			return true
		}
		for _, h := range n.o {
			if slices.ContainsFunc(h.l, hasLazy) {
				return true
			}
		}
	}
	return false
}

// generic runs f in the scope of n's type parameters, if it has any.
func (c *compiler) generic(n *Node, f func(*compiler)) {
	if n.o == nil {
		f(c)
		return
	}
	s := c.s.kids[n.c]
	k := c.inner(s, n.s, n)
	k.c.hidden = true
	k.layout()
	k.cells()
	for _, t := range n.o {
		k.load(t.s, t)
		kind := map[kind]int{kTypeVar: 'T', kParamSpec: 'P', kTypeVarTuple: 'S'}[t.k]
		if t.a != nil {
			k.expr(t.a)
			kind |= 1 << 8
		}
		k.emit(opTypeVar, kind, t)
		k.store(t.s, t)
	}
	f(k)
	if n.k == kFunctionDef {
		for _, t := range n.o {
			k.get(t.s, t)
		}
		k.emit(opBuildTuple, len(n.o), n)
		k.emit(opTypeVar, 'F', n)
	}
	k.emit(opReturn, 0, n)
	k.finish()
	c.emit(opPushNull, 0, n)
	c.make(k, 0, n)
	c.emit(opCall, 0, n)
}

func (c *compiler) typeAlias(n *Node) {
	s := c.s.kids[n.c]
	k := c.inner(s, n.a.s, n)
	k.c.hidden = true
	k.layout()
	k.cells()
	k.load(n.a.s, n)
	for _, t := range n.o {
		k.load(t.s, t)
		kind := map[kind]int{kTypeVar: 'T', kParamSpec: 'P', kTypeVarTuple: 'S'}[t.k]
		k.emit(opTypeVar, kind, t)
		k.emit(opCopy, 1, t)
		k.store(t.s, t)
	}
	k.emit(opBuildTuple, len(n.o), n)
	f := k.inner(s.kids[n.b], n.a.s, n)
	f.layout()
	f.cells()
	f.expr(n.b)
	f.emit(opReturn, 0, n)
	f.finish()
	k.make(f, 0, n)
	k.emit(opTypeVar, 'A', n)
	k.emit(opReturn, 0, n)
	k.finish()
	c.emit(opPushNull, 0, n)
	c.make(k, 0, n)
	c.emit(opCall, 0, n)
	c.store(n.a.s, n)
}
