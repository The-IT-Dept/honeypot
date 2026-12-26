package js

import (
	"cmp"
	"maps"
	"slices"
	"strconv"
	"strings"
)

// The instructions. What each does to the stack is said where it runs.
const (
	oConst = iota
	oUndef
	oPop
	oDup
	oDup2
	oSwap
	oRot3 // a b c: c a b
	oRot4
	oGet // slot a of the scope b further out
	oGetSure
	oSet
	oInit
	oGlobal
	oGlobalType
	oSetGlobal
	oVarGlobal
	oConstant // fails, for a constant was assigned to
	oThis
	oTarget
	oMeta
	oArgs
	oDot
	oDotKeep
	oDotCall
	oSetDot
	oIndex
	oIndexKeep
	oIndexCall
	oSetIndex
	oDelDot
	oDelIndex
	oPrivate
	oPrivateKeep
	oPrivateCall
	oSetPrivate
	oPrivateIn
	oSuper
	oSetSuper
	oSuperIndex
	oCall
	oCallList
	oNew
	oNewList
	oSuperCall
	oSuperList
	oArray
	oPush
	oHole
	oSpread
	oObject
	oProp
	oPropIndex
	oAccess
	oCopy
	oSure
	oRest
	oFunc
	oHome
	oNameIt
	oClass
	oMember
	oFields
	oStatic
	oField
	oKey
	oJump
	oIfNot
	oIf
	oAnd
	oOr
	oNullish
	oChain
	oDefault
	oIter
	oNext
	oNextWait
	oUnpack
	oTake
	oTakeRest
	oClose
	oCloseUnder
	oCloseDone
	oTry
	oEndTry
	oThrow
	oReturn
	oYield
	oYieldAll
	oAwait
	oAwaitIf
	oScope
	oPopScope
	oFreshScope
	oTypeof
	oNot
	oMinus
	oPlus
	oFlip
	oInc
	oDec
	oNumeric
	oText
	oTemplate
	oRegex
	oImport
	oImportAll // the module a, for its names
	oImportName
	oExport
	oExportAll
	oBinary // and the operators from here on
)

var binaries = []string{"+", "-", "*", "/", "%", "**", "|", "&", "^", "<<", ">>", ">>>", "==", "!=", "===", "!==", "<", ">", "<=", ">=", "in", "instanceof"}

type ins struct {
	op   uint16
	a, b int32
	at   int32
}

// code is a function's.
type code struct {
	name                                           string
	src                                            *source
	at, to                                         int
	ins                                            []ins
	k                                              []any
	codes                                          []*code
	params, length, slots                          int
	unset                                          []int32 // the slots that are before their let at first
	args, self                                     int     // slots of the arguments object and of the function itself, or -1
	strict, arrow, method, async, gen, class, rest bool
	derived, field, module, top                    bool
}

// room is a scope as it is when the program runs.
type room struct {
	n     int
	up    *room
	unset []int32
}

type variable struct {
	slot int
	kind byte // v for var, p for a parameter, f for a function, l for let, c for const, i for an import
	in   *room
}

type names struct {
	m    map[string]*variable
	up   *names
	room *room
}

// ctl is something that a jump out of it has to undo.
type ctl struct {
	kind   byte // l for a loop, b for a block with a label or a switch, i for an iterator, s for a scope, t for a try, f for a finally
	labels []string
	breaks []int
	conts  []int
	fin    *node
	names  *names
	room   *room
}

type compiler struct {
	in     *Interp
	src    *source
	fn     *fnode
	c      *code
	up     *compiler
	sc     *names
	room   *room
	ctl    []*ctl
	chain  *[]int
	result int // the slot of what the program is worth, or -1
	loops  int // around, with functions in them
	at     int
	shows  int // how deep show is
	// given is what the value came from that assignTo is to put somewhere, inside what is around a pattern in it, and
	// equals where the = was if there was one that did not declare anything.
	given, inside *node
	equals        int
	label         []string
	global        bool
}

// compile makes the code of a program or of a module. The variables of a program that others may ask for by name, as that of
// eval, are those of the global object.
func (in *Interp) compile(f *fnode, src *source, global bool) *code {
	c := &compiler{in: in, src: src, result: -1, global: global}
	return c.function(f, "", !f.module && f.params == nil)
}

func (c *compiler) emit(op, a, b int) int {
	c.in.charge(24)
	c.c.ins = append(c.c.ins, ins{uint16(op), int32(a), int32(b), int32(c.at)}) //nolint:gosec // bounded by the size of a source
	return len(c.c.ins) - 1
}

func (c *compiler) here(jumps ...int) {
	for _, j := range jumps {
		c.c.ins[j].a = int32(len(c.c.ins)) //nolint:gosec // as above
	}
}

func (c *compiler) konst(v any) int {
	if s, ok := v.(string); ok && len(c.c.k) < 200 {
		for i, x := range c.c.k {
			if y, ok := x.(string); ok && x == v && y == s {
				return i
			}
		}
	}
	c.in.charge(24)
	c.c.k = append(c.c.k, v)
	return len(c.c.k) - 1
}

func (c *compiler) fail(msg string, n *node) syntax {
	return syntax{msg: msg, at: n.at, to: max(n.to, n.at+1)}
}

func (c *compiler) declare(name string, kind byte, n *node) *variable {
	if c.global && c.sc.up == nil && (kind == 'v' || kind == 'f') {
		c.emit(oVarGlobal, c.konst(name), 0)
		return nil
	}
	if v := c.sc.m[name]; v != nil {
		if (kind == 'v' || kind == 'f') && (v.kind == 'v' || v.kind == 'p' || v.kind == 'f') {
			if kind == 'f' && v.kind == 'v' {
				v.kind = 'f'
			}
			return v
		}
		if kind == 'p' {
			return v
		}
		x := *n
		x.to = x.at + 1
		panic(c.fail("Identifier '"+name+"' has already been declared", &x))
	}
	v := &variable{slot: c.room.n, kind: kind, in: c.room}
	c.room.n++
	c.in.charge(80)
	if c.sc.m == nil {
		c.sc.m = map[string]*variable{}
	}
	c.sc.m[name] = v
	if kind == 'l' || kind == 'c' {
		c.room.unset = append(c.room.unset, int32(v.slot)) //nolint:gosec // few
	}
	return v
}

func (c *compiler) temp() *variable {
	v := &variable{slot: c.room.n, kind: 'v', in: c.room}
	c.room.n++
	return v
}

func (c *compiler) find(name string) *variable {
	for q := c; q != nil; q = q.up {
		for s := q.sc; s != nil; s = s.up {
			if v := s.m[name]; v != nil {
				return v
			}
		}
	}
	return nil
}

func (c *compiler) out(v *variable) (n int) {
	for r := c.room; r != v.in && r != nil; r = r.up {
		n++
	}
	return n
}

func (c *compiler) function(f *fnode, name string, script bool) *code {
	defer func(n int) { c.in.fixed += 16 * int64(n) }(f.to - f.at)
	c.in.charge(400)
	q := &compiler{in: c.in, src: c.src, fn: f, up: c, result: -1, at: f.at}
	if c.fn == nil {
		q.up = nil
	}
	q.room = &room{up: c.room}
	q.sc = &names{room: q.room}
	if f.name != "" {
		name = f.name
	}
	q.global = c.fn == nil && c.global
	q.c = &code{name: name, src: c.src, at: f.at, to: f.to, args: -1, self: -1, strict: f.strict, arrow: f.arrow, method: f.method, async: f.async, gen: f.gen, class: f.class, derived: f.derived, field: f.field, module: f.module, top: c.fn == nil, params: len(f.params)}
	open := true
	for _, p := range f.params {
		if p.op == nSpread || p.op == nDefault {
			open = false
		}
		if open {
			q.c.length++
		}
	}
	for _, p := range f.params { // the arguments are put into the first slots
		if p.op == nIdent {
			delete(q.sc.m, p.s) // the last of the same name counts
			q.declare(p.s, 'p', p)
		} else {
			q.temp()
		}
		q.c.rest = q.c.rest || p.op == nSpread
	}
	for i, p := range f.params {
		if p.op != nIdent {
			q.bindings(p, 'p')
			q.emit(oGet, i, 0)
			q.assignTo(p, 'p')
		}
	}
	if f.args && !f.arrow && (!q.c.top || q.c.params > 0) {
		if q.sc.m["arguments"] == nil {
			q.c.args = q.declare("arguments", 'v', &node{}).slot
		}
	}
	if !f.short {
		q.hoist(f.body)
		q.lexical(f.body)
	}
	if f.name != "" && f.plain && q.sc.m[f.name] == nil {
		q.c.self = q.declare(f.name, 'v', &node{}).slot
	}
	if script {
		q.result = q.temp().slot
	}
	if f.short {
		q.expr(f.body[0])
		q.emit(oReturn, 0, 0)
	} else {
		q.imports(f.body)
		q.functions(f.body)
		for _, n := range f.body {
			q.statement(n)
		}
		for _, n := range f.body {
			if n.op == nExport && n.k == 0 && n.b == nil {
				for _, d := range n.l {
					q.at = d.at
					q.load(plain(d.v))
					q.emit(oExport, q.konst(d.s), 0)
				}
			}
		}
		if q.at = f.to; script {
			q.emit(oGet, q.result, 0)
		} else {
			q.emit(oUndef, 0, 0)
		}
		q.emit(oReturn, 0, 0)
	}
	q.c.slots, q.c.unset = q.room.n, q.room.unset
	q.c.ins = slices.Clip(q.c.ins)
	return q.c
}

// bindings declares the names in a pattern.
func (c *compiler) bindings(n *node, kind byte) {
	switch n.op {
	case nIdent:
		c.declare(n.s, kind, n)
	case nDefault, nSpread:
		c.bindings(n.a, kind)
	case nArrayPat:
		for _, e := range n.l {
			if e != nil {
				c.bindings(e, kind)
			}
		}
	case nObjectPat:
		for _, e := range n.l {
			c.bindings(e.b, kind)
		}
	}
}

// hoist declares the variables of var, wherever they are in a function.
func (c *compiler) hoist(l []*node) {
	for _, n := range l {
		if n == nil {
			continue
		}
		c.in.step(4)
		switch n.op {
		case nVar:
			if n.s == "var" {
				for _, d := range n.l {
					c.bindings(d.a, 'v')
				}
			}
		case nBlock:
			c.hoist(n.l)
			c.blockFunctions(n.l)
		case nIf, nWhile, nDo, nLabel, nTry:
			c.hoist([]*node{n.b, n.c, n.d})
			if n.op == nTry || n.op == nLabel {
				c.hoist([]*node{n.a})
			}
		case nFor:
			c.hoist([]*node{n.a, n.d})
		case nForIn, nForOf:
			c.hoist([]*node{n.a, n.c})
		case nSwitch:
			for _, k := range n.l {
				c.hoist(k.l)
				c.blockFunctions(k.l)
			}
		case nExport:
			if n.b != nil && n.k == 0 {
				c.hoist([]*node{n.b})
			}
		}
	}
}

// blockFunctions declares the functions in blocks outside of them too, as code that is not strict has it.
func (c *compiler) blockFunctions(l []*node) {
	for _, n := range l {
		if n.op == nFunc && !c.fn.strict && c.sc.m[n.fn.name] == nil {
			c.declare(n.fn.name, 'v', n)
		}
	}
}

// lexical declares what is only within a block.
func (c *compiler) lexical(l []*node) {
	for _, n := range l {
		x := n
		if n.op == nExport && n.b != nil && (n.k == 0 || n.b.static) {
			x = n.b
		}
		switch {
		case x.op == nVar && x.s != "var":
			for _, d := range x.l {
				c.bindings(d.a, x.s[0])
			}
		case x.op == nClass:
			c.declare(x.s, 'l', x)
		case x.op == nFunc && x.static:
			c.declare(x.fn.name, 'f', x)
		case x.op == nImportDecl:
			for _, d := range x.l {
				c.declare(d.a.s, 'i', d.a)
			}
		}
	}
}

// functions makes those that are declared in a block, before anything else in it.
func (c *compiler) functions(l []*node) {
	for _, n := range l {
		x := n
		if n.op == nExport && n.b != nil && n.b.op == nFunc && n.b.static {
			x = n.b
		}
		if x.op == nFunc && x.static {
			c.closure(x)
			v := c.sc.m[x.fn.name]
			if v == nil {
				v = c.find(x.fn.name)
			}
			if v == nil {
				c.emit(oSetGlobal, c.konst(x.fn.name), 0)
				c.emit(oPop, 0, 0)
				continue
			}
			c.emit(oInit, v.slot, c.out(v))
			if c.sc.up != nil && !c.fn.strict {
				if o := c.outside(x.fn.name); o != nil {
					c.emit(oGet, v.slot, c.out(v))
					c.emit(oInit, o.slot, c.out(o))
				}
			}
		}
	}
}

func (c *compiler) outside(name string) *variable {
	for s := c.sc.up; s != nil; s = s.up {
		if v := s.m[name]; v != nil {
			if v.kind == 'v' || v.kind == 'f' {
				return v
			}
			return nil
		}
	}
	return nil
}

// enter begins a block with names of its own. It gets a scope of its own when it is to run, if a function may hold on to
// what is in it while the block runs again.
func (c *compiler) enter(real bool) (leave func()) {
	sc, rm := c.sc, c.room
	c.sc = &names{up: sc, room: rm}
	at := -1
	if real {
		c.room = &room{up: rm}
		c.sc.room = c.room
		at = c.emit(oScope, 0, 0)
		c.ctl = append(c.ctl, &ctl{kind: 's'})
	}
	mine := c.room
	return func() {
		if real {
			c.emit(oPopScope, 0, 0)
			c.c.ins[at].a = int32(mine.n) //nolint:gosec // few
			c.c.ins[at].b = int32(c.konst(mine.unset))
			c.ctl = c.ctl[:len(c.ctl)-1]
		}
		c.sc, c.room = sc, rm
	}
}

func hasNames(l []*node) bool {
	for _, n := range l {
		if n.op == nVar && n.s != "var" || n.op == nClass || n.op == nFunc {
			return true
		}
	}
	return false
}

func (c *compiler) block(l []*node) {
	if !hasNames(l) {
		for _, n := range l {
			c.statement(n)
		}
		return
	}
	leave := c.enter(c.loops > 0)
	c.lexical(l)
	c.functions(l)
	for _, n := range l {
		c.statement(n)
	}
	leave()
}

func (c *compiler) statement(n *node) {
	c.in.step(8)
	label := c.label
	c.label = nil
	c.at = n.at
	switch n.op {
	case nEmpty, nFunc:
	case nExpr:
		if c.expr(n.a); c.result >= 0 {
			c.emit(oInit, c.result, c.out(&variable{in: c.outer()}))
		} else {
			c.emit(oPop, 0, 0)
		}
	case nVar:
		for _, d := range n.l {
			c.at = d.at
			if d.b == nil {
				if n.s == "var" {
					continue
				}
				c.emit(oUndef, 0, 0)
			} else {
				c.expr(d.b)
				c.given = d.b
			}
			c.assignTo(d.a, n.s[0])
		}
	case nClass:
		c.expr(n)
		c.assignTo(&node{op: nIdent, s: n.s, at: n.at}, 'l')
	case nBlock:
		if label != nil {
			c.labelled(label, func() { c.block(n.l) })
			return
		}
		c.block(n.l)
	case nIf:
		c.expr(n.a)
		no := c.emit(oIfNot, 0, 0)
		c.statement(n.b)
		if n.c == nil {
			c.here(no)
			return
		}
		end := c.emit(oJump, 0, 0)
		c.here(no)
		c.statement(n.c)
		c.here(end)
	case nLabel:
		c.label = append(label, n.s)
		if n.a.op != nFor && n.a.op != nForIn && n.a.op != nForOf && n.a.op != nWhile && n.a.op != nDo && n.a.op != nLabel {
			l := c.label
			c.label = nil
			c.labelled(l, func() { c.statement(n.a) })
			return
		}
		c.statement(n.a)
	case nFor, nWhile, nDo, nForIn, nForOf:
		if n.funcs {
			c.loops++
			defer func() { c.loops-- }()
		}
		c.loop(n, label)
	case nReturn:
		if n.a != nil {
			c.expr(n.a)
			if c.fn.async && c.fn.gen {
				c.emit(oAwait, 0, 0)
			}
		} else {
			c.emit(oUndef, 0, 0)
		}
		c.leave(0, true)
		c.at = n.at
		c.emit(oReturn, 0, 0)
	case nBreak, nContinue:
		for i := len(c.ctl) - 1; i >= 0; i-- {
			x := c.ctl[i]
			if n.s != "" && !slices.Contains(x.labels, n.s) || n.s == "" && (x.kind != 'l' && (x.kind != 'b' || n.op == nContinue || x.labels != nil)) || n.op == nContinue && x.kind != 'l' {
				continue
			}
			c.leave(i+1, false)
			j := c.emit(oJump, 0, 0)
			if n.op == nBreak {
				x.breaks = append(x.breaks, j)
			} else {
				x.conts = append(x.conts, j)
			}
			return
		}
		panic(c.fail("Illegal break statement", n))
	case nThrow:
		c.expr(n.a)
		c.at = n.at
		c.emit(oThrow, 0, 0)
	case nTry:
		c.try(n)
	case nSwitch:
		c.expr(n.a)
		v := c.temp()
		c.emit(oInit, v.slot, 0)
		var all []*node
		for _, k := range n.l {
			all = append(all, k.l...)
		}
		x := &ctl{kind: 'b', labels: label}
		c.ctl = append(c.ctl, x)
		leave := func() {}
		if hasNames(all) {
			leave = c.enter(c.loops > 0)
			c.lexical(all)
			c.functions(all)
		}
		var to []int
		def := -1
		for i, k := range n.l {
			if k.a == nil {
				def = i
				to = append(to, -1)
				continue
			}
			c.emit(oGet, v.slot, c.out(v))
			c.expr(k.a)
			c.at = k.at
			c.emit(oBinary+slices.Index(binaries, "==="), 0, 0)
			to = append(to, c.emit(oIf, 0, 0))
		}
		end := c.emit(oJump, 0, 0)
		for i, k := range n.l {
			if i == def {
				c.here(end)
				end = -1
			} else {
				c.here(to[i])
			}
			for _, s := range k.l {
				c.statement(s)
			}
		}
		if end >= 0 {
			c.here(end)
		}
		leave()
		c.ctl = c.ctl[:len(c.ctl)-1]
		c.here(x.breaks...)
	case nImportDecl:
	case nExport:
		c.export(n)
	default:
		panic(c.fail("Unexpected token", n))
	}
}

// outer is the room of the whole function.
func (c *compiler) outer() *room {
	r := c.room
	for q := c.room; q != nil && (c.up == nil || q != c.up.room); q = q.up {
		r = q
	}
	return r
}

func (c *compiler) labelled(l []string, f func()) {
	x := &ctl{kind: 'b', labels: l}
	c.ctl = append(c.ctl, x)
	f()
	c.ctl = c.ctl[:len(c.ctl)-1]
	c.here(x.breaks...)
}

// leave undoes what a jump gets out of, down to entry to of the list.
func (c *compiler) leave(to int, value bool) {
	all, sc, rm := c.ctl, c.sc, c.room
	for i := len(all) - 1; i >= to; i-- {
		switch x := all[i]; x.kind {
		case 'i':
			if value {
				c.emit(oCloseUnder, 0, 0)
			} else {
				c.emit(oClose, 0, 0)
			}
		case 's':
			c.emit(oPopScope, 0, 0)
			c.room = c.room.up
		case 't':
			c.emit(oEndTry, 0, 0)
		case 'f':
			c.emit(oEndTry, 0, 0)
			c.ctl, c.sc, c.room = all[:i:i], x.names, x.room
			c.statement(x.fin)
		}
	}
	c.ctl, c.sc, c.room = all, sc, rm
}

func (c *compiler) try(n *node) {
	var fin int
	if n.d != nil {
		fin = c.emit(oTry, 0, 1)
		c.ctl = append(c.ctl, &ctl{kind: 'f', fin: n.d, names: c.sc, room: c.room})
	}
	if n.c != nil {
		t := c.emit(oTry, 0, 0)
		c.ctl = append(c.ctl, &ctl{kind: 't'})
		c.statement(n.a)
		c.ctl = c.ctl[:len(c.ctl)-1]
		c.emit(oEndTry, 0, 0)
		end := c.emit(oJump, 0, 0)
		c.here(t)
		leave := func() {}
		if n.b != nil {
			leave = c.enter(c.loops > 0)
			c.bindings(n.b, 'l')
			c.assignTo(n.b, 'l')
		} else {
			c.emit(oPop, 0, 0)
		}
		c.statement(n.c)
		leave()
		c.here(end)
	} else {
		c.statement(n.a)
	}
	if n.d == nil {
		return
	}
	c.ctl = c.ctl[:len(c.ctl)-1]
	c.emit(oEndTry, 0, 0)
	c.statement(n.d)
	end := c.emit(oJump, 0, 0)
	c.here(fin) // with what was thrown on the stack
	c.statement(n.d)
	c.at = n.at
	c.emit(oThrow, 1, 0)
	c.here(end)
}

func (c *compiler) loop(n *node, label []string) {
	x := &ctl{kind: 'l', labels: label}
	body := func(b *node) {
		c.ctl = append(c.ctl, x)
		c.statement(b)
		c.ctl = c.ctl[:len(c.ctl)-1]
		c.here(x.conts...)
	}
	switch n.op {
	case nWhile:
		top := len(c.c.ins)
		c.expr(n.a)
		end := c.emit(oIfNot, 0, 0)
		body(n.b)
		c.emit(oJump, top, 0)
		c.here(end)
	case nDo:
		top := len(c.c.ins)
		body(n.b)
		c.expr(n.a)
		c.emit(oIf, top, 0)
	case nFor:
		leave := func() {}
		real := false
		if n.a != nil && n.a.op == nVar && n.a.s != "var" {
			real = n.funcs
			leave = c.enter(real)
			c.lexical([]*node{n.a})
		}
		if n.a != nil {
			if n.a.op == nVar {
				c.statement(n.a)
			} else {
				c.expr(n.a)
				c.emit(oPop, 0, 0)
			}
		}
		top := len(c.c.ins)
		end := -1
		if n.b != nil {
			c.expr(n.b)
			end = c.emit(oIfNot, 0, 0)
		}
		if body(n.d); real {
			c.emit(oFreshScope, 0, 0)
		}
		if n.c != nil {
			c.expr(n.c)
			c.emit(oPop, 0, 0)
		}
		c.emit(oJump, top, 0)
		if end >= 0 {
			c.here(end)
		}
		c.here(x.breaks...)
		x.breaks = nil
		leave()
	case nForIn, nForOf:
		c.expr(n.b)
		c.at = n.b.at
		kind := 0
		if n.op == nForIn {
			kind = 2
		} else if n.static {
			kind = 1
		}
		c.emit(oIter, c.konst(c.source(n.b)), kind)
		c.ctl = append(c.ctl, &ctl{kind: 'i'})
		top := len(c.c.ins)
		var end int
		if kind == 1 {
			c.emit(oNextWait, 0, 0)
			c.emit(oAwait, 0, 0)
			end = c.emit(oUnpack, 0, 0)
			c.emit(oAwaitIf, 0, 0)
		} else {
			end = c.emit(oNext, 0, 0)
		}
		leave := func() {}
		if n.a.op == nVar {
			if n.a.s != "var" {
				leave = c.enter(n.funcs)
				c.lexical([]*node{n.a})
			}
			c.given = &node{op: nEmpty}
			c.assignTo(n.a.l[0].a, n.a.s[0])
		} else {
			c.given = &node{op: nEmpty}
			c.assignTo(n.a, 0)
		}
		// break leaves the scope and the iterator itself
		inner := len(c.ctl)
		c.ctl = append(c.ctl, x)
		c.statement(n.c)
		c.ctl = c.ctl[:inner]
		c.here(x.conts...)
		leave()
		c.emit(oJump, top, 0)
		if len(x.breaks) > 0 {
			c.here(x.breaks...)
			if n.a.op == nVar && n.a.s != "var" && n.funcs {
				c.emit(oPopScope, 0, 0)
			}
			c.emit(oClose, 0, 0)
		}
		x.breaks = nil
		c.ctl = c.ctl[:len(c.ctl)-1]
		c.here(end) // it has taken the iterator away
	}
	c.here(x.breaks...)
}

// assignTo takes a value from the stack and puts it where n says. kind is 0 to assign, or how n is declared.
func (c *compiler) assignTo(n *node, kind byte) {
	given, equals, inside := c.given, c.equals, c.inside
	c.given, c.equals = nil, 0
	switch n.op {
	case nIdent:
		c.at = n.at
		c.store(n.s, kind)
		c.emit(oPop, 0, 0)
	case nDot:
		c.expr(n.a)
		c.emit(oSwap, 0, 0)
		c.at = n.at
		c.emit(oSetDot, c.konst(n.s), 0)
		c.emit(oPop, 0, 0)
	case nPrivate:
		c.expr(n.a)
		c.emit(oSwap, 0, 0)
		c.at = n.at
		c.emit(oSetPrivate, c.konst(n.s), 0)
		c.emit(oPop, 0, 0)
	case nIndex:
		c.expr(n.a)
		c.expr(n.b)
		c.emit(oRot3, 0, 0)
		c.emit(oRot3, 0, 0) // v o k: o k v
		c.at = n.at
		c.emit(oSetIndex, 0, 0)
		c.emit(oPop, 0, 0)
	case nDefault:
		j := c.emit(oDefault, 0, 0) // jumps with the value unless it is undefined, which it takes away
		c.expr(n.b)
		c.here(j)
		c.given, c.inside = n.b, nil
		c.assignTo(n.a, kind)
		c.inside = inside
	case nSpread:
		c.assignTo(n.a, kind)
	case nArrayPat:
		c.unpacked(n, given, inside, equals)
		if given == nil {
			given = inside
		}
		c.inside = &node{op: nArrayPat, a: given}
		defer func() { c.inside = inside }()
		for _, e := range n.l {
			switch {
			case e == nil:
				c.emit(oTake, 0, 0)
				c.emit(oPop, 0, 0)
			case e.op == nSpread:
				c.emit(oTakeRest, 0, 0)
				c.assignTo(e.a, kind)
			default:
				c.emit(oTake, 0, 0)
				c.assignTo(e, kind)
			}
		}
		c.emit(oCloseDone, 0, 0)
	case nObjectPat:
		c.sure(n, given, inside)
		if given == nil {
			given = inside
		}
		c.inside = &node{op: nObjectPat, a: given}
		defer func() { c.inside = inside }()
		rest := len(n.l) > 0 && n.l[len(n.l)-1].k == '.'
		var keys []*variable
		for _, e := range n.l {
			c.at = e.at
			if e.k == '.' {
				c.emit(oArray, 0, 0)
				for _, v := range keys {
					c.emit(oGet, v.slot, c.out(v))
					c.emit(oPush, 0, 0)
				}
				c.emit(oRest, 0, 0) // v l: v {…}
				c.assignTo(e.b, kind)
				continue
			}
			if e.a == nil && !rest {
				c.emit(oDotKeep, c.konst(e.s), 0)
				c.assignTo(e.b, kind)
				continue
			}
			if e.a != nil {
				c.expr(e.a)
				c.emit(oKey, 0, 0)
			} else {
				c.emit(oConst, c.konst(e.s), 0)
			}
			if rest {
				v := c.temp()
				keys = append(keys, v)
				c.emit(oDup, 0, 0)
				c.emit(oInit, v.slot, 0)
			}
			c.emit(oIndexKeep, 0, 0) // v k: v k x
			c.emit(oSwap, 0, 0)
			c.emit(oPop, 0, 0)
			c.assignTo(e.b, kind)
		}
		c.emit(oPop, 0, 0)
	default:
		panic(c.fail("Invalid destructuring assignment target", n))
	}
}

// sure makes sure that what a pattern takes apart is there. An error has as its place the first name that gets a part.
func (c *compiler) sure(n, given, inside *node) {
	first, text := "", ""
	c.at = n.at
	if len(n.l) > 0 {
		e := n.l[0]
		if e.a == nil {
			first = e.s
		}
		to := e.b
		if e.k == '.' || first != "" {
			c.at = to.at
		}
		if to.op == nDefault {
			c.at = to.a.at
			given, inside = nil, n
		}
	}
	switch {
	case given != nil && given.op == nEmpty:
		text = ".for"
	case given != nil:
		text = c.show(given)
	case inside != nil && first != "":
		text = "\x01"
	}
	c.emit(oSure, c.konst(first+"\x00"+text), 0) // fails for undefined and null
}

// unpacked makes an iterator of what a pattern takes apart.
func (c *compiler) unpacked(n, given, inside *node, equals int) {
	text := ""
	c.at = n.at
	switch {
	case given == nil && inside == nil: // a parameter
		c.at = n.at - 1
	case given == nil:
		if c.at = n.at; c.in.major() == "18" {
			for x := inside; x != nil; x = x.a {
				if x.op != nArrayPat && x.op != nObjectPat && x.op != nEmpty {
					c.at = x.start()
					break
				}
			}
		}
		for inside.a != nil && inside.op == nArrayPat {
			inside = inside.a
		}
		if inside.op == nObjectPat && inside.a != nil && c.in.major() != "18" {
			text = "\x02" + c.show(inside.a)
		}
	case given.op == nEmpty:
		text = ".for"
		c.at = n.to - 1
	case equals > 0:
		c.at = equals
	default:
		switch c.at = given.start(); {
		case given.op == nCall && given.a.op == nIdent:
			text = c.source(given)
		case given.op == nIdent && given.s != "undefined", given.op == nConst, given.op == nObject:
			text = c.show(given)
		}
	}
	c.emit(oIter, c.konst(text), 0)
}

// start is where an expression starts. The place of a member is its name, for errors.
func (n *node) start() int {
	for n.a != nil && (n.op == nDot || n.op == nPrivate || n.op == nIndex || n.op == nBinary || n.op == nLogic || n.op == nCond || n.op == nTagged) {
		n = n.a
	}
	if n.op == nCall {
		return n.from
	}
	return n.at
}

// source is how an error names what should give one value after the other.
func (c *compiler) source(n *node) string {
	if n.op == nCall {
		return c.show(n.a) + " is not a function or its return value"
	}
	return c.show(n)
}

// store puts the top of the stack into a variable, and leaves it there.
func (c *compiler) store(name string, kind byte) {
	v := c.find(name)
	switch {
	case v == nil:
		strict := 0
		if c.fn.strict {
			strict = 1
		}
		c.emit(oSetGlobal, c.konst(name), strict)
	case kind != 0:
		c.emit(oDup, 0, 0)
		c.emit(oInit, v.slot, c.out(v))
	case v.kind == 'c' || v.kind == 'i':
		c.emit(oConstant, 0, 0)
	case v.kind == 'l':
		c.emit(oSet, v.slot, c.out(v))
	default:
		c.emit(oDup, 0, 0)
		c.emit(oInit, v.slot, c.out(v))
	}
}

func (c *compiler) load(name string) {
	v := c.find(name)
	switch {
	case v == nil && name == "undefined":
		c.emit(oUndef, 0, 0)
	case v == nil:
		c.emit(oGlobal, c.konst(name), 0)
	case v.kind == 'l' || v.kind == 'c':
		c.emit(oGetSure, v.slot, c.out(v))
	default:
		c.emit(oGet, v.slot, c.out(v))
	}
}

func (c *compiler) closure(n *node) {
	name := n.s
	f := c.function(n.fn, name, false)
	c.c.codes = append(c.c.codes, f)
	c.emit(oFunc, len(c.c.codes)-1, 0)
}

// An error for the last of them has at as its place.
func (c *compiler) exprs(l []*node, at int) (spread bool) {
	for _, n := range l {
		if n.op == nSpread {
			c.emit(oArray, 0, 0)
			for i, n := range l {
				if n.op == nSpread {
					c.expr(n.a)
					text := ""
					if c.at = n.a.at; i == len(l)-1 {
						text, c.at = "\x01"+c.show(n.a), at
					}
					c.emit(oSpread, c.konst(text), 0)
				} else {
					c.expr(n)
					c.emit(oPush, 0, 0)
				}
			}
			return true
		}
	}
	for _, n := range l {
		c.expr(n)
	}
	return false
}

// callee puts a function and its this on the stack.
func (c *compiler) callee(n *node) {
	switch n.op {
	case nDot, nPrivate:
		if n.a.op == nSuper {
			c.at = n.at
			c.emit(oSuper, c.konst(n.s), 0)
			c.emit(oThis, 0, 0)
			return
		}
		c.expr(n.a)
		c.link(n)
		c.at = n.at
		if n.op == nPrivate {
			c.emit(oPrivateCall, c.konst(n.s), 0)
		} else {
			c.emit(oDotCall, c.konst(n.s), 0)
		}
	case nIndex:
		if n.a.op == nSuper {
			c.expr(n)
			c.emit(oThis, 0, 0)
			return
		}
		c.expr(n.a)
		c.link(n)
		c.expr(n.b)
		c.at = n.at
		c.emit(oIndexCall, 0, 0)
	case nChain:
		var ends []int
		outer := c.chain
		c.chain = &ends
		c.callee(n.a)
		c.chain = outer
		j := c.emit(oJump, 0, 0)
		c.here(ends...)
		c.emit(oUndef, 0, 0)
		c.here(j)
	default:
		c.expr(n)
		c.emit(oUndef, 0, 0)
	}
}

func (c *compiler) link(n *node) {
	if n.k == 1 && c.chain != nil {
		*c.chain = append(*c.chain, c.emit(oChain, 0, 0))
	}
}

func (c *compiler) operands(n *node, op string) string {
	if n.a.op == n.op && n.a.s == op {
		return c.operands(n.a, op) + " " + op + " " + c.show(n.b)
	}
	return c.show(n.a) + " " + op + " " + c.show(n.b)
}

// show is an expression as an error names it.
func (c *compiler) show(n *node) string {
	if c.shows++; c.shows > 40 { // an error does not need more, and it would be done for each level
		return "(intermediate value)"
	}
	defer func() { c.shows-- }()
	switch n.op {
	case nIdent:
		return n.s
	case nThis:
		return "this"
	case nSuper:
		return "(intermediate value)"
	case nDot, nPrivate:
		if n.k == 1 {
			return c.show(n.a) + "?." + n.s
		}
		return c.show(n.a) + "." + n.s
	case nIndex:
		if n.b.op == nConst && kind(n.b.v) == "string" || n.b.op == nTemplate && len(n.b.l) == 0 {
			if n.b.op == nTemplate {
				return c.show(n.a) + "." + plain(n.b.t[0])
			}
			return c.show(n.a) + "." + plain(n.b.v)
		}
		return c.show(n.a) + "[" + c.show(n.b) + "]"
	case nCall:
		return c.show(n.a) + "(...)"
	case nConst:
		if s, ok := n.v.(string); ok && len(s) < 60 {
			return strconv.Quote(s)
		} else if ok {
			return "\"...\""
		}
		return plain(n.v)
	case nRegex:
		return "/" + n.s + "/" + plain(n.t[0])
	case nTemplate:
		if len(n.l) == 0 {
			return strconv.Quote(plain(n.t[0])[:min(len(plain(n.t[0])), 60)])
		}
		s := ""
		for _, e := range n.l[:min(len(n.l), 20)] {
			s += c.show(e)
		}
		return cmp.Or(s, "(intermediate value)")
	case nArray:
		l := []string{}
		for _, e := range n.l[:min(len(n.l), 20)] {
			switch {
			case e == nil:
				l = append(l, "")
			case e.op == nSpread:
				l = append(l, "(..."+c.show(e.a)+")")
			default:
				l = append(l, c.show(e))
			}
		}
		return "[" + strings.Join(l, ",") + "]"
	case nObject:
		return "{" + strings.Repeat("(intermediate value)", min(len(n.l), 20)) + "}"
	case nUnary:
		if len(n.s) > 1 {
			return "(" + n.s + " " + c.show(n.a) + ")"
		}
		return "(" + n.s + c.show(n.a) + ")"
	case nSeq:
		l := []string{}
		for _, e := range n.l[:min(len(n.l), 20)] {
			l = append(l, c.show(e))
		}
		if len(l) == 1 {
			return l[0]
		}
		return "(" + strings.Join(l, " , ") + ")"
	case nBinary, nLogic:
		return "(" + c.operands(n, n.s) + ")"
	case nCond:
		return strings.Repeat("(intermediate value)", 3)
	}
	return "(intermediate value)"
}

func (c *compiler) expr(n *node) {
	c.in.step(8)
	c.at = n.at
	switch n.op {
	case nConst:
		c.emit(oConst, c.konst(n.v), 0)
	case nTemplate:
		c.emit(oConst, c.konst(n.t[0]), 0)
		for i, e := range n.l {
			c.expr(e)
			c.emit(oText, 0, 0)
			c.emit(oConst, c.konst(n.t[i+1]), 0)
		}
		c.emit(oTemplate, 2*len(n.l)+1, 0)
	case nTagged:
		c.callee(n.a)
		c.emit(oConst, c.konst(&tagged{t: n.b.t}), 0)
		for _, e := range n.b.l {
			c.expr(e)
		}
		c.at = n.at
		c.emit(oCall, len(n.b.l)+1, c.konst(c.show(n.a)))
	case nRegex:
		c.emit(oRegex, c.konst(n.s), c.konst(n.t[0]))
	case nIdent:
		c.load(n.s)
	case nThis:
		c.emit(oThis, 0, 0)
	case nTarget:
		c.emit(oTarget, 0, 0)
	case nMeta:
		c.emit(oMeta, 0, 0)
	case nArray:
		c.emit(oArray, 0, 0)
		for _, e := range n.l {
			switch {
			case e == nil:
				c.emit(oHole, 0, 0)
			case e.op == nSpread:
				c.expr(e.a)
				c.at = e.a.at
				c.emit(oSpread, c.konst(c.source(e.a)), 0)
			default:
				c.expr(e)
				c.emit(oPush, 0, 0)
			}
		}
	case nObject:
		c.emit(oObject, 0, 0)
		for _, e := range n.l {
			c.at = e.at
			switch {
			case e.k == '.':
				c.expr(e.b)
				c.emit(oCopy, 0, 0)
				continue
			case e.a != nil:
				c.expr(e.a)
				c.emit(oKey, 0, 0)
			case e.k == 'v' || e.k == 'm':
				c.expr(e.b)
				if e.k == 'm' {
					c.emit(oHome, 1, 0)
				}
				proto := 0
				if e.s == "__proto__" && e.k == 'v' && (e.b.op != nIdent || e.b.at != e.at) {
					proto = 1
				}
				c.emit(oProp, c.konst(e.s), proto)
				continue
			default:
				c.emit(oConst, c.konst(e.s), 0)
			}
			c.expr(e.b)
			if e.k != 'v' {
				c.emit(oHome, 2, 0)
			}
			switch e.k {
			case 'g', 's':
				if e.a != nil {
					c.emit(oNameIt, int(e.k), 0)
				}
				c.emit(oAccess, int(e.k), 0)
			default:
				if e.b.op == nFunc && e.b.fn.name == "" || e.b.op == nClass && e.b.s == "" {
					c.emit(oNameIt, 0, 0)
				}
				c.emit(oPropIndex, 0, 0)
			}
		}
	case nFunc:
		c.closure(n)
	case nClass:
		c.class(n)
	case nUnary:
		c.unary(n)
	case nUpdate:
		c.update(n)
	case nBinary:
		c.expr(n.a)
		c.expr(n.b)
		c.at = n.at
		c.emit(oBinary+slices.Index(binaries, n.s), c.shown(n), 0)
	case nLogic:
		c.expr(n.a)
		j := c.emit(map[string]int{"&&": oAnd, "||": oOr, "??": oNullish}[n.s], 0, 0)
		c.expr(n.b)
		c.here(j)
	case nAssign:
		c.assign(n)
	case nCond:
		c.expr(n.a)
		no := c.emit(oIfNot, 0, 0)
		c.expr(n.b)
		end := c.emit(oJump, 0, 0)
		c.here(no)
		c.expr(n.c)
		c.here(end)
	case nCall:
		if n.a.op == nSuper {
			op := oSuperCall
			if c.exprs(n.l, n.from) {
				op = oSuperList
			}
			c.at = n.at
			c.emit(op, len(n.l), 0)
			return
		}
		c.callee(n.a)
		if n.k == 1 && c.chain != nil {
			*c.chain = append(*c.chain, c.emit(oChain, 0, 1))
		}
		op := oCall
		if c.exprs(n.l, n.from) {
			op = oCallList
		}
		c.at = n.at
		c.emit(op, len(n.l), c.konst(c.show(n.a)))
	case nNew:
		c.expr(n.a)
		op := oNew
		if c.exprs(n.l, n.from) {
			op = oNewList
		}
		c.at = n.at
		c.emit(op, len(n.l), c.konst(c.show(n.a)))
	case nDot:
		if n.a.op == nSuper {
			c.emit(oSuper, c.konst(n.s), 0)
			return
		}
		c.expr(n.a)
		c.link(n)
		c.at = n.at
		c.emit(oDot, c.konst(n.s), 0)
	case nPrivate:
		c.expr(n.a)
		c.link(n)
		c.at = n.at
		c.emit(oPrivate, c.konst(n.s), 0)
	case nPrivateIn:
		c.expr(n.a)
		c.emit(oPrivateIn, c.konst(n.s), 0)
	case nIndex:
		if n.a.op == nSuper {
			c.expr(n.b)
			c.emit(oSuperIndex, 0, 0)
			return
		}
		c.expr(n.a)
		c.link(n)
		c.expr(n.b)
		c.at = n.at
		c.emit(oIndex, 0, 0)
	case nChain:
		var ends []int
		outer := c.chain
		c.chain = &ends
		c.expr(n.a)
		c.chain = outer
		c.here(ends...)
	case nSeq:
		for i, e := range n.l {
			if i > 0 {
				c.emit(oPop, 0, 0)
			}
			c.expr(e)
		}
	case nYield:
		if n.a != nil {
			c.expr(n.a)
		} else {
			c.emit(oUndef, 0, 0)
		}
		if c.at = n.at; n.k == '*' {
			c.yieldAll()
			return
		}
		if c.fn.async {
			c.emit(oAwait, 0, 0)
		}
		c.emit(oYield, 0, 0)
	case nAwait:
		c.expr(n.a)
		c.at = n.at
		c.emit(oAwait, 0, 0)
	case nImport:
		c.expr(n.a)
		c.at = n.at
		c.emit(oImport, 0, 0)
	default:
		panic(c.fail("Unexpected token", n))
	}
}

// yieldAll gives on all that another iterator gives. The value of what it ends with stays.
func (c *compiler) yieldAll() {
	if !c.fn.async {
		c.emit(oIter, c.konst(""), 0)
		c.emit(oYieldAll, 0, 0)
		return
	}
	c.emit(oIter, c.konst("(intermediate value)"), 1)
	top := len(c.c.ins)
	c.emit(oNextWait, 0, 0)
	c.emit(oAwait, 0, 0)
	end := c.emit(oUnpack, 0, 1)
	c.emit(oYield, 0, 0)
	c.emit(oPop, 0, 0)
	c.emit(oJump, top, 0)
	c.here(end)
}

func (c *compiler) shown(n *node) int {
	if n.s == "instanceof" || n.s == "in" {
		return c.konst(c.show(n.b))
	}
	return 0
}

func (c *compiler) unary(n *node) {
	switch n.s {
	case "typeof":
		if n.a.op == nIdent && c.find(n.a.s) == nil && n.a.s != "undefined" {
			c.emit(oGlobalType, c.konst(n.a.s), 0)
			return
		}
		c.expr(n.a)
		c.emit(oTypeof, 0, 0)
	case "delete":
		x := n.a
		chain := x.op == nChain
		var ends []int
		outer := c.chain
		if chain {
			x = x.a
			c.chain = &ends
		}
		switch x.op {
		case nDot:
			c.expr(x.a)
			c.link(x)
			if c.at = n.at; x.a.op == nDot || x.a.op == nCall {
				c.at = x.a.at
			}
			c.emit(oDelDot, c.konst(x.s), 0)
		case nIndex:
			c.expr(x.a)
			c.link(x)
			c.expr(x.b)
			if c.at = n.at; x.a.op == nDot || x.a.op == nCall {
				c.at = x.a.at
			}
			c.emit(oDelIndex, 0, 0)
		case nIdent:
			c.emit(oConst, c.konst(c.find(x.s) == nil), 0)
		default:
			c.expr(x)
			c.emit(oPop, 0, 0)
			c.emit(oConst, c.konst(true), 0)
		}
		c.chain = outer
		c.here(ends...)
	case "void":
		c.expr(n.a)
		c.emit(oPop, 0, 0)
		c.emit(oUndef, 0, 0)
	default:
		if x, ok := n.a.v.(float64); ok && n.a.op == nConst && n.s == "-" {
			c.emit(oConst, c.konst(-x), 0)
			return
		}
		c.expr(n.a)
		c.at = n.at
		c.emit(map[string]int{"!": oNot, "-": oMinus, "+": oPlus, "~": oFlip}[n.s], 0, 0)
	}
}

// place puts what is needed to read and write n later on the stack, and then its value. It gives the number of what is
// there besides, and how to store the top, which a trace says to be done at at.
func (c *compiler) place(n *node, at int) (depth int, store func()) {
	switch n.op {
	case nIdent:
		c.load(n.s)
		return 0, func() { c.at = at; c.store(n.s, 0) }
	case nDot, nPrivate:
		get, set := oDotKeep, oSetDot
		if n.op == nPrivate {
			get, set = oPrivateKeep, oSetPrivate
		}
		if n.a.op == nSuper {
			c.emit(oThis, 0, 0)
		} else {
			c.expr(n.a)
		}
		c.at = n.at
		c.emit(get, c.konst(n.s), 0)
		return 1, func() { c.at = at; c.emit(set, c.konst(n.s), 0) }
	default:
		c.expr(n.a)
		c.expr(n.b)
		c.at = n.at
		c.emit(oKey, 0, 0)
		c.emit(oIndexKeep, 0, 0)
		return 2, func() { c.at = at; c.emit(oSetIndex, 0, 0) }
	}
}

func (c *compiler) update(n *node) {
	op := oInc
	if n.s == "--" {
		op = oDec
	}
	at := n.at
	if n.k == 1 {
		at = n.a.at
	}
	depth, store := c.place(n.a, at)
	if n.k == 1 {
		c.emit(op, 0, 0)
		store()
		return
	}
	c.emit(oNumeric, 0, 0)
	c.emit(oDup, 0, 0)
	switch depth {
	case 1:
		c.emit(oRot3, 0, 0) // o x x: x o x
	case 2:
		c.emit(oRot4, 0, 0)
	}
	c.emit(op, 0, 0)
	store()
	c.emit(oPop, 0, 0)
}

func (c *compiler) assign(n *node) {
	op := n.s[:len(n.s)-1]
	switch op {
	case "":
		switch n.a.op {
		case nIdent:
			c.expr(n.b)
			c.at = n.at
			c.store(n.a.s, 0)
		case nDot, nPrivate:
			if n.a.a.op == nSuper {
				c.expr(n.b)
				c.at = n.at // V8 has the operator as the place
				c.emit(oSetSuper, c.konst(n.a.s), 0)
				return
			} else {
				c.expr(n.a.a)
			}
			c.expr(n.b)
			c.at = n.at // V8 has the operator as the place
			if n.a.op == nPrivate {
				c.emit(oSetPrivate, c.konst(n.a.s), 0)
			} else {
				c.emit(oSetDot, c.konst(n.a.s), 0)
			}
		case nIndex:
			c.expr(n.a.a)
			c.expr(n.a.b)
			c.expr(n.b)
			c.at = n.at // V8 has the operator as the place
			c.emit(oSetIndex, 0, 0)
		default:
			c.expr(n.b)
			c.emit(oDup, 0, 0)
			c.given, c.equals = n.b, n.at
			c.assignTo(n.a, 0)
		}
	case "&&", "||", "??":
		depth, store := c.place(n.a, n.at)
		j := c.emit(map[string]int{"&&": oAnd, "||": oOr, "??": oNullish}[op], 0, 0)
		c.expr(n.b)
		store()
		if depth == 0 {
			c.here(j)
			return
		}
		end := c.emit(oJump, 0, 0)
		c.here(j)
		for range depth {
			c.emit(oSwap, 0, 0)
			c.emit(oPop, 0, 0)
		}
		c.here(end)
	default:
		_, store := c.place(n.a, n.at)
		c.expr(n.b)
		c.at = n.at
		c.emit(oBinary+slices.Index(binaries, op), 0, 0)
		store()
	}
}

func (c *compiler) class(n *node) {
	name := n.s
	if name == "" && n.t != nil {
		name, _ = n.t[0].(string)
	}
	leave := c.enter(c.loops > 0)
	defer leave()
	var self *variable
	if n.s != "" {
		self = c.declare(n.s, 'c', n)
	}
	if n.a != nil {
		c.expr(n.a)
	} else {
		c.emit(oHole, 1, 0)
	}
	var ctor *code
	for _, m := range n.l {
		if m.k == 'c' {
			ctor = c.function(m.b.fn, name, false)
		}
	}
	if ctor == nil {
		ctor = &code{src: c.src, args: -1, self: -1, strict: true, class: true, derived: n.a != nil, field: true, ins: []ins{{op: oUndef, at: int32(n.at)}, {op: oReturn, at: int32(n.at)}}} //nolint:gosec // field: it only calls that of its parent
	}
	ctor.name, ctor.at, ctor.to = name, n.at, n.to
	c.c.codes = append(c.c.codes, ctor)
	if c.at = n.at; n.a != nil {
		c.at = n.a.at
	}
	c.emit(oClass, len(c.c.codes)-1, c.konst(name))
	var fields, statics []*node
	keys := map[*node]*variable{}
	for _, m := range n.l {
		c.at = m.at
		if m.k == 'f' || m.k == '{' {
			if m.a != nil {
				c.expr(m.a)
				c.emit(oKey, 0, 0)
				keys[m] = c.temp()
				c.emit(oInit, keys[m].slot, 0)
			}
			if m.static {
				statics = append(statics, m)
			} else {
				fields = append(fields, m)
			}
			continue
		}
		if m.k == 'c' {
			continue
		}
		if m.a != nil {
			c.expr(m.a)
			c.emit(oKey, 0, 0)
		} else {
			c.emit(oConst, c.konst(m.s), 0)
		}
		c.closure(m.b)
		if m.a != nil {
			c.emit(oNameIt, int(m.k), 0)
		}
		f := 0
		if m.static {
			f = 1
		}
		if m.funcs {
			f |= 2
		}
		c.emit(oMember, int(m.k), f)
	}
	if len(fields) > 0 {
		c.emit(oFields, c.initial(fields, keys), 0)
	}
	c.emit(oPop, 0, 0)
	if self != nil {
		c.emit(oDup, 0, 0)
		c.emit(oInit, self.slot, c.out(self))
	}
	if len(statics) > 0 {
		c.emit(oStatic, c.initial(statics, keys), 0)
		c.emit(oCall, 0, c.konst(name))
		c.emit(oPop, 0, 0)
	}
}

// initial is the code that gives an object its fields.
func (c *compiler) initial(l []*node, keys map[*node]*variable) int {
	q := &compiler{in: c.in, src: c.src, fn: &fnode{method: true, strict: true, field: true}, up: c, result: -1, at: l[0].at}
	q.room = &room{up: c.room}
	q.sc = &names{room: q.room}
	q.c = &code{name: "<instance_members_initializer>", src: c.src, at: l[0].at, to: l[0].at, args: -1, self: -1, strict: true, method: true}
	if l[0].static {
		q.c.name = "<static_initializer>"
	}
	for _, m := range l {
		q.at = m.at
		if m.k == '{' {
			q.closure(m.b)
			q.emit(oThis, 0, 0)
			q.emit(oHome, 3, 0)
			q.emit(oCall, 0, 0)
			q.emit(oPop, 0, 0)
			continue
		}
		q.emit(oThis, 0, 0)
		if v := keys[m]; v != nil {
			q.emit(oGet, v.slot, q.out(v))
		} else {
			q.emit(oConst, q.konst(m.s), 0)
		}
		if m.b != nil {
			q.expr(m.b.fn.body[0])
		} else {
			q.emit(oUndef, 0, 0)
		}
		private := 0
		if m.funcs {
			private = 1
		}
		q.at = m.at
		q.emit(oField, private, 0)
	}
	q.emit(oUndef, 0, 0)
	q.emit(oReturn, 0, 0)
	q.c.slots, q.c.unset = q.room.n, q.room.unset
	c.c.codes = append(c.c.codes, q.c)
	return len(c.c.codes) - 1
}

// imports loads what a module imports, before anything else in it.
func (c *compiler) imports(l []*node) {
	for _, n := range l {
		if c.at = n.at; n.op != nImportDecl {
			continue
		}
		c.emit(oImportAll, c.konst(n.s), 0)
		for _, d := range n.l {
			c.at = d.at
			v := c.sc.m[d.a.s]
			c.emit(oImportName, c.konst(d.s), c.konst(n.s))
			c.emit(oInit, v.slot, 0)
		}
		c.emit(oPop, 0, 0)
	}
}

func (c *compiler) export(n *node) {
	give := func(name, as string) {
		c.load(name)
		c.emit(oExport, c.konst(as), 0)
	}
	switch {
	case n.k == '*':
		c.emit(oImportAll, c.konst(n.s), 0)
		if s, ok := n.v.(string); ok {
			c.emit(oExport, c.konst(s), 0)
			return
		}
		c.emit(oExportAll, 0, 0)
	case n.k == 'f':
		c.emit(oImportAll, c.konst(n.s), 0)
		for _, d := range n.l {
			c.emit(oImportName, c.konst(plain(d.v)), c.konst(n.s))
			c.emit(oExport, c.konst(d.s), 0)
		}
		c.emit(oPop, 0, 0)
	case n.k == 'd' && n.b.static:
		if n.b.op == nClass {
			c.statement(n.b)
			give(n.b.s, "default")
			return
		}
		give(n.b.fn.name, "default")
	case n.k == 'd':
		c.expr(n.b)
		c.emit(oExport, c.konst("default"), 0)
	case n.b != nil:
		c.statement(n.b)
		switch n.b.op {
		case nFunc:
			give(n.b.fn.name, n.b.fn.name)
		case nClass:
			give(n.b.s, n.b.s)
		case nVar:
			q := &compiler{in: c.in, room: &room{}, sc: &names{}}
			for _, d := range n.b.l {
				q.bindings(d.a, 'v')
			}
			for _, d := range slices.Sorted(maps.Keys(q.sc.m)) {
				give(d, d)
			}
		}
	}
}

// tagged is the first argument of the function of a template, made once.
type tagged struct {
	t []any
	o *Object
}

func (t *tagged) weigh(w *weigher) {
	if t.o != nil {
		w.add(t.o)
	}
}
