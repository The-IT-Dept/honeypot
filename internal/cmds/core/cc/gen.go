package cc

import "math"

// ins is a step of a program: registers a, b and c, and a number. A frame's register 0 is where its memory begins, and
// what it was called with follows.
type ins struct {
	op      op
	sh      uint8 // how the result is cut to size: see cut
	a, b, c int32
	imm     int64
}

type op uint8

const (
	opNop op = iota
	opMov
	opImm
	opLea
	opData // an address in the program
	opOwn  // one in the memory of the thread
	opAdd
	opSub
	opMul
	opDiv
	opDivU
	opRem
	opRemU
	opAnd
	opOr
	opXor
	opShl
	opShr
	opShrU
	opAddI // the same with a number in the place of c
	opSubI
	opMulI
	opDivI
	opDivUI
	opRemI
	opRemUI
	opAndI
	opOrI
	opXorI
	opShlI
	opShrI
	opShrUI
	opEq
	opNe
	opLt
	opLe
	opLtU
	opLeU
	opFAdd
	opFSub
	opFMul
	opFDiv
	opFEq
	opFNe
	opFLt
	opFLe
	opFNeg
	opFRound
	opToF
	opToFU
	opOfF
	opOfFU
	opNeg
	opFlip
	opNot
	opBool
	opFBool
	opS8
	opS16
	opS32
	opU8
	opU16
	opU32
	opLdS8
	opLdS16
	opLdS32
	opLdU8
	opLdU16
	opLdU32
	opLd64
	opLdF
	opSt8
	opSt16
	opSt32
	opSt64
	opStF
	opCopy
	opZero
	opText // copies a text of c bytes at most into an array
	opJmp
	opJz
	opJnz
	opJEq
	opJNe
	opJLt
	opJLe
	opJLtU
	opJLeU
	opJEqI
	opJNeI
	opJLtI
	opJLeI
	opJGtI
	opJGeI
	opSwitch
	opCall
	opCallR
	opLib
	opRet
	opRetN
	opRoom
	opStack
	opUnstack
	opWide
	opWideOf
	opWideTo
	opWideOfF
	opWideToF
	opTrap
)

// cut is how results of 32 bits are held.
const (
	cut0 = iota
	cutS
	cutU
)

func cutOf(t *typ) uint8 {
	if t.size != 4 || t.floating() {
		return cut0
	}
	return pick[uint8](t.unsigned(), cutU, cutS)
}

// gen writes the steps of one function.
type gen struct {
	*toll
	f       *fn
	top     int32
	labels  []int32
	patches []int32
	named   map[string]int
	breaks  []int
	goes    []int
	ret     *typ
	varargs int32
	vars    int32
	most    int32
	lack    func(string)
}

// stepSize is of a step, with what is noted for it: the names it needs, and where it jumps to.
const stepSize = 80

func (g *gen) emit(i ins) int {
	if len(g.f.code) > 4_000_000 {
		panic(errTooLarge)
	}
	g.take(stepSize)
	g.step(50)
	g.f.code = append(g.f.code, i)
	return len(g.f.code) - 1
}

func (g *gen) tmp() int32 {
	r := g.top
	if g.top++; g.top > temps+60_000 {
		panic(errTooLarge)
	}
	g.most = max(g.most, g.top-temps)
	return r
}

// variable is a register that stays its own to the end.
func (g *gen) variable() int32 {
	if g.vars++; g.vars > 1<<18 {
		panic(errTooLarge)
	}
	return g.vars
}

// temps is where registers for what is worked out are counted from, until it is known how many there are for variables.
// They come after those, since what is called begins at one of them.
const temps = 1 << 20

func (g *gen) settle() {
	fix := func(r *int32) {
		if *r >= temps {
			*r += g.vars + 1 - temps
		}
	}
	for i := range g.f.code {
		x := &g.f.code[i]
		if x.op >= opJmp && x.op <= opSwitch {
			fix(&x.b)
			if x.op >= opJEq && x.op <= opJLeU {
				fix(&x.c)
			}
			continue
		}
		fix(&x.a)
		fix(&x.b)
		switch x.op {
		case opCall, opLib:
		case opCallR:
			f := int32(x.imm)
			fix(&f)
			x.imm = int64(f)
		default:
			fix(&x.c)
		}
	}
	g.f.regs = g.vars + g.most + 2
}

func (g *gen) label() int { g.labels = append(g.labels, -1); return len(g.labels) - 1 }

func (g *gen) here(l int) { g.labels[l] = int32(len(g.f.code)) }

func (g *gen) jump(i ins, l int) {
	i.a = int32(l)
	n := g.emit(i)
	g.patches = append(g.patches, int32(n))
}

// room is memory of the frame.
func (g *gen) room(n, align int64) int64 {
	g.f.frame = up(g.f.frame, max(align, 1))
	at := g.f.frame
	if g.f.frame += n; n > maxSize || g.f.frame > maxSize {
		panic(errTooLarge)
	}
	return at
}

func compile(o *toll, f *fn, lack func(string)) {
	g := &gen{toll: o, f: f, top: temps, named: map[string]int{}, ret: f.s.t.of, lack: lack, varargs: -1}
	if g.ret.lies() {
		g.variable()
	}
	for _, v := range f.params {
		v.reg = g.variable()
	}
	if f.s.t.dots {
		g.varargs = g.variable()
	}
	for _, v := range f.params {
		if t := v.t; t.lies() || v.addr {
			v.off = g.room(max(t.width(), 1), t.edge())
			if t.lies() {
				r := g.tmp()
				g.emit(ins{op: opLea, a: r, imm: v.off})
				g.emit(ins{op: opCopy, a: r, b: v.reg, imm: t.width()})
				g.top--
			} else {
				g.store(t, v.reg, 0, v.off)
			}
			v.reg = 0
		}
	}
	g.stmt(f.body)
	if f.s.name == "main" && f.s.t.of.whole() {
		r := g.tmp()
		g.emit(ins{op: opImm, a: r})
		g.emit(ins{op: opRet, b: r})
	} else {
		g.emit(ins{op: opRetN})
	}
	for _, i := range g.patches {
		if t := g.labels[f.code[i].a]; t >= 0 {
			f.code[i].a = t
		} else {
			f.code[i] = ins{op: opTrap}
		}
	}
	for i := range f.jumps {
		for k, l := range f.jumps[i] {
			f.jumps[i][k] = g.labels[l]
		}
	}
	f.frame = up(f.frame, 16)
	g.settle()
	f.body = nil
}

// spot is where something is in memory.
type spot struct {
	reg int32
	off int64
}

func (g *gen) symbol(s *sym) spot {
	if s.global {
		r := g.tmp()
		if s.thread {
			g.f.rel = append(g.f.rel, reloc{int64(g.emit(ins{op: opOwn, a: r})), s, 0})
			return spot{r, 0}
		}
		g.f.rel = append(g.f.rel, reloc{int64(g.emit(ins{op: opData, a: r})), s, 0})
		return spot{r, 0}
	}
	g.local(s)
	if s.t.vla != nil || s.t.kind == kArray && s.t.of.vla != nil && s.t.of.kind == kArray {
		return spot{s.reg, 0}
	}
	return spot{0, s.off}
}

// local gives a variable of the function its place, when it is met first.
func (g *gen) local(s *sym) {
	if s.global || s.param || s.unit == -1 {
		return
	}
	s.unit = -1
	if s.t.lies() || s.t.kind == kArray || s.addr {
		if s.t.kind == kArray {
			g.f.guard = true
		}
		s.addr = true
		s.off = g.room(max(s.t.width(), 1), s.t.edge())
		return
	}
	s.reg = g.variable()
}

// inReg reports whether n is a variable that is kept in a register.
func (g *gen) inReg(n *node) bool {
	if n.op != nVar || n.s.global || n.s.what != isVar {
		return false
	}
	s := n.s
	if s.t.vla != nil {
		return false
	}
	g.local(s)
	return !s.addr && !s.t.lies() && s.t.kind != kArray
}

func (g *gen) addr(n *node) spot {
	switch n.op {
	case nVar:
		if g.inReg(n) { // what the parser did not foresee
			r := g.tmp()
			g.emit(ins{op: opTrap})
			return spot{r, 0}
		}
		return g.symbol(n.s)
	case nText:
		return g.symbol(n.s)
	case nMember:
		s := spot{}
		if n.a.place() {
			s = g.addr(n.a)
		} else {
			s.reg = g.val(n.a)
		}
		s.off += n.i
		return s
	case nDeref:
		a := n.a
		for a.op == nCast && a.t.kind == kPtr && a.a.t.width() == 8 {
			a = a.a
		}
		if a.op == nBin && a.word == "+" && a.b.op == nNum && !a.t.lies() {
			return spot{g.val(a.a), a.b.i}
		}
		if a.op == nAddr {
			return g.addr(a.a)
		}
		return spot{g.val(a), 0}
	case nMake:
		g.stmt(n.b)
		return g.symbol(n.s)
	}
	return spot{g.val(n), 0}
}

// address puts a spot into a register.
func (g *gen) address(s spot, to int32) int32 {
	if s.off == 0 && to < 0 && s.reg != 0 {
		return s.reg
	}
	if to < 0 {
		to = g.tmp()
	}
	g.emit(ins{op: opLea, a: to, b: s.reg, imm: s.off})
	return to
}

func (g *gen) load(t *typ, to int32, from int32, off int64) {
	o := opLd64
	switch t.kind {
	case kBool, kUChar:
		o = opLdU8
	case kChar, kSChar:
		o = opLdS8
	case kShort:
		o = opLdS16
	case kUShort:
		o = opLdU16
	case kInt:
		o = opLdS32
	case kUInt:
		o = opLdU32
	case kFloat:
		o = opLdF
	}
	g.emit(ins{op: o, a: to, b: from, imm: off})
}

func (g *gen) store(t *typ, v int32, to int32, off int64) {
	o := opSt64
	switch t.width() {
	case 1:
		o = opSt8
	case 2:
		o = opSt16
	case 4:
		if o = opSt32; t.kind == kFloat {
			o = opStF
		}
	}
	g.emit(ins{op: o, a: v, b: to, imm: off})
}

func (g *gen) loadBits(n *node, s spot, to int32) {
	t := n.t
	bit, w := n.b.i>>8, n.b.i&255
	g.load(t, to, s.reg, s.off)
	if w == 0 {
		return
	}
	g.emit(ins{op: opShlI, a: to, b: to, imm: 64 - bit - w})
	g.emit(ins{op: pick(t.unsigned(), opShrUI, opShrI), a: to, b: to, imm: 64 - w})
}

func (g *gen) storeBits(n *node, s spot, v int32) {
	bit, w := n.b.i>>8, n.b.i&255
	mask := int64(uint64(1)<<w - 1)
	if w == 64 {
		mask = -1
	}
	old, x := g.tmp(), g.tmp()
	g.load(n.t, old, s.reg, s.off)
	g.emit(ins{op: opAndI, a: old, b: old, imm: ^(mask << bit)})
	g.emit(ins{op: opAndI, a: x, b: v, imm: mask})
	g.emit(ins{op: opShlI, a: x, b: x, imm: bit})
	g.emit(ins{op: opOr, a: old, b: old, c: x})
	g.store(n.t, old, s.reg, s.off)
	g.top -= 2
}

// val works out n and says in which register it is. For what lies in memory that is where.
func (g *gen) val(n *node) int32 {
	if g.inReg(n) {
		return n.s.reg
	}
	r := g.tmp()
	g.into(n, r)
	return r
}

var binaryOps = map[string][2]op{"+": {opAdd, opAdd}, "-": {opSub, opSub}, "*": {opMul, opMul}, "/": {opDiv, opDivU}, "%": {opRem, opRemU}, "&": {opAnd, opAnd}, "|": {opOr, opOr}, "^": {opXor, opXor}, "<<": {opShl, opShl}, ">>": {opShr, opShrU},
	"==": {opEq, opEq}, "!=": {opNe, opNe}, "<": {opLt, opLtU}, "<=": {opLe, opLeU}, ">": {opLt, opLtU}, ">=": {opLe, opLeU}}

var floatOps = map[string]op{"+": opFAdd, "-": opFSub, "*": opFMul, "/": opFDiv, "==": opFEq, "!=": opFNe, "<": opFLt, "<=": opFLe, ">": opFLt, ">=": opFLe}

func (g *gen) into(n *node, r int32) {
	top := g.top
	defer func() { g.top = top }()
	if n.t.lies() && n.op != nBad {
		g.whole(n, r)
		return
	}
	switch n.op {
	case nNum:
		g.emit(ins{op: opImm, a: r, imm: n.i})
	case nReal:
		g.emit(ins{op: opImm, a: r, imm: int64(math.Float64bits(n.f))})
	case nText:
		g.address(g.symbol(n.s), r)
	case nVar:
		if g.inReg(n) {
			if n.s.reg != r {
				g.emit(ins{op: opMov, a: r, b: n.s.reg})
			}
			return
		}
		if n.s.what == isFunc {
			g.f.rel = append(g.f.rel, reloc{int64(g.emit(ins{op: opData, a: r})), n.s, 0})
			return
		}
		s := g.symbol(n.s)
		g.load(n.t, r, s.reg, s.off)
	case nMember:
		s := g.addr(n)
		if n.b != nil {
			g.loadBits(n, s, r)
			return
		}
		g.load(n.t, r, s.reg, s.off)
	case nDeref, nMake:
		if n.t.kind == kVoid {
			g.val(n.a)
			return
		}
		s := g.addr(n)
		g.load(n.t, r, s.reg, s.off)
	case nAddr:
		if n.a.op == nVar && n.a.s.what == isFunc {
			g.f.rel = append(g.f.rel, reloc{int64(g.emit(ins{op: opData, a: r})), n.a.s, 0})
			return
		}
		g.address(g.addr(n.a), r)
	case nBin:
		g.binary(n.word, n.a.t, n.a, n.b, r)
	case nNeg:
		if n.t.floating() {
			g.emit(ins{op: opFNeg, a: r, b: g.val(n.a)})
			return
		}
		g.emit(ins{op: opNeg, a: r, b: g.val(n.a), sh: cutOf(n.t)})
	case nFlip:
		g.emit(ins{op: opFlip, a: r, b: g.val(n.a), sh: cutOf(n.t)})
	case nNot:
		g.truth(n.a, r)
		g.emit(ins{op: opNot, a: r, b: r})
	case nCast:
		g.convert(n, r)
	case nSet:
		g.set(n, r)
	case nSetOp, nPost:
		g.setOp(n, r)
	case nCond:
		no, end := g.label(), g.label()
		g.cond(n.a, false, no)
		g.into(n.b, r)
		g.jump(ins{op: opJmp}, end)
		g.here(no)
		g.into(n.c, r)
		g.here(end)
	case nAnd, nOr:
		no, end := g.label(), g.label()
		g.cond(n, false, no)
		g.emit(ins{op: opImm, a: r, imm: 1})
		g.jump(ins{op: opJmp}, end)
		g.here(no)
		g.emit(ins{op: opImm, a: r})
		g.here(end)
	case nComma:
		g.val(n.a)
		g.into(n.b, r)
	case nCall:
		g.call(n, r)
	case nBlock:
		g.blockInto(n, r)
	case nVaArg:
		a, p := g.val(n.a), g.tmp()
		g.emit(ins{op: opLd64, a: p, b: a})
		q := g.tmp()
		g.emit(ins{op: opAddI, a: q, b: p, imm: 8})
		g.emit(ins{op: opSt64, a: q, b: a})
		g.load(pick(n.t.kind == kFloat, doubleT, n.t), r, p, 0)
	case nMissing:
		if n.word == "varargs" && g.varargs > 0 {
			g.emit(ins{op: opMov, a: r, b: g.varargs})
			return
		}
		g.emit(ins{op: opTrap})
	default:
		g.emit(ins{op: opTrap})
	}
}

func (g *gen) blockInto(n *node, r int32) {
	l := n.a.l
	for i, s := range l {
		if i == len(l)-1 && s.op == sExpr && s.a != nil && n.t.kind != kVoid {
			g.into(s.a, r)
			return
		}
		g.stmt(s)
	}
}

// whole is for what lies in memory: r is where it is.
func (g *gen) whole(n *node, r int32) {
	switch n.op {
	case nVar, nMember, nDeref, nMake:
		g.address(g.addr(n), r)
	case nSet:
		to := g.address(g.addr(n.a), -1)
		from := g.val(n.b)
		g.emit(ins{op: opCopy, a: to, b: from, imm: n.t.width()})
		g.emit(ins{op: opMov, a: r, b: to})
	case nCond:
		no, end := g.label(), g.label()
		g.cond(n.a, false, no)
		g.into(n.b, r)
		g.jump(ins{op: opJmp}, end)
		g.here(no)
		g.into(n.c, r)
		g.here(end)
	case nComma:
		g.val(n.a)
		g.into(n.b, r)
	case nCall:
		g.call(n, r)
	case nBlock:
		g.blockInto(n, r)
	case nVaArg:
		a, p := g.val(n.a), g.tmp()
		g.emit(ins{op: opLd64, a: p, b: a})
		g.emit(ins{op: opLd64, a: r, b: p})
		g.emit(ins{op: opAddI, a: p, b: p, imm: 8})
		g.emit(ins{op: opSt64, a: p, b: a})
	default:
		if n.t.wide() {
			g.wide(n, r)
			return
		}
		g.emit(ins{op: opTrap})
	}
}

// wide works out numbers of 128 bits, each in memory of its own.
func (g *gen) wide(n *node, r int32) {
	at := g.room(16, 16)
	to := g.tmp()
	g.emit(ins{op: opLea, a: to, imm: at})
	u := pick[uint8](n.t.unsigned(), 1, 0)
	switch n.op {
	case nNum:
		x := g.tmp()
		g.emit(ins{op: opImm, a: x, imm: n.i})
		g.emit(ins{op: opWideOf, a: to, b: x})
	case nCast:
		if a := n.a; a.t.wide() {
			g.emit(ins{op: opCopy, a: to, b: g.val(a), imm: 16})
		} else if a.t.floating() {
			g.emit(ins{op: opWideOfF, a: to, b: g.val(a)})
		} else {
			g.emit(ins{op: opWideOf, a: to, b: g.val(a), sh: pick[uint8](a.t.unsigned(), 1, 0)})
		}
	case nBin:
		a := g.val(n.a)
		b := g.val(n.b)
		g.emit(ins{op: opWide, a: to, b: a, c: b, sh: u, imm: int64(wideOp(n.word))})
	case nNeg, nFlip:
		g.emit(ins{op: opWide, a: to, b: g.val(n.a), c: 0, sh: u, imm: pick[int64](n.op == nNeg, '_', '~')})
	case nSetOp, nPost:
		p := g.address(g.addr(n.a), -1)
		if n.op == nPost {
			g.emit(ins{op: opCopy, a: to, b: p, imm: 16})
		}
		b := g.val(n.b)
		if !n.b.t.wide() && n.word != "<<" && n.word != ">>" {
			q := g.tmp()
			g.emit(ins{op: opLea, a: q, imm: g.room(16, 16)})
			g.emit(ins{op: opWideOf, a: q, b: b, sh: pick[uint8](n.b.t.unsigned(), 1, 0)})
			b = q
		}
		g.emit(ins{op: opWide, a: p, b: p, c: b, sh: u, imm: int64(wideOp(n.word))})
		if n.op == nSetOp {
			g.emit(ins{op: opCopy, a: to, b: p, imm: 16})
		}
	default:
		g.emit(ins{op: opTrap})
	}
	g.emit(ins{op: opMov, a: r, b: to})
}

// wideOp is a letter for an operation.
func wideOp(w string) byte {
	switch w {
	case "<<":
		return 'l'
	case ">>":
		return 'r'
	case "==":
		return '='
	case "!=":
		return '!'
	case "<=":
		return 'L'
	case ">=":
		return 'G'
	}
	return w[0]
}

func (g *gen) binary(w string, t *typ, a, b *node, r int32) {
	switch {
	case t.wide():
		x := g.val(a)
		g.emit(ins{op: opWide, a: r, b: x, c: g.val(b), sh: pick[uint8](t.unsigned(), 1, 0), imm: int64(wideOp(w))})
		return
	case t.floating():
		x := g.val(a)
		y := g.val(b)
		if w == ">" || w == ">=" {
			x, y = y, x
		}
		g.emit(ins{op: floatOps[w], a: r, b: x, c: y, sh: pick[uint8](t.kind == kFloat, 1, 0)})
		return
	}
	o := binaryOps[w][pick(t.unsigned(), 1, 0)]
	x := g.hold(a, b)
	if b.op == nNum && o >= opAdd && o <= opShrU {
		g.emit(ins{op: o - opAdd + opAddI, a: r, b: x, imm: b.i, sh: cutOf(t)})
		return
	}
	y := g.val(b)
	if w == ">" || w == ">=" {
		x, y = y, x
	}
	g.emit(ins{op: o, a: r, b: x, c: y, sh: cutOf(t)})
}

// hold is val, in a register of its own if what comes next may change it.
func (g *gen) hold(n, next *node) int32 {
	r := g.val(n)
	if n.op == nVar && g.changes(next) {
		c := g.tmp()
		g.emit(ins{op: opMov, a: c, b: r})
		return c
	}
	return r
}

// changes reports whether n sets anything. The same part can be in it twice, and in that another.
func (g *gen) changes(n *node) bool {
	if n == nil {
		return false
	}
	g.step(8)
	switch n.op {
	case nSet, nSetOp, nPost, nBlock:
		return true
	case nNum, nReal, nVar, nText:
		return false
	}
	if g.changes(n.a) || g.changes(n.b) || g.changes(n.c) {
		return true
	}
	for _, x := range n.l {
		if g.changes(x) {
			return true
		}
	}
	return false
}

func (g *gen) convert(n *node, r int32) {
	from, to := n.a.t, n.t
	if to.kind == kVoid {
		g.val(n.a)
		return
	}
	if from.wide() {
		g.emit(ins{op: pick(to.floating(), opWideToF, opWideTo), a: r, b: g.val(n.a), sh: pick[uint8](from.unsigned(), 1, 0)})
		g.cutTo(to, r)
		return
	}
	switch {
	case to.floating() && from.floating():
		if to.kind == kFloat && from.kind != kFloat {
			g.emit(ins{op: opFRound, a: r, b: g.val(n.a)})
			return
		}
		g.into(n.a, r)
	case to.floating():
		g.emit(ins{op: pick(from.unsigned(), opToFU, opToF), a: r, b: g.val(n.a), sh: pick[uint8](to.kind == kFloat, 1, 0)})
	case from.floating() && to.kind == kBool:
		g.emit(ins{op: opFBool, a: r, b: g.val(n.a)})
	case from.floating():
		g.emit(ins{op: pick(to.unsigned() && to.size == 8, opOfFU, opOfF), a: r, b: g.val(n.a)})
		g.cutTo(to, r)
	case to.kind == kBool:
		g.emit(ins{op: opBool, a: r, b: g.val(n.a)})
	default:
		if to.size == 8 || to.size > from.size && (!to.unsigned() || from.unsigned()) || to.size == from.size && to.unsigned() == from.unsigned() {
			g.into(n.a, r)
			return
		}
		v := g.val(n.a)
		g.emit(ins{op: extend(to), a: r, b: v})
	}
}

func extend(t *typ) op {
	switch t.kind {
	case kChar, kSChar:
		return opS8
	case kUChar:
		return opU8
	case kShort:
		return opS16
	case kUShort:
		return opU16
	case kInt:
		return opS32
	case kUInt:
		return opU32
	case kBool:
		return opBool
	}
	return opMov
}

func (g *gen) cutTo(t *typ, r int32) {
	if o := extend(t); o != opMov && t.whole() {
		g.emit(ins{op: o, a: r, b: r})
	}
}

func (g *gen) set(n *node, r int32) {
	a, b := n.a, n.b
	if g.inReg(a) {
		g.into(b, a.s.reg)
		if r != a.s.reg {
			g.emit(ins{op: opMov, a: r, b: a.s.reg})
		}
		return
	}
	if a.t.kind == kArray { // from a text, or a compound literal
		s := g.address(g.addr(a), -1)
		size := int64(len(b.word)) + b.t.of.width()
		if b.op != nText {
			size = b.t.width()
		}
		g.emit(ins{op: opCopy, a: s, b: g.address(g.addr(b), -1), imm: min(size, a.t.width())})
		return
	}
	s := g.addr(a)
	g.into(b, r)
	if a.op == nMember && a.b != nil {
		g.storeBits(a, s, r)
		if w := a.b.i & 255; w < 64 { // it is worth what fits
			g.emit(ins{op: opShlI, a: r, b: r, imm: 64 - w})
			g.emit(ins{op: pick(a.t.unsigned(), opShrUI, opShrI), a: r, b: r, imm: 64 - w})
		}
		return
	}
	g.store(a.t, r, s.reg, s.off)
}

// setOp does a op= b in the type of c, and leaves the new value in r, or the old one for a++.
func (g *gen) setOp(n *node, r int32) {
	a, t := n.a, n.c.t
	from := a.t.plain()
	if from.kind == kPtr {
		t = longT
	}
	calc := func(v, to int32) { // to = v op b
		x := v
		if from.arith() && t.kind != from.kind {
			c := &node{op: nCast, t: t, a: &node{op: nVar, t: from, s: &sym{t: from, reg: v, unit: -1}}}
			x = g.tmp()
			g.convert(c, x)
		}
		it := &node{op: nVar, t: t, s: &sym{t: t, reg: x, unit: -1}}
		if t.wide() {
			g.emit(ins{op: opTrap})
			return
		}
		if from.arith() && t.kind != from.kind {
			y := g.tmp()
			g.binary(n.word, t, it, n.b, y)
			g.convert(&node{op: nCast, t: from, a: &node{op: nVar, t: t, s: &sym{t: t, reg: y, unit: -1}}}, to)
			return
		}
		g.binary(n.word, t, it, n.b, to)
	}
	if g.inReg(a) {
		v := a.s.reg
		if n.op == nPost && r != v {
			g.emit(ins{op: opMov, a: r, b: v})
		}
		calc(v, v)
		if n.op == nSetOp && r != v {
			g.emit(ins{op: opMov, a: r, b: v})
		}
		return
	}
	s := g.addr(a)
	bits := a.op == nMember && a.b != nil
	v := r
	if n.op == nSetOp {
		v = g.tmp()
	}
	w := v
	if n.op == nPost {
		w = g.tmp()
	}
	if g.changes(n.b) { // the other side comes first
		x := g.val(n.b)
		c := *n
		c.b = &node{op: nVar, t: n.b.t, s: &sym{t: n.b.t, reg: x, unit: -1}}
		n = &c
	}
	if bits {
		g.loadBits(a, s, v)
	} else {
		g.load(from, v, s.reg, s.off)
	}
	calc(v, w)
	if bits {
		g.storeBits(a, s, w)
	} else {
		g.store(from, w, s.reg, s.off)
	}
	if n.op == nSetOp && r != w {
		g.emit(ins{op: opMov, a: r, b: w})
	}
}

// truth leaves 0 or 1 in r.
func (g *gen) truth(n *node, r int32) {
	if n.t.wide() {
		z := g.val(&node{op: nNum, t: n.t})
		g.emit(ins{op: opWide, a: r, b: g.val(n), c: z, imm: '!'})
		return
	}
	g.emit(ins{op: pick(n.t.floating(), opFBool, opBool), a: r, b: g.val(n)})
}

// cond jumps to l if n is as sense says.
func (g *gen) cond(n *node, sense bool, l int) {
	top := g.top
	defer func() { g.top = top }()
	switch n.op {
	case nNum:
		if (n.i != 0) == sense {
			g.jump(ins{op: opJmp}, l)
		}
		return
	case nNot:
		g.cond(n.a, !sense, l)
		return
	case nAnd, nOr:
		if (n.op == nOr) == sense {
			g.cond(n.a, sense, l)
			g.cond(n.b, sense, l)
			return
		}
		past := g.label()
		g.cond(n.a, !sense, past)
		g.cond(n.b, sense, l)
		g.here(past)
		return
	case nBin:
		if binding[n.word] != 7 && binding[n.word] != 8 || n.a.t.lies() || n.a.t.floating() {
			break
		}
		w := n.word
		if !sense {
			w = map[string]string{"==": "!=", "!=": "==", "<": ">=", ">=": "<", ">": "<=", "<=": ">"}[w]
		}
		u := n.a.t.unsigned()
		x := g.hold(n.a, n.b)
		if n.b.op == nNum && (!u || w == "==" || w == "!=") {
			g.jump(ins{op: map[string]op{"==": opJEqI, "!=": opJNeI, "<": opJLtI, "<=": opJLeI, ">": opJGtI, ">=": opJGeI}[w], b: x, imm: n.b.i}, l)
			return
		}
		y := g.val(n.b)
		if w == ">" || w == ">=" {
			x, y = y, x
		}
		o := map[string]op{"==": opJEq, "!=": opJNe, "<": opJLt, "<=": opJLe, ">": opJLt, ">=": opJLe}[w]
		if u && o == opJLt {
			o = opJLtU
		} else if u && o == opJLe {
			o = opJLeU
		}
		g.jump(ins{op: o, b: x, c: y}, l)
		return
	}
	r := int32(0)
	if n.t.floating() || n.t.wide() {
		r = g.tmp()
		g.truth(n, r)
	} else {
		r = g.val(n)
	}
	g.jump(ins{op: pick(sense, opJnz, opJz), b: r}, l)
}

func (g *gen) call(n *node, r int32) {
	t := n.a.t.of
	base := g.tmp()
	f := int32(0)
	direct := n.a.op == nAddr && n.a.a.op == nVar && n.a.a.s.what == isFunc
	if !direct {
		f = g.tmp()
		g.into(n.a, f)
		base = g.tmp()
	}
	count := int32(0)
	arg := func() int32 {
		count++
		return g.tmp()
	}
	if t.of.lies() {
		g.emit(ins{op: opLea, a: arg(), imm: g.room(t.of.width(), t.of.edge())})
	}
	fixed := len(n.l)
	if t.dots {
		fixed = min(len(t.params), fixed)
	}
	// the last argument is worked out first, as gcc does here
	to := make([]int32, fixed)
	for i := range to {
		to[i] = arg()
	}
	if t.dots {
		at, list := g.room(int64(len(n.l)-fixed)*8, 8), arg()
		for i := len(n.l) - 1; i >= fixed; i-- {
			top := g.top
			v := g.val(n.l[i])
			g.emit(ins{op: opSt64, a: v, b: 0, imm: at + int64(i-fixed)*8})
			g.top = top
		}
		g.emit(ins{op: opLea, a: list, imm: at})
	}
	for i := fixed - 1; i >= 0; i-- {
		g.into(n.l[i], to[i])
	}
	i := ins{op: opCallR, a: r, b: base, c: count, imm: int64(f)}
	if t.old {
		i.sh = 1
	}
	if direct {
		i.op = opCall
	}
	at := g.emit(i)
	if direct {
		g.f.rel = append(g.f.rel, reloc{int64(at), n.a.a.s, 0})
	}
}

func (g *gen) stmt(n *node) {
	if n == nil {
		return
	}
	top := g.top
	if n.op == sBlock || n.op == sLoop || n.op == sIf || n.op == sSwitch {
		top = g.top
	}
	defer func() { g.top = top }()
	switch n.op {
	case sExpr:
		if n.a != nil {
			g.drop(n.a)
		}
	case sInit:
		for _, x := range n.l {
			if x.op == nZero {
				s := g.address(g.addr(x.a), -1)
				g.emit(ins{op: opZero, a: s, imm: x.t.width()})
				continue
			}
			g.drop(x)
			g.top = top
		}
	case sRoom:
		for _, x := range n.l {
			g.drop(x)
		}
		s := n.s
		s.unit, s.addr = -1, true
		s.reg = g.variable()
		g.f.guard = true
		g.emit(ins{op: opRoom, a: s.reg, b: g.val(n.a)})
	case sBlock:
		sp := int32(-1)
		for _, s := range n.l {
			if s.op == sBlock && s.word == "same" && len(s.l) > 0 && s.l[0].op == sRoom && sp < 0 {
				sp = g.variable()
				g.emit(ins{op: opStack, a: sp})
			}
		}
		for _, s := range n.l {
			g.stmt(s)
		}
		if sp >= 0 {
			g.emit(ins{op: opUnstack, b: sp})
		}
	case sIf:
		no, end := g.label(), g.label()
		g.cond(n.a, false, no)
		g.stmt(n.b)
		if n.c != nil {
			g.jump(ins{op: opJmp}, end)
		}
		g.here(no)
		g.stmt(n.c)
		g.here(end)
	case sLoop:
		body, next, test, end := g.label(), g.label(), g.label(), g.label()
		if !n.post && n.a != nil {
			g.jump(ins{op: opJmp}, test)
		}
		g.here(body)
		g.breaks, g.goes = append(g.breaks, end), append(g.goes, next)
		g.stmt(n.c)
		g.breaks, g.goes = g.breaks[:len(g.breaks)-1], g.goes[:len(g.goes)-1]
		g.here(next)
		if n.b != nil {
			g.drop(n.b)
		}
		g.here(test)
		if n.a == nil {
			g.jump(ins{op: opJmp}, body)
		} else {
			g.cond(n.a, true, body)
		}
		g.here(end)
	case sSwitch:
		v := g.val(n.a)
		end := g.label()
		other := end
		m := map[int64]int32{}
		for _, c := range n.l {
			l := g.label()
			c.t = &typ{n: int64(l)}
			if c.word == "default" {
				other = l
				continue
			}
			for i := c.i; i <= int64(c.f) && len(m) < 200_000; i++ {
				g.take(jumpSize)
				g.step(50)
				m[i] = int32(l)
			}
		}
		g.f.jumps = append(g.f.jumps, m)
		g.jump(ins{op: opSwitch, b: v, imm: int64(len(g.f.jumps) - 1)}, other)
		goes := end
		if len(g.goes) > 0 {
			goes = g.goes[len(g.goes)-1]
		}
		g.breaks, g.goes = append(g.breaks, end), append(g.goes, goes)
		g.stmt(n.c)
		g.breaks, g.goes = g.breaks[:len(g.breaks)-1], g.goes[:len(g.goes)-1]
		g.here(end)
	case sCase:
		g.here(int(n.t.n))
		g.stmt(n.c)
	case sLabel:
		g.here(g.name(n.word))
		g.stmt(n.c)
	case sGoto:
		if n.a != nil { // where an address of a label says
			m := map[int64]int32{}
			for w, i := range g.f.places {
				g.take(jumpSize)
				m[i] = int32(g.name(w))
			}
			g.f.jumps = append(g.f.jumps, m)
			other := g.label()
			g.jump(ins{op: opSwitch, b: g.val(n.a), imm: int64(len(g.f.jumps) - 1)}, other)
			g.here(other)
			g.emit(ins{op: opTrap})
			return
		}
		g.jump(ins{op: opJmp}, g.name(n.word))
	case sBreak:
		g.jump(ins{op: opJmp}, g.breaks[len(g.breaks)-1])
	case sContinue:
		g.jump(ins{op: opJmp}, g.goes[len(g.goes)-1])
	case sReturn:
		if n.a == nil || g.ret.kind == kVoid {
			if n.a != nil {
				g.drop(n.a)
			}
			g.emit(ins{op: opRetN})
			return
		}
		v := g.val(n.a)
		if g.ret.lies() {
			g.emit(ins{op: opCopy, a: 1, b: v, imm: g.ret.width()})
			v = 1
		}
		g.emit(ins{op: opRet, b: v})
	default:
		g.emit(ins{op: opTrap})
	}
}

// jumpSize is of a place in the table of a switch.
const jumpSize = 32

func (g *gen) name(s string) int {
	l, ok := g.named[s]
	if !ok {
		l = g.label()
		g.named[s] = l
	}
	return l
}

// drop works n out for what it does. x++ becomes ++x.
func (g *gen) drop(n *node) {
	if n.op == nPost {
		c := *n
		c.op = nSetOp
		n = &c
	}
	if n.op == nVar {
		return
	}
	if (n.op == nSet || n.op == nSetOp) && g.inReg(n.a) && !n.t.lies() {
		g.into(n, n.a.s.reg)
		return
	}
	g.val(n)
}

func realBits(f float64, t *typ) int64 {
	if t.kind == kFloat {
		return int64(math.Float32bits(float32(f)))
	}
	return int64(math.Float64bits(f))
}
