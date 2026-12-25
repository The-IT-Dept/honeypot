package pl

import (
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
)

// All that a program is in the middle of is in frames, blocks, stack and undo, none of it on the stack of Go: a fork
// copies them, and the child goes on where the parent was.
type (
	frame struct {
		p       *proto
		pc      int
		pad     []any
		args    *arr
		want    byte
		sub     *code
		line    int
		blocks  []block
		sp      int
		marks   int
		undo    int
		m       *found
		nested  bool // Go code waits for its end
		discard bool // nobody wants what it gives: a signal handler
		unit    bool // a file or the text of an eval
		require string
		pkg     string
	}
	block struct {
		loop *loopInfo // or nil
		eval int       // where to go on after a die, or 0
		want byte
		sp   int
		mark int
		undo int
		it   *iter
		m    *found
	}
	// iter is where a foreach, a map or a grep has got to.
	iter struct {
		of     *arr
		l      []any
		i      int
		lo, hi int64
		rng    bool
		out    []any
		g      *glob
		slot   int
	}
	// undo puts back what local or a loop has replaced.
	undo struct {
		kind byte
		g    *glob
		c    *cell
		v    any
		h    *hash
		k    string
		pad  []any
		i    int
	}
)

type (
	died        struct{ v any }      // die
	leave       struct{ status int } // exit
	gone        struct{ status int } // the process has ended, and nothing more is to be done
	outOfMemory struct{}
	pushed      struct{} // what a function gives that has put a frame there, or its result on the stack itself
	lastStat    struct{}
)

const (
	maxDepth  = 25_000 // subs in subs
	maxNest   = 100    // and those that Go code has called
	quick     = 40_000_000
	slowStep  = 2_000_000
	slowPause = 60 * time.Millisecond
)

func (in *Interp) push(v any) { in.stack = append(in.stack, v) }

func (in *Interp) pop() any {
	n := len(in.stack) - 1
	v := in.stack[n]
	in.stack[n] = nil
	in.stack = in.stack[:n]
	return v
}

func (in *Interp) top() any { return in.stack[len(in.stack)-1] }

// value takes a value off the stack, that of the variable if one is there.
func (in *Interp) value() any {
	v := in.pop()
	if c, ok := v.(*cell); ok {
		return in.get(c)
	}
	return v
}

func (in *Interp) popCell() *cell {
	v := in.pop()
	if c, ok := v.(*cell); ok {
		return c
	}
	return &cell{v: v}
}

// list takes what is above the last mark off the stack. The slice is part of the stack: use it before anything is pushed.
func (in *Interp) list() []any {
	n := in.mark()
	l := in.stack[n:]
	in.stack = in.stack[:n]
	if len(in.over) > 0 { // to have the text of an object may run a sub, which uses the stack
		return in.keep(l)
	}
	return l
}

func (in *Interp) mark() int {
	n := in.marks[len(in.marks)-1]
	in.marks = in.marks[:len(in.marks)-1]
	return n
}

// want is what an instruction is asked for.
func (in *Interp) want(b int) byte {
	if byte(b) == wDyn { //nolint:gosec // it is a w constant
		return in.f.want
	}
	return byte(b) //nolint:gosec // as above
}

// give puts the result of a function where it belongs.
func (in *Interp) give(v any, want byte) {
	switch v := v.(type) {
	case pushed:
		return
	case lst:
		switch want {
		case wList:
			in.stack = append(in.stack, v...)
		case wScalar:
			if len(v) == 0 {
				in.push(nil)
			} else {
				in.push(in.plain(v[len(v)-1]))
			}
		}
		return
	}
	if want != wVoid {
		in.push(v)
	}
}

// step counts work, and once in a while looks whether the program is to go on.
func (in *Interp) step(n int) {
	if in.ticks += n; in.ticks >= 1024 || budget.Tight() {
		in.tick()
	}
}

func (in *Interp) tick() {
	before := in.steps
	in.steps += int64(in.ticks)
	in.ticks = 0
	if budget.Rest(in.os.Ctx) != nil {
		panic(gone{130})
	}
	if in.steps > quick && before/slowStep != in.steps/slowStep { // a loop without end goes on, but costs little
		in.os.Sleep(slowPause)
		if budget.Rest(in.os.Ctx) != nil {
			panic(gone{130})
		}
	}
}

// loop runs until what it was begun for is done.
func (in *Interp) loop() {
	for !in.done {
		f := in.f
		i := &f.p.ins[f.pc]
		f.pc++
		if in.ticks++; in.ticks >= 1024 {
			in.tick()
		}
		in.making = 0
		i.f(in, i)
	}
	in.done = false
}

// run is loop with what die does: it goes on after the eval that the program is in, if that is above base.
func (in *Interp) run(base int) {
	nest, held := in.nest, in.held
	for !in.try(base) {
		in.nest, in.held, in.done = nest, held, false
	}
}

func (in *Interp) try(base int) (ok bool) {
	defer func() {
		if ok {
			return
		}
		e := recover()
		d, is := e.(*died)
		if !is || !in.catch(base, d.v) {
			panic(e)
		}
	}()
	in.loop()
	return true
}

// catch finds the eval that a die ends.
func (in *Interp) catch(base int, v any) bool {
	for n := len(in.frames) - 1; n >= base; n-- {
		f := in.frames[n]
		for b := len(f.blocks) - 1; b >= 0; b-- {
			if f.blocks[b].eval == 0 {
				continue
			}
			for len(in.frames)-1 > n {
				in.dropFrame()
			}
			k := f.blocks[b]
			in.unwind(b)
			f.pc = k.eval
			in.set(in.at.scalar(), v)
			if w := k.want; w == wScalar || w == wDyn && f.want == wScalar {
				in.push(nil)
			}
			return true
		}
		if f.nested {
			return false
		}
	}
	return false
}

// unwind ends the blocks of the frame from the one numbered b on.
func (in *Interp) unwind(b int) {
	k := &in.f.blocks[b]
	in.restore(k.undo)
	clear(in.stack[min(k.sp, len(in.stack)):])
	in.stack = in.stack[:k.sp]
	in.marks = in.marks[:k.mark]
	in.m = k.m
	clear(in.f.blocks[b:])
	in.f.blocks = in.f.blocks[:b]
}

// endBlock is unwind for a block that has come to its end, and leaves l, which is part of the stack, on it.
func (in *Interp) endBlock(b int, l []any) {
	sp, top := in.f.blocks[b].sp, len(in.stack)
	in.f.blocks[b].sp = top
	in.unwind(b)
	in.stack = append(in.stack[:sp], l...)
	if n := len(in.stack); n < top {
		clear(in.stack[n:top])
	}
}

func (in *Interp) block(k block) {
	k.sp, k.mark, k.undo, k.m = len(in.stack), len(in.marks), len(in.undo), in.m
	in.f.blocks = append(in.f.blocks, k)
}

// restore undoes what local did, back to the first n.
func (in *Interp) restore(n int) {
	for len(in.undo) > n {
		u := in.undo[len(in.undo)-1]
		in.undo[len(in.undo)-1] = undo{}
		in.undo = in.undo[:len(in.undo)-1]
		switch u.kind {
		case '$':
			u.g.sv = u.c
		case 'v': // a variable with something special about it keeps its place
			in.set(u.c, u.v)
		case '@':
			u.g.av, _ = u.v.(*arr)
		case '%':
			u.g.hv, _ = u.v.(*hash)
		case '*':
			*u.g = *u.v.(*glob)
		case 'h':
			if u.c == nil {
				in.hashDelete(u.h, u.k)
			} else {
				u.h.put(u.k, u.c)
				in.changed(u.h, u.k)
			}
		case 'a':
			if a := u.v.(*arr); u.i < len(a.l) {
				a.l[u.i] = u.c
			}
		case 'p':
			u.pad[u.i] = u.v
		case 'f':
			in.out = u.g
		}
	}
}

func (in *Interp) enter(f *frame) {
	if len(in.frames) >= maxDepth {
		panic(outOfMemory{})
	}
	in.charge(200 + 16*len(f.pad))
	f.sp, f.marks, f.undo, f.m = len(in.stack), len(in.marks), len(in.undo), in.m
	in.frames = append(in.frames, f)
	in.f = f
}

// dropFrame ends the frame that runs, without a result.
func (in *Interp) dropFrame() {
	f := in.f
	in.restore(f.undo)
	clear(in.stack[min(f.sp, len(in.stack)):])
	in.stack = in.stack[:f.sp]
	in.marks = in.marks[:f.marks]
	in.m = f.m
	in.frames[len(in.frames)-1] = nil
	in.frames = in.frames[:len(in.frames)-1]
	if in.f = nil; len(in.frames) > 0 {
		in.f = in.frames[len(in.frames)-1]
	}
	if f.nested || in.f == nil {
		in.done = true
	}
}

// results takes what is on the stack from n on as the values that something gives; none of it is a variable any more.
func (in *Interp) results(n int, want byte) []any {
	l := in.stack[n:]
	switch want {
	case wVoid:
		return nil
	case wScalar:
		if len(l) == 0 {
			return []any{nil}
		}
		l = l[len(l)-1:]
	}
	for i, v := range l {
		if c, ok := v.(*cell); ok {
			l[i] = in.get(c)
		}
	}
	return l
}

// put moves values to the end of the stack, which is where they may have been cut off.
func (in *Interp) put(l []any) {
	in.stack = append(in.stack, l...)
}

// opRet is the end of a sub: what is above the frame's place on the stack is what it gives.
func opRet(in *Interp, _ *ins) {
	if in.late() {
		return
	}
	f := in.f
	in.finish(in.results(f.sp, f.want))
}

func (in *Interp) finish(l []any) {
	f := in.f
	sp := f.sp
	in.restore(f.undo)
	if f.require != "" && (len(l) == 0 || !in.truth(l[len(l)-1])) {
		in.dropFrame()
		in.die(f.require + " did not return a true value")
	}
	in.marks = in.marks[:f.marks]
	in.m = f.m
	in.frames[len(in.frames)-1] = nil
	in.frames = in.frames[:len(in.frames)-1]
	if in.f = nil; len(in.frames) > 0 {
		in.f = in.frames[len(in.frames)-1]
	}
	in.stack = in.stack[:sp]
	if !f.discard {
		in.put(l)
	}
	if f.nested || in.f == nil {
		in.done = true
	}
}

// opReturn ends the sub, or the eval that it is in.
func opReturn(in *Interp, _ *ins) {
	if in.late() {
		return
	}
	f := in.f
	n := in.mark()
	for b := len(f.blocks) - 1; b >= 0; b-- {
		if k := &f.blocks[b]; k.eval > 0 {
			w := k.want
			if w == wDyn {
				w = f.want
			}
			l := in.results(n, w)
			pc := k.eval
			in.endBlock(b, l)
			in.set(in.at.scalar(), "")
			f.pc = pc
			return
		}
	}
	in.finish(in.results(n, f.want))
}

func opScope(in *Interp, _ *ins) { in.block(block{}) }

func opUnscope(in *Interp, i *ins) {
	if in.late() { // before a local $SIG{ALRM} is gone
		return
	}
	b := len(in.f.blocks) - 1
	k := &in.f.blocks[b]
	l := in.results(k.sp, in.want(i.b))
	in.endBlock(b, l)
}

func opLoop(in *Interp, i *ins) { in.block(block{loop: i.x.(*loopInfo)}) }

// opLeave ends a loop that has run to its end. A bare block may have left what it gives.
func opLeave(in *Interp, _ *ins) {
	b := len(in.f.blocks) - 1
	k := &in.f.blocks[b]
	var l []any
	if len(in.stack) > k.sp {
		l = in.results(k.sp, wList)
	}
	in.endBlock(b, l)
}

// opTick goes back to the start of a loop.
func opTick(in *Interp, i *ins) {
	in.f.pc = i.a
	in.signals()
}

func opLine(in *Interp, i *ins) {
	in.f.line = i.a
	in.signals()
}

func (in *Interp) jump(label, word string, to func(l *loopInfo) int, keep bool) {
	f := in.f
	for b := len(f.blocks) - 1; b >= 0; b-- {
		l := f.blocks[b].loop
		if l == nil || label != "" && l.label != label {
			continue
		}
		if keep {
			if b+1 < len(f.blocks) {
				in.unwind(b + 1)
			}
			k := &f.blocks[b]
			in.stack, in.marks = in.stack[:k.sp], in.marks[:k.mark]
		} else {
			in.unwind(b)
		}
		f.pc = to(l)
		return
	}
	if len(in.frames) > 1 && !f.nested && !f.unit { // out of the sub, as old programs do
		in.dropFrame()
		in.jump(label, word, to, keep)
		return
	}
	if label != "" {
		in.die("Label not found for \"" + word + " " + label + "\"")
	}
	in.die("Can't \"" + word + "\" outside a loop block")
}

func opNext(in *Interp, i *ins) {
	in.jump(i.s, "next", func(l *loopInfo) int { return l.next }, true)
}

func opLastLoop(in *Interp, i *ins) {
	in.jump(i.s, "last", func(l *loopInfo) int { return l.last }, false)
}

func opRedo(in *Interp, i *ins) {
	in.jump(i.s, "redo", func(l *loopInfo) int { return l.redo }, true)
}

func opPackage(in *Interp, i *ins) { in.f.pkg = i.s }

func opJump(in *Interp, i *ins) { in.f.pc = i.a }

func opFalse(in *Interp, i *ins) {
	if !in.truth(in.pop()) {
		in.f.pc = i.a
	}
}

func opTrue(in *Interp, i *ins) {
	if in.truth(in.pop()) {
		in.f.pc = i.a
	}
}

func opFalseKeep(in *Interp, i *ins) {
	if !in.truth(in.top()) {
		in.f.pc = i.a
	} else {
		in.pop()
	}
}

func opTrueKeep(in *Interp, i *ins) {
	if in.truth(in.top()) {
		in.f.pc = i.a
	} else {
		in.pop()
	}
}

func opDefinedKeep(in *Interp, i *ins) {
	if in.plain(in.top()) != nil {
		in.f.pc = i.a
	} else {
		in.pop()
	}
}

func opIfList(in *Interp, i *ins) {
	if in.f.want == wList {
		in.f.pc = i.a
	}
}

// opSpread has one value where maybe none is wanted.
func opSpread(in *Interp, i *ins) {
	if in.want(i.b) == wVoid {
		in.pop()
	}
}

func opNothing(in *Interp, _ *ins) {
	if in.f.want == wScalar {
		in.push(nil)
	}
}

func opPop(in *Interp, _ *ins)       { in.pop() }
func opMark(in *Interp, _ *ins)      { in.marks = append(in.marks, len(in.stack)) }
func opConst(in *Interp, i *ins)     { in.push(i.x) }
func opConstCell(in *Interp, i *ins) { in.push(in.consts[i.a]) }
func opDone(in *Interp, _ *ins)      { in.done = true }
func opEvalEnd(in *Interp, _ *ins) {
	if in.late() {
		return
	}
	b := len(in.f.blocks) - 1
	k := &in.f.blocks[b]
	w := k.want
	if w == wDyn {
		w = in.f.want
	}
	l := in.results(k.sp, w)
	in.endBlock(b, l)
	in.set(in.at.scalar(), "")
}

func opEval(in *Interp, i *ins) {
	in.block(block{eval: i.a, want: byte(i.b)}) //nolint:gosec // it is a w constant
}

// Calls.

// arguments makes @_ of what a call was given. Variables are themselves in it.
func (in *Interp) arguments(l []any) *arr {
	a := &arr{}
	if len(l) == 0 {
		return a
	}
	in.charge(48 * len(l))
	a.l = make([]*cell, len(l))
	for i, v := range l {
		if c, ok := v.(*cell); ok {
			a.l[i] = c
		} else {
			a.l[i] = &cell{v: v}
		}
	}
	return a
}

func opCall(in *Interp, i *ins) {
	g := in.globs[i.s]
	var c *code
	if g != nil {
		c = g.cv
	}
	if c == nil || c.forward {
		c = in.missingSub(i.s)
	}
	in.callOn(c, i, i.a == 1, 0)
}

func (in *Interp) missingSub(name string) *code {
	if c := in.autoload(name); c != nil {
		return c
	}
	in.die("Undefined subroutine &" + name + " called")
	return nil
}

func (in *Interp) autoload(name string) *code {
	at := strings.LastIndex(name, "::")
	c := in.method(name[:at], "AUTOLOAD")
	if c != nil {
		in.set(in.glob(c.pkg+"::AUTOLOAD").scalar(), name)
	}
	return c
}

func opCallRef(in *Interp, i *ins) {
	m := in.marks[len(in.marks)-1]
	f := in.stack[m-1]
	c := in.codeOf(in.plain(f), i.s)
	in.callOn(c, i, i.a == 1, 1)
}

// callOn calls c with the arguments above the mark. With share it gets the caller's own. The result goes to where they
// were, or below: there may be something more that belongs to the call.
func (in *Interp) callOn(c *code, i *ins, share bool, below int) {
	want := in.want(i.b)
	n := in.mark()
	l := in.stack[n:]
	in.stack = in.stack[:n-below]
	if c.native != nil {
		if share {
			l = nil
			if in.f.args != nil {
				for _, x := range in.f.args.l {
					l = append(l, x)
				}
			}
		} else {
			l = in.keep(l)
		}
		in.give(c.native(in, l, want), want)
		return
	}
	if c.constant {
		in.give(c.value, want)
		return
	}
	var args *arr
	if share {
		if args = in.f.args; args == nil {
			args = in.glob("main::_").array()
		}
	} else {
		args = in.arguments(l)
	}
	clear(l)
	in.start(c, args, want)
}

// keep copies a part of the stack that is to be used while the stack is.
func (in *Interp) keep(l []any) []any {
	in.charge(16 * len(l))
	return append([]any(nil), l...)
}

func (in *Interp) start(c *code, args *arr, want byte) *frame {
	if c.p == nil {
		in.die("Not a CODE reference")
	}
	f := &frame{p: c.p, args: args, want: want, sub: c, line: in.f.line, pkg: c.p.pkg}
	f.pad = make([]any, c.p.n)
	for i, k := range c.p.caps {
		f.pad[k.to] = c.caps[i]
	}
	in.enter(f)
	return f
}

// call runs a sub to its end, for Go code that wants the result. A fork in it is not possible.
func (in *Interp) call(c *code, args []any, want byte) []any {
	if c.native != nil {
		n := len(in.stack)
		in.give(c.native(in, args, want), want)
		return in.taken(n)
	}
	if c.constant {
		return []any{c.value}
	}
	n := len(in.stack)
	in.nested(func() {
		in.start(c, in.arguments(args), want).nested = true
	})
	return in.taken(n)
}

func (in *Interp) taken(n int) []any {
	l := append([]any(nil), in.stack[n:]...)
	clear(in.stack[n:])
	in.stack = in.stack[:n]
	return l
}

// nested runs what begin starts while Go code waits.
func (in *Interp) nested(begin func()) {
	if in.nest++; in.nest > maxNest {
		panic(outOfMemory{})
	}
	done, held := in.done, in.held
	in.held += in.making
	base := len(in.frames)
	in.done = false
	begin()
	in.run(base)
	in.done, in.held = done, held
	in.nest--
}

// inline runs instructions of the same sub up to an opDone and gives the value that they leave.
func (in *Interp) inline(pc int) any {
	f := in.f
	was := f.pc
	in.nested(func() { f.pc = pc })
	f.pc = was
	return in.value()
}

func (in *Interp) scalarOf(c *code, args ...any) any {
	l := in.call(c, args, wScalar)
	if len(l) == 0 {
		return nil
	}
	return in.plain(l[len(l)-1])
}

func opGoto(in *Interp, i *ins) {
	var c *code
	if i.s == "" {
		c = in.codeOf(in.value(), "main")
	} else if g := in.globs[i.s]; g != nil && g.cv != nil && !g.cv.forward {
		c = g.cv
	} else {
		in.die("Goto undefined subroutine &" + i.s)
	}
	f := in.f
	args, want, nested, discard := f.args, f.want, f.nested, f.discard
	if f.sub == nil {
		in.die("Can't goto subroutine outside a subroutine")
	}
	done := in.done
	in.dropFrame()
	in.done = done
	if in.f == nil {
		in.f = f
	}
	line := in.f.line
	if c.native != nil || c.constant {
		var l []any
		for _, x := range args.l {
			l = append(l, x)
		}
		in.give(c.native(in, l, want), want)
		if nested {
			in.done = true
		}
		return
	}
	g := in.start(c, args, want)
	g.nested, g.discard, g.line = nested, discard, line
}

// opClosure makes a sub of the text of one, with the variables around it.
func opClosure(in *Interp, i *ins) {
	p := i.x.(*proto)
	in.charge(160 + 16*len(p.caps))
	in.push(&code{pkg: i.s, p: p, caps: in.captured(p, in.f.pad)})
}

// captured are the variables that a sub takes from pad, or from the file that they are in. They come into being if the
// program has not come to their my yet.
func (in *Interp) captured(p *proto, pad []any) []any {
	if len(p.caps) == 0 {
		return nil
	}
	caps := make([]any, len(p.caps))
	for i, k := range p.caps {
		from := pad
		if k.unit != nil {
			if from = in.units[k.unit]; from == nil && k.unit.once && !in.kin { // what is in the text itself, all forks have in common
				from = k.unit.pad
			}
		}
		if k.from >= len(from) {
			caps[i] = fresh(k.sigil)
			continue
		}
		if from[k.from] == nil {
			from[k.from] = fresh(k.sigil)
		}
		caps[i] = from[k.from]
	}
	return caps
}

func fresh(sigil byte) any {
	switch sigil {
	case '@':
		return &arr{fresh: true}
	case '%':
		h := newHash()
		h.fresh = true
		return h
	}
	return &cell{fresh: true}
}

// die ends the program, or the eval that it is in, with a message that says where.
func (in *Interp) die(s string) {
	panic(&died{s + in.where()})
}

// where is the end of a message.
func (in *Interp) where() string {
	file, line := in.file, 0
	if in.f != nil {
		file, line = in.f.p.file, in.f.line
	}
	if line == 0 && file == "" { // a module given with -M
		return ".\n"
	}
	return " at " + file + " line " + strconv.Itoa(line) + in.lastRead() + ".\n"
}

func (in *Interp) lastRead() string {
	if g := in.read; g != nil && g.io != nil && g.io.lines > 0 {
		name := g.name
		if name == "" {
			name = "__ANONIO__"
		}
		name = "<" + name + ">"
		what := "line"
		if v := in.scalarNow("main::/"); v != "\n" {
			what = "chunk"
		}
		return ", " + name + " " + what + " " + strconv.FormatInt(g.io.lines, 10)
	}
	return ""
}

// signals has the handlers of the signals run that have come.
func (in *Interp) signals() {
	if in.caught == nil || !in.waiting() {
		return
	}
	for _, s := range in.arrived() {
		name := signalNames[s]
		var c *code
		switch v := in.handler(name).(type) {
		case *code:
			c = v
		case string:
			if v == "" || v == "DEFAULT" || v == "IGNORE" {
				continue
			}
			if g := in.globs[qualify(strings.TrimPrefix(v, "&"), "main")]; g != nil {
				c = g.cv
			}
		}
		if c == nil || c.p == nil {
			continue
		}
		in.start(c, in.arguments([]any{name}), wVoid).discard = true
	}
}

// late has the handlers of signals run before the instruction that asks, which comes again after them: what one of them
// dies of belongs to the eval that is about to end, as in eval { alarm 5; sleep 9 }.
func (in *Interp) late() bool {
	if in.caught == nil || !in.waiting() {
		return false
	}
	in.f.pc--
	in.signals()
	return true
}

func (in *Interp) errno(err error) {
	in.errn = errnoOf(err)
}

func errnoOf(err error) errnum {
	if err == nil {
		return 0
	}
	return errnum(numberOf(err))
}

var errAgain error = syscall.EAGAIN
