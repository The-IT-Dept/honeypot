package cc

import (
	"context"
	"math"
	"math/bits"
	"math/rand/v2"
	"runtime"
	"sync"
	"syscall"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/cmds/core/unix"
	"github.com/the-it-dept/honeypot/internal/shell"
)

// Options say how a program runs.
type Options struct {
	Argv    []string
	Env     []string
	Unknown func(what string) // told of what the program wanted and was not there
}

// machine is a process that runs a program.
type machine struct {
	memory
	x       *Program
	ctx     context.Context
	outer   context.Context // which ends only from outside
	stop    context.CancelFunc
	os      *unix.Proc
	opt     *Options
	base    uint64 // of the program
	lib     uint64 // of the functions that are not in it
	heap    heap
	streams map[uint64]*stream
	stack   uint64 // the top of the first thread's
	spare   uint64 // where the next mapping goes
	seed    *rand.Rand
	std     [3]uint64 // the FILEs that stdin, stdout and stderr were at first
	stdVar  [4]uint64 // where those three and environ are
	kept    map[string]uint64
	dirs    map[uint64]*dir
	polls   map[int]*polls
	lastID  int64
	lastKey int64
	regs    []pattern
	born    time.Time
	rested  time.Duration // how much of the time since then nothing was worked out
	due     time.Time     // of the alarm
	boot    time.Duration // how long the machine had run at began
	began   time.Time

	mu      sync.Mutex // held by the thread that runs
	threads map[int64]*thread
	count   int
	waits   map[uint64][]chan struct{} // for words of memory
	caught  map[int]action
	masked  uint64
	untty   func()
	cards   *cards
	alarm   *time.Timer
	told    map[string]bool
	title   string    // that it gave itself
	args    [2]uint64 // where its arguments are
	shown   string    // what they were when anybody could look
	over    bool      // an exit is under way
	random  random
	last    *ended
	held    uint64 // signals that wait to be let through
	canary  uint64
}

type action struct {
	f, mask uint64
	flags   int64
}

type frame struct {
	f    *fn
	pc   int32
	base int32
	ret  int32
	sp   uint64
	mask uint64
	sig  bool // of a handler
}

// thread is one thread of a process.
type thread struct {
	m       *machine
	id      int64
	regs    []int64
	frames  []frame
	fp      uint64
	low     uint64 // the end of its stack
	own     uint64 // its variables
	errno   uint64
	asm     [6]int64
	done    chan struct{}
	result  int64
	joined  bool
	again   bool // the call is to be made once more, after a signal
	woken   bool // a call was waiting, and a signal may have come
	scratch uint64
	keys    map[int64]int64
	used    uint64
	ret     int32 // where the result of the call goes
	raised  bool
	leapt   bool // by longjmp
	self    uint64
}

// ended is how a process stops: with a status, or by a signal.
type ended struct{ status, sig int }

// quit ends one thread.
type quit struct{}

// Run follows a program to its end.
func (x *Program) Run(p *unix.Proc, opt Options) int {
	defer p.End() // or its sockets keep their ports, and what is unread in them
	m := newMachine(x, p, &opt)
	m.memory = memory{pages: map[uint64]leaf{}, purse: newToll(p.Ctx, broke)}
	m.seed = rand.New(rand.NewPCG(rand.Uint64(), rand.Uint64())) //nolint:gosec // the addresses of a program that is not real
	return m.live(func() *thread { return m.start() })
}

// broke ends a process that was refused memory.
func broke(error) { panic(outOfMemory{}) }

func newMachine(x *Program, p *unix.Proc, opt *Options) *machine {
	m := &machine{x: x, outer: p.Ctx, os: p, opt: opt, streams: map[uint64]*stream{}, threads: map[int64]*thread{}, waits: map[uint64][]chan struct{}{}, caught: map[int]action{}, told: map[string]bool{}, born: time.Now()}
	m.ctx, m.stop = context.WithCancel(p.Ctx) //nolint:gosec // live calls it
	p.Ctx, p.Own = m.ctx, m.own
	return m
}

// live runs the first thread, and says how the process ended.
func (m *machine) live(begin func() *thread) (status int) {
	m.rest = func() {
		busy, lent := m.count > 1, m.lent
		m.lent = 0
		err := func() error {
			if busy { // those that wait for the lock may hold the place that this one waits for
				m.mu.Unlock()
				defer m.mu.Lock()
			}
			return budget.Rest(m.ctx)
		}()
		m.lent = lent
		if err != nil || m.over {
			panic(ended{sig: 9})
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	defer m.quits()
	var t *thread
	e := m.guard(func() {
		t = begin()
		t.run()
	})
	if e == nil {
		e = &ended{} // the first thread has left with pthread_exit
		for m.count > 1 && m.ctx.Err() == nil && !m.over {
			m.mu.Unlock()
			select {
			case <-time.After(5 * time.Millisecond):
			case <-m.ctx.Done():
			}
			m.mu.Lock()
		}
		if g := m.guard(m.flushAll); g != nil {
			e = g
		}
	}
	m.over = true
	if m.untty != nil {
		m.untty()
	}
	if m.alarm != nil {
		m.alarm.Stop()
	}
	if m.last != nil { // another thread ended it
		e = m.last
	}
	m.stop()
	if e.sig != 0 {
		m.kill(e.sig)
		return 128 + e.sig
	}
	return e.status
}

// quits gives back all that the process had. Its children pay for what they have of it.
func (m *machine) quits() {
	for c := range m.groups() {
		c.leave(m.purse)
	}
	m.purse.close()
}

// finish ends the process from one of its threads.
func (m *machine) finish(e *ended) {
	if m.last == nil && !m.over {
		m.last = e
	}
	m.over = true
	m.stop()
}

// kill sends a signal to the process itself and waits for its end.
func (m *machine) kill(sig int) {
	shell.Handle(m.outer, sig, shell.SignalDefault)
	_ = m.os.Kill(m.os.Sh.PID, sig)
	select {
	case <-m.outer.Done():
	case <-time.After(time.Second):
	}
}

// guard runs f and says how the process ended in it, or nil if it did not.
func (m *machine) guard(f func()) (e *ended) {
	defer func() {
		switch r := recover().(type) {
		case nil:
		case ended:
			e = &r
		case quit:
		case fault:
			e = &ended{sig: 11}
		case outOfMemory:
			e = &ended{sig: 9}
		default:
			panic(r)
		}
	}()
	f()
	return nil
}

func (t *thread) die(sig int) { panic(ended{sig: sig}) }

// tick is called now and then by what goes on for long.
func (t *thread) tick() {
	m := t.m
	m.rest()
	if m.count > 1 {
		m.mu.Unlock()
		runtime.Gosched()
		m.mu.Lock()
		if m.over {
			panic(ended{sig: 9})
		}
	}
	if len(m.caught) > 0 {
		t.signals()
	}
}

// away does something that may wait, while other threads go on.
func (t *thread) away(f func()) {
	m := t.m
	began := time.Now()
	m.show()
	lent := m.lent // another thread may give back what it was lent itself
	m.lent = 0
	func() {
		m.mu.Unlock()
		defer m.mu.Lock() // also when f panics: what is behind this gives the lock back, and Go ends for one that is not held
		f()
	}()
	m.lent = lent
	m.rested += time.Since(began)
	if m.over || m.ctx.Err() != nil {
		panic(ended{sig: 9})
	}
	t.woken = true
}

// signals begins the handlers of those that came.
func (t *thread) signals() {
	m := t.m
	for _, sig := range shell.Caught(m.ctx) {
		if m.masked&(1<<uint(sig)) != 0 && sig != 11 {
			m.held |= 1 << uint(sig)
			continue
		}
		t.handle(sig, 0)
	}
	for sig := 1; m.held&^m.masked != 0 && sig < 64; sig++ {
		if m.held&^m.masked&(1<<uint(sig)) != 0 {
			m.held &^= 1 << uint(sig)
			t.handle(sig, 0)
		}
	}
}

// handle puts the call of a handler on top of what the thread does. It is false if there is none.
func (t *thread) handle(sig int, at uint64) bool {
	m := t.m
	a, ok := m.caught[sig]
	if !ok || a.f <= 1 {
		return false
	}
	f, _ := m.x.at(a.f - m.base)
	if f == nil {
		return false
	}
	info := t.space(128)
	m.fill(info, 128, 0)
	m.s32(info, int64(sig))
	m.s64(info+16, at)
	if len(t.frames) == 0 {
		return false
	}
	top := &t.frames[len(t.frames)-1]
	base := top.base + top.f.regs + 1
	t.grow(int(base) + int(f.regs) + 8)
	copy(t.regs[base+1:], []int64{int64(sig), int64(info), 0})
	mask := m.masked
	m.masked |= a.mask | 1<<uint(sig)
	if a.flags&0x40000000 != 0 {
		m.masked &^= 1 << uint(sig)
	}
	if a.flags&0x80000000 != 0 {
		delete(m.caught, sig)
		shell.Handle(m.ctx, sig, shell.SignalDefault)
	}
	t.push(f, base, -1)
	fr := &t.frames[len(t.frames)-1]
	fr.sig, fr.mask = true, mask
	return true
}

func (t *thread) grow(n int) {
	if n <= len(t.regs) {
		return
	}
	n = max(n, 2*len(t.regs), 256)
	t.m.purse.take(8 * n)
	r := make([]int64, n)
	copy(r, t.regs)
	t.m.purse.give(8 * len(t.regs))
	t.regs = r
}

const frameSize = 48

// push enters a function whose arguments are in place.
func (t *thread) push(f *fn, base, ret int32) {
	if len(t.frames) == cap(t.frames) {
		n := max(2*cap(t.frames), 16)
		t.m.purse.take(frameSize * n)
		l := make([]frame, len(t.frames), n)
		copy(l, t.frames)
		t.m.purse.give(frameSize * cap(t.frames))
		t.frames = l
	}
	sp := t.fp
	size := uint64(f.frame) + 48
	if t.fp < t.low+size {
		panic(fault{t.fp - size})
	}
	t.fp -= size
	t.grow(int(base+f.regs) + 1)
	t.regs[base] = int64(t.fp)
	if f.guard {
		t.m.s64(t.fp+uint64(f.frame), t.m.canary)
	}
	t.frames = append(t.frames, frame{f: f, base: base, ret: ret, sp: sp})
}

// run goes on until the thread's first function returns.
func (t *thread) run() {
	for !t.stretch() {
	}
}

// stretch runs until the end, or until a signal of the processor has a handler, and is then false.
func (t *thread) stretch() (over bool) {
	defer func() {
		r := recover()
		if r == nil {
			return
		}
		sig, at := 0, uint64(0)
		switch r := r.(type) {
		case fault:
			sig, at = 11, r.at
		case ended:
			if r.sig == 8 || r.sig == 4 || r.sig == 6 && t.m.caught[6].f > 1 && t.raised {
				sig = r.sig
			}
		}
		if t.raised = false; sig == 0 || t.m.masked&(1<<uint(sig)) != 0 {
			panic(r)
		}
		if g := t.m.guard(func() { over = !t.handle(sig, at) }); g != nil || over {
			panic(r)
		}
	}()
	t.loop()
	return true
}

func cut(v int64, how uint8) int64 {
	if how == cut0 {
		return v
	}
	if how == cutS {
		return int64(int32(v))
	}
	return int64(uint32(v))
}

func real(v int64) float64 { return math.Float64frombits(uint64(v)) }

func single(f float64, sh uint8) int64 {
	if sh != 0 {
		f = float64(float32(f))
	}
	return int64(math.Float64bits(f))
}

func (t *thread) loop() {
	m := t.m
	least := len(t.frames)
	fr := &t.frames[least-1]
	code := fr.f.code
	r := t.regs[fr.base : fr.base+fr.f.regs+1]
	pc := fr.pc
	const every = 4096
	left := every
	for {
		in := &code[pc]
		pc++
		switch in.op {
		case opNop:
		case opMov:
			r[in.a] = r[in.b]
		case opImm:
			r[in.a] = in.imm
		case opLea:
			r[in.a] = r[in.b] + in.imm
		case opData:
			r[in.a] = int64(m.base) + in.imm
			if in.sh != 0 {
				r[in.a] = int64(m.lib) + in.imm
			}
		case opOwn:
			r[in.a] = int64(t.own) + in.imm
		case opAdd:
			r[in.a] = cut(r[in.b]+r[in.c], in.sh)
		case opSub:
			r[in.a] = cut(r[in.b]-r[in.c], in.sh)
		case opMul:
			r[in.a] = cut(r[in.b]*r[in.c], in.sh)
		case opAnd:
			r[in.a] = r[in.b] & r[in.c]
		case opOr:
			r[in.a] = r[in.b] | r[in.c]
		case opXor:
			r[in.a] = r[in.b] ^ r[in.c]
		case opShl:
			r[in.a] = cut(r[in.b]<<shift(r[in.c], in.sh), in.sh)
		case opShr:
			r[in.a] = r[in.b] >> shift(r[in.c], in.sh)
		case opShrU:
			r[in.a] = int64(uint64(r[in.b]) >> shift(r[in.c], in.sh))
		case opAddI:
			r[in.a] = cut(r[in.b]+in.imm, in.sh)
		case opSubI:
			r[in.a] = cut(r[in.b]-in.imm, in.sh)
		case opMulI:
			r[in.a] = cut(r[in.b]*in.imm, in.sh)
		case opAndI:
			r[in.a] = r[in.b] & in.imm
		case opOrI:
			r[in.a] = r[in.b] | in.imm
		case opXorI:
			r[in.a] = r[in.b] ^ in.imm
		case opShlI:
			r[in.a] = cut(r[in.b]<<shift(in.imm, in.sh), in.sh)
		case opShrI:
			r[in.a] = r[in.b] >> shift(in.imm, in.sh)
		case opShrUI:
			r[in.a] = int64(uint64(r[in.b]) >> shift(in.imm, in.sh))
		case opDiv, opDivU, opRem, opRemU, opDivI, opDivUI, opRemI, opRemUI:
			d, o := in.imm, in.op
			if o < opAddI {
				d, o = r[in.c], o+opAddI-opAdd
			}
			n := r[in.b]
			if d == 0 || d == -1 && (n == math.MinInt64 || in.sh == cutS && n == math.MinInt32) && o != opDivUI && o != opRemUI {
				fr.pc = pc
				t.die(8)
			}
			switch o {
			case opDivI:
				n /= d
			case opRemI:
				n %= d
			case opDivUI:
				n = int64(uint64(n) / uint64(d))
			default:
				n = int64(uint64(n) % uint64(d))
			}
			r[in.a] = n
		case opEq:
			r[in.a] = flag(r[in.b] == r[in.c])
		case opNe:
			r[in.a] = flag(r[in.b] != r[in.c])
		case opLt:
			r[in.a] = flag(r[in.b] < r[in.c])
		case opLe:
			r[in.a] = flag(r[in.b] <= r[in.c])
		case opLtU:
			r[in.a] = flag(uint64(r[in.b]) < uint64(r[in.c]))
		case opLeU:
			r[in.a] = flag(uint64(r[in.b]) <= uint64(r[in.c]))
		case opFAdd:
			r[in.a] = single(real(r[in.b])+real(r[in.c]), in.sh)
		case opFSub:
			r[in.a] = single(real(r[in.b])-real(r[in.c]), in.sh)
		case opFMul:
			r[in.a] = single(real(r[in.b])*real(r[in.c]), in.sh)
		case opFDiv:
			r[in.a] = single(real(r[in.b])/real(r[in.c]), in.sh)
		case opFEq:
			r[in.a] = flag(real(r[in.b]) == real(r[in.c]))
		case opFNe:
			r[in.a] = flag(real(r[in.b]) != real(r[in.c]))
		case opFLt:
			r[in.a] = flag(real(r[in.b]) < real(r[in.c]))
		case opFLe:
			r[in.a] = flag(real(r[in.b]) <= real(r[in.c]))
		case opFNeg:
			r[in.a] = r[in.b] ^ math.MinInt64
		case opFRound:
			r[in.a] = single(real(r[in.b]), 1)
		case opToF:
			if in.sh != 0 {
				r[in.a] = single(float64(float32(r[in.b])), 0)
			} else {
				r[in.a] = single(float64(r[in.b]), 0)
			}
		case opToFU:
			r[in.a] = single(float64(uint64(r[in.b])), in.sh)
		case opOfF:
			r[in.a] = toInt(real(r[in.b]), false)
		case opOfFU:
			r[in.a] = toInt(real(r[in.b]), true)
		case opNeg:
			r[in.a] = cut(-r[in.b], in.sh)
		case opFlip:
			r[in.a] = cut(^r[in.b], in.sh)
		case opNot:
			r[in.a] = flag(r[in.b] == 0)
		case opBool:
			r[in.a] = flag(r[in.b] != 0)
		case opFBool:
			r[in.a] = flag(real(r[in.b]) != 0)
		case opS8:
			r[in.a] = int64(int8(r[in.b]))
		case opS16:
			r[in.a] = int64(int16(r[in.b]))
		case opS32:
			r[in.a] = int64(int32(r[in.b]))
		case opU8:
			r[in.a] = int64(uint8(r[in.b]))
		case opU16:
			r[in.a] = int64(uint16(r[in.b]))
		case opU32:
			r[in.a] = int64(uint32(r[in.b]))
		case opLdS8, opLdU8:
			a := uint64(r[in.b] + in.imm)
			v := byte(0)
			if p := m.look(a); p != nil {
				v = p[a&(pageSize-1)]
			} else {
				fr.pc = pc - 1
				v = byte(m.load(a, 1))
			}
			if r[in.a] = int64(v); in.op == opLdS8 {
				r[in.a] = int64(int8(v))
			}
		case opLdS16:
			fr.pc = pc - 1
			r[in.a] = int64(int16(m.load(uint64(r[in.b]+in.imm), 2)))
		case opLdU16:
			fr.pc = pc - 1
			r[in.a] = int64(m.load(uint64(r[in.b]+in.imm), 2))
		case opLdS32, opLdU32:
			a := uint64(r[in.b] + in.imm)
			v := uint32(0)
			if p, o := m.look(a), a&(pageSize-1); p != nil && o <= pageSize-4 {
				v = uint32(p[o]) | uint32(p[o+1])<<8 | uint32(p[o+2])<<16 | uint32(p[o+3])<<24
			} else {
				fr.pc = pc - 1
				v = uint32(m.load(a, 4))
			}
			if r[in.a] = int64(v); in.op == opLdS32 {
				r[in.a] = int64(int32(v))
			}
		case opLd64:
			fr.pc = pc - 1
			r[in.a] = int64(m.l64(uint64(r[in.b] + in.imm)))
		case opLdF:
			fr.pc = pc - 1
			r[in.a] = single(float64(math.Float32frombits(uint32(m.load(uint64(r[in.b]+in.imm), 4)))), 0)
		case opSt8:
			a := uint64(r[in.b] + in.imm)
			if p := m.edit(a); p != nil {
				p[a&(pageSize-1)] = byte(r[in.a])
			} else {
				fr.pc = pc - 1
				m.store(a, 1, uint64(r[in.a]))
			}
		case opSt16:
			fr.pc = pc - 1
			m.store(uint64(r[in.b]+in.imm), 2, uint64(r[in.a]))
		case opSt32:
			a := uint64(r[in.b] + in.imm)
			if p, o := m.edit(a), a&(pageSize-1); p != nil && o <= pageSize-4 {
				v := r[in.a]
				p[o], p[o+1], p[o+2], p[o+3] = byte(v), byte(v>>8), byte(v>>16), byte(v>>24)
			} else {
				fr.pc = pc - 1
				m.store(a, 4, uint64(r[in.a]))
			}
		case opSt64:
			fr.pc = pc - 1
			m.s64(uint64(r[in.b]+in.imm), uint64(r[in.a]))
		case opStF:
			fr.pc = pc - 1
			m.store(uint64(r[in.b]+in.imm), 4, uint64(math.Float32bits(float32(real(r[in.a])))))
		case opCopy:
			fr.pc = pc - 1
			m.copy(uint64(r[in.a]), uint64(r[in.b]), uint64(in.imm))
		case opZero:
			fr.pc = pc - 1
			m.fill(uint64(r[in.a]), uint64(in.imm), 0)
		case opJmp, opJz, opJnz, opJEq, opJNe, opJLt, opJLe, opJLtU, opJLeU, opJEqI, opJNeI, opJLtI, opJLeI, opJGtI, opJGeI:
			yes := true
			switch in.op {
			case opJz:
				yes = r[in.b] == 0
			case opJnz:
				yes = r[in.b] != 0
			case opJEq:
				yes = r[in.b] == r[in.c]
			case opJNe:
				yes = r[in.b] != r[in.c]
			case opJLt:
				yes = r[in.b] < r[in.c]
			case opJLe:
				yes = r[in.b] <= r[in.c]
			case opJLtU:
				yes = uint64(r[in.b]) < uint64(r[in.c])
			case opJLeU:
				yes = uint64(r[in.b]) <= uint64(r[in.c])
			case opJEqI:
				yes = r[in.b] == in.imm
			case opJNeI:
				yes = r[in.b] != in.imm
			case opJLtI:
				yes = r[in.b] < in.imm
			case opJLeI:
				yes = r[in.b] <= in.imm
			case opJGtI:
				yes = r[in.b] > in.imm
			case opJGeI:
				yes = r[in.b] >= in.imm
			}
			if yes {
				if in.a < pc {
					if left--; left <= 0 {
						left = every
						fr.pc = in.a
						n := len(t.frames)
						t.tick()
						if len(t.frames) != n { // a handler comes first
							fr = &t.frames[len(t.frames)-1]
							code, pc = fr.f.code, fr.pc
							r = t.regs[fr.base : fr.base+fr.f.regs+1]
							continue
						}
					}
				}
				pc = in.a
			}
		case opSwitch:
			if to, ok := fr.f.jumps[in.imm][r[in.b]]; ok {
				if left--; to < pc && left <= 0 {
					left = every
					m.rest()
				}
				pc = to
			} else {
				pc = in.a
			}
		case opCall, opCallR:
			f := (*fn)(nil)
			if in.op == opCall {
				f = m.x.fns[in.imm]
			} else {
				a := uint64(r[in.imm])
				g, _ := m.x.at(a - m.base)
				if g == nil {
					n := m.x.native(a - m.lib)
					if n < 0 {
						fr.pc = pc - 1
						panic(fault{a})
					}
					fr.pc = pc
					if t.lib(n, fr.base+in.b, in.c, fr.base+in.a, in.sh) {
						fr = &t.frames[len(t.frames)-1]
						code, pc = fr.f.code, fr.pc
					}
					r = t.regs[fr.base : fr.base+fr.f.regs+1]
					continue
				}
				f = g
			}
			fr.pc = pc
			t.push(f, fr.base+in.b, in.a)
			fr = &t.frames[len(t.frames)-1]
			code, pc = f.code, 0
			r = t.regs[fr.base : fr.base+f.regs+1]
			if left--; left <= 0 {
				left = every
				fr.pc = 0
				t.tick()
				fr = &t.frames[len(t.frames)-1]
				code, pc = fr.f.code, fr.pc
				r = t.regs[fr.base : fr.base+fr.f.regs+1]
			}
		case opLib:
			fr.pc = pc
			if t.lib(int(in.imm), fr.base+in.b, in.c, fr.base+in.a, in.sh) {
				fr = &t.frames[len(t.frames)-1]
				code, pc = fr.f.code, fr.pc
			}
			r = t.regs[fr.base : fr.base+fr.f.regs+1]
		case opRet, opRetN:
			v := int64(0)
			if in.op == opRet {
				v = r[in.b]
			}
			if fr.f.guard && m.l64(uint64(r[0])+uint64(fr.f.frame)) != m.canary {
				m.print(2, "*** stack smashing detected ***: terminated\n")
				t.die(6)
			}
			t.fp = fr.sp
			ret, sig, mask := fr.ret, fr.sig, fr.mask
			t.frames = t.frames[:len(t.frames)-1]
			if len(t.frames) == 0 {
				t.result = v
				return
			}
			fr = &t.frames[len(t.frames)-1]
			code, pc = fr.f.code, fr.pc
			r = t.regs[fr.base : fr.base+fr.f.regs+1]
			if ret >= 0 {
				r[ret] = v
			}
			if sig {
				m.masked = mask
			}
		case opRoom:
			n := uint64(up(max(r[in.b], 0), 16))
			if t.fp < t.low+n {
				fr.pc = pc - 1
				panic(fault{t.fp - n})
			}
			t.fp -= n
			r[in.a] = int64(t.fp)
		case opStack:
			r[in.a] = int64(t.fp)
		case opUnstack:
			t.fp = uint64(r[in.b])
		case opWide, opWideOf, opWideTo, opWideOfF, opWideToF:
			fr.pc = pc - 1
			t.wide(in, r)
		default:
			fr.pc = pc
			m.lacks("a part of the program that was not understood")
			t.die(11)
		}
	}
}

func shift(n int64, how uint8) uint64 {
	if how == cut0 {
		return uint64(n) & 63
	}
	return uint64(n) & 31
}

// lib calls a function that is not of the program. It is true if the thread goes on somewhere else.
func (t *thread) lib(n int, base, count, ret int32, old uint8) bool {
	m := t.m
	f := &natives[n]
	m.work(1024)
	t.grow(int(base) + 16)
	a := t.regs[base+1 : base+12]
	for i := int(count); i < len(a); i++ {
		a[i] = 0
	}
	if old != 0 && f.fixed >= 0 { // called without a declaration, what follows is not in memory yet
		at := t.space(80)
		for i := f.fixed; i < 10; i++ {
			m.s64(at+uint64(8*(i-f.fixed)), uint64(a[i]))
		}
		a[f.fixed] = int64(at)
	}
	depth := len(t.frames)
	t.ret = ret
	v := f.f(t, a)
	m.settle()
	if t.again {
		t.again, t.woken = false, false
		t.frames[depth-1].pc--
		t.signals()
		if len(t.frames) == depth {
			t.away(func() { time.Sleep(time.Millisecond) })
		}
		return true
	}
	if ret >= 0 && !t.leapt {
		t.regs[ret] = v
	}
	if t.woken {
		t.woken = false
		if len(m.caught) > 0 {
			t.signals()
		}
	}
	return len(t.frames) != depth || t.jumped()
}

func (t *thread) jumped() bool { j := t.leapt; t.leapt = false; return j }

// space is memory for a moment.
func (t *thread) space(n uint64) uint64 {
	if t.scratch == 0 {
		t.scratch = t.m.alloc(4096)
	}
	t.used += (n + 15) &^ 15
	if t.used > 4096 {
		t.used = (n + 15) &^ 15
	}
	return t.scratch + t.used - (n+15)&^15
}

func (m *machine) lacks(what string) {
	what = what[:min(len(what), 200)]
	if m.opt.Unknown != nil && !m.told[what] && len(m.told) < 20 {
		m.told[what] = true
		m.opt.Unknown(what)
	}
}

type int128 struct{ hi, lo uint64 }

func (w int128) neg() int128 {
	lo, c := bits.Sub64(0, w.lo, 0)
	hi, _ := bits.Sub64(0, w.hi, c)
	return int128{hi, lo}
}

func (w int128) less(o int128) bool { return w.hi < o.hi || w.hi == o.hi && w.lo < o.lo }

func (w int128) div(o int128) (q, r int128) {
	if o.hi == 0 {
		q.hi, r.lo = bits.Div64(0, w.hi, o.lo)
		q.lo, r.lo = bits.Div64(r.lo, w.lo, o.lo)
		return q, r
	}
	for i := 127; i >= 0; i-- {
		r = int128{r.hi<<1 | r.lo>>63, r.lo << 1}
		if i >= 64 {
			r.lo |= w.hi >> uint(i-64) & 1
		} else {
			r.lo |= w.lo >> uint(i) & 1
		}
		if !r.less(o) {
			lo, c := bits.Sub64(r.lo, o.lo, 0)
			hi, _ := bits.Sub64(r.hi, o.hi, c)
			r = int128{hi, lo}
			if i >= 64 {
				q.hi |= 1 << uint(i-64)
			} else {
				q.lo |= 1 << uint(i)
			}
		}
	}
	return q, r
}

func (w int128) real(u bool) float64 {
	if !u && int64(w.hi) < 0 {
		return -w.neg().real(true)
	}
	return float64(w.hi)*(1<<64) + float64(w.lo)
}

func (t *thread) wide(in *ins, r []int64) {
	m := t.m
	get := func(a int64) int128 { return int128{m.l64(uint64(a) + 8), m.l64(uint64(a))} }
	put := func(a int64, w int128) { m.s64(uint64(a), w.lo); m.s64(uint64(a)+8, w.hi) }
	u := in.sh != 0
	switch in.op {
	case opWideOf:
		w := int128{lo: uint64(r[in.b])}
		if !u && r[in.b] < 0 {
			w.hi = math.MaxUint64
		}
		put(r[in.a], w)
		return
	case opWideTo:
		r[in.a] = int64(get(r[in.b]).lo)
		return
	case opWideToF:
		r[in.a] = single(get(r[in.b]).real(u), 0)
		return
	case opWideOfF:
		f := real(r[in.b])
		neg := f < 0
		f = math.Abs(f)
		w := int128{hi: uint64(f / (1 << 64))}
		w.lo = uint64(f - float64(w.hi)*(1<<64))
		if neg {
			w = w.neg()
		}
		put(r[in.a], w)
		return
	}
	x := get(r[in.b])
	op := byte(in.imm)
	if op == 'l' || op == 'r' {
		n := uint(r[in.c]) & 127
		switch {
		case op == 'l' && n >= 64:
			x = int128{x.lo << (n - 64), 0}
		case op == 'l':
			x = int128{x.hi<<n | x.lo>>(64-n), x.lo << n}
		case n >= 64 && u:
			x = int128{0, x.hi >> (n - 64)}
		case n >= 64:
			x = int128{uint64(int64(x.hi) >> 63), uint64(int64(x.hi) >> (n - 64))}
		case u:
			x = int128{x.hi >> n, x.lo>>n | x.hi<<(64-n)}
		default:
			x = int128{uint64(int64(x.hi) >> n), x.lo>>n | x.hi<<(64-n)}
		}
		put(r[in.a], x)
		return
	}
	if op == '_' {
		put(r[in.a], x.neg())
		return
	}
	if op == '~' {
		put(r[in.a], int128{^x.hi, ^x.lo})
		return
	}
	y := get(r[in.c])
	less := func(a, b int128) bool {
		if !u {
			a.hi ^= 1 << 63
			b.hi ^= 1 << 63
		}
		return a.less(b)
	}
	switch op {
	case '=':
		r[in.a] = flag(x == y)
		return
	case '!':
		r[in.a] = flag(x != y)
		return
	case '<':
		r[in.a] = flag(less(x, y))
		return
	case '>':
		r[in.a] = flag(less(y, x))
		return
	case 'L':
		r[in.a] = flag(!less(y, x))
		return
	case 'G':
		r[in.a] = flag(!less(x, y))
		return
	}
	var w int128
	switch op {
	case '+':
		lo, c := bits.Add64(x.lo, y.lo, 0)
		hi, _ := bits.Add64(x.hi, y.hi, c)
		w = int128{hi, lo}
	case '-':
		lo, c := bits.Sub64(x.lo, y.lo, 0)
		hi, _ := bits.Sub64(x.hi, y.hi, c)
		w = int128{hi, lo}
	case '*':
		w.hi, w.lo = bits.Mul64(x.lo, y.lo)
		w.hi += x.hi*y.lo + x.lo*y.hi
	case '/', '%':
		if y == (int128{}) {
			t.die(8)
		}
		a, b := !u && int64(x.hi) < 0, !u && int64(y.hi) < 0
		if a {
			x = x.neg()
		}
		if b {
			y = y.neg()
		}
		q, rest := x.div(y)
		if w = q; a != b {
			w = q.neg()
		}
		if op == '%' {
			if w = rest; a {
				w = rest.neg()
			}
		}
	case '&':
		w = int128{x.hi & y.hi, x.lo & y.lo}
	case '|':
		w = int128{x.hi | y.hi, x.lo | y.lo}
	case '^':
		w = int128{x.hi ^ y.hi, x.lo ^ y.lo}
	}
	put(r[in.a], w)
}

// print writes to a descriptor without a buffer.
func (m *machine) print(fd int, s string) {
	for ; len(s) > piece; s = s[piece:] {
		_, _ = m.os.Write(fd, []byte(s[:piece]))
	}
	_, _ = m.os.Write(fd, []byte(s))
}

func (t *thread) fail(e syscall.Errno) int64 {
	t.m.s32(t.errno, unix.Number(e))
	return -1
}

// check gives v, or -1 with errno set.
func (t *thread) check(v int64, err error) int64 {
	if err == nil {
		return v
	}
	if e, ok := unix.Err(err).(syscall.Errno); ok { //nolint:errorlint // it is one, or the end of the process
		return t.fail(e)
	}
	panic(ended{sig: 9})
}
