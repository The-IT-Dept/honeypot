package py

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/cmds/core/unix"
	"github.com/the-it-dept/honeypot/internal/shell"
)

// Interp is one running program.
type Interp struct {
	Options
	knobs
	os         *unix.Proc
	modules    *Dict
	builtins   *Module
	sweepAt    int // see spare
	idleAt     int
	crowd      int
	sys        *Module
	main       *Module
	lock       chan struct{} // held by the thread that runs
	waiting    *atomic.Int32
	home       int64 // where objects seem to be
	limit      int   // of calls inside one another
	threads    map[int64]*Thread
	first      *Thread
	nextID     int64
	subs       map[*Type][]*Type // classes of the program, below those of Go's
	atexit     []exitHook
	signals    map[int]Value
	broken     bool // KeyboardInterrupt has been raised
	after      int
	ending     bool
	interrupt  bool             // _thread.interrupt_main was called
	begun      map[int][]string // what each child was started as
	atFork     [][3]Value
	nice       int64
	cpus       int
	wakeup     int
	alarm      *alarm
	sockLimit  time.Duration
	asyncHooks [2]Value
	missed     map[string]bool // what was reported as unknown

	used, room int64 // see charge
	charged    int64 // to the visitor's share
	full       int64 // what there was when memory was last refused, until a look finds that there is enough again
	child      bool  // made by a fork
	parent     bool  // of a fork
	steps      int64

	digits      int // of the longest number that is read or written
	seed        uint64
	dirty       map[*buffered]bool // files that hold what is not written yet
	errHandlers map[string]Value
	codecs      []Value // search functions
	codecSeen   *Dict
	stdio       [3]Value
	stop        context.CancelCauseFunc
	named       []*Object // of classes with __del__
	weaks       []*weak
	notebook    Notebook
	show        func(kind, id string, data []Shown)
	closers     []func() // of what must not outlive the program
	lent        []*decompressor
	csv         *Dict // of its dialects
	csvMost     int64
	gone        bool    // by os._exit or exec, so nothing more happens
	quit        *exit   // the os._exit of a thread that is not the first
	sweeping    *Thread // the one that is in sweep
	dropped     int     // see drop
	watching    bool    // something of what has been made is watched
	ast         map[string]*astClass
	registered  int64 // classes, with abstract ones
	inner       map[string]Value
	lflag       int64 // of the terminal, once the program has set it
	tty         bool
	untty       func()
	iflag       int64 // as the program set them, with tty
	oflag       int64
}

// knobs are what modules of C keep for a program. They are here, and not with the functions that turn them, as a child of
// the program has those in common with it.
type knobs struct {
	still, faults, tracing bool // gc is off, faulthandler on, and so is tracemalloc
	debug                  Value
	thresholds             []Value            // of gc, which nobody changes in place
	limits                 map[int64][2]int64 // that the program set with setrlimit
}

type exitHook struct {
	f  Value
	a  []Value
	kw *Kw
}

// Thread is one line of execution in a program. Only the one that holds the lock runs.
type Thread struct {
	in      *Interp
	id      int64
	frame   *Frame
	depth   int
	exc     *excItem
	idx     index
	far     unix.Answer // of the server that a web request is about to go to
	ticks   uint32
	beats   uint32
	yield   bool // the last run ended with a yield
	given   bool // which was one of the function's own, not of something it awaits
	reprs   []any
	entries []*Frame // of the runs of exec that are going on
	name    string
	over    chan struct{}
	ctx     Value   // the current context of contextvars
	hold    bool    // it does not have the lock
	left    []*lock // to be let go of at its end

	making, kept int64   // see charge
	roots        []Value // see root
}

// excItem is the exception that is being handled, in a generator or outside of one.
type excItem struct {
	val  *Object
	prev *excItem
}

func (t *Thread) handled() *Object {
	for x := t.exc; x != nil; x = x.prev {
		if x.val != nil {
			return x.val
		}
	}
	return nil
}

func (in *Interp) newThread() *Thread {
	in.nextID++
	t := &Thread{in: in, id: in.nextID, exc: &excItem{}, over: make(chan struct{})}
	in.threads[t.id] = t
	return t
}

const (
	quick     = 40_000_000
	slowStep  = 2_000_000
	slowPause = 60 * time.Millisecond
	switchAt  = 4096 // steps after which another thread may run
)

// step counts work.
func (t *Thread) step(n int) {
	if t.ticks += uint32(n) + 1; t.ticks >= 1024 || budget.Tight() {
		t.tick()
	}
}

// pace is step for the comparisons of a sort in Go, of which there are millions, none of them the program's work.
func (t *Thread) pace() {
	if t.beats++; t.beats&(1<<13-1) == 0 {
		t.step(1024)
	}
}

// quiet is a step in the middle of a change to a value, in which no other thread of the program may get its turn.
func (t *Thread) quiet() {
	if t.beats++; t.beats&(1<<12-1) == 0 {
		t.stopped()
	}
}

// tick is what a program does every so often: it lets others run, and sees whether it is to end.
func (t *Thread) tick() {
	in := t.in
	n := int64(t.ticks)
	t.ticks = 0
	before := in.steps
	in.steps += n
	t.stopped()
	if in.interrupt && t == in.first {
		in.interrupt = false
		t.throw(newExc(KeyboardInterrupt))
	}
	if len(in.signals) > 0 && t == in.first {
		t.runSignals()
	}
	if before/switchAt != in.steps/switchAt && in.waiting.Load() > 0 {
		t.release()
		t.acquire()
	}
	if in.steps > quick && before/slowStep != in.steps/slowStep { // a loop without end goes on, but costs little
		t.away(func() { in.os.Sleep(slowPause) })
		t.stopped()
	}
}

// stopped ends the program if its context has ended.
func (t *Thread) stopped() {
	in := t.in
	if budget.Rest(in.os.Ctx) == nil {
		return
	}
	if in.quit != nil {
		panic(in.quit)
	}
	if in.ending {
		panic(&exit{status: 130})
	}
	if t != in.first {
		panic(&exit{status: 130})
	}
	if why := context.Cause(in.os.Ctx); why != nil && why.Error() == "interrupt" {
		if !in.broken {
			in.broken = true
			t.throw(newExc(KeyboardInterrupt))
		}
		if in.after++; in.after < 200 { // time to say so, and for what the program does about it
			return
		}
	}
	panic(&exit{status: 130})
}

func (t *Thread) acquire() {
	in := t.in
	if !t.hold {
		return
	}
	select {
	case in.lock <- struct{}{}:
	default: // to wait for it is no work: the thread that has it is on the clock
		in.waiting.Add(1)
		back := shell.Aside(in.os.Ctx)
		in.lock <- struct{}{}
		back()
		in.waiting.Add(-1)
	}
	t.hold = false
}

func (t *Thread) release() {
	t.hold = true
	<-t.in.lock
}

// away does something that takes time without the lock.
func (t *Thread) away(f func()) {
	t.release()
	defer t.acquire()
	f()
}

// deeper counts a call. depth goes back by itself when an exception is caught.
func (t *Thread) deeper() {
	if t.depth++; t.depth%nested > t.in.limit {
		t.depth -= 40
		defer func() { t.depth += 40 }()
		t.raise(RecursionError, "maximum recursion depth exceeded")
	}
}

// nest counts what goes into itself in Go and not in the program, which CPython too has a limit of its own for.
func (t *Thread) nest(what string) {
	t.quiet() // what has itself twice inside, a hundred deep, has no end
	if t.depth += nested; t.depth > 9*nested {
		t.tooDeep(what)
	}
}

// tooDeep ends the program that has nested too much for the number of its threads.
func (t *Thread) tooDeep(what string) {
	if t.depth/nested > 9999/max(1, len(t.in.threads)) {
		t.depth -= 40 * nested
		defer func() { t.depth += 40 * nested }()
		t.raise(RecursionError, "%s", t.cat("maximum recursion depth exceeded", what))
	}
}

// nested is one level of nest in depth, above those of deeper.
const nested = 1 << 32

// unknown reports something that this package does not have, so that the operator learns of it.
func (t *Thread) unknown(what string) {
	in := t.in
	where := ""
	for f := t.frame; f != nil; f = f.back {
		if !f.code.src.lib {
			n := int(f.place().line)
			where = f.code.src.line(n)
			break
		}
	}
	if len(in.missed) > 50 || in.missed[what] || in.Unknown == nil {
		return
	}
	in.missed[what] = true
	in.Unknown(what, where)
}
