// Package py runs Python programs: the language of Python 3.12, compiled to instructions like CPython's, with the library
// that comes with it and Go's own version of the parts that are in C. A program reaches nothing but the pretend machine
// behind package unix, and what it uses of memory and time is counted.
package py

import (
	"context"
	"hash/fnv"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/cmds/core/unix"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/world/raylet"
)

// Options say how a program is started, and what it finds out about the machine that is not in its files.
type Options struct {
	Argv        []string
	Whole       []string // the command line
	Path        string   // the first of sys.path
	Bare        bool     // -I or -P: Path is not looked at
	Verbose     map[string]int64
	Warn        []string // the -W options
	Unbuffered  bool
	Interactive bool
	Arch        string // of uname -m
	Build       string // of sys.version: main, Nov  6 2025, 13:44:16
	Kernel      []string
	Now         func() time.Time
	Up          func() time.Duration
	Cards       func() []Card
	Hold        func(p *shell.Proc, l []shell.Grip) // tells what a process has of the GPUs, in place of what it had
	Driver      string
	CUDA        string

	Model   Model                    // what the libraries of language models run
	Fetched func(tool, model string) // said to be downloaded

	Room   raylet.Open                         // for what such clusters keep
	Shared func(p *shell.Proc) *raylet.Cluster // where the programs of this visitor meet

	Ray func(p *shell.Proc) (*raylet.Cluster, []Fact) // the cluster that runs here, if any, and what it is called

	// Exec is told of code that the program made while it ran, Unknown of what it wanted that this package does not have
	// and the line that asked, Fetch of what it asked of a web server, and Started of a command that has ended.
	Exec    func(src string)
	Unknown func(what, line string)
	Fetch   func(ctx context.Context, method, url string, head map[string]string, body []byte) unix.Answer
	Started func(argv []string, status int)
}

// Fact is something that a program can ask about the machine: Value is a string, an int64 or a float64.
type Fact struct {
	Key   string
	Value Value
}

// Card is a GPU, as CUDA sees it.
type Card struct {
	Name, UUID, Serial, Bus string
	Total, Used             int64 // bytes
	Major, Minor            int   // of its architecture
	Units                   int   // streaming multiprocessors
	Temperature             int
	Draw, Limit             int // milliwatts, and watts
	Load                    int // per cent
	Clock                   int // MHz

	Kept               int64 // bytes of Total that the driver has for itself
	Number             int   // of /dev/nvidia*
	Busy               int   // its memory, per cent
	Hot                int   // its memory, degrees
	MaxClock, MemClock int
	PCIe               int
	Device, Sub, VBIOS string
	FP64, FP32, FP16   float64 // operations a second
	Rate, Host, Links  float64 // bytes a second
	Users              []User
}

// User is a program that holds memory on a GPU.
type User struct {
	PID, MiB int
	Name     string
}

// New makes an interpreter for the process os.
func New(os *unix.Proc, o Options) *Interp {
	ownNew()
	in := &Interp{
		waiting: new(atomic.Int32),
		Options: o, os: os, modules: NewDict(), lock: make(chan struct{}, 1), limit: 1000, threads: map[int64]*Thread{}, subs: map[*Type][]*Type{},
		signals: map[int]Value{}, missed: map[string]bool{}, room: 8 << 20, digits: 4300, dirty: map[*buffered]bool{}, errHandlers: map[string]Value{},
	}
	if in.Now == nil {
		in.Now = time.Now
	}
	var b [16]byte
	unix.Random(b[:])
	for i := range 8 {
		in.seed = in.seed<<8 | uint64(b[i])
	}
	if s := getenv(os, "PYTHONHASHSEED"); s != "" && s != "random" {
		h := fnv.New64a()
		_, _ = h.Write([]byte(s))
		in.seed = h.Sum64()
	}
	in.home = 0x7f0000000000 | int64(in.seed>>20)&0xffffff0000
	in.first = in.newThread()
	in.first.name = "MainThread"
	in.lock <- struct{}{}
	in.start(in.first)
	<-in.lock
	in.used, in.room, in.first.making = 0, 0, 0 // the first that is charged for finds out what all this takes
	return in
}

func getenv(os *unix.Proc, k string) string { return os.Sh.Getenv(k) }

// start makes the modules every program has.
func (in *Interp) start(t *Thread) {
	in.builtins = &Module{d: NewDict()}
	for k, v := range basics {
		in.builtins.d.SetStr(k, v)
	}
	in.builtins.d.SetStr("__name__", "builtins")
	in.builtins.d.SetStr("__doc__", "Built-in functions, types, exceptions, and other objects.")
	in.sys = &Module{d: NewDict()}
	in.modules.SetStr("sys", in.sys)
	in.modules.SetStr("builtins", in.builtins)
	t.introduce(in.sys, "sys", "built-in", nil)
	t.introduce(in.builtins, "builtins", "built-in", nil)
	in.sysModule(t)
	in.main = &Module{d: NewDict()}
	in.mainNames(in.main.d)
	in.modules.SetStr("__main__", in.main)
	in.modules.SetStr("_io", &Module{d: t.owned(natives["_io"].d)})
	if m, ok := in.modules.Str("_io"); ok {
		t.introduce(m.(*Module), "_io", "built-in", nil)
	}
	in.streams(t)
}

func (in *Interp) mainNames(d *Dict) {
	d.SetStr("__name__", "__main__")
	for _, k := range []string{"__doc__", "__package__"} {
		d.SetStr(k, None)
	}
	loader := Value(loaders["BuiltinImporter"])
	d.SetStr("__loader__", loader)
	d.SetStr("__spec__", None)
	d.SetStr("__annotations__", NewDict())
	d.SetStr("__builtins__", in.builtins)
}

// streams makes sys.stdin, stdout and stderr of the descriptors 0 to 2.
func (in *Interp) streams(t *Thread) {
	for i, name := range []string{"stdin", "stdout", "stderr"} {
		v := None
		if _, err := in.os.File(i); err == nil {
			f := &fileIO{fd: i, name: t.cat("<", name, ">"), keep: true, r: i == 0, w: i > 0}
			tty := in.os.Isatty(i)
			x := t.wrapText(t.buffer(f, f.r, f.w, blkSize), "utf-8", map[bool]Value{true: "strict", false: "backslashreplace"}[i < 2], map[bool]Value{true: None, false: "\n"}[i == 0])
			x.enc = "utf-8"
			x.mode = map[bool]string{true: "r", false: "w"}[i == 0]
			x.line = tty || i == 2
			x.through = i > 0 && in.Unbuffered
			v = x
		}
		in.stdio[i] = v
		in.sys.d.SetStr(name, v)
		in.sys.d.SetStr(t.cat("__", name, "__"), v)
	}
}

// Move makes the program go on in another process: that of a notebook's next cell.
func (in *Interp) Move(o Options) {
	in.Exec, in.Unknown, in.Fetch, in.Started, in.Now, in.Up = o.Exec, o.Unknown, o.Fetch, o.Started, o.Now, o.Up
	in.broken, in.after, in.ending, in.gone, in.steps, in.charged, in.room = false, 0, false, false, 0, 0, 0
}

func (in *Interp) scope(ctx context.Context) context.Context {
	ctx, in.stop = context.WithCancelCause(ctx)
	return ctx
}

// Run runs a program from the text of its file, or of -c or stdin, and returns its exit status.
func (in *Interp) Run(src, file string) int {
	return in.whole(func(t *Thread) {
		d := in.main.d
		s := &source{name: file, text: src}
		if !strings.HasPrefix(file, "<") {
			d.SetStr("__file__", file)
			d.SetStr("__cached__", None)
			l := &Object{cls: loaders["SourceFileLoader"], dict: NewDict()}
			l.dict.SetStr("name", "__main__")
			l.dict.SetStr("path", file)
			d.SetStr("__loader__", l)
			d.DelStr(t, "__annotations__")
			s.text = t.sourceText(src, file)
			s.shown = true
		} else {
			s.text = t.sourceText(src, file)
		}
		o := t.catch(func() { in.runMain(t, s) })
		if file != "<string>" { // the real one writes this out before it tells of an exception, but not for -c
			t.catch(func() { t.flushStd(1) })
		}
		if o != nil {
			panic(&pyErr{o})
		}
	})
}

func (in *Interp) runMain(t *Thread, s *source) {
	if strings.IndexByte(s.text, 0) >= 0 {
		t.throw(newExc(SyntaxError, "source code cannot contain null bytes"))
	}
	t.charge(len(s.text))
	var c *Code
	t.parsing(s, func() { c = compile(s, "exec") })
	t.runCode(c, in.main.d, nil)
}

// RunModule is python -m.
func (in *Interp) RunModule(name string) int {
	return in.whole(func(t *Thread) {
		t.call1(t.getattr(t.module("runpy"), "_run_module_as_main"), name)
	})
}

// Call imports a module and calls a function of it without arguments. What that returns is the status, as sys.exit
// takes it.
func (in *Interp) Call(module, name string) int {
	return in.whole(func(t *Thread) { t.throw(newExc(SystemExit, t.call1(t.getattr(t.module(module), name)))) })
}

// whole is a program from its start to its end.
func (in *Interp) whole(f func(t *Thread)) (status int) {
	in.os.Ctx = in.scope(in.os.Ctx)
	t := in.first
	in.lock <- struct{}{}
	defer func() {
		in.stop(nil)
		in.clear() // finish has not got there if the program was killed or left with os._exit
		in.release(false)
	}()
	in.enter(t, func() { status = in.report(t, t.catch(func() { f(t) })) }, &status)
	if in.gone {
		return status
	}
	in.enter(t, func() {
		if st := in.finish(t); st != 0 && status == 0 {
			status = st
		}
	}, &status)
	return status
}

// clear ends what must not outlive the program.
func (in *Interp) clear() {
	in.regain(^uint32(0))
	for _, f := range in.closers {
		f()
	}
	in.closers = nil
	in.os.End()
}

// alone waits for the threads that a cell has left behind, which its end has told to stop, so that the next can go on in
// another process. It is false if one does not.
func (in *Interp) alone() bool {
	for end := time.Now().Add(2 * time.Second); ; time.Sleep(time.Millisecond) {
		in.lock <- struct{}{}
		n := len(in.threads)
		<-in.lock
		if n <= 1 || time.Now().After(end) {
			return n <= 1
		}
	}
}

// release gives the lock back, and with it what the program has charged, unless it goes on.
func (in *Interp) release(goesOn bool) {
	if in.ending {
		if in.untty != nil {
			in.untty()
			in.untty = nil
		}
		in.clear()
	}
	if in.ending || !goesOn { // before another thread may go on, which looks at both
		budget.From(in.os.Ctx).Release(in.charged)
		in.charged, in.room = 0, 0
	}
	select {
	case <-in.lock:
	default:
	}
}

// enter runs f, which os._exit and the end of the context may break off.
func (in *Interp) enter(t *Thread, f func(), status *int) {
	defer func() {
		switch e := recover().(type) {
		case nil:
		case *exit:
			*status, in.gone = e.status, e.now
		default:
			panic(e)
		}
	}()
	if t.hold {
		t.acquire()
	}
	t.frame, t.depth, t.exc = nil, 0, &excItem{}
	f()
}

// report prints an exception that nothing caught, and returns the status that it ends the program with.
func (in *Interp) report(t *Thread, o *Object) int {
	if o == nil {
		return 0
	}
	if o.cls.is(SystemExit) {
		return in.exitStatus(t, orNone(o.exc().f["code"]))
	}
	if e := t.catch(func() { t.call(first2(in.sys.d.Str("excepthook")), []Value{o.cls, o, t.tbValue(o)}, nil) }); e != nil {
		if e.cls.is(SystemExit) {
			return in.exitStatus(t, orNone(e.exc().f["code"]))
		}
		in.say(t, func() string {
			return t.cat("Error in sys.excepthook:\n", t.traceback(e, nil), "\nOriginal exception was:\n", t.traceback(o, nil))
		})
	}
	if o.cls.is(KeyboardInterrupt) {
		return 130
	}
	return 1
}

func (t *Thread) tbValue(o *Object) Value {
	if tb := o.exc().tb; tb != nil {
		return tb
	}
	return None
}

func (in *Interp) exitStatus(t *Thread, v Value) int {
	if v == None {
		return 0
	}
	if n := t.intOf(v); n != nil {
		if x, ok := n.(int64); ok {
			return int(uint8(x))
		}
		return 255
	}
	in.say(t, func() string { return t.cat(t.str(v), "\n") })
	return 1
}

// say prints to sys.stderr.
func (in *Interp) say(t *Thread, s func() string) {
	v, ok := in.sys.d.Str("stderr")
	if !ok || v == None {
		return
	}
	t.catch(func() {
		t.method(v, "write", s())
		t.method(v, "flush")
	})
}

// finish is what a program does at its end: it waits for its threads, runs what atexit was given, and writes out what
// is still held.
func (in *Interp) finish(t *Thread) (status int) {
	if m, ok := in.modules.Str("threading"); ok {
		if o := t.catch(func() { t.method(m, "_shutdown") }); o != nil && !o.cls.is(KeyboardInterrupt) {
			in.say(t, func() string { return t.cat("Exception ignored in: ", t.repr(m), "\n", t.traceback(o, nil)) })
		}
	}
	for len(in.atexit) > 0 {
		h := in.atexit[len(in.atexit)-1]
		in.atexit = in.atexit[:len(in.atexit)-1]
		if o := t.catch(func() { t.call(h.f, h.a, h.kw) }); o != nil {
			if !o.cls.is(SystemExit) {
				in.say(t, func() string {
					return t.cat("Exception ignored in atexit callback: ", t.repr(h.f), "\n", t.traceback(o, nil))
				})
			}
		}
	}
	in.finals(t)
	t.catch(t.sync)
	for _, s := range []string{"stdout", "stderr"} {
		v, ok := in.sys.d.Str(s)
		if !ok || v == None {
			continue
		}
		if o := t.catch(func() {
			if x, ok := v.(*textIO); ok && x.isClosed(t) {
				return
			}
			t.method(v, "flush")
		}); o != nil && s == "stdout" {
			in.say(t, func() string { return t.cat("Exception ignored in: ", t.repr(v), "\n", t.traceback(o, nil)) })
			status = 120
		}
	}
	in.ending = true
	return status
}

// show is what the prompt does with the value of an expression.
func (t *Thread) show(v Value) {
	h, ok := t.in.sys.d.Str("displayhook")
	if !ok {
		t.raise(RuntimeError, "lost sys.displayhook")
	}
	t.call1(h, v)
}

// Prompt runs what was typed at the prompt. more is false once the program has ended, with status then.
func (in *Interp) Prompt(src string) (status int, more bool) {
	if in.stop == nil {
		in.os.Ctx = in.scope(in.os.Ctx)
	}
	t := in.first
	in.lock <- struct{}{}
	defer in.release(true) // the values stay
	ended := -1
	in.enter(t, func() {
		o := t.catch(func() {
			t.runCode(t.compileText(src, "<stdin>", "single"), in.main.d, nil)
		})
		if o != nil && o.cls.is(SystemExit) {
			ended = in.exitStatus(t, orNone(o.exc().f["code"]))
		} else if o != nil {
			in.report(t, o)
			in.sys.d.SetStr("last_exc", o)
			in.sys.d.SetStr("last_type", o.cls)
			in.sys.d.SetStr("last_value", o)
			in.sys.d.SetStr("last_traceback", t.tbValue(o))
		}
		t.catch(func() { t.method(first2(in.sys.d.Str("stdout")), "flush") })
		if ended >= 0 {
			in.finish(t)
		}
	}, &ended)
	if ended >= 0 {
		return ended, false
	}
	return 0, true
}

// Close is the end of a session at the prompt.
func (in *Interp) Close() {
	st := 0
	in.lock <- struct{}{}
	in.enter(in.first, func() { in.finish(in.first) }, &st)
	in.release(false)
	if in.stop != nil {
		in.stop(nil)
	}
}

// Incomplete reports whether src is the start of something that needs more lines, as the prompt decides it.
func Incomplete(ctx context.Context, src string) (more bool) {
	in := &Interp{os: &unix.Proc{Ctx: ctx}, waiting: new(atomic.Int32)}
	in.first = &Thread{in: in, exc: &excItem{}}
	defer func() {
		budget.From(ctx).Release(in.charged)
		switch e := recover().(type) {
		case nil, *pyErr, *exit:
		case *syntaxError:
			more = e.open || e.atEnd && e.msg != "invalid syntax" && !strings.HasSuffix(src, "\n\n")
		default:
			panic(e)
		}
	}()
	compile(&source{name: "<stdin>", text: src, t: in.first}, "single")
	return blockOpen(src)
}

// blockOpen reports whether src ends in a block that an empty line has not closed yet.
func blockOpen(src string) bool {
	if strings.HasSuffix(src, "\n\n") {
		return false
	}
	src = strings.TrimRight(src, "\n")
	first, _, more := strings.Cut(src, "\n")
	first = strings.TrimSpace(first)
	last := src[strings.LastIndexByte(src, '\n')+1:]
	compound := slices.ContainsFunc([]string{"def ", "class ", "for ", "while ", "if ", "with ", "try:", "async ", "match "}, func(s string) bool { return strings.HasPrefix(first, s) }) && strings.Contains(src, ":")
	if !more {
		return strings.HasPrefix(first, "@") || compound
	}
	return last != strings.TrimLeft(last, " \t") || strings.HasSuffix(last, ":") || compound
}

// waitFor lets the other threads run until ok says yes.
func (t *Thread) waitFor(ok func() bool) {
	for !ok() {
		t.away(func() { t.in.os.Sleep(time.Millisecond) })
		t.stopped()
		t.runSignals()
	}
}
