package py

import (
	_ "embed"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/cmds/core/unix"
	"github.com/the-it-dept/honeypot/internal/shell"
)

// This file has the modules _thread and _signal.

// consts.txt has the numbers that Linux and its libraries give names to: a module, a name and a number on each line.
//
//go:embed consts.txt
var constText string

// constants gives a module those of consts.txt.
func (n *native) constants(module string) {
	for l := range strings.Lines(constText) {
		if s, ok := strings.CutPrefix(l, module+" "); ok {
			k, v, _ := strings.Cut(strings.TrimSpace(s), " ")
			x, _ := strconv.ParseInt(v, 10, 64)
			n.d.SetStr(k, x)
		}
	}
}

type lock struct {
	held  bool
	by    int64 // of an RLock
	depth int
	re    bool
}

var (
	lockT  = newType("_thread.lock")
	rlockT = newType("_thread.RLock")
	localT = newType("_thread._local")
	hookT  = structSeq("_thread._ExceptHookArgs", 4, "exc_type", "exc_value", "exc_traceback", "thread")
)

func (l *lock) pyType() *Type {
	if l.re {
		return rlockT
	}
	return lockT
}

// take waits for a lock, for at most limit unless that is negative.
func (l *lock) take(t *Thread, wait bool, limit time.Duration) bool {
	if l.re && l.held && l.by == t.id {
		l.depth++
		return true
	}
	if l.held && wait {
		end := time.Now().Add(limit)
		pause := 50 * time.Microsecond
		for l.held && (limit < 0 || time.Now().Before(end)) {
			d := pause
			if limit >= 0 {
				d = min(d, time.Until(end))
			}
			t.away(func() { t.in.os.Sleep(max(d, 0)) })
			t.stopped()
			t.runSignals()
			pause = min(pause*2, 5*time.Millisecond)
		}
	}
	if l.held {
		return false
	}
	l.held, l.by, l.depth = true, t.id, 1
	return true
}

func (l *lock) drop(t *Thread) {
	if !l.held || l.re && l.by != t.id {
		if l.re {
			t.raise(RuntimeError, "cannot release un-acquired lock")
		}
		t.raise(RuntimeError, "release unlocked lock")
	}
	if l.depth--; l.depth <= 0 {
		l.held = false
	}
}

// begin starts a thread that runs f.
func (t *Thread) begin(f func(t *Thread)) *Thread {
	in := t.in
	if len(in.threads) >= manyThreads/2 && len(in.threads) >= in.crowd {
		t.collect() // some may wait for what nobody will send
		t.away(func() { time.Sleep(20 * time.Millisecond) })
		in.crowd = 2 * len(in.threads)
	}
	if len(in.threads) >= manyThreads {
		t.raise(RuntimeError, "can't start new thread")
	}
	x := in.newThread()
	x.hold = true
	in.os.Sh.Thread(in.os.Ctx, func() {
		defer close(x.over)
		x.acquire()
		defer func() {
			delete(in.threads, x.id)
			if e := recover(); e != nil {
				q, ok := e.(*exit)
				if !ok {
					in.leave(x)
					panic(e)
				}
				if q.now && in.quit == nil {
					in.quit = q
					in.stop(nil)
				}
			}
			for _, l := range x.left {
				l.held = false
			}
			in.leave(x)
		}()
		f(x)
	})
	return x
}

// leave is the end of a thread's turn, if it has one.
func (in *Interp) leave(x *Thread) {
	if !x.hold {
		x.hold = true
		select {
		case <-in.lock:
		default:
		}
	}
}

func init() {
	for _, c := range []*Type{lockT, rlockT} {
		acquire := func(t *Thread, a []Value) Value {
			wait, limit := true, time.Duration(-1)
			if a[1] != nil {
				wait = t.truth(a[1])
			}
			if a[2] != nil {
				f := t.float(a[2])
				switch {
				case !wait && f != -1:
					t.raise(ValueError, "can't specify a timeout for a non-blocking call")
				case f < 0 && f != -1:
					t.raise(ValueError, "timeout value must be a non-negative number")
				case f > 9e9:
					t.raise(OverflowError, "timeout value is too large")
				case f >= 0:
					limit = time.Duration(f * 1e9)
				}
			}
			return a[0].(*lock).take(t, wait, limit)
		}
		release := func(t *Thread, a []Value) Value { a[0].(*lock).drop(t); return None }
		c.def("acquire", "blocking=, timeout=", acquire)
		c.def("release", "", release)
		c.def("__enter__", "", func(t *Thread, a []Value) Value { return acquire(t, []Value{a[0], nil, nil}) })
		c.def("__exit__", "*args", release)
		c.def("_at_fork_reinit", "", func(_ *Thread, a []Value) Value { l := a[0].(*lock); l.held, l.depth = false, 0; return None })
		c.def("__repr__", "", func(t *Thread, a []Value) Value {
			l := a[0].(*lock)
			state := "unlocked"
			if l.held {
				state = "locked"
			}
			more := ""
			if l.re {
				more = t.sprintf(" owner=%d count=%d", map[bool]int64{true: t.ident(l.by)}[l.held], l.depth)
			}
			return t.cat("<", state, " ", c.full(), " object", more, " at ", t.at0x(l), ">")
		})
	}
	lockT.def("locked", "", func(_ *Thread, a []Value) Value { return a[0].(*lock).held })
	lockT.def("acquire_lock", "blocking=, timeout=", func(t *Thread, a []Value) Value { return a[0].(*lock).take(t, a[1] == nil || t.truth(a[1]), -1) })
	rlockT.make = func(*Thread, []Value, *Kw) Value { return &lock{re: true} }
	rlockT.def("_is_owned", "", func(t *Thread, a []Value) Value { l := a[0].(*lock); return l.held && l.by == t.id })
	rlockT.def("_recursion_count", "", func(t *Thread, a []Value) Value {
		if l := a[0].(*lock); l.held && l.by == t.id {
			return int64(l.depth)
		}
		return int64(0)
	})
	rlockT.def("_release_save", "", func(t *Thread, a []Value) Value {
		l := a[0].(*lock)
		s := NewTuple(int64(l.depth), l.by)
		l.held, l.depth = false, 0
		return s
	})
	rlockT.def("_acquire_restore", "state, /", func(t *Thread, a []Value) Value {
		l := a[0].(*lock)
		l.take(t, true, -1)
		l.depth = int(t.index(t.item(a[1], int64(0))))
		return None
	})

	localT.make = func(t *Thread, a []Value, kw *Kw) Value {
		o := &Object{cls: a[0].(*Type), dict: NewDict()}
		o.val = &perThread{of: map[int64]*Dict{t.id: o.dict}, a: a[1:], kw: kw}
		return o
	}
	localT.hasDict = true

	m := library("_thread", nil)
	m.set("LockType", lockT)
	m.set("RLock", rlockT)
	m.set("_local", localT)
	m.set("error", RuntimeError)
	m.set("TIMEOUT_MAX", 9223372036.0)
	m.set("_ExceptHookArgs", hookT)
	for _, s := range []string{"allocate_lock", "allocate"} {
		m.fn(s, "", func(*Thread, []Value) Value { return &lock{} })
	}
	start := func(t *Thread, a []Value) Value {
		if !t.callable(a[0]) {
			t.raise(TypeError, "first arg must be callable")
		}
		args := t.list(a[1])
		var kw *Kw
		if d, ok := orNone(a[2]).(*Dict); ok {
			kw = &Kw{}
			t.eachItem(d, func(k, v Value) { kw.k, kw.v = append(kw.k, t.str(k)), append(kw.v, v) })
		}
		x := t.begin(func(x *Thread) {
			if o := x.catch(func() { x.call(a[0], args, kw) }); o != nil && !o.cls.is(SystemExit) {
				x.in.say(x, func() string {
					return x.cat("Exception ignored in thread started by: ", x.repr(a[0]), "\n", x.traceback(o, nil))
				})
			}
		})
		return t.ident(x.id)
	}
	m.fn("start_new_thread", "function, args, kwargs=, /", start)
	m.fn("start_new", "function, args, kwargs=, /", start)
	m.fn("get_ident", "", func(t *Thread, _ []Value) Value { return t.ident(t.id) })
	m.fn("get_native_id", "", func(t *Thread, _ []Value) Value { return int64(t.in.os.Sh.PID) + t.id - 1 })
	m.fn("_count", "", func(t *Thread, _ []Value) Value { return int64(len(t.in.threads) - 1) })
	m.fn("stack_size", "size=, /", func(*Thread, []Value) Value { return int64(0) })
	m.fn("daemon_threads_allowed", "", func(*Thread, []Value) Value { return true })
	m.fn("_is_main_interpreter", "", func(*Thread, []Value) Value { return true })
	m.fn("interrupt_main", "signum=, /", func(t *Thread, a []Value) Value {
		n := 2
		if a[0] != nil {
			n = int(t.index(a[0]))
		}
		if n == 2 && t.in.signals[2] == nil {
			t.in.interrupt = true
			return None
		}
		_ = t.in.os.Kill(0, n)
		return None
	})
	for _, s := range []string{"exit", "exit_thread"} {
		m.fn(s, "", func(t *Thread, _ []Value) Value { t.throw(newExc(SystemExit)); return nil })
	}
	m.fn("_set_sentinel", "", func(t *Thread, _ []Value) Value {
		l := &lock{}
		t.left = append(t.left, l)
		return l
	})
	m.fn("_excepthook", "exc_info, /", func(t *Thread, a []Value) Value {
		l := t.list(a[0])
		if len(l) < 4 || l[0] == Value(SystemExit) {
			return None
		}
		name := Value(t.ident(t.id))
		if l[3] != None {
			name = t.getattr(l[3], "name")
		}
		if o, ok := l[1].(*Object); ok {
			t.in.say(t, func() string { return t.cat("Exception in thread ", t.str(name), ":\n", t.traceback(o, nil)) })
		}
		return None
	})

	signals()
}

// perThread is what a threading.local holds: a dictionary for each thread.
type perThread struct {
	of map[int64]*Dict
	a  []Value
	kw *Kw
}

func (p *perThread) weight(w *weigher) int {
	for _, d := range p.of {
		w.add(d)
	}
	return 64
}

// here makes the attributes of a threading.local those of this thread.
func (p *perThread) here(t *Thread, o *Object) {
	d := p.of[t.id]
	if o.dict == d {
		return
	}
	if d == nil {
		d = NewDict()
		p.of[t.id] = d
		o.dict = d
		if f := o.cls.find("__init__"); f != nil {
			if _, ok := f.(*Function); ok {
				t.call(f, t.push([]Value{o}, p.a...), p.kw)
			}
		}
	}
	o.dict = d
}

func signals() {
	m := library("_signal", nil)
	m.constants("_signal")
	m.set("SIG_DFL", int64(0))
	m.set("SIG_IGN", int64(1))
	m.set("ItimerError", OSError)
	m.fn("default_int_handler", "signalnum, frame, /", func(t *Thread, _ []Value) Value { t.throw(newExc(KeyboardInterrupt)); return nil })
	number := func(t *Thread, v Value) int {
		n := t.index(v)
		if n < 1 || n > 64 {
			t.raise(ValueError, "signal number out of range")
		}
		return int(n)
	}
	now := func(t *Thread, n int) Value {
		if h, ok := t.in.signals[n]; ok {
			return h
		}
		switch n {
		case 2:
			return first2(natives["_signal"].d.Str("default_int_handler"))
		case 13, 25:
			return int64(1)
		}
		return int64(0)
	}
	m.fn("getsignal", "signalnum, /", func(t *Thread, a []Value) Value { return now(t, number(t, a[0])) })
	m.fn("signal", "signalnum, handler, /", func(t *Thread, a []Value) Value {
		n := number(t, a[0])
		if t != t.in.first {
			t.raise(ValueError, "signal only works in main thread of the main interpreter")
		}
		if n == 9 || n == 19 {
			t.throw(osError(22))
		}
		was := now(t, n)
		how := shell.SignalCatch
		if !t.callable(a[1]) {
			switch t.intOf(a[1]) {
			case int64(0):
				how = shell.SignalDefault
			case int64(1):
				how = shell.SignalIgnore
			default:
				t.raise(TypeError, "signal handler must be signal.SIG_IGN, signal.SIG_DFL, or a callable object")
			}
		}
		t.in.signals[n] = a[1]
		if n != 2 || a[1] != first2(natives["_signal"].d.Str("default_int_handler")) {
			shell.Handle(t.in.os.Ctx, n, how)
		}
		return was
	})
	m.fn("raise_signal", "signalnum, /", func(t *Thread, a []Value) Value {
		n := number(t, a[0])
		if h := now(t, n); n == 2 && t.in.signals[2] == nil {
			t.call1(h, int64(2), None)
		}
		t.check(t.in.os.Kill(0, n))
		t.stopped()
		t.runSignals()
		return None
	})
	m.fn("strsignal", "signalnum, /", func(t *Thread, a []Value) Value {
		if s, ok := unix.SignalTexts[int64(number(t, a[0]))]; ok {
			return s
		}
		return None
	})
	m.fn("valid_signals", "", func(t *Thread, _ []Value) Value {
		s := &Set{}
		for i := range 64 {
			if i != 31 && i != 32 {
				t.add(s, int64(i+1))
			}
		}
		return s
	})
	m.fn("pthread_sigmask", "how, mask, /", func(*Thread, []Value) Value { return &Set{} })
	m.fn("sigpending", "", func(*Thread, []Value) Value { return &Set{} })
	m.fn("siginterrupt", "signalnum, flag, /", func(*Thread, []Value) Value { return None })
	m.fn("set_wakeup_fd", "fd, /, *, warn_on_full_buffer=", func(t *Thread, a []Value) Value {
		was := t.in.wakeup
		t.in.wakeup = int(t.index(a[0]))
		if was == 0 {
			was = -1
		}
		return int64(was)
	})
	m.fn("pthread_kill", "thread_id, signalnum, /", func(t *Thread, a []Value) Value {
		t.check(t.in.os.Kill(0, int(t.index(a[1]))))
		return None
	})
	m.fn("pause", "", func(t *Thread, _ []Value) Value {
		t.sync()
		t.away(func() { t.in.os.Sleep(1 << 62) })
		t.stopped()
		t.runSignals()
		return None
	})
	wait := func(t *Thread, a []Value) Value {
		want := map[int]bool{}
		for _, v := range t.list(a[0]) {
			n := number(t, v)
			want[n] = true
			shell.Handle(t.in.os.Ctx, n, shell.SignalCatch)
		}
		for {
			t.away(func() { t.in.os.Sleep(1 << 62) })
			t.stopped()
			for _, n := range shell.Caught(t.in.os.Ctx) {
				if want[n] {
					return int64(n)
				}
			}
		}
	}
	m.fn("sigwait", "sigset, /", wait)
	set := func(t *Thread, after, every time.Duration) (left, again float64) {
		in := t.in
		if in.alarm != nil {
			in.alarm.stop()
			left, again = max(0, time.Until(in.alarm.at).Seconds()), in.alarm.every.Seconds()
			in.alarm = nil
		}
		if after > 0 {
			x := &alarm{at: time.Now().Add(after), every: every}
			os := in.os
			tm := time.NewTimer(after)
			over := make(chan struct{})
			ctx := os.Ctx
			os.Sh.Sess.Go(func() {
				defer tm.Stop()
				for {
					select {
					case <-tm.C:
					case <-over:
						return
					case <-ctx.Done():
						return
					}
					if _ = os.Kill(0, 14); every <= 0 {
						return
					}
					tm.Reset(max(every, time.Millisecond))
				}
			})
			x.stop = func() { close(over) }
			in.alarm = x
		}
		return left, again
	}
	m.fn("alarm", "seconds, /", func(t *Thread, a []Value) Value {
		left, _ := set(t, time.Duration(min(t.index(a[0]), 1<<30))*time.Second, 0)
		return int64(left + 0.999)
	})
	m.fn("setitimer", "which, seconds, interval=, /", func(t *Thread, a []Value) Value {
		if t.index(a[0]) != 0 {
			t.unknown("signal.setitimer of processor time")
			return NewTuple(0.0, 0.0)
		}
		every := 0.0
		if a[2] != nil {
			every = t.float(a[2])
		}
		l, e := set(t, time.Duration(min(t.float(a[1]), 1e9)*1e9), time.Duration(min(every, 1e9)*1e9))
		return NewTuple(l, e)
	})
	m.fn("getitimer", "which, /", func(t *Thread, _ []Value) Value {
		if x := t.in.alarm; x != nil {
			return NewTuple(max(0, time.Until(x.at).Seconds()), x.every.Seconds())
		}
		return NewTuple(0.0, 0.0)
	})
}

type alarm struct {
	at    time.Time
	every time.Duration
	stop  func()
}
