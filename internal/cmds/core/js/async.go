package js

import (
	"slices"
	"time"

	"github.com/the-it-dept/honeypot/internal/shell"
)

type (
	// coro is a frame that waits: of a generator, of an asynchronous function, or of both.
	coro struct {
		f          *frame
		p          *Object // the promise of an asynchronous function
		o          *Object // the generator
		begun, end bool
		runs       bool
		gen, async bool
		queue      []wish // what an asynchronous generator was asked for
	}
	wish struct {
		how int
		v   any
		p   *Object
	}
	promise struct {
		state int
		v     any
		waits []wait
		heard bool
	}
	wait struct {
		ok, bad any
		p       *Object // of then
		co      *coro
		around  any
	}
	// job is a call for later, or a coroutine to go on with.
	job struct {
		f   any
		a   []any
		p   *Object // gets what it gives
		o   *Object // of setImmediate
		co  *coro
		how int
		own bool // of queueMicrotask
		// around is what the AsyncLocalStorage of the program held when the job was made.
		around any
	}
	timer struct {
		job
		o     *Object
		at    time.Duration
		n     int
		id    int
		every time.Duration
		free  bool // it keeps nothing going
	}
	// watch waits for a descriptor.
	watch struct {
		fd            int
		o             *Object
		read          func()
		write         func()
		reads, writes any // what those two hold
		free          bool
	}
)

const (
	pending = iota
	kept
	broken
)

const (
	send = iota
	throws
	ends
)

const maxJobs = 1 << 20

// coroutine is what a call of a generator or an asynchronous function gives.
func (in *Interp) coroutine(o *Object, f *fn, fr *frame) any {
	co := &coro{f: fr, gen: f.c.gen, async: f.c.async}
	in.charge(200)
	fr.co = co
	if !co.gen {
		co.p = in.promise()
		in.held = append(in.held, co.p)
		in.goOn(co, send, nil)
		in.held = in.held[:len(in.held)-1]
		return co.p
	}
	g := in.object()
	g.class = "Generator"
	if g.proto = in.p.generator; co.async {
		g.class, g.proto = "AsyncGenerator", in.p.asyncGenerator
	}
	if p, ok := in.get(o, k("prototype")).(*Object); ok {
		g.proto = p
	}
	g.in, co.o = co, g
	return g
}

// resume goes on with a frame that waited.
func (in *Interp) resume(co *coro, how int, v any) (r any, sig int) {
	if co.runs {
		panic(in.typeError("Generator is already running"))
	}
	f := co.f
	if co.end || how != send && !co.begun {
		co.end = true
		if how == throws {
			panic(thrown{v})
		}
		return v, returned
	}
	co.runs = true
	good := false
	before := in.f
	defer func() {
		co.runs = false
		if !good {
			co.end = true
		}
		in.f = before
		f.up = nil
		if co.end {
			co.f = nil
		}
	}()
	f.up = before
	if f.n = 1; before != nil {
		f.n = before.n + 1
	}
	if f.n > maxFrames {
		panic(in.rangeError("Maximum call stack size exceeded"))
	}
	in.f = f
	switch how {
	case send:
		if co.begun && !f.all {
			f.st = append(f.st, v)
		}
	default:
		if f.all {
			if it, ok := f.st[len(f.st)-1].(*iter); ok {
				in.f = before
				in.close(it)
				in.f = f
			}
		}
		up := v
		if how == ends {
			up = &returning{v}
		}
		if !in.unwind(up, f) {
			if how == throws {
				panic(thrown{v})
			}
			good, co.end = true, true
			return v, returned
		}
	}
	f.all = false
	co.begun = true
	r, sig = in.exec(f)
	good = true
	co.end = sig == returned
	return r, sig
}

// protect runs f and gives what it threw.
func (in *Interp) protect(f func()) (err any, bad bool) {
	fr, nest, making, nats, held := in.f, in.nest, in.making, len(in.nats), len(in.held)
	defer func() {
		if x := recover(); x != nil {
			t, ok := x.(thrown)
			if !ok {
				panic(x)
			}
			in.f, in.nest, in.making, in.nats, in.held = fr, nest, making, in.nats[:nats], in.held[:held]
			err, bad = t.v, true
		}
	}()
	f()
	return nil, false
}

// goOn runs an asynchronous function up to where it waits, or an asynchronous generator.
func (in *Interp) goOn(co *coro, how int, v any) {
	for {
		var r any
		var sig int
		err, bad := in.protect(func() { r, sig = in.resume(co, how, v) })
		switch {
		case bad:
			if co.gen {
				in.answer(co, broken, err)
				break
			}
			in.settle(co.p, broken, err)
			return
		case sig == awaits:
			var p *Object
			if err, bad = in.protect(func() { p = in.promiseOf(r) }); bad {
				how, v = throws, err
				continue
			}
			in.then(p, wait{co: co})
			return
		case co.gen:
			in.answer(co, kept, in.result(r, sig == returned))
		default:
			in.resolve(co.p, r)
			return
		}
		if len(co.queue) == 0 {
			return
		}
		how, v = co.queue[0].how, co.queue[0].v
	}
}

func (in *Interp) answer(co *coro, state int, v any) {
	if len(co.queue) == 0 {
		return
	}
	p := co.queue[0].p
	if co.queue = co.queue[1:]; state == kept {
		in.resolve(p, v)
	} else {
		in.settle(p, state, v)
	}
}

// ask is next, throw or return of an asynchronous generator.
func (in *Interp) ask(co *coro, how int, v any) *Object {
	p := in.promise()
	in.charge(64)
	co.queue = append(co.queue, wish{how, v, p})
	if len(co.queue) == 1 && !co.runs {
		in.goOn(co, how, v)
	}
	return p
}

func (in *Interp) promise() *Object {
	in.charge(240)
	return &Object{class: "Promise", proto: in.p.promise, in: &promise{}}
}

func (in *Interp) isPromise(v any) (*Object, *promise) {
	if o, ok := v.(*Object); ok {
		if p, ok := o.in.(*promise); ok {
			return o, p
		}
	}
	return nil, nil
}

// promiseOf is Promise.resolve(v).
func (in *Interp) promiseOf(v any) *Object {
	if o, _ := in.isPromise(v); o != nil {
		return o
	}
	p := in.promise()
	in.resolve(p, v)
	return p
}

// resolve settles a promise with a value, or has it follow another.
func (in *Interp) resolve(o *Object, v any) {
	x, ok := v.(*Object)
	if !ok {
		in.settle(o, kept, v)
		return
	}
	if x == o {
		in.settle(o, broken, in.typeError("Chaining cycle detected for promise #<Promise>").v)
		return
	}
	var then any
	if err, bad := in.protect(func() { then = in.get(x, k("then")) }); bad {
		in.settle(o, broken, err)
		return
	}
	if !callable(then) {
		in.settle(o, kept, v)
		return
	}
	if q, p := in.isPromise(x); p != nil && then == in.p.then {
		in.then(q, wait{p: o})
		return
	}
	in.later(job{f: in.func_("", 0, func(any, []any) any {
		ok, bad := in.settlers(o)
		if err, failed := in.protect(func() { in.call(then, x, ok, bad) }); failed {
			in.call(bad, nil, err)
		}
		return nil
	})})
}

// settlers are the two functions that a promise is settled with, once.
func (in *Interp) settlers(o *Object) (ok, bad *Object) {
	done := false
	ok = in.func_("", 1, func(_ any, a []any) any {
		if !done {
			done = true
			in.resolve(o, arg(a, 0))
		}
		return nil
	})
	bad = in.func_("", 1, func(_ any, a []any) any {
		if !done {
			done = true
			in.settle(o, broken, arg(a, 0))
		}
		return nil
	})
	ok.in.(*fn).this, bad.in.(*fn).this = o, o // so that what they hold is weighed
	return ok, bad
}

func (in *Interp) settle(o *Object, state int, v any) {
	p := o.in.(*promise)
	if p.state != pending {
		return
	}
	p.state, p.v = state, v
	l := p.waits
	p.waits = nil
	if state == broken && !p.heard {
		in.unheard = append(in.unheard, o)
	}
	for _, w := range l {
		in.react(w, state, v)
	}
}

func (in *Interp) then(o *Object, w wait) {
	p := o.in.(*promise)
	p.heard = true
	w.around = in.around
	if p.state == pending {
		in.charge(64)
		p.waits = append(p.waits, w)
		return
	}
	in.react(w, p.state, p.v)
}

func (in *Interp) react(w wait, state int, v any) {
	j := job{co: w.co, p: w.p, a: []any{v}, how: state, around: w.around}
	if w.co == nil {
		if j.f = w.ok; state == broken {
			j.f = w.bad
		}
	}
	in.later(j)
}

func (in *Interp) later(j job) {
	if len(in.jobs) > maxJobs {
		panic(outOfMemory{})
	}
	in.charge(80)
	if j.around == nil {
		j.around = in.around
	}
	in.jobs = append(in.jobs, j)
}

// do does one of the small jobs.
func (in *Interp) do(j job) {
	in.around = j.around
	switch {
	case j.co != nil:
		how := send
		if j.how == broken {
			how = throws
		}
		in.goOn(j.co, how, j.a[0])
	case j.p != nil && !callable(j.f):
		if j.how == broken {
			in.settle(j.p, broken, j.a[0])
		} else {
			in.resolve(j.p, j.a[0])
		}
	case j.p != nil:
		var v any
		if err, bad := in.protect(func() { v = in.call(j.f, nil, j.a...) }); bad {
			in.settle(j.p, broken, err)
		} else {
			in.resolve(j.p, v)
		}
	case callable(j.f):
		var this any
		if j.o != nil {
			this = j.o
		}
		in.call(j.f, this, j.a...)
	}
}

// drain does all that is to be done before anything else: nextTick, then the promises.
func (in *Interp) drain() {
	ticked := in.wrote // what is written to a stream leaves something for the next tick
	in.wrote = false
	defer func() { in.below = nil }()
	for {
		switch {
		case len(in.ticksNext) > 0:
			j := in.ticksNext[0]
			in.ticksNext = in.ticksNext[1:]
			in.below, ticked = in.ticking(len(j.a)), true
			in.top(func() { in.do(j) })
		case len(in.jobs) > 0:
			for len(in.jobs) > 0 {
				j := in.jobs[0]
				in.jobs = in.jobs[1:]
				in.step(4)
				in.below = in.tasking(j.own, ticked)
				in.top(func() {
					if err, bad := in.protect(func() { in.do(j) }); bad {
						if j.own { // which node catches on the way, and throws again
							in.thrownAt = where{}
						}
						panic(thrown{err})
					}
				})
			}
		default:
			l := in.unheard
			in.unheard = nil
			for _, o := range l {
				if p := o.in.(*promise); !p.heard {
					p.heard = true
					in.neglected(o, p.v)
				}
			}
			if len(in.ticksNext)+len(in.jobs) == 0 {
				return
			}
		}
	}
}

// ticking is what node has on the stack below what nextTick runs with so many arguments.
func (in *Interp) ticking(n int) []string {
	at := "85:11"
	switch v18 := in.major() == "18"; {
	case v18 && n == 0:
		at = "77:11"
	case v18:
		at = [...]string{"81:21", "82:21", "83:21", "84:21", "85:22"}[min(n, 5)-1]
	case n > 0:
		at = [...]string{"89:21", "90:21", "91:21", "92:21", "93:22"}[min(n, 5)-1]
	}
	return []string{"process.processTicksAndRejections (node:internal/process/task_queues:" + at + ")"}
}

// tasking is the same for the small jobs of promises and of queueMicrotask.
func (in *Interp) tasking(own, ticked bool) (l []string) {
	v18 := in.major() == "18"
	switch {
	case own && v18:
		l = []string{"node:internal/process/task_queues:140:7", "AsyncResource.runInAsyncScope (node:async_hooks:203:9)", "AsyncResource.runMicrotask (node:internal/process/task_queues:137:8)"}
	case own:
		l = []string{"node:internal/process/task_queues:151:7", "AsyncResource.runInAsyncScope (node:async_hooks:214:14)", "AsyncResource.runMicrotask (node:internal/process/task_queues:148:8)"}
	}
	switch {
	case ticked && v18:
		l = append(l, "process.processTicksAndRejections (node:internal/process/task_queues:95:5)")
	case ticked:
		l = append(l, "process.processTicksAndRejections (node:internal/process/task_queues:105:5)")
	}
	return l
}

// top runs f, and does what node does with what nobody catches.
func (in *Interp) top(f func()) {
	if err, bad := in.protect(f); bad {
		in.uncaught(err, false)
	}
}

// loop does what the program left for later, until there is nothing.
func (in *Interp) loop() {
	in.below = nil
	in.drain()
	for !in.round() {
	}
}

// round goes once through what is due, and reports whether that was the last.
func (in *Interp) round() bool {
	{
		now := in.clock()
		if in.rounds++; in.rounds == 1 {
			now += time.Millisecond // which node needs to get here
		}
		for ran := 0; ; ran++ {
			i := in.due(now)
			if i < 0 || ran > 10_000 {
				break
			}
			t := in.timers[i]
			if t.every > 0 {
				t.at = now + t.every
				in.order++
				t.n = in.order
			} else {
				in.timers = slices.Delete(in.timers, i, i+1)
			}
			in.around = t.around
			if in.below = []string{"listOnTimeout (node:internal/timers:588:17)", "process.processTimers (node:internal/timers:523:7)"}; in.major() == "18" {
				in.below = []string{"listOnTimeout (node:internal/timers:569:17)", "process.processTimers (node:internal/timers:512:7)"}
			}
			in.top(func() { in.call(t.f, t.o, t.a...) })
			in.drain()
		}
		soon := in.soon
		in.soon = nil
		for _, j := range soon {
			if in.below = []string{"process.processImmediate (node:internal/timers:485:21)"}; in.major() == "18" {
				in.below = []string{"process.processImmediate (node:internal/timers:476:21)"}
			}
			in.top(func() { in.do(j) })
			in.drain()
		}
		if in.wait(len(soon) > 0 || len(in.soon) > 0); in.idle() {
			before := len(in.jobs)
			in.emit("beforeExit", in.code())
			if in.drain(); in.idle() && before == len(in.jobs) {
				return true
			}
		}
	}
	return false
}

// due is the timer that is first of those whose time has come, or -1.
func (in *Interp) due(now time.Duration) int {
	best := -1
	for i, t := range in.timers {
		if t.at <= now && (best < 0 || t.at < in.timers[best].at || t.at == in.timers[best].at && t.n < in.timers[best].n) {
			best = i
		}
	}
	return best
}

func (in *Interp) idle() bool {
	return len(in.soon) == 0 && len(in.jobs) == 0 && len(in.ticksNext) == 0 && !slices.ContainsFunc(in.kids, func(c *child) bool { return !c.free }) &&
		!slices.ContainsFunc(in.timers, func(t *timer) bool { return !t.free }) &&
		!slices.ContainsFunc(in.watched, func(w *watch) bool { return !w.free && (w.read != nil || w.write != nil) })
}

// wait waits for the first timer, or for a descriptor, or for a child.
func (in *Interp) wait(quick bool) {
	in.around = nil
	in.signals()
	limit := time.Duration(-1)
	now := in.clock()
	for _, t := range in.timers {
		if d := max(0, t.at-now); limit < 0 || d < limit {
			limit = d
		}
	}
	if quick || in.idle() {
		limit = 0
	}
	var read, write []int
	in.charge(16 * len(in.watched))
	for _, w := range in.watched {
		if w.read != nil {
			read = append(read, w.fd)
		}
		if w.write != nil {
			write = append(write, w.fd)
		}
	}
	if len(in.kids) > 0 {
		if in.reap() {
			return
		}
		if limit < 0 || limit > 20*time.Millisecond {
			limit = 20 * time.Millisecond
			if in.waited++; in.waited > 50 { // a child that takes its time
				limit = 100 * time.Millisecond
			}
		}
	}
	if len(read)+len(write) == 0 {
		if limit > 0 {
			in.flush()
			if in.rest(); !in.os.Sleep(limit) && in.os.Ctx.Err() != nil {
				panic(gone{130})
			}
		}
		return
	}
	if limit != 0 {
		in.flush()
		in.rest()
	}
	r, wr, err := in.os.Poll(read, write, limit)
	if err != nil {
		if in.os.Ctx.Err() != nil {
			panic(gone{130})
		}
		return
	}
	for _, w := range slices.Clone(in.watched) {
		if slices.Contains(r, w.fd) && w.read != nil {
			in.top(w.read)
			in.drain()
		}
		if slices.Contains(wr, w.fd) && w.write != nil {
			in.top(w.write)
			in.drain()
		}
	}
}

// signals tells the program of those that it listens to.
func (in *Interp) signals() {
	if len(in.catches) == 0 {
		return
	}
	for _, n := range shell.Caught(in.os.Ctx) {
		if name := in.catches[n]; in.listens(name) {
			in.emit(name, name, float64(n))
			in.drain()
		} else {
			shell.Handle(in.os.Ctx, n, shell.SignalDefault)
			_ = in.os.Kill(in.Sh.PID, n)
		}
	}
}

func (in *Interp) clock() time.Duration { return in.now().Sub(in.began) }

func (in *Interp) watch(fd int, o *Object) *watch {
	for _, w := range in.watched {
		if w.fd == fd {
			return w
		}
	}
	w := &watch{fd: fd, o: o}
	in.charge(80)
	in.watched = append(in.watched, w)
	return w
}

// unwatch forgets a descriptor and closes it.
func (in *Interp) unwatch(fd int) {
	in.watched = slices.DeleteFunc(in.watched, func(w *watch) bool { return w.fd == fd })
	_ = in.os.Close(fd)
}
