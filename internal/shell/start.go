package shell

import (
	"context"
	"io"
	"slices"
	"strings"
	"syscall"
)

// This file is for commands that are interpreters: their programs start processes that run beside them, become two with
// fork, have threads, and catch signals.

// Child is a process that Spawn or Fork made.
type Child struct {
	PID  int
	done chan struct{}

	status, sig int
}

// Done is closed when the process has ended.
func (c *Child) Done() <-chan struct{} { return c.done }

// Status is how it ended: with an exit status, or by a signal if that is not 0. It is known once Done is closed.
func (c *Child) Status() (status, sig int) { return c.status, c.sig }

// Fork starts a process that is a copy of p: run is what it does, and what run returns its status. The context that run
// gets ends when the process is killed.
func (p *Proc) Fork(ctx context.Context, title string, run func(ctx context.Context, q *Proc) int) (*Child, error) {
	return p.begin(ctx, title, func(r *runner, proc *process) {
		q := *p
		q.PID, q.fds = proc.pid, r.fds.given()
		proc.mu.Lock()
		proc.about.env = p.Environ
		proc.mu.Unlock()
		ctx, over := r.counted(proc.ctx, proc, []string{title})
		defer over()
		r.status = run(ctx, &q)
	})
}

// Spawn runs a program that has been looked up, in p's directory with its environment and streams, as a process beside
// the one that asks. others are its descriptors above 2.
func (p *Proc) Spawn(ctx context.Context, file string, argv []string, others map[int]any) (*Child, error) {
	return p.begin(ctx, strings.Join(argv, " "), func(r *runner, proc *process) {
		for fd := range r.fds {
			if fd > 2 {
				r.fds.set(fd, nil)
			}
		}
		for fd, s := range others {
			r.fds.set(fd, toFile(s))
		}
		r.direct = instead
		r.status = r.execute(r.framed(proc.ctx), file, argv)
	})
}

func (p *Proc) begin(ctx context.Context, title string, run func(r *runner, proc *process)) (*Child, error) {
	r, end, ok := p.prepare(ctx, false)
	if !ok {
		return nil, syscall.EAGAIN
	}
	b := r.b
	if err := b.stage(ctx); err != nil {
		end()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, syscall.EAGAIN
	}
	x := r.process(title)
	x.PPID = p.PID
	proc, over := r.sys.Procs.live(b.ctx, r.sys, x, b, r.proc, nil)
	r.proc, r.pid = proc, proc.pid
	c := &Child{PID: proc.pid, done: make(chan struct{})}
	b.hold()
	p.Sess.Go(func() {
		defer b.release()
		defer b.unstage()
		b.changeOf(proc, 1, 0, 0)
		defer b.changeOf(proc, -1, 0, 0)
		defer close(c.done)
		defer over()
		defer end()
		defer func() { c.status, c.sig = r.status, died(proc.ctx) }()
		r.guard(func() { run(r, proc) })
	})
	return c, nil
}

// Thread runs f beside its caller as a part of the same process, on the same budget.
func (p *Proc) Thread(ctx context.Context, f func()) {
	b, who := (*quota)(nil), (*process)(nil)
	if fr, ok := frameOf(ctx); ok {
		b, who = fr.b, fr.proc
		b.hold()
	}
	p.Sess.Go(func() {
		if b != nil {
			defer b.release()
			b.changeOf(who, 1, 0, 1)
			defer b.changeOf(who, -1, 0, -1)
		}
		f()
	})
}

// What a process does about a signal.
const (
	SignalDefault = iota
	SignalIgnore
	SignalCatch
)

// Rename gives the process of ctx another name, another command line or both.
func (p *Proc) Rename(ctx context.Context, name string, args []string) {
	f, ok := frameOf(ctx)
	if !ok || f.proc == nil {
		return
	}
	f.proc.mu.Lock()
	if name != "" {
		f.proc.about.name = name[:min(len(name), 15)]
	}
	if len(args) > 0 {
		f.proc.about.args = args
	}
	a := f.proc.about
	f.proc.mu.Unlock()
	p.Procs.entitle(f.proc.pid, a)
}

// Handle sets what the process of ctx does about a signal. The caught ones are had from Caught.
func Handle(ctx context.Context, sig, how int) {
	if f, ok := frameOf(ctx); ok && f.proc != nil {
		f.proc.trapped(sig, map[int]string{SignalCatch: "catch"}[how], how != SignalDefault)
	}
}

// Caught takes the signals that have come since the last time, for which Handle was told to catch them.
func Caught(ctx context.Context) []int {
	if f, ok := frameOf(ctx); ok && f.proc != nil {
		return f.proc.take()
	}
	return nil
}

// Signalled is closed when a caught signal comes. It is nil when ctx is of no process.
func Signalled(ctx context.Context) <-chan struct{} {
	f, ok := frameOf(ctx)
	if !ok || f.proc == nil {
		return nil
	}
	wake, now := f.proc.waiting()
	if now {
		c := make(chan struct{})
		close(c)
		return c
	}
	return wake
}

// Descriptors are those above 2 that the program was given, with what reads and writes them.
func (p *Proc) Descriptors(ctx context.Context) map[int]io.ReadWriteCloser {
	out := map[int]io.ReadWriteCloser{}
	f, ok := frameOf(ctx)
	if !ok {
		return out
	}
	for _, fd := range slices.Sorted(func(yield func(int) bool) {
		for fd := range p.fds {
			if !yield(fd) {
				return
			}
		}
	}) {
		if file := p.fds[fd].take(); file != nil {
			out[fd] = &opened{stream{f: file, t: task{ctx: ctx, b: f.b}}, func() {}}
		}
	}
	return out
}

// Ready reports whether reading from one of a Proc's streams would return at once, and false for ok when that cannot be
// told.
func Ready(r io.Reader) (ready, ok bool) {
	switch s := r.(type) {
	case *stream:
		return s.f == nil || s.f.ready(), true
	case *opened:
		return s.f == nil || s.f.ready(), true
	}
	return false, false
}
