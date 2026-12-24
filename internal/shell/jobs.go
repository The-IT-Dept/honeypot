package shell

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"mvdan.cc/sh/v3/syntax"
)

// job is a background command.
type job struct {
	n      int // %n
	pid    int
	text   string
	noisy  bool // it can still write to the client
	b      *budget
	stop   context.CancelCauseFunc
	done   chan struct{}
	status atomic.Int64
	how    atomic.Pointer[string] // "Killed", "Terminated"; nil for a normal end
	halted bool                   // stopped with Ctrl-Z; fg runs it again
	told   bool
}

func (j *job) running() bool {
	select {
	case <-j.done:
		return false
	default:
		return !j.halted
	}
}

// jobs is one shell's job table.
type jobs struct {
	mu   sync.Mutex
	list []*job
	past map[int]int // statuses of finished jobs, by PID, for wait
}

func (t *jobs) all() []*job { t.mu.Lock(); defer t.mu.Unlock(); return append([]*job(nil), t.list...) }

func (t *jobs) running() bool {
	for _, j := range t.all() {
		if j.running() {
			return true
		}
	}
	return false
}

func (t *jobs) add(j *job) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, o := range t.list {
		j.n = max(j.n, o.n)
	}
	j.n++
	t.list = append(t.list, j)
}

func (t *jobs) remove(j *job) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for i, o := range t.list {
		if o == j {
			t.list = append(t.list[:i:i], t.list[i+1:]...)
			break
		}
	}
	if t.past == nil || len(t.past) > 256 {
		t.past = map[int]int{}
	}
	t.past[j.pid] = int(j.status.Load())
}

// disown forgets every job, leaving them running.
func (t *jobs) disown() { t.mu.Lock(); t.list = nil; t.mu.Unlock() }

// background starts st & in a copy of the shell.
func (r *runner) background(ctx context.Context, st *syntax.Stmt) {
	fg := *st
	fg.Background, fg.Coprocess = false, false
	text := strings.TrimSpace(strings.TrimRight(strings.TrimSpace(r.text(st)), "&"))
	r.status = 0
	b := r.b
	if !b.stage(ctx) {
		if ctx.Err() == nil {
			r.errorf("fork: retry: Resource temporarily unavailable")
			r.status = 254
		}
		return
	}
	c := r.fork()
	c.opts.interactive = false
	if r.mode != modePrompt {
		c.fds.set(0, newFile(special{name: "null"})) // no job control: input from /dev/null
	}
	jctx, cancel := context.WithCancelCause(b.ctx)
	timer := time.AfterFunc(maxJobLife, func() { cancel(errKilled) })
	j := &job{text: text, b: b, stop: cancel, done: make(chan struct{})}
	for _, fd := range []int{1, 2} {
		if f := c.fds[fd]; f != nil {
			_, scr := f.device.(*screenEnd)
			j.noisy = j.noisy || scr
		}
	}
	x := r.process(text)
	x.Stat = "S"
	j.pid = r.sys.Procs.spawn(r.sys, x, func() {
		how := "Killed"
		j.how.Store(&how)
		j.status.Store(137)
		cancel(errKilled)
	})
	c.pid = j.pid
	if ce, ok := fg.Cmd.(*syntax.CallExpr); ok && len(ce.Args) > 0 {
		c.direct = j.pid
	}
	b.hold()
	r.jobs.add(j)
	if j.noisy {
		r.sh.mu.Lock()
		r.sh.noisy = append(slices.DeleteFunc(r.sh.noisy, func(o *job) bool { return !o.running() }), j)
		r.sh.mu.Unlock()
	}
	r.lastBg = j.pid
	if r.mode == modePrompt && r.top == 0 {
		r.printErr(fmt.Sprintf("[%d] %d\n", j.n, j.pid))
	}
	r.sys.Sess.Go(func() {
		defer b.release()
		defer b.unstage()
		b.enter()
		defer b.leave()
		defer close(j.done)
		defer timer.Stop()
		defer r.sys.Procs.done(j.pid)
		defer c.end()
		c.guard(func() { c.stmt(jctx, &fg); c.exitTrap(jctx) })
		if j.how.Load() == nil {
			j.status.Store(int64(c.status))
		}
	})
}

// reap tells about jobs that ended, at a prompt, and forgets them.
func (r *runner) reap() {
	for _, j := range r.jobs.all() {
		if j.running() || j.halted {
			continue
		}
		if r.mode == modePrompt && !j.told {
			r.printErr(j.describe(j == r.jobs.newest(), false))
		}
		r.jobs.remove(j)
	}
}

func (t *jobs) newest() *job {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.list) == 0 {
		return nil
	}
	return t.list[len(t.list)-1]
}

// describe is a line of the jobs command.
func (j *job) describe(current, long bool) string {
	state, amp := "Running", " &"
	if !j.running() {
		amp = ""
		st := j.status.Load()
		switch how := j.how.Load(); {
		case j.halted:
			state = "Stopped"
		case how != nil:
			state = *how
		case st == 0:
			state = "Done"
		default:
			state = fmt.Sprintf("Exit %d", st)
		}
	}
	mark := " "
	if current {
		mark = "+"
	}
	pid := ""
	if long {
		pid = fmt.Sprintf("%5d ", j.pid)
	}
	return fmt.Sprintf("[%d]%s  %s%-24s%s%s\n", j.n, mark, pid, state, j.text, amp)
}

// job finds %1, %+, %%, %-, %name or a PID.
func (r *runner) job(spec string) *job {
	l := r.jobs.all()
	name, ok := strings.CutPrefix(spec, "%")
	if !ok {
		pid := atoi(spec)
		for _, j := range l {
			if j.pid == pid {
				return j
			}
		}
		return nil
	}
	switch name {
	case "", "%", "+":
		if len(l) > 0 {
			return l[len(l)-1]
		}
		return nil
	case "-":
		if len(l) > 1 {
			return l[len(l)-2]
		}
		return nil
	}
	for _, j := range l {
		if n := atoi(name); n > 0 && j.n == n || n == 0 && strings.HasPrefix(j.text, name) {
			return j
		}
	}
	return nil
}

// await waits for a job, or for ctx.
func (r *runner) await(ctx context.Context, j *job) int {
	wake := r.b.idle()
	select {
	case <-j.done:
	case <-ctx.Done():
	}
	wake()
	if ctx.Err() != nil {
		return 130
	}
	st := int(j.status.Load())
	j.told = true
	r.jobs.remove(j)
	return st
}

func (r *runner) builtinWait(ctx context.Context, args []string) int {
	for len(args) > 0 && strings.HasPrefix(args[0], "-") && len(args[0]) > 1 {
		args = args[1:]
	}
	if len(args) == 0 {
		for _, j := range r.jobs.all() {
			if !j.halted {
				r.await(ctx, j)
			}
		}
		return b2i(ctx.Err() != nil) * 130
	}
	st := 0
	for _, a := range args {
		if j := r.job(a); j != nil {
			st = r.await(ctx, j)
			continue
		}
		r.jobs.mu.Lock()
		old, ok := r.jobs.past[atoi(a)]
		r.jobs.mu.Unlock()
		switch {
		case ok:
			st = old
		case strings.HasPrefix(a, "%"):
			r.errorf("wait: %s: no such job", a)
			st = 127
		case atoi(a) == 0:
			r.errorf("wait: `%s': not a pid or valid job spec", a)
			st = 1
		default:
			if !r.dash {
				r.errorf("wait: pid %s is not a child of this shell", a)
			}
			st = 127
		}
	}
	return st
}

func (r *runner) builtinJobs(ctx context.Context, args []string) int {
	long, only := false, false
	for _, a := range args {
		long = long || strings.HasPrefix(a, "-") && strings.Contains(a, "l")
		only = only || strings.HasPrefix(a, "-") && strings.Contains(a, "p")
	}
	var b strings.Builder
	l := r.jobs.all()
	for i, j := range l {
		if only {
			fmt.Fprintln(&b, j.pid)
			continue
		}
		b.WriteString(j.describe(i == len(l)-1, long))
	}
	st := r.print(ctx, "jobs", b.String())
	for _, j := range l {
		if !j.running() && !j.halted {
			r.jobs.remove(j)
		}
	}
	return st
}

// foreground is fg, or with front false bg.
func foreground(name string, front bool) builtin {
	return func(r *runner, ctx context.Context, args []string) int {
		if r.mode != modePrompt {
			r.errorf("%s: no job control", name)
			return 1
		}
		spec := "%+"
		if len(args) > 0 {
			spec = args[0]
			if !strings.HasPrefix(spec, "%") {
				spec = "%" + spec
			}
		}
		j := r.job(spec)
		if j == nil {
			r.errorf("%s: %s: no such job", name, strings.TrimPrefix(or(strings.TrimPrefix(spec, "%+"), "current"), "%"))
			return 1
		}
		if front {
			r.print(ctx, name, j.text+"\n")
			if !j.halted {
				return r.await(ctx, j)
			}
			r.jobs.remove(j)
			r.eval(ctx, j.text)
			return r.status
		}
		if !j.halted {
			r.errorf("bg: job %d already in background", j.n)
			return 0
		}
		r.jobs.remove(j)
		r.eval(ctx, j.text+" &")
		return 0
	}
}

// halt is Ctrl-Z: the line is ended, and kept so that fg can start it again.
func (r *runner) halt(text string) {
	done := make(chan struct{})
	j := &job{text: text, b: r.b, stop: func(error) {}, done: done, halted: true, pid: r.sys.Procs.spawn(r.sys, r.process(text), nil)}
	r.sys.Procs.done(j.pid)
	r.jobs.add(j)
	r.printErr("\n" + j.describe(true, false))
}

var signals = []string{"", "HUP", "INT", "QUIT", "ILL", "TRAP", "ABRT", "BUS", "FPE", "KILL", "USR1", "SEGV", "USR2", "PIPE", "ALRM", "TERM",
	"STKFLT", "CHLD", "CONT", "STOP", "TSTP", "TTIN", "TTOU", "URG", "XCPU", "XFSZ", "VTALRM", "PROF", "WINCH", "IO", "PWR", "SYS"}

// signal parses 9, KILL or SIGKILL, returning -1 for anything else.
func signal(s string) int {
	if s == "0" || s == "EXIT" {
		return 0
	}
	if n := atoi(s); n > 0 && n < 65 {
		return n
	}
	s = strings.TrimPrefix(strings.ToUpper(s), "SIG")
	for i, n := range signals {
		if i > 0 && n == s {
			return i
		}
	}
	return -1
}

func signalList() string {
	var b strings.Builder
	for i, n := range signals[1:] {
		fmt.Fprintf(&b, "%2d) SIG%s", i+1, n)
		if (i+1)%5 == 0 {
			b.WriteByte('\n')
		} else {
			b.WriteByte('\t')
		}
	}
	b.WriteByte('\n')
	return b.String()
}

func (r *runner) builtinKill(ctx context.Context, args []string) int {
	usage := "kill: usage: kill [-s sigspec | -n signum | -sigspec] pid | jobspec ... or kill -l [sigspec]\n"
	sig := 15
	if len(args) > 0 {
		a := args[0]
		switch {
		case a == "-l" || a == "-L":
			if len(args) == 1 {
				return r.print(ctx, "kill", signalList())
			}
			for _, s := range args[1:] {
				if n := signal(s); n <= 0 {
					r.errorf("kill: %s: invalid signal specification", s)
					return 1
				} else if atoi(s) > 0 {
					r.print(ctx, "kill", signals[n%128%len(signals)]+"\n")
				} else {
					r.print(ctx, "kill", fmt.Sprintln(n))
				}
			}
			return 0
		case a == "-s" || a == "-n":
			if len(args) < 2 {
				r.errorf("kill: %s: option requires an argument", a)
				return 1
			}
			sig, a, args = signal(args[1]), args[1], args[2:]
		case a == "--":
			args = args[1:]
		case len(a) > 1 && a[0] == '-':
			sig, a, args = signal(a[1:]), a[1:], args[1:]
		}
		if sig < 0 {
			r.errorf("kill: %s: invalid signal specification", a)
			return 1
		}
	}
	if len(args) > 0 && args[0] == "--" {
		args = args[1:]
	}
	if len(args) == 0 {
		r.printErr(usage)
		return 2
	}
	st := 0
	for _, a := range args {
		if strings.HasPrefix(a, "%") {
			j := r.job(a)
			if j == nil {
				r.errorf("kill: %s: no such job", a)
				st = 1
				continue
			}
			if how := "Terminated"; j.halted && sig != 0 && sig != 18 {
				if sig == 9 {
					how = "Killed"
				}
				j.halted = false
				j.how.Store(&how)
				j.status.Store(int64(128 + sig))
				close(j.done)
				continue
			}
			r.kill(ctx, j.pid, sig)
			continue
		}
		pid := atoi(strings.TrimPrefix(a, "-"))
		if pid == 0 && a != "0" {
			r.errorf("kill: `%s': not a pid or valid job spec", a)
			st = 1
			continue
		}
		switch err := r.kill(ctx, pid, sig); {
		case err == "":
		case r.dash:
			r.errorf("kill: %s\n", err)
			st = 1
		default:
			r.errorf("kill: (%s) - %s", a, err)
			st = 1
		}
	}
	if r.flow == flowExit {
		return r.status // it was this shell
	}
	return st
}

// kill sends a signal to a pretend process, returning the error's text.
func (r *runner) kill(ctx context.Context, pid, sig int) string {
	if pid == r.shellPID() || pid == r.pid {
		if sig == 0 || sig >= len(signals) {
			return ""
		}
		if t, ok := r.traps[signals[sig]]; ok && sig != 9 {
			if t != "" {
				r.trap(ctx, t)
			}
			return ""
		}
		// A shell at a prompt ignores the signals that would end another.
		if sig == 9 || sig == 1 || r.mode != modePrompt && (sig < 16 || sig == 24 || sig == 25) && sig != 11 {
			r.sh.nosave = r.sh.nosave || sig == 9
			r.status, r.flow = 128+sig, flowExit
		}
		return ""
	}
	for _, p := range r.sys.Procs.List() {
		if p.PID != pid {
			continue
		}
		if r.sys.User.UID != 0 && p.User != r.sys.User.Name {
			return "Operation not permitted"
		}
		if sig != 0 && sig != 17 && sig != 18 && sig != 28 && pid > 2 {
			r.sys.Procs.Kill(pid)
			for _, j := range r.jobs.all() {
				if how := "Terminated"; j.pid == pid && sig != 9 {
					j.how.Store(&how)
					j.status.Store(int64(128 + sig))
				}
			}
		}
		return ""
	}
	return "No such process"
}
