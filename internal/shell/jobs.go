package shell

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// job is a command the shell started and can stop, continue and wait for.
type job struct {
	n     int // %n, 0 for one in the foreground that has never been stopped
	pid   int
	text  string
	dir   string
	b     *quota
	group *group
	fds   [2]int // of a coprocess
	out   *pipe
	name  string // its variable

	done   chan struct{}
	stops  chan int // told each time it is stopped
	status int      // these three are set before done is closed
	sig    int
	pipes  []int

	mu     sync.Mutex
	halted bool
	told   bool
	struck bool  // by the kill of the last line
	seq    int64 // when it was started or stopped, to tell which is the current job
	life   *time.Timer
	over   bool   // it has ended, and life must not run
	mode   func() // puts the terminal back as the job had it
}

func (j *job) ended() bool { return isClosed(j.done) }

func (j *job) stopped() bool { j.mu.Lock(); defer j.mu.Unlock(); return j.halted }
func (j *job) running() bool { return !j.ended() && !j.stopped() }

// strike notes that this line kills the job, or that another line begins.
func (j *job) strike(is bool) { j.mu.Lock(); j.struck = is; j.mu.Unlock() }

func (j *job) spared() bool { j.mu.Lock(); defer j.mu.Unlock(); return j.struck }

func (j *job) halt(sig int) {
	j.mu.Lock()
	j.halted, j.told, j.seq = true, false, nextSeq()
	j.mu.Unlock()
	select {
	case j.stops <- sig:
	default:
	}
}

func (j *job) resume() {
	j.mu.Lock()
	j.halted, j.seq = false, nextSeq()
	j.mu.Unlock()
	select {
	case <-j.stops:
	default:
	}
	j.group.signal(sigCONT)
}

var seq struct {
	sync.Mutex
	n int64
}

func nextSeq() int64 { seq.Lock(); defer seq.Unlock(); seq.n++; return seq.n }

// jobs is one shell's job table.
type jobs struct {
	mu   sync.Mutex
	list []*job
	past map[int]int // statuses of finished jobs, by PID, for wait
	wake chan struct{}
}

func (t *jobs) all() []*job { t.mu.Lock(); defer t.mu.Unlock(); return slices.Clone(t.list) }

func (t *jobs) running() bool { return slices.ContainsFunc(t.all(), (*job).running) }

func (t *jobs) add(j *job) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if j.n != 0 {
		return
	}
	for _, o := range t.list {
		j.n = max(j.n, o.n)
	}
	j.n++
	t.list = append(t.list, j)
}

func (t *jobs) remove(j *job) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.list = slices.DeleteFunc(slices.Clone(t.list), func(o *job) bool { return o == j })
	if t.past == nil || len(t.past) > 256 {
		t.past = map[int]int{}
	}
	if j.ended() {
		t.past[j.pid] = j.status
	}
}

// disown forgets every job, leaving them running.
func (t *jobs) disown() { t.mu.Lock(); t.list = nil; t.mu.Unlock() }

// changes returns a channel that is closed when some job ends.
func (t *jobs) changes() <-chan struct{} {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.wake == nil {
		t.wake = make(chan struct{})
	}
	return t.wake
}

func (t *jobs) changed() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.wake != nil {
		close(t.wake)
		t.wake = nil
	}
}

// current returns the jobs that %+ and %- mean: the last ones stopped, then the last ones started.
func (t *jobs) current() (now, before *job) {
	l := t.all()
	slices.SortStableFunc(l, func(a, b *job) int {
		x, y := a.stopped() && !a.ended(), b.stopped() && !b.ended()
		if x != y {
			return b2i(y) - b2i(x)
		}
		a.mu.Lock()
		m := a.seq
		a.mu.Unlock()
		b.mu.Lock()
		n := b.seq
		b.mu.Unlock()
		return int(n - m)
	})
	if len(l) > 0 {
		now = l[0]
	}
	if len(l) > 1 {
		before = l[1]
	}
	return now, before
}

// controls reports whether commands are jobs of their own, which Ctrl-Z can stop.
func (r *runner) controls() bool {
	return r.opts.monitor && r.top == 0 && r.sh.tty != nil && r.proc != nil && !r.starting && r.direct == apart && r.inTrap == ""
}

// launch starts a job: f in a copy of the shell on a goroutine of its own. With own the copy is a process; without, it
// only starts the processes that are. It returns nil when there are too many.
func (r *runner) launch(ctx context.Context, text string, own bool, f func(context.Context, *runner)) *job {
	b := r.b
	if r.stage(ctx) != nil {
		return nil
	}
	j := &job{text: text, dir: r.dir, b: b, done: make(chan struct{}), stops: make(chan int, 1), seq: nextSeq()}
	c := r.fork()
	c.quiet = 0
	j.group = &group{onStop: j.halt}
	if !r.controls() {
		if j.group = r.group; j.group == nil && r.proc != nil {
			j.group = r.proc.group.Load()
		}
	}
	run := func() {
		c.within(func(ctx context.Context) { f(ctx, c) })(c.proc.ctx)
		j.sig = c.finish(c.proc.ctx)
	}
	end := func() {}
	if own {
		end = c.birth(b.ctx, j.group)
		j.pid = c.pid
	} else {
		wctx, cancel := context.WithCancelCause(b.ctx)
		c.group = j.group
		j.group.cancel = cancel
		end = func() { cancel(nil) }
		run = func() {
			c.guard(func() { f(c.framed(wctx), c) })
			j.sig = c.finish(wctx)
		}
	}
	b.hold()
	table := r.jobs // which jobs, the builtin, swaps for a moment
	r.sys.Sess.Go(func() {
		defer b.release()
		defer b.unstage()
		b.enter()
		defer b.leave()
		defer table.changed()
		defer close(j.done)
		defer func() {
			j.mu.Lock()
			defer j.mu.Unlock()
			if j.over = true; j.life != nil {
				j.life.Stop()
			}
		}()
		defer end()
		defer c.end()
		defer func() { j.status, j.pipes = c.status, c.pipes }()
		run()
	})
	return j
}

// attend waits for a job in the foreground: it has the terminal, whose Ctrl-C and Ctrl-Z go to it.
func (r *runner) attend(ctx context.Context, j *job) {
	restore := func() {}
	if r.sh.tty != nil {
		restore = r.sh.tty.foreground(j.group.signal)
	}
	wake := r.b.idle()
	stopped := 0
	select {
	case <-j.done:
	case stopped = <-j.stops:
	case <-ctx.Done():
		j.group.signal(sigHUP)
		select {
		case <-j.done:
		case <-time.After(2 * time.Second):
		}
	}
	wake()
	if stopped != 0 {
		if r.sh.tty != nil {
			j.mu.Lock()
			j.mode = r.sh.tty.reset()
			j.mu.Unlock()
		}
		restore()
		r.status, r.pipes = 128+stopped, nil
		r.jobs.add(j)
		r.printErr("\n" + r.describe(j, false))
		j.mu.Lock()
		j.told = true
		j.mu.Unlock()
		return
	}
	restore()
	if j.n != 0 {
		r.jobs.remove(j)
	}
	if !j.ended() {
		return
	}
	r.status, r.pipes = j.status, j.pipes
	interrupted := j.sig == sigINT || len(j.pipes) > 0 && j.pipes[len(j.pipes)-1] == 128+sigINT
	switch {
	case interrupted && r.traps["INT"] != "" && r.mode == modePrompt:
		r.printErr("\n") // the signal was the job's, and the shell only does what a trap has replaced
	case interrupted && r.proc != nil:
		r.proc.signal(sigINT) // the shell takes it as its own: the rest of the line is not run
	case len(j.pipes) == 0:
		r.tellDeath(j.sig, j.pid, r.last)
	}
}

// background starts st & in a copy of the shell.
func (r *runner) background(ctx context.Context, st *stmt) {
	fg := *st
	fg.bg = false
	r.status = 0
	up := make(chan struct{})
	j := r.spawn(ctx, commandText(&fg), func(ctx context.Context, c *runner) {
		c.proc.job, c.proc.up = true, sync.OnceFunc(func() { close(up) })
		defer c.proc.up()
		if c.tail, c.only = r.lastOf([]*stmt{&fg}), &fg; isExternal(&fg) { // with its redirections, unlike that of bash -c
			c.tail = &fg
		}
		c.stmt(ctx, &fg)
	}, nil)
	if j != nil && r.mode == modePrompt && r.top == 0 {
		r.printErr(fmt.Sprintf("[%d] %d\n", j.n, j.pid))
	}
	if j != nil && isExternal(&fg) { // pidof on the next line finds it, on a real machine
		soon, cancel := context.WithTimeout(ctx, startsIn)
		defer cancel()
		defer task{ctx, r.b}.idle()()
		select {
		case <-up:
		case <-soon.Done():
		}
	}
}

// startsIn is how long a shell gives what it puts into the background to be there, which takes far less unless many are busy.
const startsIn = 300 * time.Millisecond

// spawn starts a background job. fds are descriptors it has in place of the shell's.
func (r *runner) spawn(ctx context.Context, text string, f func(context.Context, *runner), fds map[int]*file) *job {
	control := r.controls()
	j := r.launch(ctx, text, true, func(ctx context.Context, c *runner) {
		if !control { // Ctrl-C is not for it, and input is from /dev/null
			c.proc.trapped(sigINT, "", true)
			c.proc.trapped(sigQUIT, "", true)
			if fds[0] == nil {
				c.fds.set(0, newFile(special{name: "null"}))
			}
		}
		for fd, f := range fds {
			c.fds.set(fd, f)
		}
		fds = nil
		f(ctx, c)
	})
	if j == nil {
		for _, f := range fds {
			f.drop()
		}
		return nil
	}
	j.mu.Lock()
	sys := r.sys // which changes when the login ends
	since, sh := time.Now(), r.sh
	j.life = time.AfterFunc(maxJobLife, func() {
		if !sh.longer(since) {
			sys.Signal(j.pid, sigKILL)
			return
		}
		j.mu.Lock()
		defer j.mu.Unlock()
		j.life.Reset(maxJobLife)
	})
	if j.over { // before it had one, which would keep the whole machine for as long
		j.life.Stop()
	}
	j.mu.Unlock()
	r.jobs.add(j)
	r.lastBg = j.pid
	return j
}

// coprocess is coproc: a background job with a pipe to its input and one from its output.
func (r *runner) coprocess(ctx context.Context, st *stmt, c *coproc) {
	in, out := newPipe(64<<10), newPipe(64<<10)
	r.status = 0
	j := r.spawn(ctx, commandText(st), func(ctx context.Context, s *runner) {
		s.tail = r.lastOf([]*stmt{c.body})
		s.stmt(ctx, c.body)
	}, map[int]*file{0: newFile(readEnd{p: in}), 1: newFile(writeEnd{p: out})})
	if j == nil {
		return
	}
	free := func(from int) int {
		for r.fds[from] != nil && from > 3 {
			from--
		}
		return from
	}
	j.name, j.out, j.fds[0] = c.name, out, free(63)
	r.fds.set(j.fds[0], newFile(readEnd{p: out}))
	j.fds[1] = free(60)
	r.fds.set(j.fds[1], newFile(writeEnd{p: in}))
	r.assign(c.name, list([]string{strconv.Itoa(j.fds[0]), strconv.Itoa(j.fds[1])}))
	r.setVar(c.name+"_PID", strconv.Itoa(j.pid))
	if r.mode == modePrompt && r.top == 0 {
		r.printErr(fmt.Sprintf("[%d] %d\n", j.n, j.pid))
	}
}

// notices forgets the jobs that have ended, between the commands of a shell without job control, saying which were
// killed. A prompt does that before it is shown: see reap.
func (r *runner) notices() {
	if r.mode == modePrompt && r.top == 0 || r.opts.monitor && r.top == 0 {
		return
	}
	for _, j := range r.jobs.all() {
		if !j.ended() || j.out != nil && j.out.unread() {
			continue
		}
		j.mu.Lock()
		told := j.told
		j.mu.Unlock()
		if !told && j.sig != 0 && j.sig != sigINT && j.sig != sigTERM && j.sig != sigPIPE && !r.dash {
			r.errorf("%5d %s%s", j.pid, deathRow(j.sig), j.text)
		}
		r.forget(j)
	}
}

func (r *runner) forget(j *job) {
	r.jobs.remove(j)
	if j.name != "" { // a coprocess takes its variables with it
		for _, fd := range j.fds {
			r.fds.set(fd, nil)
		}
		r.unset(j.name)
		r.unset(j.name + "_PID")
	}
}

// reap tells about jobs that ended or stopped, before a prompt, and again when the prompt has been worked out.
func (r *runner) reap() {
	for _, j := range r.jobs.all() {
		if j.running() || j.spared() && strings.HasPrefix(r.running, "kill ") { // the prompt is drawn before what was killed has ended
			continue
		}
		j.mu.Lock()
		told := j.told
		j.told = true
		j.mu.Unlock()
		if r.mode == modePrompt && r.top == 0 && !told {
			r.printErr(r.describe(j, false))
			if j.dir != r.dir {
				r.printErr("(wd now: " + r.tilde(r.dir) + ")\n")
			}
		}
		if j.ended() {
			r.forget(j)
		}
	}
}

// describe is a line of the jobs command.
func (r *runner) describe(j *job, long bool) string {
	state, amp := "Running", " &"
	switch {
	case j.ended():
		amp = ""
		switch {
		case j.sig != 0:
			state = death(j.sig)
		case j.status == 0:
			state = "Done"
		default:
			state = fmt.Sprintf("Exit %d", j.status)
		}
	case j.stopped():
		state, amp = "Stopped", ""
	}
	mark := " "
	switch now, before := r.jobs.current(); j {
	case now:
		mark = "+"
	case before:
		mark = "-"
	}
	pid := ""
	if long {
		pid = fmt.Sprintf("%5d", j.id())
	}
	wd := ""
	if j.dir != r.dir {
		wd = "  (wd: " + r.tilde(j.dir) + ")"
	}
	return fmt.Sprintf("[%d]%s %s %-24s%s%s%s\n", j.n, mark, pid, state, j.text, amp, wd)
}

// id is the PID of the job's first process.
func (j *job) id() int {
	if j.pid != 0 {
		return j.pid
	}
	return j.group.number()
}

// job finds %1, %+, %%, %-, %name, %?text or a PID. many is set when more than one matches.
func (r *runner) job(spec string) (j *job, many bool) {
	l := r.jobs.all()
	name, ok := strings.CutPrefix(spec, "%")
	if !ok {
		pid := atoi(spec)
		for _, j := range l {
			if pid != 0 && j.id() == pid {
				return j, false
			}
		}
		return nil, false
	}
	now, before := r.jobs.current()
	switch name {
	case "", "%", "+":
		return now, false
	case "-":
		if before == nil {
			return now, false
		}
		return before, false
	}
	if n := atoi(name); n > 0 {
		for _, j := range l {
			if j.n == n {
				return j, false
			}
		}
		return nil, false
	}
	inside, any := strings.CutPrefix(name, "?")
	for _, o := range l {
		if any && strings.Contains(o.text, inside) || !any && strings.HasPrefix(o.text, name) {
			if j != nil {
				return nil, true
			}
			j = o
		}
	}
	return j, false
}

// noJob reports a job that was not found.
func (r *runner) noJob(cmd, spec string, many bool) {
	switch {
	case many:
		r.errorf("%s: %s: ambiguous job spec", cmd, strings.TrimPrefix(spec, "%"))
	case r.dash:
		r.errorf("%s: No such job: %s", cmd, spec)
	default:
		r.errorf("%s: %s: no such job", cmd, spec)
	}
}

// await waits for a job, for ctx, or for a signal that has a trap.
func (r *runner) await(ctx context.Context, j *job) int {
	if st := r.waitFor(ctx, j.done); st != 0 {
		return st
	}
	if j.sig != 0 && j.sig != sigINT && j.sig != sigTERM && j.sig != sigPIPE && r.mode != modePrompt && !r.dash {
		r.errorf("%5d %s%s", j.pid, deathRow(j.sig), j.text)
	}
	r.forget(j)
	return j.status
}

// waitFor returns 0 when done is closed, or the status of a wait that was cut short.
func (r *runner) waitFor(ctx context.Context, done <-chan struct{}) int {
	var wake <-chan struct{}
	if r.proc != nil {
		var some bool
		if wake, some = r.proc.waiting(); some {
			wake = closed
		}
	}
	defer r.b.idle()()
	select {
	case <-done:
		return 0
	default:
	}
	select {
	case <-done:
		return 0
	case <-ctx.Done():
		return 130
	case <-wake:
		r.proc.mu.Lock()
		defer r.proc.mu.Unlock()
		if len(r.proc.pending) > 0 {
			return 128 + r.proc.pending[0]
		}
		return 128 + sigCHLD
	}
}

var closed = func() <-chan struct{} { c := make(chan struct{}); close(c); return c }()

func (r *runner) builtinWait(ctx context.Context, args []string) int {
	next, dest := false, ""
	for len(args) > 0 && strings.HasPrefix(args[0], "-") && len(args[0]) > 1 && !r.dash {
		a := args[0]
		args = args[1:]
		if a == "--" {
			break
		}
		for i := 1; i < len(a); i++ {
			switch a[i] {
			case 'n':
				next = true
			case 'f':
			case 'p':
				if dest = a[i+1:]; dest == "" {
					if len(args) == 0 {
						r.errorf("wait: -p: option requires an argument")
						return r.usage("wait")
					}
					dest, args = args[0], args[1:]
				}
				i = len(a)
			default:
				return r.badOption("wait", "-"+string(a[i]))
			}
		}
	}
	if dest != "" {
		if !validName(dest) {
			r.errorf("wait: `%s': not a valid identifier", dest)
			return 1
		}
		r.unset(dest)
	}
	if next {
		return r.waitNext(ctx, args, dest)
	}
	if len(args) == 0 {
		for _, j := range r.jobs.all() {
			if j.stopped() && !j.ended() {
				continue
			}
			if r.opts.monitor && r.mode != modePrompt { // jobs still lists them
				if st := r.waitFor(ctx, j.done); st != 0 {
					return st
				}
				continue
			}
			if st := r.await(ctx, j); !j.ended() {
				return st
			}
		}
		return 0
	}
	st := 0
	for _, a := range args {
		if j, many := r.job(a); j != nil {
			if st = r.await(ctx, j); !j.ended() {
				return st
			}
			if dest != "" {
				r.setVar(dest, strconv.Itoa(j.pid))
			}
			continue
		} else if many {
			r.noJob("wait", a, many)
			st = 127
			continue
		}
		r.jobs.mu.Lock()
		old, ok := r.jobs.past[atoi(a)]
		r.jobs.mu.Unlock()
		switch {
		case ok:
			if st = old; dest != "" {
				r.setVar(dest, a)
			}
		case strings.HasPrefix(a, "%"):
			r.noJob("wait", a, false)
			st = b2i(!r.dash)*127 + b2i(r.dash)*2
		case atoi(a) == 0:
			if r.dash {
				r.errorf("wait: Illegal number: %s", a)
				st = 2
				break
			}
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

// waitNext is wait -n: the first of some jobs, or of all, to end.
func (r *runner) waitNext(ctx context.Context, args []string, dest string) int {
	for {
		wake := r.jobs.changes()
		l := r.jobs.all()
		if len(args) > 0 {
			l = nil
			for _, a := range args {
				if j, _ := r.job(a); j != nil {
					l = append(l, j)
				}
			}
		}
		if len(l) == 0 {
			return 127
		}
		for _, j := range l {
			if j.ended() {
				if dest != "" {
					r.setVar(dest, strconv.Itoa(j.pid))
				}
				return r.await(ctx, j)
			}
		}
		if st := r.waitFor(ctx, wake); st != 0 {
			return st
		}
	}
}

func (r *runner) builtinJobs(ctx context.Context, args []string) int {
	long, only, run, stop := false, false, false, false
	r.warned = r.entries
	for len(args) > 0 && len(args[0]) > 1 && args[0][0] == '-' {
		for _, c := range args[0][1:] {
			switch c {
			case 'l':
				long = true
			case 'p':
				only = true
			case 'r':
				run = true
			case 's':
				stop = true
			case 'n', '-':
			default:
				return r.badOption("jobs", "-"+string(c))
			}
		}
		args = args[1:]
	}
	if r.inherited != nil {
		defer func(own *jobs) { r.jobs = own }(r.jobs)
		r.jobs = r.inherited
	}
	l, st := r.jobs.all(), 0
	if len(args) > 0 {
		l = nil
		for _, a := range args {
			j, many := r.job(a)
			if j == nil {
				r.noJob("jobs", a, many)
				st = 1
				continue
			}
			l = append(l, j)
		}
	}
	var b strings.Builder
	for _, j := range l {
		switch {
		case run && !j.running(), stop && (!j.stopped() || j.ended()):
		case only:
			fmt.Fprintln(&b, j.id())
		default:
			b.WriteString(r.describe(j, long))
		}
	}
	st |= r.print(ctx, "jobs", b.String())
	for _, j := range l {
		if j.ended() && !only && r.inherited == nil {
			r.forget(j)
		}
	}
	return st
}

// foreground is fg, or with front false bg.
func foreground(name string, front bool) builtin {
	return func(r *runner, ctx context.Context, args []string) int {
		if !r.opts.monitor || r.top != 0 {
			if r.dash {
				r.errorf("%s: No current job", name)
				return 2
			}
			r.errorf("%s: no job control", name)
			return 1
		}
		spec := "%+"
		if len(args) > 0 {
			if spec = args[0]; !strings.HasPrefix(spec, "%") {
				spec = "%" + spec
			}
		}
		j, many := r.job(spec)
		if j == nil {
			said := "current"
			if len(args) > 0 {
				said = args[0]
			}
			r.noJob(name, said, many)
			return 1
		}
		if front {
			r.print(ctx, name, j.text+"\n")
			if !j.ended() {
				j.mu.Lock()
				mode := j.mode
				j.mode = nil
				j.mu.Unlock()
				if mode != nil {
					mode()
				}
				j.resume()
				r.attend(ctx, j)
				return r.status
			}
			return r.await(ctx, j)
		}
		if !j.stopped() || j.ended() {
			if j.ended() {
				r.errorf("bg: job has terminated")
				return 1
			}
			r.errorf("bg: job %d already in background", j.n)
			return 0
		}
		now, before := r.jobs.current()
		j.resume()
		r.lastBg = j.id()
		mark := " "
		switch j {
		case now:
			mark = "+"
		case before:
			mark = "-"
		}
		r.print(ctx, name, fmt.Sprintf("[%d]%s %s &\n", j.n, mark, j.text))
		return 0
	}
}

func (r *runner) builtinDisown(_ context.Context, args []string) int {
	all, keep := false, false
	for len(args) > 0 && len(args[0]) > 1 && args[0][0] == '-' {
		all = all || strings.ContainsAny(args[0], "ar")
		keep = keep || strings.Contains(args[0], "h")
		if strings.Trim(args[0][1:], "arh-") != "" {
			return r.badOption("disown", args[0])
		}
		args = args[1:]
	}
	if all && len(args) == 0 {
		if !keep {
			r.jobs.disown()
		}
		return 0
	}
	st := 0
	if len(args) == 0 {
		args = []string{"%+"}
	}
	for _, a := range args {
		j, many := r.job(a)
		switch {
		case j == nil:
			if a == "%+" {
				a = "current"
			}
			r.noJob("disown", a, many)
			st = 1
		case !keep:
			r.jobs.remove(j)
		}
	}
	return st
}

func (r *runner) builtinKill(ctx context.Context, args []string) int {
	usage := "kill: usage: kill [-s sigspec | -n signum | -sigspec] pid | jobspec ... or kill -l [sigspec]\n"
	if r.dash {
		usage = fmt.Sprintf("%skill: Usage: kill [-s sigspec | -signum | -sigspec] [pid | job]... or\nkill -l [exitstatus]\n", r.prefix())
	}
	bad := func(s string) int {
		if r.dash {
			r.errorf("kill: invalid signal number or name: %s", s)
			return 2
		}
		r.errorf("kill: %s: invalid signal specification", s)
		return 1
	}
	sig := sigTERM
	if len(args) > 0 {
		a := args[0]
		switch {
		case a == "-l" || a == "-L":
			if len(args) == 1 {
				if r.dash {
					b := strings.Builder{}
					b.WriteString("0\n")
					for i := 1; i <= 64; i++ {
						name := or(signalName(i), strconv.Itoa(i))
						if name == "STKFLT" {
							name = "16"
						}
						b.WriteString(name + "\n")
					}
					return r.print(ctx, "kill", b.String())
				}
				return r.print(ctx, "kill", signalList())
			}
			st := 0
			for _, s := range args[1:] {
				n := atoi(s)
				if n > 128 {
					n -= 128
				}
				switch name := signalName(min(n, 65)); {
				case n > 0 && name != "":
					r.print(ctx, "kill", name+"\n")
				case n == 0 && signal(s) > 0:
					r.print(ctx, "kill", fmt.Sprintln(signal(s)))
				case r.dash && strings.Trim(s, "0123456789") == "":
					r.errorf("kill: invalid signal number or exit status: %s", s)
					st = 2
				case r.dash:
					r.errorf("kill: Illegal number: %s", s)
					st = 2
				default:
					st = bad(s)
				}
			}
			return st
		case a == "-s" || a == "-n":
			if len(args) < 2 {
				r.errorf("kill: %s: option requires an argument", a)
				return b2i(!r.dash) + 2*b2i(r.dash)
			}
			sig, a, args = signal(args[1]), args[1], args[2:]
		case a == "--":
			args = args[1:]
		case len(a) > 1 && a[0] == '-':
			if sig, a, args = signal(a[1:]), a[1:], args[1:]; sig < 0 && r.dash {
				return r.badOption("kill", "-"+a[:1])
			}
		}
		if sig < 0 {
			return bad(a)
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
		for _, j := range r.jobs.all() {
			if a == strconv.Itoa(j.pid) {
				j.strike(true)
			}
		}
		if strings.HasPrefix(a, "%") {
			j, many := r.job(a)
			if j != nil {
				j.strike(true)
			}
			switch {
			case j == nil:
				r.noJob("kill", a, many)
				st = 1 + b2i(r.dash)
				if r.dash {
					return st
				}
			case j.group.onStop != nil:
				j.group.signal(sig)
			default:
				r.sys.Signal(j.pid, sig)
			}
			continue
		}
		neg := strings.HasPrefix(a, "-")
		pid := atoi(strings.TrimPrefix(a, "-"))
		if pid == 0 && a != "0" {
			if r.dash {
				r.errorf("kill: Illegal number: %s", a)
				return 2
			}
			if a == "" {
				r.errorf("kill: `%s': not a pid or valid job spec", a)
			} else {
				r.errorf("kill: %s: arguments must be process or job IDs", a)
			}
			st = 1
			continue
		}
		err := ""
		switch {
		case neg:
			err = r.sys.Signal(-pid, sig)
		case pid == 0:
			if r.proc != nil {
				r.proc.group.Load().signal(sig)
			}
		default:
			err = r.sys.Signal(pid, sig)
		}
		if err != "" {
			if st = 1; r.dash {
				r.errorf("kill: %s\n", err)
			} else {
				r.errorf("kill: (%s) - %s", a, err)
			}
		}
	}
	return st
}
