package shell

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"weak"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/telemetry"
)

// Signals this package names.
const (
	sigHUP  = 1
	sigINT  = 2
	sigQUIT = 3
	sigKILL = 9
	sigPIPE = 13
	sigTERM = 15
	sigCHLD = 17
	sigCONT = 18
	sigSTOP = 19
	sigTSTP = 20
	sigTTIN = 21
	sigTTOU = 22
)

var signals = []string{"", "HUP", "INT", "QUIT", "ILL", "TRAP", "ABRT", "BUS", "FPE", "KILL", "USR1", "SEGV", "USR2", "PIPE", "ALRM", "TERM",
	"STKFLT", "CHLD", "CONT", "STOP", "TSTP", "TTIN", "TTOU", "URG", "XCPU", "XFSZ", "VTALRM", "PROF", "WINCH", "IO", "PWR", "SYS"}

// SignalName is a signal's name without SIG.
func SignalName(n int) string { return signalName(n) }

// signalName is a signal's name without SIG, for numbers up to 64.
func signalName(n int) string {
	switch {
	case n < len(signals):
		return signals[n]
	case n < 34 || n > 64:
		return ""
	case n == 34:
		return "RTMIN"
	case n < 50:
		return fmt.Sprintf("RTMIN+%d", n-34)
	case n < 64:
		return fmt.Sprintf("RTMAX-%d", 64-n)
	}
	return "RTMAX"
}

// signal parses 9, KILL or SIGKILL, returning -1 for anything else. 0 and EXIT are 0.
func signal(s string) int {
	if s == "0" || strings.EqualFold(s, "EXIT") {
		return 0
	}
	if n := atoi(s); n > 0 && n < 65 && signalName(n) != "" {
		return n
	}
	s = strings.TrimPrefix(strings.ToUpper(s), "SIG")
	for i := 1; i <= 64; i++ {
		if signalName(i) == s && s != "" {
			return i
		}
	}
	return -1
}

func signalList() string {
	var b strings.Builder
	n := 0
	for i := 1; i <= 64; i++ {
		name := signalName(i)
		if name == "" {
			continue
		}
		fmt.Fprintf(&b, "%2d) SIG%s", i, name)
		if n++; n%5 == 0 {
			b.WriteByte('\n')
		} else {
			b.WriteByte('\t')
		}
	}
	b.WriteByte('\n')
	return b.String()
}

// deathRow is how a script tells of it, with the command to follow.
func deathRow(sig int) string {
	name, _, core := strings.Cut(death(sig), " (core")
	if name = fmt.Sprintf("%-24s", name); core {
		name += "(core dumped) "
	}
	return name
}

// death is what strsignal says of a process that a signal ended.
func death(sig int) string {
	switch sig {
	case sigHUP:
		return "Hangup"
	case sigINT:
		return "Interrupt"
	case sigQUIT:
		return "Quit (core dumped)"
	case 4:
		return "Illegal instruction (core dumped)"
	case 5:
		return "Trace/breakpoint trap (core dumped)"
	case 6:
		return "Aborted (core dumped)"
	case 7:
		return "Bus error (core dumped)"
	case 8:
		return "Floating point exception (core dumped)"
	case sigKILL:
		return "Killed"
	case 10:
		return "User defined signal 1"
	case 11:
		return "Segmentation fault (core dumped)"
	case 12:
		return "User defined signal 2"
	case sigPIPE:
		return "Broken pipe"
	case 14:
		return "Alarm clock"
	case sigTERM:
		return "Terminated"
	}
	return fmt.Sprintf("Unknown signal %d", sig)
}

// errSignal ends the context of a process that a signal killed.
type errSignal int

func (e errSignal) Error() string { return "signal " + signalName(int(e)) }

// died is the signal that ended ctx's process, or 0.
func died(ctx context.Context) int {
	var e errSignal
	if ctx.Err() != nil && errors.As(context.Cause(ctx), &e) {
		return int(e)
	}
	return 0
}

// process is an entry of the process table that something here really runs: a shell, a copy of one, or a Go command.
type process struct {
	pid    int
	b      *quota
	outer  context.Context // what its own context was made from: not ended by a signal to it
	ctx    context.Context
	cancel context.CancelCauseFunc
	group  atomic.Pointer[group]

	mu        sync.Mutex
	ignored   uint64 // signals that do nothing, by number
	caught    uint64 // signals with a trap
	pending   []int  // caught ones that wait for their trap to run
	wake      chan struct{}
	interrupt func() // Ctrl-C at a prompt abandons the line, not the shell
	dead      int    // the signal that ended it
	code      int    // the status that it ended with
	stopped   bool
	cont      chan struct{}
	uid       int
	about     about
	login     *process // the shell that sshd's process serves, which goes with it
	job       bool     // it was started with &
	up        func()   // tells who started it that it is what it was started for
	stays     *Process // what is left in the table under its number when it is over
	unit      string   // of systemd's that it belongs to
	sys       *Sys     // of the login that started it
	lasting   bool     // it is a shell that somebody types at
	serves    bool     // it stands in a service's place, and has open what that has
	pipes     map[*file]bool
}

func bit(sig int) uint64 { return 1 << (sig & 63) }

// signal delivers a signal the way the kernel does, with the default action of the process or its trap.
func (p *process) signal(sig int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.dead != 0 || sig <= 0 {
		return
	}
	switch sig {
	case sigSTOP:
		p.stop(sig)
		return
	case sigCONT:
		p.resume()
	}
	switch {
	case p.caught&bit(sig) != 0 && sig != sigKILL:
		if len(p.pending) < 64 && !slices.Contains(p.pending, sig) {
			p.pending = append(p.pending, sig)
		}
		close(p.wake)
		p.wake = make(chan struct{})
		return
	case p.ignored&bit(sig) != 0 && sig != sigKILL:
		return
	case sig == sigCONT, sig == sigCHLD, sig == 23, sig == 28: // URG and WINCH
		return
	case sig == sigTSTP, sig == sigTTIN, sig == sigTTOU:
		p.stop(sig)
		return
	case p.interrupt != nil:
		switch sig {
		case sigINT:
			p.interrupt()
			return
		case sigTERM, sigQUIT:
			return
		}
	}
	p.dead = sig
	p.resume()
	p.cancel(errSignal(sig))
	if p.login != nil {
		p.login.signal(sigHUP)
	}
}

// over reports whether a signal has ended the process.
func (p *process) over() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.dead != 0
}

// serve makes b the budget of a shell that runs a line at a time, and interrupt what Ctrl-C does to the line. What it
// returns undoes that.
func (p *process) serve(b *quota, interrupt func()) func() {
	set := func(b *quota, f func()) (*quota, func()) {
		p.mu.Lock()
		defer p.mu.Unlock()
		old, was := p.b, p.interrupt
		if p.stopped {
			old.halts.Add(-1)
			b.halts.Add(1)
		}
		if p.b = b; was != nil {
			p.interrupt = f
		}
		return old, was
	}
	old, was := set(b, interrupt)
	return func() { set(old, was) }
}

func (p *process) stop(sig int) {
	if p.stopped || p.interrupt != nil && sig != sigSTOP {
		return // an interactive shell does not stop itself
	}
	p.stopped, p.cont = true, make(chan struct{})
	p.b.halts.Add(1)
	p.group.Load().stopped(sig)
}

func (p *process) resume() {
	if p.stopped {
		p.stopped = false
		p.b.halts.Add(-1)
		close(p.cont)
	}
}

// stops reports whether TTIN would stop the process.
func (p *process) stops() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.ignored&bit(sigTTIN) == 0 && p.interrupt == nil
}

// park waits while the process is stopped.
func (p *process) park(ctx context.Context) {
	for {
		p.mu.Lock()
		stopped, cont := p.stopped, p.cont
		p.mu.Unlock()
		if !stopped {
			return
		}
		select {
		case <-cont:
		case <-ctx.Done():
			return
		}
	}
}

func (p *process) trapped(sig int, act string, set bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.caught &^= bit(sig)
	p.ignored &^= bit(sig)
	switch {
	case !set:
	case act == "":
		p.ignored |= bit(sig)
	default:
		p.caught |= bit(sig)
	}
}

// Deaf has the program that ctx is of, and those that it starts, ignore a signal.
func Deaf(ctx context.Context, sig int) {
	if f, ok := frameOf(ctx); ok && f.proc != nil {
		f.proc.trapped(sig, "", true)
	}
}

// catches reports whether the process has a handler for sig.
func (p *process) catches(sig int) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.caught&bit(sig) != 0
}

// take returns the caught signals whose traps have not run yet.
func (p *process) take() []int {
	p.mu.Lock()
	defer p.mu.Unlock()
	l := p.pending
	p.pending = nil
	return l
}

func (p *process) waiting() (<-chan struct{}, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.wake, len(p.pending) > 0
}

// group is a process group: what Ctrl-C at the terminal, fg and kill -PGID act on.
type group struct {
	mu      sync.Mutex
	id      int
	members []*process
	onStop  func(sig int) // the job's, called once each time it stops
	halted  bool
	cancel  context.CancelCauseFunc // ends the goroutine that starts its processes
}

func (g *group) add(p *process) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.id == 0 {
		g.id = p.pid
	}
	g.members = append(g.members, p)
}

func (g *group) number() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.id
}

func (g *group) remove(p *process) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.members = slices.DeleteFunc(g.members, func(m *process) bool { return m == p })
}

func (g *group) signal(sig int) {
	g.mu.Lock()
	l := slices.Clone(g.members)
	if sig == sigCONT || sig == sigKILL {
		g.halted = false
	}
	cancel := g.cancel
	g.mu.Unlock()
	for _, p := range slices.Backward(l) { // before the end of a writer can look like the end of its data to a reader
		p.signal(sig)
	}
	if len(l) == 0 && cancel != nil && (sig == sigINT || sig == sigKILL || sig == sigTERM || sig == sigHUP || sig == sigQUIT) {
		cancel(errSignal(sig))
	}
}

func (g *group) stopped(sig int) {
	g.mu.Lock()
	first := !g.halted && g.onStop != nil
	g.halted = true
	f := g.onStop
	g.mu.Unlock()
	if first {
		f(sig)
	}
}

// live makes ctx that of a new process with an entry in the table, whose parent is parent. end must be called.
func (ps *Procs) live(ctx context.Context, s *Sys, x Process, b *quota, parent *process, g *group) (p *process, end func()) {
	p = &process{b: b, outer: ctx, wake: make(chan struct{}), uid: s.User.UID, sys: s}
	if parent != nil {
		parent.mu.Lock()
		p.ignored, p.unit = parent.ignored, parent.unit
		parent.mu.Unlock()
		if g == nil {
			g = parent.group.Load()
		}
	}
	if g == nil {
		g = &group{}
	}
	p.group.Store(g)
	p.ctx, p.cancel = context.WithCancelCause(ctx)
	ps.spawn(s, x, p)
	g.add(p)
	return p, func() {
		p.mu.Lock()
		left := p.pipes
		p.pipes = nil
		p.mu.Unlock()
		for f := range left {
			f.drop()
		}
		ps.done(p.pid)
		p.group.Load().remove(p)
		p.mu.Lock()
		p.resume()
		p.mu.Unlock()
		p.cancel(nil)
	}
}

// spawn adds a process whose PID also moves with the clock, so that it differs between logins and keeps rising. live is
// what runs it, or nil when it is only an entry.
func (ps *Procs) spawn(s *Sys, x Process, live *process) int {
	clock := forks(s.Deps.Machine, s.Now())
	if ps.fresh {
		clock = 0
	}
	ps.mu.Lock()
	defer ps.mu.Unlock()
	return ps.insert(x, clock, live)
}

// Enter is Procs.Add with a PID that has moved with the clock.
func (s *Sys) Enter(x Process) int { return s.Procs.spawn(s, x, nil) }

const (
	maxPID   = 4194304 // kernel.pid_max
	smallPID = 32768   // the same on a small device
	maxExtra = 1024    // pretend processes kept for one source, besides those that really run
)

func (ps *Procs) limit() int {
	if ps.small {
		return smallPID
	}
	return maxPID
}

// number takes the next free PID. The caller holds mu.
func (ps *Procs) number(clock int) int {
	if ps.clock < clock {
		if n := clock % ps.limit(); ps.clock > 0 {
			ps.next += clock - ps.clock
		} else if clock > ps.limit() {
			ps.next = n // the numbers have begun again since, and those from before are higher
		} else {
			ps.next = max(ps.next, n)
		}
		ps.clock = clock
	}
	ps.next += ps.next % 3
	for ok := false; !ok; ok = !ps.used(ps.next) {
		if ps.next++; ps.next >= ps.limit() {
			ps.next = 300 // where the kernel starts again
		}
	}
	return ps.next
}

// listener is the sshd that waits for connections, or init when it has been restarted away.
func (ps *Procs) listener() int {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	for _, x := range ps.list {
		if strings.HasPrefix(x.Args, "sshd: /usr/sbin/sshd ") && x.User == "root" {
			return x.PID
		}
	}
	return 1
}

func (ps *Procs) used(pid int) bool {
	return slices.ContainsFunc(ps.list, func(p Process) bool { return p.PID == pid }) || slices.Contains(ps.others, int32(pid)) //nolint:gosec // at most maxPID
}

// rest is what has to be known of a table that is as it was made, to make it again: its numbers. It is nil if anything
// has been done to it.
func (ps *Procs) rest() *Procs {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	if ps.extra > 0 || ps.base != ps.born || len(ps.list) != ps.born || len(ps.running)+len(ps.grips)+len(ps.plays)+len(ps.stood) > 0 {
		return nil
	}
	left := &Procs{next: ps.next, clock: ps.clock, small: ps.small, fresh: ps.fresh, running: map[int]*process{}, others: make([]int32, len(ps.list))}
	for i := range ps.list {
		left.others[i] = int32(ps.list[i].PID) //nolint:gosec // at most maxPID
	}
	return left
}

// NextPID takes the number of a process of the machine that src sees, for a log that names it before it is there. It is 0
// while nothing of the visitor's has run since the honeypot was started.
func NextPID(d svc.Deps, src netip.Addr, now time.Time) int {
	visitors.Lock()
	v := visitors.m[visitorKey{weak.Make(d.Homes), HomeKey(src)}]
	visitors.Unlock()
	if v == nil {
		return 0
	}
	ps := v.known()
	if ps == nil {
		return 0
	}
	ps.mu.Lock()
	defer ps.mu.Unlock()
	return ps.number(forks(d.Machine, now))
}

// forks is how many processes the machine has had, which is where its numbers have got to.
func forks(m *identity.Machine, now time.Time) int {
	return int(telemetry.Forks(m, now)) // as the logs count, or a login would have a lower number than what was before it
}

// insert gives x its PID: the next free one, unless something runs it and the logs have named that already. The caller
// holds mu.
func (ps *Procs) insert(x Process, clock int, live *process) int {
	i := slices.IndexFunc(ps.list, func(p Process) bool { return p.PID == x.PID })
	switch {
	case i >= 0 && ps.running[x.PID] == nil && (x.PID == 1 || live != nil && x.PID == x.PPID): // it takes the place of the machine's own
		own := ps.list[i]
		if x.PID != 1 { // and is it, which was there before
			x = own
		}
		if ps.stood == nil {
			ps.stood = map[int]Process{}
		}
		ps.stood[own.PID], ps.list = own, slices.Delete(ps.list, i, i+1)
		ps.base--
	case x.PID <= 1 || live == nil || ps.used(x.PID):
		x.PID = ps.number(clock)
	}
	if live == nil {
		if ps.extra >= maxExtra { // the oldest makes room
			for i, p := range ps.list {
				if i >= ps.base && ps.running[p.PID] == nil {
					ps.list = slices.Delete(ps.list, i, i+1)
					ps.extra--
					break
				}
			}
		}
		ps.extra++
	} else {
		live.pid = x.PID
		ps.running[x.PID] = live
	}
	ps.list = append(ps.list, x)
	return x.PID
}

// done removes a process that ended by itself.
func (ps *Procs) done(pid int) {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	if p := ps.running[pid]; p != nil && ps.extra < maxExtra {
		p.mu.Lock()
		x := p.stays
		if p.dead != 0 {
			x = nil
		}
		p.mu.Unlock()
		if i := slices.IndexFunc(ps.list, func(p Process) bool { return p.PID == pid }); x != nil && i >= 0 {
			ps.list[i] = *x
			ps.list[i].PID = pid
			ps.extra++
			delete(ps.running, pid)
			return
		}
	}
	own, ok := ps.stood[pid]
	if ok { // what it started is still the service's
		if i := slices.IndexFunc(ps.list, func(p Process) bool { return p.PID == pid }); i >= 0 {
			ps.list = slices.Delete(ps.list, i, i+1)
		}
		delete(ps.running, pid)
		delete(ps.stood, pid)
		ps.list = slices.Insert(ps.list, 0, own)
		ps.base++
		return
	}
	ps.drop(pid)
}

// drop takes a process out of the table. The caller holds mu. Its children go to init.
func (ps *Procs) drop(pid int) (live *process, ok bool) {
	i := slices.IndexFunc(ps.list, func(p Process) bool { return p.PID == pid })
	if i < 0 {
		return nil, false
	}
	live = ps.running[pid]
	switch {
	case i < ps.base:
		ps.base--
	case live == nil:
		ps.extra--
	}
	if y := ps.plays[pid]; y != nil {
		sig := sigKILL
		if live != nil {
			live.mu.Lock()
			if live.dead != 0 {
				sig = live.dead
			}
			live.mu.Unlock()
		}
		delete(ps.plays, pid)
		y.over(sig)
	}
	delete(ps.running, pid)
	ps.list = slices.Delete(ps.list, i, i+1)
	for i := range ps.list {
		if ps.list[i].PPID == pid {
			ps.list[i].PPID = 1
		}
	}
	return live, true
}

// Kill ends a process, reporting whether it was there.
func (ps *Procs) Kill(pid int) bool {
	ps.mu.Lock()
	live, ok := ps.drop(pid)
	if pid != 1 { // done is not to bring back what stood there before
		delete(ps.stood, pid)
	}
	ps.mu.Unlock()
	if live != nil {
		live.signal(sigKILL)
	}
	return ok
}

// Over waits until a process has ended and says how, for who has it as a child without having started it, as init. ok is
// false when there is none that runs, or when ctx ended first.
func (ps *Procs) Over(ctx context.Context, pid int) (status, sig int, ok bool) {
	_, live, _ := ps.find(pid)
	if live == nil {
		return 0, 0, false
	}
	defer Idle(ctx)()
	select {
	case <-live.ctx.Done():
	case <-ctx.Done():
		return 0, 0, false
	}
	live.mu.Lock()
	defer live.mu.Unlock()
	return live.code, live.dead, ctx.Err() == nil
}

// Sweep kills what is left of what p, which Apart gave, has started.
func (p *Proc) Sweep() {
	if p.Sh == nil {
		return
	}
	p.Procs.mu.Lock()
	l := make([]*process, 0, 8)
	for _, x := range p.Procs.running {
		if x.b != nil && x.b.lim == p.Sh.lim {
			l = append(l, x)
		}
	}
	p.Procs.mu.Unlock()
	for _, x := range l {
		x.signal(sigKILL)
	}
}

// find returns a process and what runs it.
func (ps *Procs) find(pid int) (x Process, live *process, ok bool) {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	for i := range ps.list { // without a copy of each: a listing of /proc asks for every one of them
		if ps.list[i].PID == pid {
			return ps.list[i], ps.running[pid], true
		}
	}
	return x, nil, false
}

// Runs reports whether a process is a program that runs here, and not only an entry in the table or what stands in a
// service's place, which dies as the service.
func (ps *Procs) Runs(pid int) bool {
	_, live, _ := ps.find(pid)
	return live != nil && !ps.stands(pid)
}

// stands reports whether what runs as pid is there in place of a service of the machine's.
func (ps *Procs) stands(pid int) bool {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	_, ok := ps.stood[pid]
	return ok && pid != 1
}

// change edits a process's entry.
func (ps *Procs) change(pid int, f func(*Process)) {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	for i := range ps.list {
		if ps.list[i].PID == pid {
			f(&ps.list[i])
			return
		}
	}
}

// groupOf finds a process group by its number.
func (ps *Procs) groupOf(id int) *group {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	for _, p := range ps.running {
		if g := p.group.Load(); g != nil && g.number() == id {
			return g
		}
	}
	return nil
}

// Group is the number of a process's group, 0 if there is no such process.
func (ps *Procs) Group(pid int) int {
	_, live, ok := ps.find(pid)
	if ok && live != nil {
		return live.group.Load().number()
	} else if ok {
		return pid
	}
	return 0
}

// Regroup is setpgid(2) for a process that somebody runs: it moves to another group, or to a new one of its own.
func (ps *Procs) Regroup(pid, id int) bool {
	g := ps.groupOf(id)
	_, live, _ := ps.find(pid)
	if live == nil || g == nil && id != pid {
		return false
	}
	if g == nil {
		g = &group{}
	}
	if old := live.group.Load(); g != old {
		g.add(live)
		live.group.Store(g)
		old.remove(live)
	}
	return true
}

// Signal is kill(2): it sends sig to a process, or to a group when pid is negative. The error is errno's text, or "".
func (s *Sys) Signal(pid, sig int) string {
	if pid < -1 {
		g := s.Procs.groupOf(-pid)
		if g == nil {
			return "No such process"
		}
		g.signal(sig)
		return ""
	}
	if pid == -1 {
		for _, x := range s.Procs.List() {
			if x.PID > 2 && x.PPID != 2 {
				s.Signal(x.PID, sig)
			}
		}
		return ""
	}
	x, live, ok := s.Procs.find(pid)
	if live != nil && s.Procs.stands(pid) && !live.catches(sig) {
		live = nil // it goes, or stays, with the service
	}
	switch {
	case !ok:
		return "No such process"
	case s.User.UID != 0 && x.User != s.User.Name:
		return "Operation not permitted"
	case sig == 0:
	case pid == 1 && s.Procs.fresh && (live == nil || !live.catches(sig)): // the kernel keeps them from a container's init
	case live != nil && sig == sigKILL && pid != 1:
		s.Procs.Kill(pid) // which whoever looks next does not find, however busy we are
	case live != nil:
		live.signal(sig)
	case pid == 1 || x.PPID == 2 || pid == 2: // init and the kernel's threads take no notice
	case sig == sigSTOP || sig == sigTSTP:
		s.Procs.change(pid, func(p *Process) { p.Stat = "T" + strings.TrimLeft(p.Stat, "RSDI") })
	case sig == sigCONT:
		s.Procs.change(pid, func(p *Process) { p.Stat = "S" + strings.TrimPrefix(p.Stat, "T") })
	case sig == sigCHLD || sig == 23 || sig == 28:
	case (sig == sigHUP || sig == 10 || sig == 12) && x.PPID == 1 && x.TTY == "?" && !attackers(x): // daemons read their configuration again
	default:
		s.Procs.Told(pid, sig)
		s.Procs.Kill(pid) // one of the machine's own, which stays gone
		s.FS.Hide(fmt.Sprintf("/proc/%d", pid))
		if Ended != nil {
			Ended(s, x, sig)
		}
	}
	return ""
}

// Handled sends a signal, by name or number, to a process that has a handler for it or ignores it, and says whether it is
// one. Any other dies of it, which is for the caller to do.
func (s *Sys) Handled(pid int, name string) bool {
	sig := signal(name)
	_, live, _ := s.Procs.find(pid)
	if live == nil || sig <= 0 || sig == sigKILL || sig == sigSTOP {
		return false
	}
	live.mu.Lock()
	has := (live.caught|live.ignored)&bit(sig) != 0
	live.mu.Unlock()
	if has {
		live.signal(sig)
	}
	return has
}

// attackers reports whether a process looks started by an attacker: it runs from where they put things.
func attackers(x Process) bool {
	for _, d := range []string{"/tmp/", "/var/tmp/", "/dev/shm/", "./", "/home/", "/root/"} {
		if strings.HasPrefix(x.Args, d) {
			return true
		}
	}
	return false
}
