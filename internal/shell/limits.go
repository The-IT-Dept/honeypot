package shell

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
)

// What an attacker's shell may cost. A line is what one Run, or one line at a prompt, does; its background jobs share
// its budget, so starting many does not help. What all logins of a source may cost together is in internal/budget.
const (
	maxSteps       = 200_000          // simple commands, loop turns and blocks of output in a line
	maxWork        = 30 * time.Second // time spent running, added up over the line's goroutines
	tiredWork      = 3 * time.Second  // the same for a source that has used up its hour
	moreSteps      = 20_000           // of each of these, what a line may go on with once a program of its own has been killed for it
	moreWork       = 2 * time.Second
	maxMercy       = 4                // how many programs are, before the line itself is
	maxSessionWork = 5 * time.Minute  // the same for the whole login
	aloneWork      = 2 * time.Second  // the same once its client has gone: waiting and fetching go on, reckoning for nobody does not
	aloneShare     = 10               // one part in so many of the time since is allowed as well: an installer that sleeps between its steps gets to its end on a small host
	aloneMost      = 20 * time.Second // and that comes to no more than this
	maxJobLife     = 10 * time.Minute // how long background jobs may outlive their line
	maxDepth       = 100              // functions, scripts and substitutions inside one another
	maxNest        = 2000             // statements inside one another
	maxVars        = 4 << 20          // all variables and functions of a login
	maxValue       = 1 << 20          // one variable, one $(…), one here-document
	maxFields      = 1 << 17          // the words one command expands to
	wordCost       = 60               // of a word of a function, in units of four bytes: its place in the syntax tree
	maxSource      = 4 << 20          // one script
	maxLineOutput  = 8 << 20
	maxOutput      = 16 << 20
	maxStages      = 64        // goroutines
	stageCost      = 128 << 10 // what each of them holds: its pipe, its stack and a copy of the shell
	copyCost       = 120       // of each variable that a fork copies
	maxFD          = 1024
	maxSleep       = 60 * time.Second
	eased          = 3                     // one part in so many of its running time, and a line has every second slice only
	easeSlice      = 20 * time.Millisecond // that one
	slowAfter      = 20_000                // steps after which a line is slowed down, so a runaway loop does not end at once
)

// Variables so that tests need not wait.
var (
	slowPause   = 20 * time.Millisecond   // for every 1000 steps past slowAfter
	connectWait = 3050 * time.Millisecond // how long /dev/tcp takes to find no way to a host
	launchPause = 300 * time.Millisecond
	forkWait    = 500 * time.Millisecond
	lingerWait  = 5 * time.Second // how long Run waits for background jobs that still hold its output
	stayWait    = time.Minute     // the same below sshd, which would wait for ever
)

var (
	errKilled    = errors.New("killed")    // the line spent its budget
	errForks     = errors.New("forks")     // it kept starting processes past the limit
	errInterrupt = errors.New("interrupt") // Ctrl-C
)

// limits is shared by everything one login runs.
type limits struct {
	stages chan struct{}
	vars   atomic.Int64
	out    atomic.Int64
	work   atomic.Int64 // nanoseconds
	paid   atomic.Int64 // bytes of files that went to the client: see taking
	alone  atomic.Int64 // what work may come to when nobody waits for it any more; 0 while somebody does
	left   atomic.Int64 // when the last of them went, in Unix nanoseconds
	extra  atomic.Int64 // what lines may have besides maxWork, for a server that goes on for long
	acts   atomic.Int32 // programs that are acted out for whoever comes back to their terminals

	src     netip.Addr
	account *budget.Account
	turn    *budget.Runner
	guest   bool // whoever it is has not logged in

	mu    sync.Mutex
	users int          // budgets
	mem   *budget.Hold // what the login holds, while there are any; nil without a limit
	gone  context.Context
	over  func() // called once, when nothing uses it any more
}

func newLimits(a *budget.Account, src netip.Addr, guest bool) *limits {
	turn := a.Turns().Runner(src)
	if guest {
		turn.Guest()
	}
	return &limits{stages: make(chan struct{}, maxStages), src: src, account: a, turn: turn, guest: guest}
}

// use counts one more budget. The context it returns ends when the login's memory is wanted back.
func (l *limits) use() context.Context {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.users++; l.users == 1 {
		l.gone, l.mem = l.account.Open(context.Background(), l.src)
		l.mem.Named(func() string { return "a shell" })
		if l.guest {
			l.mem.Guest()
		}
		_ = l.mem.Charge(l.vars.Load())
	}
	return l.gone
}

func (l *limits) unuse() {
	l.mu.Lock()
	over := func() {}
	if l.users--; l.users == 0 {
		l.mem.Close()
		l.mem = nil
		if l.over != nil {
			over, l.over = l.over, nil
		}
	}
	l.mu.Unlock()
	over()
}

func (l *limits) hold() *budget.Hold {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.mem
}

// charge counts n bytes more, or fewer, that the shell itself holds.
func (l *limits) charge(n int64) bool {
	if n < 0 {
		l.hold().Release(-n)
		return true
	}
	return l.hold().Charge(n) == nil
}

// Charge counts n more bytes that the command of ctx is about to hold, until it ends or gives them to Release. Without
// room for them the kernel would kill it, and so does this: the command should then return, with any status.
func Charge(ctx context.Context, n int64) bool {
	if budget.From(ctx).Charge(n) == nil {
		return true
	}
	outOfMemory(ctx)
	return false
}

func outOfMemory(ctx context.Context) {
	if f, ok := frameOf(ctx); ok && f.proc != nil {
		f.b.note("memory")
		f.proc.starved(true)
		f.proc.signal(sigKILL)
	}
}

// ReadAll reads at most most bytes of r and charges them, as Charge does.
func ReadAll(ctx context.Context, r io.Reader, most int64) ([]byte, error) {
	b, err := budget.From(ctx).ReadAll(r, most)
	if errors.Is(err, budget.ErrSpent) {
		outOfMemory(ctx)
	}
	return b, err
}

// Release gives back n bytes of what Charge took.
func Release(ctx context.Context, n int64) { budget.From(ctx).Release(n) }

// Idle is for a command that waits for something other than its files: it takes the wait off the clock and lets others
// run. Call what it returns after the wait.
func Idle(ctx context.Context) func() {
	f, _ := frameOf(ctx)
	return task{ctx, f.b}.idle()
}

// Aside is for a thread that waits for another of its program, which computes meanwhile: the wait is taken off the clock, but
// the program keeps its place in the line for the processor, or threads that take turns would stand in line at each of them.
// Call what it returns after the wait.
func Aside(ctx context.Context) func() {
	f, ok := frameOf(ctx)
	if !ok || f.b == nil {
		return func() {}
	}
	return f.b.stand()
}

// spent reports whether the login has used all it may; its shell then ends.
func (l *limits) spent() bool {
	work, alone := l.work.Load(), l.alone.Load()
	if alone != 0 && work >= alone {
		alone += min(time.Now().UnixNano()-l.left.Load(), int64(aloneShare*(aloneMost-aloneWork))) / aloneShare
	}
	return l.out.Load() >= maxOutput || time.Duration(work-l.extra.Load()) >= maxSessionWork+time.Duration(l.paid.Load())*workEach || alone != 0 && work >= alone
}

// quota is what one line may use. Its clock counts only goroutines that are running, not ones that sleep or wait for
// input, so "sleep 50" and an idle "cat" are free. The threads of a program take turns among themselves, so however many
// of them there are, they cost what one does and take one place in the line for the processor.
type quota struct {
	lim    *limits
	ctx    context.Context // ends when the budget does
	cancel context.CancelCauseFunc
	steps  atomic.Int64
	out    atomic.Int64
	refuse atomic.Int64 // forks refused
	halts  atomic.Int64 // processes stopped by Ctrl-Z
	taking taking
	wanted func() bool
	turn   func()       // rest
	ease   atomic.Bool  // see rest
	eased  atomic.Int64 // when its last pause is over, in Unix nanoseconds

	mu       sync.Mutex
	refs     int // the line itself and its background jobs
	active   int
	resting  int                        // places that are lent to somebody, or not given yet
	waiting  int                        // goroutines that would be active if they did not wait
	aside    int                        // active ones that let others have the processor just now
	threads  int                        // all goroutines but the first of each program
	crews    map[*process]crew          // of those numbers, the ones of each program that has threads or waits
	spare    int                        // active threads beside another of their program, which need no place
	entering map[*process]chan struct{} // by who asks for a place, or nil for the shell: closed once the last has it
	asking   int                        // how many stand in line for one
	unasked  int                        // and of those, how many are to give it back at once, since another has left
	behind   []follower                 // threads that wait for entering, or for the place of one that stops
	programs []*process                 // those that run, oldest first
	mercy    int64                      // programs killed for the line
	shell    *process                   // that runs the line
	told     bool                       // see starve
	hit      []string                   // the limits that were reached, for the log
	since    time.Time
	used     time.Duration
	timer    *time.Timer
}

func newQuota(ctx context.Context, lim *limits) *quota {
	b := &quota{lim: lim, refs: 1, since: time.Now()}
	gone := lim.use()
	b.ctx, b.cancel = context.WithCancelCause(budget.With(ctx, lim.hold())) // which outlasts the connection
	b.turn = b.rest
	b.wanted = context.AfterFunc(gone, func() { b.kill("memory reclaimed") })
	b.mu.Lock() // for on a slow machine tick may come before the timer has its name
	b.timer = time.AfterFunc(250*time.Millisecond, b.tick)
	b.mu.Unlock()
	return b
}

func (b *quota) advance() {
	now := time.Now()
	d := now.Sub(b.since) * time.Duration(max(min(b.places()-b.resting, b.active-b.aside), 0))
	b.used += d
	b.lim.work.Add(int64(d))
	b.since = now
}

// crew is how many threads a program has beside its first, and how many of all of them wait.
type crew struct{ threads, waiting int }

// spare is how many of its active threads need no place: all but one. Whatever of a program without threads waits, each
// of its goroutines counts.
func (c crew) spare() int {
	if c.threads == 0 {
		return 0
	}
	return max(c.threads-c.waiting, 0)
}

type follower struct {
	who *process
	run chan struct{}
}

// places is how many programs run: no more than there are, however many threads they have. The caller holds the lock.
// It is not enough to know how many threads there are in all: a thread that waits for the lock of its program would then
// have the place of another program that sleeps, and the one with that lock stand in line behind it.
// A program may end while a goroutine that reads for it still waits: then active is less than nothing for a moment, and
// the end of that wait is no reason to get a place, which nobody would give back.
func (b *quota) places() int { return max(0, min(b.active, max(b.active-b.spare, 1))) }

func (b *quota) tick() {
	b.mu.Lock()
	b.advance()
	more, mercy := time.Duration(b.mercy)*moreWork+time.Duration(b.lim.extra.Load())+b.taking.earned(), b.mercy
	spent := b.lim.spent()
	most := maxWork + more
	if b.used > (tiredWork+more)/eased && b.lim.turn.Tired() {
		most = tiredWork + more
	}
	over := b.used > most || spent
	b.ease.Store(b.used > most/eased)
	if b.refs > 0 && b.ctx.Err() == nil && !spent {
		b.timer.Reset(250 * time.Millisecond)
	}
	b.mu.Unlock()
	switch {
	case spent:
		b.kill("login")
	case over:
		b.over("processor time", mercy)
	}
}

// note keeps the name of a limit that was reached for the log.
func (b *quota) note(limit string) {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if !slices.Contains(b.hit, limit) {
		b.hit = append(b.hit, limit)
	}
}

// reached is what note was told.
func (b *quota) reached() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return strings.Join(b.hit, ", ")
}

// kill ends the line.
func (b *quota) kill(limit string) {
	b.note(limit)
	b.starve()
	b.cancel(errKilled)
}

// starve has the logs say why the line ends: of the program that was started last, or of its shell if none is left. It
// is once at most for a line.
func (b *quota) starve() {
	b.mu.Lock()
	last, told, programs := b.shell, b.told, slices.Clone(b.programs)
	b.told = true
	b.mu.Unlock()
	if told || b.ctx.Err() != nil {
		return
	}
	for _, p := range slices.Backward(programs) {
		if !p.over() {
			last = p
			break
		}
	}
	if last != nil {
		last.starved(false)
	}
}

// over is for a limit that a program of the line has reached. The kernel would kill that program and not the shell, so
// the one that was started last goes, and the line has a little more for what comes after it. mercy is what b.mercy was
// when the limit was reached: several goroutines may find so at once.
func (b *quota) over(limit string, mercy int64) {
	b.note(limit)
	b.mu.Lock()
	if b.mercy != mercy {
		b.mu.Unlock()
		return
	}
	b.mercy++
	last := len(b.programs) == 0 || b.mercy > maxMercy
	programs := slices.Clone(b.programs)
	b.mu.Unlock()
	if last {
		b.starve()
		b.cancel(errKilled)
		return
	}
	for _, p := range slices.Backward(programs) {
		if !p.over() {
			p.starved(false)
			p.signal(sigKILL)
			return
		}
	}
}

// running notes that p runs a program, until what it returns is called.
func (b *quota) running(p *process) func() {
	b.mu.Lock()
	b.programs = append(b.programs, p)
	b.mu.Unlock()
	return func() {
		b.mu.Lock()
		if i := slices.Index(b.programs, p); i >= 0 {
			b.programs = slices.Delete(b.programs, i, i+1)
		}
		b.mu.Unlock()
	}
}

// enter and leave bracket running, which has to wait for its turn; idle brackets waiting inside it.
func (b *quota) enter() { b.change(1, 0, 0) }
func (b *quota) leave() { b.change(-1, 0, 0) }

// change adds to the numbers of goroutines that run and that wait, and of threads, and gets or gives back a place for
// the program if that makes a difference. A thread whose program is standing in line already waits with it.
func (b *quota) change(active, waiting, threads int) { b.changeOf(nil, active, waiting, threads) }

// count adds to the numbers. The caller holds the lock.
func (b *quota) count(who *process, active, waiting, threads int) {
	b.active, b.waiting, b.threads = b.active+active, b.waiting+waiting, b.threads+threads
	if waiting != 0 || threads != 0 {
		c := b.crews[who]
		b.spare -= c.spare()
		c.waiting, c.threads = c.waiting+waiting, c.threads+threads
		b.spare += c.spare()
		if c == (crew{}) {
			delete(b.crews, who)
		} else {
			if b.crews == nil {
				b.crews = map[*process]crew{}
			}
			b.crews[who] = c
		}
	}
}

// changeOf is change for a thread of who. It must not wait for the place of another program, as its own may have one, which
// the other then waits for. One that stops while the program goes on leaves its place to another thread of it that waits.
func (b *quota) changeOf(who *process, active, waiting, threads int) {
	b.mu.Lock()
	b.advance()
	before := b.places()
	b.count(who, active, waiting, threads)
	after := b.places()
	entering := b.entering[who]
	var in chan struct{}
	if after > before {
		in = make(chan struct{})
		if b.entering == nil {
			b.entering = map[*process]chan struct{}{}
		}
		b.entering[who] = in
		b.asking++
		b.resting++ // until it has the place
	}
	leave, coming := after < before, b.asking-b.unasked
	if leave && coming > 0 && before <= coming { // it has none yet: to leave now would do nothing, and the place be kept for good
		b.unasked++
		leave = false
	}
	var mine chan struct{}
	switch {
	case active > 0 && in == nil && entering != nil:
		mine = make(chan struct{})
		b.behind = append(b.behind, follower{who, mine})
	case active < 0 && after == before: // else nobody would run in it, and the clock go on
		if i := slices.IndexFunc(b.behind, func(f follower) bool { return f.who == who }); i >= 0 {
			close(b.behind[i].run)
			b.behind = slices.Delete(b.behind, i, i+1)
		}
	}
	b.mu.Unlock()
	switch {
	case in != nil:
		b.lim.turn.Enter(b.ctx)
		b.mu.Lock()
		b.advance()
		b.resting--
		b.asking--
		back := b.unasked > 0
		if back {
			b.unasked--
		}
		if b.entering[who] == in {
			delete(b.entering, who)
		}
		b.mu.Unlock()
		close(in)
		if back {
			b.lim.turn.Leave()
		}
	case leave:
		b.lim.turn.Leave()
	case mine != nil:
		select {
		case <-mine:
			return
		case <-entering:
		case <-b.ctx.Done():
		}
		b.mu.Lock()
		b.behind = slices.DeleteFunc(b.behind, func(f follower) bool { return f.run == mine })
		b.mu.Unlock()
	}
}

// rest lets others run when it is their turn. A line that is on its way to its limit also leaves the processor alone for as
// long as it has just had it, whether anybody waits or not: to whoever started it the machine is slow, a program with a
// time limit of its own reaches that first, and the rest of us, who stand in no line, are not kept busy at every moment.
// It is off the clock, and no more running time for the line.
func (b *quota) rest() {
	b.lim.turn.Stand(b.stand)
	pause := b.easing()
	if !b.lim.turn.Due() && pause == 0 {
		return
	}
	b.lend(1)
	b.lim.turn.Leave()
	if pause > 0 {
		t := time.NewTimer(pause)
		select {
		case <-t.C:
		case <-b.ctx.Done():
		}
		t.Stop()
	}
	b.lim.turn.Enter(b.ctx)
	b.lend(-1)
}

// stand takes one goroutine off the clock while others run. If another of its program computes meanwhile, that is counted.
func (b *quota) stand() func() {
	b.asides(1)
	return func() { b.asides(-1) }
}

func (b *quota) asides(n int) {
	b.mu.Lock()
	b.advance()
	b.aside += n
	b.mu.Unlock()
}

// easing is how long whoever asks is to leave the processor alone now. All programs of the line do so at the same time, or
// one of them would run in the pause of another.
func (b *quota) easing() time.Duration {
	if !b.ease.Load() {
		return 0
	}
	now, until := time.Now().UnixNano(), b.eased.Load()
	left := time.Duration(until - now)
	switch {
	case left > 0 && left <= easeSlice:
	case left < 0 && -left <= easeSlice:
		return 0
	default: // its slice is over, or somebody has set the clock
		left = easeSlice
	}
	if !b.lim.turn.Has() || left == easeSlice && !b.eased.CompareAndSwap(until, now+int64(easeSlice)) {
		return 0
	}
	return left
}

// lend takes n places off the clock.
func (b *quota) lend(n int) {
	b.mu.Lock()
	b.advance()
	b.resting += n
	b.mu.Unlock()
}

func (b *quota) idle() func() { return b.idleOf(nil) }

func (b *quota) idleOf(who *process) func() {
	b.mu.Lock()
	runs := b.active > 0
	b.mu.Unlock()
	if !runs { // the shell of a login has a quota before its first line: to enter it would keep a place for ever
		return func() {}
	}
	b.changeOf(who, -1, 1, 0)
	return func() { b.changeOf(who, 1, -1, 0) }
}

func (b *quota) hold() { b.mu.Lock(); b.refs++; b.mu.Unlock() }

func (b *quota) release() {
	b.mu.Lock()
	b.refs--
	last := b.refs == 0
	b.mu.Unlock()
	if last {
		b.timer.Stop()
		b.wanted()
		b.cancel(context.Canceled)
		b.lim.unuse()
	}
}

// step spends n steps, reporting whether any are left.
func (b *quota) step(ctx context.Context, n int64) bool {
	s := b.steps.Add(n) - b.taking.carried.Load()/stepEach
	if s > maxSteps {
		b.mu.Lock()
		mercy := b.mercy
		b.mu.Unlock()
		if s > maxSteps+mercy*moreSteps {
			b.over("steps", mercy)
			return false
		}
	}
	b.park(ctx)
	_ = budget.RestBy(ctx, b.turn)
	if s > slowAfter && s/1000 != (s-n)/1000 && slowPause > 0 {
		pause(ctx, b, slowPause)
	}
	return ctx.Err() == nil
}

// park waits while ctx's process is stopped.
func (b *quota) park(ctx context.Context) {
	if b == nil || b.halts.Load() == 0 {
		return
	}
	if f, ok := frameOf(ctx); ok && f.proc != nil {
		defer b.idle()()
		f.proc.park(ctx)
	}
}

// spentTime is how long the line has run.
func (b *quota) spentTime() time.Duration {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.advance()
	return b.used
}

// pause waits for d or the end of ctx, off the clock.
func pause(ctx context.Context, b *quota, d time.Duration) {
	defer task{ctx, b}.idle()()
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
		if b != nil && b.halts.Load() > 0 {
			if f, ok := frameOf(ctx); ok && f.proc != nil {
				f.proc.park(ctx)
			}
		}
	}
}

// stage takes a slot for a goroutine, and the memory. Without one after a short wait it fails, as fork does.
func (b *quota) stage(ctx context.Context) error {
	if err := b.slot(ctx); err != nil {
		return err
	}
	if !b.lim.charge(stageCost) {
		<-b.lim.stages
		if b.refuse.Add(1) > 12 {
			b.note("processes")
			b.cancel(errForks)
		}
		return syscall.ENOMEM
	}
	return nil
}

func (b *quota) slot(ctx context.Context) error {
	select {
	case b.lim.stages <- struct{}{}:
		return nil
	default:
	}
	defer task{ctx, b}.idle()()
	t := time.NewTimer(forkWait)
	defer t.Stop()
	select {
	case b.lim.stages <- struct{}{}:
		return nil
	case <-ctx.Done():
	case <-t.C:
		if b.refuse.Add(1) > 12 {
			b.note("processes")
			b.cancel(errForks)
		}
	}
	return syscall.EAGAIN
}

func (b *quota) unstage() {
	b.lim.charge(-stageCost)
	<-b.lim.stages
}

// stage takes a slot for one more process of the shell. Without one bash tries four more times, after 1, 2, 4 and 8 seconds
// where forkWait is what it is; the others give up at once. All of them then abandon what they were at.
func (r *runner) stage(ctx context.Context) error {
	err := r.b.stage(ctx)
	for wait := 2 * forkWait; errors.Is(err, syscall.EAGAIN) && !r.dash && wait <= 16*forkWait && ctx.Err() == nil; wait *= 2 {
		r.printErr(r.forker() + "fork: retry: " + errText(err) + "\n")
		pause(ctx, r.b, wait)
		err = r.b.stage(ctx)
	}
	if err != nil && ctx.Err() == nil {
		r.noFork(err)
	}
	return err
}

// forker is what a shell calls itself when it cannot start a process: no line, or none that is right.
func (r *runner) forker() string {
	switch {
	case r.ash:
		return r.name + ": line 0: "
	case r.dash:
		return r.name + ": 0: "
	case r.mode == modePrompt:
		return r.prefix()
	}
	return r.source() + ": "
}

// noFork is what a shell says and does when it gave up starting a process: it ends, or goes back to its prompt.
func (r *runner) noFork(err error) {
	switch {
	case r.ash:
		r.printErr(r.forker() + "can't fork: " + errText(err) + "\n")
	case r.dash:
		r.printErr(r.forker() + "Cannot fork\n")
	default:
		r.printErr(r.forker() + "fork: " + errText(err) + "\n")
	}
	if r.discard(254); r.dash {
		r.status = 2
	} else if r.mode != modePrompt {
		r.flow = flowExit
	}
	r.broken = false
}

// frame is what a command carries in its context, so that a shell it starts counts against the same budget.
type frame struct {
	b           *quota
	depth, nest int
	proc        *process
}

type frameKey struct{}

func withFrame(ctx context.Context, f frame) context.Context {
	return context.WithValue(ctx, frameKey{}, f)
}

func frameOf(ctx context.Context) (frame, bool) {
	f, ok := ctx.Value(frameKey{}).(frame)
	return f, ok
}
