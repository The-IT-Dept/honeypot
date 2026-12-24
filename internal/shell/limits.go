package shell

import (
	"context"
	"errors"
	"io"
	"net/netip"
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
	maxSessionWork = 5 * time.Minute  // the same for the whole login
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
	slowAfter      = 20_000 // steps after which a line is slowed down, so a runaway loop does not end at once
)

// Variables so that tests need not wait.
var (
	slowPause   = 20 * time.Millisecond   // for every 1000 steps past slowAfter
	connectWait = 3050 * time.Millisecond // how long /dev/tcp takes to find no way to a host
	launchPause = 300 * time.Millisecond
	forkWait    = 500 * time.Millisecond
	lingerWait  = 5 * time.Second // how long Run waits for background jobs that still hold its output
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

	src     netip.Addr
	account *budget.Account
	turn    *budget.Runner

	mu    sync.Mutex
	users int          // budgets
	mem   *budget.Hold // what the login holds, while there are any; nil without a limit
	gone  context.Context
}

func newLimits(a *budget.Account, src netip.Addr) *limits {
	return &limits{stages: make(chan struct{}, maxStages), src: src, account: a, turn: a.Turns().Runner(src)}
}

// use counts one more budget. The context it returns ends when the login's memory is wanted back.
func (l *limits) use() context.Context {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.users++; l.users == 1 {
		l.gone, l.mem = l.account.Open(context.Background(), l.src)
		_ = l.mem.Charge(l.vars.Load())
	}
	return l.gone
}

func (l *limits) unuse() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.users--; l.users == 0 {
		l.mem.Close()
		l.mem = nil
	}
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
	if f, ok := frameOf(ctx); ok && f.b != nil {
		return f.b.idle()
	}
	return func() {}
}

// spent reports whether the login has used all it may; its shell then ends.
func (l *limits) spent() bool {
	return l.out.Load() >= maxOutput || time.Duration(l.work.Load()) >= maxSessionWork
}

// quota is what one line may use. Its clock counts only goroutines that are running, not ones that sleep or wait for
// input, so "sleep 50" and an idle "cat" are free.
type quota struct {
	lim    *limits
	ctx    context.Context // ends when the budget does
	cancel context.CancelCauseFunc
	steps  atomic.Int64
	out    atomic.Int64
	refuse atomic.Int64 // forks refused
	halts  atomic.Int64 // processes stopped by Ctrl-Z
	muted  bool         // its output no longer reaches the client; guarded by the screen's lock
	wanted func() bool

	mu     sync.Mutex
	refs   int // the line itself and its background jobs
	active int
	since  time.Time
	used   time.Duration
	timer  *time.Timer
}

func newQuota(ctx context.Context, lim *limits) *quota {
	b := &quota{lim: lim, refs: 1, since: time.Now()}
	b.ctx, b.cancel = context.WithCancelCause(ctx)
	b.wanted = context.AfterFunc(lim.use(), func() { b.cancel(errKilled) })
	b.mu.Lock() // for on a slow machine tick may come before the timer has its name
	b.timer = time.AfterFunc(250*time.Millisecond, b.tick)
	b.mu.Unlock()
	return b
}

func (b *quota) advance() {
	now := time.Now()
	d := now.Sub(b.since) * time.Duration(b.active)
	b.used += d
	b.lim.work.Add(int64(d))
	b.since = now
}

func (b *quota) tick() {
	b.mu.Lock()
	b.advance()
	over := b.used > maxWork || b.used > tiredWork && b.lim.turn.Tired() || b.lim.spent()
	if b.refs > 0 && !over {
		b.timer.Reset(250 * time.Millisecond)
	}
	b.mu.Unlock()
	if over {
		b.cancel(errKilled)
	}
}

func (b *quota) add(active int) {
	b.mu.Lock()
	b.advance()
	b.active += active
	b.mu.Unlock()
}

// enter and leave bracket running, which has to wait for its turn; idle brackets waiting inside it.
func (b *quota) enter() {
	b.lim.turn.Enter(b.ctx)
	b.add(1)
}

func (b *quota) leave() {
	b.add(-1)
	b.lim.turn.Leave()
}

// rest lets others run when it is their turn.
func (b *quota) rest() {
	if b.lim.turn.Due() {
		b.leave()
		b.enter()
	}
}

func (b *quota) idle() func() {
	b.leave()
	return b.enter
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
	s := b.steps.Add(n)
	if s > maxSteps {
		b.cancel(errKilled)
		return false
	}
	b.park(ctx)
	b.rest()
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
	if b != nil {
		defer b.idle()()
	}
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
	defer b.idle()()
	t := time.NewTimer(forkWait)
	defer t.Stop()
	select {
	case b.lim.stages <- struct{}{}:
		return nil
	case <-ctx.Done():
	case <-t.C:
		if b.refuse.Add(1) > 12 {
			b.cancel(errForks)
		}
	}
	return syscall.EAGAIN
}

func (b *quota) unstage() {
	b.lim.charge(-stageCost)
	<-b.lim.stages
}

// noFork is what bash says when it cannot start a process.
func noFork(err error) string {
	if errors.Is(err, syscall.ENOMEM) {
		return "fork: Cannot allocate memory"
	}
	return "fork: retry: Resource temporarily unavailable"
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
