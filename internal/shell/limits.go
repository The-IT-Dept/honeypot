package shell

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"
)

// What an attacker's shell may cost. A line is what one Run, or one line at a prompt, does; its background jobs share
// its budget, so starting many does not help.
const (
	maxSteps       = 200_000          // simple commands, loop turns and blocks of output in a line
	maxWork        = 30 * time.Second // time spent running, added up over the line's goroutines
	maxSessionWork = 5 * time.Minute  // the same for the whole login
	maxJobLife     = 10 * time.Minute // how long background jobs may outlive their line
	maxDepth       = 100              // functions, scripts and substitutions inside one another
	maxNest        = 2000             // statements inside one another
	maxVars        = 4 << 20          // all variables and functions of a login
	maxValue       = 1 << 20          // one variable, one $(…), one here-document
	maxFields      = 1 << 17          // the words one command expands to
	maxSource      = 4 << 20          // one script
	maxLineOutput  = 8 << 20
	maxOutput      = 16 << 20
	maxStages      = 64 // goroutines
	maxFD          = 1024
	maxSleep       = 60 * time.Second
	slowAfter      = 20_000 // steps after which a line is slowed down, so a runaway loop does not end at once
)

// Variables so that tests need not wait.
var (
	slowPause   = 20 * time.Millisecond // for every 1000 steps past slowAfter
	connectWait = 5 * time.Second       // how long /dev/tcp takes to time out
	launchPause = 300 * time.Millisecond
	forkWait    = 500 * time.Millisecond
	lingerWait  = 5 * time.Second // how long Run waits for background jobs that still hold its output
)

var (
	errKilled    = errors.New("killed")    // the line spent its budget
	errForks     = errors.New("forks")     // it kept starting processes past the limit
	errInterrupt = errors.New("interrupt") // Ctrl-C
	errStop      = errors.New("stop")      // Ctrl-Z
)

// limits is shared by everything one login runs.
type limits struct {
	stages chan struct{}
	vars   atomic.Int64
	out    atomic.Int64
	work   atomic.Int64 // nanoseconds
}

func newLimits() *limits { return &limits{stages: make(chan struct{}, maxStages)} }

// spent reports whether the login has used all it may; its shell then ends.
func (l *limits) spent() bool {
	return l.out.Load() >= maxOutput || time.Duration(l.work.Load()) >= maxSessionWork
}

// budget is what one line may use. Its clock counts only goroutines that are running, not ones that sleep or wait for
// input, so "sleep 50" and an idle "cat" are free.
type budget struct {
	lim    *limits
	ctx    context.Context // ends when the budget does
	cancel context.CancelCauseFunc
	steps  atomic.Int64
	out    atomic.Int64
	refuse atomic.Int64 // forks refused
	muted  bool         // its output no longer reaches the client; guarded by the screen's lock

	mu     sync.Mutex
	refs   int // the line itself and its background jobs
	active int
	since  time.Time
	used   time.Duration
	timer  *time.Timer
}

func newBudget(ctx context.Context, lim *limits) *budget {
	b := &budget{lim: lim, refs: 1, since: time.Now()}
	b.ctx, b.cancel = context.WithCancelCause(ctx)
	b.timer = time.AfterFunc(250*time.Millisecond, b.tick)
	return b
}

func (b *budget) advance() {
	now := time.Now()
	d := now.Sub(b.since) * time.Duration(b.active)
	b.used += d
	b.lim.work.Add(int64(d))
	b.since = now
}

func (b *budget) tick() {
	b.mu.Lock()
	b.advance()
	over := b.used > maxWork || b.lim.spent()
	if b.refs > 0 && !over {
		b.timer.Reset(250 * time.Millisecond)
	}
	b.mu.Unlock()
	if over {
		b.cancel(errKilled)
	}
}

func (b *budget) add(active int) {
	b.mu.Lock()
	b.advance()
	b.active += active
	b.mu.Unlock()
}

// enter and leave bracket running; idle brackets waiting inside it.
func (b *budget) enter() { b.add(1) }
func (b *budget) leave() { b.add(-1) }
func (b *budget) idle() func() {
	b.leave()
	return b.enter
}

func (b *budget) hold() { b.mu.Lock(); b.refs++; b.mu.Unlock() }

func (b *budget) release() {
	b.mu.Lock()
	b.refs--
	last := b.refs == 0
	b.mu.Unlock()
	if last {
		b.timer.Stop()
		b.cancel(context.Canceled)
	}
}

// step spends n steps, reporting whether any are left.
func (b *budget) step(ctx context.Context, n int64) bool {
	s := b.steps.Add(n)
	if s > maxSteps {
		b.cancel(errKilled)
		return false
	}
	if s > slowAfter && s/1000 != (s-n)/1000 && slowPause > 0 {
		pause(ctx, b, slowPause)
	}
	return ctx.Err() == nil
}

// pause waits for d or the end of ctx, off the clock.
func pause(ctx context.Context, b *budget, d time.Duration) {
	if b != nil {
		defer b.idle()()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

// stage takes a slot for a goroutine. Without one after a short wait it reports false, as fork does with EAGAIN.
func (b *budget) stage(ctx context.Context) bool {
	select {
	case b.lim.stages <- struct{}{}:
		return true
	default:
	}
	defer b.idle()()
	t := time.NewTimer(forkWait)
	defer t.Stop()
	select {
	case b.lim.stages <- struct{}{}:
		return true
	case <-ctx.Done():
	case <-t.C:
		if b.refuse.Add(1) > 12 {
			b.cancel(errForks)
		}
	}
	return false
}

func (b *budget) unstage() { <-b.lim.stages }

// frame is what a command carries in its context, so that a shell it starts counts against the same budget.
type frame struct {
	b           *budget
	depth, nest int
}

type frameKey struct{}

func withFrame(ctx context.Context, f frame) context.Context {
	return context.WithValue(ctx, frameKey{}, f)
}

func frameOf(ctx context.Context) (frame, bool) {
	f, ok := ctx.Value(frameKey{}).(frame)
	return f, ok
}
