package shell

import (
	"context"
	"errors"
	"math/rand/v2"
	"net/netip"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/testkit/raced"
)

func testQuota(t *testing.T) *quota {
	b := newQuota(context.Background(), newLimits(budget.New(budget.Options{}), netip.MustParseAddr("198.51.100.7"), false))
	t.Cleanup(b.release)
	b.timer.Stop() // tick is called by the test
	return b
}

// However many threads a program has, one runs at a time: it takes one place and one share of the clock.
func TestThreadsCostWhatOneDoes(t *testing.T) {
	b := testQuota(t)
	b.enter()
	for range 200 {
		b.change(1, 0, 1)
	}
	b.mu.Lock()
	b.advance()
	b.used = 0
	at, n := b.since, b.places()
	b.mu.Unlock()
	time.Sleep(50 * time.Millisecond)
	if used, real := b.spentTime(), time.Since(at); n != 1 || used > real {
		t.Errorf("%d places, and %v for %v", n, used, real)
	}
	wake := b.idle() // the first one waits for the others
	if b.places() != 1 {
		t.Error("nobody runs")
	}
	for range 200 {
		b.change(-1, 0, -1)
	}
	if b.places() != 0 {
		t.Errorf("%d places with everybody waiting", b.places())
	}
	wake()
	b.change(1, 0, 0) // another stage of the pipeline
	if b.places() != 2 {
		t.Errorf("%d places for two programs", b.places())
	}
	b.leave()
	b.leave()
	if b.active != 0 || b.waiting != 0 || b.threads != 0 || b.resting != 0 {
		t.Errorf("left over: %d %d %d %d", b.active, b.waiting, b.threads, b.resting)
	}
}

// A program that has used up the line's time is killed, not the line, and the log has the reason. That goes on until
// the line has had its share of mercy.
func TestTheProgramIsKilledNotTheLine(t *testing.T) {
	b := testQuota(t)
	program := func() *process {
		p := &process{wake: make(chan struct{}), b: b}
		p.ctx, p.cancel = context.WithCancelCause(b.ctx)
		p.group.Store(&group{})
		return p
	}
	spend := func(d time.Duration) { b.mu.Lock(); b.used = d; b.mu.Unlock(); b.tick() }
	first, second := program(), program()
	b.running(first)
	end := b.running(second)
	spend(maxWork + time.Second)
	if died(second.ctx) != sigKILL || died(first.ctx) != 0 || b.ctx.Err() != nil || b.reached() != "processor time" {
		t.Errorf("%d, %d, %v, %q", died(first.ctx), died(second.ctx), b.ctx.Err(), b.reached())
	}
	end()
	b.tick() // it has a little more now
	if died(first.ctx) != 0 {
		t.Error("the other program was killed for the same")
	}
	for i := range maxMercy {
		spend(maxWork + time.Duration(i+1)*moreWork + time.Second)
	}
	if !errors.Is(context.Cause(b.ctx), errKilled) {
		t.Error("a line that goes on for ever was let go on")
	}
}

// Whoever has a place gives it up at once, though others of the same line stand in line: they wait for this very place.
func TestAPlaceGoesToThoseInLine(t *testing.T) {
	b := testQuota(t)
	start := time.Now()
	var all sync.WaitGroup
	for range 8 {
		all.Go(func() {
			b.enter()
			time.Sleep(5 * time.Millisecond)
			b.leave()
		})
	}
	all.Wait()
	if d := time.Since(start); d > 700*time.Millisecond {
		t.Errorf("eight that run for 5 ms, two at a time, took %v", d)
	}
	if b.active != 0 || b.resting != 0 || b.asking != 0 || b.unasked != 0 {
		t.Errorf("left over: %d %d %d %d", b.active, b.resting, b.asking, b.unasked)
	}
}

// Whoever leaves while another thread of the program is still in line for its place must not leave that place taken: the
// next programs of the visitor would stand there for a second or more, with nobody running.
func TestNoPlaceIsKeptByNobody(t *testing.T) {
	b := testQuota(t)
	turns, src := b.lim.account.Turns(), netip.MustParseAddr("198.51.100.7")
	busy := []*budget.Runner{turns.Runner(src), turns.Runner(src)} // all that a source may have
	for _, r := range busy {
		r.Enter(b.ctx)
	}
	in := make(chan struct{})
	go func() { b.enter(); close(in) }()
	for waits := true; waits; time.Sleep(time.Millisecond) {
		b.mu.Lock()
		waits = b.active == 0
		b.mu.Unlock()
	}
	time.Sleep(20 * time.Millisecond) // it is in line now
	b.leave()
	for _, r := range busy {
		r.Leave()
	}
	<-in
	start := time.Now()
	for _, r := range busy {
		r.Enter(b.ctx)
	}
	if d := time.Since(start); d > 300*time.Millisecond {
		t.Errorf("the next programs waited for %v", d)
	}
	if b.active != 0 || b.resting != 0 || b.asking != 0 || b.unasked != 0 {
		t.Errorf("left over: %d %d %d %d", b.active, b.resting, b.asking, b.unasked)
	}
}

// Once nobody waits for it, a login may work for a moment, and then for a small part of the time that passes.
func TestWorkingAlone(t *testing.T) {
	for _, x := range []struct {
		work, ago time.Duration
		want      bool
	}{
		{time.Second, 0, false},
		{3 * time.Second, 0, true},
		{3 * time.Second, 15 * time.Second, false},
		{3 * time.Second, 5 * time.Second, true},
		{19 * time.Second, leftLife, false},
		{21 * time.Second, leftLife, true},
	} {
		var l limits
		l.work.Store(int64(time.Minute + x.work))
		if l.spent() {
			t.Error("it is over while somebody waits")
		}
		l.alone.Store(int64(time.Minute + aloneWork))
		if l.left.Store(time.Now().Add(-x.ago).UnixNano()); l.spent() != x.want {
			t.Errorf("%v of work in %v: over is %v", x.work, x.ago, !x.want)
		}
	}
}

// Programs that forked share a line, and each may have threads: a thread that waits because its program seems to stand
// in line gets the place of whoever stops. Else nobody would run in it, for a second or more.
func TestAThreadGetsThePlaceOfOneThatStops(t *testing.T) {
	b := testQuota(t)
	runs := make(chan struct{}, 3)
	begin := func(threads int) { // and wait until it is in line
		go func() { b.change(1, 0, threads); runs <- struct{}{} }()
		time.Sleep(20 * time.Millisecond)
	}
	b.enter()
	b.enter() // two have the places of the source
	begin(0)
	begin(1)
	begin(1)
	if len(runs) != 0 {
		t.Fatal("more run than may")
	}
	start := time.Now()
	back := []func(){b.idle(), b.idle()} // as they do while a thread of theirs connects
	<-runs
	<-runs
	if d := time.Since(start); d > 300*time.Millisecond {
		t.Errorf("the threads waited for %v", d)
	}
	b.change(-1, 0, -1)
	b.change(-1, 0, -1)
	<-runs
	b.leave()
	for _, f := range back {
		f()
		b.leave()
	}
	if b.active != 0 || b.waiting != 0 || b.threads != 0 || b.resting != 0 || b.asking != 0 || b.unasked != 0 || len(b.behind) != 0 {
		t.Errorf("left over: %d %d %d %d %d %d %d", b.active, b.waiting, b.threads, b.resting, b.asking, b.unasked, len(b.behind))
	}
}

// The threads of a program that has its place go on, though other programs of the line stand in line: they wait for that place.
func TestThreadsDoNotWaitForOtherPrograms(t *testing.T) {
	b := testQuota(t)
	start := time.Now()
	var all sync.WaitGroup
	for range 12 {
		all.Go(func() {
			who := &process{}
			b.changeOf(who, 1, 0, 0)
			var threads sync.WaitGroup
			for range 3 {
				threads.Go(func() {
					b.changeOf(who, 1, 0, 1)
					time.Sleep(2 * time.Millisecond)
					b.changeOf(who, -1, 0, -1)
				})
			}
			back := b.idleOf(who)
			threads.Wait()
			back()
			b.changeOf(who, -1, 0, 0)
		})
	}
	all.Wait()
	if d := time.Since(start); d > 900*time.Millisecond {
		t.Errorf("twelve programs of three threads took %v", d)
	}
	if b.active != 0 || b.waiting != 0 || b.threads != 0 || b.resting != 0 || b.asking != 0 || b.unasked != 0 || len(b.entering) != 0 {
		t.Errorf("left over: %d %d %d %d %d %d %d", b.active, b.waiting, b.threads, b.resting, b.asking, b.unasked, len(b.entering))
	}
}

// Whatever programs and their threads do, there is a place for each program of which a thread is active, and none for others.
func TestPlacesArePrograms(t *testing.T) {
	type program struct {
		who           *process
		active, waits int
	}
	for seed := range uint64(300) {
		r, b := rand.New(rand.NewPCG(seed, 1)), &quota{}
		var l []*program
		for range 400 {
			before := b.places()
			switch n := r.IntN(6); {
			case len(l) == 0 || n == 0 && len(l) < 6:
				p := &program{who: &process{}, active: 1}
				b.count(p.who, 1, 0, 0)
				l = append(l, p)
			default:
				p := l[r.IntN(len(l))]
				switch all := p.active + p.waits; {
				case n == 1 && p.active > 0 && all < 5: // one more thread
					b.count(p.who, 1, 0, 1)
					p.active++
				case n == 2 && p.active > 0 && all > 1: // which ends
					b.count(p.who, -1, 0, -1)
					p.active--
				case n == 3 && p.active == 1 && all == 1:
					b.count(p.who, -1, 0, 0)
					l = slices.DeleteFunc(l, func(o *program) bool { return o == p })
				case n == 4 && p.active > 0:
					b.count(p.who, -1, 1, 0)
					p.active, p.waits = p.active-1, p.waits+1
				case p.waits > 0:
					b.count(p.who, 1, -1, 0)
					p.active, p.waits = p.active+1, p.waits-1
				}
			}
			want := 0
			for _, p := range l {
				want += min(p.active, 1)
			}
			if n := b.places(); n != want || max(n-before, before-n) > 1 {
				t.Fatalf("seed %d: %d places after %d, for %d programs", seed, n, before, want)
			}
		}
	}
}

// Threads that wait for the lock of their program have no place each, whatever other programs of the line sleep: the one
// that has the lock would stand in line behind them, and nobody run for a second at each of its steps.
func TestTheOneWithTheLockGoesOn(t *testing.T) {
	b := testQuota(t)
	for range 3 { // that sleep
		who := &process{}
		b.changeOf(who, 1, 0, 0)
		back := b.idleOf(who)
		defer func() { back(); b.changeOf(who, -1, 0, 0) }()
	}
	spin := func(d time.Duration) {
		for end := time.Now().Add(d); time.Now().Before(end); {
			b.rest()
		}
	}
	var over atomic.Bool
	var all sync.WaitGroup
	for range 2 { // that compute
		all.Go(func() {
			who := &process{}
			b.changeOf(who, 1, 0, 0)
			for !over.Load() {
				spin(time.Millisecond)
			}
			b.changeOf(who, -1, 0, 0)
		})
	}
	who, lock, start := &process{}, make(chan struct{}, 1), time.Now()
	b.changeOf(who, 1, 0, 0)
	var threads sync.WaitGroup
	for range 3 {
		threads.Go(func() {
			b.changeOf(who, 1, 0, 1)
			for range 5 {
				lock <- struct{}{}
				spin(30 * time.Millisecond) // more than one turn
				<-lock
				back := b.idleOf(who)
				time.Sleep(100 * time.Microsecond)
				back()
			}
			b.changeOf(who, -1, 0, -1)
		})
	}
	back := b.idleOf(who)
	threads.Wait()
	d := time.Since(start)
	back()
	b.changeOf(who, -1, 0, 0)
	over.Store(true)
	all.Wait()
	if d > raced.Limit(3*time.Second) {
		t.Errorf("450 ms of work took %v", d)
	}
	if b.active != 0 || b.threads != 0 || b.spare != 0 || b.resting != 0 || b.asking != 0 || b.unasked != 0 || len(b.behind) != 0 || len(b.entering) != 0 {
		t.Errorf("left over: %d %d %d %d %d %d %d %d", b.active, b.threads, b.spare, b.resting, b.asking, b.unasked, len(b.behind), len(b.entering))
	}
}

// On a busy processor a program waits for its turn most of the time. That is not what it has used.
func TestWaitingForTheProcessorIsFree(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	b := testQuota(t)
	var over atomic.Bool
	var all sync.WaitGroup
	for range 3 { // what the honeypot does for others
		all.Go(func() {
			for !over.Load() {
				for at := time.Now(); time.Since(at) < 2*time.Millisecond; {
					continue
				}
				runtime.Gosched()
			}
		})
	}
	var real, used time.Duration
	for range 5 { // the machine may be busy with more than this
		b.enter()
		start, before := time.Now(), b.spentTime()
		for time.Since(start) < 400*time.Millisecond {
			b.rest()
		}
		real, used = time.Since(start), b.spentTime()-before
		b.leave()
		if used <= real/2 {
			break
		}
	}
	over.Store(true)
	all.Wait()
	if used > real/2 || used < real/100 {
		t.Errorf("%v on the clock in %v, of which others had three quarters", used, real)
	}
	if b.aside != 0 {
		t.Error("it still stands aside")
	}
}

// A thread that computes while another of its program stands aside is on the clock.
func TestThreadsAreNotFreeWhileOneStandsAside(t *testing.T) {
	b := testQuota(t)
	b.enter()
	b.change(1, 0, 1)
	on := b.stand()
	at := b.spentTime()
	time.Sleep(20 * time.Millisecond)
	both := b.spentTime() - at
	b.change(-1, 0, -1)
	at = b.spentTime()
	time.Sleep(20 * time.Millisecond)
	if alone := b.spentTime() - at; both < 20*time.Millisecond || alone > 0 {
		t.Errorf("%v while another computes, and %v when none does", both, alone)
	}
	on()
	b.leave()
}

// A line that has used a third of its time has the processor half of the time at most, though nobody else wants it, and
// what it may have in all is the same.
func TestALineIsSlowedBeforeItsEnd(t *testing.T) {
	b := testQuota(t)
	b.enter()
	defer b.leave()
	share := func() float64 {
		b.mu.Lock()
		b.advance()
		from := b.used
		b.mu.Unlock()
		start := time.Now()
		for time.Since(start) < 400*time.Millisecond {
			for at := time.Now(); time.Since(at) < time.Millisecond; {
			}
			b.rest()
		}
		return float64(b.spentTime()-from) / float64(time.Since(start))
	}
	b.tick()
	if n := share(); n < 0.9 {
		t.Errorf("a new line has the processor for %.2f of the time", n)
	}
	b.mu.Lock()
	b.used = maxWork/eased + time.Second
	b.mu.Unlock()
	b.tick()
	if n := share(); n > 0.7 || n < 0.2 {
		t.Errorf("one with a third behind it has it for %.2f of the time", n)
	}
	b.change(1, 0, 0) // a second program, which would else run while the first one rests
	var other float64
	done := make(chan struct{})
	go func() { other = share(); close(done) }()
	both := share()
	if <-done; max(both, other) > 1.4 {
		t.Errorf("two programs of one have two places for %.2f of the time", max(both, other)/2)
	}
	b.change(-1, 0, 0)
	wake := b.idle()
	b.eased.Store(0)
	b.rest() // what writes for a program that waits must not take a place, for nobody would give it back
	if b.lim.turn.Has() {
		t.Error("it has a place while it waits")
	}
	wake()
}
