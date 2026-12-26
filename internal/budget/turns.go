package budget

import (
	"context"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/the-it-dept/honeypot/internal/source"
)

const (
	// slice is how long a program runs before it lets another have the processor, if one waits.
	slice = 20 * time.Millisecond
	// aside is how often it stands aside for whatever else is ready to run: the many short steps of a connection would
	// otherwise each wait for as long as the Go scheduler lets a busy loop go on, which is 10 ms.
	aside = time.Millisecond
	// absent is how long it may run without having asked. Then it is taken to wait for something else, and its place
	// goes to another: else a few programs that block could stop all the rest.
	absent = time.Second
	// patience is how long anybody waits at most, whatever has gone wrong.
	patience = 8 * time.Second
	// workHour is the running time a source has in an hour. Past it, it is Tired.
	workHour = 5 * time.Minute
	// maxShares is how many sources are known at once.
	maxShares = 8192
	// ahead is how much more than a guest somebody who has logged in may have used and still come first. A login that
	// begins on a busy machine has used that before it is through, and hundreds who ask a page for something have not.
	ahead = 500 * time.Millisecond
)

// Turns shares the processor out between sources. The Go scheduler would share it between goroutines, so a source with
// a hundred busy loops would get a hundred times what somebody who only logs in gets. Here a source has a few programs
// running at once however many it starts, and the source that has used least goes first.
type Turns struct {
	most, each int // programs at once, of all and of one source

	mu      sync.Mutex
	running int
	from    map[netip.Prefix]*share
	queued  map[*share]struct{}  // those with somebody in line
	at      map[*Runner]struct{} // those that have a place
	waiting atomic.Int32
	stalled atomic.Int64 // nanoseconds in which nobody could run, as memory was tight
	stall   atomic.Int64 // when that began, if it is so now
	timer   *time.Timer
	asleep  bool // the timer
}

type share struct {
	running int
	line    []*place
	used    time.Duration // running, of late: it halves every ten seconds
	seen    time.Time
	hour    int64
	work    time.Duration // in that hour
}

type place struct {
	r  *Runner
	ok chan struct{}
}

// Runner is a program, or several that take turns together, such as those of a pipeline.
type Runner struct {
	t     *Turns
	from  netip.Prefix
	guest bool // see Guest
	n     int  // places it has; the lock of t guards it
	lost  int
	since atomic.Int64 // when it last began, in Unix nanoseconds
	stood atomic.Int64 // when it last stood aside, the same
	stall atomic.Int64 // what had been stalled when it last began
}

// NewTurns lets most programs run at once, each of them of one source; 0 is a number that suits the processors.
func NewTurns(most, each int) *Turns {
	if most == 0 {
		most = 2 + 2*runtime.GOMAXPROCS(0)
	}
	if each == 0 {
		each = 2
	}
	t := &Turns{most: most, each: each, from: map[netip.Prefix]*share{}, queued: map[*share]struct{}{}, at: map[*Runner]struct{}{}, asleep: true}
	t.timer = time.AfterFunc(time.Hour, t.look)
	t.timer.Stop()
	return t
}

// Runner makes one for src. Those of a nil Turns never wait.
func (t *Turns) Runner(src netip.Addr) *Runner { return t.runner(source.Of(src)) }

// Guest says that r is of somebody who has not logged in. Say so before it first enters.
func (r *Runner) Guest() { r.guest = true }

// rank is what r's source has used, for the order of those who wait.
func (r *Runner) rank(s *share) time.Duration {
	if r.guest {
		return s.used + ahead
	}
	return s.used
}

// WithRest gives ctx what Rest does, Leave and then Enter if a Runner is Due, and what Away does.
func WithRest(ctx context.Context, rest func(), away func() (back func())) context.Context {
	return with(ctx, stand{of(ctx).h, rest, away})
}

// Rest is what a program that computes calls every so often, in place of ctx.Err: it lets others have the processor
// when its time is up and they are waiting, and keeps it waiting while memory is tight.
func Rest(ctx context.Context) error {
	s := of(ctx)
	return s.h.rest(ctx, s.rest)
}

// RestBy is Rest for whoever has a turn that ctx does not know of, such as a shell between two commands.
func RestBy(ctx context.Context, rest func()) error { return From(ctx).rest(ctx, rest) }

func (h *Hold) rest(ctx context.Context, rest func()) error {
	if h != nil && h.a != nil {
		h.look(ctx, rest)
	} else if rest != nil {
		rest()
	}
	return ctx.Err()
}

// Due reports whether r has had its time while others wait who come before it. A program calls it often. One that is away has no place to
// give up: what writes to its streams meanwhile must not get one for it, which nobody would give back.
func (r *Runner) Due() bool {
	if r.t == nil {
		return false
	}
	r.Stand(nil)
	now := time.Now().UnixNano()
	return r.t.waiting.Load() > 0 && now-r.since.Load()-(r.t.lost(now)-r.stall.Load()) > int64(slice) && r.yields()
}

// Stand has r stand aside for a moment if it has not done so of late. Due does that too, but here off is called before the
// others run and what it returns after them: on a busy processor that is most of the time, and none of it is the program's.
func (r *Runner) Stand(off func() (on func())) {
	if r.t == nil || time.Now().UnixNano()-r.stood.Load() <= int64(aside/2) { // half, as Rest asks only that often
		return
	}
	if off != nil {
		defer off()()
	}
	runtime.Gosched()
	r.stood.Store(time.Now().UnixNano())
}

// yields reports whether somebody who waits comes before r, as next has it. A login on a busy machine is past its slice
// after each of its first steps, and would else stand behind everybody each time. Less than a slice is no difference:
// when two hundred sources have had one each, a login that has had one too would wait for all that are a moment short of it.
func (r *Runner) yields() bool {
	t := r.t
	t.mu.Lock()
	defer t.mu.Unlock()
	if r.n == 0 {
		return r.lost > 0 // it goes on without a place, and may have one again
	}
	s := t.share(r.from)
	r.spend(s)
	if len(s.line) > 0 {
		return true
	}
	now, others := time.Now(), s.running-1
	for q := range t.queued {
		if q.fade(now); q.running < others || q.running == others && q.line[0].r.rank(q)+slice < r.rank(s) {
			return true
		}
	}
	return false
}

// Enter waits for a place, or the end of ctx. Leave gives it up. Whoever waits for anything else must not keep one.
func (r *Runner) Enter(ctx context.Context) {
	t := r.t
	if t == nil {
		return
	}
	t.mu.Lock()
	s := t.share(r.from)
	if t.running < t.most && s.running < t.each {
		t.give(r, s)
		t.mu.Unlock()
		return
	}
	p := &place{r, make(chan struct{})}
	s.line = append(s.line, p)
	t.queued[s] = struct{}{}
	t.waiting.Add(1)
	if t.asleep {
		t.asleep = false
		t.timer.Reset(absent / 4)
	}
	t.mu.Unlock()
	end := time.NewTimer(patience)
	defer end.Stop()
	select {
	case <-p.ok:
		return
	case <-ctx.Done():
	case <-end.C:
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for i, q := range s.line {
		if q == p { // it goes on without a place
			s.line = append(s.line[:i], s.line[i+1:]...)
			t.served(s)
			t.waiting.Add(-1)
			r.lost++
			if r.n == 0 { // for a slice, or it would be due at its next step and wait as long again
				now := time.Now().UnixNano()
				r.stall.Store(t.lost(now))
				r.since.Store(now)
			}
			return
		}
	}
}

// Has reports whether an Enter of r has not ended.
func (r *Runner) Has() bool {
	if r.t == nil {
		return false
	}
	r.t.mu.Lock()
	defer r.t.mu.Unlock()
	return r.n+r.lost > 0
}

// Leave is the end of an Enter.
func (r *Runner) Leave() {
	t := r.t
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if r.lost > 0 { // some other took its place
		r.lost--
		return
	}
	if r.n == 0 {
		return
	}
	s := t.share(r.from)
	r.spend(s)
	r.n--
	t.running--
	s.running--
	if r.n == 0 {
		delete(t.at, r)
	}
	t.next()
}

// Aside is for somebody of src who is about to be kept waiting and cannot say for which program: one of those that have a
// place loses it, as the absent do. It goes on without one after the wait, until it next stands in line.
func (t *Turns) Aside(src netip.Addr) {
	if t == nil {
		return
	}
	t.aside(source.Of(src))
}

func (t *Turns) aside(from netip.Prefix) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for r := range t.at {
		if r.from != from {
			continue
		}
		s := t.share(from)
		r.spend(s)
		t.running--
		s.running--
		r.lost++
		if r.n--; r.n == 0 {
			delete(t.at, r)
		}
		t.next()
		return
	}
}

// hold and resume are the ends of a time in which nobody gets far. It is not counted: a login that had just begun would
// come after two hundred sources that have used as much.
func (t *Turns) hold() { t.stall.Store(time.Now().UnixNano()) }

func (t *Turns) resume() {
	if at := t.stall.Swap(0); at > 0 {
		t.stalled.Add(time.Now().UnixNano() - at)
	}
}

// lost is all such time until now.
func (t *Turns) lost(now int64) int64 {
	n := t.stalled.Load()
	if at := t.stall.Load(); at > 0 {
		n += max(now-at, 0)
	}
	return n
}

// spend counts the time since r began against its source.
func (r *Runner) spend(s *share) {
	now := time.Now().UnixNano()
	lost := r.t.lost(now)
	d := time.Duration(max(now-r.since.Swap(now)-(lost-r.stall.Swap(lost)), 0))
	s.used += d
	s.work += d
}

func (t *Turns) give(r *Runner, s *share) {
	if r.n > 0 {
		r.spend(s)
	}
	r.n++
	t.running++
	s.running++
	now := time.Now().UnixNano()
	r.stall.Store(t.lost(now))
	r.since.Store(now)
	t.at[r] = struct{}{}
}

// next lets those in who may now run. The caller holds the lock.
func (t *Turns) next() {
	for now := time.Now(); t.running < t.most && len(t.queued) > 0; {
		var best *share
		for s := range t.queued {
			s.fade(now)
			if s.running < t.each && (best == nil || s.running < best.running || s.running == best.running && s.line[0].r.rank(s) < best.line[0].r.rank(best)) {
				best = s
			}
		}
		if best == nil {
			return
		}
		p := best.line[0]
		best.line = best.line[1:]
		t.served(best)
		t.waiting.Add(-1)
		t.give(p.r, best)
		close(p.ok)
	}
}

func (t *Turns) served(s *share) {
	if len(s.line) == 0 {
		delete(t.queued, s)
	}
}

// look takes the places of those that are absent.
func (t *Turns) look() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.waiting.Load() == 0 {
		t.asleep = true
		return
	}
	t.timer.Reset(absent / 4)
	for r := range t.at {
		if time.Now().UnixNano()-r.since.Load() < int64(absent) {
			continue
		}
		s := t.share(r.from)
		r.spend(s)
		t.running -= r.n
		s.running -= r.n
		r.lost += r.n
		r.n = 0
		delete(t.at, r)
	}
	t.next()
}

func (s *share) fade(now time.Time) {
	if n := now.Sub(s.seen) / (10 * time.Second); n > 0 {
		s.used >>= min(n, 60)
		s.seen = now
	}
	if h := now.Unix() / 3600; h != s.hour {
		s.hour, s.work = h, 0
	}
}

// share finds or makes a source's share. The caller holds the lock.
func (t *Turns) share(k netip.Prefix) *share {
	now := time.Now()
	s := t.from[k]
	if s == nil {
		for _, least := range []time.Duration{time.Second, 2 * workHour} { // forget those that have used least first
			if len(t.from) < maxShares {
				break
			}
			for k, o := range t.from {
				if o.running == 0 && len(o.line) == 0 && o.work < least {
					delete(t.from, k)
				}
			}
		}
		s = &share{seen: now, hour: now.Unix() / 3600}
		t.from[k] = s
	}
	s.fade(now)
	return s
}

// Tired reports whether r's source has used up its running time for this hour.
func (r *Runner) Tired() bool {
	if r.t == nil {
		return false
	}
	r.t.mu.Lock()
	defer r.t.mu.Unlock()
	return r.t.share(r.from).work > workHour
}
