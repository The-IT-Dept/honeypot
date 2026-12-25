package budget

import (
	"cmp"
	"context"
	"net/netip"
	"runtime"
	"runtime/metrics"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// What an interpreter forgets to charge is not in the account, and one that forgets can take a gigabyte in half a second.
// The ledger is for that. It knows no reasons, only what the runtime says: how many bytes the process has allocated, and
// how many the last collection found alive. Whoever runs for a visitor is on while it runs and off while it waits, so that
// the bytes allocated between two such moments are somebody's; and each collection says how much of them has stayed.
//
// It is an estimate. With one processor it is nearly exact. With more, what two programs allocate at the same moment may
// go to the wrong one of them, but not again and again.

const (
	// samplePause is how often Watch looks while something runs. A look costs less than a microsecond, a waking some five.
	samplePause = 4 * time.Millisecond
	// quietAfter is how long Watch goes on looking when nothing runs any more.
	quietAfter = 100 * time.Millisecond
	// enough is how many bytes tell something of whoever allocated them.
	enough = 64 << 20
	// closeEnough is how old a sample may be to stand for now: nobody gets far in that time.
	closeEnough = 20 * time.Microsecond
	// endIn is how long a program that was told to stop has for it before the next one is looked at.
	endIn = 500 * time.Millisecond
	// rounds is how often in a row somebody is stopped before the others may go on whatever has come of it.
	rounds = 8
	// small is what a program may have taken and not be kept waiting while memory is tight: a login has less.
	small = 2 << 20
	// crowd is how many programs can fill the memory though each has little.
	crowd = 32
	// few is among how many of those that run at the same moment what they allocate is divided.
	few = 16
	// large is a charge that has to wait then.
	large = 4 << 20
	// shutFor is how long one Rest or one Charge waits then at most.
	shutFor = time.Second
	// shortFor is how long the source of a program that was stopped for its growth has less room, and lessRoom by how much.
	shortFor = 10 * time.Minute
	lessRoom = 4
	maxShort = 4096 // sources
	// guestRoom is how much less room there is for the programs of somebody who has not logged in.
	guestRoom = 2
)

// tally is what one party has allocated since the last collection, what it is thought to keep of what it had allocated
// before that, and which part of what it allocates stays, by experience.
type tally struct {
	fresh, kept int64
	stays       float64
	doubt       int64 // allocated since something was found missing of past.kept
	lately      int64 // what was last added to kept
}

func (t *tally) size() int64 { return t.kept + int64(float64(t.fresh)*t.stays) }

const (
	leastStays = 0.02
	// someStays is what stays of what a program allocates that may have filled the place of another's memory. Less can be
	// an error of the estimate, for one who makes gigabytes of garbage.
	someStays = 0.15
	// flutter is by how much the live memory goes up and down from one collection to the next without a reason.
	flutter = 16 << 20
)

// collected divides what the live memory grew by from one collection to the next among those that allocated meanwhile.
// One who has only made garbage so far gets little of it, and one who comes new the full share: stays is moved to where
// it would have foretold the growth, by the method of least squares.
func collected(l []*tally, grew int64) {
	told, norm, held := 0.0, 0.0, 0.0
	for _, t := range l {
		f := float64(t.fresh)
		told += f * t.stays
		norm += f * f
		held += float64(t.kept)
	}
	g := float64(grew)
	if norm > 0 {
		sum := 0.0
		for _, t := range l {
			f := float64(t.fresh)
			t.stays = min(max(t.stays+0.7*(g-told)*f/norm, leastStays), 1)
			sum += f * t.stays
		}
		for _, t := range l {
			if g > 0 {
				t.lately = int64(min(g*t.stays/sum, 1) * float64(t.fresh))
				t.kept += t.lately
			}
			t.doubt += t.fresh
			t.fresh = 0
		}
	}
	if g < 0 && -g < flutter { // so it was never kept: or the one who runs would be thought to grow at each time up
		sum := 0.0
		for _, t := range l {
			sum += float64(t.lately)
		}
		if part := min(-g/max(sum, 1), 1); sum > 0 {
			for _, t := range l {
				n := min(int64(float64(t.lately)*part), t.kept)
				t.kept, t.lately, held = t.kept-n, t.lately-n, held-float64(n)
			}
			g = min(g+sum, 0)
		}
	}
	if g < 0 && held > 0 { // they have let go of something
		left := max(held+g, 0) / held
		for _, t := range l {
			t.kept = int64(float64(t.kept) * left)
		}
	}
}

// ledger keeps the tallies of an Account.
type ledger struct {
	mu      sync.Mutex
	s       []metrics.Sample
	at      time.Time
	total   int64 // bytes allocated so far
	cycles  uint64
	live    int64 // objects that the last collection found alive
	before  int64 // and that which was divided last
	fresh   int64 // bytes allocated since then
	objects int64 // and all that there are, dead ones too
	other   int64 // memory that is not heap
	past    tally // those that are over, until their memory has come back
	waits   int   // for how many collections it has not

	parties map[*Hold]struct{} // those that have allocated something
	on      map[*Hold]struct{} // the programs that run
	busy    map[*Hold]struct{} // and the connections
	nobody  tally              // the honeypot itself
	who     []*Hold            // for give
	turns   *Turns

	watched           bool  // there is a Watch
	borne             int64 // see bear
	limit, most, brim int64 // of the process; how much may be alive; the size at which memory is very tight

	times  int64         // that memory was tight
	shut   chan struct{} // closed when memory is no longer tight; nil while it is not
	tight  atomic.Bool
	asleep atomic.Bool // Watch
	stir   chan struct{}
	short  map[netip.Prefix]time.Time // sources with less room, until when
}

func newLedger(limit int64, turns *Turns) *ledger {
	l := &ledger{turns: turns, limit: limit, most: limit / 4 * 3, brim: limit / 16 * 15, parties: map[*Hold]struct{}{}, on: map[*Hold]struct{}{}, busy: map[*Hold]struct{}{}, stir: make(chan struct{}, 1), short: map[netip.Prefix]time.Time{}}
	for _, n := range []string{"/gc/heap/allocs:bytes", "/gc/cycles/total:gc-cycles", "/gc/heap/live:bytes", "/memory/classes/heap/objects:bytes",
		"/memory/classes/total:bytes", "/memory/classes/heap/released:bytes", "/memory/classes/heap/free:bytes", "/memory/classes/heap/unused:bytes"} {
		l.s = append(l.s, metrics.Sample{Name: n})
	}
	l.read(nil)
	l.before, l.fresh, l.nobody = l.live, 0, tally{kept: l.live, stays: 0.1}
	return l
}

// settle gives what was allocated since the last time to h, which has run since then, or if h is nil to whoever runs and
// has not been heard of: programs, or else connections, or else nobody. The caller holds the lock.
func (l *ledger) settle(h *Hold) {
	if time.Since(l.at) >= closeEnough {
		l.read(h)
	}
}

func (l *ledger) read(h *Hold) {
	metrics.Read(l.s)
	v := func(i int) int64 { return int64(l.s[i].Value.Uint64()) } //nolint:gosec // far below the limit of an int64
	n := v(0) - l.total
	l.total, l.at = v(0), time.Now()
	l.objects = v(3)
	l.other = v(4) - v(5) - v(3) - v(6) - v(7)
	if n > 0 {
		l.give(h, n)
	}
	if c := l.s[1].Value.Uint64(); c != l.cycles {
		l.cycles, l.live = c, v(2)
		l.divide()
	}
}

// runs is where h is while it runs.
func (l *ledger) runs(h *Hold) map[*Hold]struct{} {
	if h.program {
		return l.on
	}
	return l.busy
}

// give is for settle. With one processor nobody else can have run while h did. With more, others may have, and what each
// is known to have taken says who it was: somebody who only logs in while another fills the memory has to do with little
// of that.
func (l *ledger) give(h *Hold, n int64) {
	l.fresh += n
	if h != nil && runtime.GOMAXPROCS(0) == 1 {
		h.fresh += n
		l.parties[h] = struct{}{}
		return
	}
	all := l.on // before connections, which may be on and yet wait for something
	if len(all) == 0 {
		all = l.busy
	}
	who, sum := l.who[:0], 0.0
	if h != nil {
		who, sum = append(who, h), h.weight()
	}
	for x := range all { // in no order, so if there are many everybody has his part in the end
		if len(who) == few {
			break
		}
		if x != h {
			who = append(who, x)
			sum += x.weight()
		}
	}
	if l.who = who; len(who) == 0 {
		l.nobody.fresh += n
		return
	}
	for _, x := range who {
		x.shared = int64(float64(n) * x.weight() / sum)
	}
	for _, x := range who {
		x.fresh += x.shared
		l.parties[x] = struct{}{}
	}
}

func (h *Hold) weight() float64 { return float64(h.size() + 1<<20) }

// divide is for the end of a collection. What was made while it went on counts as alive, dead or not, so that when little
// has been allocated since the last time it waits for the next one.
func (l *ledger) divide() {
	if l.fresh < enough && l.shut == nil {
		return
	}
	grew := l.live - l.before
	if grew < 0 { // what those kept that have ended makes room, which the others did not
		back := min(l.past.kept, -grew)
		grew, l.past.kept = grew+back, l.past.kept-back
	}
	l.before, l.fresh = l.live, 0
	all := []*tally{&l.nobody}
	for h := range l.parties {
		all = append(all, &h.tally)
	}
	collected(append(all, &l.past), grew)
	l.missing(all)
	for h := range l.parties {
		if _, on := l.runs(h)[h]; !on && h.kept < 4<<10 {
			delete(l.parties, h)
		}
	}
}

// missing is for memory of those that have ended which is still there. Either something holds on to it, or it did come
// back and others have taken as much meanwhile, so that nothing was seen of either. Who did shows at the next collections,
// by how much of what he allocates stays. It must not be whoever happens to be there: a login was stopped once in place
// of a program that was over already.
func (l *ledger) missing(all []*tally) {
	if l.past.kept < 4<<20 {
		l.nobody.kept += l.past.kept
		l.past, l.waits = tally{}, 0
		for _, t := range all {
			t.doubt = 0
		}
		return
	}
	if l.waits++; l.waits <= 2 {
		return
	}
	sum := 0.0
	took := func(t *tally) float64 { return float64(t.doubt) * max(t.stays-someStays, 0) }
	for _, t := range all {
		sum += took(t)
	}
	part := min(float64(l.past.kept)/max(sum, 1), 1)
	for _, t := range all {
		n := int64(took(t) * part)
		t.kept, t.doubt = t.kept+n, 0
		l.past.kept -= n
	}
	l.nobody.kept += max(l.past.kept, 0)
	l.past, l.waits = tally{}, 0
}

// On says that something runs for h from now on, until Off. A connection is on from the arrival of a request until it
// waits for the next. A command is on by itself.
func (h *Hold) On() {
	if h == nil || h.a == nil {
		return
	}
	l, t := h.a.grown, h.top
	l.mu.Lock()
	if _, on := l.runs(t)[t]; !on && !t.over {
		l.settle(nil)
		l.runs(t)[t] = struct{}{}
	}
	l.mu.Unlock()
	if l.asleep.Load() {
		l.wake()
	}
}

// Off is the end of an On. It reports whether there was one.
func (h *Hold) Off() bool {
	if h == nil || h.a == nil {
		return false
	}
	l, t := h.a.grown, h.top
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, on := l.runs(t)[t]; !on {
		return false
	}
	l.settle(t)
	delete(l.runs(t), t)
	if l.near() {
		l.wake()
	}
	return true
}

// Still takes whoever ctx is of for waiting until back is called.
func Still(ctx context.Context) (back func()) {
	h := From(ctx)
	if !h.Off() {
		return func() {}
	}
	return h.On
}

// end forgets h.
func (l *ledger) end(h *Hold) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if h.over = true; h.top != h {
		return
	}
	if _, on := l.runs(h)[h]; on {
		l.settle(h)
		delete(l.runs(h), h)
	}
	clear(l.who)
	if all := l.past.fresh + h.fresh; all > 0 {
		l.past.stays = (float64(l.past.fresh)*l.past.stays + float64(h.fresh)*h.stays) / float64(all)
	}
	l.past.fresh += h.fresh
	l.past.kept += h.kept
	h.tally = tally{}
	delete(l.parties, h)
}

// wait keeps h waiting while memory is tight, if it has taken more than a little. When it gets very tight everybody waits:
// thirty programs that have taken nothing yet can each begin with 64 MB. One that only begins waits a moment in any case,
// or a thousand small ones would come in meanwhile. All that waited are let go at once, but get their places one after
// another, and by then it may be tight again.
func (l *ledger) wait(ctx context.Context, h *Hold, begins bool) {
	if !l.tight.Load() {
		return
	}
	t := time.NewTimer(shutFor)
	defer t.Stop()
	least := time.Now().Add(shutFor / 4) // for one who has only little
	for over := false; !over && ctx.Err() == nil; {
		l.mu.Lock()
		l.settle(nil)
		if l.near() {
			l.wake()
		}
		done, number, little := l.shut, l.times, h.top.size() < small
		free := little && !begins && l.objects+l.other < l.brim
		l.mu.Unlock()
		if done == nil || free {
			return
		}
		var enough <-chan time.Time
		if little {
			if number == h.sat.Load() || time.Now().After(least) {
				return
			}
			enough = time.After(time.Until(least))
		}
		back := Away(ctx)
		select {
		case <-done:
		case <-enough:
			h.sat.Store(number)
		case <-ctx.Done():
		case <-t.C:
			over = true
		}
		back()
	}
}

// close and open are the beginning and the end of a time when memory is tight. The caller of close holds the lock.
func (l *ledger) close() {
	if l.shut == nil {
		l.shut = make(chan struct{})
		l.times++
		l.tight.Store(true)
		l.turns.hold()
		shut.Add(1)
	}
}

// near reports whether it is time to find out how much is alive, and if so makes everybody wait for that. A program that
// computes looks more often than Watch gets to run, so it calls this too. The caller holds the lock.
func (l *ledger) near() bool {
	now := l.objects + l.other
	if !l.watched || now < max(min(max(l.most, l.live+l.other+l.limit/8), l.brim), l.borne) {
		return false
	}
	l.close()
	return true
}

// shut is how many accounts have no memory to spare at the moment.
var shut atomic.Int32

// Tight reports whether memory is tight, so that every program has to Rest now. One that computes counts its steps, and
// looks after a thousand of them; if each step makes megabytes for which nobody has asked, that is too late. This costs
// next to nothing: ask it at each step.
func Tight() bool { return shut.Load() > 0 }

func (l *ledger) wake() {
	select {
	case l.stir <- struct{}{}:
	default:
	}
}

func (l *ledger) open() {
	l.tight.Store(false)
	l.turns.resume()
	shut.Add(-1)
	l.mu.Lock()
	close(l.shut)
	l.shut = nil
	l.mu.Unlock()
}

// punish gives the source of a stopped program less room for a while. The caller holds the lock.
func (l *ledger) punish(from netip.Prefix) {
	now := time.Now()
	for k, until := range l.short {
		if len(l.short) < maxShort {
			break
		}
		if until.Before(now.Add(shortFor / 2)) {
			delete(l.short, k)
		}
	}
	if len(l.short) < maxShort {
		l.short[from] = now.Add(shortFor)
	}
}

// room is what h's source may hold in all for h to get more.
func (a *Account) room(h *Hold) int64 {
	n, l := a.o.PerSource, a.grown
	l.mu.Lock()
	defer l.mu.Unlock()
	if h.guest {
		n /= guestRoom
	}
	if until, ok := l.short[h.from]; ok {
		if time.Now().Before(until) {
			return n / lessRoom
		}
		delete(l.short, h.from)
	}
	return n
}

// Stopped is a program, or a connection, that was ended because memory was short.
type Stopped struct {
	From netip.Prefix // whose it was; not valid when there was nobody to stop
	What string       // its command line, as the visitor wrote it
	Held int64        // what it had charged
	Grew int64        // what it is thought to have taken
	All  int64        // what the process had in use
}

// Watch looks at the memory of the process until ctx ends: every few milliseconds while something runs for a visitor, and
// not at all while nothing does. When the process nears its limit, all programs that have taken more than a little wait
// until a collection has shown what is alive. If that is too much, those that it grew by are stopped, the largest first,
// and the others go on when their memory has come back. The account cannot know of everything, so this is what is left when
// it was wrong. told, if given, hears of each. Without a Watch nobody is ever stopped for more than what he charged.
func (a *Account) Watch(ctx context.Context, told func(Stopped)) {
	if told == nil {
		told = func(Stopped) {}
	}
	l := a.grown
	t := time.NewTicker(samplePause)
	defer t.Stop()
	l.watch(true)
	defer l.watch(false)
	complained := time.Time{}
	for last := time.Now(); ; {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-l.stir:
		}
		l.mu.Lock()
		l.settle(nil)
		busy, tight := len(l.on)+len(l.busy) > 0, l.near() || l.shut != nil
		l.mu.Unlock()
		if tight {
			start := time.Now()
			ends, blameless := a.relieve(ctx)
			for _, s := range ends { // now that the others go on, for it may write to a disk
				told(s)
			}
			if blameless > 0 && time.Since(complained) > time.Minute {
				complained = time.Now()
				told(Stopped{All: blameless})
			}
			if blameless > 0 { // to look again at once would only take the processor from everybody
				l.bear(blameless + l.limit/16)
				for end := time.Now().Add(max(4*time.Since(start), quietAfter)); time.Now().Before(end) && !l.tight.Load(); {
					select {
					case <-time.After(samplePause):
						l.mu.Lock()
						l.settle(nil)
						l.near()
						l.mu.Unlock()
					case <-l.stir:
					case <-ctx.Done():
						return
					}
				}
				l.bear(0)
			}
			t.Reset(samplePause)
			last = time.Now()
			continue
		}
		if busy {
			last = time.Now()
		}
		if time.Since(last) < quietAfter {
			continue
		}
		t.Stop()
		l.asleep.Store(true)
		select {
		case <-l.stir:
		case <-ctx.Done():
		case <-time.After(time.Second): // for what grows by itself
		}
		l.asleep.Store(false)
		t.Reset(samplePause)
		last = time.Now()
	}
}

func (l *ledger) watch(on bool) { l.mu.Lock(); l.watched = on; l.mu.Unlock() }

// bear has near let the process have n bytes for now, when there was nobody to stop.
func (l *ledger) bear(n int64) { l.mu.Lock(); l.borne = n; l.mu.Unlock() }

// relieve stops whoever is to blame until no more is alive than may be. blameless is how much is, if it is too much and
// there is nobody left to stop.
func (a *Account) relieve(ctx context.Context) (stopped []Stopped, blameless int64) {
	l := a.grown
	defer l.open()
	for range rounds {
		runtime.GC()
		l.mu.Lock()
		l.read(nil)
		live := l.live + l.other
		var ends []*Hold
		if live >= l.most {
			ends = l.blame(live - l.limit/8*5)
		}
		for _, h := range ends {
			h.blamed = true
			l.punish(h.from)
		}
		l.mu.Unlock()
		if live < l.most || ctx.Err() != nil {
			return stopped, 0
		}
		if len(ends) == 0 {
			return stopped, live
		}
		a.mu.Lock()
		for _, h := range ends {
			h.told = true
			h.stop(ErrGrown)
			delete(a.open, h)
			s := Stopped{From: h.from, Held: h.n, Grew: h.grew, All: live}
			if f := h.what.Load(); f != nil {
				s.What = (*f)()
			}
			stopped = append(stopped, s)
		}
		a.mu.Unlock()
		for end := time.Now().Add(endIn); time.Now().Before(end) && !l.ended(ends); {
			time.Sleep(time.Millisecond)
		}
	}
	return stopped, 0
}

func (l *ledger) ended(ends []*Hold) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return !slices.ContainsFunc(ends, func(h *Hold) bool { return !h.over })
}

// blame picks those that have grown most until what they have is n bytes, leaving alone those that would make no
// difference. When there are only such, it is a crowd of programs that each have little, and half of them go. The caller
// holds the lock.
func (l *ledger) blame(n int64) (ends []*Hold) {
	var all []*Hold
	for h := range l.parties {
		if h.grew = h.size(); h.blamed { // it does not listen: to stop others would not help
			n -= h.grew
			continue
		}
		all = append(all, h)
	}
	weight := func(h *Hold) int64 { // who has not logged in goes first, and who has done it before
		n := h.grew
		if h.guest {
			n *= guestRoom
		}
		if _, again := l.short[h.from]; again {
			n *= lessRoom
		}
		return n
	}
	slices.SortFunc(all, func(x, y *Hold) int { return cmp.Compare(weight(y), weight(x)) })
	least, rest, too := max(n/16, 4<<20), n/8, n-n/4
	for _, least := range []int64{least, small} { // the second for connections, forty of which can fill it with a file each
		n := n
		ends = nil
		for _, h := range all {
			if n <= rest || h.grew < least { // it is an estimate: if it was not enough, the next collection says so
				break
			}
			ends = append(ends, h)
			n -= h.grew
		}
		if n <= too {
			return ends
		}
		ends = nil // even all of them are not what fills it
	}
	if n > 0 {
		all = slices.DeleteFunc(all, func(h *Hold) bool { return !h.program || h.grew < 32<<10 })
		if len(all) >= crowd {
			return all[:len(all)/2]
		}
	}
	return ends
}

// Named says what h is, for the operator: f is called if it is stopped.
func (h *Hold) Named(f func() string) {
	if h != nil {
		h.what.Store(&f)
	}
}

// Guest says that h is of somebody who has not logged in. He has less room, and goes first when memory is short.
func (h *Hold) Guest() {
	if h == nil {
		return
	}
	if h.a != nil { // it is on already, and Watch may be looking at it
		h.a.grown.mu.Lock()
		defer h.a.grown.mu.Unlock()
	}
	h.guest = true
}

// look is the part of Rest that has to do with memory, about once a millisecond.
func (h *Hold) look(ctx context.Context, rest func()) {
	now := time.Now().UnixNano()
	if now-h.looked.Load() < int64(aside) && !h.a.grown.tight.Load() {
		return // without rest: it may let others run, and what they take would be thought to be of h, which is still on
	}
	h.looked.Store(now) // not later, or rest would let somebody else run while h is still on
	h.Off()
	if rest != nil {
		rest()
	}
	h.a.grown.wait(ctx, h, false)
	h.On()
}

// settled is wait for a Charge of n bytes, and reports whether they may be had.
func (l *ledger) settled(h *Hold, n int64) bool {
	l.mu.Lock()
	done, little := l.shut, h.top.size() < small
	l.mu.Unlock()
	if done == nil || little && n < large {
		return true
	}
	defer h.aside()()
	t := time.NewTimer(shutFor)
	defer t.Stop()
	select {
	case <-done:
		return true
	case <-t.C:
		return n < large
	}
}

// aside is for h to wait for memory: a few that wait with their turns would keep everybody else from running. back is the
// end of it.
func (h *Hold) aside() (back func()) {
	on, in := h.Off(), func() {}
	if h.away != nil {
		in = h.away()
	} else {
		h.a.turns.aside(h.from)
	}
	return func() {
		in()
		if on {
			h.On()
		}
	}
}
