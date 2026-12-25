// Package pace says how fast a visitor may be sent things. A fixed limit on how much one gets is easily measured, and
// ends the visit of whoever carries something big away. So there is none: the first megabytes go as fast as the network
// takes them, as from any good server, and after that the rate falls gently to that of a busy uplink, which all
// connections of a source share. Whoever goes on for hours nears the budget of a day, and then gets no more than that
// lets through for ever. Nothing is ever refused.
package pace

import (
	"math"
	"net/netip"
	"sync"
	"time"
)

// Options are how much may go out. What is zero gets a default.
type Options struct {
	Fast      int64 // bytes that a source gets at full speed
	Source    int64 // bytes a second for a source after that
	Total     int64 // bytes a second for all sources together
	SourceDay int64 // bytes a day for a source
	TotalDay  int64 // bytes a day for all
}

// Defaults suit a small rented server with a terabyte of transfer a month: thieves at work on every day of it stay below.
var Defaults = Options{Fast: 12 << 20, Source: 3_000_000, Total: 6_000_000, SourceDay: 20_000_000_000, TotalDay: 30_000_000_000}

const (
	forget    = 10 * time.Minute // in which half of what a source had at full speed is forgotten
	steep     = 16               // how many times Source the rate is when it begins to fall
	catchUp   = 50 * time.Millisecond
	active    = 3 * time.Second // since its last piece, a source counts as one that shares the total
	maxLanes  = 50_000
	secsInDay = 86400
)

// Pace is safe for concurrent use. It holds a few words for each source that was sent something of late, and nothing for
// a connection. A nil Pace holds nobody back.
type Pace struct {
	o     Options
	now   func() time.Time
	mu    sync.Mutex
	from  map[netip.Prefix]*lane
	all   lane
	swept time.Time
	busy  int       // sources that share the total
	count time.Time // when they were counted
	sent  uint64
}

// lane is a queue in which every piece has to wait until those before it have gone.
type lane struct {
	fresh float64   // bytes of late, of which half is forgotten each ten minutes
	day   float64   // bytes that count towards the day's budget, which wears off evenly over a day
	next  time.Time // when the last piece will have gone
	seen  time.Time
	slow  bool // past what goes at full speed
}

// New makes one.
func New(o Options) *Pace {
	set := func(v *int64, d int64) {
		if *v <= 0 {
			*v = d
		}
	}
	set(&o.Fast, Defaults.Fast)
	set(&o.Source, Defaults.Source)
	set(&o.Total, max(Defaults.Total, o.Source))
	set(&o.SourceDay, Defaults.SourceDay)
	set(&o.TotalDay, max(Defaults.TotalDay, o.SourceDay))
	return &Pace{o: o, now: time.Now, from: map[netip.Prefix]*lane{}}
}

// Sent is how many bytes have gone out since the start.
func (p *Pace) Sent() uint64 {
	if p == nil {
		return 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.sent
}

func (l *lane) age(now time.Time, day float64) {
	if d := now.Sub(l.seen); d > 0 && !l.seen.IsZero() {
		l.fresh *= math.Exp2(-float64(d) / float64(forget))
		l.day = max(0, l.day-d.Seconds()*day/secsInDay)
	}
	l.seen = now
}

// within is rate, or less once more than half of a day's budget is gone, down to what the budget lets through for ever.
func (l *lane) within(rate, day float64) float64 {
	least := min(day/secsInDay, rate)
	left := max(0, 1-l.day/day)
	return least + (rate-least)*min(1, 2*left)
}

// Flow is one connection.
type Flow struct {
	p    *Pace
	from netip.Prefix
	easy float64 // bytes that may go before those of other connections: see easyBurst
	seen time.Time
}

// What a connection says now and then, such as the answer to a command, should not have to wait behind the big files of
// the same source: so much may go at once, and so much more a second.
const (
	easyBurst = 48 << 10
	easyEach  = 12 << 10
	piece     = 16 << 10
)

// Flow makes one for a connection of from. A nil Flow holds nobody back.
func (p *Pace) Flow(from netip.Prefix) *Flow {
	if p == nil {
		return nil
	}
	return &Flow{p: p, from: from, easy: easyBurst, seen: p.now()}
}

// ready takes n bytes from what may go at once, if there is enough.
func (f *Flow) ready(n int) bool {
	f.p.mu.Lock()
	defer f.p.mu.Unlock()
	now := f.p.now()
	f.easy, f.seen = min(easyBurst, f.easy+now.Sub(f.seen).Seconds()*easyEach), now
	if f.easy < float64(n) {
		return false
	}
	f.easy -= float64(n)
	return true
}

// Write gives b to write in pieces, each when it is its turn.
func (f *Flow) Write(write func([]byte) (int, error), b []byte) (done int, err error) {
	if f == nil {
		return write(b)
	}
	for {
		p := b[done:min(done+piece, len(b))]
		if d := f.p.Take(f.from, len(p), f.ready(len(p))); d > 2*time.Millisecond { // Pace makes up for shorter ones
			time.Sleep(d)
		}
		n, err := write(p)
		if done += n; err != nil || done == len(b) {
			return done, err
		}
	}
}

// Take counts n bytes that are about to be sent to from, and says how long to wait before they are. With now set they
// are counted and go at once.
func (p *Pace) Take(from netip.Prefix, n int, now bool) time.Duration {
	if p == nil || n <= 0 {
		return 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	t := p.now()
	l := p.lane(from, t)
	p.all.age(t, float64(p.o.TotalDay))
	had := l.fresh
	size := float64(n)
	l.fresh += size
	l.day += size
	p.all.day += size
	p.sent += uint64(n) //nolint:gosec // not negative
	total := p.all.within(float64(p.o.Total), float64(p.o.TotalDay))
	fast := float64(p.o.Fast) * min(1, 2*max(0, 1-p.all.day/float64(p.o.TotalDay)))
	l.slow = had > fast
	if now || !l.slow {
		return 0
	}
	source := float64(p.o.Source)
	rate := min(source, max(total/float64(p.sharing(t)), 1024))
	rate += (steep - 1) * source * math.Exp2(-(had-fast)/float64(p.o.Fast)) * min(1, fast/float64(p.o.Fast)) // soon over, so the total may do without it
	rate = l.within(rate, float64(p.o.SourceDay))
	start := l.next
	if early := t.Add(-catchUp); start.Before(early) { // who was a little late may make up for it
		start = early
	}
	l.next = start.Add(time.Duration(size / rate * float64(time.Second)))
	return max(0, l.next.Sub(t))
}

// Seems is how many bytes would go in the next second to a source that has had so many: for what is only pretended to
// be sent, which counts towards nothing.
func (o Options) Seems(had int64) int64 {
	if had < o.Fast {
		return max(steep*o.Source, 1)
	}
	return int64(float64(o.Source) * (1 + (steep-1)*math.Exp2(-float64(had-o.Fast)/float64(o.Fast))))
}

// sharing is how many sources are being sent something big. The caller holds the lock.
func (p *Pace) sharing(now time.Time) int {
	if now.Sub(p.count) > time.Second/2 {
		p.count, p.busy = now, 0
		for _, l := range p.from {
			if l.slow && (now.Sub(l.seen) < active || l.next.After(now)) {
				p.busy++
			}
		}
	}
	return max(p.busy, 1)
}

// lane finds or makes that of a source. The caller holds the lock.
func (p *Pace) lane(from netip.Prefix, now time.Time) *lane {
	if every := time.Minute; now.Sub(p.swept) > every || len(p.from) >= maxLanes && now.Sub(p.swept) > time.Second {
		p.swept = now
		for k, l := range p.from {
			if l.age(now, float64(p.o.SourceDay)); l.day < 1 && l.fresh < 1 || len(p.from) >= maxLanes && !l.slow {
				delete(p.from, k)
			}
		}
	}
	l := p.from[from]
	if l == nil {
		if len(p.from) >= maxLanes { // they share one, for now
			from = netip.Prefix{}
			if l = p.from[from]; l != nil {
				return l
			}
		}
		l = &lane{}
		p.from[from] = l
	}
	l.age(now, float64(p.o.SourceDay))
	return l
}
