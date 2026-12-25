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
	Fast      int64  // bytes that a source gets at full speed
	Source    int64  // bytes a second for a source after that
	Total     int64  // bytes a second for all sources together
	SourceDay int64  // bytes a day for a source
	TotalDay  int64  // bytes a day for all
	Seed      uint64 // of how the rate goes up and down, which must not be the same on two machines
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
	manyFast  = 16 // so many sources may have all they get at full speed at once; it comes back at half of Total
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
	spare float64 // bytes that may still go at more than the slow rate, to everybody together
}

// lane is a queue in which every piece has to wait until those before it have gone.
type lane struct {
	fresh float64   // bytes of late, of which half is forgotten each ten minutes
	day   float64   // bytes that count towards the day's budget, which wears off evenly over a day
	next  time.Time // when the last piece will have gone
	seen  time.Time
	easy  float64 // bytes that its connections may still send by the way: see Flow
	slow  bool    // past what goes at full speed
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
	// Two machines of the same owner do not begin to slow down at the same byte.
	o.Fast = int64(float64(o.Fast) * (0.75 + float64(mix(o.Seed)>>12)/(1<<53)))
	return &Pace{o: o, now: time.Now, from: map[netip.Prefix]*lane{}, spare: manyFast * float64(o.Fast), all: lane{easy: easyAll}}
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

// age is what the time since the last piece does to it. each is how many bytes a second come back to easy, up to most.
func (l *lane) age(now time.Time, day, each, most float64) {
	if d := now.Sub(l.seen); d > 0 && !l.seen.IsZero() {
		l.easy = min(most, l.easy+d.Seconds()*each)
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

// wobble is what part of its rate a source gets at a time: an uplink that others use too is never even. It is between
// 0.6 and 1, and changes over seconds, minutes and half hours.
func wobble(seed uint64, now time.Time) float64 {
	v := 0.0
	for i, every := range [...]time.Duration{3 * time.Second, 47 * time.Second, 1900 * time.Second} {
		at := uint64(now.UnixNano()) + mix(seed+uint64(i))>>16 //nolint:gosec // after 1970
		n, part := at/uint64(every), float64(at%uint64(every))/float64(every)
		a, b := float64(mix(seed^n)>>12)/(1<<52), float64(mix(seed^(n+1))>>12)/(1<<52)
		v += (a + (b-a)*part*part*(3-2*part)) * [...]float64{0.12, 0.13, 0.15}[i]
	}
	return 1 - v
}

// mix turns neighbouring numbers into unrelated ones.
func mix(x uint64) uint64 {
	x += 0x9e3779b97f4a7c15
	x = (x ^ x>>30) * 0xbf58476d1ce4e5b9
	x = (x ^ x>>27) * 0x94d049bb133111eb
	return x ^ x>>31
}

// Flow is one connection.
type Flow struct {
	p    *Pace
	from netip.Prefix
	easy float64 // bytes that may go before those of other connections: see easyBurst
	seen time.Time
}

// What a connection says now and then, such as the answer to a command, should not have to wait behind the big files of
// the same source: so much may go at once, and so much more for each second in which it had nothing to say. Whoever opens
// hundreds of connections for that gets it only once, and all sources together have a bound as well.
const (
	easyBurst  = 48 << 10
	easyEach   = 12 << 10
	easySource = 512 << 10 // which comes back at easyShare of what a source gets
	easyAll    = 32 << 20  // and this at the same share of what all get
	easyShare  = 1.0 / 4
	piece      = 16 << 10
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
	p, size := f.p, float64(n)
	p.mu.Lock()
	defer p.mu.Unlock()
	if f.easy < size {
		return false
	}
	l := p.lane(f.from, p.now())
	if l.easy < size || p.all.easy < size {
		return false
	}
	f.easy, l.easy, p.all.easy = f.easy-size, l.easy-size, p.all.easy-size
	return true
}

// rested counts the time since the last write as one of silence.
func (f *Flow) rested() {
	f.p.mu.Lock()
	defer f.p.mu.Unlock()
	f.easy = min(easyBurst, f.easy+max(0, f.p.now().Sub(f.seen).Seconds())*easyEach)
}

func (f *Flow) wrote() {
	f.p.mu.Lock()
	defer f.p.mu.Unlock()
	f.seen = f.p.now()
}

// Write gives b to write in pieces, each when it is its turn.
func (f *Flow) Write(write func([]byte) (int, error), b []byte) (done int, err error) {
	if f == nil {
		return write(b)
	}
	f.rested()
	defer f.wrote()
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
	had := l.fresh
	size := float64(n)
	l.fresh += size
	l.day += size
	p.all.day += size
	p.sent += uint64(n) //nolint:gosec // not negative
	most := manyFast * float64(p.o.Fast)
	unused := func(l *lane, day int64) float64 { return min(1, 2*max(0, 1-l.day/float64(day))) }
	open := min(1, 2*p.spare/most) * unused(&p.all, p.o.TotalDay) * unused(l, p.o.SourceDay) // the less, the more has gone out
	fast := float64(p.o.Fast) * open
	l.slow = had > fast
	if now {
		return 0
	}
	if !l.slow {
		p.spare = max(0, p.spare-size)
		return 0
	}
	source := float64(p.o.Source)
	total := p.all.within(float64(p.o.Total), float64(p.o.TotalDay)) * (1 + p.spare/most) / 2 // half of it fills up spare
	base := l.within(min(source, max(total/float64(p.sharing(t)), 1024)), float64(p.o.SourceDay))
	more := (steep - 1) * source * math.Exp2(-(had-fast)/float64(p.o.Fast)) * open // soon over, so the total may do without it
	p.spare = max(0, p.spare-size*more/(base+more))
	rate := (base + more) * wobble(p.o.Seed^mix(salt(from)), t)
	start := l.next
	if early := t.Add(-catchUp); start.Before(early) { // who was a little late may make up for it
		start = early
	}
	l.next = start.Add(time.Duration(size / rate * float64(time.Second)))
	return max(0, l.next.Sub(t))
}

// Seems is how many bytes would go in the next second to a source that has had so many: for what is only pretended to
// be sent, which counts towards nothing.
func (o Options) Seems(had int64, seed uint64, now time.Time) int64 {
	rate := float64(steep * o.Source)
	if had >= o.Fast {
		rate = float64(o.Source) * (1 + (steep-1)*math.Exp2(-float64(had-o.Fast)/float64(o.Fast)))
	}
	return max(1, int64(rate*wobble(seed, now)))
}

// salt is a number for a source.
func salt(p netip.Prefix) (n uint64) {
	for _, b := range p.Addr().As16() {
		n = n<<8 ^ n>>56 ^ uint64(b)
	}
	return n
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
	if d := now.Sub(p.all.seen).Seconds(); d > 0 && !p.all.seen.IsZero() {
		total := p.all.within(float64(p.o.Total), float64(p.o.TotalDay))
		p.spare = min(manyFast*float64(p.o.Fast), p.spare+d*total/2)
	}
	perSec := func(rate, day int64) float64 { return min(float64(rate), float64(day)/secsInDay) * easyShare }
	p.all.age(now, float64(p.o.TotalDay), perSec(p.o.Total, p.o.TotalDay), easyAll)
	each := perSec(p.o.Source, p.o.SourceDay)
	age := func(l *lane) { l.age(now, float64(p.o.SourceDay), each, easySource) }
	if every := time.Minute; now.Sub(p.swept) > every || len(p.from) >= maxLanes && now.Sub(p.swept) > time.Second {
		p.swept = now
		for k, l := range p.from {
			if age(l); l.day < 1 && l.fresh < 1 || len(p.from) >= maxLanes && !l.slow {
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
		l = &lane{easy: easySource}
		p.from[from] = l
	}
	age(l)
	return l
}
