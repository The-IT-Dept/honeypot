package budget

import (
	"context"
	"runtime/debug"
	"runtime/metrics"
	"sync/atomic"
	"time"
)

// The kernel does not stop a process that comes near the limit of its cgroup: it takes pages away as fast as they come
// back, and everything takes minutes. The runtime does much the same near its own limit, where it does little but collect.
// Neither is visible in what visitors have charged, for it may be the honeypot itself that has grown. So Press looks at
// both, and has everybody give up what can be made or read again well before that.

const (
	pressPause = 3 * time.Second // between two looks, which cost some microseconds each
	// hardPause is between two times that everything is given up, and pagesPause between two times that the runtime gives
	// its free pages back, for which it collects first.
	hardPause  = 15 * time.Second
	pagesPause = time.Minute
	logPause   = 10 * time.Minute
	// mostGC is which part of the processor collections may take before that counts as being near the limit.
	mostGC = 0.25
	// maxStale is for how many looks that holds. On a slow core one collection takes longer than the pause between two.
	maxStale = 5
)

// Press is how the process gives way when memory is short.
type Press struct {
	// Kernel says how much the cgroup has in use and how much it may, before the kernel slows it down. It may be nil, and
	// return zeros where that cannot be known.
	Kernel func() (used, most int64)
	// Idle puts away what nobody has used for long, until about need bytes are free. It is called early.
	Idle func(need int64) (freed int64)
	// Hard gives up all that can be made or read again.
	Hard func(need int64) (freed int64)
	// Told hears once that memory is short, and that it is not any more.
	Told func(Pressed)

	near   int // looks in a row, and none is not near
	busy   int // looks in a row at which collections took too much
	hard   time.Time
	pages  time.Time
	told   time.Time
	freed  int64
	silent bool
	before [2]float64
	s      []metrics.Sample
	raised int64
	gc     float64 // when a collection was last over
	since  int     // looks since then
}

// Pressed is what Press has found and done.
type Pressed struct {
	Over        bool    // it is not short any more
	Alive       int64   // what the last collection found alive, and what is not heap
	Limit       int64   // of the process
	Used, Most  int64   // of the cgroup, or zeros
	Collections float64 // which part of the processor they take
	Freed       int64
}

// sight is what one look has seen.
type sight struct {
	live, used, most int64
	idle             int64 // pages that the runtime keeps though nothing is in them
	gc               float64
}

// near is set while Press finds that memory is short. Large charges are refused then, as when it is tight.
var near atomic.Bool

// Run looks until ctx ends.
func (p *Press) Run(ctx context.Context) {
	t := time.NewTicker(pressPause)
	defer t.Stop()
	defer near.Store(false)
	limit := Limit()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			p.look(time.Now(), limit, p.see())
		}
	}
}

func (p *Press) see() (s sight) {
	if p.s == nil {
		for _, n := range []string{"/gc/heap/live:bytes", "/memory/classes/total:bytes", "/memory/classes/heap/released:bytes", "/memory/classes/heap/objects:bytes",
			"/memory/classes/heap/free:bytes", "/memory/classes/heap/unused:bytes", "/cpu/classes/gc/total:cpu-seconds", "/cpu/classes/gc/mark/idle:cpu-seconds", "/cpu/classes/total:cpu-seconds"} {
			p.s = append(p.s, metrics.Sample{Name: n})
		}
	}
	metrics.Read(p.s)
	v := func(i int) int64 { return int64(p.s[i].Value.Uint64()) } //nolint:gosec // far below the limit of an int64
	s.live, s.idle = v(0)+v(1)-v(2)-v(3)-v(4)-v(5), v(4)+v(5)
	gc, all := p.s[6].Value.Float64()-p.s[7].Value.Float64(), p.s[8].Value.Float64()
	if d := all - p.before[1]; d > 0 { // these are only known after a collection
		p.gc, p.since = (gc-p.before[0])/d, 0
	} else if p.since++; p.since > maxStale {
		p.gc = 0
	}
	s.gc = p.gc
	p.before = [2]float64{gc, all}
	if p.Kernel != nil {
		s.used, s.most = p.Kernel()
	}
	return s
}

// look acts on what is seen at a time. Shares.go says what may be alive: three quarters of the limit, with everybody at
// his own limit. It begins to put away what is idle at half, and gives up all it can at two thirds.
func (p *Press) look(now time.Time, limit int64, s sight) {
	if p.busy++; s.gc < mostGC {
		p.busy = 0
	}
	over := func(part int64) int64 { // by how much it is over so many hundredths of what it may be
		n := s.live - limit/100*part
		if s.most > 0 {
			n = max(n, s.used-s.most/100*(part+25))
		}
		return n
	}
	was := p.near > 0
	switch {
	case over(66) > 0 || p.busy > 1:
		p.near++
	case !was || over(60) <= 0 && p.busy == 0: // it is over when there is some room again, not at the same place
		p.near = 0
	}
	near.Store(p.near > 0)
	if p.near == 0 {
		if was && !p.silent && p.Told != nil {
			p.Told(Pressed{Over: true, Alive: s.live, Limit: limit, Used: s.used, Most: s.most, Collections: s.gc, Freed: p.freed})
		}
		if p.freed = 0; p.raised > 0 && s.live < limit/2 {
			p.raised = 0
			debug.SetMemoryLimit(limit)
		}
		if need := over(50); need > 0 && p.Idle != nil {
			p.Idle(need)
		}
		return
	}
	if now.Sub(p.hard) >= hardPause && p.Hard != nil {
		p.hard = now
		p.freed += p.Hard(max(over(55), limit/20))
	}
	if s.most > 0 && s.used > s.most/100*88 && now.Sub(p.pages) >= pagesPause && (s.idle > limit/50 || p.freed > limit/50) {
		p.pages = now
		debug.FreeOSMemory()
	}
	// Where the kernel would let it have more, more is better than to collect all the time.
	if step := limit / 20; p.busy > 2 && s.most > 0 && p.raised < limit/5 && s.used+step < s.most/100*85 && limit+p.raised+step < s.most/100*85 {
		p.raised += step
		debug.SetMemoryLimit(limit + p.raised)
	}
	if !was {
		if p.silent = now.Sub(p.told) < logPause; !p.silent && p.Told != nil {
			p.told = now
			p.Told(Pressed{Alive: s.live, Limit: limit, Used: s.used, Most: s.most, Collections: s.gc, Freed: p.freed})
		}
	}
}
