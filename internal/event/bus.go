package event

import (
	"cmp"
	"maps"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/the-it-dept/honeypot/internal/source"
)

// Sink receives every event, one at a time, on the bus's goroutine.
type Sink interface{ Write(Event) }

// Flusher is a Sink that holds back what it is given until Flush. The bus calls that when nothing more waits, so that
// what a visitor did last is not lost with the process.
type Flusher interface{ Flush() }

// Beginner is a Sink that notes what has begun until it is over, so that what was the end of the process is known.
type Beginner interface {
	Begin(e Event) (end func())
}

// Bus carries events to its sinks. There are two queues: one for sources that behave and for what must not be lost,
// and one for the rest of what comes from a source that floods. When the second is full its events are dropped and
// counted, and nobody else's are.
type Bus struct {
	first, rest queue
	sinks       []Sink
	pace        *source.Rate // nil: nobody floods
	weighty     *source.Rate
	dropped     atomic.Uint64
	seen        atomic.Uint64
	held        bool         // something is written and not flushed; only carry knows
	mu          sync.RWMutex // guards the queues against a send after close
	closed      bool
	done        chan struct{}
	Sensor      string
	Vet         func(*Event)     // if set, is told of each event as it comes and may change it. Set it before the first
	Aside       func(netip.Addr) // if set, is told whom a wait is for before it begins

	lostMu sync.Mutex
	lost   map[netip.Prefix]int // since the last notice
}

// queue is bounded in events and in bytes.
type queue struct {
	c    chan queued
	held atomic.Int64
}

type queued struct {
	e    Event
	size int64
	mark chan struct{} // in the place of an event: closed when all before it is written and flushed
}

const (
	maxQueue = 4096
	maxHeld  = 16 << 20 // bytes in one queue
	patience = time.Second
	debt     = 2 * time.Second // the furthest a source gets behind
	maxLosts = 256             // sources told apart in a notice
)

// noticeEach is how often the log is told of what it has not got. Tests shorten it.
var noticeEach = time.Minute

// NewBus starts a bus over sinks.
func NewBus(sensor string, sinks ...Sink) *Bus {
	b := &Bus{first: queue{c: make(chan queued, maxQueue)}, rest: queue{c: make(chan queued, maxQueue)}, sinks: sinks, done: make(chan struct{}),
		Sensor: sensor, lost: map[netip.Prefix]int{}}
	go b.carry()
	return b
}

// Pace gives each source a rate: burst events at once and perSecond after that. What goes over it waits behind
// everybody else's and is cut short. Call it before the first event.
func (b *Bus) Pace(perSecond, burst float64) {
	b.pace, b.weighty = source.NewRate(perSecond, burst), source.NewRate(perSecond/10, burst/4)
}

func (b *Bus) carry() {
	defer close(b.done)
	t := time.NewTicker(noticeEach)
	defer t.Stop()
	first, rest := b.first.c, b.rest.c
	for first != nil || rest != nil {
		if len(first) == 0 && len(rest) == 0 {
			b.flush()
		}
		var x queued
		ok := false
		select {
		case x, ok = <-first:
			if !ok {
				first = nil
				continue
			}
			b.first.held.Add(-x.size)
		default:
			select {
			case x, ok = <-first:
				if !ok {
					first = nil
					continue
				}
				b.first.held.Add(-x.size)
			case x, ok = <-rest:
				if !ok {
					rest = nil
					continue
				}
				b.rest.held.Add(-x.size)
			case <-t.C:
				b.notice()
				continue
			}
		}
		if x.mark != nil {
			b.flush()
			close(x.mark)
			continue
		}
		b.write(x.e)
		b.held = true
	}
	b.notice()
	b.held = true
	b.flush()
}

func (b *Bus) flush() {
	if !b.held {
		return
	}
	b.held = false
	for _, s := range b.sinks {
		if f, ok := s.(Flusher); ok {
			f.Flush()
		}
	}
}

// Settle returns when what was emitted before is where it survives the process, or after most, or when so much waits
// that it would take long. The rest of what a flood brings is not waited for.
func (b *Bus) Settle(most time.Duration) {
	x := queued{mark: make(chan struct{})}
	b.mu.RLock()
	if b.closed {
		b.mu.RUnlock()
		return
	}
	select {
	case b.first.c <- x:
		b.mu.RUnlock()
	default:
		b.mu.RUnlock()
		return
	}
	t := time.NewTimer(most)
	defer t.Stop()
	select {
	case <-x.mark:
	case <-t.C:
	}
}

func (b *Bus) write(e Event) {
	for _, s := range b.sinks {
		s.Write(e)
	}
}

// notice records how many events are missing, and whose.
func (b *Bus) notice() {
	b.lostMu.Lock()
	lost := b.lost
	b.lost = map[netip.Prefix]int{}
	b.lostMu.Unlock()
	if len(lost) == 0 {
		return
	}
	n, from := 0, []string{}
	for _, k := range slices.SortedFunc(maps.Keys(lost), func(x, y netip.Prefix) int { return cmp.Compare(lost[y], lost[x]) }) {
		if n += lost[k]; len(from) < 5 && k.IsValid() {
			from = append(from, k.String())
		}
	}
	e := Event{Kind: Internal, Sensor: b.Sensor, Tags: []string{"flood"},
		Data: map[string]any{"message": "events were not recorded: some sources send them faster than they can be written", "lost": n, "sources": from}}
	e.Normalize()
	b.write(e)
}

// Begin notes what a visitor has begun, before the work on it. Its event comes when it is over, and with that end is
// called; if the process does not live to see it, the event is made from this.
func (b *Bus) Begin(e Event) (end func()) {
	if e.Sensor == "" {
		e.Sensor = b.Sensor
	}
	var ends []func()
	for _, s := range b.sinks {
		if s, ok := s.(Beginner); ok {
			ends = append(ends, s.Begin(e))
		}
	}
	return func() {
		for _, f := range ends {
			f()
		}
	}
}

// Lose counts an event that was not recorded, for the notice.
func (b *Bus) Lose(a netip.Addr) {
	b.dropped.Add(1)
	k := source.Wide(a)
	b.lostMu.Lock()
	if _, ok := b.lost[k]; !ok && len(b.lost) >= maxLosts {
		k = netip.Prefix{}
	}
	b.lost[k]++
	b.lostMu.Unlock()
}

// Emit normalizes and queues e. It returns how long the source should be kept waiting, if it can be: 0 unless it sends
// events faster than its rate.
func (b *Bus) Emit(e Event) (wait time.Duration) {
	if e.Sensor == "" {
		e.Sensor = b.Sensor
	}
	if b.Vet != nil {
		b.Vet(&e)
	}
	field, budget := MaxField, 32<<10
	good := true
	if b.pace != nil && e.SrcIP.IsValid() {
		k := source.Wide(e.SrcIP)
		if wait = b.pace.Take(k, 1, debt); wait > 0 {
			good = e.Kind.Weighty() && b.weighty.Allow(k)
			if !good || e.Kind != Login && e.Kind != Internal {
				field, budget = 1<<10, 2<<10
			}
		}
	}
	if good && wait == 0 && b.pace != nil && e.SrcIP.IsValid() && !e.Kind.Weighty() && len(b.first.c) > maxQueue/4 && b.pace.Left(source.Wide(e.SrcIP)) < 0.9 {
		// Many sources, none of them over its rate, bring more than can be written. Those that have only come go first.
		good, wait = false, 50*time.Millisecond
	}
	size := e.bound(field, budget)
	if b.pace != nil && good && e.SrcIP.IsValid() {
		b.pace.Take(source.Wide(e.SrcIP), float64(size>>11), debt) // a long one counts for more
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.closed {
		return 0
	}
	b.seen.Add(1)
	q, most := &b.rest, time.Duration(0)
	if good {
		q, most = &b.first, patience
	}
	if !q.send(queued{e: e, size: int64(size)}, most) {
		b.Lose(e.SrcIP)
	}
	return wait
}

// Held says that src is made to wait now, for as long as Emit said.
func (b *Bus) Held(src netip.Addr) {
	if b.Aside != nil {
		b.Aside(src)
	}
}

func (q *queue) send(x queued, most time.Duration) bool {
	if q.held.Load() < maxHeld {
		q.held.Add(x.size)
		select {
		case q.c <- x:
			return true
		default:
		}
		q.held.Add(-x.size)
	}
	if most == 0 {
		return false
	}
	t := time.NewTimer(most)
	defer t.Stop()
	for q.held.Load() >= maxHeld {
		select {
		case <-t.C:
			return false
		case <-time.After(10 * time.Millisecond):
		}
	}
	q.held.Add(x.size)
	select {
	case q.c <- x:
		return true
	case <-t.C:
		q.held.Add(-x.size)
		return false
	}
}

// Counts returns how many events were offered and how many of them were dropped.
func (b *Bus) Counts() (seen, dropped uint64) { return b.seen.Load(), b.dropped.Load() }

// Close drains the queues and stops the bus.
func (b *Bus) Close() {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return
	}
	b.closed = true
	close(b.first.c)
	close(b.rest.c)
	b.mu.Unlock()
	<-b.done
}
