package svc

import (
	"cmp"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/source"
)

// The connections that may be open at once are places that the runner gives out. When a source has all of its own on a
// port, or all are taken, the least useful connection makes room for the new one: that of the party with most of them
// which has been silent longest. A real server does not stop answering on one port because somebody holds others open,
// and an attacker with a few addresses must not be able to keep everybody else out. So one party has no limit over all
// ports while there is room, and gets a small share once there is a crowd.

// slot is one place.
type slot struct {
	nc    net.Conn
	from  netip.Prefix // the source
	party netip.Prefix // the network round it
	port  uint16
	heard atomic.Int64 // when it last sent something, in Unix nanoseconds
	sess  atomic.Pointer[Session]
	apart bool // of a device that stays when the machine restarts
	gone  bool // given to somebody else; guarded by the runner's lock
}

type place struct {
	from netip.Prefix
	port uint16
}

type slots struct {
	all     map[*slot]struct{}
	at      map[place]int
	party   map[netip.Prefix]int
	refused uint64
	evicted uint64
	turned  map[netip.Prefix]*turned
}

// turned counts the connections of a party that were refused or cut short since the last event about it.
type turned struct {
	n    int
	told time.Time
}

const (
	patient    = 20 * time.Second // of silence that nobody is pushed out for, if they have no more than the newcomer
	turnedEach = time.Minute
	maxTurned  = 1024
)

// meet tells the slot whose it is.
func (x *slot) meet(s *Session) {
	if x != nil {
		x.sess.Store(s)
	}
}

func (x *slot) useful() bool { s := x.sess.Load(); return s != nil && s.useful.Load() }

// crowd is how many places have to be taken before each party gets only a share, and what the share is: about half, and
// about eight.
func (r *Runner) crowd() (from, share int) {
	return r.Limits.Conns * (40 + r.Seed.Int("habits/crowd", 25)) / 100, 6 + r.Seed.Int("habits/share", 6)
}

// enter finds a place for nc, or returns nil.
func (r *Runner) enter(nc net.Conn, h Habits) *slot {
	a := addrPort(nc.RemoteAddr()).Addr()
	x := &slot{nc: nc, from: source.Of(a), party: source.Wide(a), port: addrPort(nc.LocalAddr()).Port(), apart: h.Apart}
	x.heard.Store(time.Now().UnixNano())
	r.mu.Lock()
	t := &r.slots
	if t.all == nil {
		t.all, t.at, t.party, t.turned = map[*slot]struct{}{}, map[place]int{}, map[netip.Prefix]int{}, map[netip.Prefix]*turned{}
	}
	if !h.Apart && away(r.Bus, a, serves(r.Bus, x.port)) {
		told := t.turn(x)
		r.mu.Unlock()
		if told != nil {
			told.Data["why"] = "restarting"
			r.bus(told.SrcIP).Emit(*told)
		}
		reset(nc)
		return nil
	}
	at, each := place{x.from, x.port}, h.under(r.Limits).PerSource
	if h.Startups && !startup(t.outside(at)) {
		told := t.turn(x)
		t.refused++
		r.mu.Unlock()
		if told != nil {
			r.bus(told.SrcIP).Emit(*told)
		}
		_ = nc.SetWriteDeadline(time.Now().Add(time.Second)) // the first bytes on it, so there is room for them
		_, _ = io.WriteString(nc, exceeded)
		return nil
	}
	many, share := r.crowd()
	var out *slot
	full := false
	switch {
	case t.at[at] >= each:
		out, full = t.quietest(func(o *slot) bool { return o.from == x.from && o.port == x.port }), true
	case len(t.all) > many && t.party[x.party] >= share:
		out, full = t.quietest(func(o *slot) bool { return o.party == x.party }), true
	case len(t.all) >= r.Limits.Conns:
		full = true
		most := 0
		for _, n := range t.party {
			most = max(most, n)
		}
		out = t.quietest(func(o *slot) bool { return t.party[o.party] == most })
		if most <= t.party[x.party]+1 && out != nil && (out.useful() || time.Since(time.Unix(0, out.heard.Load())) < patient) {
			out = nil
		}
	}
	if out != nil {
		out.gone = true
		t.forget(out)
		t.evicted++
	}
	var told *event.Event
	if full {
		if out == nil {
			t.refused++
			told = t.turn(x)
		} else {
			told = t.turn(out)
		}
	}
	if !full || out != nil {
		t.all[x] = struct{}{}
		t.at[at]++
		t.party[x.party]++
	} else {
		x = nil
	}
	r.mu.Unlock()
	if out != nil {
		_ = out.nc.Close()
	}
	if told != nil {
		r.bus(told.SrcIP).Emit(*told)
	}
	return x
}

// quietest is the slot that has least to lose of those that match: first one that has done nothing but connect, then
// the one that has been silent longest.
func (t *slots) quietest(match func(*slot) bool) *slot {
	var out *slot
	useful := false
	for o := range t.all {
		if !match(o) {
			continue
		}
		u := o.useful()
		if out == nil || cmp.Or(cmp.Compare(b2i(u), b2i(useful)), cmp.Compare(o.heard.Load(), out.heard.Load())) < 0 {
			out, useful = o, u
		}
	}
	return out
}

// outside is how many connections a source has to a port that have not logged in.
func (t *slots) outside(at place) (n int) {
	if t.at[at] < 10 {
		return t.at[at] // near enough, and there is nothing to look through
	}
	for o := range t.all {
		if o.from == at.from && o.port == at.port {
			if s := o.sess.Load(); s == nil || !s.inside.Load() {
				n++
			}
		}
	}
	return n
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// turn counts a connection that got no place or lost it, and says so in an event once a minute for each party.
func (t *slots) turn(x *slot) *event.Event {
	now := time.Now()
	c := t.turned[x.party]
	if c == nil {
		if len(t.turned) >= maxTurned {
			for k, o := range t.turned {
				if now.Sub(o.told) > turnedEach {
					delete(t.turned, k)
				}
			}
		}
		if len(t.turned) >= maxTurned {
			return nil // the metric has it
		}
		c = &turned{}
		t.turned[x.party] = c
	}
	if c.n++; now.Sub(c.told) < turnedEach {
		return nil
	}
	n := c.n
	c.n, c.told = 0, now
	a := addrPort(x.nc.RemoteAddr())
	return &event.Event{Kind: event.ConnRefused, SrcIP: a.Addr(), SrcPort: a.Port(), DstPort: x.port,
		Data: map[string]any{"count": n, "open": len(t.all), "of_source": t.party[x.party]}}
}

func (t *slots) forget(x *slot) {
	delete(t.all, x)
	at := place{x.from, x.port}
	if t.at[at]--; t.at[at] <= 0 {
		delete(t.at, at)
	}
	if t.party[x.party]--; t.party[x.party] <= 0 {
		delete(t.party, x.party)
	}
}

func (r *Runner) leave(x *slot) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !x.gone {
		x.gone = true
		r.slots.forget(x)
	}
}

// Active is how many connections are open.
func (r *Runner) Active() int { r.mu.Lock(); defer r.mu.Unlock(); return len(r.slots.all) }

// Turned is how many connections got no place, and how many lost theirs to another.
func (r *Runner) Turned() (refused, evicted uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.slots.refused, r.slots.evicted
}
