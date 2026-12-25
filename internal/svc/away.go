package svc

import (
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/source"
)

// A visitor who restarts the machine finds it gone for a while, on every port, and nobody else notices.

type absence struct {
	bus *event.Bus // as in offers: what a command and the runners have in common
	who netip.Prefix
}

var absent = struct {
	sync.Mutex
	m map[absence]time.Time
}{m: map[absence]time.Time{}}

const maxAbsent = 10_000

// TakeDown has the machine away for src until then. Its connections are cut, those of this moment too. Others who see the
// same machine keep theirs: nobody can end the session of another.
func (d Deps) TakeDown(src netip.Addr, until time.Time) {
	k, now := absence{d.Bus, source.Of(src)}, time.Now()
	absent.Lock()
	for x, t := range absent.m {
		if !t.After(now) || len(absent.m) >= maxAbsent && t.Before(until) {
			delete(absent.m, x)
		}
	}
	absent.m[k] = until
	absent.Unlock()
	local.Lock()
	var r *Runner
	if o := local.m[d.Bus]; o != nil {
		r = o.runner
	}
	local.Unlock()
	if r == nil {
		return
	}
	r.mu.Lock()
	var cut []*slot
	for x := range r.slots.all {
		if source.Of(x.from.Addr()) == k.who && !x.apart {
			cut = append(cut, x)
		}
	}
	r.mu.Unlock()
	for _, x := range cut {
		reset(x.nc)
	}
}

// Away reports whether the machine that src sees is.
func (d Deps) Away(src netip.Addr) bool { return away(d.Bus, src) }

func away(bus *event.Bus, src netip.Addr) bool {
	absent.Lock()
	defer absent.Unlock()
	return len(absent.m) > 0 && time.Now().Before(absent.m[absence{bus, source.Of(src)}])
}

// Back is when the machine that src sees answers again, or a time in the past.
func (d Deps) Back(src netip.Addr) time.Time {
	absent.Lock()
	defer absent.Unlock()
	return absent.m[absence{d.Bus, source.Of(src)}]
}

// reset ends a connection as a machine does that knows nothing of it.
func reset(nc net.Conn) {
	if l, ok := nc.(interface{ SetLinger(int) error }); ok {
		_ = l.SetLinger(0)
	}
	_ = nc.Close()
}

// Seen is d for what src sees: the machine may have been restarted since.
func (d Deps) Seen(src netip.Addr) Deps {
	if d.Homes != nil && d.Machine != nil {
		if at := d.Homes.Restarted(source.Key(src)); !at.IsZero() {
			d.Machine = d.Machine.StartedAgain(at)
		}
	}
	return d
}
