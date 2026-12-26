package svc

import (
	"encoding/json"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/source"
)

// A visitor who restarts a machine finds it gone for a while, on every port, and nobody else notices.

type absence struct {
	bus     *event.Bus // as in offers: what a command and the runners have in common
	who     netip.Prefix
	machine string // "" is the one that the network reaches
	service string // or "" for the whole machine
}

var absent = struct {
	sync.Mutex
	m map[absence]time.Time
}{m: map[absence]time.Time{}}

const maxAbsent = 10_000

// beyond is the name of d's machine if that is another of the site than the one that the network reaches.
func (d Deps) beyond() string {
	if d.Machine != nil && d.Machine.Role != "" {
		return d.Machine.Hostname
	}
	return ""
}

// TakeDown has the machine away for src until then. Its connections are cut, those of this moment too. Others who see the
// same machine keep theirs: nobody can end the session of another.
func (d Deps) TakeDown(src netip.Addr, until time.Time) {
	k := absence{bus: d.Bus, who: source.Of(src), machine: d.beyond()}
	k.keep(until)
	if k.machine != "" { // it goes down alone
		local.Lock()
		var cut []*localConn
		for c, at := range local.open {
			if at == k {
				cut = append(cut, c)
			}
		}
		local.Unlock()
		for _, c := range cut {
			_ = c.Close()
		}
		return
	}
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

// Stop has one service away for src until then: somebody told it to end, and systemd has not started it again yet. The
// service ends the connections it has, as only it knows how. Nobody else notices this either.
func (d Deps) Stop(src netip.Addr, service string, until time.Time) {
	absence{d.Bus, source.Of(src), "", service}.keep(until)
}

func (k absence) keep(until time.Time) {
	now := time.Now()
	absent.Lock()
	defer absent.Unlock()
	for x, t := range absent.m {
		if !t.After(now) || len(absent.m) >= maxAbsent && t.Before(until) {
			delete(absent.m, x)
		}
	}
	absent.m[k] = until
}

// Away reports whether the machine that src sees is.
func (d Deps) Away(src netip.Addr) bool {
	at := d.beyond()
	return at == "" && away(d.Bus, src, "") || at != "" && absence{d.Bus, source.Of(src), at, ""}.lasts()
}

func (k absence) lasts() bool {
	absent.Lock()
	defer absent.Unlock()
	return time.Now().Before(absent.m[k])
}

// away reports whether src finds nothing at a service, or on the whole machine.
func away(bus *event.Bus, src netip.Addr, service string) bool {
	absent.Lock()
	defer absent.Unlock()
	if len(absent.m) == 0 {
		return false
	}
	now, who := time.Now(), source.Of(src)
	return now.Before(absent.m[absence{bus, who, "", ""}]) || service != "" && now.Before(absent.m[absence{bus, who, "", service}])
}

// serves is the name of the service on a port.
func serves(bus *event.Bus, port uint16) string {
	local.Lock()
	defer local.Unlock()
	if o := local.m[bus]; o != nil {
		return o.stream[port].name
	}
	return ""
}

// Back is when the machine that src sees answers again, or a time in the past.
func (d Deps) Back(src netip.Addr) time.Time {
	absent.Lock()
	defer absent.Unlock()
	return absent.m[absence{d.Bus, source.Of(src), d.beyond(), ""}]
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
		if down, at := d.Homes.Restarted(source.Key(src)); !at.IsZero() {
			d.Machine = d.Machine.StartedAgain(down, at)
		}
	}
	return d
}

// kept is an absence in the state directory.
type kept struct {
	Who              netip.Prefix
	Machine, Service string `json:",omitempty"`
	Until            time.Time
}

// SaveAbsences puts down which machines are away for whom, so that they still are after a restart of the honeypot: the
// machine's own files say when it starts, and that may be yet to come.
func SaveAbsences(bus *event.Bus, s Shelf) {
	l, now := []kept{}, time.Now()
	absent.Lock()
	for k, t := range absent.m {
		if k.bus == bus && t.After(now) {
			l = append(l, kept{k.who, k.machine, k.service, t})
		}
	}
	absent.Unlock()
	slices.SortFunc(l, func(a, b kept) int { return a.Until.Compare(b.Until) })
	if b, err := json.Marshal(l); err == nil {
		s.Save("all", b)
	}
}

// LoadAbsences is the other half of SaveAbsences.
func LoadAbsences(bus *event.Bus, s Shelf) {
	var l []kept
	if json.Unmarshal(s.Load("all"), &l) != nil {
		return
	}
	for _, x := range l[max(0, len(l)-maxAbsent):] {
		if x.Who.IsValid() && x.Until.Before(time.Now().Add(time.Hour)) {
			absence{bus, x.Who, x.Machine, x.Service}.keep(x.Until)
		}
	}
}
