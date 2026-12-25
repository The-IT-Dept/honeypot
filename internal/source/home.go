package source

import (
	"net/netip"
	"sync"
	"time"
)

// Each source sees a machine of its own. When one shows that it knows something that only another can have told it, the
// two are one party, and from then on they share the machine of the first.

// Link says that From sees the machine of To.
type Link struct {
	From, To netip.Prefix
	At       time.Time
}

const maxLinks = 20_000

var links = struct {
	sync.RWMutex
	m map[netip.Prefix]Link
}{m: map[netip.Prefix]Link{}}

// Home is the source whose machine a sees: its own, unless it was joined to another.
func Home(a netip.Addr) netip.Prefix {
	p := Of(a)
	links.RLock()
	defer links.RUnlock()
	if l, ok := links.m[p]; ok {
		return l.To
	}
	return p
}

// Key is the name under which everything that belongs to the machine a sees is kept.
func Key(a netip.Addr) string { return Name(Home(a)) }

// Name is Key for a source that Home gave.
func Name(p netip.Prefix) string {
	if p.Addr().Is4() {
		return p.Addr().String()
	}
	return p.String()
}

// Join lets from see the machine of to from now on, and those with it that were joined to from before. It reports
// whether that changed anything. The oldest link goes when there are too many.
func Join(from netip.Addr, to netip.Prefix, now time.Time) bool {
	f := Of(from)
	links.Lock()
	defer links.Unlock()
	if l, ok := links.m[to]; ok {
		to = l.To
	}
	if l := links.m[f]; f == to || l.To == to || !f.IsValid() || !to.IsValid() {
		return false
	}
	for k, l := range links.m {
		if l.To == f {
			links.m[k] = Link{k, to, l.At}
		}
	}
	links.m[f] = Link{f, to, now}
	for len(links.m) > maxLinks {
		var old Link
		for _, l := range links.m {
			if old.At.IsZero() || l.At.Before(old.At) {
				old = l
			}
		}
		delete(links.m, old.From)
	}
	return true
}

// Leave gives a its own machine back. It reports whether it had been joined to another.
func Leave(a netip.Addr) bool {
	links.Lock()
	defer links.Unlock()
	_, ok := links.m[Of(a)]
	delete(links.m, Of(a))
	return ok
}

// Links lists them all.
func Links() (l []Link) {
	links.RLock()
	defer links.RUnlock()
	for _, x := range links.m {
		l = append(l, x)
	}
	return l
}

// Relink puts back links from an earlier run.
func Relink(l []Link) {
	links.Lock()
	defer links.Unlock()
	for _, x := range l[:min(len(l), maxLinks)] {
		if x.From.IsValid() && x.To.IsValid() && x.From != x.To && len(links.m) < maxLinks {
			links.m[x.From] = x
		}
	}
}
