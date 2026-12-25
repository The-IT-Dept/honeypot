package box

import (
	"math"
	"net/netip"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/access"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
)

// The other machines of the site are made when somebody first gets to one, and all visitors then share its files, as they
// do those of the machine that they came in by. What each of them changes there is his own.

// peer is one of them.
type peer struct {
	once sync.Once
	deps svc.Deps
	main svc.Deps // the machine that visitors reach first
}

type peerKey struct {
	main *vfs.Homes
	name string
}

const (
	maxPeers   = 24 // all that one site has, twice: tests have several
	peerHomes  = 64 // overlays of each
	peerMemory = 32 << 20
)

var peers = struct {
	sync.Mutex
	m   map[peerKey]*peer
	age []peerKey
	in  map[*vfs.Homes]*peer
}{m: map[peerKey]*peer{}, in: map[*vfs.Homes]*peer{}}

// Main is the machine that visitors reach first, for d on it, on another of the site or in a container of any. What the
// site has only one of, as its cluster and its scheduler, is kept with it.
func Main(d svc.Deps) svc.Deps {
	d = Outside(d)
	peers.Lock()
	defer peers.Unlock()
	if p := peers.in[d.Homes]; p != nil {
		return p.main
	}
	return d
}

// Peer is the machine of the site at an address, or nil if none is there. d may be on any of them or in a container.
func Peer(d svc.Deps, a netip.Addr) *svc.Deps {
	main := Main(d)
	if main.Machine == nil || main.Homes == nil {
		return nil
	}
	m := world.Neighbour(main.Machine, a)
	switch {
	case m == nil:
		return nil
	case m == main.Machine.Front():
		return &main
	}
	k := peerKey{main.Homes, m.Hostname}
	peers.Lock()
	p := peers.m[k]
	if p == nil {
		if len(peers.age) >= maxPeers {
			old := peers.age[0]
			delete(peers.in, peers.m[old].deps.Homes)
			delete(peers.m, old)
			peers.age = peers.age[1:]
		}
		p = &peer{main: main}
		peers.m[k], peers.age = p, append(peers.age, k)
	}
	peers.Unlock()
	p.once.Do(func() {
		d := main
		t := world.Build(m, time.Now())
		t.Like(main.Homes.Base())
		d.Machine, d.Homes, d.Options, d.Node, d.Zones, d.Fronts = m, vfs.NewHomes(t, peerHomes), nil, "", nil, nil
		d.Homes.Limit(peerMemory)
		// Nobody has a password that is right at the first try: only what lies about opens anything, or what they set.
		d.Access = access.New(access.Options{RejectFirst: math.MaxInt})
		world.WatchKeys(m, d.Homes, d.Access)
		svc.Remember(main.Memory, "peer-"+m.Hostname, d.Homes)
		p.deps = d
		peers.Lock()
		if peers.m[k] == p {
			peers.in[d.Homes] = p
		}
		peers.Unlock()
	})
	return &p.deps
}

// Elsewhere reports whether d is on another machine of the site than the one that visitors reach first.
func Elsewhere(d svc.Deps) bool {
	m := Outside(d).Machine
	return m != nil && m.Main != nil
}
