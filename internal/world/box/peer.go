package box

import (
	"bytes"
	"math"
	"net/netip"
	"slices"
	"sync"
	"time"

	gossh "golang.org/x/crypto/ssh"

	"github.com/the-it-dept/honeypot/internal/access"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
)

// The other machines of the site are made when somebody first gets to one, and all visitors then share its files, as they
// do those of the machine that they came in by. What each of them changes there is his own.

// peer is one of them.
type peer struct {
	once  sync.Once
	ready bool // for Made, under the lock of peers
	mu    sync.Mutex
	made  map[string]svc.Service // what answers there, by name
	deps  svc.Deps
	main  svc.Deps // the machine that visitors reach first
}

type peerKey struct {
	main *vfs.Homes
	name string
}

const (
	maxPeers   = 24       // all that one site has, twice: tests have several
	peerHomes  = 64       // overlays of each
	peerMemory = 48 << 20 // and what they hold together, more than any one of them may; it is taken from what the first machine may
)

var peers = struct {
	sync.Mutex
	m   map[peerKey]*peer
	age []peerKey
	in  map[*vfs.Homes]*peer
}{m: map[peerKey]*peer{}, in: map[*vfs.Homes]*peer{}}

// Home is the machine that visitors reach first, for d on it, on another of the site or in a container of any. What the
// site has only one of, as its cluster and its scheduler, is kept with it.
func Home(d svc.Deps) svc.Deps {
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
	main := Home(d)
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
		now := time.Now()
		build := func() *vfs.Tree { // the same each time
			t := world.Build(m, now)
			t.Like(main.Homes.Base())
			return t
		}
		d.Machine, d.Homes, d.Options, d.Node, d.Zones, d.Fronts, d.Doors = m, vfs.NewHomes(build(), peerHomes), nil, "", nil, nil, nil // the network does not reach it
		d.Homes.Remake(build)
		d.Homes.Limit(peerMemory)
		d.Homes.Within(main.Homes)
		// Nobody has a password that is right at the first try: only what lies about opens anything, or what they set.
		d.Access = access.New(access.Options{RejectFirst: math.MaxInt})
		b := world.Bait(m)
		for _, x := range [][2]string{{world.AppDB(m), b.DBPassword}, {"mlflow", b.DBPassword}, {"litellm", world.ProxyDB(m)}, {"slurm", world.SlurmDB(m)}, {b.S3ID, b.S3Secret}, {"ci", b.Registry}} {
			d.Access.Own(x[0], x[1])
		}
		svc.Remember(main.Memory, shelfOf(m), d.Homes)
		peers.Lock()
		p.deps, p.ready = d, true
		if peers.m[k] == p {
			peers.in[d.Homes] = p
		}
		peers.Unlock()
	})
	return &p.deps
}

// Forget lets go of the other machines of a site that is not served any more, which keep all of the first one in memory.
func Forget(d svc.Deps) {
	d = Home(d)
	peers.Lock()
	defer peers.Unlock()
	peers.age = slices.DeleteFunc(peers.age, func(k peerKey) bool {
		if k.main != d.Homes {
			return false
		}
		delete(peers.in, peers.m[k].deps.Homes)
		delete(peers.m, k)
		return true
	})
}

// Unmade is the machine at an address as long as Peer would have to make it and src has left nothing there before the
// honeypot last started, and otherwise nil. It listens where world.Listens says, then.
func Unmade(d svc.Deps, src, a netip.Addr) *identity.Machine {
	if Made(d, a) {
		return nil
	}
	main := Home(d)
	m := world.Neighbour(main.Machine, a)
	if main.Memory != nil && (svc.Shelf{Memory: main.Memory, Kind: shelfOf(m)}).Has(shell.HomeKey(src)) {
		return nil
	}
	return m
}

// shelfOf is what the files of visitors on a neighbour are kept as.
func shelfOf(m *identity.Machine) string { return "peer-" + m.Hostname }

// Made reports whether Peer has nothing to make for an address.
func Made(d svc.Deps, a netip.Addr) bool {
	main := Home(d)
	if main.Machine == nil {
		return true
	}
	m := world.Neighbour(main.Machine, a)
	if m == nil || m == main.Machine.Front() {
		return true
	}
	peers.Lock()
	defer peers.Unlock()
	p := peers.m[peerKey{main.Homes, m.Hostname}]
	return p != nil && p.ready
}

// Service is the service of that name on the machine of d, which is another than the one that visitors reach first. All
// connections there come to the same one, as they do to those that the network reaches. It is nil if there is none.
func Service(d svc.Deps, name string) svc.Service {
	peers.Lock()
	p := peers.in[Outside(d).Homes]
	peers.Unlock()
	f, ok := svc.Lookup(name)
	if p == nil || !ok {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if s := p.made[name]; s != nil {
		return s
	}
	d = p.deps
	if name == "kube-apiserver" || name == "etcd" { // the cluster is one, wherever one asks
		d = p.main
		d.Options, d.Node = nil, ""
	}
	x, err := f(d)
	s, ok := x.(svc.Service)
	if err != nil || !ok {
		return nil
	}
	if p.made == nil {
		p.made = map[string]svc.Service{}
	}
	p.made[name] = s
	return s
}

// Admits reports whether another machine of the site lets a user in, as src sees it: with a key only if its public half is
// in their authorized_keys, those that a visitor put there too, and with a password only if a visitor has set it.
func Admits(d svc.Deps, o *vfs.Overlay, src netip.Addr, user, pass, key string) bool {
	if !Known(o, user) {
		return false
	}
	if key == "" {
		set, ok := d.Access.Current(src, user)
		return ok && set == pass
	}
	b, _ := o.As(0, 0).ReadFile(shell.Account(d, src, user).Home + "/.ssh/authorized_keys")
	for l := range bytes.Lines(b[:min(len(b), 64<<10)]) {
		if k, _, _, _, err := gossh.ParseAuthorizedKey(l); err == nil && gossh.FingerprintSHA256(k) == key {
			return true
		}
	}
	return false
}

// Elsewhere reports whether d is on another machine of the site than the one that visitors reach first.
func Elsewhere(d svc.Deps) bool {
	m := Outside(d).Machine
	return m != nil && m.Role != ""
}
