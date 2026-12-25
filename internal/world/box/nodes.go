package box

import (
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
)

// The other machines of the cluster have disks of their own, for whoever runs a pod there. Each is made when somebody
// first comes to it, once for all sources, and every source has its own changes to it, as on the machine itself.

const (
	nodeHomes = 64       // sources with changes on one of them
	nodeBytes = 48 << 20 // and what these may hold together
)

type node struct {
	once sync.Once
	deps svc.Deps
}

type nodeKey struct {
	homes *vfs.Homes
	name  string
}

var nodes = struct {
	sync.Mutex
	m    map[nodeKey]*node
	home map[*vfs.Homes]svc.Deps // of the machine that visitors came to, by the files of another
}{m: map[nodeKey]*node{}, home: map[*vfs.Homes]svc.Deps{}}

// Home gives the dependencies of the machine that visitors came to, for any machine of its cluster and for what runs on
// it. What a source did to the cluster is written down there.
func Home(d svc.Deps) svc.Deps {
	d = Outside(d)
	nodes.Lock()
	defer nodes.Unlock()
	if h, ok := nodes.home[d.Homes]; ok {
		return h
	}
	return d
}

// NodeDeps gives those of a machine of the cluster by its name, or of the one that visitors came to if there is none.
func NodeDeps(d svc.Deps, name string) svc.Deps {
	d = Home(d)
	d.Node = ""
	m := world.NodeOf(d.Machine, name)
	if name == "" || m == nil || m == d.Machine {
		return d
	}
	k := nodeKey{d.Homes, name}
	nodes.Lock()
	n := nodes.m[k]
	if n == nil {
		n = &node{}
		nodes.m[k] = n
	}
	nodes.Unlock()
	n.once.Do(func() {
		x := d
		x.Machine, x.Options = m, nil
		x.Homes = vfs.NewHomes(world.Build(m, time.Now()), nodeHomes)
		x.Homes.Limit(nodeBytes)
		svc.Remember(d.Memory, "node-"+name, x.Homes)
		nodes.Lock()
		nodes.home[x.Homes] = d
		nodes.Unlock()
		n.deps = x
	})
	return n.deps
}

// record is the overlay with what a source did to the cluster.
func record(d svc.Deps, sess *svc.Session) *vfs.Overlay {
	return Home(d).Homes.For(shell.HomeKey(sess.Src.Addr()))
}
