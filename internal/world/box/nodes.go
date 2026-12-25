package box

import (
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
)

// NodeDeps gives the dependencies of a node of the cluster by its name, or of the machine that visitors reach first if
// there is none.
func NodeDeps(d svc.Deps, name string) svc.Deps {
	d = Home(d)
	d.Node = ""
	if m := world.NodeOf(d.Machine, name); m != nil {
		if p := Peer(d, m.PrivateIP); p != nil {
			return *p
		}
	}
	return d
}

// record is the overlay with what a source did to the cluster.
func record(d svc.Deps, sess *svc.Session) *vfs.Overlay {
	return Home(d).Homes.For(shell.HomeKey(sess.Src.Addr()))
}
