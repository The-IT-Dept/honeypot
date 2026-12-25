package box

import (
	"net/netip"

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

// NoRoute is what dialling the kubelet of a node says while src has that node restarting, or "" if it answers.
func NoRoute(d svc.Deps, src netip.Addr, node string) string {
	d = Home(d)
	m := world.NodeOf(d.Machine, node)
	if m == nil || !(svc.Deps{Bus: d.Bus, Machine: m}).Away(src) {
		return ""
	}
	return "dial tcp " + m.PrivateIP.String() + ":10250: connect: no route to host"
}

// record is the overlay with what a source did to the cluster.
func record(d svc.Deps, sess *svc.Session) *vfs.Overlay {
	return Home(d).Homes.For(shell.HomeKey(sess.Src.Addr()))
}
