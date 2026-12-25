package sys

import (
	"net/netip"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

// kube is what the control plane or the kubelet of a machine of the cluster answers on a port, or nil: the API server and
// etcd are the same for everybody, and each node has its own kubelet. d is of the machine that listens.
func kube(d svc.Deps, port int) (string, svc.Service) {
	what := map[int]string{6443: "kube-apiserver", 2379: "etcd", 10250: "kubelet"}[port]
	f, ok := svc.Lookup(what)
	if !ok {
		return "", nil
	}
	if port == 6443 {
		d = box.Home(d)
	}
	d.Options = nil
	made, err := f(d)
	s, ok := made.(svc.Service)
	if err != nil || !ok {
		return "", nil
	}
	return what, s
}

// peerDeps are those of the machine of the cluster with an address, if it has a disk of its own here.
func peerDeps(p *shell.Proc, a netip.Addr) (svc.Deps, bool) {
	home := box.Home(p.Deps)
	if a == home.Machine.PrivateIP {
		return home, true
	}
	for _, h := range world.Peers(home.Machine) {
		if h.IP == a {
			d := box.NodeDeps(home, h.Name)
			return d, d.Machine != home.Machine
		}
	}
	return home, false
}

// onNode says that p runs on a machine that no visitor comes to first.
func onNode(p *shell.Proc) bool { return box.Outside(p.Deps).Machine.Beside != nil }

// visited says that a port of the machine that visitors come to first is served, for somebody who has gone on to another.
func visited(p *shell.Proc, a netip.Addr, port int) bool {
	if !onNode(p) || a != box.Home(p.Deps).Machine.PrivateIP {
		return false
	}
	served, _ := svc.Listening(p.Deps.Bus)
	return served[uint16(port)] != "" //nolint:gosec // a port
}

// peerOpen says whether a neighbour has a port open.
func peerOpen(p *shell.Proc, a netip.Addr, port int) bool {
	if _, _, ok := inCluster(p, a); ok {
		return clusterOpen(p, a, port)
	}
	return visited(p, a, port) || world.Open(box.Outside(p.Deps).Machine, a, port)
}
