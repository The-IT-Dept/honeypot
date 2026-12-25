package sys

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

// apart is the container that p runs in, if that has a network of its own.
func apart(p *shell.Proc) *box.Box {
	if b := box.Of(p.Deps); b != nil && !b.HostNet {
		return b
	}
	return nil
}

// nics are the interfaces as p sees them: a container has one end of a pair.
func nics(p *shell.Proc) []world.NIC {
	b := apart(p)
	if b == nil {
		return world.NICs(p.Deps.Machine)
	}
	m := p.Deps.Machine
	n := world.NIC{Name: "eth0", MAC: containerMAC(m.PrivateIP), Driver: "veth", MTU: 1500, Speed: 10000, Up: true, Rx: 12, Tx: 2, Addr: netip.PrefixFrom(m.PrivateIP, 16)}
	if b.Token {
		n.MTU, n.Addr = 1450, netip.PrefixFrom(m.PrivateIP, 24)
	}
	return []world.NIC{n}
}

// carried is what an interface has carried, in bytes and packets: what /proc says of the one in a container, which has
// hardly been used.
func carried(p *shell.Proc, n world.NIC) (rx, in, tx, out int64) {
	if apart(p) == nil {
		m, now := p.Deps.Machine, p.Now()
		rx, tx = telemetry.Counter(m, "net/rx/"+n.Name, n.Rx, now), telemetry.Counter(m, "net/tx/"+n.Name, n.Tx, now)
		return rx, rx / 881, tx, tx / 902
	}
	b, _ := rootFS(p).ReadFile("/proc/self/net/dev")
	_, l, _ := strings.Cut(string(b), " "+n.Name+":")
	_, _ = fmt.Sscan(l, &rx, &in, &tx, &tx, &tx, &tx, &tx, &tx, &tx, &out)
	return rx, in, tx, out
}

// containerMAC is the hardware address that goes with an address on docker0.
func containerMAC(a netip.Addr) string {
	const hex = "0123456789abcdef"
	s := "02:42"
	for _, b := range a.As4() {
		s += ":" + hex[b>>4:b>>4+1] + hex[b&15:b&15+1]
	}
	return s
}

func uplink(p *shell.Proc) string {
	if apart(p) != nil {
		return "eth0"
	}
	return world.Uplink(p.Deps.Machine)
}

func neighbours(p *shell.Proc) []world.Host {
	l := world.Neighbours(p.Deps.Machine)
	if b := apart(p); b != nil {
		l = []world.Host{{Name: "eth0", IP: p.Deps.Machine.Gateway, MAC: "02:42:" + p.Deps.Machine.Seed.Hex("mac/bridge", 2) + ":11:00:01"}}
	}
	return l
}

// outerAddr reports whether a, seen from inside a container, is the machine it runs on.
func outerAddr(p *shell.Proc, a netip.Addr) bool {
	if apart(p) == nil {
		return false
	}
	m := box.Outside(p.Deps).Machine
	return a == p.Deps.Machine.Gateway || slices.ContainsFunc(world.NICs(m), func(n world.NIC) bool { return n.Addr.Addr() == a }) || a == m.PublicIP
}

// listening lists the sockets that p sees, whose programs still run.
func listening(p *shell.Proc) []world.Socket {
	if apart(p) == nil {
		return sockets(p)
	}
	l := heard(p)
	for _, x := range p.Procs.List() {
		if x.PID != 1 {
			continue
		}
		for _, n := range serves(x.Args) {
			l = append(l, world.Socket{Local: netip.AddrPortFrom(netip.IPv4Unspecified(), n), Backlog: 511, Proc: world.Name(x), PID: 1, FD: 6})
		}
	}
	return append(l, started(p, l)...)
}

// serves are the ports of what the first process of a container is, if that is a server that people know.
func serves(args string) []uint16 {
	for _, x := range []struct {
		name  string
		ports []uint16
	}{{"/coredns", []uint16{53, 8080, 8181, 9153}}, {"/metrics-server", []uint16{10250}}, {"/nginx-ingress-controller", []uint16{80, 443, 8443, 10254}}, {"argo server", []uint16{2746}}, {"workflow-controller", []uint16{6060, 9090}}, {"nginx", []uint16{80}}, {"httpd", []uint16{80}}, {"redis-server", []uint16{6379}}, {"mysqld", []uint16{3306}}, {"postgres", []uint16{5432}}, {"ollama serve", []uint16{11434}}, {"vllm serve", []uint16{8000}}, {"dcgm-exporter", []uint16{9400}}} {
		if !strings.Contains(args, x.name) || strings.Contains(args, "sh -c") {
			continue
		}
		if _, v, ok := strings.Cut(args, "--port"); ok && x.name == "vllm serve" {
			if n, ok := portOf(strings.TrimLeft(strings.Fields(v + " x")[0], "=")); ok {
				return []uint16{uint16(n)} //nolint:gosec // a port
			}
		}
		return x.ports
	}
	return nil
}

// sockets lists those of the machine.
func sockets(p *shell.Proc) []world.Socket {
	l := world.Sockets(box.Outside(p.Deps).Machine, p.Deps.Bus)
	if box.Of(p.Deps) != nil {
		return l
	}
	alive := map[int]bool{}
	for _, x := range p.Procs.List() {
		alive[x.PID] = true
	}
	if st := loadUnits(p); len(st) > 0 { // one that was started again listens where it did, as another process
		for _, u := range world.Services(p.Deps.Machine, p.Deps.Bus) {
			if n := st[u.Name]; n.On && n.PID != 0 {
				for i := range l {
					if l[i].PID == u.PID {
						l[i].PID = n.PID
					}
				}
			}
		}
	}
	l = slices.DeleteFunc(l, func(s world.Socket) bool { return !alive[s.PID] })
	l = append(l, heard(p)...)
	return append(l, started(p, l)...)
}
