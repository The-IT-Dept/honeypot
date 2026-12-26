package sys

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/names"
	api "github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
	"github.com/the-it-dept/honeypot/internal/world/cluster"
)

// The network of the cluster: services have addresses that lead to the pods behind them, from the nodes as well as from
// the pods, and in a pod they have names too.

func init() {
	names.Cluster = func(d svc.Deps, name string) (names.Answer, error, bool) {
		b := box.Of(d)
		if b == nil || b.NS == "" || b.HostNet {
			return names.Answer{}, nil, false
		}
		n := networkOf(d, box.Home(d).Homes.For(b.Source()), false)
		var search []string
		if strings.Count(name, ".") < 5 && !strings.HasSuffix(name, ".") {
			search = []string{"." + b.NS + ".svc.cluster.local", ".svc.cluster.local", ".cluster.local"}
		}
		name = strings.ToLower(strings.TrimSuffix(name, "."))
		for _, end := range append(search, "") {
			if l := n.names[name+end]; len(l) > 0 {
				return names.Answer{V4: slices.Clone(l), Local: true}, nil, true
			}
		}
		if strings.HasSuffix(name, ".cluster.local") || search == nil && len(n.names[name+clusterZone]) > 0 {
			return names.Answer{}, names.ErrNotFound, true
		}
		return names.Answer{}, nil, false
	}
}

const clusterZone = ".svc.cluster.local"

type (
	// podRef is a pod with a network of its own.
	podRef struct {
		ns, name string
		at       netip.Addr
		named    map[string]int // its ports that have names
	}
	clusterNet struct {
		names map[string][]netip.Addr
		pods  map[netip.Addr]podRef
		svcs  map[netip.Addr]clusterSvc
	}
	clusterSvc struct {
		ports map[int]string // to which of the pods'
		pods  []podRef
		head  bool // the API server's own
	}
)

var (
	servicesNet = netip.MustParsePrefix("10.96.0.0/12")
	podsNet     = netip.MustParsePrefix("10.244.0.0/16")
)

// lastNet is the network that somebody asked about last. A scan asks about each of its addresses.
var lastNet struct {
	sync.Mutex
	of  *vfs.Overlay
	at  time.Time
	net *clusterNet
}

// networkOf is the network as the source that o is of has it: again only a fifth of a second ago, or one ago if what is
// sought was in it.
func networkOf(d svc.Deps, o *vfs.Overlay, again bool) *clusterNet {
	age := time.Second
	if again {
		age = 200 * time.Millisecond
	}
	lastNet.Lock()
	of, last, n := lastNet.of, lastNet.at, lastNet.net
	lastNet.Unlock()
	if of == o && time.Since(last) < age {
		return n
	}
	v := cluster.View{Machine: box.Home(d).Machine, Now: time.Now(), Did: box.OpenCluster(o)}
	n = &clusterNet{map[string][]netip.Addr{}, map[netip.Addr]podRef{}, map[netip.Addr]clusterSvc{}}
	pods, _ := cluster.Find("", "pods")
	svcs, _ := cluster.Find("", "services")
	type labelled struct {
		podRef
		labels api.O
	}
	by := map[string][]labelled{}
	for _, k := range v.All(pods, "") {
		at, err := netip.ParseAddr(api.Str(k.Obj, "status", "podIP"))
		if err != nil || api.Str(k.Obj, "status", "phase") != "Running" {
			continue
		}
		p := podRef{ns: k.NS, name: k.Name, at: at, named: map[string]int{}}
		for _, c := range api.List(k.Obj, "spec", "containers") {
			for _, x := range api.List(c, "ports") {
				p.named[api.Str(x, "name")] = api.Int(x, 0, 0, 65535, "containerPort")
			}
		}
		labels, _ := api.At(k.Obj, "metadata", "labels").(api.O)
		by[k.NS] = append(by[k.NS], labelled{p, labels})
		if podsNet.Contains(at) {
			n.pods[at] = p
		}
	}
	for _, k := range v.All(svcs, "") {
		s := clusterSvc{ports: map[int]string{}, head: k.NS == "default" && k.Name == "kubernetes"}
		for _, x := range api.List(k.Obj, "spec", "ports") {
			to := api.Str(x, "targetPort")
			if i := api.Int(x, 0, 0, 65535, "targetPort"); i > 0 {
				to = strconv.Itoa(i)
			}
			s.ports[api.Int(x, 0, 0, 65535, "port")] = to
		}
		if want, _ := api.At(k.Obj, "spec", "selector").(api.O); len(want) > 0 {
			for _, p := range by[k.NS] {
				fits := true
				for i := 0; i+1 < len(want) && fits; i += 2 {
					key, _ := want[i].(string)
					fits = p.labels.Get(key) == want[i+1]
				}
				if fits {
					s.pods = append(s.pods, p.podRef)
				}
			}
		}
		name := k.Name + "." + k.NS + clusterZone
		if at, err := netip.ParseAddr(api.Str(k.Obj, "spec", "clusterIP")); err == nil {
			n.svcs[at], n.names[name] = s, []netip.Addr{at}
			continue
		}
		for _, p := range s.pods[:min(len(s.pods), 16)] { // without an address of its own
			n.names[name] = append(n.names[name], p.at)
		}
	}
	lastNet.Lock() // only now: nobody waits for another's
	defer lastNet.Unlock()
	lastNet.of, lastNet.at, lastNet.net = o, time.Now(), n
	return n
}

// inCluster finds what has an address of the cluster's network: a service or a pod.
func inCluster(p *shell.Proc, a netip.Addr) (s clusterSvc, pod podRef, ok bool) {
	if !servicesNet.Contains(a) && !podsNet.Contains(a) || p.Sess == nil {
		return s, pod, false
	}
	for _, again := range []bool{false, true} {
		n := networkOf(p.Deps, home(p), again)
		if s, ok = n.svcs[a]; ok {
			return s, pod, true
		}
		if pod, ok = n.pods[a]; ok {
			return s, pod, true
		}
	}
	return s, pod, false
}

// within is a program in a pod, for which its own address is home.
func (x podRef) within(p *shell.Proc) *shell.Proc {
	s, ok := podSpec(p, x.ns, x.name, "")
	if !ok {
		return nil
	}
	b := box.OpenPod(p.Deps, p.Sess, s)
	return &shell.Proc{Sys: b.Shell(shell.Options{Sess: p.Sess}).Sys(), Getenv: func(string) string { return "" }}
}

// leadsTo is where a port of an address of the cluster's network leads to.
func leadsTo(p *shell.Proc, a netip.Addr, port int) (q *shell.Proc, to netip.AddrPort, ok bool) {
	s, pod, ok := inCluster(p, a)
	if !ok {
		return nil, to, false
	}
	if s.ports != nil {
		target, open := s.ports[port]
		switch {
		case !open:
			return nil, to, false
		case s.head:
			return p, netip.AddrPortFrom(world.Peers(box.Home(p.Deps).Machine)[7].IP, 6443), true
		case len(s.pods) == 0:
			return nil, to, false
		}
		pod = s.pods[int(p.Now().UnixNano()/1000)%len(s.pods)]
		var err error
		if port, err = strconv.Atoi(target); err != nil {
			port = pod.named[target]
		}
	}
	if q = pod.within(p); q == nil || port == 0 {
		return nil, to, false
	}
	return q, netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), uint16(port)), true //nolint:gosec // a port
}

// clusterOpen says whether there is an answer from a port in the cluster's network, and joinCluster connects to it.
func clusterOpen(p *shell.Proc, a netip.Addr, port int) bool {
	q, to, ok := leadsTo(p, a, port)
	if !ok {
		return false
	}
	if q == p {
		return true
	}
	_, ok = socketAt(q, to.Addr(), int(to.Port()), false)
	return ok
}

func joinCluster(ctx context.Context, p *shell.Proc, a netip.Addr, port int) (net.Conn, netErr) {
	q, to, ok := leadsTo(p, a, port)
	if !ok {
		return nil, refused
	}
	return join(ctx, q, to.Addr(), int(to.Port()))
}
