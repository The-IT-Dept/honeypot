package world

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/certs"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/testkit/raced"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/xcrypto/hostkey"
	"github.com/the-it-dept/honeypot/internal/xcrypto/prime"
)

func nodeFile(t *testing.T, m *identity.Machine, p string, now time.Time) string {
	t.Helper()
	n := builtFor(m, now)[p]
	return n
}

var built = map[string]map[string]string{}

// builtFor reads the small files of a machine's disk.
func builtFor(m *identity.Machine, now time.Time) map[string]string {
	if built[m.Hostname] != nil {
		return built[m.Hostname]
	}
	out := map[string]string{}
	Build(m, now).Each(func(p string, n *vfs.Node) {
		switch {
		case n.Gen != nil && (strings.HasPrefix(p, "/proc/") || strings.HasPrefix(p, "/etc/kubernetes")):
			out[p] = string(n.Gen(now))
		case n.Gen == nil:
			out[p] = string(n.Data) + n.Target
		}
	})
	built[m.Hostname] = out
	return out
}

// Each machine of the cluster has a disk, processes and ports of its own, and the same accounts and secrets.
func TestNodes(t *testing.T) {
	now := time.Now()
	m := identity.New(identity.Seed("nodes-test"), "", netip.Addr{}, now)
	worker, head := NodeOf(m, Peers(m)[2].Name), NodeOf(m, Peers(m)[7].Name)
	for _, h := range []int{5, 6, 8} {
		if NodeOf(m, Peers(m)[h].Name) != nil {
			t.Errorf("%s is in the cluster", Peers(m)[h].Name)
		}
	}
	for _, p := range []string{"/etc/hostname", "/etc/machine-id", "/proc/sys/kernel/random/boot_id", "/sys/class/dmi/id/product_uuid", "/etc/ssh/ssh_host_ed25519_key.pub", "/root/.bash_history"} {
		a, b, c := nodeFile(t, m, p, now), nodeFile(t, worker, p, now), nodeFile(t, head, p, now)
		if a == "" || b == "" || c == "" || a == b || b == c || a == c {
			t.Errorf("%s: %q %q %q", p, a, b, c)
		}
	}
	for _, p := range []string{"/etc/shadow", "/etc/munge/munge.key", "/etc/slurm/slurm.conf"} {
		if a := nodeFile(t, m, p, now); a != nodeFile(t, worker, p, now) {
			t.Errorf("%s differs", p)
		}
	}
	for _, x := range []struct {
		m    *identity.Machine
		p    string
		want bool
	}{{head, "/etc/kubernetes/pki/ca.key", true}, {head, "/etc/kubernetes/manifests/etcd.yaml", true}, {head, "/var/lib/etcd/member/snap/db", true}, {head, "/etc/dgx-release", false}, {head, "/usr/bin/nvidia-smi", false},
		{head, "/dev/nvidia0", false}, {worker, "/dev/nvidia0", true}, {worker, "/etc/kubernetes/pki/ca.key", false}, {worker, "/var/lib/etcd/member/snap/db", false}, {m, "/var/lib/etcd", false}} {
		if _, ok := builtFor(x.m, now)[x.p]; ok != x.want && (!x.want || !strings.HasSuffix(x.p, "/db")) {
			t.Errorf("%s on %s: %v", x.p, x.m.Hostname, ok)
		}
	}
	for port, on := range map[string]*identity.Machine{":192B ": head, ":094B ": head, ":1AA1 ": head, ":1AA2 ": worker, ":280A ": worker} { // 6443, 2379, 6817, 6818, 10250
		if s := nodeFile(t, on, "/proc/self/net/tcp", now) + nodeFile(t, on, "/proc/self/net/tcp6", now); !strings.Contains(s, port) {
			t.Errorf("%s does not listen on%s\n%s", on.Hostname, port, s)
		}
	}
	names := map[string]string{}
	for _, x := range []*identity.Machine{m, worker, head} {
		pids := map[int]string{}
		for _, p := range Processes(x, now) {
			if o := pids[p.PID]; o != "" {
				t.Errorf("%s: %d is %q and %q", x.Hostname, p.PID, o, p.Args)
			}
			pids[p.PID] = p.Args
			names[x.Hostname] += p.Args + "\n"
		}
	}
	if s := names[head.Hostname]; !strings.Contains(s, "\nkube-apiserver ") || !strings.Contains(s, "\netcd ") || strings.Contains(s, "nvidia") || strings.Contains(s, "slurmd ") {
		t.Error("the control plane runs\n" + s)
	}
	for _, x := range []*identity.Machine{m, worker, head} { // each has a way to every other's pods, and none by flannel to its own
		routes := nodeFile(t, x, "/proc/net/route", now) + nodeFile(t, x, "/proc/self/net/route", now)
		own, l := PodRoutes(x), strings.Count(routes, "flannel.1\t")
		if len(own) != 6 || l == 0 || l%len(own) != 0 {
			t.Errorf("%s: %d ways to the pods of %d nodes\n%s", x.Hostname, l, len(own), routes)
		}
	}
	Build(head, now).Each(func(p string, n *vfs.Node) { // kubeadm wrote them when it made the cluster
		if strings.HasPrefix(p, "/etc/kubernetes/") && n.MTime.Before(m.Installed) {
			t.Errorf("%s is of %s, before the machine", p, n.MTime)
		}
	})
	if hosts := nodeFile(t, worker, "/etc/hosts", now); !strings.Contains(hosts, m.PrivateIP.String()+" "+m.FQDN()) || strings.Contains(hosts, worker.PrivateIP.String()) {
		t.Error(hosts)
	}
}

// Nobody waits for an RSA key before he reads one: a machine is made without any, and says how long the files are that
// have a key of the server's in them.
func TestMachinesAreMadeWithoutKeys(t *testing.T) {
	now := time.Now()
	m := identity.New(identity.Seed("no-keys"), "", netip.Addr{}, now)
	defer prime.Recall(nil)
	prime.Recall(nil)
	for _, h := range []int{2, Bastion, Head, Git} {
		n := Neighbour(m, Peers(m)[h].IP)
		f := vfs.NewOverlay(Build(n, now), vfs.DefaultLimits).As(0, 0)
		size := map[string]int64{}
		for _, p := range []string{"/etc/ssh/ssh_host_rsa_key", "/etc/ssh/ssh_host_rsa_key.pub", "/etc/ssh/ssh_host_ecdsa_key"} {
			i, err := f.Stat(p)
			if err != nil {
				t.Fatal(err)
			}
			size[p] = i.Len()
		}
		for _, d := range []string{"/etc/kubernetes/pki", "/var/lib/kubelet/pki", "/etc/gitlab/ssl", "/usr/local/share/ca-certificates"} {
			_, _ = f.ReadDir(d)
		}
		if l := prime.Grown(); l != nil {
			t.Errorf("%s took %d primes", n.Hostname, len(l))
		}
		if h != Bastion {
			continue
		}
		for p, want := range size {
			if b, err := f.ReadFile(p); err != nil || int64(len(b)) != want {
				t.Errorf("%s has %d bytes and says %d: %v", p, len(b), want, err)
			}
		}
		if prime.Grown() == nil {
			t.Error("no key was made")
		}
	}
}

// After Prepare there is nothing left to look for in what a visitor finds on the control plane.
func TestPrepare(t *testing.T) {
	m := identity.New(identity.Seed("prepare"), "", netip.Addr{}, time.Now())
	defer prime.Recall(nil)
	prime.Recall(nil)
	pki, node := certs.PKIOf(m), Neighbour(m, Peers(m)[1].IP)
	pki.Prepare(func() bool { return true })
	siteAuthority(m).Prepare(func() bool { return true })
	certs.Of(node, certs.Kubelet).Prepare(func() bool { return true })
	if prime.Grown() == nil {
		t.Fatal("nothing was found")
	}
	for _, n := range []string{"admin", "super-admin", "controller-manager", "scheduler"} {
		_ = AdminConf(m, n)
	}
	if _, err := pki.Key("sa"); err != nil || SiteCA(m) == "" {
		t.Error(err)
	}
	if l := prime.Grown(); l != nil {
		t.Errorf("there is more to find: %d in all", len(l))
	}
	for _, n := range []*identity.Machine{m, node} {
		hostkey.Prepare(n, func() bool { return true })
		if !hostkey.Has(n) || !certs.Of(node, certs.Kubelet).Has() || !pki.HasKey("sa") || !pki.HasCert("ca") {
			t.Errorf("%s: the first who lists the directory still waits", n.Hostname)
		}
	}
	gone, cancel := context.WithCancel(t.Context())
	cancel()
	began := time.Now()
	if Prepare(gone, identity.New(identity.Seed("prepare/2"), "", netip.Addr{}, time.Now()), "more"); time.Since(began) > raced.Limit(5*time.Second) {
		t.Error("it goes on after the end")
	}
}

// Whoever comes for a key while the search for it rests does not wait as long as the last one took.
func TestTheSearchRestsShortly(t *testing.T) {
	rest := rests(t.Context())
	time.Sleep(2 * maxRest)
	began := time.Now()
	if !rest() {
		t.Error("it gave up")
	}
	if d := time.Since(began); d < maxRest || d > 5*maxRest {
		t.Errorf("it rested for %v", d)
	}
}
