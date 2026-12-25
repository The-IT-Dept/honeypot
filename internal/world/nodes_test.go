package world

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/vfs"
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
