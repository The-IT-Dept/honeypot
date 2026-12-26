package world_test

import (
	"crypto/x509"
	"encoding/pem"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/cluster"
)

// A site grew in an order: its machines, then their cluster and its certificates, and one after the other the machines
// in it. No file that somebody wrote there is older than the disk that it is on.
func TestTheSiteGrewInOrder(t *testing.T) {
	now := time.Now()
	for _, seed := range []string{"grew-a", "grew-b", "grew-c"} {
		m := identity.New(identity.Seed(seed), "", netip.Addr{}, now)
		made := world.ClusterMade(m)
		joined := map[time.Time]string{}
		for _, h := range world.Peers(m)[:10] {
			n := world.Neighbour(m, h.IP)
			if !n.Installed.Before(made) || !n.Installed.Before(n.Boot) {
				t.Errorf("%s: %s was installed at %v and started at %v, the cluster is of %v", seed, h.Name, n.Installed, n.Boot, made)
			}
			if at := world.Joined(n); at.Before(made) || joined[at] != "" {
				t.Errorf("%s: %s and %s joined at %v", seed, h.Name, joined[at], at)
			} else if world.NodeOf(m, h.Name) != nil {
				joined[at] = h.Name
			}
		}
		x, _ := cluster.Find("", "nodes")
		for _, o := range cluster.Base(m, now, x) {
			if at := world.Joined(world.NodeOf(m, o.Name)).UTC().Format(time.RFC3339); !strings.Contains(web.Compact.JSON(o.Obj), `"creationTimestamp":"`+at) {
				t.Errorf("%s: the cluster has %s otherwise than since %s", seed, o.Name, at)
			}
		}
		n := world.Neighbour(m, world.Peers(m)[world.Head].IP)
		f := vfs.NewHomes(world.Build(n, now), 1).For("x").As(0, 0)
		for _, p := range []string{"/etc/passwd", "/etc/shadow", "/etc/fstab", "/etc/machine-id", "/etc/netplan/01-netcfg.yaml", "/etc/ssh/ssh_host_ed25519_key", "/etc/kubernetes/kubelet.conf"} {
			if i, err := f.Stat(p); err != nil || i.MTime.Before(n.Installed) || i.MTime.Nanosecond() == 0 {
				t.Errorf("%s: %s of %v on a disk of %v: %v", seed, p, i.MTime, n.Installed, err)
			}
		}
		if i, err := f.Stat("/etc/pam.d/su"); err != nil || i.Born().Before(n.Installed) || i.Changed().Before(n.Installed) || !i.MTime.Before(n.Installed) {
			t.Errorf("%s: a file of a package was there before the disk: %v", seed, err)
		}
		b, _ := f.ReadFile("/etc/kubernetes/pki/ca.crt")
		if p, _ := pem.Decode(b); p == nil {
			t.Errorf("%s: no certificate: %s", seed, b)
		} else if c, err := x509.ParseCertificate(p.Bytes); err != nil || c.NotBefore.After(made) || c.NotBefore.Before(made.Add(-time.Hour)) {
			t.Errorf("%s: the cluster's authority is of %v, %v", seed, c.NotBefore, err)
		}
	}
}
