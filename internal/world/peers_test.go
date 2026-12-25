package world_test

import (
	"crypto/x509"
	"path"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/certs"
	"github.com/the-it-dept/honeypot/internal/world"
)

// TestNeighbours builds every other machine of the site, reads all its files and looks at what its role gives it.
func TestNeighbours(t *testing.T) {
	first := machine("neighbours", "b300")
	open := map[string][]int{"gpu": {10250, 6818}, "bastion": {3128}, "monitor": {3000, 9090, 9093}, "head": {53, 2379, 5000, 5432, 6443, 6817}, "storage": {111, 2049, 9000}, "git": {80, 443, 5000}}
	runs := map[string]string{"gpu": "slurmd", "bastion": "squid", "monitor": "prometheus", "head": "slurmctld", "storage": "minio", "git": "puma"}
	for i, h := range world.Hosts(first) {
		m := world.Neighbour(first, h.IP)
		if m == nil || m.Hostname != h.Name {
			t.Fatalf("%s is %v", h.Name, m)
		}
		if i == 0 {
			continue
		}
		if !slices.Equal(world.Hosts(m), world.Hosts(first)) {
			t.Errorf("%s has other hosts than the first machine", h.Name)
		}
		f := view(t, m)
		readAll(t, f)
		if read(t, f, "/etc/hostname") != h.Name+"\n" || strings.TrimSpace(read(t, f, "/etc/machine-id")) == first.MachineID || !strings.Contains(read(t, f, "/etc/hosts"), first.PrivateIP.String()) {
			t.Errorf("%s has another's /etc", h.Name)
		}
		has := func(s string) bool {
			for _, p := range world.Processes(m, now) {
				if strings.Contains(p.Args, s) {
					return true
				}
			}
			return false
		}
		if !has("sshd") || !has(runs[m.Role]) || has("VLLM::Worker") || m.Role != "gpu" && (len(m.GPUs) > 0 || world.Open(first, h.IP, 6818)) {
			t.Errorf("%s (%s) runs other things than its role says", h.Name, m.Role)
		}
		onlyOn := map[string]string{"/export": "storage", "/etc/gitlab/gitlab-secrets.json": "git", "/var/log/squid/access.log": "bastion", "/etc/alertmanager/alertmanager.yml": "monitor", "/vllm-workspace": "nobody", path.Dir(world.ShareMount(m)[strings.LastIndexByte(world.ShareMount(m), ' ')+1:]): "nobody"}
		for name, role := range onlyOn {
			if m.Role == "gpu" || name == "/mnt" || name == "/srv" {
				continue
			}
			if _, err := f.Stat(name); (err == nil) != (role == m.Role) {
				t.Errorf("%s (%s) and %s: %v", h.Name, m.Role, name, err)
			}
		}
		if slices.ContainsFunc(world.Mounts(m), func(x world.Mount) bool { return x.Target == "/export" }) != (m.Role == "storage") {
			t.Errorf("%s (%s) has the wrong disks", h.Name, m.Role)
		}
		if has("{") {
			t.Errorf("%s (%s): a command line has a word that nothing replaced", h.Name, m.Role)
		}
		if l, _ := f.ReadDir("/export/backup/etcd"); m.Role == "storage" && (len(l) != 7 || now.Sub(l[6].MTime) > 29*time.Hour || l[6].MTime.After(now)) {
			t.Errorf("the last backup is not last night's: %v", l)
		}
		for _, port := range append(open[m.Role], 22, 9100) {
			if !world.Open(first, h.IP, port) {
				t.Errorf("%s (%s): port %d is closed", h.Name, m.Role, port)
			}
		}
	}
}

// The certificate of the API server is for the machine that every kubeconfig names, and etcd's for the same one.
func TestTheCertificatesAreForTheHeadNode(t *testing.T) {
	m := machine("neighbours", "b300")
	head := world.Peers(m)[world.Head]
	for _, name := range []string{"apiserver", "etcd/server", "etcd/peer"} {
		der, err := certs.PKIOf(m).Cert(name)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		for _, h := range []string{head.Name, head.IP.String()} {
			if err := c.VerifyHostname(h); err != nil {
				t.Errorf("%s: %v", name, err)
			}
		}
		if c.VerifyHostname(m.Hostname) == nil {
			t.Errorf("%s is for %s as well", name, m.Hostname)
		}
	}
}
