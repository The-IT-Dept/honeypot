package world_test

import (
	"archive/tar"
	"compress/gzip"
	"crypto/x509"
	"errors"
	"io"
	"path"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/certs"
	"github.com/the-it-dept/honeypot/internal/vfs"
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
		for _, name := range []string{"/etc/passwd", "/etc/shadow", "/etc/group", "/etc/sudoers.d/90-cloud-init-users", "/etc/update-motd.d/00-header", "/var/spool/cron/crontabs/root"} {
			b, err := f.ReadFile(name)
			if m.Serves() && regexp.MustCompile("nvidia|docker").Match(b) || m.Role == "gpu" && err != nil {
				t.Errorf("%s (%s): %s is of a machine with GPUs, or not there: %v", h.Name, m.Role, name, err)
			}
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

// The backups on the file server are what their names say, of the releases that run.
func TestBackups(t *testing.T) {
	m := machine("neighbours", "b300")
	p := world.Peers(m)
	nas, head := view(t, world.Neighbour(m, p[world.Storage].IP)), view(t, world.Neighbour(m, p[world.Head].IP))
	open := func(dir string) *vfs.File {
		l, err := nas.ReadDir("/export/backup/" + dir)
		if err != nil || len(l) != 7 {
			t.Fatal(l, err)
		}
		f, err := nas.Open(l[6].Path)
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	z, names := tar.NewReader(io.NewSectionReader(open("gitlab"), 0, 1<<62)), ""
	for {
		h, err := z.Next()
		if err != nil {
			if !errors.Is(err, io.EOF) {
				t.Error(err)
			}
			break
		}
		if names += h.Name + "\n"; h.Name == "backup_information.yml" {
			if b, _ := io.ReadAll(z); !strings.Contains(string(b), ":gitlab_version: "+world.GitLabVersion(m)+"\n") {
				t.Errorf("%s", b)
			}
		}
		if !strings.HasSuffix(h.Name, ".gz") {
			continue
		}
		g, err := gzip.NewReader(z)
		if err != nil {
			t.Fatal(h.Name, err)
		}
		if h.Name == "db/database.sql.gz" {
			b, err := io.ReadAll(g)
			if s := string(b); err != nil || !strings.Contains(s, "\nCOPY public.users (id, email, ") || !strings.Contains(s, "\t"+world.Staff(m)[1]+"\tactive\t0\n") || !strings.HasSuffix(s, "PostgreSQL database dump complete\n--\n\n") {
				t.Errorf("%v: the dump is\n%.3000s", err, s)
			}
			continue
		}
		for in := tar.NewReader(io.LimitReader(g, 1<<20)); ; { // all of it would be gigabytes
			f, err := in.Next()
			if err != nil {
				if !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
					t.Error(h.Name, err)
				}
				break
			}
			if !strings.HasPrefix(f.Name, "./") {
				t.Errorf("%s in %s", f.Name, h.Name)
			}
		}
	}
	if !strings.Contains(names, "db/database.sql.gz\nrepositories/\nrepositories/@hashed/") || !strings.HasSuffix(names, "ci_secure_files.tar.gz\n") {
		t.Error(names)
	}
	g, err := gzip.NewReader(io.NewSectionReader(open("mlflow"), 0, 1<<62))
	if err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 300)
	_, _ = io.ReadFull(g, b)
	v := regexp.MustCompile(`(?s)Package: postgresql-16\n.*?Version: (\S+)`).FindStringSubmatch(read(t, head, "/var/lib/dpkg/status"))
	if v == nil || !strings.Contains(string(b), "(Ubuntu "+v[1]+")") {
		t.Errorf("%q dumped by another release: %s", v, b)
	}
}
