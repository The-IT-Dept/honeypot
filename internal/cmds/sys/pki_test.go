package sys

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/access"
	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
	"github.com/the-it-dept/honeypot/internal/xcrypto/hostkey"
	"github.com/the-it-dept/honeypot/internal/xcrypto/prime"
)

// The first to log in at a machine waits for its RSA key, and does not pay for it.
func TestHostKeysAreNobodysWork(t *testing.T) {
	away, back := 0, 0
	ctx := budget.WithRest(t.Context(), nil, func() func() { away++; return func() { back++ } })
	m := identity.New(identity.Seed("nobody"), "b300", netip.Addr{}, testkit.Now)
	for range 2 {
		if hostKeys(ctx, m); !hostkey.Has(m) || away != 1 || back != 1 {
			t.Errorf("the keys are there: %v, away %d times and back %d", hostkey.Has(m), away, back)
		}
	}
}

// The names of the control plane's keys cost none of them, by whatever way somebody lists them; and once they are there,
// the sizes are those of what is in them, and each certificate goes with its key.
func TestListingTheKeysOfTheCluster(t *testing.T) {
	b := newSeat(t)
	m := identity.New(identity.Seed("listing"), "b300", netip.MustParseAddr("203.0.113.10"), testkit.Now.Add(-48*time.Hour))
	head := world.Neighbour(m, world.Peers(m)[world.Head].IP)
	b.d.Machine, b.d.Homes, b.d.Access = head, vfs.NewHomes(world.Build(head, testkit.Now), 16), access.New(access.Options{})
	t.Cleanup(func() { box.Forget(b.d) })
	defer prime.Recall(nil)
	b.run("true")
	prime.Recall(nil)
	const dir = "/etc/kubernetes/pki"
	for _, line := range []string{"ls " + dir, "ls -1p " + dir, "ls -aF -R /etc/kubernetes", "ls -t " + dir, "find /etc/kubernetes -name '*.key'", "find / -xdev -name '*.crt' -type f -perm 644", "echo " + dir + "/*.key", "cd " + dir + " && compgen -f c",
		"test -e " + dir + "/ca.key && test -r " + dir + "/ca.key", "for f in " + dir + "/*; do [ -f $f ] && echo $f; done", "stat -c '%n %U %a %Y' " + dir + "/ca.key", "python3 -c 'import os; print(os.listdir(\"" + dir + "\"))'",
		"perl -e 'opendir(D, \"" + dir + "\"); print join(\" \", readdir D)'", "chmod 600 " + dir + "/sa.key; ls " + dir, "ls -l /etc/ssh; stat -c '%s %n is no cage' /etc/ssh/ssh_host_rsa_key"} {
		if s := b.run(line); !strings.Contains(s, "ca") && !strings.Contains(line, "test -e") {
			t.Errorf("%s: %s", line, clip(s, 300))
		}
		if l := prime.Grown(); l != nil {
			t.Errorf("%s has made keys: %d primes", line, len(l))
		}
	}
	b.run("python3 -m http.server 8123 -d " + dir + " & sleep 1; curl -s http://127.0.0.1:8123/ | grep ca.key; kill %1")
	if l := prime.Grown(); l != nil {
		t.Errorf("a list of names has made keys: %d primes", len(l))
	}
	s := b.run("cd /etc/kubernetes; for f in pki/* pki/etcd/* *.conf /etc/ssh/ssh_host_rsa_key*; do [ -d $f ] || echo $f $(stat -c %s $f) $(cat $f | wc -c) $(ls -l $f | awk '{print $5}') $(find $f -size -100k -printf %s); done")
	if n := strings.Count(s, "\n"); n != 29 {
		t.Errorf("%d files in\n%s", n, s)
	}
	for l := range strings.Lines(s) {
		if f := strings.Fields(l); len(f) != 5 || f[1] != f[2] || f[1] != f[3] || f[1] != f[4] || f[1] == "0" {
			t.Errorf("the sizes differ: %s", l)
		}
	}
	b.has("grep -rl 'PRIVATE KEY' /etc", "/etc/ssh/ssh_host_rsa_key\n", "/etc/ssh/ssh_host_ed25519_key\n", dir+"/ca.key\n") // the usual way to look for them
	for _, n := range []string{"ca", "apiserver", "front-proxy-client", "etcd/server"} {
		s := b.run(fmt.Sprintf("cd %s; openssl x509 -noout -modulus -in %s.crt; openssl rsa -noout -modulus -in %[2]s.key", dir, n))
		if l := strings.Split(strings.TrimSpace(s), "\n"); len(l) != 2 || l[0] != l[1] || !strings.HasPrefix(l[0], "Modulus=") {
			t.Errorf("%s: %s", n, s)
		}
	}
	if s := b.run("cd " + dir + "; openssl verify -CAfile ca.crt apiserver.crt apiserver-kubelet-client.crt; openssl verify -CAfile etcd/ca.crt etcd/peer.crt"); strings.Count(s, ": OK") != 3 {
		t.Error(s)
	}
}
