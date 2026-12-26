package hostkey

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
)

func machine(seed string) *identity.Machine {
	return identity.New(identity.Seed(seed), "b300", netip.Addr{}, time.Now())
}

// files are the public files by name.
func files(t *testing.T, m *identity.Machine) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, k := range Kinds {
		s, err := PublicFile(m, k)
		if err != nil {
			t.Fatal(err)
		}
		out["ssh_host_"+k+"_key.pub"] = s
	}
	return out
}

func TestKeysAreStableAndPrivate(t *testing.T) {
	a := files(t, machine("a"))
	clear(cache)
	again, b := files(t, machine("a")), files(t, machine("b"))
	if s, err := LikeRSA(machine("a")); err != nil || len(s) != len(a["ssh_host_rsa_key.pub"]) {
		t.Errorf("a line of the RSA key has %d characters and not %d", len(a["ssh_host_rsa_key.pub"]), len(s))
	}
	for f, k := range a {
		if k != again[f] {
			t.Errorf("%s changed: a restart would tell attackers this is not the host they knew", f)
		}
		if k == b[f] {
			t.Errorf("%s is the same for two seeds", f)
		}
		if !strings.HasSuffix(k, " root@"+machine("a").Hostname+"\n") {
			t.Errorf("%s: %s", f, k)
		}
	}
	if len(a) != 3 || !strings.HasPrefix(a["ssh_host_rsa_key.pub"], "ssh-rsa ") {
		t.Errorf("%v", a)
	}
}

// A new Go release must not change the keys, or every install would seem to be replaced at its next update.
func TestKeysDoNotDependOnGo(t *testing.T) {
	got := files(t, machine("golden"))
	for f, want := range golden {
		if !strings.Contains(got[f], want) {
			t.Errorf("%s is now %s", f, got[f])
		}
	}
}

var golden = map[string]string{
	"ssh_host_rsa_key.pub":     "MBI+phFRvQNeYHduzuP6Hh+U= ",
	"ssh_host_ecdsa_key.pub":   "KnPaaLkRobvplStPju84k0ysvWyJvbKk6s3bxtRD390= ",
	"ssh_host_ed25519_key.pub": "IHNGfrNRwHgMtYcbl6RGw8iluPFAxXM+fKUtOWk/eOpv ",
}
