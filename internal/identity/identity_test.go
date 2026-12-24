package identity

import (
	"net/netip"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/story"
)

func TestSameSeedSameMachineAndDifferentSeedsDiffer(t *testing.T) {
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	a, b := New(Seed("one"), "", netip.Addr{}, at), New(Seed("one"), "", netip.Addr{}, at)
	if !reflect.DeepEqual(a, b) {
		t.Fatal("one seed gave two machines")
	}
	c := New(Seed("two"), "", netip.Addr{}, at)
	if a.MachineID == c.MachineID || a.GPUs[0].UUID == c.GPUs[0].UUID || a.Serial == c.Serial {
		t.Fatal("two seeds share identifiers")
	}
	if a.Uptime(at) < 19*24*time.Hour {
		t.Fatalf("uptime %s", a.Uptime(at))
	}
}

// NVIDIA's UUIDs have the shape but not the version and variant of the usual kind, and eight that did would be odd.
func TestGPUUUIDs(t *testing.T) {
	v4 := 0
	for _, g := range New(Seed("one"), "", netip.Addr{}, time.Now()).GPUs {
		if !regexp.MustCompile(`^GPU-[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`).MatchString(g.UUID) {
			t.Error(g.UUID)
		}
		if g.UUID[18] == '4' && strings.IndexByte("89ab", g.UUID[23]) >= 0 {
			v4++
		}
	}
	if v4 > 2 {
		t.Errorf("%d of 8 look like version 4", v4)
	}
}

// The server cannot run what came out after it was started.
func TestVLLMIsOlderThanTheBoot(t *testing.T) {
	seen := map[string]bool{}
	for i := range 40 {
		m := New(Seed{byte(i)}, "", netip.Addr{}, time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC))
		if !m.Versions.VLLMBuilt.Before(m.Boot) || m.Boot.Sub(m.Versions.VLLMBuilt) > 30*24*time.Hour {
			t.Errorf("vLLM %s of %s on a machine started %s", m.Versions.VLLM, m.Versions.VLLMBuilt, m.Boot)
		}
		seen[m.Versions.VLLM] = true
	}
	if len(seen) < 3 {
		t.Errorf("only %v", seen)
	}
}

// The address says nothing of the name, and neighbours do not share one.
func TestAddresses(t *testing.T) {
	last := map[byte]bool{}
	for i := range 60 {
		m := New(Seed{byte(i)}, "", netip.Addr{}, time.Now())
		seen := map[netip.Addr]bool{m.PrivateIP: true, m.Gateway: true, m.WinIP: true}
		for j := range 6 {
			for _, a := range []netip.Addr{m.Neighbour(j + 1), m.Server(j)} {
				if seen[a] {
					t.Fatalf("seed %d: %s twice", i, a)
				}
				seen[a] = true
			}
		}
		last[m.PrivateIP.As4()[3]] = true
	}
	if len(last) < 25 {
		t.Errorf("only %d last bytes", len(last))
	}
}

func TestNamesTheOperatorChose(t *testing.T) {
	m := Named(Seed("one"), "", netip.Addr{}, time.Now(), story.Options{Hostname: "Box-007", Domain: "example.lan", WinHostname: "front", WinDomain: "SHOP", Organisation: "Example Holdings"})
	if m.FQDN() != "box-007.example.lan" || m.WinHostname != "FRONT" || m.WinDomain != "SHOP" || m.WinDNSDomain != "shop.example.lan" && m.WinDNSDomain != "shop.lan" || m.Story.Organisation != "Example Holdings" {
		t.Errorf("%s %s %s %s %s", m.FQDN(), m.WinHostname, m.WinDomain, m.WinDNSDomain, m.Story.Organisation)
	}
	if n := m.Story.Node(1); !strings.HasPrefix(n, "box-0") || n == m.Hostname {
		t.Errorf("neighbour %s", n)
	}
}
