package names_test

import (
	"errors"
	"net/netip"
	"strings"
	"testing"

	_ "github.com/the-it-dept/honeypot/internal/cmds/core"
	_ "github.com/the-it-dept/honeypot/internal/cmds/sys"
	"github.com/the-it-dept/honeypot/internal/event"
	. "github.com/the-it-dept/honeypot/internal/names"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/world"
)

func TestLookup(t *testing.T) {
	d, log, stop := testkit.Deps()
	m, sess := d.Machine, svc.NewSession(d.Bus, "ssh", netip.MustParseAddrPort("198.51.100.7:4000"), 22)
	for name, want := range map[string]string{"localhost": "127.0.0.1", "8.8.8.8": "8.8.8.8", "[::1]": "::1", "dns.google": "8.8.4.4", "One.One.One.One.": "1.0.0.1",
		m.Hostname: m.PrivateIP.String(), m.FQDN(): m.PrivateIP.String(), strings.ToUpper(m.WinHostname): m.WinIP.String(), m.WinHostname + "." + m.WinDNSDomain: m.WinIP.String(),
		world.Peers(m)[7].Name: world.Peers(m)[7].IP.String(), "myip.opendns.com": m.PublicIP.String(), "example.test": m.PublicIP.String(), "a.b.example.test": m.PublicIP.String()} {
		if a, err := Lookup(d, sess, "dig", name); err != nil || a.First().String() != want {
			t.Errorf("%s: %v %v, want %s", name, a, err, want)
		}
	}
	nameless := *m
	nameless.PublicIP = netip.Addr{}
	unknown := d
	unknown.Machine = &nameless
	if a, err := Lookup(unknown, sess, "dig", "myip.opendns.com"); !errors.Is(err, ErrUnreachable) {
		t.Errorf("without a public address: %v %v", a, err)
	}
	if a, err := Lookup(unknown, sess, "dig", "a.example.test"); err != nil || a.First() != m.PrivateIP {
		t.Errorf("own domain without a public address: %v %v", a, err)
	}
	for name, want := range map[string]error{"c2.somebody.xyz": ErrUnreachable, "notexample.test": ErrNotFound, "x." + m.Domain: ErrNotFound, "word": ErrNotFound, "a..b": ErrNotFound, "x.invalid": ErrNotFound, "": ErrNotFound,
		"1.2.3.999": ErrNotFound, strings.Repeat("a", 70) + ".com": ErrNotFound} {
		if a, err := Lookup(d, sess, "curl", name); !errors.Is(err, want) || a.First().IsValid() {
			t.Errorf("%q: %v %v, want %v", name, a, err, want)
		}
	}
	stop()
	seen := map[string]bool{}
	for _, e := range log.Events(event.DNSQuery) {
		seen[e.Host] = true
	}
	if len(seen) != 10 || !seen["c2.somebody.xyz"] {
		t.Errorf("recorded: %v", seen)
	}
}

func TestReverse(t *testing.T) {
	d, _, stop := testkit.Deps()
	defer stop()
	m := d.Machine
	if s := Reverse(d, m.PrivateIP); s != m.FQDN() {
		t.Error(s)
	}
	if s := Reverse(d, m.WinIP); s != strings.ToLower(m.WinHostname)+"."+m.WinDNSDomain {
		t.Error(s)
	}
	if s := Reverse(d, netip.MustParseAddr("8.8.8.8")); s != "dns.google" {
		t.Error(s)
	}
}

// The table is read once, at start, so a mistake in it would stop the honeypot there. No private address may be in it.
func TestKnown(t *testing.T) {
	if len(Known) < 150 {
		t.Errorf("%d names", len(Known))
	}
	for n, a := range Known {
		if len(a.V4) == 0 || !Valid(n) || n != strings.ToLower(n) {
			t.Errorf("%s: %+v", n, a)
		}
		for _, x := range append(a.V4, a.V6...) {
			if x.IsPrivate() || !x.IsGlobalUnicast() {
				t.Errorf("%s: %s", n, x)
			}
		}
	}
}

func FuzzLookup(f *testing.F) {
	d, _, stop := testkit.Deps()
	f.Cleanup(stop)
	for _, s := range []string{"a.b", "[::1%eth0]", "..", "\x00.com"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		a, err := Lookup(d, nil, "", s)
		if (err == nil) != a.First().IsValid() {
			t.Errorf("%q: %v %v", s, a, err)
		}
	})
}
