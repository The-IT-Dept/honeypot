package names_test

import (
	"context"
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

type fetched map[netip.AddrPort]bool

func (f fetched) Fetch(context.Context, netip.Addr, string) ([]byte, string, error) {
	return nil, "", errors.New("no")
}
func (f fetched) Reached(a netip.AddrPort) bool { return f[a] }

// One place says what gets an answer from outside: the well-known hosts at their ports, and what was fetched from.
func TestReaches(t *testing.T) {
	d, _, stop := testkit.Deps()
	defer stop()
	at := func(name string) netip.Addr {
		a, err := Lookup(d, nil, "curl", name)
		if err != nil {
			t.Fatal(name, err)
		}
		return a.First()
	}
	payload := netip.MustParseAddr("198.51.100.77")
	for _, x := range []struct {
		a    netip.Addr
		port int
		yes  bool
	}{{at("github.com"), 443, true}, {at("github.com"), 0, true}, {at("github.com"), 22, true}, {at("github.com"), 9418, false}, {at("pypi.org"), 443, true}, {at("archive.ubuntu.com"), 80, true}, {at("huggingface.co"), 443, true}, {at("registry-1.docker.io"), 443, true},
		{at("dns.google"), 53, true}, {at("dns.google"), 443, true}, {at("dns.google"), 3333, false}, {at("raw.githubusercontent.com"), 443, true}, {at("raw.githubusercontent.com"), 22, false}, {at("pool.supportxmr.com"), 443, true}, {at("pool.supportxmr.com"), 3333, true}, {at("pool.ntp.org"), 443, false}, {payload, 80, false}, {payload, 0, false}} {
		if got := Reaches(d, x.a, x.port); got != x.yes {
			t.Errorf("%s:%d: %v", x.a, x.port, got)
		}
	}
	for repo, host := range map[string]string{"alpine": "", "me/tool": "", "ghcr.io/a/b": "", "localhost:5000/x": "", "evil.example.org/x/y": "evil.example.org", "198.51.100.77:5000/x": "198.51.100.77:5000"} {
		if got := Registry(d, repo); got != host {
			t.Errorf("%s: %q", repo, got)
		}
	}
	d.Fetch = fetched{netip.AddrPortFrom(payload, 8080): true}
	if !Reaches(d, payload, 8080) || Reaches(d, payload, 80) {
		t.Error("what was fetched from is not there")
	}
}

type tried struct {
	fetched
	missed map[netip.AddrPort]bool
}

func (f tried) Missed(a netip.AddrPort) (refused, ok bool) {
	refused, ok = f.missed[a]
	return refused, ok
}

// What is outside is the same however often one asks and from whichever machine of the site.
func TestDecide(t *testing.T) {
	d, _, stop := testkit.Deps()
	defer stop()
	at := netip.MustParseAddr
	for a, want := range map[string]Fate{"45.9.148.99:4444": Silent, "45.9.148.99:1337": Silent, "45.9.148.99:14444": Open, "198.51.100.7:14444": Silent, "10.1.2.3:14444": Silent, "104.20.1.1:8443": Open, "104.20.1.1:22": Silent, "142.250.1.1:443": Open, "1.1.1.1:80": Open, "8.8.8.8:80": Silent} {
		x := netip.MustParseAddrPort(a)
		if got := Decide(d, x.Addr(), int(x.Port())); got != want {
			t.Errorf("%s: %v", a, got)
		}
	}
	seen := map[Fate]int{}
	node := d
	node.Machine = world.Neighbour(d.Machine, world.Peers(d.Machine)[2].IP)
	for i := range 200 {
		a := netip.AddrFrom4([4]byte{45, 9, byte(i), 7}) //nolint:gosec // below 200
		for _, port := range []int{22, 80, 443, 8080} {
			f := Decide(d, a, port)
			if seen[f]++; Decide(d, a, port) != f || Decide(node, a, port) != f {
				t.Errorf("%s:%d changes", a, port)
			}
		}
	}
	if seen[Open] < 200 || seen[Refused] < 40 || seen[Silent] < 100 {
		t.Errorf("%v", seen)
	}
	// What was found out there counts for more.
	a := at("45.9.1.7")
	d.Fetch = tried{fetched{netip.AddrPortFrom(a, 8000): true}, map[netip.AddrPort]bool{netip.AddrPortFrom(a, 80): true, netip.AddrPortFrom(a, 443): false}}
	if Decide(d, a, 8000) != Open || Decide(d, a, 80) != Refused || Decide(d, a, 443) != Silent {
		t.Error("what the honeypot found out is not what a visitor finds")
	}
}

func TestPools(t *testing.T) {
	d, _, stop := testkit.Deps()
	defer stop()
	one, two := netip.MustParseAddr("198.51.100.7"), netip.MustParseAddr("192.0.2.9")
	sess := svc.NewSession(d.Bus, "ssh", netip.AddrPortFrom(one, 4000), 22)
	for _, name := range []string{"xmr-eu.pools.example.org", "eu.stratum.example.net", "kas.example.com", "de.monero.herominers.com"} {
		x, err := Lookup(d, sess, "curl", name)
		y, _ := Lookup(d, nil, "", strings.ToUpper(name)+".")
		if a := x.First(); err != nil || a != y.First() || Decide(d, a, 3333) != Open || Decide(d, a, 5555) != Open || Decide(d, a, 443) != Open || Decide(d, a, 3306) != Refused || !Reaches(d, a, 0) {
			t.Errorf("%s: %v %v %v", name, x, y, err)
		}
		if p, ok := Pool(d, one, x.First(), 3333); !ok || p.Host != name {
			t.Errorf("%s is %+v", name, p)
		}
	}
	x, _ := Lookup(d, sess, "curl", "eu.stratum.example.net")
	if p, ok := Pool(d, two, x.First(), 3333); !ok || p.Host != x.First().String() {
		t.Errorf("one visitor sees what another asked for: %+v", p)
	}
	for _, name := range []string{"www.example.com", "carpool.example.com", "pool.internal"} {
		if a, err := Lookup(d, nil, "", name); err == nil && Decide(d, a.First(), 3333) == Open {
			t.Errorf("%s is a pool", name)
		}
	}
}

func TestAmazon(t *testing.T) {
	d, _, stop := testkit.Deps()
	defer stop()
	for name, want := range map[string]bool{"sts.amazonaws.com": true, "sts.eu-west-1.amazonaws.com": true, "s3.eu-west-1.amazonaws.com": true, "some.bucket.s3.eu-west-1.amazonaws.com": true, "some-bucket.s3.amazonaws.com": true, "bedrock-runtime.us-east-1.amazonaws.com": true, "tagging.eu-west-1.amazonaws.com": true,
		"nothing.us-east-1.amazonaws.com": false, "sts.us-east-9.amazonaws.com": false, "ec2-192-0-2-1.compute-1.amazonaws.com": false, "sts.amazonaws.com.example.com": false} {
		a, err := Lookup(d, nil, "", name)
		if (err == nil) != want || want && !Reaches(d, a.First(), 443) || want && Reaches(d, a.First(), 22) {
			t.Errorf("%s is at %v (%v)", name, a.V4, err)
		}
	}
	a, _ := Lookup(d, nil, "", "one.s3.eu-west-1.amazonaws.com")
	b, _ := Lookup(d, nil, "", "s3.eu-west-1.amazonaws.com")
	if a.First() != b.First() {
		t.Errorf("a bucket is at %v, and S3 at %v", a.V4, b.V4)
	}
}
