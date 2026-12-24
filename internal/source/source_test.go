package source

import (
	"net/netip"
	"testing"
	"time"
)

func TestOneParty(t *testing.T) {
	for in, want := range map[string][2]string{
		"198.51.100.7":            {"198.51.100.7/32", "198.51.100.7/32"},
		"::ffff:198.51.100.7":     {"198.51.100.7/32", "198.51.100.7/32"},
		"2001:db8:1:2:3:4:5:6":    {"2001:db8:1:2::/64", "2001:db8:1::/48"},
		"fe80::1%eth0":            {"fe80::/64", "fe80::/48"},
		"2001:db8:1:ffff::ffff:1": {"2001:db8:1:ffff::/64", "2001:db8:1::/48"},
	} {
		a := netip.MustParseAddr(in)
		if n, w := Of(a).String(), Wide(a).String(); n != want[0] || w != want[1] {
			t.Errorf("%s is %s in %s", in, n, w)
		}
	}
}

func TestRate(t *testing.T) {
	r := NewRate(100, 10)
	a, b := Of(netip.MustParseAddr("198.51.100.7")), Of(netip.MustParseAddr("198.51.100.8"))
	n := 0
	for range 50 {
		if r.Allow(a) {
			n++
		}
	}
	if n < 10 || n > 15 || !r.Allow(b) {
		t.Errorf("%d of 50 at once", n)
	}
	if d := r.Take(b, 5, time.Second); d != 0 {
		t.Errorf("in debt of %v after 6 of 10", d)
	}
	if d := r.Take(b, 1000, time.Second); d < 900*time.Millisecond || d > time.Second {
		t.Errorf("in debt of %v, where a second is the most", d)
	}
}

func TestRateIsBounded(t *testing.T) {
	r := NewRate(1, 60)
	at := func(i int) netip.Prefix {
		return netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}), 32)
	}
	for i := range maxBuckets + 1 {
		r.Allow(at(i))
	}
	if len(r.m) != maxBuckets || r.Allow(at(maxBuckets+5)) || !r.Allow(at(5)) {
		t.Errorf("%d buckets", len(r.m))
	}
	for _, b := range r.m {
		b.last = time.Now().Add(-2 * time.Minute)
	}
	r.swept = time.Time{}
	if !r.Allow(at(maxBuckets+5)) || len(r.m) != 1 {
		t.Errorf("%d buckets after two minutes", len(r.m))
	}
}

func TestParse(t *testing.T) {
	for in, want := range map[string]string{"198.51.100.7": "198.51.100.7/32", "198.51.100.7/24": "198.51.100.0/24", "::ffff:198.51.100.7": "198.51.100.7/32", "2001:db8::1": "2001:db8::1/128",
		"fe80::1%eth0": "fe80::1/128", "2001:db8:1::/48": "2001:db8:1::/48", "": "", "example.test": "", "198.51.100.7/33": ""} {
		if p, err := Parse(in); (err == nil) != (want != "") || err == nil && p.String() != want {
			t.Errorf("%q: %v %v", in, p, err)
		}
	}
}
