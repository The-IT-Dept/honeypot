package access

import (
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"
)

var (
	one = netip.MustParseAddr("198.51.100.7")
	two = netip.MustParseAddr("198.51.100.8")
)

func want(t *testing.T, what string, got, want bool) {
	t.Helper()
	if got != want {
		t.Errorf("%s: %v", what, got)
	}
}

func TestTheFirstPasswordIsTheRightOne(t *testing.T) {
	now := time.Now()
	p := New(Options{Now: func() time.Time { return now }})
	want(t, "first", p.Password(one, "root", "a", true), true)
	want(t, "second", p.Password(one, "root", "b", true), false)
	want(t, "first again", p.Password(one, "root", "a", true), true)
	want(t, "another user", p.Password(one, "admin", "b", true), true)
	want(t, "another source", p.Password(two, "root", "b", true), true)
	now = now.Add(23 * time.Hour)
	want(t, "the same day", p.Password(one, "root", "a", true), true)
	now = now.Add(23 * time.Hour)
	want(t, "a day after the last login", p.Password(one, "root", "b", true), false)
	now = now.Add(25 * time.Hour)
	want(t, "later", p.Password(one, "root", "b", true), true)
}

func TestAnIPv6NetworkIsOneSource(t *testing.T) {
	p := New(Options{})
	want(t, "first", p.Password(netip.MustParseAddr("2001:db8::1"), "root", "a", true), true)
	want(t, "a neighbour", p.Password(netip.MustParseAddr("2001:db8::ffff:2"), "root", "b", true), false)
	want(t, "another network", p.Password(netip.MustParseAddr("2001:db8:0:1::1"), "root", "b", true), true)
	want(t, "IPv4 in IPv6", p.Password(one, "root", "a", true) && p.Password(netip.MustParseAddr("::ffff:198.51.100.7"), "root", "a", true), true)
}

func TestKeys(t *testing.T) {
	p := New(Options{})
	want(t, "first", p.Key(one, "root", "k1", true), true)
	want(t, "second", p.Key(one, "root", "k2", true), false)
	want(t, "a password beside it", p.Password(one, "root", "a", true), true)
	p.AddKey(one, "root", "k3")
	want(t, "planted", p.Key(one, "root", "k3", true), true)
	want(t, "the first still", p.Key(one, "root", "k1", true), true)
	p.AddKey(two, "root", "k3")
	want(t, "not planted", p.Key(two, "root", "k4", true), false) // it would have been the first
}

func TestStrangeNames(t *testing.T) {
	p := New(Options{})
	for i, u := range []string{"a", "b", "c", "d"} {
		want(t, u, p.Password(one, u, "x", false), i < 3)
	}
	want(t, "the first three stay", p.Password(one, "a", "x", false), true)
	want(t, "a name the machine has", p.Password(one, "root", "x", true), true)
	want(t, "a key for a fourth", p.Key(one, "d", "k", false), false)
	p.Set(one, "d", "y") // useradd
	want(t, "one that was made", p.Password(one, "d", "y", true), true)
}

func TestChanges(t *testing.T) {
	p := New(Options{})
	p.Own("root", "bait")
	want(t, "first", p.Password(one, "root", "a", true), true)
	want(t, "the bait beside it", p.Password(one, "root", "bait", true), true)
	p.Set(one, "root", "new")
	want(t, "old", p.Password(one, "root", "a", true), false)
	want(t, "the bait after it", p.Password(one, "root", "bait", true), false)
	want(t, "new", p.Password(one, "root", "new", true), true)
	want(t, "elsewhere", p.Password(two, "root", "z", true), true)
	p.Lock(one, "root")
	want(t, "locked", p.Password(one, "root", "new", true), false)
	p.Forget(one, "root")
	want(t, "forgotten", p.Password(one, "root", "q", true) && !p.Password(one, "root", "r", true), true)
}

func TestRejectFirstAndAny(t *testing.T) {
	p := New(Options{RejectFirst: 2, Any: true})
	want(t, "1", p.Password(one, "root", "a", true), false)
	want(t, "2", p.Key(one, "root", "k", true), false)
	for i := range 100 {
		want(t, "later", p.Password(one, fmt.Sprint("u", i), fmt.Sprint(i), false) && p.Password(one, "root", fmt.Sprint(i), true) && p.Key(one, "root", fmt.Sprint(i), true), true)
	}
	p = New(Options{RejectFirst: 1})
	want(t, "first", p.Password(one, "root", "a", true), false)
	want(t, "second", p.Password(one, "root", "b", true), true)
	want(t, "the refused one", p.Password(one, "root", "a", true), false)
	var none *Policy
	want(t, "no policy", none.Password(one, "x", "y", false) && none.Key(one, "x", "y", false), true)
	none.Set(one, "x", "y")
}

func TestProve(t *testing.T) {
	is := func(pass string) func(string) bool { return func(s string) bool { return s == pass } }
	p := New(Options{})
	pass, found, ok := p.Prove(one, "root", true, 1000, is("root123"))
	want(t, "a common one", ok && found && pass == "root123", true)
	want(t, "by another protocol", p.Password(one, "root", "root123", true) && !p.Password(one, "root", "x", true), true)
	_, _, ok = p.Prove(one, "root", true, 1000, is("admin"))
	want(t, "another common one", ok, false)
	_, _, ok = p.Prove(one, "root", true, 1000, is("Xk29!vvQ"))
	want(t, "an unknown one after it", ok, false)

	_, found, ok = p.Prove(two, "root", true, 1000, is("Xk29!vvQ"))
	want(t, "an unknown one first", ok && !found, true)
	_, _, ok = p.Prove(two, "root", true, 1000, is("Xk29!vvQ"))
	want(t, "again", ok, true)
	_, _, ok = p.Prove(two, "root", true, 1000, is("123456"))
	want(t, "a common one after it", ok, false)
	want(t, "a common one in the clear", p.Password(two, "root", "123456", true), false)
	want(t, "itself in the clear", p.Password(two, "root", "Xk29!vvQ", true), true)
	want(t, "and no other", p.Password(two, "root", "Yk29!vvQ", true), false)
	pass, found, ok = p.Prove(two, "root", true, 0, is("Xk29!vvQ"))
	want(t, "now it is known", ok && found && pass == "Xk29!vvQ", true)
}

// A protocol that needs the password itself lets nobody in without it, and does not take one that it could not find for
// the first.
func TestGuess(t *testing.T) {
	p := New(Options{})
	src := netip.MustParseAddr("198.51.100.7")
	is := func(want string) func(string) bool { return func(s string) bool { return s == want } }
	if _, ok := p.Current(src, "bob"); ok {
		t.Error("there is a password before anybody gave one")
	}
	if _, found, ok := p.Guess(src, "bob", true, 100, is("not in any list")); found || !ok {
		t.Errorf("found %v, still open %v", found, ok)
	}
	if pass, found, ok := p.Guess(src, "bob", true, 100, is("password")); pass != "password" || !found || !ok {
		t.Errorf("%q %v %v", pass, found, ok)
	}
	if pass, ok := p.Current(src, "bob"); pass != "password" || !ok {
		t.Errorf("current: %q %v", pass, ok)
	}
	if _, found, ok := p.Guess(src, "bob", true, 100, is("123456")); !found || ok {
		t.Errorf("a second password: found %v, in %v", found, ok)
	}
	if _, found, ok := p.Guess(src, "bob", true, 100, is("not in any list")); found || ok {
		t.Errorf("a second one that is not found: found %v, open %v", found, ok)
	}
}

func TestMemoryIsBounded(t *testing.T) {
	p := New(Options{})
	for i := range 3 * maxSources {
		a := netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})
		for j := range 4 {
			p.Password(a, fmt.Sprint("user", j), "x", true)
		}
	}
	if len(p.sources) > maxSources || p.records > maxRecords || p.recent.Len() != len(p.sources) {
		t.Errorf("%d sources, %d records", len(p.sources), p.records)
	}
	n := 0
	for _, e := range p.sources {
		n += len(e.Value.(*visitor).users)
	}
	if n != p.records {
		t.Errorf("%d records, counted as %d", n, p.records)
	}
	for i := range 200 {
		p.AddKey(one, "root", fmt.Sprint(i))
		p.Password(one, fmt.Sprint("n", i), "x", true)
	}
	if v, r := p.find(one, "root"); len(v.users) > maxUsers || len(r.Keys) != maxKeys || !slices.Contains(r.Keys, "199") {
		t.Errorf("%d users, %d keys", len(v.users), len(r.Keys))
	}
}

func TestManyAtOnce(t *testing.T) {
	p := New(Options{})
	var wg sync.WaitGroup
	var mu sync.Mutex
	in := 0
	for i := range 64 {
		wg.Go(func() {
			ok := p.Password(one, "root", fmt.Sprint(i), true)
			p.Prove(two, "root", true, 50, func(s string) bool { return s == "admin" })
			p.Key(one, fmt.Sprint(i), "k", false)
			p.Own("x", fmt.Sprint(i%3))
			if ok {
				mu.Lock()
				in++
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	if in != 1 {
		t.Errorf("%d of 64 different passwords got in", in)
	}
}

func TestWindowsNames(t *testing.T) {
	for in, name := range map[string]string{"Administrator": "administrator", `CORP\administrator`: "administrator", "Administrator@corp.lan": "administrator", "bob": "bob", "": "", `\`: ""} {
		if got, known := Windows(in); got != name || known != (name == "administrator") {
			t.Errorf("%q: %q %v", in, got, known)
		}
	}
	if c := Candidates("Bob"); c[0] != "Bob" || !slices.Contains(c, "Bob@123") || !slices.Contains(c, "123456") || slices.Contains(c, "") {
		t.Errorf("%q", c[:20])
	}
}
