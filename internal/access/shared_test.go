package access

import (
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/source"
)

func at(s string) netip.Addr { return netip.MustParseAddr(s) }

func TestWhoKnowsAPasswordThatWasSetIsTheSameParty(t *testing.T) {
	a, b, c, d := at("203.0.113.1"), at("203.0.113.2"), at("203.0.113.3"), at("203.0.113.4")
	var how []string
	p := New(Options{Joined: func(from netip.Addr, to netip.Prefix, user, by string) {
		how = append(how, from.String()+" "+to.String()+" "+user+" "+by)
	}})
	want(t, "a guess", p.Password(a, "root", "123456", true) && p.Password(b, "root", "admin", true), true)
	p.Set(a, "root", "tR9!kk-only-ours")
	want(t, "the other's own guess", p.Password(b, "root", "admin", true), true)
	want(t, "neither", p.Password(b, "root", "nonsense", true), false)
	want(t, "nobody is joined yet", source.Home(b) == source.Of(b), true)
	want(t, "the password that was set", p.Password(b, "root", "tR9!kk-only-ours", true), true)
	want(t, "joined", source.Home(b) == source.Of(a), true)
	want(t, "what was right before", p.Password(b, "root", "admin", true), false) // on that machine it never was
	want(t, "from nowhere", p.Password(c, "root", "tR9!kk-only-ours", true) && source.Home(c) == source.Of(a), true)
	if len(how) != 2 || how[0] != "203.0.113.2 203.0.113.1/32 root password" {
		t.Errorf("told of %q", how)
	}
	p.Set(b, "root", "changed-again") // on the machine they share
	want(t, "the first sees that", p.Password(a, "root", "tR9!kk-only-ours", true), false)
	_, found, ok := p.Prove(d, "root", true, 10, func(s string) bool { return s == "changed-again" })
	want(t, "a proof", found && ok && source.Home(d) == source.Of(a), true)
}

func TestACommonPasswordProvesNothing(t *testing.T) {
	a, b := at("203.0.113.11"), at("203.0.113.12")
	p := New(Options{})
	p.Own("root", "from-a-file")
	p.Set(a, "root", "root123")
	p.Set(a, "backup", "from-a-file")
	want(t, "common", p.Password(b, "root", "root123", true) && source.Home(b) == source.Of(b), true)
	p.Set(a, "root", "from-a-file")
	want(t, "bait", p.Password(b, "root", "from-a-file", true), true)
	want(t, "still apart", source.Home(b) == source.Of(b), true)
}

// Bots try the same passwords everywhere. Whoever sets one of those must not get them all on a machine made to fail.
func TestASetPasswordIsNoTrap(t *testing.T) {
	k := shelf{}
	again := func() *Policy {
		p := New(Options{})
		p.Keep(k)
		return p
	}
	p := again()
	a, own := at("203.0.113.71"), func(p *Policy, s, pass string) bool {
		return p.Password(at(s), "root", pass, true) && source.Home(at(s)) == source.Of(at(s))
	}
	for i, pass := range []string{"3245gs5662d34", "LeitboGi0ro", "P@ssw0rd!2026", "short9!", "onlyletters", "root#2026!!!"} {
		p.Set(a, "root", pass)
		want(t, pass, own(p, "198.51.100."+fmt.Sprint(i), pass), true)
	}
	const list = "Kx9-from-a-list"
	want(t, "a bot", own(p, "198.51.100.71", list), true)
	p.Save()
	p = again()
	p.Set(a, "root", list)
	want(t, "the next bot, after a restart", own(p, "198.51.100.72", list), true)

	const unheard = "Kx9-not-heard-yet"
	p.Set(a, "root", unheard)
	want(t, "one is let in", p.Password(at("192.0.2.71"), "root", unheard, true) && source.Home(at("192.0.2.71")) == source.Of(a), true)
	want(t, "with its neighbours", p.Password(at("192.0.2.72"), "root", unheard, true) && source.Home(at("192.0.2.72")) == source.Of(a), true)
	p.Save()
	p = again()
	want(t, "and no others", own(p, "198.51.100.73", unheard) && own(p, "198.51.100.74", unheard), true)
}

func TestWhoHasAPlantedKeyIsTheSameParty(t *testing.T) {
	a, b, c := at("203.0.113.21"), at("203.0.113.22"), at("203.0.113.23")
	p := New(Options{})
	p.AddKey(a, "root", "SHA256:x")
	p.AddKey(c, "root", "SHA256:x") // the same campaign, on a machine of its own
	p.Signed(a, "root", "SHA256:x")
	want(t, "a password first", p.Password(b, "root", "admin", true), true)
	want(t, "for another user", p.Key(b, "ubuntu", "SHA256:x", true) && source.Home(b) == source.Of(b), true)
	want(t, "the public half", p.Key(b, "root", "SHA256:x", true) && source.Home(b) == source.Of(b), true)
	p.Signed(b, "root", "SHA256:x")
	want(t, "the key", source.Home(b) == source.Of(a), true)
	p.Signed(c, "root", "SHA256:x")
	want(t, "one's own", p.Key(c, "root", "SHA256:x", true) && source.Home(c) == source.Of(c), true)
}

// The public half of somebody's key can be had by anybody, so planting it brings nobody to the planter's machine. What
// was seen is told all the same.
func TestAPublicKeyIsNoProof(t *testing.T) {
	a, victim, b := at("203.0.113.41"), at("203.0.113.42"), at("203.0.113.43")
	var seen []string
	p := New(Options{Seen: func(from netip.Addr, to netip.Prefix, user, key string) {
		seen = append(seen, from.String()+" "+to.String()+" "+user+" "+key)
	}})
	p.AddKey(a, "root", "SHA256:victim")
	want(t, "any key", p.Key(a, "root", "SHA256:other", true), false)
	want(t, "in", p.Key(victim, "root", "SHA256:victim", true), true)
	p.Signed(victim, "root", "SHA256:victim")
	want(t, "a machine of one's own", source.Home(victim) == source.Of(victim), true)
	if len(seen) != 1 || seen[0] != "203.0.113.42 203.0.113.41/32 root SHA256:victim" {
		t.Errorf("told of %q", seen)
	}
	p.Made(a, "SHA256:made") // by ssh-keygen, there
	p.AddKey(a, "root", "SHA256:made")
	p.Signed(b, "root", "SHA256:made")
	want(t, "a key made there", source.Home(b) == source.Of(a), true)

	c, d := at("203.0.113.44"), at("203.0.113.45")
	p.Public("SHA256:bait")
	p.Signed(c, "root", "SHA256:bait")
	p.AddKey(c, "root", "SHA256:bait")
	p.Signed(d, "root", "SHA256:bait")
	want(t, "a key everybody can read", source.Home(d) == source.Of(d), true)
}

func TestNobodyLocksOthersOut(t *testing.T) {
	now := time.Now()
	p := New(Options{Now: func() time.Time { return now }})
	a := at("203.0.113.51")
	for i := range 5000 {
		p.Set(a, "root", fmt.Sprintf("word-%d-of-a-list", i))
	}
	b := at("203.0.113.52")
	want(t, "a password that is right no more", p.Password(b, "root", "word-17-of-a-list", true) && source.Home(b) == source.Of(b), true)
	c := at("203.0.113.53")
	want(t, "the one that is right", p.Password(c, "root", "word-4999-of-a-list", true) && source.Home(c) == source.Of(a), true)
	p.Set(a, "root", "nobody-knows-this") // now that the other is a guest
	want(t, "at once", p.Password(c, "root", "one", true) || p.Password(c, "root", "two", true) || p.Password(c, "root", "three", true), false)
	now = now.Add(stay + time.Second)
	want(t, "later", p.Password(c, "root", "four", true) && source.Home(c) == source.Of(c), true)

	x, y, z := at("203.0.113.54"), at("203.0.113.55"), at("203.0.113.56")
	p.Password(x, "root", "in-somebodys-list", true)
	p.Password(y, "root", "in-somebodys-list", true)
	p.Set(a, "root", "in-somebodys-list")
	want(t, "a password others tried before", p.Password(z, "root", "in-somebodys-list", true) && source.Home(z) == source.Of(z), true)
	p.Set(a, "root", "for-friends-only")
	p.Lock(a, "root")
	want(t, "after passwd -l", p.Password(at("203.0.113.57"), "root", "for-friends-only", true) && source.Home(at("203.0.113.57")) == source.Of(at("203.0.113.57")), true)
}

func TestNobodyWipesTheSecretsOfOthers(t *testing.T) {
	p := New(Options{})
	a, b, c := at("203.0.113.61"), at("203.0.113.62"), at("203.0.113.63")
	p.Set(a, "root", "Unique-F-9981")
	for i := range 21_000 {
		p.Set(b, fmt.Sprint("user", i%60), fmt.Sprint("Flood-of-them-", i))
		if i%60 < 20 {
			p.AddKey(b, "root", fmt.Sprint("SHA256:", i))
		}
	}
	if n := len(p.secrets); n > maxEach+1 {
		t.Errorf("%d secrets of two sources", n)
	}
	want(t, "found again", p.Password(c, "root", "Unique-F-9981", true) && source.Home(c) == source.Of(a), true)
	// Many addresses of one network lose theirs before another's one goes.
	six := netip.MustParseAddr("2001:db8:1::").As16()
	for i := range maxShared + 100 {
		six[6], six[7] = byte(i>>8), byte(i)
		p.share(netip.AddrFrom16(six), "root", fmt.Sprint("Wide-Network-", i), "")
	}
	if i := slices.IndexFunc(p.secrets, func(s secret) bool { return s.Pass == "Unique-F-9981" }); i < 0 || len(p.secrets) > maxShared {
		t.Error(i, len(p.secrets))
	}
	if l := p.shared("root"); !slices.Contains(l, "Unique-F-9981") {
		t.Errorf("not tried against a proof: %q", l)
	}
}

type shelf map[string][]byte

func (s shelf) Load(k string) []byte    { return s[k] }
func (s shelf) Save(k string, b []byte) { s[k] = b }

func TestWhatOutlivesTheProcess(t *testing.T) {
	a, b, c := at("203.0.113.31"), at("203.0.113.32"), at("203.0.113.33")
	now, k := time.Now(), shelf{}
	again := func() *Policy {
		p := New(Options{Now: func() time.Time { return now }})
		p.Keep(k)
		return p
	}
	p := again()
	p.Password(a, "root", "123456", true)
	p.Password(a, "ubuntu", "ubuntu", true)
	p.Set(a, "root", "only-they-know")
	p.Password(c, "root", "123456", true)
	p.Save()
	p = again()
	want(t, "another password after a restart", p.Password(c, "root", "admin", true), false)
	want(t, "the old one", p.Password(a, "root", "123456", true), false)
	want(t, "a friend", p.Password(b, "root", "only-they-know", true) && source.Home(b) == source.Of(a), true)
	now = now.Add(30 * 24 * time.Hour)
	p.Save()
	p = again()
	want(t, "a password set a month ago", p.Password(a, "root", "admin", true), false)
	want(t, "one that was only accepted", p.Password(a, "ubuntu", "admin", true), true)
	want(t, "one that was only accepted, elsewhere", p.Password(c, "root", "admin", true), true)
	k[everybody], k[source.Of(a).String()] = []byte("{"), []byte("[1]")
	want(t, "what was damaged", again().Password(a, "root", "admin", true), true)
}

func TestOldSecretsMakeRoom(t *testing.T) {
	p := New(Options{})
	for i := range maxShared + 10 {
		p.Set(netip.AddrFrom4([4]byte{100, 64, byte(i >> 8), byte(i)}), "root", "secret-of-"+time.Duration(i).String())
	}
	if n := len(p.secrets); n > maxShared {
		t.Error(n)
	}
}
