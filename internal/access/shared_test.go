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
	joins := func(s string) bool {
		return p.Password(at(s), "root", unheard, true) && source.Home(at(s)) == source.Of(a)
	}
	for i := range maxLate {
		s := fmt.Sprintf("192.0.%d.71", i+2)
		p.Password(at(s), "root", "the first of a list", true)
		want(t, "one with a list, "+s, joins(s), true)
	}
	for i := maxLate; i < maxCame; i++ {
		want(t, "one who knows it", joins(fmt.Sprintf("192.0.%d.71", i+2)), true)
	}
	want(t, "a neighbour", joins("192.0.2.72"), true)
	p.Password(at("192.0.99.71"), "root", "the first of a list", true)
	want(t, "one more with a list", joins("192.0.99.71"), false)
	p.Save()
	p = again()
	want(t, "and no others", own(p, "198.51.100.73", unheard) && own(p, "198.51.100.74", unheard), true)
	want(t, "who came before", joins("192.0.2.71"), true)
}

// A weak password is enough beside a name that the machine did not have.
func TestAnAccountThatSomebodyMade(t *testing.T) {
	p := New(Options{})
	a := at("203.0.113.121")
	for _, u := range [][3]string{{"svcmon7", "hello7", "yes"}, {"svcmon8", "svcmon8", ""}, {"test", "hello8", ""}} {
		p.Set(a, u[0], u[1])
		b := at("198.51.101." + fmt.Sprint(len(u[0])*10+len(u[1])))
		want(t, u[0], p.Password(b, u[0], u[1], false) && source.Home(b) == source.Of(a), u[2] != "")
	}
}

func TestAHashIsWorkedOut(t *testing.T) {
	was := Verify
	defer func() { Verify = was }()
	n := 0
	Verify = func(hash, pass string) (ok, can bool) { n++; return hash == "h:"+pass, hash != "h:?" }
	p := New(Options{})
	a, b, c := at("203.0.113.131"), at("203.0.113.132"), at("203.0.113.133")
	p.SetHash(a, "root", "h:Only-they-have-9")
	want(t, "another", p.Password(a, "root", "nonsense", true), false)
	want(t, "the one", p.Password(a, "root", "Only-they-have-9", true) && !p.Password(a, "root", "nonsense", true), true)
	p.SetHash(a, "root", "h:Only-they-have-10")
	n = 0
	want(t, "a bot", p.Password(c, "root", "123456", true) && source.Home(c) == source.Of(c), true)
	if n > 0 {
		t.Error("a hash was worked out for a password of bots")
	}
	want(t, "a friend", p.Password(b, "root", "Only-they-have-10", true) && source.Home(b) == source.Of(a), true)
	p.SetHash(a, "root", "h:?")
	want(t, "one that cannot be", p.Password(a, "root", "anything", true) && !p.Password(a, "root", "else", true), true)
}

// deeds is a World that notes what it is told.
type deeds []string

func (d *deeds) Merge(from, to netip.Prefix) { *d = append(*d, "merge "+from.String()+" "+to.String()) }
func (d *deeds) Plant(on netip.Prefix, user, line string, _ time.Time) {
	*d = append(*d, "plant "+on.String()+" "+user+" "+line)
}

func TestWhoHasAPlantedKeyIsTheSameParty(t *testing.T) {
	a, b, c := at("203.0.113.21"), at("203.0.113.22"), at("203.0.113.23")
	p, did := New(Options{}), &deeds{}
	p.Watch(did)
	p.AddKey(a, "root", "SHA256:x") // by whatever door they came
	want(t, "another key first", p.Key(b, "root", "SHA256:y", true), true)
	p.Signed(b, "root", "SHA256:y")
	want(t, "for another user", p.Key(b, "ubuntu", "SHA256:x", true) && source.Home(b) == source.Of(b), true)
	want(t, "the public half", p.Key(b, "root", "SHA256:x", true) && source.Home(b) == source.Of(b), true)
	p.Signed(b, "root", "SHA256:x")
	want(t, "the key", source.Home(b) == source.Of(a), true)
	p.AddKey(c, "root", "SHA256:x") // the same campaign, on a machine of its own
	p.Signed(c, "root", "SHA256:x")
	want(t, "one's own", p.Key(c, "root", "SHA256:x", true) && source.Home(c) == source.Of(c), true)
	if fmt.Sprint(*did) != "[merge 203.0.113.22/32 203.0.113.21/32]" {
		t.Error(*did)
	}
}

// Thousands have the key of a worm. Whoever comes with it finds it on a machine of their own.
func TestTheKeyOfAWormJoinsNobody(t *testing.T) {
	var seen []string
	did := &deeds{}
	p := New(Options{Seen: func(from netip.Addr, to netip.Prefix, user, key string) {
		seen = append(seen, from.String()+" "+to.String()+" "+user+" "+key)
	}})
	p.Watch(did)
	for i := range 40 {
		p.Planted(at(fmt.Sprintf("203.0.113.%d", 140+i)), "root", "SHA256:worm", "ssh-rsa AAAA worm")
	}
	b := at("198.51.100.141")
	want(t, "a password", p.Password(b, "root", "admin", true), true)
	want(t, "in", p.Key(b, "root", "SHA256:worm", true), true)
	p.Signed(b, "root", "SHA256:worm")
	want(t, "a machine of its own", source.Home(b) == source.Of(b), true)
	if len(seen) != 1 || fmt.Sprint(*did) != "[plant 198.51.100.141/32 root ssh-rsa AAAA worm]" {
		t.Error(seen, *did)
	}
	want(t, "again", p.Key(b, "root", "SHA256:worm", true), true)

	// Bots that carry the private half themselves, before the key is known to be that of a worm.
	p.AddKey(at("203.0.113.190"), "root", "SHA256:young")
	n := 0
	for i := range 40 {
		b := at(fmt.Sprintf("192.10.%d.1", i))
		want(t, "in", p.Key(b, "root", "SHA256:young", true), true)
		if p.Signed(b, "root", "SHA256:young"); source.Home(b) != source.Of(b) {
			n++
		}
	}
	if n != maxCame {
		t.Errorf("%d of 40 were joined", n)
	}
}

// A key of the machine's own opens it for whoever took it, and brings them to the one that it was taken from if there
// are only few.
func TestAKeyThatWasTaken(t *testing.T) {
	a, b, c := at("203.0.113.44"), at("203.0.113.45"), at("203.0.113.46")
	p := New(Options{Taker: func(from netip.Addr, key string) (netip.Prefix, bool) {
		return source.Of(a), from == b && key == "SHA256:bait"
	}})
	p.Public("SHA256:bait")
	p.Opens("root", "SHA256:bait")
	for _, x := range []netip.Addr{b, c} {
		want(t, "the first", p.Key(x, "root", "SHA256:own", true), true)
		want(t, "ours", p.Key(x, "root", "SHA256:bait", true), true)
		want(t, "for somebody else", p.Key(x, "ubuntu", "SHA256:own", true) && !p.Key(x, "ubuntu", "SHA256:bait", true), true)
		p.AddKey(a, "root", "SHA256:bait")
		p.Signed(x, "root", "SHA256:bait")
		want(t, "joined", source.Home(x) == source.Of(a), x == b)
	}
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
		p.share(netip.AddrFrom16(six), secret{User: "root", Pass: fmt.Sprint("Wide-Network-", i)})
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
