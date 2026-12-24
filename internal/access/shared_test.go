package access

import (
	"net/netip"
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

func TestWhoHasAPlantedKeyIsTheSameParty(t *testing.T) {
	a, b, c := at("203.0.113.21"), at("203.0.113.22"), at("203.0.113.23")
	p := New(Options{})
	p.AddKey(a, "root", "SHA256:x")
	p.AddKey(c, "root", "SHA256:x") // the same campaign, on a machine of its own
	want(t, "a password first", p.Password(b, "root", "admin", true), true)
	want(t, "for another user", p.Key(b, "ubuntu", "SHA256:x", true) && source.Home(b) == source.Of(b), true)
	want(t, "the key", p.Key(b, "root", "SHA256:x", true) && source.Home(b) == source.Of(a), true)
	want(t, "one's own", p.Key(c, "root", "SHA256:x", true) && source.Home(c) == source.Of(c), true)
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
