package world_test

import (
	"crypto/ed25519"
	"net/netip"
	"testing"

	gossh "golang.org/x/crypto/ssh"

	"github.com/the-it-dept/honeypot/internal/source"
	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/world"
)

func pair(t *testing.T) (line, print string) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(nil)
	k, err2 := gossh.NewPublicKey(pub)
	if err != nil || err2 != nil {
		t.Fatal(err, err2)
	}
	return string(gossh.MarshalAuthorizedKey(k)), gossh.FingerprintSHA256(k)
}

// A key counts as soon as it is in the file, whatever put it there: nobody has to log in with a key first.
func TestAPlantedKeyCountsAtOnce(t *testing.T) {
	d, _, stop := testkit.Deps()
	defer stop()
	a, b := netip.MustParseAddr("203.0.113.71"), netip.MustParseAddr("203.0.113.72")
	line, key := pair(t)
	user := world.Staff(d.Machine)[1]
	f := d.Homes.For(source.Key(a)).As(0, 0)
	for _, w := range []error{f.MkdirAll("/tmp/k", 0o755), f.WriteFile("/tmp/k/authorized_keys", []byte(line), 0o600), f.AppendFile("/root/.ssh/authorized_keys", []byte("# mine\n"+line), 0o600),
		f.MkdirAll("/home/"+user+"/.ssh", 0o700), f.WriteFile("/home/"+user+"/.ssh/x", []byte(line), 0o600), f.Rename("/home/"+user+"/.ssh/x", "/home/"+user+"/.ssh/authorized_keys")} {
		if w != nil {
			t.Fatal(w)
		}
	}
	d.Access.Signed(a, "nobody", key) // it logs in with that key somewhere else
	for _, u := range []string{"root", user} {
		if !d.Access.Key(a, u, key, true) || d.Access.Key(a, u, "SHA256:another", true) {
			t.Errorf("%s: not the key that was planted, and only that", u)
		}
	}
	if !d.Access.Key(b, "root", key, true) {
		t.Error("a friend with the key is refused")
	}
	if d.Access.Signed(b, "root", key); source.Home(b) != source.Of(a) {
		t.Error("a friend with the key does not find the machine")
	}

	c, e := netip.MustParseAddr("203.0.113.73"), netip.MustParseAddr("203.0.113.74")
	pub, _ := d.Homes.For(source.Key(c)).As(0, 0).ReadFile("/home/" + world.Staff(d.Machine)[0] + "/.ssh/id_ed25519.pub")
	k, _, _, _, err := gossh.ParseAuthorizedKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	bait := gossh.FingerprintSHA256(k)
	_ = d.Homes.For(source.Key(c)).As(0, 0).AppendFile("/root/.ssh/authorized_keys", pub, 0o600)
	d.Access.Signed(c, "root", bait)
	if d.Access.Signed(e, "root", bait); source.Home(e) != source.Of(e) {
		t.Error("a key that everybody finds on the machine joins two visitors")
	}
}
