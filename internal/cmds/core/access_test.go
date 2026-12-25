package core_test

import (
	"net/netip"
	"testing"

	"github.com/the-it-dept/honeypot/internal/testkit"
)

// What a visitor does to an account is what counts when it next logs in.
func TestAccountChangesReachTheLogin(t *testing.T) {
	src := netip.MustParseAddr("198.51.100.7") // testkit's
	for _, c := range []struct {
		name, in string
		args     []string
		old, set bool // whether the first password and "new" are right afterwards
	}{
		{"chpasswd", "root:new\n", nil, false, true},
		{"passwd", "new\nnew\n", nil, false, true},
		{"passwd", "new\nother\n", nil, true, false},
		{"passwd", "", []string{"-l", "root"}, false, false},
		{"usermod", "", []string{"-L", "root"}, false, false},
		{"usermod", "", []string{"-p", "$1$ab$.aYNGKf.V.8uwq5olSQgB.", "root"}, false, true},
		{"usermod", "", []string{"-p", "$y$j9T$abcdefgh$abcdefghijklmnopqrstuvwxyz", "root"}, false, true}, // cannot be worked out: the next one tried
	} {
		d, _, stop := testkit.Deps()
		d.Access.Password(src, "root", "old", true)
		if _, e, _ := testkit.RunWith(d, "root", c.name, c.in, c.args...); t.Failed() {
			t.Log(e)
		}
		set, old := d.Access.Password(src, "root", "new", true), d.Access.Password(src, "root", "old", true)
		if set != c.set || old != c.old {
			t.Errorf("%s %q %q: new %v, old %v", c.name, c.args, c.in, set, old)
		}
		stop()
	}
}
