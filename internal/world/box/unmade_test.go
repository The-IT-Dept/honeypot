package box

import (
	"net/netip"
	"testing"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/store"
	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/world"
)

// After a restart nothing is made yet, but what somebody has left on a neighbour may listen there: for him it has to be
// made before anybody can say what does.
func TestUnmadeAfterARestart(t *testing.T) {
	d, _, stop := testkit.Deps()
	defer stop()
	kept := &store.Visitors{Dir: t.TempDir()}
	d.Memory = kept
	src, other := netip.MustParseAddr("198.51.100.7"), netip.MustParseAddr("203.0.113.9")
	a := world.Peers(d.Machine)[0].IP
	if m := Unmade(d, src, a); m == nil || m.PrivateIP != a {
		t.Fatal("nobody has got to it, and yet it is there")
	}
	q := Peer(d, a)
	if Unmade(d, src, a) != nil {
		t.Error("it has been made")
	}
	if err := q.Homes.For(shell.HomeKey(src)).As(0, 0).WriteFile("/root/left", []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	kept.Flush()
	Forget(d)
	defer Forget(d)
	if Unmade(d, src, a) != nil {
		t.Error("what somebody left there is forgotten")
	}
	if Unmade(d, other, a) == nil {
		t.Error("it is there for somebody who has left nothing")
	}
	if Unmade(d, src, world.Peers(d.Machine)[1].IP) == nil {
		t.Error("he has left nothing on that one")
	}
}
