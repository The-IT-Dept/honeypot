package box

import (
	"bytes"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit"
)

// Whoever fills his containers loses his own oldest, and what was about to start in one that went does not go on.
func TestContainersGiveWay(t *testing.T) {
	d, _, stop := testkit.Deps()
	defer stop()
	big, other := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	open := func(src netip.Addr, id string) *Box {
		return Open(d, src, Spec{ID: id, Host: "h", Image: "alpine", Started: time.Now()})
	}
	theirs := open(other, "theirs")
	var first *Box
	for i := range perSource - 1 {
		b := open(big, fmt.Sprint("b", i))
		if first == nil {
			first = b
		}
		if err := b.FS().WriteFile("/tmp/x", bytes.Repeat([]byte("x"), 24<<20), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if peek(d, big, "b0") != nil || peek(d, big, fmt.Sprint("b", perSource-2)) == nil || peek(d, other, "theirs") != theirs {
		t.Error("the wrong container went")
	}
	ended := make(chan int, 1)
	first.Start(svc.NewSession(d.Bus, "docker", netip.AddrPortFrom(big, 4000), 2375), shell.Options{}, []string{"sh", "-c", "while :; do sleep 1; done"}, func(code int) { ended <- code })
	select {
	case <-ended:
	case <-time.After(20 * time.Second):
		t.Error("it runs in a container that is gone")
	}
}
