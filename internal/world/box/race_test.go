package box_test

import (
	"fmt"
	"net/netip"
	"sync"
	"testing"

	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

// One shell in a privileged container mounts disks of the host's while another looks at what there is.
func TestMountsWhileOthersLook(t *testing.T) {
	d, _, stop := testkit.Deps()
	defer stop()
	b := box.Open(d, netip.MustParseAddr("198.51.100.7"), spec("m", "alpine"))
	var all sync.WaitGroup
	all.Go(func() {
		for i := range 5 {
			b.Mount("/etc/ssh", fmt.Sprint("/mnt", i), nil)
		}
	})
	for range 2 {
		all.Go(func() {
			for range 40 {
				b.Changes()
				b.Sync(true)
				b.Shows("/etc/ssh", "/mnt1")
			}
		})
	}
	all.Wait()
	if !b.Shows("/etc/ssh", "/mnt4") {
		t.Error("a mount is lost")
	}
}
