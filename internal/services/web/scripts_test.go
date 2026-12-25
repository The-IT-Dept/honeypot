package web

import (
	"testing"

	"github.com/the-it-dept/honeypot/internal/testkit"
)

// TestScriptsAreWrittenOnce looks for a file that is not there as often as a scanner does. The site's repository was made
// anew each time, and one address slowed everybody down with it.
func TestScriptsAreWrittenOnce(t *testing.T) {
	d, _, stop := testkit.Deps()
	defer stop()
	s := newSite(d, true)
	if n := testing.AllocsPerRun(20, func() {
		for i := range s.products {
			s.script(&s.products[i], "/no/such.php")
		}
	}); n > 100 {
		t.Errorf("%.0f allocations to find that a file is not there", n)
	}
}
