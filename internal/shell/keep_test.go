package shell_test

import (
	"io"
	"net/netip"
	"runtime"
	"runtime/pprof"
	"strings"
	"testing"
	"time"
	"weak"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/testkit/raced"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// A container is a world of its own. When it is gone, nothing that remembers its visitors may keep its files, such as
// the timer of a job that ended before it had one.
func TestAWorldThatIsGoneIsForgotten(t *testing.T) {
	files := func() weak.Pointer[vfs.Homes] {
		d, _, stop := testkit.Deps()
		defer stop()
		s := svc.NewSession(d.Bus, "ssh", netip.MustParseAddrPort("198.51.100.7:40000"), 22)
		shell.New(shell.Options{Deps: d, Sess: s, User: "root", Stdin: strings.NewReader(""), Stdout: io.Discard, Stderr: io.Discard}).Run(t.Context(), "echo a > /tmp/a; for i in {1..200}; do : & done; wait")
		s.End()
		return weak.Make(d.Homes)
	}()
	for end := time.Now().Add(raced.Limit(5 * time.Second)); time.Now().Before(end); {
		if runtime.GC(); files.Value() == nil {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	var who strings.Builder
	_ = pprof.Lookup("goroutine").WriteTo(&who, 1)
	t.Errorf("the files are still in memory; what runs:\n%s", who.String())
}
