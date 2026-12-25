package world_test

import (
	"bytes"
	"net/netip"
	"path"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
)

// The buckets have each file once, and the big ones begin as those on the machine do, which a thief may compare.
func TestBucketsHoldTheSameFiles(t *testing.T) {
	now := time.Date(2026, 9, 3, 10, 0, 0, 0, time.UTC)
	m := identity.New(identity.Seed("buckets"), "b300", netip.MustParseAddr("203.0.113.10"), now.Add(-48*time.Hour))
	here := map[string][]string{} // paths by name and size
	fs := vfs.NewHomes(world.Build(m, now), 1).For("x").As(0, 0)
	world.Build(m, now).Each(func(p string, n *vfs.Node) {
		if n.Body != nil {
			here[path.Base(p)] = append(here[path.Base(p)], p)
		}
	})
	compared := 0
	for _, b := range world.Buckets(m, now) {
		seen := map[string]bool{}
		for _, o := range b.Objects {
			head := o.Head()
			if seen[o.Key] || int64(len(head)) > o.Size || len(head) == 0 && o.Size > 0 {
				t.Errorf("%s/%s: %d bytes of %d, twice: %v", b.Name, o.Key, len(head), o.Size, seen[o.Key])
			}
			seen[o.Key] = true
			for _, p := range here[path.Base(o.Key)] {
				if path.Base(path.Dir(p)) != path.Base(path.Dir(o.Key)) {
					continue
				}
				f, err := fs.Open(p)
				if err != nil {
					t.Fatal(p, err)
				}
				got := make([]byte, 4096)
				n, _ := f.ReadAt(got, 0)
				if compared++; f.Size() != o.Size || !bytes.Equal(got[:n], head[:min(n, len(head))]) {
					t.Errorf("%s is not s3://%s/%s: %d and %d bytes", p, b.Name, o.Key, f.Size(), o.Size)
				}
			}
		}
	}
	if compared < 4 {
		t.Errorf("only %d files are in both", compared)
	}
}
