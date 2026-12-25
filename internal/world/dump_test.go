package world

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/big"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// A dump unpacks to what psql reads, from any of its parts on, and the next night's goes on where it ended.
func TestNightlyDump(t *testing.T) {
	m := identity.New(identity.Seed("dump"), "", netip.MustParseAddr("203.0.113.10"), time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC))
	base := vfs.NewTree(time.Now())
	base.Freeze()
	fs := vfs.NewHomes(base, 4).For("a").As(0, 0)
	open := func(at time.Time) *vfs.File { return fs.View(NightlyDump(m, at), "/x") }
	read := func(f *vfs.File, off, n int64) string {
		b := make([]byte, min(n, f.Size()-off))
		_, _ = f.ReadAt(b, off)
		z, err := gzip.NewReader(bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		out, err := io.ReadAll(z)
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
	}
	f, next := open(m.Boot), open(m.Boot.Add(24*time.Hour))
	if n := f.Size(); n < 250<<20 || n > 600<<20 || next.Size() <= n {
		t.Errorf("%d bytes, and then %d", n, next.Size())
	}
	head := read(f, 0, 3*big.Room)
	if !strings.HasPrefix(head, "--\n-- PostgreSQL database dump\n") || strings.Count(head, "\tf\n") != 3*dumpRows {
		t.Errorf("%.300s", head)
	}
	last := f.Size()/big.Room - 1
	if s := read(f, last*big.Room, big.Room); !strings.HasSuffix(s, "\n\\.\n\n\n--\n-- PostgreSQL database dump complete\n--\n\n") || strings.Count(s, "\tf\n") != dumpRows {
		t.Errorf("%.300s", s)
	}
	if read(f, 777*big.Room, big.Room) != read(next, 777*big.Room, big.Room) {
		t.Error("another night has another past")
	}
}
