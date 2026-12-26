package sqldb

import (
	"bytes"
	bin "encoding/binary"
	"hash/crc32"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/world"
)

// The files of the MySQL server have sound pages, and what the server shows can be read in them.
func TestInnoDBFiles(t *testing.T) {
	m := identity.New(identity.Seed("innodb"), "b300", netip.MustParseAddr("203.0.113.9"), time.Date(2026, 5, 6, 0, 0, 0, 0, time.UTC))
	be := bin.BigEndian
	for _, n := range []string{"ibdata1", "mysql.ibd", "undo_001", "undo_002"} {
		s, ok := world.StoreAt("/var/lib/mysql/" + n)
		if !ok || s.Body == nil {
			t.Fatal("nothing makes", n)
		}
		b := make([]byte, s.Size(m))
		s.Body(m).Fill(b, 0, 0)
		used := 0
		for i := 0; i < len(b); i += innoPage {
			p := b[i : i+innoPage]
			if !bytes.ContainsFunc(p, func(r rune) bool { return r != 0 }) {
				continue
			}
			used++
			sum := crc32.Checksum(p[4:26], castagnoli) ^ crc32.Checksum(p[38:innoPage-8], castagnoli)
			if be.Uint32(p) != sum || be.Uint32(p[innoPage-8:]) != sum || be.Uint32(p[4:]) != uint32(i/innoPage) || be.Uint32(p[innoPage-4:]) != be.Uint32(p[20:]) {
				t.Fatalf("%s: page %d is broken", n, i/innoPage)
			}
			if be.Uint16(p[24:]) != pageIndex {
				continue
			}
			at, rows := 99, 0 // along the rows, from the lowest to the highest
			for ; at != 112 && rows < 1000; rows++ {
				at = int(be.Uint16(p[at-2:])+uint16(at)) & 0xffff //nolint:gosec // it is within a page
			}
			if want := int(be.Uint16(p[54:])); at != 112 || rows-1 != want || want == 0 {
				t.Fatalf("%s: page %d has %d rows and says %d", n, i/innoPage, rows-1, want)
			}
		}
		if used < 40 {
			t.Errorf("%s: %d pages", n, used)
		}
		part := make([]byte, 40_000)
		s.Body(m).Fill(part, 70_001, 0)
		if !bytes.Equal(part, b[70_001:110_001]) {
			t.Errorf("%s: a piece of it is another", n)
		}
		if n != "mysql.ibd" {
			continue
		}
		for _, u := range Users(m, MySQL) {
			if !strings.Contains(string(b), string(u.Name)) || !strings.Contains(string(b), string(u.Hash)) {
				t.Errorf("%s is not in %s", u.Name, n)
			}
		}
		for _, d := range Company(m, MySQL)() {
			for _, x := range d.Tables {
				if !strings.Contains(string(b), d.Name+"/"+x.Name) {
					t.Errorf("%s.%s is not in %s", d.Name, x.Name, n)
				}
			}
		}
	}
	s, _ := world.StoreAt("/var/lib/mysql/ib_buffer_pool")
	if b := s.Make(m)(time.Time{}); int64(len(b)) != s.Size(m) || !bytes.HasPrefix(b, []byte("4294967294,")) {
		t.Errorf("%.40q", b)
	}
}
