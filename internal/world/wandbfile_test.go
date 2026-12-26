package world

import (
	"encoding/binary"
	"hash/crc32"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
)

// The file of the run has sound records from its beginning to its end, and says what output.log says.
func TestRunFile(t *testing.T) {
	for _, seed := range []string{"a run", "another", "third"} {
		m := identity.New(identity.Seed(seed), "b300", netip.MustParseAddr("203.0.113.10"), time.Date(2026, 5, 6, 0, 0, 0, 0, time.UTC))
		f := newRunFile(m, "abcd1234")
		b := make([]byte, f.Size())
		f.Fill(b, 0, 0)
		if string(b[:7]) != ":W&B\xe1\xbe\x00" {
			t.Fatalf("%q", b[:7])
		}
		steps, said := 0, &strings.Builder{}
		for at := 7; at < len(b); {
			if left := runBlock - at%runBlock; left < 7 || len(b)-at < 7 {
				at += min(left, len(b)-at)
				continue
			}
			n, kind := int(binary.LittleEndian.Uint16(b[at+4:])), b[at+6]
			if kind != 1 || at+7+n > len(b) || at%runBlock+7+n > runBlock {
				t.Fatalf("a record of %d bytes and kind %d at %d of %d", n, kind, at, len(b))
			}
			rec := b[at+7 : at+7+n]
			if crc32.Update(crc32.ChecksumIEEE([]byte{1}), crc32.IEEETable, rec) != binary.LittleEndian.Uint32(b[at:]) {
				t.Fatalf("a wrong sum at %d", at)
			}
			if strings.Contains(string(rec), "_step") {
				steps++
			} else if i := strings.Index(string(rec), "step "); i > 0 {
				said.Write(rec[i:])
			}
			at += 7 + n
		}
		if steps != f.last/10+1 || !strings.HasSuffix(said.String(), trainLog(m)) {
			t.Errorf("%d steps of %d, and it says\n%.400s", steps, f.last/10+1, said)
		}
		p := make([]byte, 50_000)
		if f.Fill(p, 30_001, 0); string(p) != string(b[30_001:80_001]) {
			t.Error("a piece of it is another")
		}
		t.Log(f.Size(), steps)
	}
}
