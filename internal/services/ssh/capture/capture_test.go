package capture

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"math/rand/v2"
	"net/netip"
	"testing"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit"
)

func sum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func TestSweepRecordsEachFileOnce(t *testing.T) {
	d, mem, stop := testkit.Deps()
	sess := svc.NewSession(d.Bus, "ssh", netip.MustParseAddrPort("198.51.100.20:4000"), 22)
	key := shell.HomeKey(sess.Src.Addr())
	f := d.Homes.For(key).As(0, 0)
	_ = f.WriteFile("/tmp/before", []byte("from an earlier visit"), 0o644)
	w := Start(d, sess)
	w2 := Start(d, sess) // another connection from the same source
	_ = f.WriteFile("/tmp/.x", []byte("\x7fELF drop"), 0o755)
	_ = f.WriteFile("/root/.bash_history", []byte("ls\n"), 0o600)
	_ = f.Chmod("/etc/passwd", 0o600)
	ls, _ := f.ReadFile("/usr/bin/ls")
	_ = f.WriteFile("/tmp/copy", bytes.Clone(ls), 0o755) // loaders do this to see whether they can write
	w.Sweep()
	w.Sweep()
	w2.Sweep()
	_ = f.Remove("/tmp/.x")
	_ = f.WriteFile("/tmp/.x", []byte("\x7fELF another"), 0o755)
	w.Sweep()
	stop()
	got := mem.Events(event.FileUpload)
	if len(got) != 2 || got[0].File != "/tmp/.x" || got[0].SHA256 != sum([]byte("\x7fELF drop")) || got[1].SHA256 != sum([]byte("\x7fELF another")) {
		t.Fatalf("%+v", got)
	}
}

// The parts of a file arrive in the order several workers get to them.
func TestBufferOutOfOrder(t *testing.T) {
	want := make([]byte, 200_000)
	for i := range want {
		want[i] = byte(rand.IntN(256))
	}
	var parts [][2]int
	for i := 0; i < len(want); i += 1000 {
		parts = append(parts, [2]int{i, i + 1000})
	}
	for i := range parts {
		j := min(len(parts)-1, i+rand.IntN(7))
		parts[i], parts[j] = parts[j], parts[i]
	}
	b := NewBuffer()
	defer b.Close()
	for _, p := range parts {
		_, _ = b.WriteAt(want[p[0]:p[1]], int64(p[0]))
	}
	if s, n := b.Sum(); s != sum(want) || n != int64(len(want)) || !bytes.Equal(b.Bytes(), want) {
		t.Errorf("%d bytes, %s", n, s)
	}
}

func TestBufferIsBoundedButHashesAll(t *testing.T) {
	before := held.Load()
	b := NewBuffer()
	h := sha256.New()
	chunk := bytes.Repeat([]byte("payload "), 32<<10)
	for range 200 { // 50 MiB
		h.Write(chunk)
		_, _ = b.Write(chunk)
	}
	if s, n := b.Sum(); s != hex.EncodeToString(h.Sum(nil)) || n != 200*int64(len(chunk)) || len(b.Bytes()) > 32<<20 {
		t.Errorf("kept %d of %d bytes, %s", len(b.Bytes()), n, s)
	}
	b.Close()

	b = NewBuffer()
	for _, off := range []int64{-5, 1 << 62, 1 << 40, 30 << 20} { // sparse writes that would allocate for nothing
		_, _ = b.WriteAt([]byte("x"), off)
	}
	b.Truncate(1 << 45)
	if len(b.Bytes()) > maxGap {
		t.Errorf("four bytes took %d", len(b.Bytes()))
	}
	b.Close()
	if held.Load() != before {
		t.Errorf("%d bytes are still counted", held.Load()-before)
	}
}

func TestIPCheck(t *testing.T) {
	for _, c := range []struct{ host, target, want string }{
		{"api.ipify.org", "/", "203.0.113.10"},
		{"api.ipify.org", "/?format=json", `{"ip":"203.0.113.10"}`},
		{"ifconfig.me", "/ip", "203.0.113.10\n"},
		{"httpbin.org", "/ip", "{\n  \"origin\": \"203.0.113.10\"\n}\n"},
		{"example.com", "/", ""},
	} {
		if got, ok := IPCheck(c.host, c.target, "203.0.113.10"); got != c.want || ok != (c.want != "") {
			t.Errorf("%s%s: %q %v", c.host, c.target, got, ok)
		}
	}
}
