package capture

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"math/rand/v2"
	"net/netip"
	"testing"

	"github.com/the-it-dept/honeypot/internal/budget"
)

func sum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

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
	b := NewBuffer(t.Context())
	defer b.Close()
	for _, p := range parts {
		_, _ = b.WriteAt(want[p[0]:p[1]], int64(p[0]))
	}
	if s, n := b.Sum(); s != sum(want) || n != int64(len(want)) || !bytes.Equal(b.Bytes(), want) {
		t.Errorf("%d bytes, %s", n, s)
	}
}

func TestBufferIsBoundedButHashesAll(t *testing.T) {
	acct := budget.New(budget.Options{})
	from := netip.MustParseAddr("198.51.100.20")
	ctx, hold := acct.Open(t.Context(), from)
	defer hold.Close()
	b := NewBuffer(ctx)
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

	b = NewBuffer(ctx)
	for _, off := range []int64{-5, 1 << 62, 1 << 40, 30 << 20} { // sparse writes that would allocate for nothing
		_, _ = b.WriteAt([]byte("x"), off)
	}
	b.Truncate(1 << 45)
	if len(b.Bytes()) > maxGap {
		t.Errorf("four bytes took %d", len(b.Bytes()))
	}
	b.Close()
	if n, _ := acct.Used(from); n != 0 {
		t.Errorf("%d bytes are still counted", n)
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
