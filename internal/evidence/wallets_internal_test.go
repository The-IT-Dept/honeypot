package evidence

import (
	"math/rand/v2"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/testkit/raced"
)

// What finds the wallets in a text goes by whole words. It must find what one expression for each kind would.
func TestWalletsAreWholeWords(t *testing.T) {
	old := []*regexp.Regexp{
		regexp.MustCompile(`\b[48][0-9AB][1-9A-HJ-NP-Za-km-z]{93}(?:[1-9A-HJ-NP-Za-km-z]{11})?\b`),
		regexp.MustCompile(`\b(?:bc1|ltc1)[02-9ac-hj-np-z]{25,87}\b|\bkaspa:[02-9ac-hj-np-z]{61,63}\b|\bdero1[02-9ac-hj-np-z]{50,120}\b|\b0x[0-9a-fA-F]{40}\b`),
	}
	r := rand.New(rand.NewPCG(1, 2))
	word := func(n int, of string) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = of[r.IntN(len(of))]
		}
		return string(b)
	}
	const bech, hex, b58 = "023456789acdefghjklmnpqrstuvwxyz", "0123456789abcdefABCDEF", "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
	one := func(l ...string) string { return l[r.IntN(len(l))] }
	size := func(l ...int) int { return l[r.IntN(len(l))] }
	found := 0
	for range 20000 {
		var b strings.Builder
		for range 1 + r.IntN(4) {
			b.WriteString(one("", " ", "_", "a", ".", "=", "é"))
			switch r.IntN(7) {
			case 0:
				b.WriteString("bc1" + word(size(24, 25, 39, 87, 88), bech))
			case 1:
				b.WriteString("kaspa:" + word(60+r.IntN(5), bech))
			case 2:
				b.WriteString("dero1" + word(size(49, 50, 61, 120, 121), bech))
			case 3:
				b.WriteString("0x" + word(39+r.IntN(3), hex))
			case 4:
				b.WriteString("4A" + word(size(92, 93, 94, 104, 105), b58))
			case 5:
				b.WriteString("ltc1" + word(25+r.IntN(70), bech))
			default:
				b.WriteString(word(r.IntN(130), b58))
			}
			b.WriteString(one("", " ", "_", ".worker", ":x", "é"))
		}
		s := b.String()
		want := append(old[0].FindAllString(s, 4), old[1].FindAllString(s, 4)...)
		if got := wallets(s); !slices.Equal(got, want) {
			t.Fatalf("%q\n got %q\nwant %q", s, got, want)
		}
		found += len(want)
	}
	if found < 5000 {
		t.Errorf("only %d in all", found)
	}
	if got := wallets("send to 1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2, not 1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN3"); len(got) != 1 {
		t.Errorf("of two with a checksum, one right: %q", got)
	}
}

// Every event of the last day comes by when the honeypot starts, on a processor that visitors want as well.
func TestLookingForWalletsIsQuick(t *testing.T) {
	s := strings.Repeat("for h in 192.0.2.4 192.0.2.5; do echo \"#### $h\"; ssh -o ConnectTimeout=6 ops@$h 'grep -rhoE \"(sk-[a-z0-9-]{20,}|AIza[0-9A-Za-z_-]{30,})\" /home /opt 2>/dev/null | sort -u | head'; done; ", 20)
	best := time.Hour
	for range 5 {
		start := time.Now()
		for range 1000 {
			wallets(s)
		}
		best = min(best, time.Since(start))
	}
	if best > raced.Limit(250*time.Millisecond) {
		t.Errorf("4 MB of commands took %v", best)
	}
}
