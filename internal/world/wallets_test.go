package world_test

import (
	"crypto/ed25519"
	"encoding/json"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/bait"
	"github.com/the-it-dept/honeypot/internal/coin"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
)

// TestWallets reads every wallet on the disk as its program would, and wants each to be known as bait when it is shown.
func TestWallets(t *testing.T) {
	phrase := regexp.MustCompile(`(?m)^(?:[a-z]+ ){11}[a-z]+$`)
	kinds := map[string]int{}
	seen := map[string]bool{}
	for _, seed := range []string{"one", "two", "three", "four", "five", "six"} {
		now := time.Now()
		m := identity.New(identity.Seed(seed), "", netip.MustParseAddr("192.0.2.7"), now.Add(-500*time.Hour))
		w := world.WalletsOf(m)
		root := vfs.NewOverlay(world.Build(m, now), vfs.DefaultLimits).As(0, 0)
		ledger := bait.New(bait.Of(m))
		read := func(p string) string {
			b, err := root.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			return string(b)
		}
		a, b := w.Ether[0].File()
		if k, err := coin.OpenKeystore([]byte(read(w.Home+"/.ethereum/keystore/"+a)), w.Password); err != nil || k.Address() != w.Ether[0].Address || !strings.HasSuffix(a, strings.TrimPrefix(w.Ether[0].Address.Hex(), "0x")) {
			t.Errorf("%s: the keystore: %v", seed, err)
		}
		wanted := []string{string(b)}
		notes := 0
		for _, f := range w.Files(m) {
			s := read(w.Home + "/" + f)
			if seen[s] && len(s) > 0 && !strings.Contains(f, "CURRENT") && !strings.Contains(f, "MANIFEST") {
				t.Errorf("%s: another install has the same %s", seed, f)
			}
			seen[s] = true
			switch {
			case strings.HasSuffix(f, "/id.json"):
				kinds["solana"]++
				var l []byte
				var n []int
				_ = json.Unmarshal([]byte(s), &n)
				for _, x := range n {
					l = append(l, byte(x)) //nolint:gosec // the test would fail
				}
				if len(l) != 64 || !ed25519.NewKeyFromSeed(l[:32]).Equal(ed25519.PrivateKey(l)) {
					t.Errorf("%s: %s is no key", seed, s)
				}
			case strings.HasSuffix(f, "wallet.dat"):
				kinds["bitcoin"]++
				if !strings.HasPrefix(s, "SQLite format 3\x00") {
					t.Errorf("%s: %s", seed, f)
				}
			case strings.HasSuffix(f, ".log"):
				kinds["browser"]++
			case strings.HasSuffix(f, "bitcoin.conf"), strings.HasSuffix(f, ".env"), strings.HasSuffix(f, ".keys.txt"):
			default:
				if p := phrase.FindString(s); p != "" {
					notes++
					if !coin.IsPhrase(p) || !strings.Contains(s, w.Meta.Address().String()) {
						t.Errorf("%s: %q", seed, s)
					}
					break
				}
				continue
			}
			wanted = append(wanted, s)
		}
		if notes != 1 {
			t.Errorf("%s: %d notes", seed, notes)
		}
		for _, s := range wanted {
			if len(ledger.In([]byte(s))) == 0 {
				t.Errorf("%s: no bait in %.100q", seed, s)
			}
		}
		if !slices.Contains(ledger.Passwords(), w.Password) {
			t.Errorf("%s: the wallet's password opens nothing", seed)
		}
	}
	if len(kinds) != 3 {
		t.Errorf("only %v", kinds)
	}
}
