package fingerprint

import (
	"encoding/base64"
	"encoding/hex"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode"

	"github.com/the-it-dept/honeypot/internal/evidence"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/svc"
)

// TestNothingOfAnInstallIsInThePublicList takes everything that the services of an install say and another does not, puts
// it into the addresses to which stolen things are sent, and looks for it in the list of indicators that an operator may
// give to anybody.
func TestNothingOfAnInstallIsInThePublicList(t *testing.T) {
	bait := []string{"/.env", "/.git/config", "/.aws/credentials", "/config.json", "/.npmrc", "/backup.sql", "/api/v1/config"}
	words := func(d svc.Deps) map[string]bool {
		out := map[string]bool{}
		var mu sync.Mutex
		var wg sync.WaitGroup
		busy := make(chan struct{}, 8)
		for _, name := range svc.Names() {
			wg.Go(func() {
				busy <- struct{}{}
				defer func() { <-busy }()
				l := said(t, name, d)
				if name == "http" {
					addr := serve(t, name, d)
					for _, q := range bait {
						ask(t, name, addr, q, l)
					}
				}
				mu.Lock()
				defer mu.Unlock()
				for s := range l {
					if name == "flowise" && strings.HasPrefix(s, "Etag: ") {
						continue // a sum over the number of its release
					}
					for _, w := range strings.FieldsFunc(s, func(r rune) bool { return r <= ' ' || r > '~' || strings.ContainsRune("\"'`,;()[]{}<>=|&$\\/:?@#", r) }) {
						out[strings.Trim(w, ".")] = true
					}
				}
			})
		}
		wg.Wait()
		return out
	}
	// Everybody has these, and one install offers other ones than the next.
	products := regexp.MustCompile(`^(?:animagine|deepseek|gemini|gpt|llama|qwen|mistral|phi|sd_xl|snowflake-arctic|xhtml1|go1\.|release-x|xmr-eu1|linux-(?:amd|arm)64$)`)
	now := time.Now()
	d := install(t, "whose list it is", "b300", 700*time.Hour)
	ours := evidence.Ours(identity.New(identity.Seed("whose list it is"), "b300", netip.MustParseAddr("203.0.113.10"), now.Add(-700*time.Hour)), now)
	all, mine := words(install(t, "somebody else", "b300", 700*time.Hour)), words(d)
	var in []evidence.Indicator
	from := map[string]string{}
	n := 0
	for w := range mine {
		// A word with both letters and figures in it is a name, a key or a token. What time and load made a moment ago is
		// a number, and tells nobody anything.
		if len(w) < 8 || all[w] || products.MatchString(w) || !strings.ContainsAny(w, "0123456789") || !strings.ContainsFunc(w, unicode.IsLetter) {
			continue
		}
		n++
		for _, u := range []string{"http://drop.example/" + url.PathEscape(w), "http://drop.example/x/" + base64.URLEncoding.EncodeToString([]byte("id="+w)), "http://" + hex.EncodeToString([]byte(w)) + ".drop.example/", "http://drop.example/?q=" + url.QueryEscape(w)} {
			in = append(in, evidence.Indicator{Kind: evidence.URL, Value: u, Networks: 3})
			from[u] = w
		}
	}
	if n < 100 {
		t.Fatalf("only %d words", n)
	}
	var out []string
	for _, i := range evidence.Public(in, nil, ours, nil) {
		if w := from[i.Value]; w != "" && !slices.Contains(out, w) {
			out = append(out, w)
		}
	}
	slices.Sort(out)
	if len(out) > 0 {
		t.Errorf("%d of %d are given away: %q", len(out), n, out)
	}
}
