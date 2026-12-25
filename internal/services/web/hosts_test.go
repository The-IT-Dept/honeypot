package web

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/world"
)

// A name has one to three files of its own, the same ones each time, and not every name the same.
func TestNames(t *testing.T) {
	b := openAs(t, machine("names", false), 80)
	s := newSite(b.d, false)
	paths := sorted(s.others)
	var plain []string
	for _, p := range paths {
		if s.files[p] == nil || s.files[p].place&main == 0 {
			plain = append(plain, p)
		}
	}
	has := func(host string) (l []string) {
		for _, p := range plain {
			switch r := b.get(p, "Host", host); r.StatusCode {
			case http.StatusOK:
				l = append(l, p)
			case http.StatusNotFound:
				if want := b.get("/zq9x7", "Host", host); r.body != want.body {
					t.Errorf("%s of %s is missing in words of its own: %q", p, host, r.body)
				}
			default:
				t.Errorf("%s of %s: %d", p, host, r.StatusCode)
			}
		}
		return l
	}
	seen := map[string]bool{}
	for i := range 12 {
		host := fmt.Sprintf("n%d.example.com", i)
		l := has(host)
		if len(l) > 3 || !slices.Equal(l, has(strings.ToUpper(host)+":80")) {
			t.Errorf("%s has %v, then %v", host, l, has(host))
		}
		seen[strings.Join(l, " ")] = true
	}
	if len(seen) < 6 {
		t.Errorf("twelve names have only %d different sets", len(seen))
	}
	for _, host := range []string{"192.0.2.7", "localhost", "[2001:db8::1]", b.d.Machine.FQDN()} {
		if l := has(host); l != nil {
			t.Errorf("%s has %v", host, l)
		}
	}
}

func TestServiceAccount(t *testing.T) {
	m := machine("names", false)
	var v map[string]string
	text := serviceAccount(m, secretsOf(m))
	if err := json.Unmarshal([]byte(text), &v); err != nil {
		t.Fatal(err)
	}
	p, _ := pem.Decode([]byte(v["private_key"]))
	if p == nil {
		t.Fatal("no key")
	}
	key, err := x509.ParsePKCS8PrivateKey(p.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if k, ok := key.(*rsa.PrivateKey); !ok || k.Validate() != nil || k.N.BitLen() != 2048 || text != serviceAccount(m, secretsOf(m)) {
		t.Error("not a key of 2048 bits, or another one each time")
	}
}

// OPTIONS is answered by whatever the address belongs to.
func TestOptions(t *testing.T) {
	front := func(code int, product string) string {
		for i := range 600 {
			seed := fmt.Sprint("options ", i)
			m := machine(seed, false)
			st, bare := m.Story, true
			for _, p := range []string{"nextjs", "vite", "wordpress"} {
				bare = bare && !st.HasOn(p, 80)
			}
			if product == "" && bare && world.WebFront(m) == code || product != "" && st.HasOn(product, 80) {
				return seed
			}
		}
		t.Fatal("no install is like that")
		return ""
	}
	const nextVary = "Vary: " + flightVary
	for _, c := range []struct {
		name    string
		caddy   bool
		front   int
		product string
		path    string
		code    int
		texts   []string
	}{
		{"a page of the server", true, 200, "", "/", 405, []string{"Allow: GET, HEAD\r\n", "Content-Length: 0"}},
		{"nothing", true, 404, "", "/", 404, []string{"Content-Length: 0"}},
		{"nothing at a path", true, 200, "", "/none", 404, nil},
		{"a page of nginx", false, 200, "", "/", 405, []string{"<title>405 Not Allowed</title>"}},
		{"the site's program", true, 302, "", "/", 405, []string{"Allow: GET, HEAD\r\n", "application/json"}},
		{"WordPress", true, 0, "wordpress", "/", 200, []string{"api.w.org"}},
		{"WordPress behind nginx", false, 0, "wordpress", "/", 200, []string{"api.w.org"}},
		{"its API", false, 0, "wordpress", "/wp-json/wp/v2/users", 200, []string{`"endpoints"`}},
		{"Next.js", true, 0, "nextjs", "/", 405, []string{nextVary, "Allow: GET\r\n", "Allow: HEAD\r\n", "Method Not Allowed"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			if c.caddy {
				t.Cleanup(world.Expose(world.Ports{TCP: map[uint16]string{80: "http", 443: "https"}}))
			}
			out := openAs(t, machine(front(c.front, c.product), false), 80).do("OPTIONS", c.path, "").raw
			for _, want := range append(c.texts, fmt.Sprintf("HTTP/1.1 %d ", c.code)) {
				if !strings.Contains(out, want) {
					t.Errorf("%q is not in %.600q", want, out)
				}
			}
		})
	}
}
