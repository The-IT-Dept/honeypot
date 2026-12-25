package web

import (
	"crypto/tls"
	"io"
	"net/http"
	"regexp"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
)

// secured is a machine whose site has HTTPS, on both its ports.
func secured(t *testing.T, seed string) (d svc.Deps, plain *browser) {
	t.Helper()
	t.Cleanup(world.Expose(world.Ports{TCP: map[uint16]string{80: "http", 443: "https"}}))
	d, _, stop := testkit.Deps()
	t.Cleanup(stop)
	d.Machine = machine(seed, true)
	d.Homes = vfs.NewHomes(world.Build(d.Machine, testkit.Now), 16)
	return d, &browser{t, d, New(d, false), 80, "gpu.example.test", ""}
}

func overTLS(t *testing.T, d svc.Deps, in string) string {
	t.Helper()
	c, _, wait := svc.ServeTest(New(d, true), "https")
	defer wait()
	defer func() { _ = c.Close() }()
	s := tls.Client(c, &tls.Config{ServerName: "gpu.example.test", InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}}) //nolint:gosec // its own certificate
	_, _ = io.WriteString(s, in)
	out, _ := io.ReadAll(s)
	return string(out)
}

var dates = regexp.MustCompile(`(Date|Last-Modified|Etag): [^\r]*`)

// The answers are those of caddy 2.11.9 with the Caddyfile that lies on the machine.
func TestCaddy(t *testing.T) {
	d, plain := secured(t, "secured")
	for _, x := range [][2]string{
		{"GET /no/such HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n", "HTTP/1.1 404 Not Found\r\nServer: Caddy\r\nX\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"},
		{"GET /favicon.ico HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n", "HTTP/1.1 404 Not Found\r\nServer: Caddy\r\nX\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"},
		{"HEAD /no/such HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n", "HTTP/1.1 404 Not Found\r\nServer: Caddy\r\nX\r\nConnection: close\r\n\r\n"},
		{"GET /%2e%2e/%2e%2e/etc/passwd HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n", "HTTP/1.1 404 Not Found\r\nServer: Caddy\r\nX\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"},
		{"POST /robots.txt HTTP/1.1\r\nHost: a\r\nConnection: close\r\nContent-Length: 0\r\n\r\n", "HTTP/1.1 405 Method Not Allowed\r\nAllow: GET, HEAD\r\nServer: Caddy\r\nVary: Accept-Encoding\r\nX\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"},
		{"PUT /no/such HTTP/1.1\r\nHost: a\r\nConnection: close\r\nContent-Length: 0\r\n\r\n", "HTTP/1.1 404 Not Found\r\nServer: Caddy\r\nX\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"},
		{"GET /robots.txt HTTP/1.1\r\nHost: a\r\nRange: bytes=0-4\r\nConnection: close\r\n\r\n", "HTTP/1.1 206 Partial Content\r\nAccept-Ranges: bytes\r\nContent-Length: 5\r\nContent-Range: bytes 0-4/N\r\nContent-Type: text/plain; charset=utf-8\r\nX\r\nX\r\nServer: Caddy\r\nVary: Accept-Encoding\r\nX\r\nConnection: close\r\n\r\nUser-"},
		{"GET /robots.txt HTTP/1.1\r\nHost: a\r\nRange: bytes=9000-9999\r\nConnection: close\r\n\r\n", "HTTP/1.1 416 Requested Range Not Satisfiable\r\nContent-Range: bytes */N\r\nContent-Type: text/plain; charset=utf-8\r\nServer: Caddy\r\nVary: Accept-Encoding\r\nX-Content-Type-Options: nosniff\r\nX\r\nContent-Length: 33\r\nConnection: close\r\n\r\ninvalid range: failed to overlap\n"},
		{"GARBAGE\r\n\r\n", "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n400 Bad Request"},
		{"GET / HTTP/1.1\r\n\r\n", "HTTP/1.1 400 Bad Request: missing required Host header\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n400 Bad Request: missing required Host header"},
	} {
		got := regexp.MustCompile(`(bytes [0-9*-]+/)\d+`).ReplaceAllString(dates.ReplaceAllString(overTLS(t, d, x[0]), "X"), "${1}N")
		if got != x[1] {
			t.Errorf("%q:\n got %q\nwant %q", x[0], got, x[1])
		}
	}
	for p, via := range map[string]string{"/.env": "", "/login": "1.1 Caddy", "/phpinfo.php": "0.0 Caddy"} {
		r := plain.check(plain.get(p), http.StatusOK)
		if h := r.Header; strings.Contains(strings.ToLower(r.raw), "nginx") || h.Get("Via") != via || (h.Get("Server") == "Caddy") != (via == "") {
			t.Errorf("%s: %.600s", p, r.raw)
		}
	}
	// The same server has the same site on port 80. Neither says a word about HTTP/3, for which nothing listens.
	r := plain.get("/no/such")
	if r.StatusCode != http.StatusNotFound || r.Header.Get("Server") != "Caddy" || r.Header.Get("Alt-Svc") != "" || r.body != "" {
		t.Errorf("on port 80: %q", r.raw)
	}
	c, _, wait := svc.ServeTest(New(d, false), "http")
	_, _ = io.WriteString(c, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00")
	out := make([]byte, 9)
	if _, err := io.ReadFull(c, out); err != nil || out[3] != 4 {
		t.Errorf("no settings for a client of HTTP/2: %q %v", out, err)
	}
	_ = c.Close()
	wait()
}

// Without HTTPS nobody can compare the name with the handshake, and the site is nginx's as ever.
func TestNginxWithoutHTTPS(t *testing.T) {
	defer world.Expose(world.Ports{TCP: map[uint16]string{80: "http"}})()
	if r := open(t).get("/favicon.ico"); r.StatusCode != http.StatusNotFound || r.Header.Get("Server") != serverName {
		t.Errorf("%q", r.raw)
	}
}
