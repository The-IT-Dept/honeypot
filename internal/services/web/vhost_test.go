package web

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/net/http2"

	_ "github.com/the-it-dept/honeypot/internal/services/ai"
	_ "github.com/the-it-dept/honeypot/internal/services/cloud"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
)

func named(s *site, host string) string { of, _ := s.meant(host); return of }

// What a name says decides who answers.
func TestNamesMean(t *testing.T) {
	b := openAs(t, machine("means", false), 443)
	s := newSite(b.d, true)
	for host, want := range map[string]string{
		"grafana.example.test": "grafana", "www.grafana.example.test": "grafana", "dev.jenkins-ci2.example.test": "jenkins", "n8n.example.test": "n8n", "n8n-2.example.test": "n8n", "db01.example.test": "web/phpmyadmin", "9f3cd71b.example.test": named(s, "www.9f3cd71b.example.test"), "s3.example.test": "minio", "k8s.example.test": "kube-apiserver",
		"whm.example.test": "web/whm", "oldwebmail.example.test": "web/roundcube", "update.update.whm.example.test": "web/whm", "admin.gitlab.example.test": "web/gitlab",
		"staging.admin.example.test": "web/portal", "autodiscover.example.test": "site/owa",
		"www.example.test": "", "dev.example.test": "", "example.test": "", "192.0.2.7": "", "grafana.example.com": "", "smtp.example.test": "", b.d.Machine.FQDN(): "",
	} {
		if got := named(s, host); got != want {
			t.Errorf("%s leads to %q, want %q", host, got, want)
		}
	}
	for _, x := range []string{"qwxkd", "a8f3zz", "newthing"} {
		if a, b := named(s, x+".example.test"), named(s, "www."+x+".example.test"); a != b {
			t.Errorf("%s is %q, and with www %q", x, a, b)
		}
	}
}

// All that a table names is there.
func TestMeaningsExist(t *testing.T) {
	b := openAs(t, machine("means", false), 443)
	s := newSite(b.d, true)
	all := []string{}
	for _, l := range []map[string]string{means, maybe} {
		for of := range maps.Values(l) {
			all = append(all, strings.Split(of, "|")...)
		}
	}
	for _, r := range rare {
		all = append(all, r.of)
	}
	slices.Sort(all)
	for _, of := range slices.Compact(all) {
		kind, name, ok := strings.Cut(of, "/")
		switch {
		case of == "" || of == "web/portal":
		case !ok:
			if _, ok := svc.Lookup(of); !ok && of != "couchdb" && of != "clickhouse" { // which the test does not have
				t.Errorf("no service %s", of)
			}
		case kind == "site":
			if !slices.ContainsFunc(s.products, func(p product) bool { return p.name == name }) {
				t.Errorf("no product %s", name)
			}
		case s.program(name) == nil:
			t.Errorf("no program %s", name)
		}
	}
}

// Somebody who asks ten thousand names that nobody ever gave finds mostly the site, and of the rest nothing often.
func TestUnknownNames(t *testing.T) {
	b := openAs(t, machine("unknown", false), 443)
	s := newSite(b.d, true)
	for kind, name := range map[string]func(i string) string{
		"hexadecimal": func(i string) string { return s.m.Seed.Hex("name "+i, 12) },
		"UUIDs":       func(i string) string { return s.m.Seed.UUID("name " + i) },
		"letters":     func(i string) string { return strings.ToLower(world.Token(s.m.Seed, "name "+i, letters, 10)) },
	} {
		n, said := map[string]int{}, 0
		for i := range 10_000 {
			of, called := s.meant(name(fmt.Sprint(i)) + ".example.test")
			if n[of]++; called != "" {
				said++
			}
		}
		if n[""] < 5500 || n[""] > 8500 {
			t.Errorf("%s: the site is %d of 10000", kind, n[""])
		}
		for of, k := range n {
			if of != "" && k > 1000 {
				t.Errorf("%s: %s is %d of 10000", kind, of, k)
			}
		}
		if said > 200 {
			t.Errorf("%s: %d of 10000 are taken to say something", kind, said)
		}
	}
	if len(s.variants.of) > 0 {
		t.Error("asking what a name means has made something")
	}
}

// A service behind the site answers as itself, in the words of a proxy.
func TestThrough(t *testing.T) {
	for _, caddy := range []bool{false, true} {
		b := openAs(t, machine("through", false), 80)
		if caddy {
			_, b = secured(t, "through")
		}
		r := b.get("/api/health", "Host", "grafana.example.test")
		if r.StatusCode != http.StatusOK || !strings.Contains(r.body, `"database": "ok"`) {
			t.Fatalf("grafana's health: %d %q", r.StatusCode, r.body)
		}
		want := map[bool][2]string{true: {"1.1 Caddy", ""}, false: {"", serverName}}[caddy]
		if r.Header.Get("Via") != want[0] || r.Header.Get("Server") != want[1] {
			t.Errorf("caddy %v: %q", caddy, r.raw)
		}
		if l := r.of("http.request"); len(l) != 1 || l[0].Data["product"] != "grafana" {
			t.Errorf("recorded %d times: %v", len(l), l)
		}
		if r := b.get("/login", "Host", "vault.example.test", "X-Forwarded-For", "192.0.2.1"); r.StatusCode == http.StatusBadGateway {
			t.Errorf("vault: %q", r.raw)
		}
	}
}

// Without TLS no cookie is for TLS only, or whoever has the right password is still not signed in with his own client. And
// the head of a websocket is the one that nginx 1.30 gave when it was asked.
func TestThroughPlain(t *testing.T) {
	b := openAs(t, machine("through", false), 80)
	if r := at(b, "webmail").get("/"); !strings.Contains(r.raw, "Set-Cookie: roundcube_sessid=") || strings.Contains(r.raw, "; secure") {
		t.Errorf("webmail: %.900q", r.raw)
	}
	in := false
	for i := 0; i < 40 && !in; i++ {
		r := at(b, "nextcloud").do("POST", "/index.php/login", fmt.Sprintf("user=admin&password=try-%d", i/2))
		if in = r.StatusCode == http.StatusSeeOther; strings.Contains(r.raw, "; secure") {
			t.Errorf("nextcloud: %d %.900q", r.StatusCode, r.raw)
		}
	}
	if !in {
		t.Error("nextcloud lets nobody in")
	}

	c, _, wait := svc.ServeTest(b.s, "http")
	defer func() { _ = c.Close(); wait() }()
	_, _ = io.WriteString(c, "GET /ws?clientId=zq HTTP/1.1\r\nHost: comfyui.example.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n")
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	head := make([]byte, 0, 512)
	for one := make([]byte, 1); !strings.HasSuffix(string(head), "\r\n\r\n"); head = append(head, one[0]) {
		if _, err := c.Read(one); err != nil {
			t.Fatal(err, string(head))
		}
	}
	_, rest, _ := strings.Cut(string(head), " GMT\r\n")
	if want := "Connection: upgrade\r\nSec-Websocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\nUpgrade: websocket\r\n\r\n"; rest != want {
		t.Errorf("the head of a websocket: %q", head)
	}
}

// Behind HTTPS, whatever the certificate was asked for: over HTTP/2 as over HTTP/1.1, and for a conversation that is
// neither. An address, or a name of somebody else's, is the site.
func TestThroughTLS(t *testing.T) {
	d, _ := secured(t, "over tls")
	open := func(protocol string) (net.Conn, func()) {
		c, _, wait := svc.ServeTest(New(d, true), "https")
		s := tls.Client(c, &tls.Config{ServerName: "git.example.test", InsecureSkipVerify: true, NextProtos: []string{protocol}}) //nolint:gosec // its own certificate
		if err := s.HandshakeContext(t.Context()); err != nil {
			t.Fatal(err)
		}
		return s, func() { _ = c.Close(); wait() }
	}
	c, done := open("h2")
	cc, err := (&http2.Transport{}).NewClientConn(c) //nolint:staticcheck // as in httpx
	if err != nil {
		t.Fatal(err)
	}
	get := func(host, path string) (*http.Response, string) {
		t.Helper()
		r, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+host+path, nil)
		res, err := cc.RoundTrip(r) //nolint:staticcheck // as in httpx
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res, string(b)
	}
	if r, b := get("grafana.example.test", "/api/health"); r.StatusCode != http.StatusOK || !strings.Contains(b, `"database"`) || r.Header.Get("Via") != "1.1 Caddy" || r.Header.Get("Server") != "" {
		t.Errorf("grafana: %v %q", r.Header, b)
	}
	if r, b := get("whm.example.test", "/"); r.Header.Get("Server") != "cpsrvd" || !strings.Contains(b, "WHM Login") {
		t.Errorf("whm: %v %.100q", r.Header, b)
	}
	if r, _ := get("webmail.example.test", "/"); !strings.Contains(r.Header.Get("Set-Cookie"), "; secure;") {
		t.Errorf("webmail over TLS: %v", r.Header)
	}
	if r, _ := get("192.0.2.1", "/"); r.Header.Get("Via") == "1.1 Caddy" && r.Header.Get("X-Frame-Options") != "" {
		t.Errorf("an address: %v", r.Header)
	}
	if r, _ := get("*.example.test", "/"); r.StatusCode >= 500 {
		t.Errorf("a wildcard: %d", r.StatusCode)
	}
	done()

	c, done = open("http/1.1")
	defer done()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	ws, res, err := websocket.Dial(ctx, "ws://comfyui.example.test/ws?clientId=zq", &websocket.DialOptions{HTTPClient: &http.Client{Transport: &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) { return c, nil }}}}) //nolint:bodyclose // it has none
	if err != nil {
		t.Fatal(err)
	}
	if l := res.Header["Server"]; len(res.Header["Date"]) != 1 || len(l) != 2 || l[0] != "Caddy" || res.Header.Get("Via") != "" { // as Caddy 2.11.9 does it
		t.Errorf("the head of a websocket: %v", res.Header)
	}
	if _, b, err := ws.Read(ctx); err != nil || !strings.Contains(string(b), `"sid"`) {
		t.Errorf("comfyui says %q, %v", b, err)
	}
	_ = ws.CloseNow()
}

// Two who come do not see what the other did, and a name leads both to the same.
func TestFrontsAreEachOnesOwn(t *testing.T) {
	b := openAs(t, machine("apart", false), 443)
	r := at(b, "globalprotect").do("POST", "/ssl-vpn/hipreport.esp", "", "Cookie", "SESSID=/../../../var/appweb/sslvpndocs/global-protect/zq.txt")
	if r.StatusCode != http.StatusOK {
		t.Fatal(r.raw)
	}
	at(b, "globalprotect").check(at(b, "globalprotect").get("/global-protect/zq.txt"), 403)
	other := *at(b, "globalprotect")
	other.from = "198.51.100.77:40000"
	other.check(other.get("/global-protect/zq.txt"), 404)
	for _, n := range []string{"qwxkd", "a8f3zz", "crm", "files", "vpn"} {
		x, y := *at(b, n), *at(b, n)
		y.from = other.from
		if p, q := x.get("/").of("http.request")[0].Data["product"], y.get("/").of("http.request")[0].Data["product"]; p != q {
			t.Errorf("%s is %v to one and %v to another", n, p, q)
		}
	}
}

// A name that is this site with one product has that product and nothing else that gives another away.
func TestSitesByName(t *testing.T) {
	_, b := secured(t, "variants")
	for _, x := range []struct {
		name, path string
		code       int
		says       string
	}{
		{"owa", "/", 302, "/owa/"}, {"owa", "/owa/auth/logon.aspx", 200, "Outlook"}, {"owa", "/.env", 404, "Server: Microsoft-IIS/10.0"}, {"owa", "/none", 404, "Server: Microsoft-IIS/10.0"},
		{"fortinet", "/", 302, "/remote/login"}, {"fortinet", "/remote/login", 200, ""}, {"tomcat", "/", 200, "\r\n\r\n<?xml version"}, {"nacos", "/", 302, "/nacos/"},
		{"api", "/no/such", 404, ""}, {"my", "/", 200, ""}, {"app", "/", 200, "/_next/"}, {"crm", "/", 200, "CRM"}, {"admin", "/", 200, "Admin"},
	} {
		c := at(b, x.name)
		c.check(c.get(x.path), x.code, x.says)
	}
}
