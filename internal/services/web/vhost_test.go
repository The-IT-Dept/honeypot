package web

import (
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"

	_ "github.com/the-it-dept/honeypot/internal/services/ai"
	_ "github.com/the-it-dept/honeypot/internal/services/cloud"
	"github.com/the-it-dept/honeypot/internal/svc"
)

func named(s *site, host string) string { of, _ := s.meant(host); return of }

// What a name says decides who answers.
func TestNamesMean(t *testing.T) {
	b := openAs(t, machine("means", false), 443)
	s := newSite(b.d, true)
	for host, want := range map[string]string{
		"grafana.example.test": "grafana", "www.grafana.example.test": "grafana", "dev.jenkins-ci2.example.test": "jenkins", "n8n.example.test": "n8n", "s3.example.test": "minio", "k8s.example.test": "kube-apiserver",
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
	n := map[string]int{}
	for i := range 10_000 {
		n[named(s, "h"+s.m.Seed.Hex(fmt.Sprint("name ", i), 9)+".example.test")]++
	}
	if n[""] < 5500 || n[""] > 8500 {
		t.Errorf("the site is %d of 10000", n[""])
	}
	for of, k := range n {
		if of != "" && k > 1000 {
			t.Errorf("%s is %d of 10000", of, k)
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
