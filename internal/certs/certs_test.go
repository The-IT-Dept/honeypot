package certs

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
)

// shake makes a TLS connection to c's configuration and returns the certificate and how long it took.
func shake(t *testing.T, conf, client *tls.Config) (tls.ConnectionState, time.Duration, error) {
	t.Helper()
	a, b := net.Pipe()
	defer func() { _, _ = a.Close(), b.Close() }()
	go func() { _ = tls.Server(b, conf).HandshakeContext(t.Context()); _, _ = io.Copy(io.Discard, b) }()
	client.InsecureSkipVerify = true
	c := tls.Client(a, client)
	start := time.Now()
	err := c.HandshakeContext(t.Context())
	return c.ConnectionState(), time.Since(start), err
}

// name returns who signed the certificate served for sni, and for what name.
func served(t *testing.T, m *Manager, sni string) (issuer, name string) {
	t.Helper()
	st, took, err := shake(t, m.Config(), &tls.Config{ServerName: sni})
	if err != nil {
		t.Fatal(err)
	}
	if took > 2*time.Second {
		t.Errorf("%s: the handshake took %s", sni, took)
	}
	c := st.PeerCertificates[0]
	return c.Issuer.CommonName, c.DNSNames[0]
}

func open(t *testing.T, o Options) *Manager {
	t.Helper()
	if o.Dir == "" {
		o.Dir = t.TempDir()
	}
	if o.Default == "" {
		o.Default = "gpu-01.example.internal"
	}
	o.Email = "ops@example.com"
	m, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// start runs m for the test and waits for it to finish what it is writing before the directory goes.
func start(t *testing.T, m *Manager) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	m.Start(ctx)
	t.Cleanup(func() {
		cancel()
		wait(t, "the end", func() bool { m.mu.Lock(); defer m.mu.Unlock(); return !m.busy })
		time.Sleep(20 * time.Millisecond)
	})
}

func wait(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("no %s after 10 seconds", what)
		}
	}
}

func TestWildcardThroughDNS(t *testing.T) {
	a := newAuthority(t, "dns-01")
	mem := &event.Memory{}
	bus := event.NewBus("test", mem)
	dir := t.TempDir()
	o := Options{Dir: dir, Zones: []string{"Example.Test."}, CA: a.URL + "/dir", Wildcard: true, Bus: bus, roots: a.roots()}
	m := open(t, o)
	a.prove = func(kind, name, _ string) error {
		if kind == "dns-01" && name == "example.test" && len(m.TXT("_ACME-challenge."+name+".")) > 0 {
			return nil
		}
		return errors.New("no proof")
	}
	if who, n := served(t, m, "a.example.test"); who != "a.example.test" || n != who {
		t.Errorf("before there is a certificate: %s from %s", n, who)
	}
	start(t, m)
	wait(t, "certificates", func() bool {
		return len(m.cache.AllMatchingCertificates("example.test")) == 1 && len(m.cache.AllMatchingCertificates("x.example.test")) == 1
	})
	for sni, want := range map[string]string{"a.example.test": "*.example.test", "WWW.example.test": "*.example.test", "example.test": "example.test"} {
		if who, n := served(t, m, sni); who != "Test Authority" || n != want {
			t.Errorf("%s: %s from %s", sni, n, who)
		}
	}
	for _, sni := range []string{"a.b.example.test", "example.com", "notexample.test", "example.test.example.com"} {
		if who, n := served(t, m, sni); who != sni || n != sni {
			t.Errorf("%s: %s from %s", sni, n, who)
		}
	}
	if who, _ := served(t, m, ""); who != "gpu-01.example.internal" {
		t.Errorf("no name: %s", who)
	}
	if m.TXT("_acme-challenge.example.test") != nil {
		t.Error("the challenge records are still there")
	}
	// A restart uses what is on disk.
	n := len(a.names())
	m2 := open(t, o)
	start(t, m2)
	wait(t, "certificate from disk", func() bool { who, _ := served(t, m2, "a.example.test"); return who == "Test Authority" })
	if len(a.names()) != n {
		t.Errorf("the restart asked for %v", a.names()[n:])
	}
	bus.Close()
	if ev := mem.Events(event.CertIssued); len(ev) != 2 || !strings.HasSuffix(ev[0].Host, "example.test") {
		t.Errorf("%+v", ev)
	}
}

func TestSingleNames(t *testing.T) {
	for _, kind := range []string{"http-01", "tls-alpn-01"} {
		t.Run(kind, func(t *testing.T) {
			a := newAuthority(t, kind)
			now := time.Now()
			o := Options{Dir: t.TempDir(), Zones: []string{"example.test"}, CA: a.URL + "/dir", PerHost: 2, roots: a.roots(), now: func() time.Time { return now }}
			m := open(t, o)
			a.prove = func(kind, name, token string) error {
				if kind == "http-01" {
					if _, ok := m.HTTPChallenge(name, "/.well-known/acme-challenge/wrong"); ok {
						return errors.New("any token will do")
					}
					if body, ok := m.HTTPChallenge(strings.ToUpper(name), "/.well-known/acme-challenge/"+token); !ok || !strings.HasPrefix(body, token+".") {
						return fmt.Errorf("%q", body)
					}
					return nil
				}
				st, _, err := shake(t, m.Config(), &tls.Config{ServerName: name, NextProtos: []string{"acme-tls/1"}})
				if err == nil && (st.NegotiatedProtocol != "acme-tls/1" || !slices.ContainsFunc(st.PeerCertificates[0].Extensions, extensionIsACME)) {
					err = errors.New("not the challenge certificate")
				}
				return err
			}
			if who, _ := served(t, m, "early.example.test"); who == "Test Authority" || len(a.names()) > 0 {
				t.Error("a certificate was asked for before Start")
			}
			start(t, m)
			idle := func() bool { m.mu.Lock(); defer m.mu.Unlock(); return !m.busy }
			if who, _ := served(t, m, "jenkins.example.test"); who != "jenkins.example.test" {
				t.Errorf("the first answer must be at once, and self-signed: %s", who)
			}
			wait(t, "certificate", func() bool { who, _ := served(t, m, "jenkins.example.test"); return who == "Test Authority" })
			for _, n := range []string{"other.example.com", "bad_name.example.test", "a.b.c.d.e.example.test", "xn--80ak6aa92e.example.test", "example.test"} {
				served(t, m, n)
				wait(t, "quiet", idle)
			}
			for _, n := range []string{"b.example.test", "c.example.test", "d.example.test"} {
				served(t, m, n)
				wait(t, "quiet", idle)
			}
			if got := a.names(); !slices.Equal(got, []string{"jenkins.example.test", "b.example.test"}) {
				t.Errorf("issued %v; the budget was 2", got)
			}
			m2 := open(t, o)
			if who, _ := served(t, m2, "jenkins.example.test"); who != "Test Authority" {
				t.Errorf("after a restart: %s", who)
			}
			now = now.Add(91 * day) // it has lapsed, and the budget is whole again
			if who, _ := served(t, m, "jenkins.example.test"); who != "jenkins.example.test" {
				t.Errorf("a certificate that has lapsed is still used: %s", who)
			}
			wait(t, "quiet", idle)
			if got := a.names(); len(got) != 3 || got[2] != "jenkins.example.test" {
				t.Errorf("not issued again: %v", got)
			}
		})
	}
}

func TestFailureHoldsEverythingBack(t *testing.T) {
	a := newAuthority(t, "http-01")
	a.prove = func(string, string, string) error { return errors.New("unreachable") }
	now := time.Now()
	m := open(t, Options{Zones: []string{"example.test"}, CA: a.URL + "/dir", PerHost: 5, roots: a.roots(), now: func() time.Time { return now }})
	start(t, m)
	ask := func(n string) {
		served(t, m, n+".example.test")
		wait(t, "quiet", func() bool { m.mu.Lock(); defer m.mu.Unlock(); return !m.busy })
	}
	for i := range 50 {
		ask(fmt.Sprintf("n%d", i))
	}
	if a.failed != 1 {
		t.Fatalf("%d failures: Let's Encrypt allows few", a.failed)
	}
	now = now.Add(61 * time.Minute)
	ask("x")
	ask("y")
	now = now.Add(61 * time.Minute)
	ask("z")
	if a.failed != 2 {
		t.Errorf("%d failures: the pause must grow", a.failed)
	}
}

func TestNobodyElseSeesTheChallengeProtocol(t *testing.T) {
	m := open(t, Options{Zones: []string{"example.test"}, PerHost: 1})
	if _, _, err := shake(t, m.Config(), &tls.Config{ServerName: "x.example.test", NextProtos: []string{"acme-tls/1"}}); err == nil {
		t.Error("acme-tls/1 was accepted with nothing being issued")
	}
	if _, ok := m.HTTPChallenge("x.example.test", "/.well-known/acme-challenge/abc"); ok {
		t.Error("a challenge that is not there was answered")
	}
}

func TestBudget(t *testing.T) {
	path := filepath.Join(t.TempDir(), "b.json")
	now := time.Now()
	clock := func() time.Time { return now }
	total := 0
	for d := range 7 { // a new process every day, and an operator who asked for far too many
		b, err := openBudget(path, 1000, clock)
		if err != nil {
			t.Fatal(err)
		}
		for i := range 100 {
			if n := fmt.Sprintf("n%d-%d.example.test", d, i); b.open(n) && b.take(n) {
				total++
				b.done(n, true)
			}
		}
		now = now.Add(day)
	}
	if total != 35 {
		t.Errorf("%d in a week", total)
	}
	b, _ := openBudget(path, 5, clock)
	if len(b.names()) != 35 {
		t.Errorf("%d names", len(b.names()))
	}
	for range 200 {
		now = now.Add(day)
		if !b.take("same.example.test") || b.take("same.example.test") {
			t.Fatal("a name may be tried once a day")
		}
		b.done("same.example.test", true)
	}
	if len(b.s.Tries) > 102 {
		t.Errorf("%d tries are remembered", len(b.s.Tries))
	}
	b.path = filepath.Join(t.TempDir(), "gone", "b.json")
	if now = now.Add(day); b.take("x.example.test") {
		t.Error("a try that could not be written down was allowed")
	}
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := openBudget(path, 5, clock); err == nil {
		t.Error("a broken budget must not read as an empty one")
	}
}

func TestIssuable(t *testing.T) {
	for n, want := range map[string]bool{"a.example.test": true, "a-b.c1.d.e.example.test": true, "a.b.c.d.e.example.test": false, "example.test": false, "a.example.com": false,
		"-a.example.test": false, "a-.example.test": false, "a..example.test": false, ".example.test": false, "*.example.test": false, "a_b.example.test": false, "xn--a.example.test": false,
		strings.Repeat("a", 64) + ".example.test": false, "a b.example.test": false, "é.example.test": false, "aexample.test": false} {
		if issuable(n, "example.test") != want {
			t.Errorf("%s: want %t", n, want)
		}
	}
}

func TestSelfSignedStaysTheSame(t *testing.T) {
	dir := t.TempDir()
	since := time.Date(2026, 9, 1, 2, 3, 4, 0, time.UTC)
	ip := netip.MustParseAddr("203.0.113.10")
	get := func(sni string) tls.ConnectionState {
		m, err := New(Options{Dir: dir, Default: "gpu-01.example.internal", Address: ip, Since: since})
		if err != nil {
			t.Fatal(err)
		}
		m.Start(t.Context()) // nothing to do without an authority
		st, _, err := shake(t, m.Config(), &tls.Config{ServerName: sni})
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	a, b := get("").PeerCertificates[0], get("").PeerCertificates[0]
	if a.SerialNumber.Cmp(b.SerialNumber) != 0 || !a.NotBefore.Equal(since) || !slices.Equal(a.RawSubjectPublicKeyInfo, b.RawSubjectPublicKeyInfo) {
		t.Error("a restart changed the certificate")
	}
	if a.Subject.CommonName != "gpu-01.example.internal" || len(a.IPAddresses) != 1 || !a.IPAddresses[0].Equal(ip.AsSlice()) {
		t.Errorf("%v %v", a.Subject, a.IPAddresses)
	}
	if i, _ := os.Stat(filepath.Join(dir, "self-signed.key")); i.Mode().Perm() != 0o600 {
		t.Errorf("the key's mode is %v", i.Mode())
	}
	s := SelfSigned{}
	for i := range 3000 { // a scanner with random names
		if _, err := s.Get(&tls.ClientHelloInfo{ServerName: fmt.Sprintf("%d.example.com", i)}); err != nil {
			t.Fatal(err)
		}
	}
	if len(s.m) > 1024 {
		t.Errorf("%d certificates held", len(s.m))
	}
	if c, err := s.Get(&tls.ClientHelloInfo{ServerName: strings.Repeat("a", 60000)}); err != nil || c == nil {
		t.Error(err)
	}
}

func TestTXTIsBounded(t *testing.T) {
	var x TXT
	for i := range 1000 {
		x.Add(fmt.Sprintf("n%d.example.test", i), "v")
		x.Add("same.example.test", fmt.Sprint(i))
	}
	if len(x.m) > maxNames || len(x.Lookup("same.example.test")) > 8 {
		t.Errorf("%d names", len(x.m))
	}
	x.Remove("absent", "v")
	x.Add("N1.example.test.", "w")
	if !slices.Equal(x.Lookup("n1.EXAMPLE.test"), []string{"v", "w"}) {
		t.Errorf("%v", x.Lookup("n1.example.test"))
	}
}
