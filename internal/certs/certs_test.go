package certs

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/testkit/raced"
	"github.com/the-it-dept/honeypot/internal/xcrypto/prime"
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
	if took > raced.Limit(2*time.Second) {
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
	if o.Self == nil {
		o.Self = &SelfSigned{Default: "gpu-01.example.internal"}
	}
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
	if who, n := served(t, m, "a.example.test"); who != "*.example.test" || n != who {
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
	// Any other name gets the one certificate there is, never one with the name in it.
	for _, sni := range []string{"example.com", "notexample.test", "example.test.example.com"} {
		if who, n := served(t, m, sni); who != "gpu-01.example.internal" || n != who {
			t.Errorf("%s: %s from %s", sni, n, who)
		}
	}
	if who, n := served(t, m, "a.b.example.test"); who != "*.example.test" || n != who {
		t.Errorf("a name too deep for the real wildcard: %s from %s", n, who)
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
			if who, _ := served(t, m, "jenkins.example.test"); who != "*.example.test" {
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
			if who, _ := served(t, m, "jenkins.example.test"); who != "*.example.test" {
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

func machine(seed string) *identity.Machine {
	return identity.New(identity.Seed(seed), "b300", netip.MustParseAddr("203.0.113.10"), time.Now().Add(-48*time.Hour))
}

func TestOneCertificateWhateverTheName(t *testing.T) {
	m := machine("one")
	get := func(sni string) *x509.Certificate {
		made.Clear() // as after a restart
		x := open(t, Options{Self: Of(m, OpenSSL), Zones: []string{"example.test"}})
		st, _, err := shake(t, x.Config(), &tls.Config{ServerName: sni})
		if err != nil {
			t.Fatal(err)
		}
		return st.PeerCertificates[0]
	}
	a := get("")
	for _, sni := range []string{"zq-random.example.org", "localhost", strings.Repeat("a", 200)} {
		if b := get(sni); b.SerialNumber.Cmp(a.SerialNumber) != 0 || !b.NotBefore.Equal(a.NotBefore) || !slices.Equal(a.RawSubjectPublicKeyInfo, b.RawSubjectPublicKeyInfo) {
			t.Errorf("%.30s: %v, %v", sni, b.Subject, b.NotBefore)
		}
	}
	if a.Subject.CommonName != m.FQDN() || len(a.IPAddresses) != 1 || a.NotBefore.Before(m.Installed) || a.NotBefore.After(m.Boot) || a.PublicKeyAlgorithm != x509.RSA {
		t.Errorf("%v %v %v", a.Subject, a.IPAddresses, a.NotBefore)
	}
	one, two := get("one.example.test"), get("two.example.test")
	if one.SerialNumber.Cmp(two.SerialNumber) != 0 || !slices.Equal(one.DNSNames, []string{"*.example.test", "example.test"}) {
		t.Errorf("names in a zone share its certificate: %v, %v", one.DNSNames, two.DNSNames)
	}
}

// Each program makes its own, with a key and a day of its own, and what belongs in it.
func TestKinds(t *testing.T) {
	m := machine("two")
	keys := map[string]Kind{}
	for _, c := range []struct {
		kind         Kind
		cn, issuer   string
		names, chain int
		ca           bool
		days         int
	}{
		{OpenSSL, m.FQDN(), m.FQDN(), 1, 1, true, 3650},
		{Snakeoil, m.FQDN(), m.FQDN(), 1, 1, false, 3650},
		{MySQL, "MySQL_Server_8.0.46_Auto_Generated_Server_Certificate", "MySQL_Server_8.0.46_Auto_Generated_CA_Certificate", 0, 2, false, 3650},
		{Kubernetes, "kube-apiserver", "kubernetes", 5, 1, false, 365},
		{Kubelet, m.Hostname + "@", m.Hostname + "-ca@", 1, 2, false, 365},
		{Webhook, "", "", 2, 1, false, 36500},
	} {
		s := Of(m, c.kind)
		x, err := s.Get(&tls.ClientHelloInfo{ServerName: "anything.example.org"})
		if err != nil {
			t.Fatal(err)
		}
		l := x.Leaf
		if !strings.HasPrefix(l.Subject.CommonName, c.cn) || !strings.HasPrefix(l.Issuer.CommonName, c.issuer) || len(l.DNSNames) != c.names || len(x.Certificate) != c.chain || l.IsCA != c.ca {
			t.Errorf("%d: %v by %v for %v, chain of %d, CA %t", c.kind, l.Subject, l.Issuer, l.DNSNames, len(x.Certificate), l.IsCA)
		}
		if d := int(l.NotAfter.Sub(l.NotBefore).Hours() / 24); d != c.days || time.Now().Before(l.NotBefore) || time.Now().After(l.NotAfter) {
			t.Errorf("%d: %v to %v", c.kind, l.NotBefore, l.NotAfter)
		}
		if old, twice := keys[string(l.RawSubjectPublicKeyInfo)]; twice {
			t.Errorf("%d has the key of %d", c.kind, old)
		}
		if k, ok := l.PublicKey.(*rsa.PublicKey); ok != (c.kind != Webhook) || ok && k.N.BitLen() != 2048 {
			t.Errorf("%d: a key of %T", c.kind, l.PublicKey)
		}
		keys[string(l.RawSubjectPublicKeyInfo)] = c.kind
		if c.chain == 2 {
			ca, err := x509.ParseCertificate(x.Certificate[1])
			if err != nil || l.CheckSignatureFrom(ca) != nil && c.kind != MySQL { // whose authority says nothing of what its key is for
				t.Errorf("%d: the chain is broken: %v", c.kind, err)
			}
		}
	}
	was, err := Of(m, Webhook).Get(&tls.ClientHelloInfo{})
	made.Delete(persona{string(m.Seed), m.FQDN(), Webhook}) // as a restart does
	now, again := Of(m, Webhook).Get(&tls.ClientHelloInfo{})
	if err != nil || again != nil || !bytes.Equal(was.Certificate[0], now.Certificate[0]) || now.Leaf.Subject.String() != "O=nil2" || now.Leaf.Issuer.String() != "O=nil1" {
		t.Errorf("the webhook's: %v, %v, %v by %v", err, again, now.Leaf.Subject, now.Leaf.Issuer)
	}
	if x := Of(m, Snakeoil); x != Of(m, Snakeoil) || Of(machine("three"), Snakeoil) == x {
		t.Error("one for each machine, and always the same")
	}
}

// nginx with OpenSSL 3.0 refuses TLS 1.1 and prefers AES-256 whatever the client's order.
func TestTLSIsOpenSSLs(t *testing.T) {
	conf := (&SelfSigned{Default: "a", Make: func(bool) (crypto.Signer, error) {
		return RSA(rand.New(rand.NewPCG(1, 2)).Uint64)
	}}).Config()
	if _, _, err := shake(t, conf, &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11}); err == nil || !strings.Contains(err.Error(), "protocol version not supported") {
		t.Errorf("TLS 1.1: %v", err)
	}
	for want, offer := range map[uint16][]uint16{
		tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384: nil, // Go's own order puts AES-128 first
		tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256: {tls.TLS_RSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
		tls.TLS_RSA_WITH_AES_128_CBC_SHA:          {tls.TLS_RSA_WITH_AES_128_CBC_SHA},
	} {
		st, _, err := shake(t, conf, &tls.Config{MaxVersion: tls.VersionTLS12, CipherSuites: offer})
		if err != nil || st.CipherSuite != want {
			t.Errorf("%s instead of %s: %v", tls.CipherSuiteName(st.CipherSuite), tls.CipherSuiteName(want), err)
		}
	}
	if _, _, err := shake(t, conf, &tls.Config{MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA}}); err == nil {
		t.Error("3DES was taken")
	}
	if st, _, err := shake(t, conf, &tls.Config{}); err != nil || st.Version != tls.VersionTLS13 {
		t.Errorf("TLS 1.3: %v", err)
	}
}

// Another program on the machine has its own certificate, but uses the real ones for the names that have one.
func TestAs(t *testing.T) {
	a := newAuthority(t, "dns-01")
	a.prove = func(string, string, string) error { return nil }
	m := open(t, Options{Zones: []string{"example.test"}, CA: a.URL + "/dir", Wildcard: true, roots: a.roots()})
	start(t, m)
	wait(t, "certificates", func() bool { return len(m.cache.AllMatchingCertificates("x.example.test")) == 1 })
	conf := As(m, &SelfSigned{Kind: Snakeoil, Default: "mail"})
	for sni, want := range map[string]string{"mx.example.test": "Test Authority", "": "mail", "example.org": "mail"} {
		if st, _, err := shake(t, conf, &tls.Config{ServerName: sni}); err != nil || st.PeerCertificates[0].Issuer.CommonName != want {
			t.Errorf("%q: %v %v", sni, st.PeerCertificates, err)
		}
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

// One seed gives one RSA key, and a certificate of limited life is replaced when it runs out, not before.
func TestServiceCertificates(t *testing.T) {
	random := func() func() uint64 { return rand.New(rand.NewPCG(1, 2)).Uint64 }
	a, err := RSA(random())
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := RSA(random()); !a.Equal(b) || a.N.BitLen() != 2048 {
		t.Error("the same numbers gave two keys")
	}
	if _, err := RSA(func() uint64 { return 0 }); err == nil {
		t.Error("a key out of nothing")
	}
	life := 180 * 24 * time.Hour
	get := func(age time.Duration) *x509.Certificate {
		s := SelfSigned{Default: "WS-1", Key: a, Life: life, Since: time.Now().Add(-age), Kind: Windows}
		c, err := s.Get(&tls.ClientHelloInfo{ServerName: "WS-1"})
		if err != nil {
			t.Fatal(err)
		}
		return c.Leaf
	}
	for _, age := range []time.Duration{time.Hour, life - time.Hour, life + time.Hour, 5*life + time.Hour} {
		x := get(age)
		if now := time.Now(); now.Before(x.NotBefore) || now.After(x.NotAfter) || x.NotAfter.Sub(x.NotBefore) != life {
			t.Errorf("after %v: %v to %v", age, x.NotBefore, x.NotAfter)
		}
		if x.PublicKeyAlgorithm != x509.RSA || x.SignatureAlgorithm != x509.SHA256WithRSA || len(x.DNSNames)+len(x.IPAddresses) > 0 || x.BasicConstraintsValid || len(x.ExtKeyUsage) != 1 {
			t.Errorf("%+v", x)
		}
	}
	s := SelfSigned{Default: "WS-1", Key: a, Life: life, Since: time.Now().Add(-life + 2*time.Second), Kind: Windows}
	first, _ := s.Get(&tls.ClientHelloInfo{})
	if again, _ := s.Get(&tls.ClientHelloInfo{}); again != first {
		t.Error("not kept")
	}
	time.Sleep(3 * time.Second)
	if next, _ := s.Get(&tls.ClientHelloInfo{}); next == first || next.Leaf.SerialNumber.Cmp(first.Leaf.SerialNumber) == 0 {
		t.Error("a certificate that has run out is still in use")
	}
}

// openssl req writes the extensions in another order than Go, and ssl-cert's configuration in a third.
func TestOrderOfExtensions(t *testing.T) {
	for k, want := range map[Kind]string{OpenSSL: "14 35 19! 17", Snakeoil: "19 17 14", Windows: "37 15!"} {
		c, err := (&SelfSigned{Kind: k, Default: "a.b"}).Get(&tls.ClientHelloInfo{})
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, e := range c.Leaf.Extensions {
			got = append(got, fmt.Sprint(e.Id[len(e.Id)-1])+map[bool]string{true: "!"}[e.Critical])
		}
		if s := strings.Join(got, " "); s != want {
			t.Errorf("kind %d: %s, want %s", k, s, want)
		}
	}
}

// What was looked for in advance is all that a kubelet's certificate takes time for.
func TestPrepareAKubelet(t *testing.T) {
	defer prime.Recall(nil)
	m := machine("search")
	prime.Recall(nil)
	Of(m, Kubelet).Prepare(func() bool { return true })
	if len(prime.Grown()) != 4 {
		t.Fatal("two keys have four primes")
	}
	if _, err := Of(m, Kubelet).Get(&tls.ClientHelloInfo{}); err != nil {
		t.Fatal(err)
	}
	if l := prime.Grown(); l != nil {
		t.Errorf("it had to look for %d more", len(l))
	}
}
