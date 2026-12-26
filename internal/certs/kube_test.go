package certs

import (
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"net/netip"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
)

// Whoever finds the keys of the control plane can use them, and nobody else's certificate is taken.
func TestClientCertificates(t *testing.T) {
	now := time.Now()
	of := func(seed string) *PKI {
		return PKIOf(identity.New(identity.Seed(seed), "", netip.Addr{}, now))
	}
	p := of("pki-one")
	for name, want := range map[string]string{"admin": "kubernetes-admin", "scheduler": "system:kube-scheduler", "apiserver": "", "etcd/server": ""} {
		b, _ := pem.Decode([]byte(p.CertFile(name)))
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		user, groups, ok := p.Who(c, now)
		if user != want || ok != (want != "") || name == "admin" && (len(groups) != 1 || groups[0] != "kubeadm:cluster-admins") {
			t.Errorf("%s is %q %v %v", name, user, groups, ok)
		}
		if _, _, ok := of("pki-two").Who(c, now); ok {
			t.Errorf("another cluster takes %s", name)
		}
	}
}

// An install that is out there keeps its keys and certificates, whatever way they are made.
func TestKeysStay(t *testing.T) {
	m := identity.New(identity.Seed("keys-stay"), "", netip.Addr{}, time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC))
	p := PKIOf(m)
	short := func(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:8]) }
	for name, want := range map[string]string{"ca": "d4e35c666ff58860", "apiserver": "9d24fcbbcd212bf2", "front-proxy-ca": "134f028babae19ac", "etcd/ca": "37ee5533dace4b86", "etcd/peer": "0d8fca59a7ac6a36", "sa": "801b6ad743c52a71", "admin": "6c3ba81670802805"} {
		k, err := p.Key(name)
		if err != nil {
			t.Fatal(err)
		}
		if got := short(x509.MarshalPKCS1PrivateKey(k)); got != want {
			t.Errorf("the key of %s is %s, and was %s", name, got, want)
		}
	}
	for name, want := range map[string]string{"front-proxy-client": "55d5d4c871ed9ce9", "etcd/ca": "819a3e27e7927cf8", "etcd/server": "50e6bdfea27c0b0f", "admin": "82596ce4eeeec317"} {
		if got := short([]byte(p.CertFile(name))); got != want {
			t.Errorf("the certificate of %s is %s, and was %s", name, got, want)
		}
	}
	if _, k := Of(m, Site).Files(); short([]byte(k)) != "cfc1e90b271ff60d" {
		t.Errorf("the key of the git server is %s", short([]byte(k)))
	}
}

// Whoever asks for a key that is there does not wait for another that is being made, and what Prepare made is there.
func TestPartsAreMadeOnce(t *testing.T) {
	p := PKIOf(identity.New(identity.Seed("pki-parts"), "", netip.Addr{}, time.Now()))
	if p.HasKey("sa") || p.HasCert("etcd/peer") || p.HasCert("ca") {
		t.Error("something is there before anybody asked")
	}
	if _, err := p.Key("sa"); err != nil || !p.HasKey("sa") {
		t.Error("the key is not kept", err)
	}
	begun, end := make(chan struct{}), make(chan struct{})
	go func() {
		_, _ = part(&p.mu, p.k, "etcd/ca").get(func() (*rsa.PrivateKey, error) {
			close(begun)
			<-end
			return RSA(p.random("etcd/ca"))
		})
	}()
	<-begun
	done := make(chan struct{})
	go func() { p.HasKey("etcd/ca"); _, _ = p.Key("sa"); close(done) }()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Error("one key waits for another")
	}
	close(end)
	stop := 3
	p.Prepare(func() bool { stop--; return stop > 0 })
	if p.HasCert("etcd/peer") {
		t.Error("it did not stop")
	}
	p.Prepare(func() bool { return true })
	for _, n := range append(p.Names(), "admin", "super-admin", "scheduler", "controller-manager") {
		if !p.HasKey(n) || !p.HasCert(n) {
			t.Errorf("%s is not there", n)
		}
	}
}
