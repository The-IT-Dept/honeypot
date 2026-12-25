package certs

import (
	"crypto/x509"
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
