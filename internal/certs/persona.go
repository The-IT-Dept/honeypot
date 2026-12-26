package certs

import (
	"crypto"
	"crypto/x509/pkix"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
)

// head is which of the servers has the control plane: world.Head, counted from the first that has no GPUs.
const head = 2

// made holds what Of returned, by seed and kind: a machine has one of each.
var made sync.Map

type persona struct {
	seed, name string
	kind       Kind
}

// Of is the certificate that a program of the Linux machine shows. Keys, dates and serial numbers follow from the seed.
// It must not be changed.
func Of(m *identity.Machine, k Kind) *SelfSigned {
	if k == Kubernetes || k == Webhook { // the cluster is one, whichever machine asks
		m = m.Front()
	}
	key := persona{string(m.Own()), m.FQDN(), k}
	if s, ok := made.Load(key); ok {
		return s.(*SelfSigned)
	}
	label := fmt.Sprint("certs/", int(k))
	// Some day between the installation and the last boot, when somebody set the program up.
	at := m.Installed.Add(time.Duration(m.Own().Int(label+"/at", int(m.Boot.Sub(m.Installed)/time.Second))) * time.Second)
	random := func(authority bool) func() uint64 {
		l := label + "/key"
		if authority {
			l = label + "/authority"
		}
		return m.Own().Rand(l).Uint64
	}
	s := &SelfSigned{Kind: k, Default: m.FQDN(), Since: at, random: random, Make: func(authority bool) (crypto.Signer, error) {
		if k == Webhook {
			return elliptic256(random(authority))
		}
		return RSA(random(authority))
	}}
	switch k {
	case OpenSSL:
		s.Address = m.PublicIP
		if o := m.Story; m.Own().Int(label+"/subject", 3) > 0 { // most people fill in the form
			s.Subject = pkix.Name{Country: []string{o.Site.CC}, Locality: []string{o.Site.City}, Organization: []string{o.Organisation}}
		}
	case Snakeoil: // comes with the first package that wants it
		s.Since = m.Installed.Add(time.Duration(m.Own().Int(label+"/at", 3600)) * time.Second)
	case MySQL:
		s.Default, s.Issuer = "MySQL_Server_"+mysqlVersion+"_Auto_Generated_Server_Certificate", "MySQL_Server_"+mysqlVersion+"_Auto_Generated_CA_Certificate"
	case Kubernetes: // by kubeadm, a moment before the cluster was there
		s.Since = m.Installed.Add(26*time.Hour - time.Minute)
		s.Default, s.Issuer, s.Life = "kube-apiserver", "kubernetes", year
		s.Names = []string{"kubernetes", "kubernetes.default", "kubernetes.default.svc", "kubernetes.default.svc.cluster.local", m.Story.Host("head")}
		slices.Sort(s.Names) // as kubeadm does
		s.Addresses = []netip.Addr{netip.MustParseAddr("10.96.0.1"), m.Server(head)}
	case Site: // before the machines were given it
		s.Since = m.Front().Installed.Add(-time.Duration(20+m.Seed.Int(label+"/before", 400)) * 24 * time.Hour)
		s.Default, s.Issuer = "git."+m.Domain, m.Story.Organisation+" "+m.Pick(label+"/authority", "Internal CA", "Root CA", "IT CA", "Private CA")
		s.Names = []string{"gitlab." + m.Domain, m.FQDN()}
	case Kubelet: // made when it starts without one
		s.Since = m.Boot.Add(21 * time.Second)
		s.Default, s.Issuer, s.Life = fmt.Sprintf("%s@%d", m.Hostname, s.Since.Unix()), fmt.Sprintf("%s-ca@%d", m.Hostname, s.Since.Unix()), year
		s.Names = []string{m.Hostname}
		s.Since = s.Since.Add(-time.Hour)
	case Webhook: // its Helm chart has a job that makes one, for a hundred years
		s.Default, s.Issuer, s.Life = "ingress-nginx-controller-admission", "nil1", 100*year
		s.Names, s.Subject = []string{"ingress-nginx-controller-admission.ingress-nginx.svc"}, pkix.Name{Organization: []string{"nil2"}}
	}
	got, _ := made.LoadOrStore(key, s)
	return got.(*SelfSigned)
}

const (
	year         = 365 * 24 * time.Hour
	mysqlVersion = "8.0.46"
)
