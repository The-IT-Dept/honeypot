package certs

import (
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
)

// PKI is what kubeadm keeps in /etc/kubernetes/pki of the control plane: the keys of the cluster's authorities, and what
// they signed. All of it follows from the seed, and each part is made once, when somebody first asks for it. Whoever
// wants another part does not wait for it.
type PKI struct {
	m  *identity.Machine
	mu sync.Mutex
	k  map[string]*once[*rsa.PrivateKey]
	c  map[string]*once[[]byte]
}

// once is something that takes a while to make.
type once[T any] struct {
	sync.Once
	there atomic.Bool
	v     T
	err   error
}

func (o *once[T]) get(f func() (T, error)) (T, error) {
	o.Do(func() {
		o.v, o.err = f()
		o.there.Store(true)
	})
	return o.v, o.err
}

// part is the one of a name in l, which mu guards.
func part[T any](mu *sync.Mutex, l map[string]*once[T], name string) *once[T] {
	mu.Lock()
	defer mu.Unlock()
	if l[name] == nil {
		l[name] = new(once[T])
	}
	return l[name]
}

var pkis sync.Map

// PKIOf is that of the cluster that m belongs to. Machines of one seed share it.
func PKIOf(m *identity.Machine) *PKI {
	m = m.Front()
	p, ok := pkis.Load(string(m.Seed) + m.FQDN())
	if !ok {
		p, _ = pkis.LoadOrStore(string(m.Seed)+m.FQDN(), &PKI{m: m, k: map[string]*once[*rsa.PrivateKey]{}, c: map[string]*once[[]byte]{}})
	}
	return p.(*PKI) //nolint:forcetypeassert // nothing else is kept in it
}

// client is a certificate that lets somebody in, or a server's: its name, the authority that signed it, and the groups.
type client struct {
	name, by string
	groups   []string
	server   bool
}

// issued are the files of the directory, without ".crt" and ".key".
func (p *PKI) issued() map[string]client {
	return map[string]client{"ca": {name: "kubernetes"}, "front-proxy-ca": {name: "front-proxy-ca"}, "etcd/ca": {name: "etcd-ca"},
		"apiserver-kubelet-client": {name: "kube-apiserver-kubelet-client", by: "ca", groups: []string{"kubeadm:cluster-admins"}}, "front-proxy-client": {name: "front-proxy-client", by: "front-proxy-ca"},
		"apiserver-etcd-client": {name: "kube-apiserver-etcd-client", by: "etcd/ca"}, "etcd/healthcheck-client": {name: "kube-etcd-healthcheck-client", by: "etcd/ca"},
		"etcd/server": {name: p.m.Story.Host("head"), by: "etcd/ca", server: true}, "etcd/peer": {name: p.m.Story.Host("head"), by: "etcd/ca", server: true},
		"admin": {name: "kubernetes-admin", by: "ca", groups: []string{"kubeadm:cluster-admins"}}, "super-admin": {name: "kubernetes-super-admin", by: "ca", groups: []string{"system:masters"}},
		"controller-manager": {name: "system:kube-controller-manager", by: "ca"}, "scheduler": {name: "system:kube-scheduler", by: "ca"}}
}

// Names lists what is in the directory itself, not in the configuration files beside it.
func (p *PKI) Names() []string {
	return []string{"ca", "apiserver", "apiserver-kubelet-client", "apiserver-etcd-client", "front-proxy-ca", "front-proxy-client", "etcd/ca", "etcd/server", "etcd/peer", "etcd/healthcheck-client"}
}

// Key is one of the private keys. "sa" signs the tokens of service accounts.
func (p *PKI) Key(name string) (*rsa.PrivateKey, error) {
	return part(&p.mu, p.k, name).get(func() (*rsa.PrivateKey, error) { return RSA(p.random(name)) })
}

// random gives the numbers that a key is made of.
func (p *PKI) random(name string) func() uint64 {
	label := "kube/pki/" + name
	switch name { // these two the server shows already
	case "ca":
		label = fmt.Sprint("certs/", int(Kubernetes), "/authority")
	case "apiserver":
		label = fmt.Sprint("certs/", int(Kubernetes), "/key")
	}
	return p.m.Seed.Rand(label).Uint64
}

// HasKey reports whether Key has nothing to make.
func (p *PKI) HasKey(name string) bool { return part(&p.mu, p.k, name).there.Load() }

// HasCert is HasKey for Cert.
func (p *PKI) HasCert(name string) bool {
	if name == "ca" || name == "apiserver" {
		return Of(p.m, Kubernetes).Has()
	}
	return part(&p.mu, p.c, name).there.Load()
}

// Prepare finds all the keys and makes them, for those who come later. It calls rest between two steps, and ends when
// that says no.
func (p *PKI) Prepare(rest func() bool) {
	names := append(p.Names(), "sa")
	for n := range p.issued() {
		if !slices.Contains(names, n) { // those in the configuration files
			names = append(names, n)
		}
	}
	for _, n := range names {
		Search(p.random(n), rest)
		if !rest() {
			return
		}
		if p.KeyFile(n); n != "sa" {
			p.CertFile(n)
		}
	}
}

// KeyFile is a private key as a file has it, and PublicFile the other half.
func (p *PKI) KeyFile(name string) string {
	k, err := p.Key(name)
	if err != nil {
		return ""
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)}))
}

// PublicFile is the public half of a key.
func (p *PKI) PublicFile(name string) string {
	k, err := p.Key(name)
	if err != nil {
		return ""
	}
	der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

// CertFile is a certificate as a file has it.
func (p *PKI) CertFile(name string) string {
	der, err := p.Cert(name)
	if err != nil {
		return ""
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// Cert is a certificate.
func (p *PKI) Cert(name string) ([]byte, error) {
	switch s := Of(p.m, Kubernetes); name { // the server shows these two, and makes them again when they run out
	case "ca":
		b, _ := pem.Decode([]byte(s.Authority()))
		if b == nil {
			return nil, fmt.Errorf("certs: no authority")
		}
		return b.Bytes, nil
	case "apiserver":
		c, err := s.Get(&tls.ClientHelloInfo{})
		if err != nil {
			return nil, err
		}
		return c.Certificate[0], nil
	}
	return part(&p.mu, p.c, name).get(func() ([]byte, error) { return p.cert(name) })
}

func (p *PKI) cert(name string) ([]byte, error) {
	x, ok := p.issued()[name]
	if !ok {
		return nil, fmt.Errorf("certs: no %s", name)
	}
	k, err := p.Key(name)
	if err != nil {
		return nil, err
	}
	since := Of(p.m, Kubernetes).Since
	serial := func(s string) *big.Int {
		n, _ := new(big.Int).SetString("5"+p.m.Seed.Hex("kube/pki/serial/"+s, 15), 16)
		return n
	}
	authority := func(name, cn string) *x509.Certificate {
		return &x509.Certificate{SerialNumber: serial(name), Subject: pkix.Name{CommonName: cn}, DNSNames: []string{cn}, NotBefore: since, NotAfter: since.AddDate(0, 0, 3650), BasicConstraintsValid: true, IsCA: true,
			KeyUsage: x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign}
	}
	t := authority(name, x.name)
	parent, signer := t, k
	if x.by != "" {
		parent = authority(x.by, p.issued()[x.by].name)
		if signer, err = p.Key(x.by); err != nil {
			return nil, err
		}
		t = &x509.Certificate{SerialNumber: serial(name), Subject: pkix.Name{CommonName: x.name, Organization: x.groups}, NotBefore: since, NotAfter: since.Add(year), BasicConstraintsValid: true,
			KeyUsage: x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
		if x.server {
			t.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
			t.DNSNames = []string{x.name, "localhost"}
			slices.Sort(t.DNSNames)
			t.IPAddresses = []net.IP{p.m.Server(head).AsSlice(), net.IPv4(127, 0, 0, 1), net.IPv6loopback}
		}
	}
	if parent.SubjectKeyId, err = keyID(&signer.PublicKey); err != nil {
		return nil, err
	}
	return x509.CreateCertificate(nil, t, parent, &k.PublicKey, signer)
}

// Who reads the user and the groups out of a certificate that the cluster's authority signed. ok is false for any other.
func (p *PKI) Who(c *x509.Certificate, now time.Time) (user string, groups []string, ok bool) {
	k, err := p.Key("ca")
	if err != nil {
		return "", nil, false
	}
	if now.Before(c.NotBefore) || now.After(c.NotAfter) || len(c.ExtKeyUsage) > 0 && !slices.Contains(c.ExtKeyUsage, x509.ExtKeyUsageClientAuth) && !slices.Contains(c.ExtKeyUsage, x509.ExtKeyUsageAny) {
		return "", nil, false
	}
	by := &x509.Certificate{PublicKey: &k.PublicKey, PublicKeyAlgorithm: x509.RSA}
	if by.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) != nil {
		return "", nil, false
	}
	return c.Subject.CommonName, c.Subject.Organization, c.Subject.CommonName != ""
}

// Pool has the authorities whose certificates the API server asks its clients for.
func (p *PKI) Pool() *x509.CertPool {
	pool := x509.NewCertPool()
	for _, n := range []string{"ca", "front-proxy-ca"} {
		if der, err := p.Cert(n); err == nil {
			if c, err := x509.ParseCertificate(der); err == nil {
				pool.AddCert(c)
			}
		}
	}
	return pool
}
