// Package certs gives the honeypot its certificates: real ones for the names of its own zones, within a budget, and
// for everything else the kind that each program makes for itself.
package certs

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // how OpenSSL names a key
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Kind is the program that made a certificate. Each has its own idea of what belongs in one.
type Kind int

// The kinds. The last five are signed by an authority that the same program made a moment before.
const (
	OpenSSL    Kind = iota // openssl req -x509, typed by whoever set up the web server
	Snakeoil               // Debian's ssl-cert, which Postfix, Dovecot, PostgreSQL and others share
	Windows                // a service of Windows: no other names, and for a server's use only
	MySQL                  // mysqld, on its first start
	Kubernetes             // kubeadm, for the API server
	Kubelet
	Webhook // kube-webhook-certgen, for the admission webhook of ingress-nginx
	Site    // the organisation's own authority, for its git server
)

// The extensions of a certificate, by the last part of their identifiers.
const (
	keyUsage     = 15
	extKeyUsage  = 37
	subjectKey   = 14
	authorityKey = 35
	constraints  = 19
	otherNames   = 17
)

// orders is how a program that is not written in Go puts them.
var orders = map[Kind][]int{
	OpenSSL:  {subjectKey, authorityKey, constraints, otherNames},
	Snakeoil: {constraints, otherNames, subjectKey},
	Windows:  {extKeyUsage, keyUsage, subjectKey},
}

// SelfSigned is the certificate of a server that no real authority has heard of. Like any server it has one, whatever
// name it is asked for: one that answered with the name in the question would be a proxy, or a trap.
type SelfSigned struct {
	Kind Kind
	// Default is the name in it, and Names are more.
	Default string
	Names   []string
	// Subject has the other parts of the subject.
	Subject pkix.Name
	// Address, if set, is in it too, and so are Addresses.
	Address   netip.Addr
	Addresses []netip.Addr
	// Zones are domains with a wildcard certificate of their own.
	Zones []string
	// Issuer is the authority's name for the kinds that have one.
	Issuer string
	// Key signs them all: an *ecdsa.PrivateKey or an *rsa.PrivateKey. Nil asks Make, or makes a new one for P-256. With
	// the same Key and Since the certificates are the same after a restart, as a server's would be.
	Key crypto.Signer
	// Make makes Key, and the authority's, on first use: an RSA key takes a while.
	Make func(authority bool) (crypto.Signer, error)
	// Since is when the certificates were made; zero is two months ago.
	Since time.Time
	// Life is how long they are valid; zero is ten years. A certificate that has run out is made again, as if the
	// server had done so the day it did.
	Life time.Duration

	mu sync.Mutex
	ca crypto.Signer
	m  map[string]*tls.Certificate
	// root is the authority's own certificate, once there is one of another.
	root []byte
	made atomic.Bool
	// random gives the numbers that Make makes an RSA key of, for one that Of has.
	random func(authority bool) func() uint64
}

// Has reports whether there is a certificate. The first one takes as long as its keys do.
func (s *SelfSigned) Has() bool { return s.made.Load() }

// Prepare finds the primes of its keys, as Search does, and makes the first certificate, for whoever comes later. It ends
// when rest says no.
func (s *SelfSigned) Prepare(rest func() bool) {
	if s.random == nil || s.Kind == Webhook {
		return
	}
	Search(s.random(false), rest)
	if s.Kind >= MySQL {
		Search(s.random(true), rest)
	}
	if rest() {
		_, _ = s.Get(&tls.ClientHelloInfo{}) // whoever asks for it hears what is wrong
	}
}

// Authority is the certificate of the authority, as a file has it, for a kind that has one.
func (s *SelfSigned) Authority() string {
	if _, err := s.Get(&tls.ClientHelloInfo{}); err != nil {
		return ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.root}))
}

// In is s for a server that has a wildcard certificate for each of zones as well. The keys are shared.
func (s *SelfSigned) In(zones []string) *SelfSigned {
	return &SelfSigned{Kind: s.Kind, Default: s.Default, Names: s.Names, Subject: s.Subject, Address: s.Address, Addresses: s.Addresses, Zones: zones, Issuer: s.Issuer,
		Since: s.Since, Life: s.Life, Make: func(bool) (crypto.Signer, error) {
			s.mu.Lock()
			defer s.mu.Unlock()
			return s.Key, s.keys()
		}}
}

// Config implements svc.TLS.
func (s *SelfSigned) Config() *tls.Config { return openSSL(s.Get, "http/1.1") }

// hostName is the name a client asked for, or "" for none that a certificate could be made for.
func hostName(h *tls.ClientHelloInfo) string {
	n := strings.ToLower(strings.TrimSuffix(h.ServerName, "."))
	if len(n) > 253 {
		return ""
	}
	return n
}

// zoneOf returns the longest zone that holds name, or "".
func zoneOf(zones []string, name string) (zone string) {
	for _, z := range zones {
		if (name == z || strings.HasSuffix(name, "."+z)) && len(z) > len(zone) {
			zone = z
		}
	}
	return zone
}

// Get returns the certificate for the name in h: the zone's, or the one there is.
func (s *SelfSigned) Get(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
	name := s.Default
	if z := zoneOf(s.Zones, hostName(h)); z != "" {
		name = "*." + z
	}
	if name == "" {
		name = "localhost"
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if c := s.m[name]; c != nil && (s.Life == 0 || time.Now().Before(c.Leaf.NotAfter)) {
		return c, nil
	}
	if err := s.keys(); err != nil {
		return nil, err
	}
	c, err := s.mint(name)
	if err != nil {
		return nil, err
	}
	if s.m == nil {
		s.m = map[string]*tls.Certificate{}
	}
	s.m[name] = c
	s.made.Store(true)
	return c, nil
}

func (s *SelfSigned) keys() (err error) {
	mint := s.Make
	if mint == nil {
		mint = func(bool) (crypto.Signer, error) { return ecdsa.GenerateKey(elliptic.P256(), rand.Reader) }
	}
	if s.Key == nil {
		if s.Key, err = mint(false); err != nil {
			return err
		}
	}
	if s.ca == nil && s.Kind >= MySQL {
		if s.ca, err = mint(true); err != nil {
			return err
		}
	}
	if s.Since.IsZero() {
		s.Since = time.Now().AddDate(0, -2, 0).Truncate(time.Hour)
	}
	return nil
}

// mint makes the certificate for name. The caller holds the lock.
func (s *SelfSigned) mint(name string) (*tls.Certificate, error) {
	secret, err := x509.MarshalPKCS8PrivateKey(s.Key)
	if err != nil {
		return nil, err
	}
	since, until := s.Since, s.Since.AddDate(0, 0, 3650)
	if s.Life > 0 {
		if n := time.Since(since) / s.Life; n > 0 {
			since = since.Add(n * s.Life)
		}
		until = since.Add(s.Life)
	}
	serial := func(what string, bytes int) *big.Int {
		mac := hmac.New(sha256.New, secret)
		mac.Write([]byte(what + "/" + name))
		if since != s.Since {
			mac.Write([]byte(since.Format("/" + time.RFC3339)))
		}
		b := mac.Sum(nil)[:bytes]
		b[0] = b[0]&0x7f | 0x40 // positive, and always as long
		return new(big.Int).SetBytes(b)
	}
	id, err := keyID(s.Key.Public())
	if err != nil {
		return nil, err
	}
	subject := s.Subject
	if subject.CommonName = name[:min(len(name), 64)]; s.Kind == Webhook {
		subject.CommonName = "" // the names are all there is
	}
	t := &x509.Certificate{SerialNumber: serial("serial", 20), Subject: subject, NotBefore: since, NotAfter: until, BasicConstraintsValid: true}
	if s.Kind != MySQL && s.Kind != Windows {
		if name == s.Default {
			t.DNSNames = append(t.DNSNames, s.Names...)
		}
		if z, wild := strings.CutPrefix(name, "*."); wild {
			t.DNSNames = append(t.DNSNames, z)
		}
		if ip := net.ParseIP(name); ip != nil {
			t.IPAddresses = append(t.IPAddresses, ip)
		} else {
			t.DNSNames = slices.Insert(t.DNSNames, 0, name)
		}
		for _, a := range append(slices.Clone(s.Addresses), s.Address) {
			if name == s.Default && a.IsValid() {
				t.IPAddresses = append(t.IPAddresses, a.AsSlice())
			}
		}
	}
	parent, signer := t, s.Key
	switch s.Kind {
	case OpenSSL:
		t.IsCA, t.SubjectKeyId, t.AuthorityKeyId = true, id, id
	case Snakeoil:
		t.SubjectKeyId = id
	case Windows:
		t.SerialNumber = serial("serial", 16)
		t.BasicConstraintsValid = false
		t.KeyUsage, t.ExtKeyUsage = x509.KeyUsageKeyEncipherment|x509.KeyUsageDataEncipherment, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	default:
		parent, signer = &x509.Certificate{SerialNumber: serial("authority", 8), Subject: pkix.Name{CommonName: s.Issuer}, NotBefore: since, NotAfter: until, BasicConstraintsValid: true, IsCA: true,
			KeyUsage: x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign}, s.ca
		t.SerialNumber = serial("serial", 8)
		t.KeyUsage, t.ExtKeyUsage = x509.KeyUsageKeyEncipherment|x509.KeyUsageDigitalSignature, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		if s.Kind != MySQL && s.Kind != Webhook && s.Kind != Site {
			t.DNSNames = t.DNSNames[1:] // the subject is not one of its names
		}
		if s.Kind == Kubernetes {
			parent.NotAfter = since.AddDate(0, 0, 3650)
		}
		if s.Kind == MySQL {
			parent.SerialNumber, t.SerialNumber = big.NewInt(1), big.NewInt(2)
			parent.KeyUsage, t.KeyUsage, t.ExtKeyUsage = 0, 0, nil
		}
		if s.Kind == Webhook {
			parent.Subject = pkix.Name{Organization: []string{s.Issuer}}
			parent.SerialNumber, t.SerialNumber = serial("authority", 16), serial("serial", 16)
			parent.KeyUsage, t.KeyUsage = x509.KeyUsageDigitalSignature|x509.KeyUsageCertSign, x509.KeyUsageDigitalSignature
			parent.ExtKeyUsage = t.ExtKeyUsage
		}
		if parent.SubjectKeyId, err = keyID(s.ca.Public()); err != nil {
			return nil, err
		}
	}
	sign := func(t, by *x509.Certificate, pub crypto.PublicKey, signer crypto.Signer) (*x509.Certificate, error) {
		random := rand.Reader
		if s.Kind == Webhook { // an elliptic signature is another each time, unless there is nothing to make it from
			random = nil
		}
		der, err := x509.CreateCertificate(random, t, by, pub, signer)
		if err != nil {
			return nil, err
		}
		return x509.ParseCertificate(der)
	}
	leaf, err := sign(t, parent, s.Key.Public(), signer)
	if err != nil {
		return nil, err
	}
	if order := orders[s.Kind]; order != nil {
		t.ExtraExtensions = slices.Clone(leaf.Extensions)
		slices.SortStableFunc(t.ExtraExtensions, func(a, b pkix.Extension) int {
			return slices.Index(order, a.Id[len(a.Id)-1]) - slices.Index(order, b.Id[len(b.Id)-1])
		})
		for i := range t.ExtraExtensions {
			t.ExtraExtensions[i].Critical = t.ExtraExtensions[i].Critical && s.Kind != Snakeoil
		}
		if leaf, err = sign(t, parent, s.Key.Public(), signer); err != nil {
			return nil, err
		}
	}
	c := &tls.Certificate{Certificate: [][]byte{leaf.Raw}, PrivateKey: s.Key, Leaf: leaf}
	if s.Kind >= MySQL {
		ca, err := sign(parent, parent, s.ca.Public(), s.ca)
		if err != nil {
			return nil, err
		}
		if s.root = ca.Raw; s.Kind != Kubernetes && s.Kind != Webhook { // these send the authority too
			c.Certificate = append(c.Certificate, ca.Raw)
		}
	}
	return c, nil
}

// keyID is the SHA-1 of the key's bits. Go would take a part of another hash.
func keyID(pub crypto.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	var k struct {
		Algorithm pkix.AlgorithmIdentifier
		Key       asn1.BitString
	}
	if rest, err := asn1.Unmarshal(der, &k); err != nil || len(rest) > 0 {
		return nil, errors.New("certs: a key that cannot be read")
	}
	sum := sha1.Sum(k.Key.Bytes) //nolint:gosec // a name, not a secret
	return sum[:], nil
}
