// Package certs gives the honeypot a certificate for any name it is asked for.
package certs

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"strings"
	"sync"
	"time"
)

// SelfSigned mints a self-signed certificate for each name on first use. It keeps the last 1024.
type SelfSigned struct {
	// Default is the name used when a client sends none, or an address.
	Default string

	mu  sync.Mutex
	key *ecdsa.PrivateKey
	m   map[string]*tls.Certificate
}

// Config implements svc.TLS.
func (s *SelfSigned) Config() *tls.Config {
	return &tls.Config{GetCertificate: s.Get, NextProtos: []string{"http/1.1"}, MinVersion: tls.VersionTLS10} //nolint:gosec // old scanners speak old TLS
}

// Get returns the certificate for the name in h.
func (s *SelfSigned) Get(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
	name := strings.ToLower(strings.TrimSuffix(h.ServerName, "."))
	if name == "" || len(name) > 253 {
		name = s.Default
	}
	if name == "" {
		name = "localhost"
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if c := s.m[name]; c != nil {
		return c, nil
	}
	if s.key == nil {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		s.key = k
	}
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return nil, err
	}
	now := time.Now()
	t := &x509.Certificate{SerialNumber: n, Subject: pkix.Name{CommonName: name[:min(len(name), 64)]},
		NotBefore: now.AddDate(0, -2, 0).Truncate(time.Hour), NotAfter: now.AddDate(9, 10, 0).Truncate(time.Hour),
		BasicConstraintsValid: true, IsCA: true}
	if ip := net.ParseIP(name); ip != nil {
		t.IPAddresses = []net.IP{ip}
	} else {
		t.DNSNames = []string{name}
	}
	der, err := x509.CreateCertificate(rand.Reader, t, t, &s.key.PublicKey, s.key)
	if err != nil {
		return nil, err
	}
	c := &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: s.key}
	if s.m == nil || len(s.m) >= 1024 {
		s.m = map[string]*tls.Certificate{}
	}
	s.m[name] = c
	return c, nil
}
