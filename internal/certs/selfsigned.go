// Package certs gives the honeypot a certificate for any name it is asked for: real ones for the names of its own
// zones, within a budget, and self-signed ones for everything else.
package certs

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// SelfSigned mints a self-signed certificate for each name on first use. It keeps the last 1024.
type SelfSigned struct {
	// Default is the name used when a client sends none, or an address.
	Default string
	// Address, if set, goes in the certificate for Default, which is what a client that dials the address gets.
	Address netip.Addr
	// Key signs them all. Nil makes a new one. With the same Key and Since the certificates are the same after a
	// restart, as a server's would be.
	Key *ecdsa.PrivateKey
	// Since is when the certificates were made; zero is two months ago.
	Since time.Time

	mu sync.Mutex
	m  map[string]*tls.Certificate
}

// Config implements svc.TLS.
func (s *SelfSigned) Config() *tls.Config { return config(s.Get) }

// config is as close to nginx with OpenSSL 3.0 as crypto/tls gets: the same versions and curves (so no post-quantum
// key exchange), session tickets, and HTTP/1.1 only.
func config(get func(*tls.ClientHelloInfo) (*tls.Certificate, error)) *tls.Config {
	return &tls.Config{GetCertificate: get, NextProtos: []string{"http/1.1"}, MinVersion: tls.VersionTLS10, //nolint:gosec // old scanners speak old TLS
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP521, tls.CurveP384}}
}

// hostName is the name a client asked for, or "" for none that a certificate could be made for.
func hostName(h *tls.ClientHelloInfo) string {
	n := strings.ToLower(strings.TrimSuffix(h.ServerName, "."))
	if len(n) > 253 {
		return ""
	}
	return n
}

// Get returns the certificate for the name in h.
func (s *SelfSigned) Get(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
	name := hostName(h)
	if name == "" {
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
	if s.Key == nil {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		s.Key = k
	}
	if s.Since.IsZero() {
		s.Since = time.Now().AddDate(0, -2, 0).Truncate(time.Hour)
	}
	secret, err := s.Key.Bytes()
	if err != nil {
		return nil, err
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte("serial/" + name))
	serial := mac.Sum(nil)[:20]
	serial[0] = serial[0]&0x7f | 0x40 // positive, and always as long as OpenSSL's
	t := &x509.Certificate{SerialNumber: new(big.Int).SetBytes(serial), Subject: pkix.Name{CommonName: name[:min(len(name), 64)]},
		NotBefore: s.Since, NotAfter: s.Since.AddDate(10, 0, 0), BasicConstraintsValid: true, IsCA: true}
	if ip := net.ParseIP(name); ip != nil {
		t.IPAddresses = []net.IP{ip}
	} else {
		t.DNSNames = []string{name}
	}
	if name == s.Default && s.Address.IsValid() {
		t.IPAddresses = append(t.IPAddresses, s.Address.AsSlice())
	}
	der, err := x509.CreateCertificate(rand.Reader, t, t, &s.Key.PublicKey, s.Key)
	if err != nil {
		return nil, err
	}
	c := &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: s.Key}
	if s.m == nil || len(s.m) >= 1024 {
		s.m = map[string]*tls.Certificate{}
	}
	s.m[name] = c
	return c, nil
}
