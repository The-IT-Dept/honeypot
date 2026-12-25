package certs

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"

	"github.com/mholt/acmez/v3"
)

// store is what holds the machine's certificates.
type store interface {
	configurer
	Get(h *tls.ClientHelloInfo) (*tls.Certificate, error)
}

// Caddy is the configuration of a Caddy that has t's certificates. Caddy is written in Go, so all that a scanner can
// measure of a handshake is the real thing: what is set here is only what Caddy sets, which are the defaults of its
// caddytls package.
func Caddy(t configurer) *tls.Config {
	s, ok := t.(store)
	if !ok {
		return t.Config()
	}
	c := &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"h2", "http/1.1", acmez.ACMETLS1Protocol},
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256},
		CipherSuites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256},
		GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if len(h.SupportedProtos) == 1 && h.SupportedProtos[0] == acmez.ACMETLS1Protocol {
				return nil, errors.New("certs: nobody asked for this challenge") // Caddy's alert is an internal error too
			}
			return s.Get(h)
		}}
	if m, ok := t.(*Manager); ok {
		c.GetConfigForClient = func(h *tls.ClientHelloInfo) (*tls.Config, error) { return m.challenge(h), nil }
	}
	return c
}

// Files are the certificate for those who ask for no name, and its key, as files have them.
func (s *SelfSigned) Files() (cert, key string) {
	c, err := s.Get(&tls.ClientHelloInfo{})
	if err != nil {
		return "", ""
	}
	k, err := x509.MarshalPKCS8PrivateKey(c.PrivateKey)
	if err != nil {
		return "", ""
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Leaf.Raw})), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: k}))
}
