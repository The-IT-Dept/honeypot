package certs

import (
	"crypto/tls"
	"slices"
)

// suites are those of OpenSSL's "HIGH:!aNULL:!MD5" that crypto/tls has too, in OpenSSL's order. Ubuntu's nginx.conf sets
// ssl_prefer_server_ciphers, so this order decides, not the client's.
var suites = []uint16{
	tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
	tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256,
	tls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA, tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA, tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA, tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
	tls.TLS_RSA_WITH_AES_256_GCM_SHA384, tls.TLS_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_RSA_WITH_AES_128_CBC_SHA256, tls.TLS_RSA_WITH_AES_256_CBC_SHA, tls.TLS_RSA_WITH_AES_128_CBC_SHA,
}

// ephemeral is how many of suites need a curve in common.
const ephemeral = 12

var curves = []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP521, tls.CurveP384}

// openSSL is as close to a server on Ubuntu's OpenSSL 3.0 as crypto/tls gets: TLS 1.2 and 1.3, no post-quantum key
// exchange, session tickets, and for TLS 1.2 its choice of cipher. crypto/tls has an order of its own, so each client is
// offered only the suite that OpenSSL would have picked for it. In TLS 1.3 the order cannot be changed, and X448 and the
// CCM, ARIA and CAMELLIA suites are missing.
func openSSL(get func(*tls.ClientHelloInfo) (*tls.Certificate, error), protos ...string) *tls.Config {
	c := &tls.Config{GetCertificate: get, NextProtos: protos, MinVersion: tls.VersionTLS12, CurvePreferences: curves, CipherSuites: suites}
	only := map[uint16]*tls.Config{}
	for _, s := range suites {
		x := c.Clone()
		x.CipherSuites = []uint16{s}
		only[s] = x
	}
	c.GetConfigForClient = func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		if slices.Contains(h.SupportedVersions, tls.VersionTLS13) {
			return nil, nil
		}
		crt, err := get(h)
		if err != nil {
			return nil, err
		}
		curve := slices.ContainsFunc(h.SupportedCurves, func(c tls.CurveID) bool { return slices.Contains(curves, c) })
		for i, s := range suites {
			if !slices.Contains(h.CipherSuites, s) || i < ephemeral && !curve {
				continue
			}
			x := *h
			x.CipherSuites = []uint16{s}
			if x.SupportsCertificate(crt) == nil {
				return only[s], nil
			}
		}
		return nil, nil // there is none, and the handshake will say so
	}
	return c
}

// configurer is an svc.TLS.
type configurer interface{ Config() *tls.Config }

// As is the configuration of a program that has s for its certificate, on a machine whose names' certificates t holds.
func As(t configurer, s *SelfSigned, protos ...string) *tls.Config {
	get := s.Get
	if m, ok := t.(*Manager); ok {
		get = func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if c := m.real(h); c != nil {
				return c, nil
			}
			return s.Get(h)
		}
	}
	return openSSL(get, protos...)
}
