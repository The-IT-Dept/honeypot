package certs

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// authority is a small certificate authority that speaks ACME (RFC 8555). It checks no signatures, but it does ask for
// proof, through prove.
type authority struct {
	*httptest.Server
	offer []string // the kinds of challenge
	prove func(kind, name, token string) error
	life  time.Duration

	mu     sync.Mutex
	key    *ecdsa.PrivateKey
	ca     *x509.Certificate
	orders []*order
	issued []string
	failed int
}

type order struct {
	name  string // with its "*."
	token string
	state string
	proof string
	chain []byte
}

func newAuthority(t *testing.T, offer ...string) *authority {
	t.Helper()
	a := &authority{offer: offer, life: 90 * day}
	a.key, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test Authority"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(1000 * day),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &a.key.PublicKey, a.key)
	if err != nil {
		t.Fatal(err)
	}
	a.ca, _ = x509.ParseCertificate(der)
	a.Server = httptest.NewTLSServer(a)
	t.Cleanup(a.Close)
	return a
}

func (a *authority) roots() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(a.Certificate())
	return p
}

func (a *authority) names() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.issued...)
}

func (a *authority) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	w.Header().Set("Replay-Nonce", rand.Text())
	reply := func(code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}
	var jws struct{ Payload string }
	_ = json.NewDecoder(r.Body).Decode(&jws)
	payload, _ := base64.RawURLEncoding.DecodeString(jws.Payload)
	what, rest, _ := strings.Cut(r.URL.Path[1:], "/")
	var n int
	var kind string
	_, _ = fmt.Sscanf(strings.ReplaceAll(rest, "/", " "), "%d %s", &n, &kind)
	var o *order
	if n > 0 && n <= len(a.orders) {
		o = a.orders[n-1]
	}
	show := func(o *order, n int) map[string]any {
		v := map[string]any{"status": o.state, "identifiers": []any{map[string]string{"type": "dns", "value": o.name}},
			"authorizations": []string{fmt.Sprintf("%s/authz/%d", a.URL, n)}, "finalize": fmt.Sprintf("%s/finalize/%d", a.URL, n)}
		if o.state == "valid" {
			v["certificate"] = fmt.Sprintf("%s/cert/%d", a.URL, n)
		}
		return v
	}
	challenge := func(kind string) map[string]any {
		return map[string]any{"type": kind, "url": fmt.Sprintf("%s/chal/%d/%s", a.URL, n, kind), "status": o.proof, "token": o.token}
	}
	switch what {
	case "dir":
		reply(200, map[string]string{"newNonce": a.URL + "/nonce", "newAccount": a.URL + "/account", "newOrder": a.URL + "/new"})
	case "nonce":
	case "account":
		w.Header().Set("Location", a.URL+"/account/1")
		reply(201, map[string]string{"status": "valid"})
	case "new":
		var in struct{ Identifiers []struct{ Value string } }
		_ = json.Unmarshal(payload, &in)
		o = &order{name: in.Identifiers[0].Value, token: rand.Text(), state: "pending", proof: "pending"}
		a.orders = append(a.orders, o)
		w.Header().Set("Location", fmt.Sprintf("%s/order/%d", a.URL, len(a.orders)))
		reply(201, show(o, len(a.orders)))
	case "order":
		reply(200, show(o, n))
	case "authz":
		var l []any
		for _, k := range a.offer {
			l = append(l, challenge(k))
		}
		reply(200, map[string]any{"status": o.proof, "identifier": map[string]string{"type": "dns", "value": strings.TrimPrefix(o.name, "*.")},
			"wildcard": strings.HasPrefix(o.name, "*."), "challenges": l})
	case "chal":
		o.proof, o.state = "valid", "ready"
		if err := a.prove(kind, strings.TrimPrefix(o.name, "*."), o.token); err != nil {
			o.proof, o.state = "invalid", "invalid"
			a.failed++
		}
		reply(200, challenge(kind))
	case "finalize":
		var in struct{ CSR string }
		_ = json.Unmarshal(payload, &in)
		der, _ := base64.RawURLEncoding.DecodeString(in.CSR)
		csr, err := x509.ParseCertificateRequest(der)
		if err != nil || o.state != "ready" {
			reply(400, map[string]string{"type": "urn:ietf:params:acme:error:badCSR"})
			return
		}
		c := &x509.Certificate{SerialNumber: big.NewInt(int64(n) + 1), DNSNames: csr.DNSNames, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(a.life)}
		der, err = x509.CreateCertificate(rand.Reader, c, a.ca, csr.PublicKey, a.key)
		if err != nil {
			reply(500, map[string]string{"type": "urn:ietf:params:acme:error:serverInternal"})
			return
		}
		o.chain, o.state = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), "valid"
		a.issued = append(a.issued, o.name)
		reply(200, show(o, n))
	case "cert":
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		_, _ = w.Write(o.chain)
	default:
		reply(404, nil)
	}
}

// extensionIsACME matches acmeIdentifier (RFC 8737), which only a challenge certificate has.
func extensionIsACME(e pkix.Extension) bool { return e.Id.String() == "1.3.6.1.5.5.7.1.31" }
