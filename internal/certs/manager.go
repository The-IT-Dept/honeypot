package certs

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/caddyserver/certmagic"
	"github.com/mholt/acmez/v3"
	"github.com/mholt/acmez/v3/acme"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"

	"github.com/the-it-dept/honeypot/internal/event"
)

// Options configure a Manager.
type Options struct {
	Dir     string     // keys, certificates and the budget are kept here
	Default string     // the name for clients that ask for none: the machine's own
	Address netip.Addr // the public address, for the same certificate
	Since   time.Time  // when the self-signed certificates were made; zero is two months ago
	Zones   []string   // the domains real certificates may be had for

	Email    string
	CA       string // directory URL; empty is Let's Encrypt
	Wildcard bool   // get *.zone and zone at start, through DNS-01
	PerHost  int    // certificates a day for single names, at most 5; 0 is none

	Bus *event.Bus
	Log *slog.Logger

	roots *x509.CertPool // tests
	now   func() time.Time
}

// Manager implements svc.TLS. For a name in its zones it has a certificate of the name's own, or the zone's wildcard;
// for any other, a self-signed one. All of them come from memory: a handshake never waits for a certificate authority.
type Manager struct {
	o      Options
	self   SelfSigned
	txt    TXT
	budget *budget
	store  certmagic.Storage
	cache  *certmagic.Cache // the zones' certificates
	zones  *certmagic.Config
	hosts  *certmagic.Config
	issuer string // where hosts keeps its certificates in the store

	mu     sync.RWMutex
	ctx    context.Context // nil until Start
	busy   bool
	single map[string]*tls.Certificate
}

// New opens the state directory. Nothing is asked of a certificate authority before Start.
func New(o Options) (*Manager, error) {
	if o.Log == nil {
		o.Log = slog.New(slog.DiscardHandler)
	}
	if o.now == nil {
		o.now = time.Now
	}
	if o.CA == "" {
		o.CA = certmagic.LetsEncryptProductionCA
	}
	o.Zones = slices.Clone(o.Zones)
	for i, z := range o.Zones {
		o.Zones[i] = strings.ToLower(strings.Trim(z, "."))
	}
	if (o.Wildcard || o.PerHost > 0) && o.Email == "" {
		return nil, errors.New("certs: an email address is needed for the certificate authority")
	}
	if err := os.MkdirAll(o.Dir, 0o700); err != nil {
		return nil, err
	}
	key, err := selfKey(filepath.Join(o.Dir, "self-signed.key"))
	if err != nil {
		return nil, err
	}
	b, err := openBudget(filepath.Join(o.Dir, "budget.json"), o.PerHost, o.now)
	if err != nil {
		return nil, fmt.Errorf("certs: budget: %w", err)
	}
	m := &Manager{o: o, self: SelfSigned{Default: o.Default, Address: o.Address, Key: key, Since: o.Since}, budget: b,
		store: &certmagic.FileStorage{Path: o.Dir}, single: map[string]*tls.Certificate{}}
	if !o.Wildcard && o.PerHost <= 0 {
		return m, nil
	}
	return m, m.acme()
}

// acme sets up certmagic: one configuration for the zones, which it renews by itself, and one for single names, which
// are left to lapse.
func (m *Manager) acme() error {
	log := zap.New(zapcore.NewCore(zapcore.NewJSONEncoder(zapcore.EncoderConfig{MessageKey: "msg", NameKey: "logger"}), zapcore.AddSync(logWriter{m.o.Log}), zap.WarnLevel))
	m.cache = certmagic.NewCache(certmagic.CacheOptions{Logger: log, Capacity: 4 * max(1, len(m.o.Zones)),
		GetConfigForCert: func(certmagic.Certificate) (*certmagic.Config, error) { return m.zones, nil }})
	ports := [2]int{}
	for i := range ports { // certmagic starts servers of its own for the other two challenges; keep them where nobody can see
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return err
		}
		ports[i] = l.Addr().(*net.TCPAddr).Port
		_ = l.Close()
	}
	with := func(dns acmez.Solver) *certmagic.Config {
		c := certmagic.New(m.cache, certmagic.Config{Storage: m.store, Logger: log, OnEvent: m.onEvent, OCSP: certmagic.OCSPConfig{DisableStapling: true}})
		c.Issuers = []certmagic.Issuer{certmagic.NewACMEIssuer(c, certmagic.ACMEIssuer{CA: m.o.CA, Email: m.o.Email, Agreed: true, DNS01Solver: dns,
			DisableDistributedSolvers: true, ListenHost: "127.0.0.1", AltHTTPPort: ports[0], AltTLSALPNPort: ports[1], TrustedRoots: m.o.roots, Logger: log})}
		return c
	}
	m.zones, m.hosts = with(&m.txt), with(nil)
	m.issuer = m.hosts.Issuers[0].IssuerKey()
	for _, n := range m.budget.names() {
		if c, err := m.load(context.Background(), n); err == nil && m.fresh(c) {
			m.single[n] = c
		}
	}
	return nil
}

type logWriter struct{ l *slog.Logger }

func (w logWriter) Write(b []byte) (int, error) {
	w.l.Warn("certificate authority", "detail", strings.TrimSpace(string(b)))
	return len(b), nil
}

// Start begins getting certificates in the background, trying again with growing pauses until ctx ends. Call it when
// the DNS and web services are listening, since the authority asks them for proof.
func (m *Manager) Start(ctx context.Context) {
	if m.cache == nil {
		return
	}
	m.mu.Lock()
	m.ctx = ctx
	m.mu.Unlock()
	context.AfterFunc(ctx, m.cache.Stop)
	if m.o.Wildcard {
		var names []string
		for _, z := range m.o.Zones {
			names = append(names, "*."+z, z)
		}
		if err := m.zones.ManageAsync(ctx, names); err != nil {
			m.o.Log.Error("certificates for the zones", "error", err)
		}
	}
	go m.sweep(ctx)
}

// sweep forgets certificates that have lapsed, in memory and on disk, once a day.
func (m *Manager) sweep(ctx context.Context) {
	t := time.NewTicker(day)
	defer t.Stop()
	for {
		m.mu.Lock()
		for n, c := range m.single {
			if !m.fresh(c) {
				delete(m.single, n)
			}
		}
		m.mu.Unlock()
		if err := certmagic.CleanStorage(ctx, m.store, certmagic.CleanStorageOptions{Logger: zap.NewNop(), ExpiredCerts: true, ExpiredCertGracePeriod: week}); err != nil {
			m.o.Log.Warn("cleaning up certificates", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// TXT returns the DNS-01 records at name, for the DNS service.
func (m *Manager) TXT(name string) []string { return m.txt.Lookup(name) }

// HTTPChallenge answers an HTTP-01 challenge. The web service on port 80 calls it with each request's Host and path,
// and sends body as it is if ok.
func (m *Manager) HTTPChallenge(host, path string) (body string, ok bool) {
	token, ok := strings.CutPrefix(path, "/.well-known/acme-challenge/")
	if !ok || token == "" {
		return "", false
	}
	c, ok := certmagic.GetACMEChallenge(strings.ToLower(host))
	if !ok || c.Type != acme.ChallengeTypeHTTP01 || c.Token != token {
		return "", false
	}
	return c.KeyAuthorization, true
}

// Config implements svc.TLS.
func (m *Manager) Config() *tls.Config {
	c := config(m.Get)
	c.GetConfigForClient = m.challenge
	return c
}

// challenge steps in for a TLS-ALPN-01 check of a name that is being issued. Everybody else gets the usual
// configuration, which does not admit to speaking acme-tls/1.
func (m *Manager) challenge(h *tls.ClientHelloInfo) (*tls.Config, error) {
	if m.hosts == nil || len(h.SupportedProtos) != 1 || h.SupportedProtos[0] != acmez.ACMETLS1Protocol {
		return nil, nil
	}
	if c, ok := certmagic.GetACMEChallenge(h.ServerName); !ok || c.Type != acme.ChallengeTypeTLSALPN01 {
		return nil, nil
	}
	return &tls.Config{GetCertificate: m.hosts.GetCertificate, NextProtos: []string{acmez.ACMETLS1Protocol}, MinVersion: tls.VersionTLS12}, nil
}

// zoneOf returns the longest zone that holds name, or "".
func (m *Manager) zoneOf(name string) (zone string) {
	for _, z := range m.o.Zones {
		if (name == z || strings.HasSuffix(name, "."+z)) && len(z) > len(zone) {
			zone = z
		}
	}
	return zone
}

// Get returns the best certificate at hand for the name in h.
func (m *Manager) Get(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
	name := hostName(h)
	zone := m.zoneOf(name)
	if zone == "" || m.cache == nil {
		return m.self.Get(h)
	}
	m.mu.RLock()
	c := m.single[name]
	m.mu.RUnlock()
	if c != nil && m.fresh(c) {
		return c, nil
	}
	m.want(name, zone)
	for _, c := range m.cache.AllMatchingCertificates(name) {
		if m.fresh(&c.Certificate) {
			return &c.Certificate, nil
		}
	}
	return m.self.Get(h)
}

// fresh reports whether c is good for another hour.
func (m *Manager) fresh(c *tls.Certificate) bool {
	return c.Leaf != nil && m.o.now().Add(time.Hour).Before(c.Leaf.NotAfter)
}

// want asks for a certificate for name if the budget has room, one at a time, without waiting for it.
func (m *Manager) want(name, zone string) {
	if !issuable(name, zone) || !m.budget.open(name) {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.busy || m.ctx == nil || m.ctx.Err() != nil {
		return
	}
	m.busy = true
	go m.issue(m.ctx, name)
}

func (m *Manager) issue(ctx context.Context, name string) {
	defer func() {
		if p := recover(); p != nil {
			m.o.Log.Error("issuing a certificate panicked", "name", name, "panic", fmt.Sprint(p), "stack", string(debug.Stack()))
		}
		m.mu.Lock()
		m.busy = false
		m.mu.Unlock()
	}()
	if !m.budget.take(name) {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	err := m.store.Delete(ctx, certmagic.StorageKeys.CertsSitePrefix(m.issuer, name)) // one that lapsed would be taken for the new one
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		m.o.Log.Warn("removing an old certificate", "name", name, "error", err)
	}
	err = m.hosts.ObtainCertSync(ctx, name)
	var c *tls.Certificate
	if err == nil {
		c, err = m.load(ctx, name)
	}
	m.budget.done(name, err == nil)
	if err != nil {
		m.o.Log.Warn("no certificate", "name", name, "error", err)
		return
	}
	m.mu.Lock()
	m.single[name] = c
	m.mu.Unlock()
}

// load reads a single name's certificate from the store.
func (m *Manager) load(ctx context.Context, name string) (*tls.Certificate, error) {
	crt, err := m.store.Load(ctx, certmagic.StorageKeys.SiteCert(m.issuer, name))
	if err != nil {
		return nil, err
	}
	key, err := m.store.Load(ctx, certmagic.StorageKeys.SitePrivateKey(m.issuer, name))
	if err != nil {
		return nil, err
	}
	c, err := tls.X509KeyPair(crt, key)
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// onEvent records what certmagic did.
func (m *Manager) onEvent(_ context.Context, what string, data map[string]any) error {
	name, _ := data["identifier"].(string)
	switch what {
	case "cert_obtained":
		m.o.Log.Info("certificate issued", "name", name)
		if m.o.Bus != nil {
			m.o.Bus.Emit(event.Event{Kind: event.CertIssued, Service: "certs", Host: name, Data: map[string]any{"issuer": data["issuer"], "renewal": data["renewal"]}})
		}
	case "cert_failed":
		m.o.Log.Warn("certificate not issued", "name", name, "error", data["error"])
	}
	return nil
}

// selfKey reads the key for self-signed certificates, making it the first time.
func selfKey(path string) (*ecdsa.PrivateKey, error) {
	b, err := os.ReadFile(path) //nolint:gosec // in the operator's own directory
	if err == nil {
		p, _ := pem.Decode(b)
		if p == nil {
			return nil, fmt.Errorf("certs: %s is not a PEM file", path)
		}
		return x509.ParseECPrivateKey(p.Bytes)
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		return nil, err
	}
	return k, writeFile(path, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}))
}
