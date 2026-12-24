package winshell

import (
	"context"
	"crypto/tls"
	"net"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/certs"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/svc"
)

// Program is one that shows a certificate of its own.
type Program string

// The programs. Remote Desktop makes its certificate itself, for six months, and SQL Server makes one at each start. The
// one for WinRM was made by whoever turned HTTPS on.
const (
	RemoteDesktop Program = "rdp"
	WinRM         Program = "winrm"
	SQLServer     Program = "mssql"
)

// TLS is a server configuration with the certificate of a program, whatever name is asked for. protos are the ALPN
// protocols to take, if any.
func TLS(d svc.Deps, by Program, protos ...string) *tls.Config {
	return &tls.Config{NextProtos: protos, MinVersion: tls.VersionTLS10, //nolint:gosec // Windows Server still takes it
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384},
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			s, err := certificate(d.Machine, by)
			if err != nil {
				return nil, err
			}
			return s.Get(&tls.ClientHelloInfo{})
		}}
}

// made holds what certificate made, by program and seed: one of each, except in tests.
var made struct {
	sync.Mutex
	m map[string]*certs.SelfSigned
}

func certificate(m *identity.Machine, by Program) (*certs.SelfSigned, error) {
	made.Lock()
	defer made.Unlock()
	id := string(by) + "/" + string(m.Seed)
	if s := made.m[id]; s != nil {
		return s, nil
	}
	k, err := certs.RSA(m.Seed.Rand("win/" + string(by) + "/key").Uint64)
	if err != nil {
		return nil, err
	}
	if made.m == nil {
		made.m = map[string]*certs.SelfSigned{}
	}
	const day = 24 * time.Hour
	s := &certs.SelfSigned{Default: FQDN(m), Key: k, Since: installed(m).Truncate(time.Second), Life: 183 * day, Kind: certs.Windows}
	switch by {
	case WinRM:
		s.Since, s.Life = s.Since.Add(time.Duration(3+m.Seed.Int("win/winrm/at", 40))*time.Hour), 365*day
	case SQLServer:
		s.Default, s.Since, s.Life = "SSL_Self_Signed_Fallback", BootTime(m).Add(time.Duration(20+m.Seed.Int("win/mssql/at", 40))*time.Second).Truncate(time.Second), 30*365*day
	}
	made.m[id] = s
	return s, nil
}

// Secure answers a TLS handshake over nc, which carries c's bytes, and records it. The connection returned counts
// against c's budget; ok is false when the handshake failed.
func Secure(ctx context.Context, c *svc.Conn, nc net.Conn, cfg *tls.Config) (over *svc.Conn, ok bool) {
	var t *tls.Conn
	over = c.Upgrade(func(net.Conn) net.Conn { t = tls.Server(nc, cfg); return t })
	if err := t.HandshakeContext(ctx); err != nil {
		c.Sess.Log(event.Event{Kind: "tls.failed", Data: map[string]any{"error": err.Error()}})
		return nil, false
	}
	s := t.ConnectionState()
	c.Sess.Log(event.Event{Kind: "tls.hello", Host: s.ServerName, Data: map[string]any{"version": tls.VersionName(s.Version), "alpn": s.NegotiatedProtocol}})
	return over, true
}
