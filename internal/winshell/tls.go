package winshell

import (
	"context"
	"crypto/tls"
	"net"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/svc"
)

// TLS is a server configuration whose certificate carries the Windows machine's name, whatever name is asked for, as
// Remote Desktop, WinRM and SQL Server have it. protos are the ALPN protocols to take, if any.
func TLS(d svc.Deps, protos ...string) *tls.Config {
	c := d.TLS.Config().Clone()
	c.NextProtos = protos
	get, name := c.GetCertificate, FQDN(d.Machine)
	c.GetCertificate = func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
		x := *h
		x.ServerName = name
		return get(&x)
	}
	return c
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
