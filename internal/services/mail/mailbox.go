// Package mail holds the pretend mail servers: SMTP that takes every message and delivers none, and a mailbox with a few
// made-up messages behind POP3 and IMAP.
package mail

import (
	"fmt"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
)

func init() {
	svc.Register("smtp", NewSMTP)
	svc.Register("pop3", NewPOP3)
	svc.Register("imap", NewIMAP)
}

// options are the same for all three: "tls" set to "implicit" starts TLS at once, as their TLS ports always do.
func options(d svc.Deps, name string) error {
	if _, err := wire.Choice(d, name, "tls", "auto", "implicit"); err != nil {
		return err
	}
	return wire.Options(d, name, "tls")
}

// message is one in the mailbox.
type message struct {
	uid     int
	at      time.Time
	subject string
	from    [2]string // name, address
	to      string
	head    string // with the empty line that ends it
	body    string
	deleted bool
	seen    bool
}

func (m *message) text() string { return m.head + m.body }

// mailbox makes the messages waiting for user, the same ones every time.
func mailbox(m *identity.Machine, user string) []*message {
	local, _, _ := strings.Cut(wire.OneLine(user, 64), "@")
	local = strings.Map(func(r rune) rune {
		if strings.ContainsRune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-", r) {
			return r
		}
		return -1
	}, local)
	if local == "" {
		local = "root"
	}
	to := local + "@" + m.Domain
	b, people := world.Bait(m), world.Staff(m)
	gpu := m.GPUs[m.Seed.Int("mail/gpu", len(m.GPUs))]
	host := func(name string) string { return name + "." + m.Domain }
	day := 24 * time.Hour
	out := []*message{
		{from: [2]string{"Alertmanager", "alertmanager@" + host("mon01")}, at: m.Boot.Add(9*day + 3*time.Hour), subject: fmt.Sprintf("[RESOLVED] GPU temperature high on %s", m.Hostname),
			body: fmt.Sprintf("Resolved: DCGM_FI_DEV_GPU_TEMP above 78 C for 5m\r\n\r\n  instance = %s:9400\r\n  gpu      = %d\r\n  UUID     = %s\r\n  model    = %s\r\n\r\nSilence it at http://%s:9093/\r\n", m.PrivateIP, gpu.Index, gpu.UUID, m.GPUName, host("mon01"))},
		{from: [2]string{people[0], people[0] + "@" + m.Domain}, at: m.Boot.Add(12*day + 5*time.Hour), subject: "Re: access to " + m.Hostname,
			body: fmt.Sprintf("Hi,\r\n\r\nThe box is up again and serving %s. Until the vault is back you need these:\r\n\r\n  postgres   gateway / %s  (%s:5432, db inference)\r\n  registry   ci / %s\r\n  BMC        https://%s/  admin / %s\r\n\r\nPlease do not put them in the wiki this time.\r\n\r\n%s\r\n", world.Served(m), b.DBPassword, m.PrivateIP, b.Registry, world.BMC(m), b.IPMI, people[0])},
		{from: [2]string{"GitLab", "gitlab@" + m.Domain}, at: m.Boot.Add(16*day + 40*time.Minute), subject: "Your personal access token will expire in 7 days",
			body: fmt.Sprintf("Hi %s,\r\n\r\nOne of your personal access tokens will expire in 7 days:\r\n\r\n  deploy-%s (scopes: api, write_registry)\r\n\r\nYou can make a new one at https://%s/-/user_settings/personal_access_tokens\r\n", local, strings.SplitN(m.Hostname, "-", 2)[0], host("gitlab"))},
	}
	for i, x := range out {
		x.uid, x.to = 40+m.Seed.Int("mail/uid", 60)+i*3, to
		id := strings.ToUpper(m.Seed.Hex(fmt.Sprint("mail/id/", i), 11))
		stamp := x.at.UTC().Format("Mon, 02 Jan 2006 15:04:05 -0700")
		x.head = fmt.Sprintf("Return-Path: <%s>\r\nDelivered-To: %s\r\nReceived: from %s (%s [%s])\r\n\tby %s (Postfix) with ESMTP id %s\r\n\tfor <%s>; %s (UTC)\r\nFrom: %s <%s>\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMessage-ID: <%s@%s>\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=us-ascii\r\n\r\n",
			x.from[1], to, host("mon01"), host("mon01"), world.Peers(m)[len(world.Peers(m))-3].IP, m.FQDN(), id, to, stamp, x.from[0], x.from[1], to, x.subject, stamp, m.Seed.UUID(fmt.Sprint("mail/mid/", i)), m.Domain)
	}
	return out
}
