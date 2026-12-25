package world

import (
	"fmt"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
)

// Letter is a message in a user's mailbox, with the line ends that it has on the wire.
type Letter struct {
	From        [2]string // name, address
	To, Subject string
	At          time.Time
	Head, Body  string // Head has the empty line that ends it
}

// Letters are the messages that wait for user. IMAP and POP3 show them, and so does /var/mail.
func Letters(m *identity.Machine, user string) []Letter {
	to := user + "@" + m.Domain
	b, people := Bait(m), Staff(m)
	gpu := m.GPUs[m.Seed.Int("mail/gpu", len(m.GPUs))]
	host := func(name string) string { return name + "." + m.Domain }
	day := 24 * time.Hour
	out := []Letter{
		{From: [2]string{"Alertmanager", "alertmanager@" + host(m.Story.Host("monitor"))}, At: m.Boot.Add(9*day + 3*time.Hour), Subject: fmt.Sprintf("[RESOLVED] GPU temperature high on %s", m.Hostname),
			Body: fmt.Sprintf("Resolved: DCGM_FI_DEV_GPU_TEMP above 78 C for 5m\r\n\r\n  instance = %s:9400\r\n  gpu      = %d\r\n  UUID     = %s\r\n  model    = %s\r\n\r\nSilence it at http://%s:9093/\r\n", m.PrivateIP, gpu.Index, gpu.UUID, m.GPUName, host(m.Story.Host("monitor")))},
		{From: [2]string{people[0], people[0] + "@" + m.Domain}, At: m.Boot.Add(12*day + 5*time.Hour), Subject: "Re: access to " + m.Hostname,
			Body: fmt.Sprintf("Hi,\r\n\r\nThe box is up again and serving %s. Until the vault is back you need these:\r\n\r\n  postgres   gateway / %s  (%s:5432, db inference)\r\n  registry   ci / %s\r\n  BMC        https://%s/  admin / %s\r\n\r\nPlease do not put them in the wiki this time.\r\n\r\n%s\r\n", Served(m), b.DBPassword, m.PrivateIP, b.Registry, BMC(m), b.IPMI, people[0])},
		{From: [2]string{"GitLab", "gitlab@" + m.Domain}, At: m.Boot.Add(16*day + 40*time.Minute), Subject: "Your personal access token will expire in 7 days",
			Body: fmt.Sprintf("Hi %s,\r\n\r\nOne of your personal access tokens will expire in 7 days:\r\n\r\n  deploy-%s (scopes: api, write_registry)\r\n\r\nYou can make a new one at https://%s/-/user_settings/personal_access_tokens\r\n", user, strings.SplitN(m.Hostname, "-", 2)[0], host("gitlab"))},
	}
	for i := range out {
		x := &out[i]
		x.To = to
		id := strings.ToUpper(m.Seed.Hex(fmt.Sprint("mail/id/", i), 11))
		stamp := x.At.UTC().Format("Mon, 02 Jan 2006 15:04:05 -0700")
		x.Head = fmt.Sprintf("Return-Path: <%s>\r\nDelivered-To: %s\r\nReceived: from %s (%s [%s])\r\n\tby %s (Postfix) with ESMTP id %s\r\n\tfor <%s>; %s (UTC)\r\nFrom: %s <%s>\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMessage-ID: <%s@%s>\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=us-ascii\r\n\r\n",
			x.From[1], to, host(m.Story.Host("monitor")), host(m.Story.Host("monitor")), Peers(m)[len(Peers(m))-3].IP, m.FQDN(), id, to, stamp, x.From[0], x.From[1], to, x.Subject, stamp, m.Seed.UUID(fmt.Sprint("mail/mid/", i)), m.Domain)
	}
	return out
}

// Mbox is a message as it is in a file of them.
func Mbox(from string, at time.Time, text string) string {
	if from == "" {
		from = "MAILER-DAEMON"
	}
	text = strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\nFrom ", "\n>From ")
	return "From " + from + " " + at.UTC().Format("Mon Jan _2 15:04:05 2006") + "\n" + strings.TrimRight(text, "\n") + "\n\n"
}
