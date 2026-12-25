package sys

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net/url"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/shell"
)

// curlMail is curl with an address of smtp:// or smtps://: it sends what -T gives to those of --mail-rcpt.
func curlMail(ctx context.Context, p *shell.Proc, o *opts, u *url.URL, complain func(code int, f string, x ...any) int) int {
	host, port := u.Hostname(), 25
	if u.Scheme == "smtps" {
		port = 465
	}
	if v, ok := portOf(u.Port()); ok {
		port = v
	}
	connectEvent(p, "curl", host, port)
	limit := time.Duration(max(o.num("connect-timeout", 0, 0, 3600), o.num("m", 0, 0, 3600))) * time.Second
	a, e := reach(ctx, p, host, port, limit)
	switch {
	case e == noName:
		return complain(6, "Could not resolve host: %s", host)
	case e != fine:
		return complain(pick(e == timedOut, 28, 7), "Failed to connect to %s port %d after %d ms: Couldn't connect to server", host, port, pick(e == timedOut, limit.Milliseconds(), 1))
	}
	c, e := join(ctx, p, a, port)
	if e != fine {
		return complain(7, "Failed to connect to %s port %d after 1 ms: Couldn't connect to server", host, port)
	}
	defer func() { _ = c.Close() }()
	defer context.AfterFunc(ctx, func() { _ = c.Close() })()
	over := func() bool {
		t := tls.Client(c, &tls.Config{InsecureSkipVerify: true, ServerName: serverName(host), MinVersion: tls.VersionTLS12}) //nolint:gosec // nobody else is there
		if t.HandshakeContext(ctx) != nil {
			return false
		}
		c = t
		return true
	}
	if u.Scheme == "smtps" && !over() {
		return complain(35, "OpenSSL SSL_connect: SSL_ERROR_SYSCALL in connection to %s:%d", host, port)
	}
	in := bufio.NewReader(c)
	can := ""
	ask := func(line string) (code string) { // and what it says
		if line != "" {
			if _, err := io.WriteString(c, line+"\r\n"); err != nil {
				return ""
			}
			if !strings.Contains(line, "\n") {
				note(p, o, "> "+line)
			}
		}
		can = ""
		for range 100 {
			l, err := in.ReadString('\n')
			if err != nil || len(l) < 4 {
				return ""
			}
			note(p, o, "< "+strings.TrimRight(l, "\r\n"))
			if can += l[4:]; l[3] != '-' {
				return l[:3]
			}
		}
		return ""
	}
	name := strings.Trim(u.Path, "/")
	if name == "" {
		name = p.Deps.Machine.Hostname
	}
	hello := func() bool { return ask("") == "220" && ask("EHLO "+clip(name, 200)) == "250" }
	if !hello() {
		return complain(56, "Recv failure: Connection reset by peer")
	}
	if u.Scheme == "smtp" && o.has("ssl", "ssl-reqd") {
		switch {
		case strings.Contains(can, "STARTTLS") && ask("STARTTLS") == "220" && over():
			in = bufio.NewReader(c)
			_ = ask("EHLO " + clip(name, 200))
		case o.has("ssl-reqd"):
			return complain(64, "STARTTLS not supported.")
		}
	}
	user := cmpOr(o.get("u", ""), u.User.String())
	if t := o.get("oauth2-bearer", ""); t != "" {
		who, _, _ := strings.Cut(user, ":")
		if ask("AUTH XOAUTH2 "+base64.StdEncoding.EncodeToString([]byte("user="+who+"\x01auth=Bearer "+t+"\x01\x01"))) != "235" {
			return complain(67, "Login denied")
		}
	} else if user != "" && strings.Contains(can, "AUTH") {
		who, pw, _ := strings.Cut(user, ":")
		if ask("AUTH PLAIN "+base64.StdEncoding.EncodeToString([]byte("\x00"+who+"\x00"+pw))) != "235" {
			return complain(67, "Login denied")
		}
	}
	to := o.all("mail-rcpt")
	if len(to) == 0 {
		_ = ask("HELP")
		_ = ask("QUIT")
		return complain(8, "Command failed: %s", "502")
	}
	bare := func(s string) string {
		return "<" + strings.Trim(strings.Join(strings.Fields(clip(s, 300)), ""), "<>") + ">"
	}
	if s := ask("MAIL FROM:" + bare(o.get("mail-from", ""))); s != "250" {
		return complain(55, "MAIL failed: %s", s)
	}
	for _, x := range to[:min(len(to), maxURLs)] {
		if s := ask("RCPT TO:" + bare(x)); s != "250" {
			return complain(55, "RCPT failed: %s", s)
		}
	}
	var s sending
	b, err := "", error(nil)
	if f := o.get("T", ""); f == "-" || f == "." || f == "" {
		b = string(readAll(p.Stdin, maxPost))
	} else if b, err = s.attach(p, f); err != nil {
		return complain(26, "Failed to open/read local data from file/application")
	}
	if ask("DATA") != "354" {
		return complain(55, "DATA failed")
	}
	body := strings.ReplaceAll(strings.ReplaceAll(b, "\r\n", "\n"), "\n", "\r\n")
	body = strings.TrimSuffix(strings.ReplaceAll("\r\n"+body, "\r\n.", "\r\n..")[2:], "\r\n")
	if s := ask(body + "\r\n."); s != "250" {
		return complain(8, "Command failed: %s", s)
	}
	_ = ask("QUIT")
	return 0
}

// note prints a line of what goes over the connection, for -v.
func note(p *shell.Proc, o *opts, s string) {
	if o.has("v") {
		_, _ = fmt.Fprintln(p.Stderr, clip(s, 1000))
	}
}
