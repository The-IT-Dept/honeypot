package mail

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"mime"
	"mime/multipart"
	netmail "net/mail"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/cmds/sys"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
)

const (
	maxMessage    = 10_240_000 // Postfix's default, which it announces
	maxRecipients = 1000       // the same
	keepAddresses = 100
	maxErrors     = 20
)

type smtp struct {
	d     svc.Deps
	posts *wire.Sources[*post] // nil on the far side of a proxy
	host  string
}

// NewSMTP makes the SMTP service. Messages are accepted, recorded and kept, and those for this machine are in its mailboxes;
// nothing is passed on.
func NewSMTP(d svc.Deps) (any, error) {
	return &smtp{d, offices(d), d.Machine.FQDN()}, options(d, "smtp")
}

// Far is the mail server at host, for a client that thinks it got there through our proxy. It has no mailboxes.
func Far(d svc.Deps, host string) svc.Service {
	m := *d.Machine // whose certificate has the name too
	m.Hostname, m.Domain, _ = strings.Cut(host, ".")
	d.Machine, d.Options = &m, nil
	return &smtp{d: d, host: host}
}

type smtpConn struct {
	*smtp
	c      *svc.Conn
	r      *wire.Reader
	tls    bool
	helo   string
	user   string
	from   *string
	rcpt   []string
	count  int    // of recipients, kept or not
	chunks []byte // of BDAT
	errs   int
	got    int64 // bytes of messages taken
}

func (s *smtp) Serve(ctx context.Context, c *svc.Conn) {
	x := &smtpConn{smtp: s, c: c, r: wire.NewReader(c)}
	defer func() { x.r.Release() }()
	if wire.Implicit(s.d, c, 465) && !x.secure(ctx) {
		return
	}
	x.say("220 " + x.host + " ESMTP Postfix (Ubuntu)")
	for ctx.Err() == nil {
		if x.chunks == nil {
			x.r.Release()
		}
		l, err := x.r.Line(2048)
		if errors.Is(err, wire.ErrTooBig) {
			wire.Payload(c.Sess, []byte(l), "line too long")
			x.say("500 5.5.0 Error: line too long")
			return
		}
		if err != nil {
			wire.Payload(c.Sess, []byte(l), "no line")
			return
		}
		if !x.command(ctx, l) {
			return
		}
	}
}

func (x *smtpConn) secure(ctx context.Context) bool {
	c, r, err := wire.StartTLS(ctx, x.c, x.r, x.d)
	if err != nil {
		return false
	}
	x.r.Release()
	x.c, x.r, x.tls = c, r, true
	return true
}

func (x *smtpConn) say(l string) bool { _, err := io.WriteString(x.c, l+"\r\n"); return err == nil }

// no refuses a command. Too many of them end the conversation.
func (x *smtpConn) no(l string) bool {
	if x.errs++; x.errs > maxErrors {
		x.say("421 4.7.0 " + x.host + " Error: too many errors")
		return false
	}
	return x.say(l)
}

func (x *smtpConn) reset() { x.from, x.rcpt, x.count, x.chunks = nil, nil, 0, nil }

// address takes the address out of "<a@b> SIZE=1".
func address(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if a, ok := strings.CutPrefix(s, "<"); ok {
		a, _, ok = strings.Cut(a, ">")
		return a, ok
	}
	a, _, _ := strings.Cut(s, " ")
	return a, a != ""
}

func (x *smtpConn) command(ctx context.Context, l string) bool {
	verb, arg, _ := strings.Cut(strings.TrimSpace(l), " ")
	verb, arg = strings.ToUpper(verb), strings.TrimSpace(arg)
	if verb != "AUTH" {
		wire.Command(x.c.Sess, l)
	}
	switch verb {
	case "EHLO":
		if arg == "" {
			return x.no("501 Syntax: EHLO hostname")
		}
		x.reset()
		x.helo = arg
		tls := "250-STARTTLS\r\n"
		if x.tls {
			tls = ""
		}
		return x.say("250-" + x.host + "\r\n250-PIPELINING\r\n250-SIZE " + strconv.Itoa(maxMessage) + "\r\n250-VRFY\r\n250-ETRN\r\n" + tls + "250-AUTH PLAIN LOGIN CRAM-MD5\r\n250-ENHANCEDSTATUSCODES\r\n250-8BITMIME\r\n250-DSN\r\n250-SMTPUTF8\r\n250 CHUNKING")
	case "HELO":
		if arg == "" {
			return x.no("501 Syntax: HELO hostname")
		}
		x.reset()
		x.helo = arg
		return x.say("250 " + x.host)
	case "STARTTLS":
		if x.tls {
			return x.no("554 5.5.1 Error: TLS already active")
		}
		if arg != "" {
			return x.no("501 5.5.4 Syntax: STARTTLS")
		}
		x.reset()
		return x.say("220 2.0.0 Ready to start TLS") && x.secure(ctx)
	case "AUTH":
		return x.auth(ctx, arg)
	case "MAIL":
		if x.from != nil {
			return x.no("503 5.5.1 Error: nested MAIL command")
		}
		if len(arg) < 5 || !strings.EqualFold(arg[:5], "FROM:") {
			return x.no("501 5.5.4 Syntax: MAIL FROM:<address>")
		}
		a, ok := address(arg[5:])
		if !ok {
			return x.no("501 5.1.7 Bad sender address syntax")
		}
		if _, v, ok := strings.Cut(strings.ToUpper(arg), " SIZE="); ok {
			v, _, _ = strings.Cut(v, " ")
			if n, err := strconv.ParseInt(v, 10, 64); err != nil || n > maxMessage {
				return x.no("552 5.3.4 Message size exceeds fixed limit")
			}
		}
		x.from = &a
		return x.say("250 2.1.0 Ok")
	case "RCPT":
		if x.from == nil {
			return x.no("503 5.5.1 Error: need MAIL command")
		}
		if len(arg) < 3 || !strings.EqualFold(arg[:3], "TO:") {
			return x.no("501 5.5.4 Syntax: RCPT TO:<address>")
		}
		a, ok := address(arg[3:])
		if !ok || a == "" {
			return x.no("501 5.1.3 Bad recipient address syntax")
		}
		if x.count++; x.count > maxRecipients {
			return x.no("452 4.5.3 Error: too many recipients")
		}
		if len(x.rcpt) < keepAddresses {
			x.rcpt = append(x.rcpt, a[:min(len(a), 320)])
		}
		return x.say("250 2.1.5 Ok")
	case "DATA":
		if x.count == 0 {
			if x.from == nil {
				return x.no("503 5.5.1 Error: need RCPT command")
			}
			return x.no("554 5.5.1 Error: no valid recipients")
		}
		if !x.say("354 End data with <CR><LF>.<CR><LF>") {
			return false
		}
		msg, err := x.r.Dot(maxMessage)
		if errors.Is(err, wire.ErrTooBig) {
			x.reset()
			return x.no("552 5.3.4 Message size exceeds fixed limit")
		}
		if err != nil {
			x.record(msg, "")
			return false
		}
		return x.queued(msg)
	case "BDAT":
		size, last, _ := strings.Cut(arg, " ")
		n, err := strconv.ParseUint(size, 10, 31)
		if err != nil || last != "" && !strings.EqualFold(last, "LAST") {
			x.no("501 5.5.4 Syntax: BDAT count [LAST]")
			return false
		}
		b, err := x.r.Next(int(n), maxMessage)
		if err != nil {
			x.no("552 5.3.4 Chunk size exceeds message size limit")
			return false
		}
		if x.count == 0 {
			return x.no("503 5.5.1 Error: need RCPT command")
		}
		if len(x.chunks)+len(b) > maxMessage {
			x.reset()
			return x.no("552 5.3.4 Message size exceeds fixed limit")
		}
		if x.chunks = append(x.chunks, b...); last == "" {
			return x.say(fmt.Sprintf("250 2.0.0 Ok: %d bytes", n))
		}
		return x.queued(x.chunks)
	case "RSET":
		x.reset()
		return x.say("250 2.0.0 Ok")
	case "NOOP":
		return x.say("250 2.0.0 Ok")
	case "VRFY":
		if arg == "" {
			return x.no("501 5.5.4 Syntax: VRFY address")
		}
		return x.say("252 2.0.0 " + wire.OneLine(arg, 256))
	case "ETRN":
		return x.say("458 Unable to queue messages")
	case "QUIT":
		x.say("221 2.0.0 Bye")
		return false
	case "GET", "POST", "CONNECT", "HEAD", "OPTIONS":
		wire.Payload(x.c.Sess, append([]byte(l+"\r\n"), x.r.Rest()...), "another protocol")
		x.say("221 2.7.0 Error: I can break rules, too. Goodbye.")
		return false
	}
	return x.no("500 5.5.2 Error: command not recognized")
}

func (x *smtpConn) auth(ctx context.Context, arg string) bool {
	if x.user != "" {
		return x.no("503 5.5.1 Error: already authenticated")
	}
	method, initial, _ := strings.Cut(arg, " ")
	if method == "" {
		return x.no("501 5.5.4 Syntax: AUTH mechanism")
	}
	user, err := sasl(x.d, x.c.Sess, x.host, method, strings.TrimSpace(initial), func(challenge string) (string, error) {
		if !x.say("334 " + challenge) {
			return "", io.ErrClosedPipe
		}
		return x.r.Line(8192)
	})
	switch {
	case err == nil:
		x.user = user
		if x.user == "" {
			x.user = "(none)"
		}
		return x.say("235 2.7.0 Authentication successful")
	case errors.Is(err, errDenied):
		wire.Sleep(ctx, time.Second)
		return x.no("535 5.7.8 Error: authentication failed: (reason unavailable)")
	case errors.Is(err, errAborted):
		return x.no("501 5.7.0 Authentication aborted")
	case errors.Is(err, errBase64):
		return x.no("535 5.7.8 Error: authentication failed: Invalid base64 data")
	case errors.Is(err, errMethod):
		wire.Command(x.c.Sess, "AUTH "+arg)
		return x.no("535 5.7.8 Error: authentication failed: Invalid authentication mechanism")
	}
	return false
}

// queued says the message is on its way, which it never is.
func (x *smtpConn) queued(msg []byte) bool {
	id := queueID(x.d.Machine)
	x.record(msg, id)
	x.deliver(string(msg), id)
	x.reset()
	if x.got += int64(len(msg)); x.got > 4*maxMessage {
		x.say("421 4.3.2 Service shutting down and closing transmission channel")
		return false
	}
	return x.say("250 2.0.0 Ok: queued as " + id)
}

// deliver puts the message in the mailboxes of those of its recipients who are on this machine.
func (x *smtpConn) deliver(msg, id string) {
	if x.posts == nil {
		return
	}
	m := x.d.Machine
	var users []string
	for _, a := range x.rcpt {
		u, host, _ := strings.Cut(a, "@")
		u, _, _ = strings.Cut(strings.ToLower(u), "+")
		host = strings.Trim(host, "[]")
		here := host == "" || host == m.PrivateIP.String() || host == m.PublicIP.String()
		for _, h := range append([]string{"localhost", "localhost.localdomain", m.Hostname, m.Domain, x.host}, x.d.Zones...) {
			here = here || strings.EqualFold(host, h)
		}
		if here && local(u) != "" && !slices.Contains(users, u) {
			users = append(users, u)
		}
	}
	if len(users) == 0 {
		return
	}
	at, with := time.Now(), "ESMTP"
	if x.tls {
		with += "S"
	}
	if x.user != "" {
		with += "A"
	}
	head := fmt.Sprintf("Return-Path: <%s>\r\nX-Original-To: \x00\r\nDelivered-To: \x00\r\nReceived: from %s (unknown [%s])\r\n\tby %s (Postfix) with %s id %s\r\n\tfor <\x00>; %s (UTC)\r\n",
		wire.OneLine(*x.from, 320), wire.OneLine(x.helo, 255), x.c.Sess.Src.Addr().Unmap(), x.host, with, id, at.UTC().Format("Mon, 02 Jan 2006 15:04:05 -0700"))
	if _, ok := field(msg[:min(len(msg), 64<<10)], "Message-ID"); !ok && x.user != "" { // cleanup adds it to what users submit
		head += fmt.Sprintf("Message-Id: <%s.%s@%s>\r\n", at.UTC().Format("20060102150405"), id, x.host)
	}
	p := x.posts.For(x.c.Sess.Src.Addr())
	p.deliver(users, head, msg, at)
	f := wire.FS(x.d, x.c.Sess)
	for _, u := range users {
		p.spool(f, u)
	}
	x.log(f, users, msg, id, at)
}

// log writes what Postfix has to say of a message to the log that it has.
func (x *smtpConn) log(f *vfs.FS, users []string, msg, id string, at time.Time) {
	from := x.c.Sess.Src.Addr().Unmap()
	logged(f, x.d.Machine, [][2]string{{"smtpd", fmt.Sprintf("connect from unknown[%s]", from)}, {"smtpd", fmt.Sprintf("%s: client=unknown[%s]", id, from)}}, *x.from, users, msg, id, at)
}

func logged(f *vfs.FS, m *identity.Machine, lines [][2]string, from string, users []string, msg, id string, at time.Time) {
	mid, _ := field(msg[:min(len(msg), 64<<10)], "Message-ID")
	lines = append(lines, [2]string{"cleanup", id + ": message-id=" + wire.OneLine(mid, 300)}, [2]string{"qmgr", fmt.Sprintf("%s: from=<%s>, size=%d, nrcpt=%d (queue active)", id, wire.OneLine(from, 320), len(msg), len(users))})
	for _, u := range users {
		lines = append(lines, [2]string{"local", fmt.Sprintf("%s: to=<%s@%s>, relay=local, delay=0.02, delays=0.02/0/0/0, dsn=2.0.0, status=sent (delivered to mailbox)", id, u, m.FQDN())})
	}
	pid := 20000 + int(at.Unix()/100%9000) // a new one for each hundred seconds, as Postfix keeps them for so long
	var b strings.Builder
	for i, l := range append(lines, [2]string{"qmgr", id + ": removed"}) {
		b.WriteString(world.LogLine{At: at.Add(time.Duration(i*1900) * time.Microsecond), Prog: "postfix/" + l[0], PID: pid + map[string]int{"cleanup": 3, "qmgr": 4 - 11000, "local": 4}[l[0]], Text: l[1]}.Syslog(m.Hostname))
	}
	_ = f.AppendFile("/var/log/mail.log", []byte(b.String()), 0o640)
}

func queueID(m *identity.Machine) string {
	return fmt.Sprintf("%05X%X", rand.IntN(1_000_000), 0x3a0000+m.Seed.Int("mail/inode", 0x80000)+rand.IntN(4096)) //nolint:gosec // only looks
}

// The machine's own sendmail brings mail as well.
func init() {
	sys.Deliver = func(p *shell.Proc, from string, to []string, text string) {
		m := p.Deps.Machine
		var users []string
		for _, a := range to {
			u, host, _ := strings.Cut(strings.ToLower(a), "@")
			if (host == "" || host == "localhost" || strings.EqualFold(host, m.FQDN()) || strings.EqualFold(host, m.Hostname) || strings.EqualFold(host, m.Domain)) && local(u) != "" && !slices.Contains(users, u) {
				users = append(users, u)
			}
		}
		if len(users) == 0 || p.Sess == nil {
			return
		}
		at, id, f := time.Now(), queueID(m), wire.FS(p.Deps, p.Sess)
		head := fmt.Sprintf("Return-Path: <%s>\r\nX-Original-To: \x00\r\nDelivered-To: \x00\r\nReceived: by %s (Postfix, from userid %d)\r\n\tid %s; %s (UTC)\r\n", wire.OneLine(from, 320), m.FQDN(), p.User.UID, id, at.UTC().Format("Mon, 02 Jan 2006 15:04:05 -0700"))
		if _, ok := field(text[:min(len(text), 64<<10)], "Message-ID"); !ok {
			mid := fmt.Sprintf("<%s.%s@%s>", at.UTC().Format("20060102150405"), id, m.FQDN())
			head += "Message-Id: " + mid + "\r\nDate: " + at.UTC().Format("Mon, 02 Jan 2006 15:04:05 -0700") + " (UTC)\r\nFrom: " + wire.OneLine(p.User.Name, 64) + " <" + wire.OneLine(from, 320) + ">\r\n"
		}
		post := offices(p.Deps).For(p.Sess.Src.Addr())
		post.deliver(users, head, text, at)
		for _, u := range users {
			post.spool(f, u)
		}
		logged(f, m, [][2]string{{"pickup", fmt.Sprintf("%s: uid=%d from=<%s>", id, p.User.UID, wire.OneLine(p.User.Name, 64))}}, from, users, head+text, id, at)
	}
}

const (
	maxParts = 32
	maxDepth = 5
)

func (x *smtpConn) record(msg []byte, id string) {
	sum, saved := x.d.Quarantine.Put(msg)
	from := ""
	if x.from != nil {
		from = *x.from
	}
	data := map[string]any{"from": from, "to": x.rcpt, "recipients": x.count, "queue_id": id, "saved": saved}
	if x.user != "" {
		data["as"] = x.user
	}
	head, body, _ := bytes.Cut(msg, []byte("\r\n\r\n"))
	data["head"], data["body"] = head[:min(len(head), 4096)], body[:min(len(body), 4096)]
	var parts []part
	if m, err := netmail.ReadMessage(bytes.NewReader(msg)); err == nil {
		h := m.Header
		dec := mime.WordDecoder{CharsetReader: func(_ string, r io.Reader) (io.Reader, error) { return r, nil }}
		subject, err := dec.DecodeHeader(h.Get("Subject"))
		if err != nil {
			subject = h.Get("Subject")
		}
		data["subject"] = subject
		n := 0
		parts = attachments(h.Get("Content-Type"), h.Get("Content-Disposition"), h.Get("Content-Transfer-Encoding"), m.Body, 0, &n)
	}
	x.c.Sess.Log(event.Event{Kind: "mail.message", User: x.user, SHA256: sum, Size: int64(len(msg)), Data: data})
	if len(x.rcpt) > 0 {
		x.c.Sess.Tag("relay")
		wire.Forward(x.c.Sess, strings.Join(x.rcpt[:min(len(x.rcpt), 20)], ", "), "smtp", "recipients", x.count)
	}
	for _, p := range parts {
		sum, saved := x.d.Quarantine.Put(p.data)
		x.c.Sess.Log(event.Event{Kind: event.FileUpload, File: p.name, SHA256: sum, Size: int64(len(p.data)), Data: map[string]any{"via": "mail attachment", "saved": saved, "type": p.kind}})
	}
}

type part struct {
	name, kind string
	data       []byte
}

// attachments finds the parts of a message that are files.
func attachments(contentType, disposition, encoding string, body io.Reader, depth int, seen *int) (out []part) {
	kind, params, err := mime.ParseMediaType(contentType)
	if *seen++; *seen > maxParts || depth > maxDepth {
		return nil
	}
	if strings.EqualFold(strings.TrimSpace(encoding), "base64") {
		body = base64.NewDecoder(base64.StdEncoding, body)
	}
	if err == nil && strings.HasPrefix(kind, "multipart/") && params["boundary"] != "" && len(params["boundary"]) <= 70 {
		for r := multipart.NewReader(body, params["boundary"]); *seen < maxParts; {
			p, err := r.NextPart()
			if err != nil {
				return out
			}
			out = append(out, attachments(p.Header.Get("Content-Type"), p.Header.Get("Content-Disposition"), p.Header.Get("Content-Transfer-Encoding"), p, depth+1, seen)...)
		}
		return out
	}
	how, dp, _ := mime.ParseMediaType(disposition)
	name := dp["filename"]
	if name == "" {
		name = params["name"]
	}
	if name == "" && how != "attachment" {
		return nil
	}
	b, _ := io.ReadAll(io.LimitReader(body, maxMessage))
	return []part{{name, kind, b}}
}
