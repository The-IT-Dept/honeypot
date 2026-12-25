package loot

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/event"
)

// This file is the mail servers that somebody logs in to with an account of his own to send himself what he found, and
// the places that take whatever comes over a plain connection.

// post is how a mail server speaks. In its texts {ip} is this machine, {id} a name for the connection, {date} the time.
type post struct {
	hello  string   // after 220
	name   string   // that it calls itself in its answer to EHLO
	greets string   // what it says after its name there
	can    []string // what it can do, and before TLS
	auth   string   // the ways to log in
	early  bool     // it takes a login without TLS
	in     string   // the answers: to a login,
	ok     string   // a sender, a recipient,
	taken  string   // a message
	bye    string
}

var posts = map[string]post{
	"gmail": {hello: "smtp.gmail.com ESMTP {id} - gsmtp", name: "smtp.gmail.com", greets: " at your service, [{ip}]", can: []string{"SIZE 35882577", "8BITMIME", "ENHANCEDSTATUSCODES", "PIPELINING", "CHUNKING", "SMTPUTF8", "LIMITS MAILMAX=1000 RCPTMAX=100"}, auth: "AUTH LOGIN PLAIN XOAUTH2 PLAIN-CLIENTTOKEN OAUTHBEARER XOAUTH",
		in: "235 2.7.0 Accepted", ok: "250 2.1.0 OK {id} - gsmtp", taken: "250 2.0.0 OK  {unix} {id} - gsmtp", bye: "221 2.0.0 closing connection {id} - gsmtp"},
	"outlook": {hello: "{host} Microsoft ESMTP MAIL Service ready at {date} [{HEX}]", name: "{host}", greets: " Hello [{ip}]", can: []string{"SIZE 157286400", "PIPELINING", "DSN", "ENHANCEDSTATUSCODES", "8BITMIME", "BINARYMIME", "CHUNKING", "SMTPUTF8"}, auth: "AUTH LOGIN XOAUTH2",
		in: "235 2.7.0 Authentication successful", ok: "250 2.1.0 Sender OK", taken: "250 2.0.0 OK <{uuid}@{host}> [Hostname={host}]", bye: "221 2.0.0 Service closing transmission channel"},
	"yahoo": {hello: "smtp.mail.yahoo.com ESMTP ready", name: "hermes--production-gq1-{id}", greets: " Hello {helo} [{ip}])", can: []string{"PIPELINING", "ENHANCEDSTATUSCODES", "8BITMIME", "SIZE 41697280"}, auth: "AUTH PLAIN LOGIN XOAUTH2 OAUTHBEARER",
		in: "235 2.0.0 OK", ok: "250 2.1.0 OK", taken: "250 OK , completed", bye: "221 Service Closing transmission"},
	"sendgrid": {hello: "SG ESMTP service ready at geopod-ismtpd-{n}", name: "smtp.sendgrid.net", can: []string{"8BITMIME", "PIPELINING", "SIZE 31457280", "SMTPUTF8"}, auth: "AUTH PLAIN LOGIN", early: true,
		in: "235 Authentication successful", ok: "250 Sender address accepted", taken: "250 Ok: queued as {id}", bye: "221 See you later"},
	"mailgun": {hello: "Mailgun Influx ready", name: "{HEX64}", can: []string{"SIZE 52428800", "8BITMIME", "SMTPUTF8", "PIPELINING"}, auth: "AUTH PLAIN LOGIN", early: true,
		in: "235 2.0.0 OK", ok: "250 Sender address accepted", taken: "250 Great success", bye: "221 See you later. Yours truly, Mailgun"},
	"ses": {hello: "email-smtp.amazonaws.com ESMTP SimpleEmailService-d-{ID} {id}", name: "email-smtp.amazonaws.com", can: []string{"8BITMIME", "Ok"}, auth: "AUTH PLAIN LOGIN", early: true,
		in: "235 Authentication successful.", ok: "250 Ok", taken: "250 Ok 0100{hex}-{uuid}-000000", bye: "221 Bye"},
	"mail.ru": {hello: "smtp.mail.ru ESMTP ready (Looking for Mail for your domain? Visit https://biz.mail.ru)", name: "smtp.mail.ru", can: []string{"SIZE 73400320", "8BITMIME", "DSN", "SMTPUTF8"}, auth: "AUTH PLAIN LOGIN XOAUTH2",
		in: "235 Authentication succeeded", ok: "250 OK", taken: "250 OK id={id}", bye: "221 2.0.0 Bye"},
	"yandex": {hello: "mail-nwsmtp-smtp-production-main-{n} Ok {unix}-{id}", name: "mail-nwsmtp-smtp-production-main-{n}", can: []string{"8BITMIME", "PIPELINING", "SIZE 53477376", "DSN", "ENHANCEDSTATUSCODES"}, auth: "AUTH LOGIN PLAIN XOAUTH2",
		in: "235 2.7.0 Authentication successful.", ok: "250 2.1.0 <{addr}> ok", taken: "250 2.0.0 Ok: queued on mail-nwsmtp-smtp-production-main-{n} {unix}-{id}", bye: "221 2.0.0 Closing connecton"}, //nolint:misspell // that is what it says
	"": {hello: "{host} ESMTP", name: "{host}", can: []string{"PIPELINING", "SIZE 52428800", "ENHANCEDSTATUSCODES", "8BITMIME", "DSN"}, auth: "AUTH PLAIN LOGIN", early: true,
		in: "235 2.7.0 Authentication successful", ok: "250 2.1.0 Ok", taken: "250 2.0.0 Ok: queued as {ID}", bye: "221 2.0.0 Bye"},
}

func postOf(host string) post {
	for _, x := range [][2]string{{"gmail.com", "gmail"}, {"office365.com", "outlook"}, {"outlook.com", "outlook"}, {"yahoo.com", "yahoo"}, {"sendgrid.net", "sendgrid"}, {"mailgun.org", "mailgun"}, {"amazonaws.com", "ses"}, {"mail.ru", "mail.ru"}, {"yandex.com", "yandex"}, {"yandex.ru", "yandex"}} {
		if strings.HasSuffix(host, x[0]) {
			return posts[x[1]]
		}
	}
	return posts[""]
}

const (
	maxMail   = 1 << 20 // of a message, for what is held of it; more is read and let go
	maxPeople = 100
	maxBad    = 20 // commands that make no sense
)

// Mail is the mail server at host. secure makes TLS of a connection; over says that there is some already.
func (v *Visit) Mail(ctx context.Context, c net.Conn, host string, over bool, secure func(net.Conn) (net.Conn, error)) {
	d := postOf(host)
	id := strings.ToLower(v.hex("mail", 13) + "-" + v.hex("mail/2", 17))
	n := fmt.Sprint(1 + v.M.Seed.Rand("loot/mail/"+v.Src+fmt.Sprint(v.Now.UnixNano())).IntN(90))
	helo, user, pw, from := "localhost", "", "", ""
	var to []string
	fill := func(s string) string {
		return strings.NewReplacer("{ip}", v.IP, "{id}", id, "{ID}", strings.ToUpper(v.id("mail/up", 9)), "{HEX}", strings.ToUpper(v.hex("mail/3", 16)), "{HEX64}", v.hex("mail/4", 64), "{hex}", v.hex("mail/5", 12), "{uuid}", v.uuid("mail"), "{n}", n, "{date}", v.Now.UTC().Format(time.RFC1123Z), "{unix}", fmt.Sprint(v.Now.Unix()), "{host}", host, "{helo}", helo, "{addr}", from).Replace(s)
	}
	in := bufio.NewReaderSize(c, 4096)
	say := func(s string) bool { _, err := io.WriteString(c, fill(s)+"\r\n"); return err == nil }
	line := func() (string, bool) {
		b, err := in.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			for errors.Is(err, bufio.ErrBufferFull) {
				_, err = in.ReadSlice('\n')
			}
			return "", err == nil
		}
		return strings.TrimRight(string(b), "\r\n"), err == nil
	}
	if !say("220 " + d.hello) {
		return
	}
	for bad := 0; bad < maxBad && ctx.Err() == nil; {
		_ = c.SetDeadline(time.Now().Add(2 * time.Minute))
		l, ok := line()
		if !ok {
			return
		}
		verb, rest, _ := strings.Cut(l, " ")
		switch strings.ToUpper(verb) {
		case "EHLO":
			helo = short(cmpOr(strings.TrimSpace(rest), "localhost"))
			can := append([]string{}, d.can...)
			at := len(can) - 1 // the last says no more than the others, and these are never last
			if over || d.early {
				can = append(can[:at:at], append([]string{d.auth}, can[at:]...)...)
			}
			if !over {
				can = append(can[:at:at], append([]string{"STARTTLS"}, can[at:]...)...)
			}
			s := "250-" + d.name + d.greets
			for i, x := range can {
				s += "\r\n250" + pick(i+1 == len(can), " ", "-") + x
			}
			ok = say(s)
		case "HELO":
			helo = short(cmpOr(strings.TrimSpace(rest), "localhost"))
			ok = say("250 " + d.name + d.greets)
		case "STARTTLS":
			if over || secure == nil {
				bad++
				ok = say("503 5.5.1 Bad sequence of commands")
				break
			}
			if !say("220 2.0.0 Ready to start TLS") {
				return
			}
			t, err := secure(&ahead{c, in})
			if err != nil {
				return
			}
			c, in, over = t, bufio.NewReaderSize(t, 4096), true
		case "AUTH":
			if !over && !d.early {
				bad++
				ok = say("530 5.7.0 Must issue a STARTTLS command first.")
				break
			}
			if user, pw, ok = login(rest, say, line); !ok {
				return
			}
			if user == "" && pw == "" {
				bad++
				ok = say("501 5.5.2 Cannot Decode response")
				break
			}
			ok = say(d.in)
		case "MAIL":
			switch {
			case !over && !d.early:
				bad++
				ok = say("530 5.7.0 Must issue a STARTTLS command first.")
			case user == "":
				bad++
				ok = say("530 5.7.0 Authentication Required.")
			default:
				from, to = address(rest), nil
				ok = say(d.ok)
			}
		case "RCPT":
			if user == "" {
				bad++
				ok = say("530 5.7.0 Authentication Required.")
				break
			}
			if len(to) == maxPeople {
				ok = say("452 4.5.3 Too many recipients")
				break
			}
			to = append(to, address(rest))
			ok = say(strings.Replace(strings.Replace(strings.ReplaceAll(d.ok, "{addr}", to[len(to)-1]), "2.1.0", "2.1.5", 1), "Sender", "Recipient", 1))
		case "DATA":
			if len(to) == 0 {
				bad++
				ok = say("503 5.5.1 RCPT first")
				break
			}
			if !say("354 " + pick(host == "smtp.gmail.com", "Go ahead {id} - gsmtp", "Start mail input; end with <CRLF>.<CRLF>")) {
				return
			}
			b, size, whole := message(ctx, in)
			v.mailed(host, user, pw, from, to, b, size, whole)
			budget.From(ctx).Release(int64(len(b)))
			if !whole {
				return
			}
			ok = say(d.taken)
			from, to = "", nil
		case "RSET":
			from, to = "", nil
			ok = say("250 2.1.5 Flushed")
		case "NOOP":
			ok = say("250 2.0.0 OK")
		case "QUIT":
			_ = say(d.bye)
			return
		default:
			bad++
			ok = say("502 5.5.1 Unrecognized command.")
		}
		if !ok {
			return
		}
	}
}

// ahead is a connection of which something was read already.
type ahead struct {
	net.Conn
	r io.Reader
}

func (a *ahead) Read(b []byte) (int, error) { return a.r.Read(b) }

// login reads what somebody logs in with, in the way that he chose. ok is false when he is gone.
func login(how string, say func(string) bool, line func() (string, bool)) (user, pw string, ok bool) {
	ask := func(prompt string) (string, bool) {
		if !say("334 " + prompt) {
			return "", false
		}
		s, ok := line()
		b, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
		return string(b), ok
	}
	kind, first, given := strings.Cut(strings.TrimSpace(how), " ")
	b, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(first))
	s := string(b)
	switch strings.ToUpper(kind) {
	case "PLAIN":
		if !given {
			if s, ok = ask(""); !ok {
				return
			}
		}
		f := strings.Split(s, "\x00")
		if len(f) != 3 {
			return "", "", true
		}
		return f[1], f[2], true
	case "LOGIN":
		if !given {
			if s, ok = ask("VXNlcm5hbWU6"); !ok {
				return
			}
		}
		pw, ok = ask("UGFzc3dvcmQ6")
		return s, pw, ok
	case "XOAUTH2", "OAUTHBEARER":
		if !given {
			if s, ok = ask(""); !ok {
				return
			}
		}
		_, user, _ = strings.Cut(s, "user=")
		user, _, _ = strings.Cut(user, "\x01")
		_, pw, _ = strings.Cut(s, "Bearer ")
		pw, _, _ = strings.Cut(pw, "\x01")
		return user, pw, true
	}
	return "", "", true
}

// address is the one in what follows MAIL or RCPT.
func address(s string) string {
	_, s, _ = strings.Cut(s, ":")
	s = strings.TrimSpace(s)
	if t, ok := strings.CutPrefix(s, "<"); ok {
		s, _, _ = strings.Cut(t, ">")
	}
	return short(s)
}

// message reads one to the line with only a dot. What it returns stays charged.
func message(ctx context.Context, in *bufio.Reader) (b []byte, size int64, whole bool) {
	h := budget.From(ctx)
	for start := true; ctx.Err() == nil; {
		l, err := in.ReadSlice('\n')
		ends := !errors.Is(err, bufio.ErrBufferFull)
		if err != nil && ends {
			return b, size, false
		}
		if start && (string(l) == ".\r\n" || string(l) == ".\n") {
			return b, size, true
		}
		if start && len(l) > 1 && l[0] == '.' {
			l = l[1:]
		}
		if size += int64(len(l)); size > 1<<30 {
			return b, size, false
		}
		if len(b)+len(l) <= maxMail && h.Charge(int64(len(l))) == nil {
			b = append(b, l...)
		}
		start = ends
	}
	return b, size, false
}

// mailed records a message.
func (v *Visit) mailed(host, user, pw, from string, to []string, b []byte, size int64, whole bool) {
	head, body, _ := bytes.Cut(bytes.ReplaceAll(b[:min(len(b), 64<<10)], []byte("\r\n"), []byte("\n")), []byte("\n\n"))
	subject := ""
	for l := range strings.SplitSeq(string(head), "\n") {
		if k, s, ok := strings.Cut(l, ":"); ok && strings.EqualFold(k, "Subject") {
			subject = strings.TrimSpace(s)
			if t, err := new(mime.WordDecoder).DecodeHeader(subject); err == nil {
				subject = t
			}
		}
	}
	v.Size = size
	v.sent(host, "", drop{service: "mail", place: "mail to " + event.Cut(strings.ToLower(to[0]), 254), to: strings.Join(to, ", "), at: from, account: user, secret: pw, how: "smtp", text: strings.TrimSpace(subject + "\n" + string(body)), raw: b, outcome: pick(whole, "", "it broke off")})
}

// Patience is how long a place without a protocol waits for more before it answers.
var Patience = 5 * time.Second

// Plain is a place that takes what comes over a connection until it stops. termbin.com answers with where it is, and one
// at the end of a tunnel not at all. idle says how long c may be silent from now on.
func (v *Visit) Plain(ctx context.Context, c net.Conn, idle func(time.Duration), host string, port int) {
	h := budget.From(ctx)
	var b []byte
	defer func() { h.Release(int64(len(b))) }()
	size, buf := int64(0), make([]byte, 16<<10)
	idle(time.Minute)
	for ctx.Err() == nil && size < 1<<30 {
		n, err := c.Read(buf)
		if size += int64(n); len(b)+n <= maxMail && h.Charge(int64(n)) == nil {
			b = append(b, buf[:n]...)
		}
		if err != nil {
			break
		}
		idle(Patience)
	}
	if len(b) == 0 {
		return
	}
	v.Size = size
	service, said := "server", ""
	if host == "termbin.com" {
		at := "/" + strings.ToLower(v.id("termbin", 4))
		v.leave(host, at, part{data: b})
		service, said = "termbin", "https://termbin.com"+at
	}
	v.sent(host, "", drop{service: service, to: cmpOr(said, fmt.Sprintf("%s:%d", host, port)), how: "tcp", raw: b, text: start(b)})
	if said != "" {
		idle(time.Minute)
		_, _ = io.WriteString(c, said+"\n\x00")
	}
}
