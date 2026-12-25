package mail

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/svc"
)

type pop3 struct {
	d     svc.Deps
	posts *wire.Sources[*post]
}

// NewPOP3 makes the POP3 service, posing as Dovecot.
func NewPOP3(d svc.Deps) (any, error) { return &pop3{d, offices(d)}, options(d, "pop3") }

func (s *pop3) Serve(ctx context.Context, c *svc.Conn) {
	r := wire.NewReader(c)
	defer func() { r.Release() }()
	secured := false
	secure := func() bool {
		nc, nr, err := wire.StartTLS(ctx, c, r, s.d)
		if err != nil {
			return false
		}
		r.Release()
		c, r, secured = nc, nr, true
		return true
	}
	if wire.Implicit(s.d, c, 995) && !secure() {
		return
	}
	say := func(l string) bool { _, err := io.WriteString(c, l+"\r\n"); return err == nil }
	say("+OK Dovecot (Ubuntu) ready.")
	var (
		user string
		all  *post
		box  []*message // what was there at the login: a session does not see what comes later
		gone = map[*message]bool{}
		in   bool
		bad  int
	)
	open := func(name string) bool {
		user, in, all = name, true, s.posts.For(c.Sess.Src.Addr())
		all.mu.Lock()
		box = slices.Clone(all.box(name).find("INBOX").l)
		all.mu.Unlock()
		return say("+OK Logged in.")
	}
	pick := func(arg string) *message {
		n, err := strconv.Atoi(arg)
		if err != nil || n < 1 || n > len(box) || gone[box[n-1]] {
			return nil
		}
		return box[n-1]
	}
	for ctx.Err() == nil {
		l, err := r.Line(1024)
		if err != nil {
			wire.Payload(c.Sess, []byte(l), "no line")
			if errors.Is(err, wire.ErrTooBig) {
				say("-ERR Input line too long.")
			}
			return
		}
		verb, arg, _ := strings.Cut(strings.TrimSpace(l), " ")
		verb = strings.ToUpper(verb)
		if verb != "PASS" && verb != "AUTH" {
			wire.Command(c.Sess, l)
		}
		var ok bool
		switch {
		case verb == "QUIT":
			if len(gone) == 0 {
				say("+OK Logging out.")
				return
			}
			all.mu.Lock()
			b := all.box(user)
			all.drop(b, b.find("INBOX"), func(m *message) bool { return gone[m] })
			all.mu.Unlock()
			all.spool(wire.FS(s.d, c.Sess), user)
			say("+OK Logging out, messages deleted.")
			return
		case verb == "CAPA":
			stls := "STLS\r\n"
			if secured {
				stls = ""
			}
			if in {
				ok = say("+OK\r\nCAPA\r\nTOP\r\nUIDL\r\nRESP-CODES\r\nPIPELINING\r\nAUTH-RESP-CODE\r\n.")
			} else {
				ok = say("+OK\r\nCAPA\r\nTOP\r\nUIDL\r\nRESP-CODES\r\nPIPELINING\r\nAUTH-RESP-CODE\r\n" + stls + "USER\r\nSASL PLAIN LOGIN\r\n.")
			}
		case !in && verb == "STLS" && !secured:
			ok = say("+OK Begin TLS negotiation now.") && secure()
		case !in && verb == "USER":
			user = arg
			ok = say("+OK")
		case !in && verb == "PASS":
			if user == "" {
				ok = say("-ERR No username given.")
				break
			}
			if login(s.d, c.Sess, user, arg, "USER") != nil {
				refuse(ctx)
				ok = say("-ERR [AUTH] Authentication failed.")
				break
			}
			ok = open(user)
		case !in && verb == "AUTH":
			method, initial, _ := strings.Cut(arg, " ")
			if method == "" {
				ok = say("+OK\r\nPLAIN\r\nLOGIN\r\n.")
				break
			}
			u, err := sasl(s.d, c.Sess, s.d.Machine.FQDN(), method, initial, func(ch string) (string, error) {
				if !say("+ " + ch) {
					return "", io.ErrClosedPipe
				}
				return r.Line(8192)
			})
			switch {
			case err == nil:
				ok = open(u)
			case errors.Is(err, errMethod):
				wire.Command(c.Sess, l)
				ok = say("-ERR [AUTH] Unsupported authentication mechanism.")
			case errors.Is(err, errAborted), errors.Is(err, errBase64), errors.Is(err, errDenied):
				refuse(ctx)
				ok = say("-ERR [AUTH] Authentication failed.")
			default:
				return
			}
		case in && verb == "NOOP":
			ok = say("+OK")
		case in && verb == "RSET":
			clear(gone)
			ok = say("+OK")
		case in && verb == "STAT":
			n, size := 0, 0
			for _, m := range box {
				if !gone[m] {
					n, size = n+1, size+len(m.text())
				}
			}
			ok = say(fmt.Sprintf("+OK %d %d", n, size))
		case in && (verb == "LIST" || verb == "UIDL"):
			line := func(i int, m *message) string {
				if verb == "UIDL" {
					return fmt.Sprintf("%d %08x%08x", i+1, m.uid, s.d.Machine.Installed.Unix())
				}
				return fmt.Sprintf("%d %d", i+1, len(m.text()))
			}
			if arg != "" {
				if m := pick(arg); m != nil {
					n, _ := strconv.Atoi(arg)
					ok = say("+OK " + line(n-1, m))
				} else {
					ok = say("-ERR There's no message " + wire.OneLine(arg, 32) + ".")
				}
				break
			}
			var b strings.Builder
			n := 0
			for i, m := range box {
				if !gone[m] {
					b.WriteString(line(i, m) + "\r\n")
					n++
				}
			}
			if verb == "LIST" {
				ok = say(fmt.Sprintf("+OK %d messages:\r\n%s.", n, b.String()))
			} else {
				ok = say("+OK\r\n" + b.String() + ".")
			}
		case in && (verb == "RETR" || verb == "TOP" || verb == "DELE"):
			num, lines, _ := strings.Cut(arg, " ")
			m := pick(num)
			switch {
			case m == nil:
				ok = say("-ERR There's no message " + wire.OneLine(num, 32) + ".")
			case verb == "DELE":
				gone[m] = true
				ok = say("+OK Marked to be deleted.")
			case verb == "TOP":
				n, err := strconv.Atoi(strings.TrimSpace(lines))
				if err != nil || n < 0 {
					ok = say("-ERR Invalid line count.")
					break
				}
				l := strings.SplitAfter(m.body, "\r\n")
				ok = say("+OK\r\n" + stuff(m.head+strings.Join(l[:min(len(l), n)], "")) + ".")
			default:
				all.mu.Lock()
				if !m.has(`\Seen`) {
					m.flag(`\Seen`, true)
					all.touch(all.box(user))
				}
				all.mu.Unlock()
				ok = say(fmt.Sprintf("+OK %d octets\r\n%s.", len(m.text()), stuff(m.text())))
			}
		default:
			if bad++; bad > maxErrors || bad >= 3 && !in {
				say("-ERR Too many invalid commands.")
				return
			}
			ok = say("-ERR Unknown command.")
		}
		if !ok {
			return
		}
	}
}

// stuff doubles the full stops that begin lines.
func stuff(s string) string { return strings.ReplaceAll(s, "\r\n.", "\r\n..") }
