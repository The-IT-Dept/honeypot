// Package telnet is the pretend telnet server: the GPU server's, or that of a home router, which is what the worms that
// still use telnet are after.
package telnet

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"strings"
	"time"
	"unicode/utf8"

	_ "github.com/the-it-dept/honeypot/internal/cmds/core" // what somebody who logs in runs
	_ "github.com/the-it-dept/honeypot/internal/cmds/sys"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ssh/capture"
	"github.com/the-it-dept/honeypot/internal/services/telnet/embedded"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

func init() { svc.Register("telnet", New) }

const dirSticky = fs.ModeDir | fs.ModeSticky

type service struct {
	d      svc.Deps
	router *embedded.Device // nil for the server
	delay  time.Duration    // after a wrong password
}

// New makes the service. Options:
//
//	persona  linux (the default), or router for a BusyBox device
func New(d svc.Deps) (any, error) {
	s := &service{d: d, delay: 3 * time.Second}
	for k, v := range d.Options {
		var err error
		switch k {
		case "persona":
			switch v {
			case "linux":
			case "router":
				s.router = newRouter(d.Machine)
			default:
				err = errors.New("is not linux or router")
			}
		default:
			err = errors.New("is not an option")
		}
		if err != nil {
			return nil, fmt.Errorf("telnet: option %s: %q: %w", k, v, err)
		}
	}
	return s, nil
}

const (
	maxTries  = 5
	maxLine   = 256
	parting   = 3 * time.Second        // for the shell to end by itself, before it is left to go on alone
	replyWait = 200 * time.Millisecond // for a client that ignores the negotiation
)

// Serve implements svc.Service.
func (s *service) Serve(ctx context.Context, c *svc.Conn) {
	c.SetIdle(time.Minute) // LOGIN_TIMEOUT
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	t := newTerminal(ctx, c)
	c.Sess.Go(func() { // ends when the runner closes the connection
		t.pump(c)
		time.AfterFunc(parting, cancel)
	})
	d, host, persona := s.d, s.d.Machine.Hostname, "linux"
	if s.router != nil {
		d, persona = s.router.Deps(d), "router"
		host = d.Machine.Hostname
	}
	c.Sess.SetPersona(persona)
	if !s.greet(ctx, t) {
		return
	}
	user, ok := s.login(ctx, t, c.Sess, host)
	if !ok {
		return
	}
	c.SetIdle(0)
	o := shell.Options{Deps: d, Sess: c.Sess, User: user, Env: map[string]string{}, TTY: true, Stays: true, Paced: true}
	if s.router != nil {
		o.User = s.router.User
	}
	u := shell.Account(d, c.Sess.Src.Addr(), o.User)
	term := t.kind()
	if term != "" {
		o.Env["TERM"] = term
	}
	o.Cols, o.Rows = t.size()
	in, out, rec := capture.Record(d, c.Sess, o.Cols, o.Rows, t, t)
	defer rec.Close()
	o.Stdin, o.Stdout, o.Stderr = in, out, out
	var sh interface {
		Interactive(ctx context.Context) int
		Resize(cols, rows int)
	}
	if s.router != nil {
		sh = s.router.New(o)
	} else {
		over := d.Homes.For(shell.HomeKey(c.Sess.Src.Addr()))
		v := s.visit(c.Sess, u, false)
		defer func() { box.Depart(over, v.ID, time.Now()) }()
		o.Line = box.Sit(d.Machine, over, v.ID)
		o.Last = box.Previous(over, v.ID)
		logs := func(first bool) {
			box.Authlog(d, over, time.Now(), first)
			box.Accesslog(d, c.Sess.Src.Addr(), over, time.Now())
		}
		logs(true)
		o.OnCommand = func(*event.Event) bool { logs(false); return true }
		sh = shell.New(o)
	}
	t.onResize(func(cols, rows int) { sh.Resize(cols, rows); rec.Resize(cols, rows) })
	sh.Interactive(ctx)
}

// visit tells the machine's logs of a login.
func (s *service) visit(sess *svc.Session, u shell.User, failed bool) box.Visit {
	o := s.d.Homes.For(shell.HomeKey(sess.Src.Addr()))
	if failed && box.Known(o, u.Name) {
		u.UID = 0
	}
	return box.Arrive(s.d.Seen(sess.Src.Addr()).Machine, o, box.Visit{PID: shell.NextPID(s.d, sess.Src.Addr(), time.Now()), User: u.Name, UID: u.UID, From: sess.Src.Addr().String(), Port: sess.Src.Port(), Method: "telnet", In: time.Now(), Failed: failed})
}

// greet negotiates, in the way of BusyBox or of Ubuntu's telnetd. It does not insist on answers.
func (s *service) greet(ctx context.Context, t *terminal) bool {
	if s.router != nil {
		return t.offer("\xff\xfd\x01\xff\xfd\x1f\xff\xfd\x21\xff\xfb\x01\xff\xfb\x03") == nil
	}
	for _, o := range []string{
		"\xff\xfb\x25\xff\xfb\x26\xff\xfd\x18\xff\xfd\x20\xff\xfd\x23\xff\xfd\x27\xff\xfd\x24",
		"\xff\xfb\x03\xff\xfd\x01\xff\xfd\x22\xff\xfd\x1f\xff\xfb\x05\xff\xfd\x21",
		"\xff\xfb\x01\xff\xfd\x06\xff\xfd\x00",
	} {
		if t.offer(o) != nil {
			return false
		}
		select {
		case <-t.answered:
		case <-time.After(replyWait):
		case <-ctx.Done():
			return false
		}
	}
	m := s.d.Machine
	return t.print("\r\nLinux "+m.Versions.Kernel+" ("+m.Hostname+") (pts/0)\r\n\r\n") == nil
}

// login asks until a password is accepted.
func (s *service) login(ctx context.Context, t *terminal, sess *svc.Session, host string) (user string, ok bool) {
	for try := 0; try < maxTries; {
		if t.print(host+" login: ") != nil {
			return "", false
		}
		user, err := t.readLine(true)
		if err != nil {
			t.leftover(sess, user)
			return "", false
		}
		if stranger(user) {
			rest := t.pending(300 * time.Millisecond)
			sess.Tag("scanner")
			sess.Log(event.Event{Kind: event.Payload, Size: int64(len(user) + len(rest)), Data: map[string]any{"raw": event.Printable([]byte(user + "\r\n" + string(rest)))}})
			return "", false
		}
		if strings.TrimSpace(user) == "" {
			continue // costs the client a round trip and a line each time, within its budget
		}
		try++
		if t.print("Password: ") != nil {
			return "", false
		}
		pass, err := t.readLine(false)
		if err != nil {
			sess.Log(event.Event{Kind: event.Login, User: user, Data: map[string]any{"accepted": false, "method": "password", "incomplete": true}})
			return "", false
		}
		known := s.router != nil // its lists of defaults are long, and any name on them may be right
		if !known {
			known = box.Known(s.d.Homes.For(shell.HomeKey(sess.Src.Addr())), user)
		}
		no := !s.d.Access.Password(sess.Src.Addr(), user, pass, known)
		sess.Log(event.Event{Kind: event.Login, User: user, Password: pass, Data: map[string]any{"accepted": !no, "method": "password"}})
		if no && s.router == nil {
			s.visit(sess, shell.User{Name: user, UID: -1}, true)
		}
		if !no {
			return user, t.print("\r\n") == nil
		}
		select {
		case <-ctx.Done():
			return "", false
		case <-time.After(s.delay):
		}
		if t.print("\r\nLogin incorrect\r\n") != nil {
			return "", false
		}
	}
	return "", false
}

// stranger recognises the first line of other protocols, from scanners that try them on every port.
func stranger(l string) bool {
	for _, p := range []string{"GET /", "POST /", "HEAD /", "OPTIONS ", "CONNECT ", "SSH-", "\x16\x03", "\x03\x00", "EHLO ", "HELP", "*1"} {
		if strings.HasPrefix(l, p) {
			return true
		}
	}
	return strings.Contains(l, " HTTP/1.") || strings.Contains(l, "\x00")
}

// leftover records what came before a client left without finishing a line.
func (t *terminal) leftover(sess *svc.Session, got string) {
	if got != "" {
		sess.Log(event.Event{Kind: event.Payload, Size: int64(len(got)), Data: map[string]any{"raw": event.Printable([]byte(got))}})
	}
}

var errInterrupt = errors.New("interrupted")

// readLine reads a line as a terminal in its ordinary mode does.
func (t *terminal) readLine(echo bool) (string, error) {
	var l []byte
	for {
		b, err := t.readByte()
		if err != nil {
			return string(l), err
		}
		switch {
		case b == '\r' || b == '\n':
			return string(l), t.print("\r\n")
		case b == 0x7f || b == '\b':
			if len(l) > 0 {
				_, n := utf8.DecodeLastRune(l)
				l = l[:len(l)-n]
				if echo && t.print("\b \b") != nil {
					return string(l), io.ErrClosedPipe
				}
			}
		case b == 0x15: // Ctrl-U
			if echo && t.print(string(bytes.Repeat([]byte("\b \b"), utf8.RuneCount(l)))) != nil {
				return string(l), io.ErrClosedPipe
			}
			l = l[:0]
		case b == 3 || b == 4 && len(l) == 0:
			return "", errInterrupt
		case len(l) < maxLine:
			l = append(l, b)
			if echo && t.print(string([]byte{b})) != nil {
				return string(l), io.ErrClosedPipe
			}
		}
	}
}
