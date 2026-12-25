package bmc

import (
	"context"
	"io"
	"strings"
	"time"
	"unicode/utf8"

	_ "github.com/the-it-dept/honeypot/internal/cmds/core" // what somebody who logs in runs
	_ "github.com/the-it-dept/honeypot/internal/cmds/sys"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ssh/capture"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world/bmc"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

// Console is the serial port of the server, where a login waits. It ends with ctx, or when the server goes down.
func Console(ctx context.Context, c bmc.Controller, sess *svc.Session, rw io.ReadWriter) {
	d := c.D.Seen(c.Src)
	host := c.Host
	say := func(s string) bool { _, err := io.WriteString(rw, s); return err == nil }
	for ctx.Err() == nil {
		if !c.Powered() || c.Own && d.Away(c.Src) { // nothing writes to the port
			if !sleep(ctx, time.Second) {
				return
			}
			continue
		}
		// getty has shown its text long ago. Whoever comes presses Return, and gets a new prompt.
		if _, err := line(rw, false); err != nil || !say("\r\nUbuntu "+d.Machine.Versions.Ubuntu+" LTS "+host+" ttyS0\r\n\r\n") {
			return
		}
		for try := 0; try < 5; {
			if !say(host + " login: ") {
				return
			}
			user, err := line(rw, true)
			if err != nil {
				return
			}
			if user = strings.TrimSpace(user); user == "" {
				continue
			}
			try++
			if !say("Password: ") {
				return
			}
			pass, err := line(rw, false)
			if err != nil {
				return
			}
			files := d.Homes.For(shell.HomeKey(c.Src))
			in := c.Own && d.Access.Password(c.Src, user, pass, box.Known(files, user)) // another server has other users
			sess.Log(event.Event{Kind: event.Login, User: user, Password: pass, Host: host, Data: map[string]any{"accepted": in, "method": "serial console"}})
			if !in {
				if !sleep(ctx, 2500*time.Millisecond) || !say("\r\nLogin incorrect\r\n") {
					return
				}
				continue
			}
			say("\r\n")
			onto(ctx, d, sess, c, user, rw)
			break
		}
	}
}

// onto is a shell on the port, until it ends.
func onto(ctx context.Context, d svc.Deps, sess *svc.Session, c bmc.Controller, user string, rw io.ReadWriter) {
	files := d.Homes.For(shell.HomeKey(c.Src))
	u := shell.Account(d, c.Src, user)
	v := box.Arrive(d.Machine, files, box.Visit{User: u.Name, UID: u.UID, From: "", Method: "login", In: time.Now()})
	defer func() { box.Depart(files, v.ID, time.Now()) }()
	in, out, rec := capture.Record(d, sess, 80, 24, rw, rw)
	defer rec.Close()
	o := shell.Options{Deps: d, Sess: sess, User: user, Env: map[string]string{"TERM": "vt220"}, TTY: true, Stays: true, Cols: 80, Rows: 24, Stdin: in, Stdout: out, Stderr: out}
	o.Line = box.Sit(d.Machine, files, v.ID)
	shell.New(o).Interactive(ctx)
}

func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// line reads one as a terminal in its ordinary mode does.
func line(rw io.ReadWriter, echo bool) (string, error) {
	var l []byte
	one := make([]byte, 1)
	show := func(s string) error { _, err := io.WriteString(rw, s); return err }
	for {
		if _, err := io.ReadFull(rw, one); err != nil {
			return "", err
		}
		var err error
		switch b := one[0]; {
		case b == '\r' || b == '\n':
			if echo {
				err = show("\r\n")
			}
			return string(l), err
		case b == 0x7f || b == '\b':
			if len(l) > 0 {
				_, n := utf8.DecodeLastRune(l)
				l = l[:len(l)-n]
				if echo {
					err = show("\b \b")
				}
			}
		case b == 0x15 || b == 3:
			l = l[:0]
		case b >= ' ' && len(l) < 256:
			l = append(l, b)
			if echo {
				err = show(string(one))
			}
		}
		if err != nil {
			return "", err
		}
	}
}
