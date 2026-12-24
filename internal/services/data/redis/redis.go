// Package redis is the pretend Redis server. Most of what attackers do to a real one is use it to write files (cron jobs,
// SSH keys) or load a library, so those go to the pretend machine, and nothing is ever fetched from the "master" they name.
package redis

import (
	"bufio"
	"context"
	"errors"
	"io"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/svc"
)

func init() { svc.Register("redis", New) }

const version = "6.0.16"

type service struct {
	d       svc.Deps
	need    bool // a password is asked for
	sources wire.Sources[*store]
}

// New makes the service. The option auth is open (the default: no password needed, any accepted) or password (one is
// needed, and any will do).
func New(d svc.Deps) (any, error) {
	if err := wire.Options(d, "redis", "auth"); err != nil {
		return nil, err
	}
	a, err := wire.Choice(d, "redis", "auth", "open", "password")
	s := &service{d: d, need: a == "password"}
	s.sources.New = func(q *wire.Quota) *store { return newStore(d.Machine, q) }
	return s, err
}

// conn is one client.
type conn struct {
	*service
	c      *svc.Conn
	st     *store
	o      *out
	db     int
	id     int
	name   string
	authed bool
	multi  [][]string // queued commands; nil outside MULTI
	bye    bool
}

// Serve implements svc.Service.
func (s *service) Serve(ctx context.Context, c *svc.Conn) {
	c.Sess.SetPersona("linux")
	r := wire.NewReader(c)
	defer r.Release()
	x := &conn{service: s, c: c, st: s.sources.For(c.Sess.Src.Addr()), o: &out{Writer: bufio.NewWriter(c)}, authed: !s.need}
	x.id = 40 + int(time.Since(s.d.Machine.Boot).Minutes())/3
	for ctx.Err() == nil && !x.bye {
		r.Release()
		if r.Buffered() == 0 && x.o.Flush() != nil {
			return
		}
		args, err := read(r)
		var bad protocolError
		switch {
		case errors.As(err, &bad):
			wire.Payload(c.Sess, r.Rest(), bad.Error())
			x.o.fail("ERR " + bad.Error())
			_ = x.o.Flush()
			return
		case err != nil:
			if !errors.Is(err, io.EOF) {
				wire.Payload(c.Sess, r.Rest(), "cut short")
			}
			return
		case len(args) == 0:
			continue
		}
		if n := strings.ToLower(args[0]); n == "post" || n == "host:" || n == "get" && len(args) == 3 && strings.HasPrefix(args[2], "HTTP/") {
			if n != "get" { // the real server only recognises these two, and says nothing
				_ = x.o.Flush()
				return
			}
			wire.Payload(c.Sess, []byte(strings.Join(args, " ")+"\r\n"+string(r.Rest())), "http")
		}
		x.do(ctx, args)
	}
	_ = x.o.Flush()
}

// quote shows a command as redis-cli would take it.
func quote(args []string) string {
	var b strings.Builder
	for i, a := range args {
		if i > 0 {
			b.WriteByte(' ')
		}
		if b.Len() > event.MaxField {
			break
		}
		if a == "" || strings.ContainsFunc(a, func(r rune) bool { return r <= ' ' || r > '~' || r == '"' || r == '\\' }) {
			b.WriteString(`"` + strings.ReplaceAll(event.Printable([]byte(a[:min(len(a), event.MaxField)])), `"`, `\"`) + `"`)
			continue
		}
		b.WriteString(a[:min(len(a), event.MaxField)])
	}
	return b.String()
}

func (x *conn) do(ctx context.Context, args []string) {
	name := strings.ToLower(args[0])
	if name != "auth" && name != "hello" {
		wire.Command(x.c.Sess, quote(args))
	}
	cmd, ok := commands[name]
	if !ok {
		if x.extension(ctx, name, args) {
			return
		}
		m := "ERR unknown command `" + args[0][:min(len(args[0]), 128)] + "`, with args beginning with: "
		for _, a := range args[1:] {
			if len(m) > 256 {
				break
			}
			m += "`" + a[:min(len(a), 128)] + "`, "
		}
		x.o.fail(m)
		return
	}
	if cmd.arity > 0 && len(args) != cmd.arity || len(args) < -cmd.arity {
		x.o.fail("ERR wrong number of arguments for '" + name + "' command")
		return
	}
	if !x.authed && name != "auth" && name != "hello" && name != "quit" {
		x.o.fail("NOAUTH Authentication required.")
		return
	}
	if x.multi != nil && name != "exec" && name != "discard" && name != "multi" && name != "quit" {
		if len(x.multi) < 256 {
			x.multi = append(x.multi, args)
		}
		x.o.simple("QUEUED")
		return
	}
	x.st.mu.Lock()
	defer x.st.mu.Unlock()
	x.st.calls++
	cmd.run(x, ctx, args)
}

func (x *conn) login(user, password string) {
	wire.Login(x.c.Sess, user, password, true, "method", "auth")
	x.authed = true
}
