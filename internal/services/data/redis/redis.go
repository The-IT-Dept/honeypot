// Package redis is the pretend Redis server. Most of what attackers do to a real one is use it to write files (cron jobs,
// SSH keys) or load a library, so those go to the pretend machine, and nothing is ever fetched from the "master" they name.
package redis

import (
	"context"
	"errors"
	"io"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
)

func init() { svc.Register("redis", New) }

var version = world.Redis.Version

type service struct {
	d       svc.Deps
	need    bool // a password is asked for
	sources *wire.Sources[*store]
	ids     atomic.Int64
}

// New makes the service. The option auth is open (the default: no password is set) or password (one is, and the policy
// for all services says which is right).
func New(d svc.Deps) (any, error) {
	if err := wire.Options(d, "redis", "auth"); err != nil {
		return nil, err
	}
	a, err := wire.Choice(d, "redis", "auth", "open", "password")
	s := &service{d: d, need: a == "password"}
	s.ids.Store(int64(40 + int(time.Since(d.Machine.Boot).Minutes())/3))
	s.sources = wire.SourcesOf(d, "redis", func(q *wire.Quota) *store { return newStore(d.Machine, q, s.need) })
	return s, err
}

// conn is one client.
type conn struct {
	*service
	c       *svc.Conn
	st      *store
	o       *out
	db      int
	id      int
	name    string
	user    string     // "" until somebody is logged in
	multi   [][]string // queued commands; nil outside MULTI
	queued  int        // the bytes in them
	broken  bool       // one of them was refused
	watch   map[watched]*value
	inside  bool            // a script or a transaction, in which nothing waits
	lua     bool            // a script
	grown   map[string]bool // keys that were added to, whose content is kept at the end
	topics  []string        // subscriptions; those to a pattern start with "p", the others with "c"
	push    []byte          // from other connections, waiting for the writer
	wake    chan struct{}   // the writer waits for it; nil until there is one
	monitor bool
	last    string    // command
	heard   time.Time // the last one
	mute    int       // so many replies are not sent
	bye     bool
}

// Serve implements svc.Service.
func (s *service) Serve(ctx context.Context, c *svc.Conn) {
	c.Sess.SetPersona("linux")
	r := wire.NewReader(c)
	defer r.Release()
	x := &conn{service: s, c: c, st: s.sources.For(c.Sess.Src.Addr()), o: &out{}, id: int(s.ids.Add(1)), grown: map[string]bool{}, heard: time.Now()}
	x.st.mu.Lock()
	if x.st.users["default"].open() {
		x.user = "default"
	}
	x.st.clients = append(x.st.clients, x)
	x.st.conns++
	x.st.mu.Unlock()
	defer x.leave()
	for ctx.Err() == nil && !x.bye {
		r.Release()
		if (r.Buffered() == 0 || x.o.Len() > 64<<10) && x.flush() != nil {
			return
		}
		args, err := read(r)
		var bad protocolError
		switch {
		case errors.As(err, &bad):
			wire.Payload(c.Sess, r.Rest(), bad.Error())
			x.o.fail("ERR " + bad.Error())
			_ = x.flush()
			return
		case err != nil:
			if left := strings.Join(args, " "); left != "" || !errors.Is(err, io.EOF) {
				wire.Payload(c.Sess, append([]byte(left), r.Rest()...), "cut short")
			}
			return
		case len(args) == 0:
			continue
		}
		if n := strings.ToLower(args[0]); n == "post" || n == "host:" || n == "get" && len(args) == 3 && strings.HasPrefix(args[2], "HTTP/") {
			if n != "get" { // the real server only recognises these two, and says nothing
				_ = x.flush()
				return
			}
			wire.Payload(c.Sess, []byte(strings.Join(args, " ")+"\r\n"+string(r.Rest())), "http")
		}
		x.do(ctx, args)
	}
	_ = x.flush()
}

// flush sends the replies. It is never done with the store locked, which a client who does not read would keep locked.
func (x *conn) flush() error {
	if x.o.Len() == 0 {
		return nil
	}
	n := int64(x.o.Len())
	if err := x.c.Hold.Charge(n); err != nil {
		return err
	}
	defer x.c.Hold.Release(n)
	_, err := x.c.Write(x.o.Bytes())
	if x.o.Reset(); x.o.Cap() > 1<<20 {
		x.o.Buffer = nil
	}
	return err
}

// leave ends the subscriptions, and keeps what was put together piece by piece.
func (x *conn) leave() {
	x.st.mu.Lock()
	defer x.st.mu.Unlock()
	me := func(o *conn) bool { return o == x }
	x.st.clients, x.st.listeners = slices.DeleteFunc(x.st.clients, me), slices.DeleteFunc(x.st.listeners, me)
	if x.wake != nil {
		close(x.wake)
	}
	for k := range x.grown {
		if v := x.st.db[x.db][k]; v != nil {
			wire.Keep(x.d, x.c.Sess, v.s, "redis "+k)
		}
	}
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

const onlySubscribed = " subscribe psubscribe ssubscribe unsubscribe punsubscribe sunsubscribe ping quit reset "

func (x *conn) do(ctx context.Context, args []string) {
	name := strings.ToLower(args[0])
	if name != "auth" && name != "hello" {
		wire.Command(x.c.Sess, quote(args))
	}
	x.st.mu.Lock()
	defer x.st.mu.Unlock()
	x.st.calls++
	x.st.reads++
	x.st.in += len(args)*5 + 4
	for _, a := range args {
		x.st.in += len(a) + 3
	}
	defer func(before int) {
		n := x.o.Len() - before
		x.st.writes++
		if x.st.out += max(n, 0); n > 0 && x.o.Bytes()[before] == '-' {
			x.st.refused++
		}
	}(x.o.Len())
	x.st.tick(x.d, x.c.Sess.Src.Addr(), time.Now())
	x.last, x.heard = name, time.Now()
	refuse := func(m string) {
		x.broken = x.multi != nil
		x.o.fail(m)
	}
	if before := x.o.Len(); x.mute > 0 || name == "client" {
		defer func() {
			if x.mute > 0 && x.o.Buffer != nil {
				x.mute--
				x.o.Truncate(before)
			}
		}()
	}
	if name == "quit" { // before anything else is looked at: a password, a transaction, the number of arguments
		x.o.ok()
		x.bye = true
		return
	}
	cmd, ok := commands[name]
	switch {
	case !ok:
		if x.extension(ctx, name, args) {
			return
		}
		m := "ERR unknown command '" + args[0][:min(len(args[0]), 128)] + "', with args beginning with: "
		for _, a := range args[1:] {
			if len(m) > 256 {
				break
			}
			m += "'" + a[:min(len(a), 128)] + "' "
		}
		refuse(m)
		return
	case !cmd.takes(len(args)):
		refuse("ERR wrong number of arguments for '" + name + "' command")
		return
	case x.user == "" && name != "auth" && name != "hello":
		refuse("NOAUTH Authentication required.")
		return
	}
	args[0] = name
	if e := x.allowed(name, cmd, args); e != "" && name != "auth" && name != "hello" {
		refuse(e)
		return
	}
	switch {
	case strings.Contains(cmd.flags, "write") && x.st.master != "" && x.st.config["replica-read-only"] == "yes":
		refuse("READONLY You can't write against a read only replica.")
	case len(x.topics) > 0 && !x.o.v3 && !strings.Contains(onlySubscribed, " "+name+" "):
		x.o.fail("ERR Can't execute '" + name + "': only (P|S)SUBSCRIBE / (P|S)UNSUBSCRIBE / PING / QUIT / RESET are allowed in this context")
	case x.multi != nil && name != "exec" && name != "discard" && name != "multi" && name != "watch":
		for _, a := range args {
			x.queued += len(a) + 16
		}
		if len(x.multi) >= 1024 || x.queued > maxQueue {
			refuse(full)
			return
		}
		x.multi = append(x.multi, args)
		x.o.simple("QUEUED")
	default:
		if !strings.Contains(cmd.flags, "skip_monitor") && !strings.Contains(cmd.flags, "admin") {
			x.st.tell(x, x.c.Sess.Src.String(), args)
		}
		cmd.run(x, ctx, args)
	}
	x.bye = x.bye || x.o.over
}

func (c command) takes(n int) bool { return n == c.arity || c.arity < 0 && n >= -c.arity }

// wait lets go of the store for a moment. It reports false when there is no more time, or nobody to wait for it.
func (x *conn) wait(ctx context.Context, until time.Time) bool {
	if x.inside || !time.Now().Before(until) {
		return false
	}
	x.st.mu.Unlock()
	ok := wire.Sleep(ctx, 50*time.Millisecond)
	x.st.mu.Lock()
	if !ok {
		x.bye = true
	}
	return ok
}

// timeout is when a command that blocks gives up. One that would wait for ever does so for a few minutes.
func (x *conn) timeout(s string) (time.Time, bool) {
	n, ok := float(s)
	switch {
	case !ok:
		x.o.fail("ERR timeout is not a float or out of range")
		return time.Time{}, false
	case n < 0:
		x.o.fail("ERR timeout is negative")
		return time.Time{}, false
	case n == 0 || n > 300:
		n = 300
	}
	return time.Now().Add(time.Duration(n * float64(time.Second))), true
}
