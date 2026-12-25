package sys

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/cmds/core/unix"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/shell"
)

// This file is nc and socat when they listen: on a port in memory, as the programs that visitors write do. Who calls is
// the visitor, from another command or another session, or by visitor_ports if those are open.

// maxForks is how many connections of one socat go on at once.
const maxForks = 16

// hinders says why p cannot listen on a port of a, as the system does, or nothing.
func hinders(p *shell.Proc, a netip.Addr, port int) string {
	switch {
	case port < 1024 && !root(p):
		return "Permission denied"
	case !a.IsUnspecified() && !a.IsLoopback() && a != p.Deps.Machine.PrivateIP:
		return "Cannot assign requested address"
	}
	if _, busy := socketAt(p, a, port, false); busy {
		return "Address already in use"
	}
	return ""
}

// hark listens on a port of every address, or of one. A failure is worded as the system does it.
func hark(p *shell.Proc, a netip.Addr, port, backlog int) (*shell.Listener, string) {
	if !a.IsValid() {
		a = netip.IPv4Unspecified()
	}
	if bad := hinders(p, a, port); bad != "" {
		return nil, bad
	}
	l, err := p.Listen(shell.Ear{Addr: netip.AddrPortFrom(a, uint16(port)), FD: 3, Backlog: backlog})
	if err != nil {
		return nil, "Address already in use"
	}
	return l, ""
}

// pickUp waits for the next to call.
func pickUp(ctx context.Context, l *shell.Listener) (c net.Conn, from netip.AddrPort, ok bool) {
	rest := shell.Idle(ctx)
	c, err := l.Accept(ctx)
	rest()
	if err != nil {
		return nil, from, false
	}
	c, from = unix.Taken(ctx, c)
	return c, from, true
}

func ncListen(ctx context.Context, p *shell.Proc, o *opts, host string, port int) int {
	a, _ := netip.ParseAddr(o.get("s", host))
	nmap := self(p) == "ncat"
	if o.has("u") {
		if o.has("v") {
			warn(p, "Bound on 0.0.0.0 %d", port)
		}
		for p.Sleep(ctx, time.Minute) { // no datagram comes
		}
		return 130
	}
	l, bad := hark(p, a, port, pick(nmap, 10, 1))
	if bad != "" {
		if nmap {
			warn(p, "Ncat: bind to %s:%d: %s. QUITTING.", pick(a.IsValid(), a.String(), "0.0.0.0"), port, bad)
			return 2
		}
		warn(p, "nc: %s", bad)
		return 1
	}
	defer l.Close()
	on := l.Addr.Addr()
	if o.has("v") && nmap {
		warn(p, "Ncat: Version 7.94SVN ( https://nmap.org/ncat )\nNcat: Listening on %s:%d", on, port)
	} else if o.has("v") {
		warn(p, "Listening on %s %d", on, port)
	}
	say := newMouth(p)
	for {
		c, from, ok := pickUp(ctx, l)
		if !ok {
			return 130
		}
		if o.has("v") && nmap {
			warn(p, "Ncat: Connection from %s:%d.", from.Addr(), from.Port())
		} else if o.has("v") {
			warn(p, "Connection received on %s %d", pick(from.Addr().IsLoopback() && !o.has("n"), "localhost", from.Addr().String()), from.Port())
		}
		if !o.has("k") {
			l.Close()
		}
		if cmd := o.get("c", o.get("e", "")); cmd != "" {
			give(ctx, p, c, cmd, o.has("c"), true)
		} else {
			wait := time.Duration(-1)
			if o.has("N") || nmap {
				wait = 0
			} else if q := o.num("q", -1, -1, 3600); q >= 0 {
				wait = time.Duration(q) * time.Second
			}
			say.talk(ctx, c, wait)
		}
		if !o.has("k") {
			return 0
		}
	}
}

// mouth is standard input for one connection after another.
type mouth struct {
	p     *shell.Proc
	begin sync.Once
	said  chan []byte // closed at the end of the input
}

func newMouth(p *shell.Proc) *mouth { return &mouth{p: p, said: make(chan []byte)} }

// talk joins the command's input and output to c until the other end closes it. Once the input has ended c is closed
// after wait, or only for writing if that is 0, or not at all if it is less.
func (m *mouth) talk(ctx context.Context, c net.Conn, wait time.Duration) {
	outer := ctx // the input goes on after this connection
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer func() { _ = c.Close() }()
	defer context.AfterFunc(ctx, func() { _ = c.Close() })()
	m.begin.Do(func() {
		m.p.Sess.Go(func() {
			defer close(m.said)
			for {
				b := make([]byte, 16<<10)
				n, err := m.p.Stdin.Read(b)
				if n > 0 {
					select {
					case m.said <- b[:n]:
					case <-outer.Done():
						return
					}
				}
				if err != nil {
					return
				}
			}
		})
	})
	m.p.Sess.Go(func() {
		for {
			select {
			case b, more := <-m.said:
				if more {
					if _, err := c.Write(b); err != nil {
						return
					}
					continue
				}
				if h, ok := c.(interface{ CloseWrite() error }); ok && wait == 0 {
					_ = h.CloseWrite()
				} else if wait > 0 && m.p.Sleep(ctx, wait) {
					cancel()
				}
				return
			case <-ctx.Done():
				return
			}
		}
	})
	_, _ = io.Copy(m.p.Stdout, c)
}

// give runs a command with a connection for its input and output, which is how a shell is left open for whoever calls.
func give(ctx context.Context, p *shell.Proc, c net.Conn, cmd string, sh, errs bool) {
	defer func() { _ = c.Close() }()
	defer context.AfterFunc(ctx, func() { _ = c.Close() })()
	tag(p, "bind-shell")
	q := *p
	q.Stdin, q.Stdout = &typedTo{p: p, r: c, on: path.Base(strings.Fields(cmd + " ?")[0])}, c
	if errs {
		q.Stderr = c
	}
	if sh {
		q.Exec(ctx, "sh", "-c", cmd)
		return
	}
	if w := strings.Fields(cmd); len(w) > 0 {
		q.Exec(ctx, w[0], w[1:]...)
	}
}

// typedTo records what somebody types to a shell behind a port, a line at a time.
type typedTo struct {
	p    *shell.Proc
	r    io.Reader
	on   string
	line []byte
	n    int
}

func (t *typedTo) Read(b []byte) (int, error) {
	n, err := t.r.Read(b)
	for _, c := range b[:n] {
		if c != '\n' {
			if len(t.line) < 4096 {
				t.line = append(t.line, c)
			}
			continue
		}
		if l := bytes.TrimSpace(t.line); len(l) > 0 && t.n < 500 {
			t.n++
			record(t.p, event.Event{Kind: event.Command, User: t.p.User.Name, Command: event.Printable(l), Data: map[string]any{"via": "a port of the visitor's", "to": t.on}})
		}
		t.line = t.line[:0]
	}
	return n, err
}

// socat.

type end struct {
	kind, at string // in capitals; what it is of
	opts     map[string]string
}

func parseEnd(s string) end {
	kind, rest, _ := strings.Cut(s, ":")
	e := end{kind: strings.ToUpper(kind), opts: map[string]string{}}
	if s == "-" || strings.HasPrefix(s, "-,") {
		e.kind = "STDIO"
	}
	at, opts := rest, ""
	for i, depth := 0, 0; i < len(rest); i++ { // commas may stand in quotes
		switch rest[i] {
		case '\\':
			i++
		case '"', '\'':
			depth ^= 1
		case ',':
			if depth == 0 {
				at, opts = rest[:i], rest[i+1:]
				i = len(rest)
			}
		}
	}
	e.at = strings.Trim(at, `"'`)
	for o := range strings.SplitSeq(opts, ",") {
		k, v, _ := strings.Cut(o, "=")
		e.opts[strings.ToLower(k)] = v
	}
	return e
}

func (e end) listens() bool {
	return strings.HasSuffix(e.kind, "-LISTEN") || strings.HasSuffix(e.kind, "-L")
}

func socat(ctx context.Context, p *shell.Proc) int {
	var args []string
	verbose := 0
	for i := 0; i < len(p.Args); i++ {
		if a := p.Args[i]; a == "-T" || a == "-t" || a == "-b" || a == "-lf" || a == "-L" || a == "-W" {
			i++
		} else if a == "-V" {
			put(p, "socat by Gerhard Rieger and contributors - see www.dest-unreach.org\nsocat version 1.8.0.0 on 31 Mar 2024 23:40:49\n")
			return 0
		} else if !strings.HasPrefix(a, "-") || a == "-" || strings.HasPrefix(a, "-,") {
			args = append(args, a)
		} else {
			verbose += strings.Count(a, "d")
		}
	}
	log := func(level, f string, a ...any) {
		if level == "N" && verbose < 2 {
			return
		}
		warn(p, "%s socat[%d] %s %s", p.Now().UTC().Format("2006/01/02 15:04:05"), p.PID, level, fmt.Sprintf(f, a...))
	}
	if len(args) != 2 {
		log("E", "exactly 2 addresses required (there are %d); use option \"-h\" for help", len(args))
		return 1
	}
	one, two := parseEnd(args[0]), parseEnd(args[1])
	for _, e := range []end{one, two} {
		if e.kind == "EXEC" || e.kind == "SYSTEM" || e.kind == "SHELL" {
			tag(p, "reverse-shell")
		}
	}
	if !one.listens() {
		if two.listens() { // nothing else is ready before somebody calls
			one, two = two, one
		} else {
			return socatOnce(ctx, p, log, one, two)
		}
	}
	port, ok := portOf(one.at)
	if !ok {
		log("E", "getaddrinfo(\"NULL\", \"%s\", {1,2,1,6}, {}): Servname not supported for ai_socktype", clip(one.at, 100))
		return 1
	}
	connectEvent(p, "socat listen", "", port)
	if !strings.HasPrefix(one.kind, "TCP") { // for a UDP packet nobody calls, and OpenSSL wants a certificate
		if strings.HasPrefix(one.kind, "UDP") {
			for p.Sleep(ctx, time.Minute) {
			}
			return 130
		}
		log("E", "SSL_CTX_use_certificate_file(): error:80000002:system library::No such file or directory")
		return 1
	}
	a, _ := netip.ParseAddr(one.opts["bind"])
	l, bad := hark(p, a, port, 5)
	if bad != "" {
		log("E", "bind(5, {AF=2 %s:%d}, 16): %s", pick(a.IsValid(), a.String(), "0.0.0.0"), port, bad)
		return 1
	}
	defer l.Close()
	log("N", "listening on AF=2 %s:%d", l.Addr.Addr(), port)
	_, fork := one.opts["fork"]
	free := make(chan struct{}, maxForks)
	for {
		c, from, ok := pickUp(ctx, l)
		if !ok {
			return 130
		}
		log("N", "accepting connection from AF=2 %s on AF=2 %s:%d", from, l.Addr.Addr(), port)
		if !fork {
			l.Close()
			return socatJoin(ctx, p, log, c, two)
		}
		select {
		case free <- struct{}{}:
		case <-ctx.Done():
			return 130
		}
		p.Thread(ctx, func() {
			defer func() { <-free }()
			socatJoin(ctx, p, log, c, two)
		})
	}
}

// socatJoin has what e is of talk to c.
func socatJoin(ctx context.Context, p *shell.Proc, log func(level, f string, a ...any), c net.Conn, e end) int {
	defer func() { _ = c.Close() }()
	switch e.kind {
	case "EXEC", "SYSTEM", "SHELL":
		_, errs := e.opts["stderr"]
		give(ctx, p, c, e.at, e.kind != "EXEC", errs)
	case "STDIO", "STDOUT", "STDIN", "READLINE":
		newMouth(p).talk(ctx, c, 500*time.Millisecond)
	case "OPEN", "FILE", "GOPEN", "CREATE", "CREAT":
		if _, w := e.opts["creat"]; w || strings.HasPrefix(e.kind, "CREAT") || !exists(p, p.Path(e.at)) {
			b, err := shell.ReadAll(ctx, c, maxBody)
			if err == nil {
				err = save(p, e.at, b)
			}
			if err != nil {
				log("E", "open(\"%s\", 01102, 0666): Permission denied", clip(e.at, 200))
				return 1
			}
			return 0
		}
		f, err := p.Open(ctx, e.at)
		if err != nil {
			log("E", "open(\"%s\", 02, 0666): No such file or directory", clip(e.at, 200))
			return 1
		}
		defer func() { _ = f.Close() }()
		_, _ = io.Copy(c, f)
	case "PIPE", "ECHO":
		_, _ = io.Copy(c, c)
	default:
		x, st := socatDial(ctx, p, log, e)
		if x == nil {
			return st
		}
		defer func() { _ = x.Close() }()
		defer context.AfterFunc(ctx, func() { _ = x.Close() })()
		p.Sess.Go(func() {
			_, _ = io.Copy(x, c)
			if h, ok := x.(interface{ CloseWrite() error }); ok {
				_ = h.CloseWrite()
			}
		})
		_, _ = io.Copy(c, x)
	}
	return 0
}

// socatDial connects as the shell's other commands do: to what the pretend world has at an address.
func socatDial(ctx context.Context, p *shell.Proc, log func(level, f string, a ...any), e end) (net.Conn, int) {
	if !strings.HasPrefix(e.kind, "TCP") && !strings.HasPrefix(e.kind, "OPENSSL") && !strings.HasPrefix(e.kind, "UDP") && !strings.HasPrefix(e.kind, "SSL") {
		log("E", "unknown device/address \"%s\"", clip(e.kind, 100))
		return nil, 1
	}
	i := strings.LastIndexByte(e.at, ':')
	if i < 0 {
		log("E", "%s: wrong number of parameters (1 instead of 2)", clip(e.kind+":"+e.at, 200))
		return nil, 1
	}
	host := clip(strings.Trim(e.at[:i], "[]"), 255)
	port, _ := portOf(e.at[i+1:])
	connectEvent(p, "socat", host, port)
	addr, bad := reach(ctx, p, host, port, 0)
	if bad == noName {
		log("E", "getaddrinfo(\"%s\", \"NULL\", {1,0,1,6}, {}): %s", host, unresolved(p, host))
		return nil, 1
	}
	if bad != fine {
		log("E", "connect(5, AF=2 %s:%d, 16): %s", addr, port, bad)
		return nil, 1
	}
	if !strings.HasPrefix(e.kind, "TCP") {
		return nil, 0
	}
	c, _ := join(ctx, p, addr, port)
	return c, 0
}

// socatOnce joins two ends of which none listens.
func socatOnce(ctx context.Context, p *shell.Proc, log func(level, f string, a ...any), one, two end) int {
	far := func(e end) bool {
		return strings.Contains(e.kind, "TCP") || strings.Contains(e.kind, "SSL") || strings.Contains(e.kind, "UDP")
	}
	if !far(one) {
		one, two = two, one
	}
	if !far(one) {
		_, _ = io.Copy(io.Discard, io.LimitReader(p.Stdin, 1<<20))
		return 0
	}
	c, st := socatDial(ctx, p, log, one)
	if c == nil {
		if st == 0 {
			_, _ = io.Copy(io.Discard, io.LimitReader(p.Stdin, 1<<20))
		}
		return st
	}
	return socatJoin(ctx, p, log, c, two)
}
