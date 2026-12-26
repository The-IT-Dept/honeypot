package sys

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/names"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

// This file is the one place that says what a program finds at an address and port, whichever program it is: reach and
// join, and the machines beside this one, which have little more to them than the ports the others need.

func init() {
	shell.Dial = func(ctx context.Context, s *shell.Sys, proto, host, port string) (io.ReadWriteCloser, error) {
		p := &shell.Proc{Sys: s, Getenv: func(string) string { return "" }}
		if proto == "unix" {
			return joinUnix(ctx, p, host)
		}
		host = strings.Trim(host, "[]")
		a, ok := lookup(p, host)
		if !ok {
			pause(ctx, p, patience(p, host, 0))
			return nil, shell.ErrNoHost
		}
		n, _ := strconv.Atoi(port)
		at := locate(p, a)
		if proto == "udp" || at == nobody || at == outside && !names.Reaches(p.Deps, a, n) {
			return nil, nil
		}
		if at != here {
			connectEvent(p, "socket", host, n)
		}
		c, e := join(ctx, p, a, n)
		if e != fine { // not a nil net.Conn in an interface
			return nil, syscall.ECONNREFUSED
		}
		return post(ctx, p, c), nil // a server may speak first, and the kernel takes what is written all the same
	}
	shell.Lost = func(s *shell.Sys, host string) (time.Duration, error) {
		p := &shell.Proc{Sys: s, Getenv: func(string) string { return "" }}
		if a, ok := lookup(p, strings.Trim(host, "[]")); ok && locate(p, a) == outside {
			return silence(p), syscall.ETIMEDOUT
		}
		return goneAfter, syscall.EHOSTUNREACH
	}
}

// goneAfter is how long the kernel looks for a host of a network it is on that is not there.
const goneAfter = 3050 * time.Millisecond

// silence is how long it goes on when nothing comes back at all, as from every address that names.Reaches says no to,
// with what the timers of so long a time are late by.
func silence(p *shell.Proc) time.Duration {
	return names.SynAfter + names.SynAfter*time.Duration(p.Now().UnixNano()/1009%40)/1000
}

// patience is how long it takes to learn that a name has no address: no time when there is none, and all that the C library
// has when the resolver gets no answer. limit is the client's own, or 0.
func patience(p *shell.Proc, host string, limit time.Duration) time.Duration {
	d := 60 * time.Millisecond
	if _, err := resolve(p, host); errors.Is(err, names.ErrUnreachable) && p.Deps.Fetch == nil {
		if d = names.LookAfter; limit > 0 {
			d = min(d, limit)
		}
	}
	return d
}

// reach pretends to connect: at once to the machine's own ports, to those that its neighbours have open and to the few
// servers in the outside world that names.Reaches lets anybody through to. Everything else fails, always in the same way
// and after the same time.
func reach(ctx context.Context, p *shell.Proc, host string, port int, limit time.Duration) (netip.Addr, netErr) {
	a, ok := lookup(p, host)
	if !ok {
		pause(ctx, p, patience(p, host, limit))
		return a, noName
	}
	switch locate(p, a) {
	case here:
		_, ok := socketAt(p, a, port, false)
		return a, pick(ok, fine, refused)
	case neighbour:
		if _, _, ok := inCluster(p, a); ok {
			return a, pick(clusterOpen(p, a, port), fine, refused)
		}
		if l, ok := gearPorts(box.Outside(p.Deps).Machine, a); ok {
			return a, pick(slices.Contains(l, port), fine, refused)
		}
		q := onPeer(ctx, p, a)
		if q == nil {
			return a, refused
		}
		_, ok := socketAt(q, a, port, false)
		return a, pick(ok, fine, refused)
	case outside:
		if names.Reaches(p.Deps, a, port) {
			pause(ctx, p, time.Duration(rtt(p, a, 0)*float64(time.Millisecond)))
			return a, fine
		}
		d := silence(p)
		if limit > 0 {
			d = min(d, limit)
		}
		pause(ctx, p, d)
		return a, timedOut
	}
	if limit > 0 && limit < goneAfter {
		pause(ctx, p, limit)
		return a, timedOut
	}
	pause(ctx, p, goneAfter)
	return a, unreachable
}

// peerAt is box.Peer. To make the machine is no work of the visitor's program, which has little time in the background.
func peerAt(ctx context.Context, p *shell.Proc, a netip.Addr) *svc.Deps {
	if !box.Made(p.Deps, a) {
		defer budget.Away(ctx)()
	}
	return box.Peer(p.Deps, a)
}

// onPeer is a program on the machine of the site at an address, or nil if there is none: whoever connects to it finds
// what listens there, which the visitor may have changed.
func onPeer(ctx context.Context, p *shell.Proc, a netip.Addr) *shell.Proc {
	if a == names.Public(p.Deps.Machine) {
		a = p.Deps.Machine.Front().PrivateIP
	}
	d := peerAt(ctx, p, a)
	if d == nil {
		return nil
	}
	return &shell.Proc{Sys: shell.New(shell.Options{Deps: *d, Sess: p.Sess, User: "root"}).Sys(), Getenv: func(string) string { return "" }}
}

// placeAt is where p's connections to d's machine happen.
func placeAt(p *shell.Proc, d *svc.Deps) svc.Place {
	at := svc.Place{From: box.Outside(p.Deps).Machine.PrivateIP}
	if box.Elsewhere(*d) {
		at.Machine = d.Machine.Hostname
	}
	return at
}

// greeter is as much of an SSH server as somebody with nc sees. The ssh command does not talk to it, but goes
// to ontoDevice.
type greeter string

func (g greeter) Serve(_ context.Context, c *svc.Conn) {
	_ = c.SetDeadline(time.Now().Add(2 * time.Minute)) // LoginGraceTime
	if _, err := io.WriteString(c, "SSH-2.0-"+string(g)+"\r\n"); err != nil {
		return
	}
	l, _ := bufio.NewReader(io.LimitReader(c, 8192)).ReadString('\n')
	if l != "" {
		c.Sess.Log(event.Event{Kind: event.Payload, Data: map[string]any{"raw": l}})
	}
	if !strings.HasPrefix(l, "SSH-2.0-") && l != "" {
		_, _ = io.WriteString(c, "Invalid SSH identification string.\r\n")
	}
}

// joinPeer is join for one of the machine's neighbours: the same, on that machine.
func joinPeer(ctx context.Context, p *shell.Proc, a netip.Addr, port int) (net.Conn, netErr) {
	if p.Sess == nil {
		return nil, refused
	}
	if _, _, ok := inCluster(p, a); ok {
		return joinCluster(ctx, p, a, port)
	}
	if name, x := gearAt(box.Outside(p.Deps), a, port); x != nil {
		on := svc.Place{From: box.Outside(p.Deps).Machine.PrivateIP}
		for _, h := range names.Devices(p.Deps.Machine) {
			if h.IP == a {
				on.Machine = h.Name
			}
		}
		c, err := svc.JoinLocal(svc.At(ctx, on), p.Sess, uint16(port), name, x) //nolint:gosec // a port
		return c, pick(err == nil, fine, refused)
	}
	q := onPeer(ctx, p, a)
	if q == nil {
		return nil, refused
	}
	if a == names.Public(p.Deps.Machine) {
		a = q.Deps.Machine.PrivateIP
	}
	at := placeAt(p, &q.Deps)
	at.Long = port == 22
	return join(svc.At(ctx, at), q, a, port)
}

// squid is the proxy on the bastion. It lets everybody out to what the package managers use, which is what names.Reaches
// says, and turns the rest away.
type squid struct{ p *shell.Proc }

func (s squid) Serve(ctx context.Context, c *svc.Conn) {
	_ = c.SetDeadline(time.Now().Add(time.Minute))
	in := bufio.NewReader(io.LimitReader(c, 1<<20))
	q, err := http.ReadRequest(in)
	code, reason := 403, "ERR_ACCESS_DENIED 0"
	if err != nil {
		if errors.Is(err, io.EOF) {
			return
		}
		code, reason = 400, "ERR_INVALID_REQ 0"
	} else if q.URL.Host == "" { // as a browser asks that takes it for a web server
		code, reason = 400, "ERR_INVALID_URL 0"
	} else {
		port := pick(q.Method == http.MethodConnect, 443, 80)
		if v, err := strconv.Atoi(q.URL.Port()); err == nil {
			port = v
		}
		a, err := names.Lookup(s.p.Deps, nil, "squid", q.URL.Hostname())
		if at := a.First(); err == nil && locate(s.p, at) == outside && names.Reaches(s.p.Deps, at, port) {
			to := &site{p: s.p, at: at, port: port}
			if q.Method != http.MethodConnect {
				body, size, done := lent(ctx, q)
				g := to.reply(ctx, q, body, size)
				done()
				g.head = append(g.head, "Via: 1.1 "+box.Outside(s.p.Deps).Machine.Hostname+" (squid/"+world.Squid.Version+")")
				_, _ = io.WriteString(c, g.wire(q.Method))
				return
			}
			_, _ = io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n")
			to.talk(ctx, &ahead{c, in})
			return
		}
		_, _ = io.CopyN(io.Discard, q.Body, 1<<20)
	}
	name := box.Outside(s.p.Deps).Machine.Hostname
	id, _, _ := strings.Cut(reason, " ")
	what, why := "Access Denied.", "Access control configuration prevents your request from being allowed at this time. Please contact your service provider if you feel this is incorrect."
	if code == 400 {
		what, why = pick(q == nil, "Invalid Request", "Invalid URL"), pick(q == nil, "Some aspect of the HTTP Request is invalid.", "Some aspect of the requested URL is incorrect.")
	}
	body := fmt.Sprintf("<!DOCTYPE html PUBLIC \"-//W3C//DTD HTML 4.01//EN\" \"http://www.w3.org/TR/html4/strict.dtd\">\n<html><head>\n<meta http-equiv=\"Content-Type\" content=\"text/html; charset=utf-8\">\n<title>ERROR: The requested URL could not be retrieved</title>\n</head><body id=%s>\n<div id=\"titles\">\n<h1>ERROR</h1>\n<h2>The requested URL could not be retrieved</h2>\n</div>\n<hr>\n\n<div id=\"content\">\n<blockquote id=\"error\">\n<p><b>%s</b></p>\n</blockquote>\n\n<p>%s</p>\n\n<p>Your cache administrator is <a href=\"mailto:webmaster\">webmaster</a>.</p>\n</div>\n\n<hr>\n<div id=\"footer\">\n<p>Generated %s by %s (squid/%s)</p>\n</div>\n</body></html>\n",
		id, what, why, s.p.Now().UTC().Format(http.TimeFormat), name, world.Squid.Version)
	_, _ = fmt.Fprintf(c, "HTTP/1.1 %d %s\r\nServer: squid/"+world.Squid.Version+"\r\nMime-Version: 1.0\r\nDate: %s\r\nContent-Type: text/html;charset=utf-8\r\nContent-Length: %d\r\nX-Squid-Error: %s\r\nVary: Accept-Language\r\nContent-Language: en\r\nCache-Status: %s;detail=mismatch\r\nVia: 1.1 %[6]s (squid/"+world.Squid.Version+")\r\nConnection: close\r\n\r\n%s",
		code, http.StatusText(code), s.p.Now().UTC().Format(http.TimeFormat), len(body), reason, name, body)
}

// proxyFor is the proxy that a client goes through for u: the one it was given, or that of the environment. Only those
// for HTTP are used; with others the client goes straight there.
func proxyFor(p *shell.Proc, given string, u *url.URL) *url.URL {
	vars := []string{"http_proxy"}
	if u.Scheme == "https" {
		vars = []string{"https_proxy", "HTTPS_PROXY"}
	}
	for _, n := range append(vars, "all_proxy", "ALL_PROXY") {
		if given == "" {
			given = p.Getenv(n)
		}
	}
	skip := strings.FieldsFunc(p.Getenv("no_proxy")+","+p.Getenv("NO_PROXY"), func(r rune) bool { return r == ',' || r == ' ' })
	if given == "" || len(given) > 2048 || slices.ContainsFunc(skip, func(s string) bool {
		return s == "*" || strings.EqualFold(u.Hostname(), strings.TrimPrefix(s, ".")) || strings.HasSuffix(strings.ToLower(u.Hostname()), "."+strings.ToLower(strings.TrimPrefix(s, ".")))
	}) {
		return nil
	}
	x, port, err := parseURL(given)
	if err != nil || x.Scheme != "http" {
		return nil
	}
	if x.Port() == "" {
		port = 1080 // curl's idea
	}
	x.Host = net.JoinHostPort(x.Hostname(), strconv.Itoa(port))
	return x
}

// tunnel asks the proxy at the other end of c for a way to a host, and says what it answered.
func tunnel(ctx context.Context, p *shell.Proc, c net.Conn, r request) (code int) {
	defer context.AfterFunc(ctx, func() { _ = c.Close() })()
	to := net.JoinHostPort(r.host, strconv.Itoa(r.port))
	p.Sess.Go(func() {
		_, _ = fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %[1]s\r\nUser-Agent: %s\r\nProxy-Connection: Keep-Alive\r\n\r\n", to, strings.Join(strings.Fields(r.agent), " "))
	})
	var head strings.Builder
	for b := make([]byte, 1); !strings.HasSuffix(head.String(), "\r\n\r\n") && head.Len() < 8192; {
		if _, err := c.Read(b); err != nil { // one byte at a time: what follows the head is the tunnel's
			break
		}
		head.Write(b)
	}
	f := strings.Fields(head.String())
	if len(f) > 1 {
		code, _ = strconv.Atoi(f[1])
	}
	return code
}
