package sys

import (
	"bufio"
	"cmp"
	"context"
	"errors"
	"fmt"
	"html"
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
	"github.com/the-it-dept/honeypot/internal/identity"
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
		if proto == "udp" || at == nobody {
			return nil, nil
		}
		if at == outside {
			switch fate(p, a, n) {
			case names.Silent:
				return nil, nil
			case names.Refused:
				connectEvent(p, "socket", host, n)
				p.Sleep(ctx, names.Trip(p.Deps.Machine.Seed, a.String()))
				return nil, syscall.ECONNREFUSED
			}
			if !p.Sleep(ctx, names.Trip(p.Deps.Machine.Seed, a.String())) {
				return nil, ctx.Err()
			}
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

// silence is how long it goes on when nothing comes back at all, as from an address and port that fate says are silent, with what the timers of so long a time are late by.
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

// reach pretends to connect: at once to the machine's own ports and to those that its neighbours have open, and to the
// outside world as fate has it. Everything else fails, always in the same way and after the same time.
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
		if m := box.Unmade(p.Deps, sourceOf(p), a); m != nil {
			_, ok := socketIn(world.Listens(m), a, port, false)
			return a, pick(ok, fine, refused)
		}
		q := onPeer(ctx, p, a)
		if q == nil {
			return a, refused
		}
		_, ok := socketAt(q, a, port, false)
		return a, pick(ok, fine, refused)
	case outside:
		if f := fate(p, a, port); f != names.Silent {
			pause(ctx, p, time.Duration(rtt(p, a, 0)*float64(time.Millisecond)))
			return a, pick(f == names.Open, fine, refused)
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
	_ = c.SetDeadline(time.Now().Add(graceTime))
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
	if m := box.Unmade(p.Deps, sourceOf(p), a); m != nil {
		return joinUnmade(ctx, p, m, a, port)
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

// joinUnmade is joinPeer for a machine that nobody has got to.
func joinUnmade(ctx context.Context, p *shell.Proc, m *identity.Machine, a netip.Addr, port int) (net.Conn, netErr) {
	s, ok := socketIn(world.Listens(m), a, port, false)
	if !ok {
		return nil, refused
	}
	n := uint16(port) //nolint:gosec // a port
	at := svc.Place{From: box.Outside(p.Deps).Machine.PrivateIP, Machine: m.Hostname, Long: port == 22}
	name, greeting := theirName(m, n), ""
	switch name {
	case "ssh":
		greeting = "SSH-2.0-" + world.OpenSSH(m) + "\r\n"
	case "rsync":
		greeting = world.RsyncGreeting
	}
	c, err := svc.JoinLocal(svc.At(ctx, at), p.Sess, n, cmp.Or(name, s.Proc), late{greeting, func(ctx context.Context) svc.Service {
		q := onPeer(ctx, p, a)
		if q == nil {
			return nil
		}
		return theirs(ctx, q, s, n)
	}})
	return c, pick(err == nil, fine, refused)
}

// squid is the proxy on the bastion. It lets everybody out to where the bastion itself gets, and turns away who asks for a
// name that it finds no address for.
type squid struct{ p *shell.Proc }

// log has a request in the source's copy of the proxy's log, after those of the other machines until then.
func (s squid) log(c *svc.Conn, began time.Time, result string, size int, q *http.Request, to netip.Addr) {
	const file = "/var/log/squid/access.log"
	o, now := s.p.FS.Overlay(), s.p.Now().UTC()
	defer box.Lock(o)()
	f := o.As(13, 13) // proxy
	i, err := f.Lstat(file)
	if err != nil || !i.Mode.IsRegular() || len(i.Data) > 1<<20 {
		return
	}
	var last time.Time
	if i.Node != o.Original(file) {
		box.Load(o, "squid", &last)
	}
	var b strings.Builder
	for l := range strings.Lines(string(world.Fetched(box.Outside(s.p.Deps).Machine, now.Truncate(24*time.Hour), now))) {
		if at, _, _ := strings.Cut(l, "."); at > strconv.FormatInt(last.Unix(), 10) {
			b.WriteString(l)
		}
	}
	took := time.Since(began).Milliseconds()
	if to.IsValid() {
		took += 9 + now.UnixNano()/1000%40 // the way out and back
	}
	from := c.Sess.From()
	if from == c.Sess.Src.Addr() { // it was asked on the machine itself
		from = netip.AddrFrom4([4]byte{127, 0, 0, 1})
	}
	method, what, peer := "NONE", "error:invalid-request", "HIER_NONE/-"
	if q != nil {
		method, what = q.Method, pick(q.Method == http.MethodConnect, q.Host, q.URL.String())
	}
	if to.IsValid() {
		peer = "HIER_DIRECT/" + to.String()
	}
	fmt.Fprintf(&b, "%d.%03d %6d %s %s %d %s %s - %s %s\n", now.Unix(), now.UnixMilli()%1000, took, from, result, size,
		clip(method, 20), clip(strings.Map(func(r rune) rune { return pick(r <= ' ', -1, r) }, what), 500), peer, pick(strings.HasPrefix(result, "TCP_TUNNEL"), "-", "text/html"))
	if last.IsZero() {
		_ = f.WriteFile(file, []byte(b.String()), 0o640)
	} else {
		_ = f.AppendFile(file, []byte(b.String()), 0o640)
	}
	box.Store(o, "squid", now)
}

func (s squid) Serve(ctx context.Context, c *svc.Conn) {
	_ = c.SetDeadline(time.Now().Add(time.Minute))
	head := &headed{c, 1 << 20}
	in, began := bufio.NewReader(head), time.Now()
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
		at, f := a.First(), names.Silent
		if err == nil && locate(s.p, at) == outside {
			names.Meant(c.Sess.Src.Addr(), q.URL.Hostname(), a)
			if f = fate(s.p, at, port); f == names.Refused {
				code, reason = 503, "ERR_CONNECT_FAIL 111"
			} else if f == names.Silent {
				code, reason = 503, "ERR_CONNECT_FAIL 110"
				_ = c.SetDeadline(time.Now().Add(names.SynAfter))
				s.p.Sleep(ctx, min(names.SynAfter, time.Minute)) // its connect_timeout
			}
			s.p.Sleep(ctx, names.Trip(s.p.Deps.Machine.Seed, at.String()))
		}
		if f == names.Open {
			to := &site{p: s.p, at: at, port: port}
			var g page
			if q.Method != http.MethodConnect {
				if x, ok := names.Pool(s.p.Deps, c.Sess.Src.Addr(), at, port); ok && port != 80 {
					to.pool = &x
				}
				if port != 22 && port != 53 && port != 853 {
					body, size, done := lent(ctx, q)
					g = to.reply(ctx, q, body, size)
					done()
				}
			}
			switch {
			case q.Method == http.MethodConnect:
				defer func() { s.log(c, began, "TCP_TUNNEL/200", int(c.Sent()), q, at) }()
				_, _ = io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n")
				head.left = 1 << 30 // it is no request any more
				to.talk(ctx, &ahead{c, in})
				return
			case g.status == "": // it hung up
				code, reason = 502, "ERR_ZERO_SIZE_OBJECT 0"
			default:
				g.head = append(g.head, "Via: 1.1 "+box.Outside(s.p.Deps).Machine.Hostname+" (squid/"+world.Squid.Version+")")
				_, _ = io.WriteString(c, g.wire(q.Method))
				code, _, _ := strings.Cut(g.status, " ")
				s.log(c, began, "TCP_MISS/"+code, int(c.Sent()), q, at)
				return
			}
		}
		_, _ = io.CopyN(io.Discard, q.Body, 1<<20)
	}
	name := box.Outside(s.p.Deps).Machine.Hostname
	id, _, _ := strings.Cut(reason, " ")
	what, why := "Access Denied.", "Access control configuration prevents your request from being allowed at this time. Please contact your service provider if you feel this is incorrect."
	if code == 503 {
		no := pick(strings.HasSuffix(reason, "111"), "(111) Connection refused", "(110) Connection timed out")
		what, why = "Connection to "+html.EscapeString(clip(q.URL.Hostname(), 256))+" failed.", "The system returned: <i>"+no+"</i></p>\n\n<p>The remote host or network may be down. Please try the request again."
	}
	if code == 502 {
		what, why = "Zero Sized Reply", "Squid did not receive any data for this request."
	}
	if code == 400 {
		what, why = pick(q == nil, "Invalid Request", "Invalid URL"), pick(q == nil, "Some aspect of the HTTP Request is invalid.", "Some aspect of the requested URL is incorrect.")
	}
	body := fmt.Sprintf("<!DOCTYPE html PUBLIC \"-//W3C//DTD HTML 4.01//EN\" \"http://www.w3.org/TR/html4/strict.dtd\">\n<html><head>\n<meta http-equiv=\"Content-Type\" content=\"text/html; charset=utf-8\">\n<title>ERROR: The requested URL could not be retrieved</title>\n</head><body id=%s>\n<div id=\"titles\">\n<h1>ERROR</h1>\n<h2>The requested URL could not be retrieved</h2>\n</div>\n<hr>\n\n<div id=\"content\">\n<blockquote id=\"error\">\n<p><b>%s</b></p>\n</blockquote>\n\n<p>%s</p>\n\n<p>Your cache administrator is <a href=\"mailto:webmaster\">webmaster</a>.</p>\n</div>\n\n<hr>\n<div id=\"footer\">\n<p>Generated %s by %s (squid/%s)</p>\n</div>\n</body></html>\n",
		id, what, why, s.p.Now().UTC().Format(http.TimeFormat), name, world.Squid.Version)
	_, _ = fmt.Fprintf(c, "HTTP/1.1 %d %s\r\nServer: squid/"+world.Squid.Version+"\r\nMime-Version: 1.0\r\nDate: %s\r\nContent-Type: text/html;charset=utf-8\r\nContent-Length: %d\r\nX-Squid-Error: %s\r\nVary: Accept-Language\r\nContent-Language: en\r\nCache-Status: %s;detail=mismatch\r\nVia: 1.1 %[6]s (squid/"+world.Squid.Version+")\r\nConnection: close\r\n\r\n%s",
		code, http.StatusText(code), s.p.Now().UTC().Format(http.TimeFormat), len(body), reason, name, body)
	s.log(c, began, map[int]string{403: "TCP_DENIED", 502: "TCP_MISS", 503: "TCP_MISS", 400: "NONE_NONE"}[code]+"/"+strconv.Itoa(code), int(c.Sent()), q, netip.Addr{})
}

// proxyGiven is the proxy that a client was given for u, or that of the environment.
func proxyGiven(p *shell.Proc, given string, u *url.URL) string {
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
	if len(given) > 2048 || slices.ContainsFunc(skip, func(s string) bool {
		return s == "*" || strings.EqualFold(u.Hostname(), strings.TrimPrefix(s, ".")) || strings.HasSuffix(strings.ToLower(u.Hostname()), "."+strings.ToLower(strings.TrimPrefix(s, ".")))
	}) {
		return ""
	}
	return given
}

// proxyFor is that proxy if it is one for HTTP. Those for anything are socksOf's.
func proxyFor(p *shell.Proc, given string, u *url.URL) *url.URL {
	if given = proxyGiven(p, given, u); given == "" {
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
		if r.agent == "" { // nc
			_, _ = fmt.Fprintf(c, "CONNECT %s HTTP/1.0\r\n\r\n", to)
			return
		}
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
