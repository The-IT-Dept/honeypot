package sys

import (
	"bufio"
	"cmp"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/accounts"
	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/loot"
	"github.com/the-it-dept/honeypot/internal/names"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

// This file is where the programs here meet internal/loot: the places that visitors send what they found to, and the
// services at which they try a key. Whatever the program is, it gets there over a connection of this process.

// outing is p's visit to one of them. size is how long what he sends is, of which not all may be there.
func outing(p *shell.Proc, tool string, size int64) *loot.Visit {
	ip := p.Deps.Machine.PublicIP
	if !ip.IsValid() {
		ip = p.Deps.Machine.PrivateIP
	}
	return &loot.Visit{Visitor: visits(p, tool), Sleep: p.Sleep, IP: ip.String(), Size: size}
}

func init() { names.Asked = looked }

// lately are the names that were asked for last with something said in them: a program asks for the same one several times.
var lately struct {
	sync.Mutex
	l [64]string
	n int
}

// looked records a name that somebody has the resolver ask for because its owner sees the question.
func looked(d svc.Deps, sess *svc.Session, tool, name string) {
	if len(name) > 255 || ownName(d, name) {
		return
	}
	k := sess.ID + " " + name
	lately.Lock()
	again := slices.Contains(lately.l[:], k)
	lately.Unlock()
	if again {
		return
	}
	v := &loot.Visit{Visitor: &accounts.Visitor{M: box.Outside(d).Machine, Now: time.Now(), Tool: tool, Src: sess.Src.Addr().String(), Log: sess.Log}}
	if q := d.Quarantine; q != nil {
		v.Keep = func(b []byte) string { sum, _ := q.PutFor(sess.Src.Addr(), b); return sum }
	}
	if !v.Looked(name) {
		return
	}
	lately.Lock()
	lately.l[lately.n%len(lately.l)] = k
	lately.n++
	lately.Unlock()
}

// ownName reports whether a name is one that nobody outside is asked for, or that says itself whose it is: of the machine's
// own network, of this honeypot, of an address, or of a cloud.
func ownName(d svc.Deps, name string) bool {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if _, err := netip.ParseAddr(strings.Trim(name, "[]")); err == nil || !strings.Contains(name, ".") || accounts.Hosts(name) {
		return true
	}
	m := box.Outside(d).Machine
	for _, z := range append([]string{m.Domain, m.WinDNSDomain, "local", "internal", "localdomain", "arpa"}, d.Zones...) {
		if z = strings.ToLower(strings.Trim(z, ".")); z != "" && (name == z || strings.HasSuffix(name, "."+z)) {
			return true
		}
	}
	return false
}

// called is the host of an address in small letters, or, where that is a number, the first of the places that has it.
func called(u *url.URL) string {
	host := strings.ToLower(u.Hostname())
	if a, err := netip.ParseAddr(host); err == nil {
		if n := cmp.Or(names.At(a, 443), names.At(a, 80)); loot.Known(n) {
			return n
		}
	}
	return host
}

// bound is destined for a request that may go to one of those places: that is answered here as well.
func bound(p *shell.Proc, method string, u *url.URL, head http.Header, body []byte) (here, fetch bool) {
	if host := called(u); loot.Takes(host, method, u.Path, head) || loot.Known(host) && outing(p, "", 0).Has(host, u.Path) {
		return true, false
	}
	here, fetch = destined(p, u, head, body)
	return here, fetch && asksOnly(method, u, body) && loot.Carried(box.Outside(p.Deps).Machine, u, nil) == ""
}

// asksOnly reports whether a request wants what an address leads to. Where a GET has a body, or another method a query,
// it is something else that is wanted, and what is fetched is always got with a plain GET.
func asksOnly(method string, u *url.URL, body []byte) bool {
	if method == http.MethodGet || method == http.MethodHead {
		return len(body) == 0
	}
	return u.RawQuery == ""
}

// NeverAsked reports whether nothing may be asked for at an address, whatever a visitor asks with and whatever sent him
// there: one that answers here, or that would say where this honeypot really is.
func NeverAsked(u *url.URL) bool {
	host := strings.ToLower(u.Hostname())
	return loot.Takes(called(u), http.MethodGet, u.Path, nil) || slices.Contains(tellers, host) || slices.Contains(flares, host) || isTeller(host) || loot.Watched(host)
}

// gives reports whether a request brings something, rather than asks for it.
func gives(method string, n int64) bool {
	return n > 0 && method != http.MethodHead
}

// keyed reports whether a request shows a key. To one of those nobody here says that it is taken when it is not.
func keyed(head http.Header) bool {
	for _, k := range []string{"Authorization", "X-Api-Key", "Api-Key", "X-Goog-Api-Key", "Private-Token", "X-Auth-Token"} {
		if head.Get(k) != "" {
			return true
		}
	}
	return false
}

// handed records what a request was to bring to a server that is no one's here. there says that the server was: then it
// takes the thing, as far as anybody sees, whatever it said to somebody who only asked.
func handed(p *shell.Proc, tool, method string, u *url.URL, head http.Header, body []byte, size int64, there bool, a reply) reply {
	if accounts.Hosts(u.Hostname()) || loot.Known(u.Hostname()) && (!there || gives(method, size)) { // which record it themselves
		return a
	}
	q := &http.Request{Method: method, URL: u, Host: u.Host, Header: head}
	v := outing(p, tool, size)
	if !gives(method, size) {
		v.Got(q, true, pick(there, "", "nobody answered"))
		return a
	}
	if !there {
		v.Lost(u.Hostname(), u.String(), q, body, "nobody answered")
		return a
	}
	if !keyed(head) || a.code < 400 {
		a = thanks(method, a)
	}
	v.Lost(u.Hostname(), u.String(), q, body, "")
	return a
}

// unnamed is handed for a request that got no further than the question for the name.
func unnamed(p *shell.Proc, tool, method string, u *url.URL, head http.Header, body []byte, size int64) {
	if loot.Known(u.Hostname()) || accounts.Hosts(u.Hostname()) || ownName(p.Deps, u.Hostname()) {
		return
	}
	q, v := &http.Request{Method: method, URL: u, Host: u.Host, Header: head}, outing(p, tool, size)
	if gives(method, size) {
		v.Lost(u.Hostname(), u.String(), q, body, "the name was not found")
		return
	}
	v.Got(q, false, "the name was not found")
}

// unsent records the files that a command was to bring to a machine of theirs that nobody reached: what it would have
// taken away is as good to know as if it had. Of a directory it is what lies in it.
func unsent(p *shell.Proc, tool, host string, files ...string) {
	if a, ok := lookup(p, host); ok && (locate(p, a) == here || locate(p, a) == neighbour || world.Neighbour(p.Deps.Machine, a) != nil) {
		return
	}
	var names []string
	var data [][]byte
	var size int64
	left := maxPost
	var add func(name string, deep int)
	add = func(name string, deep int) {
		i, err := p.FS.Stat(name)
		if err != nil || len(names) == 16 {
			return
		}
		if i.Mode.IsDir() && deep > 0 {
			l, _ := p.FS.ReadDir(name)
			for _, x := range l[:min(len(l), 64)] {
				if !x.Mode.IsDir() || deep > 1 {
					add(path.Join(name, x.Name), deep-1)
				}
			}
			return
		}
		f, err := p.FS.Open(name)
		if err != nil || !i.Mode.IsRegular() {
			return
		}
		b, _ := io.ReadAll(io.NewSectionReader(f, 0, min(f.Size(), int64(left))))
		left -= len(b)
		names, data, size = append(names, name), append(data, b), size+f.Size()
	}
	for _, name := range files[:min(len(files), 16)] {
		add(p.Path(strings.TrimRight(name, "/")), 3)
	}
	if len(names) > 0 {
		outing(p, tool, size).Kept(host, tool, names, data)
	}
}

// loot answers q where one of the places does, and where somebody brings something to a server that is known only because
// something came from there. port is the site's.
func (s *site) loot(ctx context.Context, host string, q *http.Request, body []byte, size int64) (page, bool) {
	secure := s.port == 443 || s.name != ""
	v := outing(s.p, clip(agentOf(q), 100), max(size, s.whole))
	if a, ok := v.HTTP(ctx, host, secure, q, body); ok {
		return pageOf(a), true
	}
	raw := url.URL{Scheme: pick(secure, "https", "http"), Host: q.Host, Path: q.URL.Path, RawQuery: q.URL.RawQuery}
	if names.Site(host) == "" && !gives(q.Method, size) {
		v.Got(&http.Request{Method: q.Method, URL: &raw, Host: q.Host, Header: q.Header}, true, "")
	}
	if names.Site(host) == "" && gives(q.Method, size) && !keyed(q.Header) {
		return pageOf(v.Bare(host, clip(raw.String(), 4096), q, body)), true
	}
	return page{}, false
}

// plain serves the ports at which nobody speaks HTTP: mail, and those that take whatever comes. ok is false where it is
// another.
func (s *site) plain(ctx context.Context, c net.Conn) bool {
	name := names.At(s.at, s.port)
	v := outing(s.p, pick(s.p.Name == "", "", self(s.p)), 0)
	idle := func(d time.Duration) {
		if x, ok := c.(interface{ SetIdle(time.Duration) }); ok {
			x.SetIdle(d)
			return
		}
		_ = c.SetDeadline(time.Now().Add(d))
	}
	switch {
	case s.port == 25 || s.port == 465 || s.port == 587 || s.port == 2525:
		if name == "" {
			return false
		}
		secure := func(c net.Conn) (net.Conn, error) {
			t := tls.Server(c, &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
				return certificateOf(cmp.Or(strings.ToLower(h.ServerName), name), s.p.Now())
			}})
			return t, t.HandshakeContext(ctx)
		}
		over := s.port == 465
		if over {
			t, err := secure(c)
			if err != nil {
				return true
			}
			defer func() { _ = t.(*tls.Conn).CloseWrite() }()
			c = t
		}
		v.Mail(ctx, c, name, over, secure)
	case name == "termbin.com" && s.port == 9999:
		v.Plain(ctx, c, idle, name, s.port)
	case strings.HasSuffix(name, "tcp.ngrok.io"):
		in := bufio.NewReader(c)
		_ = c.SetReadDeadline(time.Now().Add(time.Minute))
		b, _ := in.Peek(5)
		if f := string(b); f == "POST " || f == "PUT /" || strings.HasPrefix(f, "GET ") || strings.HasPrefix(f, "\x16\x03") {
			s.web(ctx, &ahead{c, in})
			return true
		}
		v.Plain(ctx, &ahead{c, in}, idle, name, s.port)
	default:
		return false
	}
	return true
}

// reply is what the site says to q, whoever of those here it is for. The body is as much of it as was kept.
func (s *site) reply(ctx context.Context, q *http.Request, body []byte, size int64) page {
	host := s.host(q.Host)
	if x, ok := s.plainly(host, q); ok {
		return x
	}
	if x, ok := s.look(host, q); ok {
		return x
	}
	if _, err := netip.ParseAddr(host); err == nil || host == "" { // who does not say which gets the first that is there
		host = cmp.Or(names.At(s.at, s.port), host)
	}
	if x, ok := s.download(ctx, host, q, size); ok {
		return x
	}
	ours := accounts.Hosts(host) // elsewhere what is stolen of ours goes the way of the rest
	if !ours {
		if g, ok := s.loot(ctx, host, q, body, size); ok {
			return g
		}
	}
	if g, ok := s.account(host, q, body); ok {
		return g
	}
	if ours {
		if g, ok := s.loot(ctx, host, q, body, size); ok {
			return g
		}
	}
	return s.answer(ctx, q)
}

// download is what somebody gets who writes his request by hand, with nc or bash, for a page that others left at one of
// the places or have on a server of theirs. The clients have asked before they come here, and recorded it.
func (s *site) download(ctx context.Context, host string, q *http.Request, size int64) (page, bool) {
	at := q.URL.Path
	if s.asked || names.Site(host) != "" && !loot.Known(host) || size > 0 || q.Method != http.MethodGet && q.Method != http.MethodHead || accounts.Hosts(host) || outing(s.p, "", 0).Has(host, at) {
		return page{}, false
	}
	u := &url.URL{Scheme: pick(s.port == 443 || s.name != "", "https", "http"), Host: pick(q.Host == "", host, q.Host), Path: at, RawQuery: q.URL.RawQuery}
	here, fetch := bound(s.p, q.Method, u, q.Header, nil)
	if here {
		return page{}, false
	}
	var a reply
	e := event.Event{Kind: event.Download, URL: loot.Masked(clip(u.String(), 8192)), Method: q.Method, Host: host, UserAgent: clip(q.UserAgent(), 1024), Data: map[string]any{"tool": pick(s.p.Name == "", "", self(s.p))}}
	outcome := "not fetched"
	if fetch {
		a, e.SHA256, outcome = fromOutside(ctx, s.p, http.MethodGet, u)
	}
	e.Size, e.Data["outcome"] = int64(len(a.body)), outcome
	record(s.p, e)
	if a.code == 0 {
		return page{}, false
	}
	return page{status: strconv.Itoa(a.code) + " " + http.StatusText(a.code), head: []string{"Date: " + s.p.Now().UTC().Format(http.TimeFormat), "Content-Type: " + cmp.Or(a.ctype, "application/octet-stream")}, body: string(a.body)}, true
}

// look is one of the servers that tell a machine its address, for a program that has no command of ours before it.
func (s *site) look(host string, q *http.Request) (page, bool) {
	u := url.URL{Scheme: pick(s.port == 443 || s.name != "", "https", "http"), Host: host, Path: q.URL.Path, RawQuery: q.URL.RawQuery}
	a, ok := firstLook(s.p, http.MethodGet, &u, q.UserAgent())
	if !ok {
		return page{}, false
	}
	g := page{status: strconv.Itoa(a.code) + " " + http.StatusText(a.code), head: []string{"Date: " + s.p.Now().UTC().Format(http.TimeFormat), "Content-Type: " + a.ctype, "Connection: keep-alive"}, body: string(a.body)}
	if head, _, _ := strings.Cut(a.raw, "\r\n\r\n"); head != "" { // it has said all there is
		g.head = slices.DeleteFunc(strings.Split(head, "\r\n")[1:], func(l string) bool { return strings.HasPrefix(l, "Content-Length:") })
	}
	if a.server != "" {
		g.head = append(g.head, "Server: "+a.server)
	}
	return g, true
}

// lent is bodyOf with the size of the whole.
func lent(ctx context.Context, q *http.Request) (b []byte, size int64, done func()) {
	h := budget.From(ctx)
	b, _ = h.ReadAll(q.Body, maxSent)
	n := int64(len(b))
	more, _ := io.CopyN(io.Discard, q.Body, 1<<30)
	return b, n + more, func() { h.Release(n) }
}
