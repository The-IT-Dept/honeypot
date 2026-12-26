package sys

import (
	"bufio"
	"cmp"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/accounts"
	"github.com/the-it-dept/honeypot/internal/certs"
	"github.com/the-it-dept/honeypot/internal/cmds/core/unix"
	"github.com/the-it-dept/honeypot/internal/loot"
	"github.com/the-it-dept/honeypot/internal/names"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/world"
)

// This file is what the programs that visitors write need to know from here, and what the commands here show of them.

func init() {
	unix.InUse = func(p *shell.Proc, port uint16) bool {
		_, ok := socketAt(p, netip.IPv4Unspecified(), int(port), false)
		return ok
	}
	unix.Space = func(p *shell.Proc, name string) (size, free int64) {
		full, err := p.FS.Resolve(p.Path(name))
		if err != nil {
			full = "/"
		}
		l := slices.DeleteFunc(mounts(p), func(m world.Mount) bool {
			return m.Size == 0 || m.Target != "/" && full != m.Target && !strings.HasPrefix(full, m.Target+"/")
		})
		if len(l) == 0 {
			return 0, 0
		}
		m := slices.MaxFunc(l, func(a, b world.Mount) int { return cmp.Compare(len(a.Target), len(b.Target)) })
		return m.Size * 1024, m.Avail * 1024
	}
	unix.Far = func(ctx context.Context, p *shell.Proc, method, raw string, sent map[string]string, body []byte) (a unix.Answer) {
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" {
			return unix.Answer{Outcome: "not fetched"}
		}
		at, ok := lookup(p, u.Hostname())
		head := http.Header{}
		for k, v := range sent {
			head.Set(k, v)
		}
		_, port, bad := parseURL(raw)
		here, fetch := bound(p, method, u, head, body)
		if accounts.Hosts(u.Hostname()) || loot.Known(u.Hostname()) {
			masked(p, sent)
		}
		held := walled(p, u.Hostname(), port)
		if here && !held && ok && bad == nil && p.Sess != nil && locate(p, at) == outside && fate(p, at, port) == names.Open {
			pause(ctx, p, wayTo(p, at, u))
			return unix.Answer{At: at, Outcome: "answered here", Serve: func(c net.Conn) { (&site{p: p, at: at, port: port, asked: true}).talk(ctx, c) }}
		}
		r, own := firstLook(p, method, u, head.Get("User-Agent"))
		switch {
		case own && !held:
			pause(ctx, p, 90*time.Millisecond)
			a.Outcome = "answered here"
		case ok && locate(p, at) != outside:
			return unix.Answer{Outcome: "answered here"}
		default:
			if a.Outcome = "not fetched"; fetch && !held {
				r, a.SHA256, a.Outcome = fromOutside(ctx, p, method, u)
			} else if p.Deps.Fetch != nil {
				a.Outcome = moreThanAsked
			}
			if r.code == 0 {
				if bad != nil || !ok || p.Sess == nil || fate(p, at, port) != names.Open {
					handed(p, self(p), method, u, head, body, int64(len(body)), false, r)
					return a
				}
				a.At, a.Outcome = at, insteadOf(a.Outcome, "answered here")
				a.Serve = func(c net.Conn) { (&site{p: p, at: at, port: port, asked: true}).talk(ctx, c) }
				return a
			}
			r = handed(p, self(p), method, u, head, body, int64(len(body)), true, r)
			if !ok {
				at, _ = lookup(p, u.Hostname())
			}
		}
		a.At, a.Size = at, int64(len(r.body))
		a.Serve = func(c net.Conn) { serveReply(p, c, r, pick(u.Scheme == "https", u.Hostname(), "")) }
		return a
	}
}

// serveReply gives r to one request, with TLS as the server of that name if there is one.
func serveReply(p *shell.Proc, c net.Conn, r reply, name string) {
	if name != "" {
		k := &certs.SelfSigned{Kind: certs.Kubernetes, Default: name, Names: []string{name}, Issuer: "R12", Since: p.Now().AddDate(0, 0, -20).Truncate(time.Second), Life: 90 * 24 * time.Hour}
		c = tls.Server(c, k.Config())
	}
	q, err := http.ReadRequest(bufio.NewReader(c))
	if err != nil {
		return
	}
	_, _ = io.CopyN(io.Discard, q.Body, 64<<20)
	_, _ = fmt.Fprintf(c, "HTTP/1.1 %d %s\r\nDate: %s\r\n%sContent-Type: %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n",
		r.code, http.StatusText(r.code), p.Now().UTC().Format(http.TimeFormat), pick(r.server == "", "", "Server: "+r.server+"\r\n"), r.ctype, max(r.size, len(r.body)))
	if q.Method != http.MethodHead {
		_, _ = c.Write(r.body)
	}
	if t, ok := c.(*tls.Conn); ok {
		_ = t.CloseWrite()
	}
}

// heard are the ports that programs of the visitor listen on.
func heard(p *shell.Proc) (l []world.Socket) {
	for _, x := range p.Listeners() {
		if x.Path != "" {
			continue
		}
		s := world.Socket{Local: x.Addr, V6Any: x.Addr.Addr() == netip.IPv6Unspecified(), Backlog: x.Backlog, FD: x.FD}
		if y, ok := p.Holder(x.PIDs()); ok {
			s.PID, s.Proc = y.PID, world.Name(y)
		}
		l = append(l, s)
	}
	return l
}
