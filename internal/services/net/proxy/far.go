package proxy

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/httpx"
	"github.com/the-it-dept/honeypot/internal/services/mail"
	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
)

// What is on the far side of a proxy. Nothing is connected to: a pretender in this process answers instead, so that the
// client goes on to say what it came for. Only the machine itself is really reached, by which is meant its other
// pretend services.

// answers reads the option that both proxies have.
func answers(d svc.Deps, name string) (bool, error) {
	v, err := wire.Choice(d, name, "targets", "answer", "refuse")
	if err != nil {
		return false, err
	}
	return v == "answer", wire.Options(d, name, "targets")
}

// Where a target is.
const (
	away   = iota
	here   // the machine itself
	inside // a neighbour, which nobody is there to play
)

func place(d svc.Deps, host string) int {
	m := d.Machine
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	a, err := netip.ParseAddr(host)
	switch a = a.Unmap(); {
	case err != nil:
		if host == "localhost" || host == strings.ToLower(m.Hostname) || host == strings.ToLower(m.FQDN()) {
			return here
		}
	case a.IsLoopback() || a.IsUnspecified() || a == m.PrivateIP || a == m.PublicIP:
		return here
	case a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsMulticast():
		return inside
	}
	return away
}

// dial connects c to what stands in for host, or returns nil when that does not answer.
func dial(ctx context.Context, d svc.Deps, c *svc.Conn, host string, port uint16) net.Conn {
	var nc net.Conn
	err := error(nil)
	switch place(d, host) {
	case here:
		nc, err = svc.DialLocal(ctx, c.Sess, port)
	case inside:
		wire.Sleep(ctx, 3*time.Second)
	default:
		f := newFar(d, host)
		if nc, err = svc.JoinLocal(ctx, c.Sess, port, "proxied", f); err == nil {
			nc = &leg{nc, f.done}
		}
	}
	if err != nil {
		return nil
	}
	return nc
}

// leg is a connection to a pretender, which says when it has recorded everything.
type leg struct {
	net.Conn
	done <-chan struct{}
}

// join passes bytes both ways until the far side is done, or has had a moment to answer the last of what the client sent.
// from has what that sent already.
func join(c *svc.Conn, from io.Reader, to net.Conn) {
	c.Sess.Go(func() {
		_, _ = io.Copy(to, from)
		_ = to.SetReadDeadline(time.Now().Add(2 * time.Second))
	})
	_, _ = io.Copy(c, to)
	_ = c.Close()
	_ = to.Close()
	if l, ok := to.(*leg); ok {
		select {
		case <-l.done:
		case <-time.After(time.Second):
		}
	}
}

// far plays the server at host, by port and by what it is sent.
type far struct {
	d    svc.Deps
	host string
	done chan struct{}
}

func newFar(d svc.Deps, host string) *far { return &far{d, host, make(chan struct{})} }

// Far plays the server at host for a connection that somebody wants to make through this machine by other means than a
// proxy. It is good for one conversation.
func Far(d svc.Deps, host string) svc.Service { return newFar(d, host) }

// maxFar is how much is kept of what is sent to a server that nobody plays. The rest is read and forgotten.
const maxFar = 64 << 10

func (f *far) Serve(ctx context.Context, c *svc.Conn) {
	defer close(f.done)
	switch c.Sess.DstPort {
	case 25, 465, 587, 2525:
		mail.Far(f.d, f.name()).Serve(ctx, c)
		return
	}
	c.SetIdle(time.Duration(60+f.d.Machine.Seed.Int("far/idle/"+f.host, 120)) * time.Second) // it hangs up on whoever says nothing
	r := wire.NewReader(c)
	defer r.Release()
	if _, err := r.Peek(1); err != nil {
		return
	}
	switch b := r.Rest(); wire.Guess(b) {
	case "tls", "http":
		web := &httpx.Server{Handler: f.page, TLS: f.d.TLS.Config(), TLSOptional: true, Quarantine: f.d.Quarantine, Budget: f.d.Budget, Header: [][2]string{{"Date", ""}, {"Server", "Apache"}}}
		web.Serve(ctx, wire.Unread(c, r))
	default: // a protocol whose server waits, or one that nobody plays: keep what it says
		b, _ := io.ReadAll(io.LimitReader(r, maxFar))
		n, _ := io.Copy(io.Discard, r)
		wire.Payload(c.Sess, b, "sent through the proxy")
		if len(b) > 4096 {
			sum, saved := f.d.Quarantine.Put(b)
			c.Sess.Log(event.Event{Kind: event.Payload, SHA256: sum, Size: int64(len(b)), Data: map[string]any{"via": "proxy", "saved": saved, "more": n}})
		}
	}
}

// name is what a mail server at host calls itself. One that is only known by its address was seldom given a name.
func (f *far) name() string {
	if _, err := netip.ParseAddr(f.host); err != nil && f.host != "" {
		return wire.OneLine(f.host, 200)
	}
	names := []string{"localhost.localdomain", "mail.localdomain", "smtp", "mail", "ubuntu", "mx1"}
	return names[f.d.Machine.Seed.Int("proxy/"+f.host, len(names))]
}

// page answers what the pretend curl knows an answer to, such as the sites that tell people their address, which is how
// a proxy is tested. Any other site is the page that Apache comes with.
func (f *far) page(w *httpx.Response, r *http.Request) {
	scheme := "http"
	if httpx.Conn(r).Sess.DstPort == 443 {
		scheme = "https"
	}
	host := r.Host
	if r.URL.Host != "" {
		host = r.URL.Host
	}
	if r.Method == http.MethodGet {
		if kind, body, ok := f.known(r.Context(), httpx.Conn(r).Sess, scheme+"://"+host+r.URL.RequestURI()); ok {
			w.Del("Server")
			w.Send(http.StatusOK, kind, body)
			return
		}
	}
	w.Set("Last-Modified", "Mon, 11 Jun 2007 18:53:14 GMT")
	w.Set("ETag", `"2d-432a5e4a73a80"`)
	w.Set("Accept-Ranges", "bytes")
	w.Send(http.StatusOK, "text/html", "<html><body><h1>It works!</h1></body></html>\n")
}

// known asks the pretend curl, which is not allowed to fetch anything here.
func (f *far) known(ctx context.Context, s *svc.Session, url string) (kind, body string, ok bool) {
	d := f.d
	d.Fetch = nil
	out := &wire.Output{Max: 64 << 10}
	sh := shell.New(shell.Options{Deps: d, Sess: s, User: "root", Stdin: strings.NewReader(""), Stdout: out, Stderr: io.Discard, OnCommand: func(*event.Event) bool { return false }})
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if sh.Run(ctx, "curl -sgi --max-time 1 '"+strings.ReplaceAll(wire.OneLine(url, 2000), "'", "%27")+"'") != 0 {
		return "", "", false
	}
	br := bufio.NewReader(bytes.NewReader(out.Bytes()))
	if l, _ := br.ReadString('\n'); !strings.Contains(l, " 200") {
		return "", "", false
	}
	for {
		l, err := br.ReadString('\n')
		if err != nil {
			return "", "", false
		}
		if l = strings.TrimSpace(l); l == "" {
			break
		}
		if k, v, _ := strings.Cut(l, ":"); strings.EqualFold(k, "content-type") {
			kind = strings.TrimSpace(v)
		}
	}
	b, _ := io.ReadAll(br)
	return kind, string(b), true
}

// relay sends a request to one of the machine's own services and passes on the answer.
func relay(w *httpx.Response, r *http.Request, nc net.Conn) bool {
	defer func() { _ = nc.Close() }()
	_ = nc.SetDeadline(time.Now().Add(20 * time.Second))
	q := r.Clone(r.Context())
	body := httpx.Body(r)
	q.Body, q.ContentLength, q.TransferEncoding = io.NopCloser(bytes.NewReader(body)), int64(len(body)), nil
	q.Header.Del("Proxy-Authorization")
	q.Header.Del("Proxy-Connection")
	q.Close = true
	if q.Write(nc) != nil {
		return false
	}
	a, err := http.ReadResponse(bufio.NewReader(nc), q)
	if err != nil {
		return false
	}
	b, _ := io.ReadAll(io.LimitReader(a.Body, 1<<20))
	_ = a.Body.Close()
	for _, k := range slices.Sorted(maps.Keys(a.Header)) {
		if k != "Connection" && k != "Content-Length" && k != "Transfer-Encoding" && k != "Content-Type" {
			w.Del(k)
			for _, v := range a.Header[k] {
				w.Add(k, v)
			}
		}
	}
	w.Send(a.StatusCode, a.Header.Get("Content-Type"), string(b))
	return true
}
