package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"html"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/httpx"
	"github.com/the-it-dept/honeypot/internal/names"
	"github.com/the-it-dept/honeypot/internal/pool"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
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

// dial connects c to what stands in for host, or returns nil and why that does not answer.
func dial(ctx context.Context, d svc.Deps, c *svc.Conn, host string, port uint16) (net.Conn, error) {
	ctx = svc.Tunnel(ctx)
	switch place(d, host) {
	case here:
		return connected(svc.DialLocal(ctx, c.Sess, port))
	case inside:
		if c.Sess.Within() {
			break
		}
		wire.Sleep(ctx, 3*time.Second)
		return nil, syscall.EHOSTUNREACH
	}
	if c.Sess.Within() { // it gets where the programs on this machine get without a proxy, and finds the same there
		return direct(ctx, d, c, host, port)
	}
	if refuses(d, host, int(port)) {
		return nil, syscall.ECONNREFUSED
	}
	f := newFar(d, host)
	nc, err := connected(svc.JoinLocal(ctx, c.Sess, port, "proxied", f))
	if err != nil {
		return nil, err
	}
	return &leg{nc, f.done}, nil
}

// connected is for a function whose connection is no nil interface where it fails.
func connected(nc net.Conn, err error) (net.Conn, error) {
	if err != nil {
		return nil, syscall.ECONNREFUSED
	}
	return nc, nil
}

func direct(ctx context.Context, d svc.Deps, c *svc.Conn, host string, port uint16) (net.Conn, error) {
	sys := shell.New(shell.Options{Deps: d, Sess: c.Sess, User: "nobody"}).Sys()
	nc, err := shell.Dial(ctx, sys, "tcp", host, strconv.Itoa(int(port)))
	if err != nil {
		return nil, err
	}
	if to, ok := nc.(net.Conn); ok {
		return to, nil
	}
	wait, err := shell.Lost(sys, host)
	wire.Sleep(ctx, min(wait, time.Minute)) // connect_timeout
	return nil, err
}

// refuses reports whether a host outside is there and has nothing at a port.
func refuses(d svc.Deps, host string, port int) bool {
	a, err := names.Lookup(d, nil, "", host)
	return err == nil && names.Decide(d, a.First(), port) == names.Refused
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
	via  string // what the proxy adds to a request
}

func newFar(d svc.Deps, host string) *far { return &far{d: d, host: host, done: make(chan struct{})} }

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
	if a, err := names.Lookup(f.d, nil, "", f.host); err == nil {
		names.Meant(c.Sess.Src.Addr(), f.host, a)
		if p, ok := names.Pool(f.d, c.Sess.Src.Addr(), a.First(), int(c.Sess.DstPort)); ok && p.Port != 80 && p.Port != 443 {
			f.mine(ctx, c, r, p)
			return
		}
	}
	switch b := r.Rest(); wire.Guess(b) {
	case "tls", "http":
		far := &httpx.Server{Handler: f.page, TLS: f.d.TLS.Config(), TLSOptional: true, Quarantine: f.d.Quarantine, Budget: f.d.Budget, Header: [][2]string{{"Date", ""}, {"Server", "Apache"}}}
		far.Serve(ctx, wire.Unread(c, r))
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

// mine is a pool at host, with TLS or without.
func (f *far) mine(ctx context.Context, c *svc.Conn, r *wire.Reader, p pool.Pool) {
	up := wire.Unread(c, r)
	if r.Rest()[0] == 0x16 {
		up = up.Upgrade(func(nc net.Conn) net.Conn { return tls.Server(nc, f.d.TLS.Config()) })
	}
	pool.Serve(ctx, f.d.Machine.Seed, c.Sess, up, bufio.NewReader(up), p)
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
	if kind, body, ok := f.judge(r, scheme, strings.ToLower(host)); ok {
		w.Send(http.StatusOK, kind, body)
		return
	}
	if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "generate_204") {
		w.Del("Server")
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method == http.MethodGet {
		if code, kind, body := f.known(r.Context(), httpx.Conn(r).Sess, scheme+"://"+host+r.URL.RequestURI()); code != 0 {
			w.Del("Server")
			w.Send(code, kind, strings.Replace(body, "\nuag=curl/8.5.0\n", "\nuag="+wire.OneLine(r.UserAgent(), 300)+"\n", 1))
			return
		}
	}
	w.Set("Last-Modified", "Mon, 11 Jun 2007 18:53:14 GMT")
	w.Set("ETag", `"2d-432a5e4a73a80"`)
	w.Set("Accept-Ranges", "bytes")
	w.Send(http.StatusOK, "text/html", "<html><body><h1>It works!</h1></body></html>\n")
}

// judge is a page that shows a proxy what comes out of it: who asks, and with which headers. Those who look for proxies
// ask one before anything else, and keep the proxies that it says well of.
func (f *far) judge(r *http.Request, scheme, host string) (kind, body string, ok bool) {
	ip, name := f.d.Machine.PublicIP, strings.TrimPrefix(strings.Split(host, ":")[0], "www.")
	if !ip.IsValid() {
		return "", "", false
	}
	heads := r.Header.Clone()
	for _, k := range []string{"Proxy-Authorization", "Proxy-Connection", "Connection"} {
		heads.Del(k)
	}
	if f.via != "" {
		heads.Set("Via", f.via)
	}
	keys := slices.Sorted(maps.Keys(heads))
	switch {
	case strings.HasPrefix(name, "httpbin") && (r.URL.Path == "/get" || r.URL.Path == "/headers" || r.URL.Path == "/anything"):
		h := web.O{}
		heads.Set("Host", host)
		keys = slices.Sorted(maps.Keys(heads))
		for _, k := range keys {
			h = append(h, k, strings.Join(heads[k], ","))
		}
		out := web.O{"headers", h}
		if r.URL.Path != "/headers" {
			args, q := web.O{}, r.URL.Query()
			for _, k := range slices.Sorted(maps.Keys(q)) {
				if v := any(q[k][0]); len(q[k]) == 1 {
					args = append(args, k, v)
				} else {
					args = append(args, k, q[k])
				}
			}
			out = web.O{"args", args, "headers", h, "origin", ip.String(), "url", scheme + "://" + host + r.URL.RequestURI()}
		}
		return "application/json", web.Format{Comma: ", ", Colon: ": ", Indent: "  ", ASCII: true, End: "\n"}.JSON(out), true
	case strings.Contains(name, "azenv") || strings.Contains(name, "judge") || strings.Contains(strings.ToLower(r.URL.Path), "azenv") || strings.Contains(strings.ToLower(r.URL.Path), "judge"):
		var b strings.Builder
		b.WriteString("<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 4.01 Transitional//EN\">\n<html>\n<head>\n<title>Environment</title>\n</head>\n<body>\n<pre>\n")
		line := func(k, v string) { b.WriteString(k + " = " + html.EscapeString(wire.OneLine(v, 1000)) + "\n") }
		line("HTTP_HOST", host)
		for _, k := range keys[:min(len(keys), 40)] {
			line("HTTP_"+strings.ToUpper(strings.ReplaceAll(wire.OneLine(k, 100), "-", "_")), strings.Join(heads[k], ", "))
		}
		line("REMOTE_ADDR", ip.String())
		line("REMOTE_PORT", strconv.Itoa(32768+int(time.Now().UnixNano()/1000%28000)))
		line("REQUEST_METHOD", r.Method)
		line("REQUEST_SCHEME", scheme)
		line("REQUEST_TIME", strconv.FormatInt(time.Now().Unix(), 10))
		line("REQUEST_URI", r.URL.RequestURI())
		b.WriteString("</pre>\n</body>\n</html>\n")
		return "text/html", b.String(), true
	}
	return "", "", false
}

// known asks the pretend curl, which is not allowed to fetch anything here.
func (f *far) known(ctx context.Context, s *svc.Session, url string) (code int, kind, body string) {
	d := f.d
	d.Fetch = nil
	out := &wire.Output{Max: 64 << 10}
	sh := shell.New(shell.Options{Deps: d, Sess: s, User: "root", Stdin: strings.NewReader(""), Stdout: out, Stderr: io.Discard, OnCommand: func(*event.Event) bool { return false }})
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if sh.Run(ctx, "curl -sgi --max-time 1 '"+strings.ReplaceAll(wire.OneLine(url, 2000), "'", "%27")+"'") != 0 {
		return 0, "", ""
	}
	br := bufio.NewReader(bytes.NewReader(out.Bytes()))
	switch l, _ := br.ReadString('\n'); {
	case strings.Contains(l, " 200"):
		code = http.StatusOK
	case strings.Contains(l, " 429"): // it has been asked too often from here
		code = http.StatusTooManyRequests
	default:
		return 0, "", ""
	}
	for {
		l, err := br.ReadString('\n')
		if err != nil {
			return 0, "", ""
		}
		if l = strings.TrimSpace(l); l == "" {
			break
		}
		if k, v, _ := strings.Cut(l, ":"); strings.EqualFold(k, "content-type") {
			kind = strings.TrimSpace(v)
		}
	}
	b, _ := io.ReadAll(br)
	return code, kind, string(b)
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
