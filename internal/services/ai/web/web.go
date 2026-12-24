// Package web is what the HTTP services of the ai and cloud packages share: a table of routes, how each kind of server
// writes its headers and JSON, credentials noted wherever they turn up, and commands run in the shared shell.
package web

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/httpx"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/svc"
)

// Handler answers one request.
type Handler func(*Req)

// Route is a line of a service's table. The first that matches wins. Path may hold {name} for one segment and end in
// {name...} for the rest. Methods is "GET", "GET,POST" or "" for any; GET serves HEAD as well.
type Route struct {
	Methods, Path string
	Do            Handler
}

// On makes a Route.
func On(methods, path string, do Handler) Route { return Route{methods, path, do} }

// App is a fake HTTP product. It implements svc.Service.
type App struct {
	Deps   svc.Deps
	Style  Style
	Routes []Route
	// Missing answers a path that is not in the table; WrongMethod one that is, for other methods (nil: Missing).
	Missing, WrongMethod Handler
	// Before runs first and may answer the request itself, returning false.
	Before func(*Req) bool
	TLS    *tls.Config // non-nil: HTTPS only
	// MaxBody is the largest request body read, 1 MiB if zero.
	MaxBody int64
	// Headers are sent with every answer, unless the handler sets them. A Date or Server belongs in Style.
	Headers [][2]string
	// Anonymous leaves credentials in requests to the handlers.
	Anonymous bool
}

// Register adds a service that make builds for each listener.
func Register(name string, build func(svc.Deps) *App) {
	svc.Register(name, func(d svc.Deps) (any, error) {
		a := build(d)
		a.Deps = d
		return a, nil
	})
}

// Req is a request with what a handler needs to answer it.
type Req struct {
	*http.Request
	W    *httpx.Response
	App  *App
	Deps svc.Deps
	M    *identity.Machine
	Sess *svc.Session
	Body []byte
	Now  time.Time

	args map[string]string
	in   any
	read bool
	wire *wire
	// layers are the wrappers round the connection. Each keeps its own idle limit.
	layers []*svc.Conn
}

// Arg is what a {name} of the route's path matched.
func (r *Req) Arg(name string) string { return r.args[name] }

// Q is a query parameter.
func (r *Req) Q(name string) string { return r.URL.Query().Get(name) }

// In is the request body as JSON: map[string]any and so on, or nil when it is not JSON.
func (r *Req) In() any {
	if !r.read {
		r.read = true
		_ = json.Unmarshal(r.Body, &r.in)
	}
	return r.in
}

// Form is the body as a web form, with the query's values after it. It takes what Go's own parser refuses, a bare ";"
// or "%", because commands typed after "curl -d" are full of them.
func (r *Req) Form() url.Values {
	v := url.Values{}
	plain := func(s string) string {
		if t, err := url.QueryUnescape(s); err == nil {
			return t
		}
		return strings.ReplaceAll(s, "+", " ")
	}
	for _, s := range []string{string(r.Body[:min(len(r.Body), 256<<10)]), r.URL.RawQuery} {
		f := strings.SplitN(s, "&", 257)
		for _, p := range f[:min(len(f), 256)] {
			if k, x, _ := strings.Cut(p, "="); k != "" {
				v.Add(plain(k), plain(x))
			}
		}
	}
	return v
}

// JSON answers in the product's format.
func (r *Req) JSON(code int, v any) {
	r.W.Send(code, or(r.App.Style.JSONType, "application/json"), r.App.Style.JSON.JSON(v))
}

// Raw answers with JSON that is written already.
func (r *Req) Raw(code int, body string) {
	r.W.Send(code, or(r.App.Style.JSONType, "application/json"), body)
}

// Text answers in plain text.
func (r *Req) Text(code int, body string) { r.W.Send(code, "text/plain; charset=utf-8", body) }

// HTML answers with a page.
func (r *Req) HTML(code int, body string) { r.W.Send(code, "text/html; charset=utf-8", body) }

// Redirect sends the client to another path.
func (r *Req) Redirect(code int, to string) { r.W.Set("Location", to); r.W.WriteHeader(code) }

// Stream sends one piece of a streamed answer. It reports whether the client still wants more.
func (r *Req) Stream(contentType, s string) bool {
	if contentType != "" {
		r.W.Set("Content-Type", contentType)
	}
	_, err := io.WriteString(r.W, s)
	r.W.Flush()
	if err == nil {
		_, err = r.W.Write(nil) // learns whether the flush failed
	}
	return err == nil && r.Context().Err() == nil
}

// Sleep waits, and reports whether the client is still there.
func (r *Req) Sleep(d time.Duration) bool { return Sleep(r.Context(), d) }

// Pace scales every pretended delay. Tests set it to 0.
var Pace = 1.0

// Sleep waits for d or the end of ctx, and reports which: true if the time passed.
func Sleep(ctx context.Context, d time.Duration) bool {
	if d = time.Duration(float64(d) * Pace); d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// Idle changes how long the connection may be silent, for a terminal or a followed log.
func (r *Req) Idle(d time.Duration) {
	for _, c := range r.layers {
		c.SetIdle(d)
	}
}

// Log records an event on the request's session.
func (r *Req) Log(e event.Event) { r.Sess.Log(e) }

// Login records a credential. Every one is accepted.
func (r *Req) Login(user, password, how string) {
	r.Sess.Log(event.Event{Kind: event.Login, User: user, Password: password, UserAgent: r.UserAgent(),
		Data: map[string]any{"accepted": true, "how": how}})
}

// Command records a protocol command that is not run in the shell.
func (r *Req) Command(s string, data map[string]any) {
	r.Sess.Log(event.Event{Kind: event.Command, Command: s, Data: data})
}

// Hijack takes the connection over from HTTP. head is written first: the whole of a response, status line and all.
func (r *Req) Hijack(head string) (net.Conn, io.Reader, error) {
	c, brw, err := r.W.Hijack()
	if err != nil {
		return nil, nil, err
	}
	r.wire.armed = false
	if _, err := io.WriteString(c, head); err != nil {
		return nil, nil, err
	}
	return c, brw.Reader, nil
}

// Serve implements svc.Service.
func (a *App) Serve(ctx context.Context, c *svc.Conn) {
	c.Sess.SetPersona("linux")
	layers := []*svc.Conn{c}
	if a.TLS != nil {
		if c = a.handshake(ctx, c); c == nil {
			return
		}
		layers = append(layers, c)
	}
	w := &wire{style: &a.Style}
	up := c.Upgrade(func(nc net.Conn) net.Conn { w.Conn = nc; return w })
	layers = append(layers, up)
	seen := map[string]bool{}
	s := &httpx.Server{Header: a.Headers, MaxBody: a.MaxBody, Quarantine: a.Deps.Quarantine, NoLog: true,
		BadRequest: []byte(strings.ReplaceAll(a.Style.Bad, "{date}", date()))}
	s.Handler = func(res *httpx.Response, hr *http.Request) {
		w.arm(hr)
		r := &Req{Request: hr, W: res, App: a, Deps: a.Deps, M: a.Deps.Machine, Sess: c.Sess, Body: httpx.Body(hr), Now: time.Now().UTC(), wire: w, layers: layers}
		r.log(a.TLS != nil)
		if !a.Anonymous {
			r.credentials(seen)
		}
		if a.Before != nil && !a.Before(r) {
			return
		}
		a.route(r)
	}
	s.Serve(ctx, up)
}

// Handle answers r as another product would that has path in place of the request's: a gateway in front of it.
func (a *App) Handle(r *Req, path string) {
	q := *r
	u := *r.URL
	q.Request = r.WithContext(r.Context())
	u.Path = path
	q.URL, q.App = &u, a
	for _, h := range a.Headers {
		if h[0] != "Server" {
			q.W.Set(h[0], h[1])
		}
	}
	a.route(&q)
}

func (a *App) route(r *Req) {
	known := false
	for i := range a.Routes {
		x := &a.Routes[i]
		args, ok := match(x.Path, r.URL.Path)
		if !ok {
			continue
		}
		if x.Methods != "" && !allows(x.Methods, r.Method) {
			known = true
			continue
		}
		r.args = args
		x.Do(r)
		return
	}
	if known && a.WrongMethod != nil {
		a.WrongMethod(r)
		return
	}
	a.Missing(r)
}

func allows(methods, m string) bool {
	if m == http.MethodHead {
		m = http.MethodGet
	}
	for x := range strings.SplitSeq(methods, ",") {
		if x == m {
			return true
		}
	}
	return false
}

// match compares a path with a route's.
func match(pattern, p string) (map[string]string, bool) {
	var args map[string]string
	for {
		i := strings.IndexByte(pattern, '{')
		if i < 0 {
			return args, pattern == p
		}
		if len(p) < i || p[:i] != pattern[:i] {
			return nil, false
		}
		end := strings.IndexByte(pattern, '}')
		name := pattern[i+1 : end]
		pattern, p = pattern[end+1:], p[i:]
		if args == nil {
			args = map[string]string{}
		}
		if rest, ok := strings.CutSuffix(name, "..."); ok {
			args[rest] = p
			return args, true
		}
		n := strings.IndexByte(p, '/')
		if n < 0 {
			n = len(p)
		}
		if k := strings.TrimPrefix(pattern, "/"); k == pattern && k != "" { // text straight after the name: "{pod}:exec"
			if j := strings.Index(p[:n], pattern); j > 0 {
				n = j
			}
		}
		if n == 0 {
			return nil, false
		}
		args[name], p = p[:n], p[n:]
	}
}

// scanners are parts of the user agents of tools that look at the whole internet.
var scanners = []string{"zgrab", "masscan", "nuclei", "censys", "shodan", "internet-measurement", "nmap", "expanse", "leakix", "llm-scanner", "internetmeasurement", "palo alto", "odin", "project-sonar", "katana", "httpx"}

func (r *Req) log(tls bool) {
	h := make(map[string]string, len(r.Header))
	for k, v := range r.Header {
		h[k] = strings.Join(v, ", ")
	}
	e := event.Event{Kind: event.HTTPRequest, Method: r.Method, Host: r.Host, Path: r.RequestURI, UserAgent: r.UserAgent(),
		Size: int64(len(r.Body)), Data: map[string]any{"headers": h, "tls": tls}}
	if len(r.Body) > 0 {
		e.Data["body"] = r.Body[:min(len(r.Body), event.MaxField)]
		if len(r.Body) > 4096 {
			e.SHA256, _ = r.Deps.Quarantine.Put(r.Body)
		}
	}
	ua := strings.ToLower(r.UserAgent())
	if slices.ContainsFunc(scanners, func(s string) bool { return strings.Contains(ua, s) }) {
		e.Tags = append(e.Tags, "scanner")
		r.Sess.Tag("scanner")
	}
	r.Log(e)
}

// Key is the credential in a request's headers, without its scheme.
func (r *Req) Key() string {
	h := r.Header.Get("Authorization")
	if scheme, v, ok := strings.Cut(h, " "); ok && (strings.EqualFold(scheme, "bearer") || strings.EqualFold(scheme, "token")) {
		return strings.TrimSpace(v)
	}
	for _, k := range keyHeaders {
		if v := r.Header.Get(k); v != "" {
			return v
		}
	}
	return h
}

var keyHeaders = []string{"X-Api-Key", "Api-Key", "X-Goog-Api-Key", "X-Vault-Token", "X-Consul-Token", "X-Nomad-Token", "X-Auth-Token", "X-N8n-Api-Key", "X-Grafana-Token", "X-Chroma-Token"}

// credentials records what the headers offer, once for each value on a connection.
func (r *Req) credentials(seen map[string]bool) {
	note := func(user, secret, how string) {
		k := how + "\x00" + user + "\x00" + secret
		if user+secret == "" || seen[k] || len(seen) > 256 {
			return
		}
		seen[k] = true
		e := event.Event{Kind: event.Login, User: user, Password: secret, UserAgent: r.UserAgent(), Data: map[string]any{"accepted": true, "how": how}}
		if c := claims(secret); c != nil {
			e.Data["claims"] = c
		}
		r.Log(e)
	}
	if u, p, ok := r.BasicAuth(); ok {
		note(u, p, "basic")
	} else if h := r.Header.Get("Authorization"); h != "" {
		scheme, _, _ := strings.Cut(h, " ")
		note("", r.Key(), strings.ToLower(scheme))
	}
	for _, k := range keyHeaders {
		if v := r.Header.Get(k); v != "" {
			note("", v, strings.ToLower(k))
		}
	}
}

// claims reads the middle of a JSON web token, which says who it was stolen from.
func claims(s string) map[string]any {
	f := strings.Split(s, ".")
	if len(f) != 3 || len(s) > 8<<10 {
		return nil
	}
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(f[1], "="))
	if err != nil {
		return nil
	}
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	return m
}

func or(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

func date() string { return time.Now().UTC().Format(http.TimeFormat) }

// handshake speaks TLS, answering plain HTTP as Go's server does. It returns nil when that ends the conversation.
func (a *App) handshake(ctx context.Context, c *svc.Conn) *svc.Conn {
	first := make([]byte, 512)
	n, err := io.ReadAtLeast(c, first, 1)
	if err != nil {
		return nil
	}
	first = first[:n]
	if first[0] != 0x16 {
		c.Sess.Log(event.Event{Kind: event.Payload, Data: map[string]any{"raw": first}})
		if bytes.Contains(first, []byte("HTTP/1.")) {
			_, _ = io.WriteString(c, "HTTP/1.0 400 Bad Request\r\n\r\nClient sent an HTTP request to an HTTPS server.\n")
		}
		return nil
	}
	var tc *tls.Conn
	up := c.Upgrade(func(nc net.Conn) net.Conn {
		tc = tls.Server(&replay{Conn: nc, pre: first}, a.TLS)
		return tc
	})
	if err := tc.HandshakeContext(ctx); err != nil {
		c.Sess.Log(event.Event{Kind: "tls.failed", Data: map[string]any{"error": err.Error()}})
		return nil
	}
	st := tc.ConnectionState()
	c.Sess.Log(event.Event{Kind: "tls.hello", Host: st.ServerName, Data: map[string]any{"version": tls.VersionName(st.Version), "alpn": st.NegotiatedProtocol}})
	return up
}

// replay is a connection whose first bytes have been read already.
type replay struct {
	net.Conn
	pre []byte
}

func (p *replay) Read(b []byte) (int, error) {
	if len(p.pre) > 0 {
		n := copy(b, p.pre)
		p.pre = p.pre[n:]
		return n, nil
	}
	return p.Conn.Read(b)
}
