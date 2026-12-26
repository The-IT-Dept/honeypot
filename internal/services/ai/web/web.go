// Package web is what the HTTP services of the ai and cloud packages share: a table of routes, how each kind of server
// writes its headers and JSON, credentials noted wherever they turn up, and commands run in the shared shell.
package web

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"html"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/grpc"
	"github.com/the-it-dept/honeypot/internal/httpx"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/jsonsize"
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
	// Up, if set, says whether the product still runs for a source: one that is in a container that somebody stopped
	// hangs up at once.
	Up func(netip.Addr) bool
	// Before runs first and may answer the request itself, returning false.
	Before func(*Req) bool
	// After sees the answer before it goes: what a server works out from a whole page, such as its Etag.
	After func(*Req)
	TLS   *tls.Config // non-nil: HTTPS only
	// MaxBody is the largest request body read, 1 MiB if zero.
	MaxBody int64
	// Room says which requests bring a file, and how large it may be: the handler gets all of it, charged to the
	// source's memory. What is larger than MaxBody or this goes to the quarantine whole, but is answered 413.
	Room func(*http.Request) int64
	// Live says which requests are answered while their body still comes. Their handlers read Request.Body, not Body.
	Live func(*http.Request) bool
	// Headers are sent with every answer, unless the handler sets them. A Date or Server belongs in Style.
	Headers [][2]string
	// GRPC, if set, answers a client that speaks HTTP/2 without TLS, with the methods that it returns for the connection.
	GRPC func(*Req) *grpc.Server
	// Front is whose files the pages load: "ray/2.51.1".
	Front string
	// Anonymous leaves credentials in requests to the handlers.
	Anonymous bool
	// Knows says whether a credential in a request opened anything, for the record. Without it every one is taken.
	Knows func(r *Req, how, user, secret string) bool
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

	args   map[string]string
	turned bool // it has had its turn at the processor
	kept   *budget.Meter
	some   int // held, and not charged yet
	in     any
	read   bool
}

// Arg is what a {name} of the route's path matched.
func (r *Req) Arg(name string) string { return r.args[name] }

// Allowed lists the methods that the table has for the path, as an Allow header does.
func (r *Req) Allowed() string {
	var l []string
	for _, x := range r.App.Routes {
		if _, ok := match(x.Path, r.URL.Path); ok && x.Methods != "" {
			l = append(l, x.Methods)
		}
	}
	return strings.Join(l, ",")
}

// Query are the parameters of the address, with what Go's own parser refuses: a bare ";" or "%".
func (r *Req) Query() url.Values { return httpx.Query(r.Request) }

// Q is a query parameter.
func (r *Req) Q(name string) string { return r.Query().Get(name) }

// In is the request body as JSON: map[string]any and so on, or nil when it is not JSON, or no request would hold as
// much.
func (r *Req) In() any {
	if !r.read {
		r.read = true
		_ = jsonsize.Decode(r.Context(), r.Body, &r.in)
	}
	return r.in
}

// With is the request with another body, for a handler that hands it on to one of its own.
func (r *Req) With(in any) *Req {
	c := *r
	c.Body, c.in, c.read = []byte(Compact.JSON(in)), nil, false
	return &c
}

// Form is the body as a web form, with the query's values after it. It takes what Go's own parser refuses, a bare ";"
// or "%", because commands typed after "curl -d" are full of them.
func (r *Req) Form() url.Values {
	v := httpx.Fields(string(r.Body[:min(len(r.Body), 256<<10)]))
	for k, l := range r.Query() {
		v[k] = append(v[k], l...)
	}
	return v
}

// JSON answers in the product's format.
func (r *Req) JSON(code int, v any) {
	r.JSONAs(code, or(r.App.Style.JSONType, "application/json"), r.App.Style.JSON, v)
}

// JSONAs answers in another format than the product's usual one. Without memory for all of it the connection ends.
func (r *Req) JSONAs(code int, contentType string, f Format, v any) {
	s, err := f.Text(r.Context(), v)
	if err != nil {
		r.W.Abort(err)
		return
	}
	r.W.Send(code, contentType, s)
}

// Hold charges n bytes for what is made of a request, until it has been answered. If there is no room it reports false.
// A request that takes little in all is not charged.
func (r *Req) Hold(n int) bool {
	if r.some += n; r.some < 64<<10 || r.kept == nil {
		return true
	}
	n, r.some = r.some, 0
	return r.kept.Take(r.Context(), n)
}

// Back gives back what Hold charged for something that is not needed any more.
func (r *Req) Back(n int) {
	if r.some -= n; r.some < 0 {
		r.kept.Back(-r.some)
		r.some = 0
	}
}

// Turn waits for the processor, for a request that means work: a source has only so many at a time. The turn is over when
// the answer begins to go out, or leave is called.
func (r *Req) Turn() (leave func()) {
	if r.turned {
		return func() {}
	}
	r.turned = true
	ctx, leave := budget.Turn(r.Context())
	r.W.Before(leave)
	r.Request = r.WithContext(ctx)
	return leave
}

// Passing is for a piece of a stream: what Hold charges from here on is given back when the piece has gone.
func (r *Req) Passing() (gone func()) {
	kept, some := r.kept, r.some
	r.kept, r.some = &budget.Meter{}, 0
	return func() {
		r.kept.Done(r.Context())
		r.kept, r.some = kept, some
	}
}

// Raw answers with JSON that is written already.
func (r *Req) Raw(code int, body string) {
	r.W.Send(code, or(r.App.Style.JSONType, "application/json"), body)
}

// Text answers in plain text.
func (r *Req) Text(code int, body string) { r.W.Send(code, "text/plain; charset=utf-8", body) }

// Metrics answers with a page of Go's Prometheus client, which writes line after line.
func (r *Req) Metrics(body string) {
	r.W.Pieces(r.App.Style.Chunk)
	r.W.Send(200, MetricsType, body)
}

// Bare answers with a body that Go's handler wrote without saying what it is.
func (r *Req) Bare(code int, body string) {
	r.W.Set(sniffed, http.DetectContentType([]byte(body)))
	r.W.Send(code, "", body)
}

// HTML answers with a page.
func (r *Req) HTML(code int, body string) { r.W.Send(code, "text/html; charset=utf-8", body) }

// Redirect sends the client to another path. Go's servers say so in a page as well, but only to a GET.
func (r *Req) Redirect(code int, to string) {
	r.W.Set("Location", to)
	r.W.WriteHeader(code)
	if !r.App.Style.Sorted || r.Method != http.MethodGet && r.Method != http.MethodHead {
		return
	}
	body := ""
	if r.Method == http.MethodGet {
		body = "<a href=\"" + html.EscapeString(to) + "\">" + http.StatusText(code) + "</a>.\n\n"
	}
	r.HTML(code, body)
}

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

// StreamJSON sends v as one piece of a stream, between two texts. Without memory for it the connection ends.
func (r *Req) StreamJSON(contentType, before string, f Format, v any, after string) bool {
	s, err := f.Text(r.Context(), v)
	if err != nil {
		r.W.Abort(err)
		return false
	}
	return r.Stream(contentType, before+s+after)
}

// Watch is for a stream that may say nothing for long: its context ends when the client hangs up. The head must have
// gone, and nothing else is answered on the connection.
func (r *Req) Watch() context.Context {
	ctx, gone := context.WithCancel(r.Context())
	c := httpx.Conn(r.Request)
	r.W.Last()
	r.Sess.Go(func() {
		defer gone()
		_, _ = io.Copy(io.Discard, c)
	})
	return ctx
}

// Sleep waits, and reports whether the client is still there.
func (r *Req) Sleep(d time.Duration) bool { return Sleep(r.Context(), d) }

// Work takes about as long as something that has to be done, and reports whether it was. Every install has a speed of
// its own, and no two turns are alike: a delay that is always the same is as good to search for as a sentence.
func (r *Req) Work(d time.Duration) bool { return r.Sleep(r.takes(d)) }

func (r *Req) takes(d time.Duration) time.Duration {
	own := 0.65 + float64(r.M.Seed.Int("web/speed", 1000))/1100
	return time.Duration(float64(d) * own * (0.8 + 0.4*rand.Float64())) //nolint:gosec // not a secret
}

// Pace scales every pretended delay. Tests set it to 0.
var Pace = 1.0

// Sleep waits for d or the end of ctx, and reports which: true if the time passed.
func Sleep(ctx context.Context, d time.Duration) bool {
	if d = time.Duration(float64(d) * Pace); d <= 0 {
		return ctx.Err() == nil
	}
	defer budget.Away(ctx)()
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// Idle changes how long the connection may be silent: 0 for a terminal or a followed log, which nobody hangs up on.
func (r *Req) Idle(d time.Duration) { httpx.Conn(r.Request).SetIdle(d) }

// Log records an event on the request's session.
func (r *Req) Log(e event.Event) { r.Sess.Log(e) }

// Login records a credential, and reports whether it is right: the first one that a source tries for a user name is, and
// the only one. known are the accounts that the product has.
func (r *Req) Login(user, password, how string, known ...string) bool {
	ok := r.Deps.Access.Password(r.Sess.Src.Addr(), user, password, slices.Contains(known, user))
	r.Sess.Log(event.Event{Kind: event.Login, User: user, Password: password, UserAgent: r.UserAgent(),
		Data: map[string]any{"accepted": ok, "how": how}})
	return ok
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
	if _, err := io.WriteString(c, head); err != nil {
		return nil, nil, err
	}
	return c, brw.Reader, nil
}

// heavy is the size of a request that waits for its turn. What is made of one can be many times as large as it, and with
// a hundred at once there would be a hundred of that.
const heavy = 16 << 10

// Serve implements svc.Service.
func (a *App) Serve(ctx context.Context, c *svc.Conn) {
	c.Sess.SetPersona("linux")
	if a.Up != nil && !a.Up(c.Sess.Src.Addr()) {
		return // nothing listens there any more, as far as this source can tell
	}
	if a.GRPC != nil {
		c.SetIdle(a.Style.Wait.First)
		var two bool
		if c, two = httpx.Speaks(c, grpc.Preface); two {
			d := a.Deps.Seen(c.Sess.Src.Addr())
			hr := &http.Request{Method: http.MethodPost, URL: &url.URL{Path: "/"}, Header: http.Header{}}
			a.GRPC(&Req{kept: &budget.Meter{}, Request: hr.WithContext(ctx), App: a, Deps: d, M: d.Machine, Sess: c.Sess, Now: time.Now().UTC()}).Serve(ctx, c)
			return
		}
	}
	seen := map[string]bool{}
	s := &httpx.Server{Header: a.Headers, MaxBody: a.MaxBody, Quarantine: a.Deps.Quarantine, TLS: a.TLS, Old: a.Style.Old, Arrange: a.Style.arrange,
		BadRequest: []byte(a.Style.Bad), NoHost: a.Style.NoHost, Room: a.Room, Live: a.Live, Wait: a.Style.Wait, Chunk: a.Style.Chunk, Budget: a.Deps.Budget, Plain: a.Style.Plain}
	if s.Plain == nil {
		s.Plain = []byte("HTTP/1.0 400 Bad Request\r\n\r\nClient sent an HTTP request to an HTTPS server.\n")
	}
	if a.Style.Engine != nil {
		s.Engine = a.Style.Refusing()
	}
	s.Handler = func(res *httpx.Response, hr *http.Request) { a.answer(res, hr, c.Sess, seen) }
	s.Serve(ctx, c)
}

// Answer is for a server in front of the product, which hands a request on to it.
func (a *App) Answer(res *httpx.Response, hr *http.Request, sess *svc.Session) {
	a.answer(res, hr, sess, map[string]bool{})
}

func (a *App) answer(res *httpx.Response, hr *http.Request, sess *svc.Session, seen map[string]bool) {
	d := a.Deps.Seen(sess.Src.Addr())
	r := &Req{Request: hr, W: res, App: a, Deps: d, M: d.Machine, Sess: sess, Body: httpx.Body(hr), Now: time.Now().UTC(), kept: &budget.Meter{}}
	defer r.kept.Done(hr.Context())
	ua := strings.ToLower(r.UserAgent())
	if slices.ContainsFunc(scanners, func(s string) bool { return strings.Contains(ua, s) }) {
		res.Tag("scanner")
		r.Sess.Tag("scanner")
	}
	if !a.Anonymous {
		r.credentials(seen)
	}
	if len(r.Body) > heavy {
		ctx, leave := budget.Turn(r.Context())
		defer leave()
		res.Before(leave)
		r.Request = r.WithContext(ctx)
	}
	if a.Before != nil && !a.Before(r) {
		return
	}
	a.route(r)
	if a.After != nil {
		a.After(r)
	}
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
	if a.asset(r) || a.engine(r) {
		return
	}
	known := false
	for i := range a.Routes {
		x := &a.Routes[i]
		args, ok := match(x.Path, r.URL.Path)
		if !ok {
			continue
		}
		if x.Methods != "" && !a.Style.allows(x.Methods, r.Method) {
			known = true
			continue
		}
		r.args = args
		x.Do(r)
		return
	}
	switch {
	case known && a.WrongMethod != nil:
		a.WrongMethod(r)
	default:
		a.Missing(r)
	}
}

// engine answers what the server itself does, before it looks for a handler.
func (a *App) engine(r *Req) bool {
	expect := r.Header.Get("Expect")
	strange := expect != "" && !strings.EqualFold(expect, "100-continue")
	switch a.Style.Engine {
	case &httpx.Go:
		switch {
		case strange:
			r.W.Last()
			r.W.WriteHeader(http.StatusExpectationFailed)
		case r.Method == http.MethodOptions && r.URL.Path == "*":
			r.W.Set("Content-Length", "0")
		case r.Method == http.MethodConnect && r.URL.Path == "":
			r.URL.Path = "/"
			return false
		default:
			return false
		}
		return true
	case &httpx.Aiohttp:
		if strange {
			r.Text(http.StatusExpectationFailed, "Unknown Expect: "+expect)
			return true
		}
	}
	return false
}

func (s *Style) allows(methods, m string) bool {
	if m == http.MethodHead && !s.HeadApart {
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

// Key is the credential in a request's headers, without its scheme.
func (r *Req) Key() string {
	h := r.Header.Get("Authorization")
	if scheme, v, _ := strings.Cut(h, " "); strings.EqualFold(scheme, "bearer") || strings.EqualFold(scheme, "token") {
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
		if user+secret == "" || seen[k] || len(seen) > 256 || r.Claims(secret) != nil { // a session of ours is no guess
			return
		}
		seen[k] = true
		e := event.Event{Kind: event.Login, User: user, Password: secret, UserAgent: r.UserAgent(), Data: map[string]any{"accepted": r.App.Knows == nil || r.App.Knows(r, how, user, secret), "how": how}}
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
	if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		c := r.TLS.PeerCertificates[0]
		sum := sha256.Sum256(c.Raw)
		note(event.Cut(c.Subject.CommonName, 200), "SHA256:"+hex.EncodeToString(sum[:]), "client certificate")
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
	_ = jsonsize.Unmarshal(b, &m)
	return m
}

func or(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

// Uploads makes a Room of up to n bytes for PUT, POST and PATCH requests to paths that begin with one of prefixes, or
// hold one that begins with "*".
func Uploads(n int64, prefixes ...string) func(*http.Request) int64 {
	return func(r *http.Request) int64 {
		if r.Method == http.MethodPut || r.Method == http.MethodPost || r.Method == http.MethodPatch {
			for _, p := range prefixes {
				if part, any := strings.CutPrefix(p, "*"); strings.HasPrefix(r.URL.Path, p) || any && strings.Contains(r.URL.Path, part) {
					return n
				}
			}
		}
		return 0
	}
}

func date() string { return time.Now().UTC().Format(http.TimeFormat) }
