// Package web is the machine's web server: nginx in front of a sign-in page for the GPU cluster and of the many things
// bots go looking for. Whatever they send is recorded, whatever they try to run is run by the pretend shell, and a
// path nobody would expect to exist does not.
package web

import (
	"context"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/httpx"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
)

func init() {
	svc.Register("http", func(d svc.Deps) (any, error) { return New(d, false), nil })
	svc.Register("https", func(d svc.Deps) (any, error) { return New(d, true), nil })
}

// site is the pretend web server. After New nothing in it changes, so requests take no lock.
type site struct {
	d         svc.Deps
	m         *identity.Machine
	files     map[string]*file
	exact     map[string]func(*req)
	under     map[string]func(*req) // by first path segment: "/wp-admin/"
	challenge func(host, path string) (string, bool)
}

// New returns the service, over TLS or not.
func New(d svc.Deps, secure bool) svc.Service {
	s := &site{d: d, m: d.Machine, challenge: func(string, string) (string, bool) { return "", false }}
	if c, ok := d.TLS.(interface {
		HTTPChallenge(host, path string) (string, bool)
	}); ok { // the certificate manager's HTTP-01 answers
		s.challenge = c.HTTPChallenge
	}
	s.files = bait(d.Machine)
	s.routes()
	h := &httpx.Server{Handler: s.handle, Header: [][2]string{{"Server", serverName}, {"Date", ""}}, MaxBody: 2 << 20, Quarantine: d.Quarantine}
	if secure {
		h.TLS = d.TLS.Config()
	}
	return h
}

// req is a request being answered.
type req struct {
	s    *site
	w    *httpx.Response
	r    *http.Request
	path string // decoded and cleaned: no "." or "..", no doubled slashes
	form url.Values
	once sync.Once
	runs int
}

func (s *site) handle(w *httpx.Response, r *http.Request) {
	httpx.Conn(r).Sess.SetPersona("linux")
	q := &req{s: s, w: w, r: r}
	if body, ok := s.challenge(hostOf(r), r.URL.Path); ok {
		q.send(http.StatusOK, "text/plain", []byte(body))
		return
	}
	if r.Method == http.MethodConnect || r.URL.IsAbs() {
		q.proxy()
	}
	tags := q.inspect()
	q.capture()
	switch {
	case r.ProtoMajor != 1:
		q.fail(http.StatusHTTPVersionNotSupported)
		return
	case len(r.RequestURI) > 8<<10:
		q.fail(http.StatusRequestURITooLong)
		return
	case bigHeader(r.Header):
		q.close("400 Bad Request", errorPage("400 Request Header Or Cookie Too Large", "Request Header Or Cookie Too Large"))
		return
	}
	if q.exploit(tags) {
		return
	}
	p, ok := clean(r.URL.Path)
	if !ok {
		q.fail(http.StatusBadRequest)
		return
	}
	q.path = p
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodPost:
	case http.MethodPut, http.MethodDelete, http.MethodPatch:
		if !strings.HasPrefix(p, "/api/") && !strings.HasPrefix(p, "/manager/") {
			q.fail(http.StatusMethodNotAllowed)
			return
		}
	default:
		q.fail(http.StatusMethodNotAllowed)
		return
	}
	q.route()
}

func (q *req) route() {
	s, p := q.s, q.path
	if p == "/" {
		if to := s.byHost(hostOf(q.r)); to != "" {
			q.redirect(to)
			return
		}
	}
	if f := s.files[p]; f != nil {
		if q.r.Method == http.MethodPost {
			q.fail(http.StatusMethodNotAllowed)
			return
		}
		q.static(f)
		return
	}
	if h := s.exact[p]; h != nil {
		h(q)
		return
	}
	if i := strings.IndexByte(p[1:], '/'); i >= 0 {
		if h := s.under[p[:i+2]]; h != nil {
			h(q)
			return
		}
	} else if s.under[p+"/"] != nil {
		q.moved(p + "/")
		return
	}
	if q.uploaded() {
		return
	}
	q.fail(http.StatusNotFound)
}

// byHost sends the front page of a telling host name to the program the name promises.
func (s *site) byHost(host string) string {
	first, rest, ok := strings.Cut(host, ".")
	if !ok || rest == "" {
		return ""
	}
	switch first {
	case "jenkins", "ci", "build":
		return "/jenkins/"
	case "grafana", "metrics", "monitor", "monitoring":
		return "/grafana/"
	case "blog", "wp", "wordpress", "cms":
		return "/wp-login.php"
	case "mail", "owa", "webmail", "exchange", "outlook":
		return "/owa/"
	case "pma", "phpmyadmin", "mysql", "db":
		return "/phpmyadmin/"
	case "vpn", "sslvpn", "remote", "fortigate", "gw":
		return "/remote/login"
	case "tomcat":
		return "/manager/html"
	case "nacos", "solr", "druid", "geoserver":
		return "/" + first + "/"
	case "api":
		return "/swagger.json"
	case "backup", "backups", "files":
		return "/backup/"
	}
	return ""
}

func hostOf(r *http.Request) string {
	h := strings.ToLower(r.Host)
	if i := strings.LastIndexByte(h, ':'); i >= 0 && !strings.HasSuffix(h, "]") {
		h = h[:i]
	}
	return h
}

func bigHeader(h http.Header) bool {
	for k, l := range h {
		for _, v := range l {
			if len(k)+len(v)+4 > 8<<10 {
				return true
			}
		}
	}
	return false
}

// clean resolves a path as nginx does. ok is false for one that climbs above the root or holds a NUL, which nginx
// calls a bad request.
func clean(p string) (_ string, ok bool) {
	if p == "" || p[0] != '/' || strings.IndexByte(p, 0) >= 0 {
		return "", false
	}
	depth := 0
	for _, s := range strings.Split(p, "/") {
		switch s {
		case "", ".":
		case "..":
			if depth--; depth < 0 {
				return "", false
			}
		default:
			depth++
		}
	}
	c := path.Clean(p)
	if c != "/" && (strings.HasSuffix(p, "/") || strings.HasSuffix(p, "/.") || strings.HasSuffix(p, "/..")) {
		c += "/"
	}
	return c, true
}

// values returns the fields of the query and of the body: a form, multipart text fields, or the top level of a JSON
// object. The body's come first.
func (q *req) values() url.Values {
	q.once.Do(func() {
		q.form = url.Values{}
		q.body(q.form)
		qs, _ := url.ParseQuery(q.r.URL.RawQuery)
		for k, v := range qs {
			q.form[k] = append(q.form[k], v...)
		}
	})
	return q.form
}

// get returns the first of the named fields that is there.
func (q *req) get(names ...string) string {
	v := q.values()
	for _, n := range names {
		if l := v[n]; len(l) > 0 {
			return l[0]
		}
	}
	return ""
}

// login records the credentials in the request. Any will do. ok is false if there are none.
func (q *req) login() (user string, ok bool) {
	user = q.get("username", "user", "log", "email", "login", "j_username", "pma_username", "loginUsername", "uname", "usr", "name", "account", "userid")
	pass := q.get("password", "pass", "pwd", "passwd", "psd", "j_password", "pma_password", "loginPassword", "passwordText", "credential", "secretkey", "psw")
	if user == "" && pass == "" {
		return "", false
	}
	q.credential(user, pass)
	return user, true
}

func (q *req) credential(user, pass string) {
	httpx.Log(q.r, event.Event{Kind: event.Login, User: user, Password: pass, Host: q.r.Host, Path: q.r.URL.Path, UserAgent: q.r.UserAgent(), Data: map[string]any{"accepted": true}})
}

// basic asks for basic authentication, and takes whatever is given.
func (q *req) basic(realm, page string) (user string, ok bool) {
	user, pass, ok := q.r.BasicAuth()
	if !ok {
		q.dynamic(http.StatusUnauthorized, "text/html;charset=ISO-8859-1", page, "WWW-Authenticate", `Basic realm="`+realm+`"`)
		return "", false
	}
	q.credential(user, pass)
	return user, true
}

// run gives an attacker's command to the pretend shell, as the web server's user, and returns what it printed.
// One request gets 16 commands, however many times its PHP asks.
func (q *req) run(cmd string) string {
	if q.runs++; q.runs > 16 {
		return ""
	}
	c := httpx.Conn(q.r)
	q.webroot()
	ctx, cancel := context.WithTimeout(q.r.Context(), 20*time.Second)
	defer cancel()
	out := &capped{max: 256 << 10}
	shell.New(shell.Options{Deps: q.s.d, Sess: c.Sess, User: "www-data", Stdout: out, Stderr: &capped{}, OnCommand: func(e *event.Event) bool {
		e.Data["via"] = q.r.URL.Path
		return true
	}}).Run(ctx, cmd)
	return out.String()
}

// capped keeps the first max bytes written to it and refuses the rest, which ends the command that writes them.
type capped struct {
	mu  sync.Mutex
	b   strings.Builder
	max int
}

func (c *capped) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.max == 0 {
		return len(p), nil // a sink
	}
	n := min(len(p), c.max-c.b.Len())
	c.b.Write(p[:n])
	if n < len(p) {
		return n, http.ErrBodyNotAllowed
	}
	return n, nil
}

func (c *capped) String() string { c.mu.Lock(); defer c.mu.Unlock(); return c.b.String() }

// proxy records an attempt to use the server as an open proxy. nginx takes the path and ignores the rest, and so does
// this; the connection is never made.
func (q *req) proxy() {
	c := httpx.Conn(q.r)
	c.Sess.Tag("proxy-abuse")
	target := q.r.URL.String()
	if q.r.Method == http.MethodConnect {
		target = q.r.Host
	}
	c.Sess.Log(event.Event{Kind: event.Forward, Method: q.r.Method, Host: q.r.Host, UserAgent: q.r.UserAgent(), Data: map[string]any{"target": target}})
}
