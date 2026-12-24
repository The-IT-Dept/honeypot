// Package web is the machine's web server: nginx in front of a sign-in page for the GPU cluster, and of a few of the many
// programs bots go looking for. Which they are is up to the install. Whatever is sent is recorded, whatever such a
// program can be made to run is run by the pretend shell, and a path that nothing here has is nginx's to refuse.
package web

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/httpx"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
)

func init() {
	svc.Register("http", func(d svc.Deps) (any, error) { return New(d, false), nil })
	svc.Register("https", func(d svc.Deps) (any, error) { return New(d, true), nil })
}

// site is the pretend web server. After New nothing in it changes but its notes, so requests take no lock.
type site struct {
	d         svc.Deps
	m         *identity.Machine
	k         secrets
	files     map[string]*file
	dirs      map[string]bool // directories with files in them: "/.git/"
	own       own
	products  []product
	staff     []string // names that the pages know
	notes     notes
	challenge func(host, path string) (string, bool)
}

// product is a program the server may have. It is there where the install's story says so; elsewhere its paths are
// nginx's to refuse, and what was tried is recorded all the same.
type product struct {
	name  string
	on    func(port uint16) bool // in place of the story's word
	front func(*req)             // the front page, where the program has the port to itself
	first func(*req) bool        // sees each request before any path is looked up, and may answer it
	exact map[string]func(*req)  // by path
	under map[string]func(*req)  // by the beginning of the path, up to a slash: "/wp-admin/"
}

func (s *site) has(p *product, port uint16) bool {
	if p.on != nil {
		return p.on(port)
	}
	return s.m.Story.HasOn(p.name, port)
}

const (
	inMemory = 2 << 20  // of a request's body, for most
	largest  = 32 << 20 // of a file sent, which has to be unpacked
)

// New returns the service, over TLS or not.
func New(d svc.Deps, secure bool) svc.Service {
	s := newSite(d)
	if c, ok := d.TLS.(interface {
		HTTPChallenge(host, path string) (string, bool)
	}); ok { // the certificate manager's HTTP-01 answers
		s.challenge = c.HTTPChallenge
	}
	h := &httpx.Server{Handler: s.handle, Nginx: serverName, Refused: func(r *http.Request, _ int) { (&req{s: s, r: r}).notice() }, Header: [][2]string{{"Server", serverName}, {"Date", ""}},
		MaxBody: inMemory, Largest: largest, Budget: d.Budget, Quarantine: d.Quarantine, Room: func(r *http.Request) int64 {
			if r.Method == http.MethodPut || strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/") {
				return largest
			}
			return 0
		}}
	if secure {
		h.TLS = d.TLS.Config()
	}
	return h
}

func newSite(d svc.Deps) *site {
	s := &site{d: d, m: d.Machine, k: secretsOf(d.Machine), challenge: func(string, string) (string, bool) { return "", false }}
	for _, a := range world.Accounts(s.m) {
		if strings.HasSuffix(a.Shell, "bash") {
			s.staff = append(s.staff, a.Name)
		}
	}
	s.own = s.ownPages()
	s.files, s.dirs = s.bait(), map[string]bool{}
	for p := range s.files {
		for i, c := range p[1:] {
			if c == '/' && s.files[p].product == "" {
				s.dirs[p[:i+2]] = true
			}
		}
	}
	s.products = []product{s.portal(), s.php(), s.wordpress(), s.phpMyAdmin(), s.laravel(), s.thinkPHP(), s.phpUnit(), s.phpCGI(), s.nextJS(), s.vite(), s.graphQL(),
		s.spring(), s.nacos(), s.druid(), s.solr(), s.geoServer(), s.tomcat(), s.webLogic(), s.jenkins(), s.skyWalking(), s.fortiGate(), s.owa(), s.apacheStatus(), s.grafana(),
		s.hnap(), s.netgear(), s.tbk(), s.vacron(), s.jaws(), s.dlinkNAS(), s.luci(), s.boa(), s.gpon()}
	return s
}

// choose picks n of l for this install. With all the bait it is all of them; the first is the one links go to.
func (s *site) choose(label string, n int, l ...string) []string {
	if s.m.Story.AllBait() {
		return l
	}
	out := make([]string, 0, n)
	for _, i := range s.m.Seed.Rand("web/choose/" + label).Perm(len(l))[:n] {
		out = append(out, l[i])
	}
	return out
}

// req is a request being answered.
type req struct {
	s    *site
	w    *httpx.Response
	r    *http.Request
	port uint16
	path string // decoded and cleaned: no "." or "..", no doubled slashes
	form url.Values
	once sync.Once
	runs int // commands
	kept int // files
}

func (s *site) handle(w *httpx.Response, r *http.Request) {
	sess := httpx.Conn(r).Sess
	sess.SetPersona("linux")
	q := &req{s: s, w: w, r: r, port: sess.DstPort}
	if body, ok := s.challenge(hostOf(r), r.URL.Path); ok {
		q.send(http.StatusOK, "text/plain", []byte(body))
		return
	}
	q.notice()
	p, ok := httpx.CleanPath(r.URL.Path)
	if !ok { // it climbs out of the root
		q.fail(http.StatusBadRequest)
		return
	}
	q.path = p
	here := make([]*product, 0, 8)
	for i := range s.products {
		if p := &s.products[i]; s.has(p, q.port) {
			here = append(here, p)
		}
	}
	for _, p := range here {
		if p.first != nil && p.first(q) {
			return
		}
	}
	if m := r.Method; m != http.MethodGet && m != http.MethodHead && m != http.MethodPost {
		q.fail(http.StatusMethodNotAllowed)
		return
	}
	q.route(here)
}

// notice records what a request is after, and what it brings.
func (q *req) notice() {
	if q.r.Method == http.MethodConnect || q.r.URL.IsAbs() {
		q.proxy()
	}
	q.inspect()
	q.capture()
}

func (q *req) route(here []*product) {
	s, p := q.s, q.path
	if p == "/" {
		if to := s.byHost(hostOf(q.r), q.port); to != "" {
			q.redirect(to)
			return
		}
		for _, x := range here {
			if x.front != nil {
				x.front(q)
				return
			}
		}
	}
	if f := s.files[p]; f != nil && (f.product == "" || s.m.Story.HasOn(f.product, q.port)) {
		if q.r.Method == http.MethodPost {
			q.fail(http.StatusMethodNotAllowed)
			return
		}
		q.static(f)
		return
	}
	if strings.HasSuffix(p, ".php") && q.uploaded() { // it may stand in place of a page of ours
		return
	}
	for _, x := range here {
		if h := x.exact[p]; h != nil {
			h(q)
			return
		}
	}
	if q.uploaded() {
		return
	}
	for i := len(p) - 1; i > 0; i-- { // the longest first
		if p[i] != '/' {
			continue
		}
		for _, x := range here {
			if h := x.under[p[:i+1]]; h != nil {
				h(q)
				return
			}
		}
	}
	for _, x := range here {
		if x.under[p+"/"] != nil || x.exact[p+"/"] != nil {
			q.moved(p + "/")
			return
		}
	}
	switch {
	case s.dirs[p+"/"]:
		q.moved(p + "/")
	case s.dirs[p] && p == "/backup/":
		q.backups()
	case s.dirs[p]:
		q.fail(http.StatusForbidden)
	default:
		q.fail(http.StatusNotFound)
	}
}

// byHost sends the front page of a telling host name to the program the name promises, if it is there.
func (s *site) byHost(host string, port uint16) string {
	first, rest, ok := strings.Cut(host, ".")
	if !ok || rest == "" {
		return ""
	}
	for _, l := range [][3]string{{"jenkins ci build", "jenkins", "/jenkins/"}, {"grafana metrics monitor monitoring", "grafana", "/grafana/"}, {"blog wp wordpress cms", "wordpress", "/wp-login.php"},
		{"mail owa webmail exchange outlook", "owa", "/owa/"}, {"pma phpmyadmin mysql db", "phpmyadmin", "/phpmyadmin/"}, {"vpn sslvpn remote fortigate gw", "fortigate", "/remote/login"},
		{"tomcat", "tomcat", "/manager/html"}, {"nacos", "nacos", "/nacos/"}, {"solr", "solr", "/solr/"}, {"druid", "druid", "/druid/"}, {"geoserver", "geoserver", "/geoserver/"}} {
		if slices.Contains(strings.Fields(l[0]), first) && s.m.Story.HasOn(l[1], port) {
			return l[2]
		}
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

// run gives an attacker's command to the pretend shell, as the web server's user, and returns what it printed.
func (q *req) run(cmd string) string { out, _ := q.runAs("www-data", cmd); return out }

// runAs is run for a program that has another user. One request gets 16 commands, however many times its PHP asks.
func (q *req) runAs(user, cmd string) (string, int) {
	if q.runs++; q.runs > 16 || cmd == "" {
		return "", 1
	}
	c := httpx.Conn(q.r)
	q.webroot()
	ctx, cancel := context.WithTimeout(q.r.Context(), 20*time.Second)
	defer cancel()
	out := &capped{max: 256 << 10}
	status := shell.New(shell.Options{Deps: q.s.d, Sess: c.Sess, User: user, Stdout: out, Stderr: &capped{}, OnCommand: func(e *event.Event) bool {
		e.Data["via"] = q.r.URL.Path
		return true
	}}).Run(ctx, cmd)
	return out.String(), status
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
