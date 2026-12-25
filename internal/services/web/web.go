// Package web is the machine's web server: nginx, or Caddy where there is HTTPS, in front of a sign-in page for the GPU cluster, and of a few of the many
// programs bots go looking for. Which they are is up to the install. Whatever is sent is recorded, whatever such a
// program can be made to run is run by the pretend shell, and a path that nothing here has is nginx's to refuse.
package web

import (
	"cmp"
	"context"
	"maps"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/certs"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/httpx"
	"github.com/the-it-dept/honeypot/internal/identity"
	ai "github.com/the-it-dept/honeypot/internal/services/ai/web"
	controllers "github.com/the-it-dept/honeypot/internal/services/bmc"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/story"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/bmc"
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
	others    map[string]func() string // files that one name of the server has and another has not
	dirs      map[string]place         // directories with files in them, and where: "/.git/"
	own       own
	skin      *skin
	products  []product
	known     sync.Map // the scripts of a product, by its name
	cloned    sync.Once
	work      *repo    // what the site was deployed from
	caddy     bool     // in place of nginx
	staff     []string // names that the pages know
	notes     notes
	wpOnce    sync.Once
	old       []*wpPlugin // the plugins of the blog that are behind
	challenge func(host, path string) (string, bool)
	only      string // the one product there is, on a site that a name chose
	variants  variants
	programs  map[string]*program // made when a name first asks for one
	made      sync.Once
	// controllers are the management controllers that answer to a name of their own, by maker.
	controllers sync.Map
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
	s := newSite(d, secure || world.Secured())
	if c, ok := d.TLS.(interface {
		HTTPChallenge(host, path string) (string, bool)
	}); ok { // the certificate manager's HTTP-01 answers
		s.challenge = c.HTTPChallenge
	}
	h := &httpx.Server{Handler: s.handle, Nginx: serverName, Refused: func(r *http.Request, _ int) { (&req{s: s, r: r}).notice() }, Header: [][2]string{{"Server", serverName}, {"Date", ""}},
		MaxBody: inMemory, Largest: largest, Budget: d.Budget, Quarantine: d.Quarantine, Room: func(r *http.Request) int64 {
			if s.controller(hostOf(r)) != nil { // firmware
				return largest
			}
			if r.Method == http.MethodPut || strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/") || s.passes(r) {
				return largest
			}
			return 0
		}}
	if s.caddy {
		s.behindCaddy(h)
	}
	if secure {
		h.TLS = certs.Caddy(d.TLS)
	}
	return h
}

func newSite(d svc.Deps, caddy bool) *site {
	s := &site{d: d, caddy: caddy, m: d.Machine, k: secretsOf(d.Machine), challenge: func(string, string) (string, bool) { return "", false }}
	for _, a := range world.Accounts(s.m) {
		if strings.HasSuffix(a.Shell, "bash") {
			s.staff = append(s.staff, a.Name)
		}
	}
	s.own, s.skin = s.ownPages(), newSkin(s.m.Seed)
	s.files, s.dirs = s.bait(), map[string]place{}
	maps.Copy(s.files, s.cmsFiles())
	for p := range s.files {
		for i, c := range p[1:] {
			if c == '/' && s.files[p].product == "" {
				s.dirs[p[:i+2]] |= s.files[p].place
			}
		}
	}
	s.products = []product{s.portal(), s.php(), s.wordpress(), s.phpMyAdmin(), s.laravel(), s.thinkPHP(), s.phpUnit(), s.phpCGI(), s.drupal(), s.joomla(), s.craft(), s.nextJS(), s.vite(), s.graphQL(),
		s.spring(), s.nacos(), s.druid(), s.solr(), s.geoServer(), s.tomcat(), s.webLogic(), s.jenkins(), s.skyWalking(), s.ofbiz(), s.teamCity(), s.metabase(), s.struts(), s.fortiGate(), s.owa(), s.f5(), s.apacheStatus(), s.grafana(),
		s.hnap(), s.netgear(), s.tbk(), s.vacron(), s.jaws(), s.dlinkNAS(), s.luci(), s.boa(), s.gpon(), s.ethereum()}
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
	by   string   // the program that answers, of world.RunsOn's
	head []string // that the program puts in every answer
	// ctype is what the program calls a page of its own, if not htmlType.
	ctype string
	path  string // decoded and cleaned: no "." or "..", no doubled slashes
	form  url.Values
	once  sync.Once
	runs  int               // commands
	kept  int               // files
	dir   string            // where commands run, if not in the root of the site
	vars  map[string]string // of the program that runs them, if it has any of its own

	marks []string // the names and the numbers of the holes that it is for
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
	if a := s.controller(hostOf(r)); a != nil && r.Method != http.MethodConnect && !r.URL.IsAbs() {
		a.Answer(w, r, sess)
		return
	}
	if s.caddy && r.Method == http.MethodConnect { // Caddy ends the connection, which net/http by itself does not
		w.Last()
	}
	if s.caddy && len(r.Method) > 32 {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if s.caddy && r.Host == "" && r.ProtoMinor > 0 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if r.Method != http.MethodConnect && !r.URL.IsAbs() && q.byName() {
		return
	}
	s = q.s // the name may have chosen another
	p, ok := httpx.CleanPath(r.URL.Path)
	if !ok && s.caddy { // there is no such file, and that is that
		q.fail(http.StatusNotFound)
		return
	}
	if !ok { // it climbs out of the root
		q.fail(http.StatusBadRequest)
		return
	}
	q.path = p
	here := s.on(q.port)
	if q.exhausted(here) {
		return
	}
	for _, p := range here {
		if q.by = world.RunsOn(s.m, p.name, q.port); p.first != nil && p.first(q) {
			return
		}
	}
	q.by = ""
	if m := r.Method; m != http.MethodGet && m != http.MethodHead && m != http.MethodPost && !q.minds(here) {
		if q.refused(here) {
			return
		}
		if s.caddy && !q.hasFile() {
			q.fail(http.StatusNotFound)
			return
		}
		q.fail(http.StatusMethodNotAllowed)
		return
	}
	q.route(here)
}

// hasFile reports whether the web server itself has something at the path, which it gives to GET and HEAD only.
func (q *req) hasFile() bool {
	return q.at() != nil || (q.path == "/" || q.path == "/index.html") && q.s.welcomes(q.port)
}

// minds reports whether a program answers here that looks at the method itself, or never does: to WordPress an OPTIONS is
// a request like any other.
func (q *req) minds(here []*product) bool {
	if q.hasFile() {
		return false
	}
	for _, x := range here {
		if x.name == world.Geth && x.exact[q.path] != nil {
			return true
		}
		if !story.OwnsSite(x.name) && x.name != "phpmyadmin" && x.name != "php" && x.name != "thinkphp" {
			continue
		}
		if q.path == "/" && x == frontOf(here) || x.exact[q.path] != nil {
			return true
		}
		for u := range x.under {
			if strings.HasPrefix(q.path, u) {
				return true
			}
		}
	}
	return false
}

// refused is how the site's own program answers a method that its pages are not for, where it is asked at all: Next.js in
// the words of 15.4, and another in those it has for its API.
func (q *req) refused(here []*product) bool {
	x, st := frontOf(here), q.s.m.Story
	if x == nil || x.name != "portal" || st.AllBait() || q.hasFile() {
		return false
	}
	if q.path == "/" && !q.s.appFront(q.port) && world.WebFront(q.s.m) != http.StatusFound || q.path != "/" && x.exact[q.path] == nil || q.path == q.s.own.Files+"/" {
		return false
	}
	q.by = world.RunsOn(q.s.m, x.name, q.port)
	if st.HasOn("nextjs", q.port) {
		q.send(http.StatusMethodNotAllowed, "", []byte("Method Not Allowed"), "Vary", flightVary, "Allow", http.MethodGet, "Allow", http.MethodHead)
		return true
	}
	q.no(http.StatusMethodNotAllowed, notAllowed, "Allow", "GET, HEAD")
	return true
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
	if i := strings.Index(p, ".php/"); i > 0 && s.caddy { // what comes after is for the script
		p = p[:i+4]
		q.path = p
	}
	if p == "/" {
		if to := begins[s.only]; to != "" {
			q.by = world.RunsOn(s.m, s.only, q.port)
			q.redirect(to)
			return
		}
		for _, x := range here {
			if x.front != nil {
				q.by = world.RunsOn(s.m, x.name, q.port)
				x.front(q)
				return
			}
		}
	}
	if f := q.at(); f != nil {
		if q.r.Method == http.MethodPost {
			q.fail(http.StatusMethodNotAllowed)
			return
		}
		q.static(f)
		if c := httpx.Conn(q.r); c != nil && q.r.Method == http.MethodGet {
			c.Sess.SentPacked(f.body)
			if packed.MatchString(p) {
				httpx.Took(q.r, s.m.Hostname+p, len(f.body))
			}
		}
		return
	}
	if strings.HasSuffix(p, ".php") && q.uploaded() { // it may stand in place of a page of ours
		return
	}
	for _, x := range here {
		if h := x.exact[p]; h != nil {
			q.by = world.RunsOn(s.m, x.name, q.port)
			h(q)
			return
		}
	}
	if q.uploaded() || q.scripted(here) {
		return
	}
	for i := len(p) - 1; i > 0; i-- { // the longest first
		if p[i] != '/' {
			continue
		}
		for _, x := range here {
			if h := x.under[p[:i+1]]; h != nil {
				q.by = world.RunsOn(s.m, x.name, q.port)
				h(q)
				return
			}
		}
	}
	for _, x := range here {
		if s.caddy && s.ofRoot(p+"/") { // a directory without a page, which Caddy has no word for
			break
		}
		if x.under[p+"/"] != nil || x.exact[p+"/"] != nil {
			if q.by = world.RunsOn(s.m, x.name, q.port); x.name == "wordpress" && !strings.HasPrefix(p, "/wp-") { // no directory, but one of its permalinks
				q.wpTo(p + "/")
				return
			}
			q.moved(p + "/")
			return
		}
	}
	q.by = ""
	switch {
	case s.alone():
		if q.by = world.RunsOn(s.m, s.only, q.port); s.only == "owa" {
			q.dynamic(http.StatusNotFound, "text/html", iisMissing)
			return
		}
		q.fail(http.StatusNotFound)
	case s.caddy: // its file server lists nothing, and has no word for a directory
		q.fail(http.StatusNotFound)
	case s.dirs[p+"/"]&placeOf(q.port) != 0:
		q.moved(p + "/")
	case s.dirs[p]&placeOf(q.port) != 0 && p == "/backup/":
		q.backups()
	case s.dirs[p]&placeOf(q.port) != 0:
		q.fail(http.StatusForbidden)
	default:
		q.fail(http.StatusNotFound)
	}
}

// scripted answers for a script that lies in the root with nothing to say when it is asked for by itself, and for the
// directories that php_fastcgi finds an index.php in.
func (q *req) scripted(here []*product) bool {
	if !q.s.caddy {
		return false
	}
	if q.path == "/index.html" && q.s.welcomes(q.port) {
		q.front()
		return true
	}
	for _, x := range here {
		if world.RunsOn(q.s.m, x.name, q.port) != world.PHP {
			continue
		}
		at := q.path
		if strings.HasSuffix(at, "/") {
			at += "index.php"
		}
		switch {
		case x.exact[q.path] != nil || x.under[q.path] != nil || x.name == "phpmyadmin" && x.under[path.Dir(q.path)+"/"] != nil:
		case q.s.script(x, q.path+"/index.php"):
			q.w.Set("Location", (&url.URL{Path: "./" + path.Base(q.path) + "/", RawQuery: q.r.URL.RawQuery}).String())
			q.w.WriteHeader(http.StatusPermanentRedirect)
			return true
		case q.s.script(x, at):
			switch q.by = world.PHP; {
			case x.name == "thinkphp":
				x.front(q)
			case at == "/public/index.php":
				q.redirect("/login")
			case strings.HasPrefix(at, "/wp-content/themes/"+q.s.theme()): // it calls what only WordPress has
				q.dynamic(http.StatusInternalServerError, "text/html; charset=UTF-8", "")
			default:
				q.html("")
			}
			return true
		}
	}
	return false
}

// controller is the management controller whose name was asked for, which the web server passes on to, or nil.
func (s *site) controller(host string) *ai.App {
	first, rest, ok := strings.Cut(host, ".")
	if !ok || rest == "" {
		return nil
	}
	maker := map[string]string{"bmc": bmc.NVIDIA, "ipmi": bmc.NVIDIA, "oob": bmc.NVIDIA, "idrac": bmc.Dell, "drac": bmc.Dell, "ilo": bmc.HPE, "xcc": bmc.Lenovo, "supermicro": bmc.Supermicro}[first[strings.LastIndexByte(first, '-')+1:]]
	if maker == "" {
		return nil
	}
	if a, ok := s.controllers.Load(maker); ok {
		return a.(*ai.App)
	}
	a, _ := s.controllers.LoadOrStore(maker, controllers.App(s.d, bmc.By(s.m, maker)))
	return a.(*ai.App)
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
		qs := httpx.Query(q.r)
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
	out, status, _ := q.shell(user, cmd, 20*time.Second, maxOut, false)
	return out, status
}

// maxOut is how much of what a command prints is kept.
const maxOut = 256 << 10

// serve is run for a program that systemd started, which works in / as the user of its unit.
func (q *req) serve(cmd string) string {
	q.dir = "/"
	return q.run(cmd)
}

// start is for a program that does not wait for its commands: it gets what they say at once, and they go on without it.
func (q *req) start(cmd string) (string, int) { return q.startAs("www-data", cmd) }

func (q *req) startAs(user, cmd string) (string, int) {
	out, status, _ := q.shell(user, cmd, 300*time.Millisecond, maxOut, true)
	return out, status
}

// shell gives a command to the pretend shell and says how it ended: why is the name of the error where it took too long
// or said too much.
func (q *req) shell(user, cmd string, wait time.Duration, most int, stays bool) (said string, status int, why string) {
	if q.runs++; q.runs > 16 || cmd == "" {
		return "", 1, ""
	}
	c := httpx.Conn(q.r)
	q.webroot()
	ctx, cancel := context.WithTimeout(q.r.Context(), wait)
	defer cancel()
	out := &capped{max: most}
	status = shell.New(shell.Options{Deps: q.s.d, Sess: c.Sess, User: user, Dir: cmp.Or(q.dir, root), Env: q.vars, Stays: stays, Stdout: out, Stderr: &capped{}, OnCommand: func(e *event.Event) bool {
		e.Data["via"] = q.r.URL.Path
		for _, t := range q.marks {
			if !slices.Contains(e.Tags, t) {
				e.Tags = append(e.Tags, t)
			}
		}
		return true
	}}).Run(ctx, cmd)
	switch said = out.String(); {
	case out.full:
		why = "ENOBUFS"
	case ctx.Err() != nil && q.r.Context().Err() == nil:
		why = "ETIMEDOUT"
	}
	return said, status, why
}

// capped keeps the first max bytes written to it and refuses the rest, which ends the command that writes them.
type capped struct {
	mu   sync.Mutex
	b    strings.Builder
	max  int
	full bool // somebody wrote more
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
		c.full = true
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
