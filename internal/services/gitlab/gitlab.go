// Package gitlab is the git server of the pretend site. Only the pretend machines reach it, and what visitors tunnel
// through them. The token that lies about on the others opens it: its API lists the projects, their files and the
// variables of their pipelines, which are more bait, and git clones them and pushes to them. Everything a visitor changes
// is their own.
package gitlab

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"html"
	"io/fs"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/certs"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/git"
	"github.com/the-it-dept/honeypot/internal/httpx"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	site "github.com/the-it-dept/honeypot/internal/services/web"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

func init() { svc.Register("gitlab", New) }

const maxPush = 8 << 20 // bytes of a pack, and of what is in it

// server is the application behind both ports: nginx sends those who come to the first to the second.
type server struct {
	d        svc.Deps
	secure   *web.App
	plain    *web.App
	projects func() []*world.Project
	own      web.PerSource[own]
}

// own is what a source added, besides what it pushed.
type own struct {
	mu   sync.Mutex
	l    map[string][]web.O
	n    int
	size int               // of what is in l
	seen map[[32]byte]bool // credentials that were noted, as hashes: they may be long
}

// maxOwn is how many bytes a source may add. What comes after that is answered, but not kept.
const maxOwn = 256 << 10

func init() { world.Pushed = projects } // so that they are on the disk too

// projects are all repositories: those of the world, and the web site's.
func projects(m *identity.Machine, first *vfs.Tree) []*world.Project {
	l := world.Projects(m, first)
	name, files := site.SourceOf(m.Front())
	if !slices.ContainsFunc(l, func(p *world.Project) bool { return p.Path == name }) {
		b := world.Bait(m)
		ci, _ := world.SSHKey(m, "user/"+world.Staff(m)[2], "ci@git")
		r := git.Repo{Disk: files}
		_, id := r.Head()
		c, _ := r.Commit(id)
		l = append(l, &world.Project{ID: l[len(l)-1].ID + 2, Path: name, About: "The page in front of the API", Repo: r, Created: m.Installed.Add(20 * time.Hour), Active: c.Committer.At,
			Variables: []world.Variable{{Key: "REGISTRY_PASSWORD", Value: b.Registry, Masked: true}, {Key: "DB_PASSWORD", Value: b.DBPassword, Masked: true}, {Key: "SSH_PRIVATE_KEY", Value: ci, File: true}}})
	}
	return l
}

// New is the factory.
func New(d svc.Deps) (any, error) {
	s := &server{d: d}
	s.projects = sync.OnceValue(func() []*world.Project {
		main := box.Home(d)
		var first *vfs.Tree
		if main.Homes != nil {
			first = main.Homes.Base()
		}
		return projects(d.Machine, first)
	})
	style := web.Style{Order: []string{"Server", "Date", "Content-Type", "Content-Length", "Transfer-Encoding", "Connection", "*"}, Fixed: map[string]string{"Server": "nginx"}, Keep: [][2]string{{"Connection", "keep-alive"}},
		JSON: web.Compact, Bad: "HTTP/1.1 400 Bad Request\r\nServer: nginx\r\nDate: {date}\r\nContent-Type: text/html\r\nContent-Length: 150\r\nConnection: close\r\n\r\n" + httpx.NginxPage("nginx", 400)}
	plain := httpx.NginxPage("nginx", 497)
	style.Plain = []byte("HTTP/1.1 400 Bad Request\r\nServer: nginx\r\nDate: {date}\r\nContent-Type: text/html\r\nContent-Length: " + strconv.Itoa(len(plain)) + "\r\nConnection: close\r\n\r\n" + plain)
	s.secure = &web.App{Deps: d, Style: style, Anonymous: true, MaxBody: maxPush, TLS: web.TLSFor(d.Machine, certs.Site), Routes: []web.Route{web.On("", "/{all...}", s.answer)},
		Headers: [][2]string{{"X-Content-Type-Options", "nosniff"}, {"X-Frame-Options", "SAMEORIGIN"}, {"Strict-Transport-Security", "max-age=63072000"}, {"Referrer-Policy", "strict-origin-when-cross-origin"}}}
	s.plain = &web.App{Deps: d, Style: style, Anonymous: true, Routes: []web.Route{web.On("", "/{all...}", func(r *web.Req) {
		r.W.Set("Location", s.root()+r.URL.RequestURI())
		r.W.Send(301, "text/html", httpx.NginxPage("nginx", 301))
	})}}
	return s, nil
}

// Serve implements svc.Service. The site has one GitLab: a listener of the first machine leads to that on the git server.
func (s *server) Serve(ctx context.Context, c *svc.Conn) {
	if d := s.d; d.Machine.Role == "" && d.Homes != nil {
		if at := box.Peer(d, world.Peers(d.Machine)[world.Git].IP); at != nil {
			if x := box.Service(*at, "gitlab"); x != nil {
				x.Serve(ctx, c)
				return
			}
		}
	}
	if c.Sess.DstPort == 80 { // which only leads to the other
		s.plain.Serve(ctx, c)
		return
	}
	s.secure.Serve(ctx, c)
}

func (s *server) root() string { return "https://git." + s.d.Machine.Domain }

// who is the person whose token the bait is.
func who(m *identity.Machine) string { return world.Staff(m)[1] }

// in says whether a request has the token, by any of the ways that GitLab takes one, and notes what it has.
func (s *server) in(r *web.Req) bool {
	user, token := "", cmp.Or(r.Header.Get("Private-Token"), r.Q("private_token"), r.Q("access_token"))
	how := "private-token"
	if scheme, v, _ := strings.Cut(r.Header.Get("Authorization"), " "); token == "" && strings.EqualFold(scheme, "bearer") {
		token, how = strings.TrimSpace(v), "bearer"
	}
	if u, p, ok := r.BasicAuth(); ok && token == "" {
		user, token, how = u, p, "basic"
	}
	if token == "" {
		return false
	}
	o := s.own.For(r)
	o.mu.Lock()
	defer o.mu.Unlock()
	ok := token == world.Bait(s.d.Machine).GitLab || slices.ContainsFunc(o.l["tokens"], func(x web.O) bool { return x.Get("token") == token })
	if k := sha256.Sum256([]byte(user + "\x00" + token)); !o.seen[k] && len(o.seen) < 64 {
		if o.seen == nil {
			o.seen = map[[32]byte]bool{}
		}
		o.seen[k] = true
		r.Log(event.Event{Kind: event.Login, User: event.Cut(user, 300), Password: event.Cut(token, 1024), UserAgent: r.UserAgent(), Data: map[string]any{"accepted": ok, "how": how}})
	}
	return ok
}

var crockford = base32.NewEncoding("0123456789ABCDEFGHJKMNPQRSTVWXYZ").WithPadding(base32.NoPadding)

// ulid is an identifier that begins with the time.
func ulid(now time.Time) string {
	var b [20]byte // the time is 48 of 50 bits, so that each part is a whole number of digits
	binary.BigEndian.PutUint64(b[:], uint64(now.UnixMilli())<<14)
	_, _ = rand.Read(b[10:])
	return crockford.EncodeToString(b[:10])[:10] + crockford.EncodeToString(b[10:])
}

// answer sends a request to the API, to git or to the pages.
func (s *server) answer(r *web.Req) {
	id := ulid(r.Now)
	r.W.Set("X-Request-Id", id)
	r.W.Set("X-Runtime", fmt.Sprintf("0.%06d", 20000+r.Now.Nanosecond()/1000%90000))
	var at []string
	for x := range strings.SplitSeq(strings.Trim(r.URL.EscapedPath(), "/"), "/") { // a project's name has a slash in it, written as %2F
		p, err := url.PathUnescape(x)
		if err != nil || len(at) > 64 {
			r.JSON(400, web.O{"error", "Bad Request"})
			return
		}
		at = append(at, p)
	}
	switch {
	case len(at) > 1 && at[0] == "api" && at[1] == "v4":
		r.W.Set("X-Gitlab-Meta", `{"correlation_id":"`+id+`","version":"1"}`)
		s.api(r, at[2:])
	case len(at) > 1 && at[0] == "api":
		user := any(nil)
		if s.in(r) {
			user = web.O{"username", who(r.M), "name", who(r.M)}
		}
		r.JSON(200, web.O{"data", web.O{"currentUser", user}})
	case s.git(r):
	default:
		s.page(r, at)
	}
}

// page answers for what people see. Nobody has a password that lets them in.
func (s *server) page(r *web.Req, at []string) {
	p := "/" + strings.Join(at, "/")
	switch {
	case p == "/-/health":
		r.Text(200, "GitLab OK")
	case p == "/-/readiness" || p == "/-/liveness":
		r.JSON(200, web.O{"status", "ok"})
	case p == "/robots.txt":
		r.Text(200, "User-Agent: *\nDisallow: /autocomplete/users\nDisallow: /search\nDisallow: /admin\nDisallow: /profile\nDisallow: /users\nDisallow: /help\nDisallow: /api/v*\n")
	case p == "/oauth/token" || p == "/users/sign_in" && r.Method == http.MethodPost:
		f := r.Form()
		user, pass := cmp.Or(f.Get("user[login]"), f.Get("username")), cmp.Or(f.Get("user[password]"), f.Get("password"))
		r.Log(event.Event{Kind: event.Login, User: event.Cut(user, 300), Password: event.Cut(pass, 1024), UserAgent: r.UserAgent(), Data: map[string]any{"accepted": false, "how": "form"}})
		if p == "/oauth/token" {
			r.JSON(400, web.O{"error", "invalid_grant", "error_description", "The provided authorization grant is invalid, expired, revoked, does not match the redirection URI used in the authorization request, or was issued to another client."})
			return
		}
		r.HTML(200, s.signIn(r, "Invalid login or password."))
	case p == "/users/sign_in":
		r.HTML(200, s.signIn(r, ""))
	case p == "/users/sign_up", p == "/users/password/new", p == "/", p == "/explore", at[0] == "admin", at[0] == "help", at[0] == "dashboard", s.known(p):
		r.W.Set("Location", s.root()+"/users/sign_in")
		r.HTML(302, "<html><body>You are being <a href=\""+s.root()+"/users/sign_in\">redirected</a>.</body></html>")
	default: // it does not say whether there is such a project
		r.W.Set("Location", s.root()+"/users/sign_in")
		r.HTML(302, "<html><body>You are being <a href=\""+s.root()+"/users/sign_in\">redirected</a>.</body></html>")
	}
}

func (s *server) known(p string) bool {
	return slices.ContainsFunc(s.projects(), func(x *world.Project) bool { return strings.HasPrefix(p+"/", "/"+x.Path+"/") })
}

func (s *server) signIn(r *web.Req, wrong string) string {
	token := html.EscapeString(event.NewID() + event.NewID())
	r.W.Set("Set-Cookie", "_gitlab_session="+strings.ToLower(event.NewID()+event.NewID())+"; path=/; secure; HttpOnly; SameSite=None")
	if wrong != "" {
		wrong = "<div class=\"gl-alert gl-alert-danger\" role=\"alert\"><div class=\"gl-alert-body\">" + wrong + "</div></div>\n"
	}
	return "<!DOCTYPE html>\n<html class=\"html-devise-layout\" lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta content=\"width=device-width, initial-scale=1\" name=\"viewport\">\n<title>Sign in · GitLab</title>\n<meta name=\"csrf-param\" content=\"authenticity_token\" />\n<meta name=\"csrf-token\" content=\"" + token + "\" />\n<style>body{font:14px/1.5 sans-serif;color:#28272d;margin:0}main{max-width:26rem;margin:12vh auto}input{display:block;width:100%;box-sizing:border-box;padding:.5rem;margin:.25rem 0 1rem;border:1px solid #89888d;border-radius:4px}button{width:100%;padding:.5rem;border:0;border-radius:4px;background:#1f75cb;color:#fff}.gl-alert{background:#fcf1ef;padding:1rem;margin-bottom:1rem}</style>\n</head>\n<body class=\"login-page\" data-page=\"sessions:new\">\n<main>\n<h1>" + html.EscapeString(r.M.Story.Organisation) + " GitLab</h1>\n" + wrong +
		"<form id=\"new_user\" action=\"/users/sign_in\" accept-charset=\"UTF-8\" method=\"post\"><input type=\"hidden\" name=\"authenticity_token\" value=\"" + token + "\"><label for=\"user_login\">Username or primary email</label><input autocomplete=\"username\" type=\"text\" name=\"user[login]\" id=\"user_login\"><label for=\"user_password\">Password</label><input autocomplete=\"current-password\" type=\"password\" name=\"user[password]\" id=\"user_password\"><button type=\"submit\">Sign in</button></form>\n</main>\n</body>\n</html>\n"
}

// layer is a repository as a source sees it: what was there, below what it pushed, which lies in its files of the machine.
type layer struct {
	base git.Disk
	fs   *vfs.FS
	dir  string
}

var errGone = errors.New("no such file")

func (l layer) Read(n string) ([]byte, error) {
	if b, err := l.fs.ReadFile(l.dir + "/" + n); err == nil {
		if len(b) == 0 { // it was taken away
			return nil, errGone
		}
		return b, nil
	}
	return l.base.Read(n)
}

func (l layer) Write(n string, b []byte) error {
	p := l.dir + "/" + n
	if err := l.fs.MkdirAll(path.Dir(p), 0o750); err != nil {
		return err
	}
	return l.fs.WriteFile(p, b, pick[fs.FileMode](strings.HasPrefix(n, "objects/"), 0o444, 0o644))
}

func (l layer) Remove(n string) error { return l.Write(n, nil) }

func (l layer) List(dir string) []string {
	out := slices.Clone(l.base.List(dir))
	in, _ := l.fs.ReadDir(l.dir + "/" + dir)
	for _, i := range in {
		if n := i.Name + pick(i.Mode.IsDir(), "/", ""); !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return out
}

// repo is the repository of p for the source of r.
func (s *server) repo(r *web.Req, p *world.Project) git.Repo {
	h := sha256.Sum256([]byte(strconv.Itoa(p.ID)))
	x := hex.EncodeToString(h[:])
	f := s.d.Homes.For(shell.HomeKey(r.Sess.Src.Addr())).As(0, 0)
	return git.Repo{Disk: layer{p.Repo.Disk, f, "/var/opt/gitlab/git-data/repositories/@hashed/" + x[:2] + "/" + x[2:4] + "/" + x + ".git"}, Rest: func() error { return budget.Rest(r.Context()) }, Room: func(n int) bool {
		if n < 0 {
			r.Back(-n)
			return true
		}
		return r.Hold(n)
	}}
}

func pick[T any](b bool, x, y T) T {
	if b {
		return x
	}
	return y
}
