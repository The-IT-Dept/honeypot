// Package bmc is the web interface and the Redfish API of a server's management controller: the small computer on the
// board that turns the server on and off, and that goes on when it is off. This machine's is that of NVIDIA's DGX; the
// servers round it have those of Dell, HPE, Supermicro and Lenovo.
package bmc

import (
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/certs"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world/bmc"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

func init() {
	svc.Register("bmc", New)
	bmc.Web = func(d svc.Deps, u bmc.Unit) svc.Service { return App(d, u) }
}

// New makes the service. Options:
//
//	make  whose controller it is: nvidia (the default, this machine's own), dell, hpe, supermicro or lenovo, each of
//	      which is that of another server of the cluster
func New(d svc.Deps) (any, error) {
	maker := bmc.NVIDIA
	for k, v := range d.Options {
		if k != "make" {
			return nil, fmt.Errorf("bmc: option %s: is not an option", k)
		}
		if !slices.Contains(bmc.Makes, v) {
			return nil, fmt.Errorf("bmc: option %s: %q: %w", k, v, errors.New("is not one of "+strings.Join(bmc.Makes, ", ")))
		}
		maker = v
	}
	return App(d, bmc.By(d.Machine, maker)), nil
}

// host is the controller of one server, with what its maker's differs in.
type host struct {
	u     bmc.Unit
	d     svc.Deps
	dia   dialect
	known web.PerSource[last]
}

// last is the login that a source used in its last request without a session, which is not told of each time.
type last struct {
	sync.Mutex
	m map[[32]byte]time.Time // by a hash, since what a client sends may be long
}

// again reports whether the login has been told of in the last minutes.
func (l *last) again(k string) bool {
	l.Lock()
	defer l.Unlock()
	now, sum := time.Now(), sha256.Sum256([]byte(k))
	old := now.Sub(l.m[sum]) < 10*time.Minute
	if l.m == nil || len(l.m) > 32 {
		l.m = map[[32]byte]time.Time{}
	}
	l.m[sum] = now
	return old
}

// request is a request to a controller, and who makes it.
type request struct {
	*web.Req
	h    *host
	c    bmc.Controller
	user string
	role string
	via  string // the hole that somebody came through without a login
}

func (r *request) admin() bool { return r.role == "Administrator" }

// dialect is how a maker's controller differs from the others.
type dialect struct {
	style web.Style
	heads [][2]string
	// The names of the only system, chassis and manager in Redfish, and the prefix of its messages.
	system, chassis, manager, messages string
	version, service                   string
	cookies                            []string
	// routes are the pages, before those that all have.
	routes func(h *host) []web.Route
	// passes says whether a request gets in without a login, and by which hole.
	passes func(r *request) string
	cert   pkix.Name
	common string
}

// App is the web server of a controller.
func App(d svc.Deps, u bmc.Unit) *web.App {
	bmc.Unlock(d.Machine, d.Access)
	h := &host{u: u, d: d, dia: dialects[u.Make](d.Machine, u)}
	h.known.Max = 256
	a := &web.App{Deps: d, Style: h.dia.style, Headers: h.dia.heads, Anonymous: true, MaxBody: 1 << 20,
		Room: web.Uploads(64<<20, "/redfish/v1/UpdateService", "/cgi/firmware_upload", "/cgi/oem_firmware_upload", "/api/maintenance/", "/cgi-bin/", "/sysmgmt/", "/data", "/upload", "/html/", "/json/"),
		TLS:  certificate(d.Machine, u, h.dia).Config()}
	red := func(do func(*request)) web.Handler { return h.on(do) }
	a.Routes = append(h.dia.routes(h),
		web.On("", "/redfish", red((*request).versions)), web.On("", "/redfish/", red((*request).versions)),
		web.On("", "/redfish/v1", red((*request).redfish)), web.On("", "/redfish/v1/{rest...}", red((*request).redfish)))
	a.Missing = func(r *web.Req) { h.missing(r) }
	return a
}

// on makes a handler of one that wants to know of the controller.
func (h *host) on(do func(*request)) web.Handler {
	return func(r *web.Req) {
		do(&request{Req: r, h: h, c: bmc.See(r.Deps, r.Sess.Src.Addr(), h.u)})
	}
}

func (h *host) missing(r *web.Req) {
	r.W.Send(http.StatusNotFound, "text/html", "<?xml version=\"1.0\" encoding=\"iso-8859-1\"?>\n<!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0 Transitional//EN\"\n         \"http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd\">\n<html xmlns=\"http://www.w3.org/1999/xhtml\" xml:lang=\"en\" lang=\"en\">\n <head>\n  <title>404 Not Found</title>\n </head>\n <body>\n  <h1>404 Not Found</h1>\n </body>\n</html>\n")
}

// made holds the certificates, one for each controller.
var made sync.Map

func certificate(m *identity.Machine, u bmc.Unit, dia dialect) *certs.SelfSigned {
	key := string(m.Seed) + "/" + u.Site("cert")
	if s, ok := made.Load(key); ok {
		return s.(*certs.SelfSigned)
	}
	s := &certs.SelfSigned{Kind: certs.OpenSSL, Default: dia.common, Subject: dia.cert, Since: u.Booted(m), Make: func(bool) (crypto.Signer, error) {
		return certs.RSA(m.Seed.Rand(u.Site("key")).Uint64)
	}}
	got, _ := made.LoadOrStore(key, s)
	return got.(*certs.SelfSigned)
}

// login tries a name and a password, and tells of it.
func (r *request) login(user, pass, how string) bool {
	u, ok := r.c.Login(user, pass)
	if !ok || !r.h.known.For(r.Req).again(how+"\x00"+user+"\x00"+pass) {
		r.Log(event.Event{Kind: event.Login, User: user, Password: pass, UserAgent: r.UserAgent(), Data: map[string]any{"accepted": ok, "how": how, "bmc": r.h.u.Make}})
	}
	if ok {
		r.user, r.role = u.Name, u.Role
	}
	return ok
}

// enter gives a session to whoever has logged in.
func (r *request) enter(id, token string) { r.c.Enter(r.user, id, token) }

// knows works out who asks: by a token, by a cookie, by name and password in each request, or by none of them.
func (r *request) knows() bool {
	tokens := []string{r.Header.Get("X-Auth-Token")}
	for _, n := range r.h.dia.cookies {
		if c, err := r.Cookie(n); err == nil {
			tokens = append(tokens, c.Value)
		}
	}
	for _, t := range tokens {
		if s, ok := r.c.Who(t); ok {
			u, there := r.c.State().Find(s.User)
			r.user, r.role = s.User, u.Role
			if !there {
				r.role = "Administrator" // one who came in by a hole
			}
			return true
		}
	}
	if u, p, ok := r.BasicAuth(); ok {
		return r.login(u, p, "basic")
	}
	if f := r.h.dia.passes; f != nil {
		if r.via = f(r); r.via != "" {
			r.hole(r.via)
			r.user, r.role = r.h.u.Name, "Administrator"
			return true
		}
	}
	return false
}

// hole records that somebody uses one.
func (r *request) hole(name string) {
	r.W.Tag(name)
	r.Sess.Tag(name)
}

// changed records what somebody did to an account.
func (r *request) changed(action, user, pass, role string) {
	d := map[string]any{"action": action, "bmc": r.h.u.Make, "by": r.user}
	if role != "" {
		d["role"] = role
	}
	if r.via != "" {
		d["via"] = r.via
	}
	r.Log(event.Event{Kind: "persistence.account", User: user, Password: pass, Host: r.h.u.Host, Data: d})
}

// took records an order to the controller.
func (r *request) took(what string, more ...any) {
	d := map[string]any{"bmc": r.h.u.Make, "by": r.user}
	for i := 0; i+1 < len(more); i += 2 {
		d[fmt.Sprint(more[i])] = more[i+1]
	}
	r.Log(event.Event{Kind: event.Command, Command: what, Host: r.h.u.Host, Data: d})
}

// power gives an order once the answer has gone: the server goes down, and what the source has open on it with it.
func (r *request) power(order string) {
	r.Log(event.Event{Kind: "system.power", Command: "power " + order, Host: r.h.u.Host, Data: map[string]any{"bmc": r.h.u.Make, "by": r.user}})
	r.c.Power(order)
}

// flash keeps a firmware that somebody brings.
func (r *request) flash(name string, b []byte) (sum string) {
	if len(b) == 0 {
		return ""
	}
	saved := false
	if r.Deps.Quarantine != nil {
		sum, saved = r.Deps.Quarantine.Put(b)
	}
	r.Log(event.Event{Kind: event.FileUpload, File: event.Cut(name, 256), SHA256: sum, Size: int64(len(b)), Data: map[string]any{"via": "firmware", "bmc": r.h.u.Make, "saved": saved}})
	return sum
}

// inserts puts in an image that lies somewhere else. It is fetched the way that everything is that a visitor points to,
// if it is at all.
func (r *request) inserts(slot string, m bmc.Media) (task int) {
	link := m.Image
	if !strings.Contains(link, "://") && m.Protocol != "" {
		link = strings.ToLower(m.Protocol) + "://" + strings.TrimLeft(link, "/")
	}
	e := event.Event{Kind: event.Download, URL: event.Cut(link, 2048), Data: map[string]any{"tool": "virtual media", "slot": slot, "outcome": "not fetched", "bmc": r.h.u.Make}}
	r.gets(link, m.User, e)
	m.At = r.Now.Unix()
	r.c.Change(func(s *bmc.State) {
		if s.Media == nil {
			s.Media = map[string]bmc.Media{}
		}
		s.Media[slot] = m
	})
	return r.c.Begin("Mount Remote Image", 9*time.Second, "")
}

// gets has the controller fetch something, if the honeypot may, and records it as e either way.
func (r *request) gets(link, user string, e event.Event) {
	d, sess := r.Deps, r.Sess
	e.User = user
	ok := false
	if d.Fetch != nil && (strings.HasPrefix(link, "http://") || strings.HasPrefix(link, "https://")) {
		_, ok = box.Detach(sess, func(ctx context.Context) { fetch(ctx, d, sess, link, e) })
	}
	if !ok {
		r.Log(e)
	}
}

func (r *request) ejects(slot string) bool {
	_, had := r.c.State().Media[slot]
	r.took("eject "+slot, "had", had)
	r.c.Change(func(s *bmc.State) { delete(s.Media, slot) })
	return had
}

// fetch gets an image as the controller would, and keeps it.
func fetch(ctx context.Context, d svc.Deps, sess *svc.Session, link string, e event.Event) {
	b, _, err := d.Fetch.Fetch(ctx, sess.Src.Addr(), link)
	if err == nil {
		e.Data["outcome"], e.Size = "fetched", int64(len(b))
		if d.Quarantine != nil {
			e.SHA256, _ = d.Quarantine.Put(b)
		}
	} else if !errors.Is(err, svc.ErrFetchRefused) {
		e.Data["outcome"] = "failed: " + event.Cut(err.Error(), 200)
	}
	sess.Log(e)
}
