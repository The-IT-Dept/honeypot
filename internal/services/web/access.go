package web

import (
	"container/list"
	"net/http"
	"slices"
	"strings"
	"sync"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/httpx"
	"github.com/the-it-dept/honeypot/internal/shell"
)

// credentials finds the user name and the password in a request, by the names that forms have for them.
func (q *req) credentials() (user, pass string, ok bool) {
	user = q.get("username", "user", "log", "email", "login", "j_username", "pma_username", "loginUsername", "uname", "usr", "name", "account", "userid", "luci_username")
	pass = q.get("password", "pass", "pwd", "passwd", "psd", "j_password", "pma_password", "loginPassword", "passwordText", "credential", "secretkey", "psw", "luci_password")
	return user, pass, user != "" || pass != ""
}

// enter asks the machine's policy whether a password is right, and records it. known are names the program itself comes
// with, besides those of the people here.
func (q *req) enter(user, pass string, known ...string) bool {
	ok := user != "" && q.s.d.Access.Password(httpx.Conn(q.r).Sess.Src.Addr(), user, pass, slices.Contains(known, user) || slices.Contains(q.s.staff, user))
	q.offered(user, pass, ok)
	return ok
}

func (q *req) offered(user, pass string, ok bool) {
	httpx.Log(q.r, event.Event{Kind: event.Login, User: user, Password: pass, Host: q.r.Host, Path: q.r.URL.Path, UserAgent: q.r.UserAgent(), Data: map[string]any{"accepted": ok}})
}

// login takes the credentials of a form. given is false if there are none.
func (q *req) login(known ...string) (user string, given, ok bool) {
	user, pass, given := q.credentials()
	return user, given, given && q.enter(user, pass, known...)
}

// basic asks for basic authentication, and again if it is wrong.
func (q *req) basic(realm, page string, known ...string) (user string, ok bool) {
	user, pass, ok := q.r.BasicAuth()
	if ok = ok && q.enter(user, pass, known...); !ok {
		q.dynamic(http.StatusUnauthorized, "text/html;charset=ISO-8859-1", page, "WWW-Authenticate", `Basic realm="`+realm+`"`)
	}
	return user, ok
}

// seal makes a session's name of n characters. Its second half is made from the first with the seed, so that a session
// this server never gave is known for one, and none has to be remembered.
func (s *site) seal(kind string, n int) string {
	r := (event.NewID() + event.NewID())[:n/2]
	return r + s.m.Seed.Hex("web/seal/"+kind+"/"+r, n-n/2)
}

func (s *site) sealed(kind, v string) bool {
	v = strings.ToLower(v)
	n := len(v)
	return n >= 16 && n <= 64 && v[n/2:] == s.m.Seed.Hex("web/seal/"+kind+"/"+v[:n/2], n-n/2)
}

// session makes the cookie of a session.
func (q *req) session(name string, n int) string {
	return name + "=" + q.s.seal(name, n) + "; path=/; HttpOnly"
}

// secure is what a program adds to its cookies when it was asked over TLS. Without that a client keeps no such cookie, and
// nobody could sign in.
func (q *req) secure() string {
	if q.r.TLS == nil {
		return ""
	}
	return "; secure"
}

// signedIn reports whether the request has a session of that name from here.
func (q *req) signedIn(name string) bool {
	c, err := q.r.Cookie(name)
	return err == nil && q.s.sealed(name, c.Value)
}

// notes is what visitors changed in programs that keep it in memory: a route, a setting, a line of a log. It holds
// little of each and forgets the oldest.
type notes struct {
	mu   sync.Mutex
	at   map[string]*list.Element
	l    list.List
	size int
}

type note struct{ key, text string }

const (
	noteMax  = 64 << 10
	notesMax = 16 << 20
)

func (n *notes) put(key, text string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.at == nil {
		n.at = map[string]*list.Element{}
	}
	if e := n.at[key]; e != nil {
		n.drop(e)
	}
	if text == "" {
		return
	}
	n.at[key] = n.l.PushFront(note{key, text[:min(len(text), noteMax)]})
	for n.size += len(key) + min(len(text), noteMax); n.size > notesMax; {
		n.drop(n.l.Back())
	}
}

func (n *notes) drop(e *list.Element) {
	x := n.l.Remove(e).(note) //nolint:forcetypeassert // nothing else goes in
	delete(n.at, x.key)
	n.size -= len(x.key) + len(x.text)
}

func (n *notes) get(key string) string {
	n.mu.Lock()
	defer n.mu.Unlock()
	if e := n.at[key]; e != nil {
		return e.Value.(note).text //nolint:forcetypeassert // nothing else goes in
	}
	return ""
}

// note and noted keep something for this source.
func (q *req) note(what, text string)   { q.s.notes.put(q.source()+" "+what, text) }
func (q *req) noted(what string) string { return q.s.notes.get(q.source() + " " + what) }

func (q *req) source() string { return shell.HomeKey(httpx.Conn(q.r).Sess.Src.Addr()) }
