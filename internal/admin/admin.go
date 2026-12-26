// Package admin is the operator's dashboard. It is for one person or a small team behind an SSH tunnel: it listens on
// loopback, or wants a token. Everything it shows was chosen by attackers, so all of it goes through html/template or
// textContent, and the pages may load and run nothing but the files embedded here.
package admin

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"errors"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/http/pprof" //nolint:gosec // it registers on http.DefaultServeMux too, which nothing serves
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/evidence"
	"github.com/the-it-dept/honeypot/internal/quarantine"
	"github.com/the-it-dept/honeypot/internal/record"
	"github.com/the-it-dept/honeypot/internal/store"
)

//go:embed static/app.js static/player.js static/term.js static/style.css
var static embed.FS

// Options are what the dashboard shows.
type Options struct {
	Token      string // needed to look at anything; may be empty on loopback
	Version    string
	Sensor     string
	Stats      *store.Stats
	Recent     *store.Recent
	Index      *store.Index // of all sessions
	Prompts    *store.Prompts
	Evidence   *evidence.Casebook
	Journal    *evidence.Journal
	Events     string // the directory of the log
	EventLog   *store.Log
	Bus        *event.Bus
	Active     func() int // connections open now
	Recordings *record.Dir
	Samples    fs.FS // files named by their SHA-256
	Quarantine *quarantine.Store
	Turned     func() (refused, evicted uint64) // connections
	Machines   []string                         // the names of all of the pretend site but the first
	Log        *slog.Logger
}

// Server is the dashboard.
type Server struct {
	o       Options
	start   time.Time
	cookie  string // the value that shows somebody knew the token
	handler http.Handler

	mu     sync.Mutex
	failed []time.Time // wrong tokens in the last minute

	telling sync.Mutex
	reading sync.Mutex // of a whole visit
	story   evidence.Story
	told    time.Time
}

const (
	minToken   = 16
	cookieName = "honeypot_admin"
	maxFailed  = 10 // wrong tokens a minute, for everybody together
)

// Check refuses an address that others could reach unless there is a token worth the name.
func Check(addr, token string) error {
	if token != "" && len(token) < minToken {
		return errors.New("admin: the token is shorter than 16 characters")
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	a, err := netip.ParseAddr(host)
	if local := host == "localhost" || err == nil && a.Unmap().IsLoopback(); !local && token == "" {
		return errors.New("admin: " + addr + " can be reached from other machines, so a token is needed")
	}
	return nil
}

// New returns a dashboard.
func New(o Options) *Server {
	if o.Log == nil {
		o.Log = slog.New(slog.DiscardHandler)
	}
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	m := hmac.New(sha256.New, key) // so a cookie is no use for finding the token, and lasts until the next restart
	m.Write([]byte(o.Token))
	s := &Server{o: o, start: time.Now(), cookie: hex.EncodeToString(m.Sum(nil))}
	mux := http.NewServeMux()
	page := func(pattern string, h http.HandlerFunc) { mux.Handle(pattern, s.auth(h)) }
	page("GET /{$}", s.overview)
	page("GET /live", s.live)
	page("GET /events", s.events)
	page("GET /sessions", s.sessions)
	page("GET /sessions/{id}", s.session)
	page("GET /visits/{id}", s.visit)
	page("GET /recordings/{id}", s.recording)
	page("GET /credentials", s.credentials)
	page("GET /commands", s.commands)
	page("GET /prompts", s.prompts)
	page("GET /samples", s.samples)
	page("GET /samples/{sum}", s.sample)
	page("GET /samples/{sum}/hex", s.sampleHex)
	page("GET /campaigns", s.campaigns)
	page("GET /campaigns/{id}", s.campaign)
	page("GET /parties/{id}", s.party)
	page("GET /new", s.news)
	page("GET /visitors", s.visitors)
	page("GET /metrics", s.metrics)
	page("GET /debug/pprof/", pprof.Index)
	page("GET /debug/pprof/profile", pprof.Profile)
	page("GET /debug/pprof/trace", pprof.Trace)
	page("GET /debug/pprof/symbol", pprof.Symbol)
	page("POST /logout", s.logout)
	mux.HandleFunc("GET /login", s.loginPage)
	mux.HandleFunc("POST /login", s.login)
	files, _ := fs.Sub(static, "static")
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServerFS(files)))
	s.handler = headers(localName(http.NewCrossOriginProtection().Handler(mux)))
	return s
}

// Handler is the whole site.
func (s *Server) Handler() http.Handler { return s.handler }

// Serve answers on l until ctx ends.
func (s *Server) Serve(ctx context.Context, l net.Listener) error {
	h := &http.Server{Handler: s.handler, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: time.Minute,
		MaxHeaderBytes: 32 << 10, BaseContext: func(net.Listener) context.Context { return ctx }, ErrorLog: slog.NewLogLogger(s.o.Log.Handler(), slog.LevelWarn)}
	stop := context.AfterFunc(ctx, func() {
		end, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		defer cancel()
		if h.Shutdown(end) != nil {
			_ = h.Close()
		}
	})
	defer stop()
	if err := h.Serve(l); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// headers go on every answer. The policy lets a page use its own script and style sheet and nothing else: no inline
// code, no pictures, no other site.
func headers(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("X-Robots-Tag", "noindex")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

// localName refuses requests for any host name but localhost. A web page elsewhere can point a name of its own at
// 127.0.0.1 and read what answers, as if from its own site; it cannot do that with an address.
func localName(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		if _, err := netip.ParseAddr(strings.Trim(host, "[]")); err != nil && !strings.EqualFold(host, "localhost") {
			http.Error(w, "Use the dashboard by its address or as localhost.", http.StatusMisdirectedRequest)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func same(a, b string) bool {
	x, y := sha256.Sum256([]byte(a)), sha256.Sum256([]byte(b)) // hides the length as well
	return subtle.ConstantTimeCompare(x[:], y[:]) == 1
}

func (s *Server) allowed(r *http.Request) bool {
	if s.o.Token == "" {
		return true
	}
	if t, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
		return !s.tooMany() && (same(t, s.o.Token) || s.wrong())
	}
	c, err := r.Cookie(cookieName)
	return err == nil && same(c.Value, s.cookie)
}

// tooMany reports whether there have been so many wrong tokens that none is looked at for now.
func (s *Server) tooMany() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for len(s.failed) > 0 && time.Since(s.failed[0]) > time.Minute {
		s.failed = s.failed[1:]
	}
	return len(s.failed) >= maxFailed
}

// wrong counts a wrong token. It returns false.
func (s *Server) wrong() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.failed) < maxFailed {
		s.failed = append(s.failed, time.Now())
	}
	return false
}

func (s *Server) auth(next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case s.allowed(r):
			next(w, r)
		case r.Method == http.MethodGet && strings.Contains(r.Header.Get("Accept"), "text/html"):
			http.Redirect(w, r, "/login", http.StatusSeeOther)
		default:
			w.Header().Set("WWW-Authenticate", "Bearer")
			http.Error(w, "A token is needed.", http.StatusUnauthorized)
		}
	})
}

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	if s.allowed(r) {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	s.show(w, http.StatusOK, "login", nil)
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(10 * time.Second))
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	t := r.PostFormValue("token")
	switch {
	case s.tooMany():
		s.show(w, http.StatusTooManyRequests, "login", "Too many wrong tokens. Try again in a minute.")
	case s.o.Token == "" || same(t, s.o.Token):
		http.SetCookie(w, &http.Cookie{Name: cookieName, Value: s.cookie, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: 7 * 24 * 3600}) //nolint:gosec // not Secure: it is plain HTTP inside a tunnel
		http.Redirect(w, r, "/", http.StatusSeeOther)
	default:
		s.wrong()
		s.show(w, http.StatusForbidden, "login", "That is not the token.")
	}
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{Name: cookieName, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: -1}) //nolint:gosec // the same
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}
