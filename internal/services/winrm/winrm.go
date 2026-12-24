// Package winrm is Windows Remote Management: the HTTP front of a Windows machine, a login, and the remote shell
// protocol over it, whose commands run in winshell.
package winrm

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/access"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/httpx"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/winshell"
	"github.com/the-it-dept/honeypot/internal/winshell/ntlm"
)

func init() { svc.Register("winrm", New) }

type server struct {
	d      svc.Deps
	tls    bool
	shells shells
}

// New makes the service. The option tls ("true" or "false", the default) is for port 5986.
func New(d svc.Deps) (any, error) {
	s := &server{d: d}
	for k, v := range d.Options {
		switch {
		case k == "tls" && (v == "true" || v == "false"):
			s.tls = v == "true"
		default:
			return nil, fmt.Errorf("winrm: bad option %s: %q", k, v)
		}
	}
	return s, nil
}

const page = "<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 4.01//EN\"\"http://www.w3.org/TR/html4/strict.dtd\">\r\n<HTML><HEAD><TITLE>%s</TITLE>\r\n" +
	"<META HTTP-EQUIV=\"Content-Type\" Content=\"text/html; charset=us-ascii\"></HEAD>\r\n<BODY><h2>%s</h2>\r\n<hr><p>HTTP Error %d. %s</p>\r\n</BODY></HTML>\r\n"

const html = "text/html; charset=us-ascii"

// conn is one connection, which is what a login by NTLM belongs to.
type conn struct {
	*server
	c      *svc.Conn
	user   string // who is logged in, or ""
	pass   string // the password that went with it, when it was sent
	accept *ntlm.Acceptor
	seal   *ntlm.Sealer // of an NTLM session, or nil
	plain  []byte       // the request in hand, if it came encrypted
}

// Serve implements svc.Service.
func (s *server) Serve(ctx context.Context, c *svc.Conn) {
	c.Sess.SetPersona("windows")
	if s.tls {
		var ok bool
		if c, ok = winshell.Secure(ctx, c, c, winshell.TLS(s.d, winshell.WinRM)); !ok {
			return
		}
	}
	x := &conn{server: s, c: c}
	defer s.shells.leave(c.Sess)
	bad := fmt.Sprintf(page, "Bad Request", "Bad Request - Invalid Verb", 400, "The request verb is invalid.")
	h := httpx.Server{Handler: x.handle, NoLog: true, Silent: true, Quarantine: s.d.Quarantine,
		Header: [][2]string{{"Content-Type", html}, {"Server", "Microsoft-HTTPAPI/2.0"}, {"Date", ""}},
		BadRequest: fmt.Appendf(nil, "HTTP/1.1 400 Bad Request\r\nContent-Type: %s\r\nServer: Microsoft-HTTPAPI/2.0\r\nDate: {date}\r\nConnection: close\r\nContent-Length: %d\r\n\r\n%s",
			html, len(bad), bad)}
	h.Serve(ctx, c)
}

func (x *conn) handle(w *httpx.Response, r *http.Request) {
	path, _, _ := strings.Cut(r.RequestURI, "?")
	ours := strings.EqualFold(strings.TrimSuffix(path, "/"), "/wsman")
	switch {
	case r.Host == "" && r.ProtoMinor > 0:
		x.log(r, "")
		refuse(w, 400, "Bad Request", "Bad Request - Invalid Hostname", "The request hostname is invalid.")
	case !ours:
		x.log(r, "")
		refuse(w, 404, "Not Found", "Not Found", "The requested resource is not found.")
	case r.Method != http.MethodPost:
		x.log(r, "")
		w.Reason("")
		w.Del("Content-Type")
		w.Set("Allow", "POST")
		w.Set("Connection", "close")
		w.WriteHeader(http.StatusMethodNotAllowed)
	default:
		w.Reason("") // the WinRM service gives none; HTTP.sys does
		x.post(w, r)
	}
}

func refuse(w *httpx.Response, code int, title, head, text string) {
	w.Set("Connection", "close")
	w.Send(code, html, fmt.Sprintf(page, title, head, code, text))
}

// log records a request. Polling for output is not recorded, and what a command was is recorded by the shell.
func (x *conn) log(r *http.Request, action string) {
	body := x.body(r)
	h := make(map[string]string, len(r.Header))
	for k, v := range r.Header {
		if k != "Authorization" { // recorded as a login
			h[k] = strings.Join(v, ", ")
		}
	}
	e := event.Event{Kind: event.HTTPRequest, Method: r.Method, Host: r.Host, Path: r.RequestURI, UserAgent: r.UserAgent(), User: x.user, Size: int64(len(body)),
		Data: map[string]any{"headers": h, "tls": x.tls}}
	if action != "" {
		e.Data["action"] = action
	}
	if len(body) > 0 {
		e.Data["body"] = body[:min(len(body), event.MaxField)]
	}
	x.c.Sess.Log(e)
}

// post is a request to the WinRM service.
func (x *conn) post(w *httpx.Response, r *http.Request) {
	x.plain = nil
	if strings.EqualFold(r.Header.Get("WSMANIDENTIFY"), "unauthenticated") {
		x.log(r, "Identify")
		w.Send(http.StatusOK, soap, identify("OS: 0.0.0 SP: 0.0 Stack: 3.0"))
		return
	}
	if a := r.Header.Get("Authorization"); a != "" && !x.login(w, r, a) {
		return
	}
	if x.user != "" && encrypted(r) && !x.unseal(httpx.Body(r)) {
		x.user = ""
	}
	switch body := x.body(r); {
	case x.user == "":
		x.log(r, "")
		x.unauthorised(w)
	case len(body) == 0:
		w.Del("Content-Type")
		w.WriteHeader(http.StatusOK)
	default:
		x.request(w, r, body)
	}
}

func (x *conn) unauthorised(w *httpx.Response) {
	challenge(w, "Negotiate", `Basic realm="WSMAN"`)
}

// challenge asks for a login, with its headers where Windows has them.
func challenge(w *httpx.Response, how ...string) {
	w.Del("Content-Type")
	w.Del("Date")
	for _, h := range how {
		w.Add("WWW-Authenticate", h)
	}
	w.Add("Date", time.Now().UTC().Format(http.TimeFormat))
	w.WriteHeader(http.StatusUnauthorized)
}

// login takes the Authorization header. It reports whether the request may go on; if not, it has been answered.
func (x *conn) login(w *httpx.Response, r *http.Request, header string) bool {
	scheme, arg, _ := strings.Cut(header, " ")
	arg = strings.TrimSpace(arg)
	switch strings.ToLower(scheme) {
	case "basic":
		user, pass, ok := r.BasicAuth()
		if !ok || user == "" {
			break
		}
		if x.user == user && x.pass == pass {
			return true
		}
		name, known := access.Windows(user)
		good := x.d.Access.Password(x.c.Sess.Src.Addr(), name, pass, known)
		x.c.Sess.Log(event.Event{Kind: event.Login, User: user, Password: pass, UserAgent: r.UserAgent(), Data: map[string]any{"accepted": good, "method": "basic"}})
		if good {
			x.user, x.pass, x.seal = user, pass, nil
			return true
		}
	case "negotiate", "ntlm":
		raw, err := base64.StdEncoding.DecodeString(arg)
		if err != nil {
			break
		}
		if x.accept == nil {
			x.accept = ntlm.Accept(x.d, x.c.Sess.Src.Addr(), true)
		}
		answer, who, ok := x.accept.Step(raw)
		if !ok {
			break
		}
		if who == nil {
			// The client gives up unless it hears the word it used itself.
			challenge(w, scheme+" "+base64.StdEncoding.EncodeToString(answer))
			return false
		}
		x.accept = nil
		x.c.Sess.Log(event.Event{Kind: event.Login, User: who.User, Password: who.Password, UserAgent: r.UserAgent(), Client: who.Version, Data: who.Data(map[string]any{})})
		if !who.OK {
			break
		}
		x.user, x.pass, x.seal = who.Name(), "", who.Sealer()
		if answer != nil {
			w.Set("WWW-Authenticate", scheme+" "+base64.StdEncoding.EncodeToString(answer))
		}
		return true
	default:
		x.log(r, "")
	}
	x.user = ""
	x.unauthorised(w)
	return false
}
