// Package eapi is the HTTP API of the pretend cluster's Arista switches: commands of their command line, in JSON.
package eapi

import (
	"crypto"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math"
	"net/http"
	"slices"
	"strings"
	"sync"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/certs"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world/eos"
	"github.com/the-it-dept/honeypot/internal/world/eos/cli"
)

func init() {
	svc.Register("eapi", New)
	eos.Web = func(d svc.Deps, w eos.Switch) svc.Service { return App(d, w) }
}

const maxCommands = 100

// New makes the service. Option:
//
//	switch  which of the two it is: 1 (the default) or 2
func New(d svc.Deps) (any, error) {
	i := 0
	for k, v := range d.Options {
		if k != "switch" {
			return nil, fmt.Errorf("eapi: option %s: is not an option", k)
		}
		if i = slices.Index([]string{"1", "2"}, v); i < 0 {
			return nil, fmt.Errorf("eapi: option %s: %q: %w", k, v, errors.New("is not 1 or 2"))
		}
	}
	return App(d, eos.All(d.Machine)[i]), nil
}

// made holds the certificates.
var made sync.Map

// App is the web server of a switch.
func App(d svc.Deps, w eos.Switch) *web.App {
	key := string(d.Machine.Seed) + "/" + w.Name
	cert, _ := made.LoadOrStore(key, &certs.SelfSigned{Kind: certs.OpenSSL, Default: "self.signed", Subject: pkix.Name{}, Since: d.Machine.Installed, Make: func(bool) (crypto.Signer, error) {
		return certs.RSA(d.Machine.Seed.Rand("eapi/key/" + w.Name).Uint64)
	}})
	a := &web.App{Deps: d, Anonymous: true, MaxBody: 1 << 20, TLS: cert.(*certs.SelfSigned).Config(), Style: web.Style{
		Order: []string{"Server", "Date", "Content-Type", "Content-Length", "Connection", "*"}, Fixed: map[string]string{"Server": "nginx"},
		Keep: [][2]string{{"Connection", "keep-alive"}}, JSON: web.Python,
		Bad:   "HTTP/1.1 400 Bad Request\r\nServer: nginx\r\nDate: {date}\r\nContent-Type: text/html\r\nContent-Length: 150\r\nConnection: close\r\n\r\n" + page("400 Bad Request"),
		Plain: []byte("HTTP/1.1 400 Bad Request\r\nServer: nginx\r\nDate: {date}\r\nContent-Type: text/html\r\nContent-Length: 248\r\nConnection: close\r\n\r\n" + strings.Replace(page("400 The plain HTTP request was sent to HTTPS port"), "<h1>400 The plain HTTP request was sent to HTTPS port</h1></center>\r\n", "<h1>400 Bad Request</h1></center>\r\n<center>The plain HTTP request was sent to HTTPS port</center>\r\n", 1)),
	}, Headers: [][2]string{{"X-Frame-Options", "SAMEORIGIN"}, {"Content-Security-Policy", "frame-ancestors 'self'"}}}
	a.Routes = []web.Route{
		web.On("GET", "/", func(r *web.Req) {
			r.W.Set("Location", "https://"+r.Host+"/explorer.html")
			r.W.Send(301, "text/html", page("301 Moved Permanently"))
		}),
		web.On("GET", "/explorer.html", func(r *web.Req) {
			if s, _, ok := login(r, w); ok {
				r.HTML(200, "<!DOCTYPE html>\n<html><head><title>Command API Explorer</title></head>\n<body><h1>"+s.Name+"</h1>\n<form id=\"f\"><textarea name=\"cmds\" rows=\"6\" cols=\"60\">show version</textarea><button type=\"submit\">Submit POST request</button></form><pre id=\"out\"></pre>\n<script>f.onsubmit=async e=>{e.preventDefault();const r=await fetch('/command-api',{method:'POST',body:JSON.stringify({jsonrpc:'2.0',method:'runCmds',params:{version:1,cmds:f.cmds.value.split('\\n').filter(x=>x),format:'json'},id:'explorer'})});out.textContent=JSON.stringify(await r.json(),null,2)}</script></body></html>\n")
			}
		}),
		web.On("", "/command-api", func(r *web.Req) { run(r, w) }),
	}
	a.Missing = func(r *web.Req) { r.W.Send(404, "text/html", page("404 Not Found")) }
	return a
}

// page is what nginx says when there is nothing better.
func page(s string) string {
	return "<html>\r\n<head><title>" + s + "</title></head>\r\n<body>\r\n<center><h1>" + s + "</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n"
}

func login(r *web.Req, w eos.Switch) (s cli.Seat, user string, ok bool) {
	s = cli.See(r.Deps, r.Sess.Src.Addr(), w)
	user, pass, given := r.BasicAuth()
	if given {
		ok = s.Login(user, pass)
		r.Sess.Log(event.Event{Kind: event.Login, User: user, Password: pass, Data: map[string]any{"accepted": ok, "method": "basic", "device": "switch"}})
	}
	if !ok {
		r.W.Set("WWW-Authenticate", `Basic realm="COMMAND_API_AUTH"`)
		r.W.Send(401, "text/plain", "Unable to authenticate user: "+map[bool]string{true: "Bad username/password combination", false: "No 'Authorization' header"}[given])
	}
	return s, user, ok
}

func run(r *web.Req, w eos.Switch) {
	s, user, ok := login(r, w)
	if !ok {
		return
	}
	in := r.In()
	id := web.At(in, "id")
	if n, ok := id.(float64); ok && n == math.Trunc(n) && math.Abs(n) < 1<<53 { // which comes back as it came
		id = int64(n)
	}
	fail := func(code int, msg string, data any) {
		e := web.O{"code", code, "message", msg}
		if data != nil {
			e = web.O{"data", data, "code", code, "message", msg}
		}
		r.JSON(200, web.O{"jsonrpc", "2.0", "id", id, "error", e})
	}
	switch {
	case r.Method != http.MethodPost || in == nil:
		fail(-32700, "Parse error", nil)
		return
	case web.Str(in, "method") != "runCmds":
		fail(-32601, "Method not found: "+web.Str(in, "method"), nil)
		return
	}
	cmds := web.List(in, "params", "cmds")
	if len(cmds) == 0 || len(cmds) > maxCommands {
		fail(-32602, "Invalid params: cmds", nil)
		return
	}
	ctx, leave := budget.Turn(r.Context()) // a request may bring many passwords to hash
	defer leave()
	r.W.Before(leave)
	r.Request = r.WithContext(ctx)
	c := cli.New(s, r.Sess, user, "eapi")
	plain := web.Str(in, "params", "format") == "text"
	out := web.A{}
	size := 0
	for i, x := range cmds {
		l, _ := x.(string)
		if l == "" {
			l = web.Str(x, "cmd")
		}
		got := c.Do(l, r.Now)
		switch {
		case got.Err != "":
			fail(1002, fmt.Sprintf("CLI command %d of %d '%s' failed: invalid command", i+1, len(cmds), l), append(out, web.O{"errors", web.A{got.Err + " (at token 0: '" + strings.Fields(l + " ?")[0] + "')"}}))
			return
		case plain:
			out = append(out, web.O{"output", got.Text})
		case got.JSON == nil && got.Text != "":
			fail(1003, fmt.Sprintf("CLI command %d of %d '%s' failed: unconverted command", i+1, len(cmds), l), append(out, web.O{"errors", web.A{"Command cannot be used over the API at this time. To see ASCII output, set format='text' in your request"}}))
			return
		case got.JSON == nil:
			out = append(out, web.O{})
		default:
			out = append(out, got.JSON)
		}
		if size += len(got.Text); size > 4<<20 {
			break
		}
	}
	r.JSON(200, web.O{"jsonrpc", "2.0", "id", id, "result", out})
}
