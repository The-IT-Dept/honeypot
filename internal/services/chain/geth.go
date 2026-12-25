package chain

import (
	"context"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/svc"
)

const (
	maxBody    = 5 << 20
	socketPort = 8546
)

func init() {
	web.Register("geth", func(d svc.Deps) *web.App {
		return &web.App{Style: web.GoHTTP.Waits(30*time.Second, 120*time.Second), MaxBody: maxBody, Routes: []web.Route{web.On("", "/", func(r *web.Req) {
			g := nodeOf(d)
			if upgrades(r.Header.Get("Connection"), r.Header.Get("Upgrade")) {
				if c := r.Upgrade(); c != nil {
					c.SetReadLimit(maxBody)
					r.Idle(0)
					g.talk(g.visit(r.Context(), r.Deps, r.Sess), c)
				}
				return
			}
			if r.Sess.DstPort == socketPort {
				r.W.WriteHeader(http.StatusNotFound)
				return
			}
			g.serve(r)
		})}, Missing: func(r *web.Req) { r.W.WriteHeader(http.StatusNotFound) }}
	})
}

func (g *geth) visit(ctx context.Context, d svc.Deps, s *svc.Session) *visit {
	return &visit{ctx: ctx, d: d, s: s, p: g.purses.For(s.Src.Addr())}
}

// serve answers a request as geth's handler does.
func (g *geth) serve(r *web.Req) {
	refuse := func(code int, text string) {
		r.W.Set("X-Content-Type-Options", "nosniff")
		r.W.Send(code, "text/plain; charset=utf-8", text+"\n")
	}
	r.W.Tag(WalletRPC)
	origin := r.Header.Get("Origin")
	r.W.Set("Vary", "Origin")
	if r.Method == http.MethodOptions && r.Header.Get("Access-Control-Request-Method") != "" {
		r.W.Set("Vary", "Origin, Access-Control-Request-Method, Access-Control-Request-Headers")
		if origin != "" {
			r.W.Set("Access-Control-Allow-Headers", r.Header.Get("Access-Control-Request-Headers"))
			r.W.Set("Access-Control-Allow-Methods", r.Header.Get("Access-Control-Request-Method"))
			r.W.Set("Access-Control-Allow-Origin", "*")
			r.W.Set("Access-Control-Max-Age", "600")
		}
		r.W.WriteHeader(http.StatusNoContent)
		return
	}
	if origin != "" {
		r.W.Set("Access-Control-Allow-Origin", "*")
	}
	switch kind, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); {
	case r.Method == http.MethodGet && r.ContentLength <= 0 && r.URL.RawQuery == "", r.Method == http.MethodOptions:
		r.W.WriteHeader(http.StatusOK)
		return
	case r.Method == http.MethodPut || r.Method == http.MethodDelete:
		refuse(http.StatusMethodNotAllowed, "method not allowed")
		return
	case r.ContentLength > maxBody:
		refuse(http.StatusRequestEntityTooLarge, "content length too large ("+strconv.FormatInt(r.ContentLength, 10)+">"+strconv.Itoa(maxBody)+")")
		return
	case kind != "application/json" && kind != "application/json-rpc" && kind != "application/jsonrequest":
		refuse(http.StatusUnsupportedMediaType, "invalid content type, only application/json is supported")
		return
	}
	v := g.visit(r.Context(), r.Deps, r.Sess)
	s := v.answers(r.Body, func(q *request) (any, error) { return g.ask(v, q) })
	r.W.Send(http.StatusOK, "application/json", s)
}

// Asks reports whether the body of a request is for a node: what the web server looks for before it says that there is
// no such page.
func Asks(body []byte) bool {
	s := string(body[:min(len(body), 2048)])
	return strings.Contains(s, `"jsonrpc"`) && (strings.Contains(s, `"eth_`) || strings.Contains(s, `"net_`) || strings.Contains(s, `"web3_`) || strings.Contains(s, `"personal_`) || strings.Contains(s, `"txpool_`) || strings.Contains(s, `"admin_`) || strings.Contains(s, `"debug_`) || strings.Contains(s, `"rpc_modules"`))
}
