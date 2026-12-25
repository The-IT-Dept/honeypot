package chain

import (
	"context"
	"mime"
	"net/http"
	"strconv"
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
	r.W.Tag(WalletRPC)
	v := g.visit(r.Context(), r.Deps, r.Sess)
	defer v.done()
	code, kind, body, header := g.reply(v, r.Request, r.Body)
	for i := 0; i+1 < len(header); i += 2 {
		r.W.Set(header[i], header[i+1])
	}
	if kind == "" {
		r.W.WriteHeader(code)
		return
	}
	r.W.Send(code, kind, body)
}

// Behind answers for the node where the web server hands a request on to it, by means of send. header has names and
// values in turn.
func Behind(ctx context.Context, d svc.Deps, s *svc.Session, r *http.Request, body []byte, send func(code int, kind, text string, header []string)) {
	g := nodeOf(d)
	v := g.visit(ctx, d, s)
	defer v.done()
	send(g.reply(v, r, body))
}

func (g *geth) reply(v *visit, r *http.Request, body []byte) (code int, kind, text string, header []string) {
	refuse := func(code int, text string) (int, string, string, []string) {
		return code, "text/plain; charset=utf-8", text + "\n", append(header, "X-Content-Type-Options", "nosniff")
	}
	origin := r.Header.Get("Origin")
	if r.Method == http.MethodOptions && r.Header.Get("Access-Control-Request-Method") != "" {
		header = []string{"Vary", "Origin, Access-Control-Request-Method, Access-Control-Request-Headers"}
		if origin != "" {
			header = append(header, "Access-Control-Allow-Headers", r.Header.Get("Access-Control-Request-Headers"), "Access-Control-Allow-Methods", r.Header.Get("Access-Control-Request-Method"),
				"Access-Control-Allow-Origin", "*", "Access-Control-Max-Age", "600")
		}
		return http.StatusNoContent, "", "", header
	}
	header = []string{"Vary", "Origin"}
	if origin != "" {
		header = append(header, "Access-Control-Allow-Origin", "*")
	}
	switch kind, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); {
	case r.Method == http.MethodGet && r.ContentLength <= 0 && r.URL.RawQuery == "", r.Method == http.MethodOptions, r.Method == http.MethodHead:
		return http.StatusOK, "", "", header
	case r.Method == http.MethodPut || r.Method == http.MethodDelete:
		return refuse(http.StatusMethodNotAllowed, "method not allowed")
	case r.ContentLength > maxBody:
		return refuse(http.StatusRequestEntityTooLarge, "content length too large ("+strconv.FormatInt(r.ContentLength, 10)+">"+strconv.Itoa(maxBody)+")")
	case kind != "application/json" && kind != "application/json-rpc" && kind != "application/jsonrequest":
		return refuse(http.StatusUnsupportedMediaType, "invalid content type, only application/json is supported")
	}
	return http.StatusOK, "application/json", v.answers(body, func(q *request) (any, error) { return g.ask(v, q) }), header
}
