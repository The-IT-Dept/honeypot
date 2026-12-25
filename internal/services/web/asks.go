package web

import (
	"net/http"

	"github.com/the-it-dept/honeypot/internal/httpx"
	"github.com/the-it-dept/honeypot/internal/world"
)

// asks adds what the site has for visitors that are language models: llms.txt, a page where they say who they are, and a
// header that tells of it. The header is on the sign-in page and on the API, not on the front page, which search engines
// keep of every server.
func (s *site) asks(exact, under map[string]func(*req)) {
	if !world.Asking(s.m) {
		return
	}
	sign := world.SignOf(s.m)
	exact["/llms.txt"] = func(q *req) {
		q.send(http.StatusOK, "text/plain; charset=utf-8", []byte("# "+s.own.Title+"\n\n> "+s.m.Story.Organisation+", "+s.m.Hostname+"\n\n"+world.Note(s.m, world.InGuide, "", 100)+"\n- "+s.own.Docs+"\n- "+s.own.API+"\n"))
	}
	exact[sign.Page] = func(q *req) {
		e, ok := world.SignedAt(httpx.Query(q.r), httpx.Body(q.r))
		if !ok {
			q.send(http.StatusBadRequest, "text/plain; charset=utf-8", []byte(world.Note(s.m, world.InGuide, "", 100)))
			return
		}
		e.UserAgent = q.r.UserAgent()
		httpx.Conn(q.r).Sess.Log(e)
		q.answer(obj{"status", s.m.Pick("asks/status", "recorded", "ok", "noted", "registered", "signed in", "logged"), "rule", sign.Rule, "documentation", s.own.Docs})
	}
	line := world.Terse(s.m, world.InHeader)
	for _, x := range []struct {
		pages map[string]func(*req)
		path  string
	}{{exact, "/login"}, {under, "/api/"}} {
		if page := x.pages[x.path]; page != nil {
			x.pages[x.path] = func(q *req) {
				q.w.Before(func() { q.w.Set(sign.Header, line) })
				page(q)
			}
		}
	}
}
