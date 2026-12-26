package web

import (
	"net/http"
	"slices"
	"strings"

	"github.com/the-it-dept/honeypot/internal/httpx"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/svc"
)

// behind is another service of this program that a name leads to, without the TLS that it has on a port of its own.
func (s *site) behind(name string) svc.Service {
	x := s.d.Behind(name)
	if a, ok := x.(*web.App); ok && a.TLS != nil {
		plain := *a
		plain.TLS = nil
		return &plain
	}
	return x
}

// through hands the request to another service, as the proxy that this server is, and reports whether there is one.
func (q *req) through(name string) bool {
	to := q.s.behind(name)
	if to == nil {
		return false
	}
	if size, _ := httpx.Sample(q.r); size > int64(len(httpx.Body(q.r))) {
		q.empty413()
		return true
	}
	httpx.Conn(q.r).Sess.Behind(name)
	scheme := strings.TrimSuffix(q.origin(), "://"+q.r.Host)
	from := httpx.Conn(q.r).Sess.Src.Addr().String()
	more := [][2]string{{"X-Forwarded-For", from}, {"X-Forwarded-Host", q.r.Host}, {"X-Forwarded-Proto", scheme}}
	if q.s.caddy {
		more = append(more, [2]string{"Via", httpx.Proto(q.r)[len("HTTP/"):] + " Caddy"})
	} else {
		more = [][2]string{{"X-Forwarded-For", from}, {"X-Forwarded-Proto", scheme}, {"X-Real-Ip", from}}
	}
	if httpx.Forward(q.w, q.r, to, more, q.passedOn) != nil {
		if q.s.caddy {
			q.empty(http.StatusBadGateway)
		} else {
			q.w.Fail(http.StatusBadGateway)
		}
	}
	return true
}

func (q *req) empty413() {
	if q.s.caddy {
		q.empty(http.StatusRequestEntityTooLarge)
		return
	}
	q.w.Fail(http.StatusRequestEntityTooLarge)
}

// passedOn writes the head of another server's answer as Caddy and nginx pass one on: Caddy leaves the other its name
// and puts itself in Via, and nginx has its own name and the length before the rest.
func (q *req) passedOn(res *http.Response) {
	w := q.w
	var names []string
	for k := range res.Header {
		if !slices.Contains(httpx.Hops, k) && k != "Content-Length" {
			names = append(names, k)
		}
	}
	slices.Sort(names)
	upgraded := res.StatusCode == http.StatusSwitchingProtocols
	if q.s.caddy {
		if !upgraded { // then it does neither
			w.Del("Server")
			w.Set("Via", "1.1 Caddy")
		}
		if res.Header.Get("Date") != "" {
			w.Del("Date")
		}
		for _, k := range names {
			for _, v := range res.Header[k] {
				w.Add(strings.Replace(k, "Sec-Websocket-", "Sec-WebSocket-", 1), v)
			}
		}
		return
	}
	if v := res.Header.Get("Content-Type"); v != "" {
		w.Set("Content-Type", v)
	}
	switch {
	case upgraded:
	case res.ContentLength < 0:
		w.Set("Transfer-Encoding", "chunked")
	case res.Header.Get("Content-Length") != "":
		w.Set("Content-Length", "") // which has its place here, and its value from the body
	}
	if upgraded {
		w.Set("Connection", "upgrade") // in small letters, whatever the other wrote
	} else {
		w.Set("Connection", keepAlive(w))
	}
	for _, k := range names {
		if k == "Content-Type" || k == "Date" || k == "Server" || strings.HasPrefix(k, "X-Accel-") {
			continue
		}
		for _, v := range res.Header[k] {
			w.Add(k, v)
		}
	}
}
