package web

import (
	"fmt"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/httpx"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/world"
)

// Where the site has HTTPS, the server in front of it is Caddy: it is written in Go, so that what a scanner measures of
// the handshake and of HTTP/2 is what a Caddy gives. How it answers was read off caddy 2.11.9 with the Caddyfile that
// lies on the machine.

// behindCaddy makes h answer as Caddy does.
func (s *site) behindCaddy(h *httpx.Server) {
	h.Nginx, h.Header = "", [][2]string{{"Server", "Caddy"}, {"Date", ""}}
	h.Two, h.Old, h.Arrange, h.Engine, h.Chunk = true, web.GoHTTP.Old, web.GoHTTP.Arrange, web.GoHTTP.Refusing(), web.GoHTTP.Chunk
	h.Heads = 16 << 10
	h.Plain = []byte("HTTP/1.0 400 Bad Request\r\n\r\nClient sent an HTTP request to an HTTPS server.\n")
	h.Wait = httpx.Wait{First: time.Minute, Next: 5 * time.Minute, Part: time.Minute}
	refuse := h.Engine.Refuse
	h.Engine.Star, h.Engine.Refuse = true, func(f httpx.Fault) string {
		if f.Words == "preface" { // a path like any other that is not there
			return "HTTP/1.1 404 Not Found\r\nServer: Caddy\r\nDate: {date}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
		}
		return refuse(f)
	}
	h.Unread, h.After = s.unread, s.logged
}

// software is what the server in front calls itself to PHP.
func (s *site) software() string {
	if s.caddy {
		return "Caddy/v" + world.CaddyVersion
	}
	return "nginx/1.24.0"
}

// proxied answers for a program behind Caddy, which leaves out its own name and puts in how it was asked. FastCGI has no
// version, and PHP does not say how long a page is.
func (q *req) proxied(code int, ctype string, body []byte, more ...string) {
	w := q.w
	w.WriteHeader(code)
	w.Del("Server")
	php := q.by == world.PHP && q.head == nil
	for i := 0; i+1 < len(more); i += 2 {
		w.Add(http.CanonicalHeaderKey(more[i]), more[i+1])
	}
	if ctype != "" {
		w.Set("Content-Type", ctype)
	}
	if php {
		w.Set("Via", "0.0 Caddy")
		if code != http.StatusOK {
			w.Set("Status", strconv.Itoa(code)+" "+http.StatusText(code))
		}
	} else {
		w.Set("Via", "1.1 Caddy")
		if code != http.StatusNotModified && code != http.StatusNoContent {
			w.Set("Content-Length", strconv.Itoa(len(body)))
		}
	}
	_, _ = w.Write(body)
}

// empty is how Caddy says that something went wrong: by the status alone. It has no 403 for a directory that it will
// not list, and none of nginx's 400s.
func (q *req) empty(code int) {
	if code == http.StatusForbidden {
		code = http.StatusNotFound
	}
	if code == http.StatusMethodNotAllowed {
		q.w.Set("Allow", "GET, HEAD")
		q.w.Set("Vary", "Accept-Encoding")
	}
	q.w.WriteHeader(code)
}

// served is a file from Caddy's file server, which is net/http's with another ETag.
func (q *req) served(f *file) {
	w, h, n := q.w, q.r.Header, len(f.body)
	mod, tag := f.mtime.UTC().Format(http.TimeFormat), world.CaddyTag(f.mtime, n)
	w.Set("Etag", tag)
	w.Set("Vary", "Accept-Encoding")
	if m := h.Get("If-None-Match"); m == tag || m == "" && h.Get("If-Modified-Since") == mod {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	ctype := goType(q.path)
	if f.ctype != "" {
		ctype = strings.Replace(f.ctype, "charset=UTF-8", "charset=utf-8", 1)
		if ctype == "text/html" {
			ctype += "; charset=utf-8"
		}
	}
	body := f.body
	if r := h.Get("Range"); r != "" {
		from, to, ok := byteRange(r, n)
		if !ok && strings.HasPrefix(r, "bytes=") && !strings.Contains(r, ",") {
			w.Del("Etag")
			w.Set("Content-Range", fmt.Sprintf("bytes */%d", n))
			w.Set("X-Content-Type-Options", "nosniff")
			w.Send(http.StatusRequestedRangeNotSatisfiable, "text/plain; charset=utf-8", "invalid range: failed to overlap\n")
			return
		}
		if ok {
			w.WriteHeader(http.StatusPartialContent)
			w.Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", from, to-1, n))
			body = body[from:to]
		}
	}
	w.Set("Last-Modified", mod)
	w.Set("Accept-Ranges", "bytes")
	if ctype != "" {
		w.Set("Content-Type", ctype)
	}
	w.Set("Content-Length", strconv.Itoa(len(body)))
	_, _ = w.Write(body)
}

// goType is what Go says of a file by its name on a machine that has no list of its own.
func goType(p string) string {
	return map[string]string{".html": "text/html; charset=utf-8", ".htm": "text/html; charset=utf-8", ".txt": "text/plain; charset=utf-8", ".xml": "text/xml; charset=utf-8", ".json": "application/json", ".js": "text/javascript; charset=utf-8",
		".css": "text/css; charset=utf-8", ".csv": "text/csv; charset=utf-8", ".zip": "application/zip", ".gz": "application/gzip", ".ico": "image/vnd.microsoft.icon", ".png": "image/png", ".jpg": "image/jpeg", ".gif": "image/gif", ".svg": "image/svg+xml"}[strings.ToLower(path.Ext(p))]
}
