package ai

import (
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/ai/web/webtest"
)

// What the server says before anybody asks it anything is in the search engines, so it has to be the real one's to the
// byte (jupyter_server 2.21.3 and JupyterLab 4.7.0, recorded).
func TestJupyterAnswersAsTheRealOne(t *testing.T) {
	c := webtest.New(t, "jupyter")
	date := regexp.MustCompile(`(Date|Last-Modified): [^\r]*`)
	cookie := regexp.MustCompile(`Set-Cookie: (username-gpu-example-test-8888|_xsrf)="?2\|[^\r]*; expires=[^\r]* GMT(; HttpOnly)?; Path=/`)
	tag := regexp.MustCompile(`Etag: "[0-9a-f]{40}"`)
	head := func(req string) (string, string) {
		s := c.Raw(req + " HTTP/1.1\r\nHost: gpu.example.test:8888\r\nConnection: close\r\n\r\n")
		h, body, _ := strings.Cut(s, "\r\n\r\n")
		return tag.ReplaceAllString(cookie.ReplaceAllString(date.ReplaceAllString(h, "$1: D"), "Set-Cookie: $1$2"), "Etag: E"), body
	}
	const (
		first  = "\r\nServer: TornadoServer/6.6.2\r\nContent-Type: "
		policy = "\r\nDate: D\r\nX-Content-Type-Options: nosniff\r\nContent-Security-Policy: frame-ancestors 'self'; report-uri /api/security/csp-report"
		user   = "\r\nSet-Cookie: username-gpu-example-test-8888; HttpOnly"
		xsrf   = "\r\nSet-Cookie: _xsrf"
		end    = "\r\nConnection: close"
	)
	for _, x := range [][3]string{
		{"GET /", "HTTP/1.1 302 Found" + first + "text/html; charset=UTF-8\r\nDate: D\r\nLocation: /lab?\r\nContent-Length: 0" + end, ""},
		{"GET /api/", "HTTP/1.1 302 Found" + first + "text/html; charset=UTF-8\r\nDate: D\r\nLocation: /api\r\nContent-Length: 0" + end, ""},
		{"GET /api", "HTTP/1.1 200 OK" + first + "application/json" + policy + "; default-src 'none'\r\nEtag: E\r\nContent-Length: 21" + user + end, `{"version": "2.21.3"}`},
		{"GET /nope", "HTTP/1.1 404 Not Found" + first + "text/html" + policy + "\r\nContent-Length: 2957" + user + xsrf + end, "*"},
		{"GET /login", "HTTP/1.1 404 Not Found" + first + "text/html" + policy + "\r\nContent-Length: 2957" + user + xsrf + end, "*"},
		{"GET /api/terminals/7", "HTTP/1.1 404 Not Found" + first + "application/json" + policy + "; default-src 'none'\r\nContent-Length: 52" + user + end, `{"message": "Terminal not found: 7", "reason": null}`},
		{"GET /api/contents/nope", "HTTP/1.1 404 Not Found" + first + "application/json" + policy + "; default-src 'none'\r\nContent-Length: 40" + user + end, "file or directory '/nope' does not exist"},
		{"DELETE /api", "HTTP/1.1 405 Method Not Allowed" + first + "application/json" + policy + "; default-src 'none'\r\nContent-Length: 49" + user + end, `{"message": "Method Not Allowed", "reason": null}`},
		{"GET /lab/api/settings", "HTTP/1.1 200 OK" + first + "application/json" + policy + "; default-src 'none'\r\nEtag: E\r\nContent-Length: 163970" + user + end, "*"},
		{"GET /static/logo/logo.png", "HTTP/1.1 200 OK" + first + "image/png" + policy + "\r\nAccept-Ranges: bytes\r\nLast-Modified: D\r\nCache-Control: no-cache\r\nContent-Length: 5922" + user + end, "*"},
	} {
		h, body := head(x[0])
		if h != x[1] || x[2] != "*" && body != x[2] {
			t.Errorf("%s:\n%s\nnot\n%s\n%.200s", x[0], h, x[1], body)
		}
	}
	if h, body := head("GET /lab"); !strings.HasSuffix(h, user+xsrf+end) || strings.Contains(body, "{STORE}") || len(body) < 4020 || len(body) > 4050 {
		t.Errorf("%d\n%s", len(body), h)
	}
	// Notebook, which has pages of its own, is not installed, and says so as the real one does without it.
	for _, p := range []string{"/tree", "/terminals/1", "/notebooks/a.ipynb", "/static/notebook/main.12ccfc049df5b3f2.js"} {
		if h, body := head("GET " + p); !strings.HasPrefix(h, "HTTP/1.1 404 Not Found") || len(body) != 2957 {
			t.Errorf("%s: %d\n%s", p, len(body), h)
		}
	}
}

// A client that brings its cookie back is the same person, and one that made it up is not.
func TestJupyterKnowsItsCookie(t *testing.T) {
	c := webtest.New(t, "jupyter")
	res, first := c.Do("GET", "/api/me", "")
	given := res.Header.Get("Set-Cookie")
	given, _, _ = strings.Cut(given, ";")
	res, again := c.Do("GET", "/api/me", "", "Cookie: "+given)
	if first != again || res.Header.Get("Set-Cookie") != "" || !strings.Contains(first, `"name": "Anonymous `) {
		t.Errorf("%s\n%s\n%v", first, again, res.Header)
	}
	if res, other := c.Do("GET", "/api/me", "", "Cookie: "+strings.Replace(given, "|1:0|", "|1:1|", 1)); other == first || res.Header.Get("Set-Cookie") == "" {
		t.Error("a forged cookie is taken")
	}
	if res, _ := c.Do("GET", "/api", "", `If-None-Match: `+etag(`{"version": "2.21.3"}`)); res.StatusCode != http.StatusNotModified {
		t.Error(res.StatusCode)
	}
}

func TestJupyterMetrics(t *testing.T) {
	c := webtest.New(t, "jupyter")
	res, page := c.Do("GET", "/metrics", "")
	if res.Header.Get("Content-Type") != "text/plain; version=1.0.0; charset=utf-8" || len(page) < 15_000 {
		t.Error(res.Header, len(page))
	}
	has(t, page, `jupyter_server_info{version="2.21.3"} 1.0`, `http_request_duration_seconds_bucket{handler="jupyter_server.base.handlers.Template404",le="0.005",method="GET",status_code="404"} `, "\njupyter_server_started_timestamp_seconds 1.")
	if strings.Contains(page, "HANDLER") || strings.Contains(page, "\n\n") {
		t.Error("the template shows")
	}
	if started := jupyterTime(jupyterStart(c.Deps.Machine)); strings.HasSuffix(started, ".000000Z") {
		t.Error(started)
	} else if at, err := time.Parse(time.RFC3339Nano, started); err != nil || at.Sub(c.Deps.Machine.Boot) < 5*time.Second {
		t.Error(started, err)
	}
}
