package ai

import (
	"net/http"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
)

// expressCORS is what the cors package of Express does for one that lets every page call it: it answers a browser that
// asks for leave, and then reports false.
func expressCORS(r *web.Req) bool {
	if o := r.Header.Get("Origin"); o != "" {
		r.W.Set("Access-Control-Allow-Origin", event.Cut(o, 300))
	}
	if r.Method != http.MethodOptions {
		return true
	}
	r.W.Set("Access-Control-Allow-Methods", "GET,HEAD,PUT,PATCH,POST,DELETE")
	r.W.Set("Vary", "Origin, Access-Control-Request-Headers")
	if h := r.Header.Get("Access-Control-Request-Headers"); h != "" {
		r.W.Set("Access-Control-Allow-Headers", event.Cut(h, 1000))
	}
	r.W.Set("Content-Length", "0")
	r.W.WriteHeader(http.StatusNoContent)
	return false
}

// expressMissing is what Express says of a path that nothing answers for.
func expressMissing(r *web.Req) {
	r.W.Set("Content-Security-Policy", "default-src 'none'")
	r.W.Set("X-Content-Type-Options", "nosniff")
	r.HTML(404, "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<title>Error</title>\n</head>\n<body>\n<pre>Cannot "+r.Method+" "+htmlText.Replace(event.Cut(r.URL.EscapedPath(), 500))+"</pre>\n</body>\n</html>\n")
}
