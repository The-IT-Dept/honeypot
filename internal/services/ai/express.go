package ai

import (
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
)

// expressMissing is what Express says of a path that nothing answers for.
func expressMissing(r *web.Req) {
	r.W.Set("Content-Security-Policy", "default-src 'none'")
	r.W.Set("X-Content-Type-Options", "nosniff")
	r.HTML(404, "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<title>Error</title>\n</head>\n<body>\n<pre>Cannot "+r.Method+" "+htmlText.Replace(event.Cut(r.URL.EscapedPath(), 500))+"</pre>\n</body>\n</html>\n")
}
