package httpx

import (
	"net/http"
	"path"
	"strings"
)

// nginx has statuses of its own, which it sends as 400.
const (
	headerTooLarge = 494
	plainOnTLS     = 497
)

// nginxReasons are where nginx's words differ from net/http's. It calls a redirect of its own "Moved Temporarily", but
// one made by a program behind it keeps that program's words, so 302 is not here.
var nginxReasons = map[int]string{http.StatusMethodNotAllowed: "Not Allowed", http.StatusRequestTimeout: "Request Time-out",
	http.StatusRequestURITooLong: "Request-URI Too Large", http.StatusServiceUnavailable: "Service Temporarily Unavailable",
	http.StatusGatewayTimeout: "Gateway Time-out"}

// nginxTitles are where the title of the page is not the status and its reason.
var nginxTitles = map[int]string{http.StatusUnauthorized: "401 Authorization Required", headerTooLarge: "400 Request Header Or Cookie Too Large",
	plainOnTLS: "400 The plain HTTP request was sent to HTTPS port"}

func nginxStatus(code int) string {
	if code >= headerTooLarge && code < 500 {
		code = http.StatusBadRequest
	}
	if r, ok := nginxReasons[code]; ok {
		return itoa(code) + " " + r
	}
	return itoa(code) + " " + http.StatusText(code)
}

const padding = "<!-- a padding to disable MSIE and Chrome friendly error page -->\r\n"

// nginxPage is nginx's page for a status, padded for the browsers that would show their own if it were short.
func nginxPage(name string, code int, agent string) string {
	title, more := nginxStatus(code), ""
	h := title
	if t, ok := nginxTitles[code]; ok {
		if title = t; code == http.StatusUnauthorized {
			h = t
		} else {
			more = "<center>" + strings.TrimPrefix(t, "400 ") + "</center>\r\n"
		}
	}
	page := "<html>\r\n<head><title>" + title + "</title></head>\r\n<body>\r\n<center><h1>" + h + "</h1></center>\r\n" + more +
		"<hr><center>" + name + "</center>\r\n</body>\r\n</html>\r\n"
	opera := strings.Contains(agent, "Opera")
	ie := strings.Contains(agent, "MSIE ") && !opera
	chrome := !ie && !opera && !strings.Contains(agent, "Gecko/") && strings.Contains(agent, "Chrome/")
	if code >= 400 && (ie || chrome) {
		page += strings.Repeat(padding, 6)
	}
	return page
}

// NginxPage is the page of an nginx of that name for a status: "nginx/1.24.0 (Ubuntu)".
func NginxPage(name string, code int) string { return nginxPage(name, code, "") }

// nginxAnswer is the whole of nginx's answer to a request it refuses. r may be nil.
func nginxAnswer(name string, h *head, r *http.Request) []byte {
	agent, method := "", ""
	if r != nil && h.line { // otherwise nginx never got to know
		agent, method = r.UserAgent(), r.Method
	}
	page := nginxPage(name, h.code, agent)
	b := "HTTP/1.1 " + nginxStatus(h.code) + "\r\nServer: " + name + "\r\nDate: " + date() + "\r\nContent-Type: text/html\r\nContent-Length: " +
		itoa(len(page)) + "\r\nConnection: close\r\n\r\n"
	switch {
	case h.bare:
		b = page
	case method != http.MethodHead:
		b += page
	}
	return []byte(b)
}

// CleanPath resolves the decoded path of a request as nginx does. ok is false for one that climbs above the root or
// holds a NUL, which nginx calls a bad request.
func CleanPath(p string) (_ string, ok bool) {
	if p == "" || p[0] != '/' || strings.IndexByte(p, 0) >= 0 {
		return "", false
	}
	depth := 0
	for _, s := range strings.Split(p, "/") {
		switch s {
		case "", ".":
		case "..":
			if depth--; depth < 0 {
				return "", false
			}
		default:
			depth++
		}
	}
	c := path.Clean(p)
	if c != "/" && (strings.HasSuffix(p, "/") || strings.HasSuffix(p, "/.") || strings.HasSuffix(p, "/..")) {
		c += "/"
	}
	return c, true
}
