package web

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"
)

const serverName = "nginx/1.24.0 (Ubuntu)"

// titles are nginx's words for the statuses it answers itself.
var titles = map[int]string{301: "301 Moved Permanently", 400: "400 Bad Request", 401: "401 Authorization Required", 403: "403 Forbidden", 404: "404 Not Found",
	405: "405 Not Allowed", 414: "414 Request-URI Too Large", 502: "502 Bad Gateway", 505: "505 HTTP Version Not Supported"}

// errorPage is nginx's, with an optional second line.
func errorPage(title, more string) string {
	h := title
	if more != "" {
		h, more = "400 Bad Request", "<center>"+more+"</center>\r\n"
	}
	return "<html>\r\n<head><title>" + title + "</title></head>\r\n<body>\r\n<center><h1>" + h + "</h1></center>\r\n" + more + "<hr><center>" + serverName + "</center>\r\n</body>\r\n</html>\r\n"
}

// keepAlive tells whether the connection stays open after this response, for the header; httpx decides the same way.
func keepAlive(r *http.Request) string {
	c := r.Header.Get("Connection")
	if r.Close || strings.EqualFold(c, "close") || r.ProtoMinor == 0 && !strings.EqualFold(c, "keep-alive") {
		return "close"
	}
	return "keep-alive"
}

// send answers as nginx does for something of its own: a length, and the headers in its order. more are names and values
// of what follows Connection, except for Last-Modified and Location, which go before it.
func (q *req) send(code int, ctype string, body []byte, more ...string) {
	w := q.w
	w.WriteHeader(code)
	if ctype != "" {
		w.Set("Content-Type", ctype)
	}
	if code != http.StatusNotModified {
		w.Set("Content-Length", strconv.Itoa(len(body)))
	}
	for i := 0; i+1 < len(more); i += 2 {
		if more[i] == "Last-Modified" || more[i] == "Location" {
			w.Set(more[i], more[i+1])
		}
	}
	w.Set("Connection", keepAlive(q.r))
	for i := 0; i+1 < len(more); i += 2 {
		if more[i] != "Last-Modified" && more[i] != "Location" {
			w.Add(more[i], more[i+1])
		}
	}
	_, _ = w.Write(body)
}

// dynamic answers as nginx does for a program behind it: chunked, with the program's own headers last.
func (q *req) dynamic(code int, ctype, body string, more ...string) {
	if q.r.Method == http.MethodHead || q.r.ProtoMinor == 0 || body == "" {
		q.send(code, ctype, []byte(body), more...)
		return
	}
	w := q.w
	w.WriteHeader(code)
	w.Set("Content-Type", ctype)
	w.Set("Transfer-Encoding", "chunked")
	w.Set("Connection", keepAlive(q.r))
	for i := 0; i+1 < len(more); i += 2 {
		w.Add(more[i], more[i+1])
	}
	_, _ = io.WriteString(w, body)
	w.Flush()
}

func (q *req) html(body string, more ...string) {
	q.dynamic(http.StatusOK, "text/html; charset=UTF-8", body, more...)
}
func (q *req) json(body string, more ...string) {
	q.dynamic(http.StatusOK, "application/json", body, more...)
}

// fail is one of nginx's error pages.
func (q *req) fail(code int) {
	switch code {
	case http.StatusBadRequest, http.StatusRequestURITooLong, http.StatusHTTPVersionNotSupported, http.StatusMethodNotAllowed:
		// These end the connection. nginx leaves it open after a 405, but httpx cannot write "Not Allowed" as the reason.
		q.close(titles[code], errorPage(titles[code], ""))
	default:
		q.send(code, "text/html", []byte(errorPage(titles[code], "")))
	}
}

// close writes a whole response by hand and ends the connection.
func (q *req) close(status, page string) {
	c, _, err := q.w.Hijack()
	if err != nil {
		return
	}
	if q.r.Method == http.MethodHead {
		page = ""
	}
	_, _ = fmt.Fprintf(c, "HTTP/1.1 %s\r\nServer: %s\r\nDate: %s\r\nContent-Type: text/html\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		status, serverName, time.Now().UTC().Format(http.TimeFormat), len(page), page)
}

// moved is the redirect nginx makes for a directory without its slash.
func (q *req) moved(to string) {
	scheme, host := "http", hostOf(q.r)
	if q.r.TLS != nil {
		scheme = "https"
	}
	if i := strings.LastIndexByte(q.r.Host, ':'); i >= 0 && !strings.HasSuffix(q.r.Host, "]") {
		if p := q.r.Host[i:]; p != ":80" && p != ":443" {
			host += p
		}
	}
	u := url.URL{Scheme: scheme, Host: host, Path: to, RawQuery: q.r.URL.RawQuery}
	q.send(http.StatusMovedPermanently, "text/html", []byte(errorPage(titles[301], "")), "Location", u.String())
}

// redirect is one made by a program.
func (q *req) redirect(to string, more ...string) {
	q.send(http.StatusFound, "text/html; charset=UTF-8", nil, append([]string{"Location", to}, more...)...)
}

// file is something nginx serves from its root.
type file struct {
	body  []byte
	mtime time.Time
	ctype string
}

var types = map[string]string{".html": "text/html", ".txt": "text/plain", ".xml": "text/xml", ".json": "application/json", ".js": "application/javascript", ".css": "text/css",
	".zip": "application/zip", ".ico": "image/x-icon", ".png": "image/png", ".jpg": "image/jpeg", ".gif": "image/gif", ".svg": "image/svg+xml"}

func typeOf(p string) string {
	if t := types[strings.ToLower(path.Ext(p))]; t != "" {
		return t
	}
	return "application/octet-stream"
}

// static serves a file with the validators, and a single range, as nginx does.
func (q *req) static(f *file) {
	ctype := f.ctype
	if ctype == "" {
		ctype = typeOf(q.path)
	}
	mod := f.mtime.UTC().Format(http.TimeFormat)
	tag := fmt.Sprintf(`"%x-%x"`, f.mtime.Unix(), len(f.body))
	h := q.r.Header
	if m := h.Get("If-None-Match"); m == tag || m == "" && h.Get("If-Modified-Since") == mod {
		q.send(http.StatusNotModified, "", nil, "Last-Modified", mod, "ETag", tag)
		return
	}
	n := len(f.body)
	if from, to, ok := byteRange(h.Get("Range"), n); ok {
		q.send(http.StatusPartialContent, ctype, f.body[from:to], "Last-Modified", mod, "ETag", tag, "Content-Range", fmt.Sprintf("bytes %d-%d/%d", from, to-1, n))
		return
	}
	q.send(http.StatusOK, ctype, f.body, "Last-Modified", mod, "ETag", tag, "Accept-Ranges", "bytes")
}

// byteRange reads "bytes=a-b", "bytes=a-" or "bytes=-n" within n bytes. Anything else is no range.
func byteRange(h string, n int) (from, to int, ok bool) {
	a, b, found := strings.Cut(strings.TrimPrefix(h, "bytes="), "-")
	if !found || !strings.HasPrefix(h, "bytes=") {
		return 0, 0, false
	}
	x, errA := strconv.ParseUint(a, 10, 31)
	y, errB := strconv.ParseUint(b, 10, 31)
	switch {
	case a == "" && errB == nil && y > 0:
		return max(0, n-int(y)), n, n > 0
	case errA == nil && int(x) < n && b == "":
		return int(x), n, true
	case errA == nil && errB == nil && x <= y && int(x) < n:
		return int(x), min(int(y)+1, n), true
	}
	return 0, 0, false
}

// entry is a line of a directory listing.
type entry struct {
	name  string // ends in a slash for a directory
	mtime time.Time
	size  int
}

// listing is nginx's autoindex page.
func listing(dir string, l []entry) string {
	var b strings.Builder
	b.WriteString("<html>\r\n<head><title>Index of " + dir + "</title></head>\r\n<body>\r\n<h1>Index of " + dir + "</h1><hr><pre><a href=\"../\">../</a>\r\n")
	for _, e := range l {
		size := "-"
		if !strings.HasSuffix(e.name, "/") {
			size = strconv.Itoa(e.size)
		}
		fmt.Fprintf(&b, "<a href=\"%s\">%s</a>%*s%s%20s\r\n", e.name, e.name, max(0, 50-len(e.name))+1, "", e.mtime.UTC().Format("02-Jan-2006 15:04"), size)
	}
	b.WriteString("</pre><hr></body>\r\n</html>\r\n")
	return b.String()
}
