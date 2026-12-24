package web

import (
	"net/http"
	"slices"
	"strings"

	"github.com/the-it-dept/honeypot/internal/httpx"
)

// Style is how a server writes its responses: header names in its own casing and order, and its JSON.
type Style struct {
	// Order lists the headers. "*" is where the ones a handler set go, those not listed. A Date in it is filled in.
	Order []string
	// Fixed gives the value of headers that are always the same (Server).
	Fixed map[string]string
	// Sorted puts the "*" headers in alphabetical order, as net/http does.
	Sorted bool
	// Keep is sent when the connection stays open: "Connection: keep-alive" for some servers, nothing for most.
	Keep [][2]string
	// Old answers an HTTP/1.0 request with an HTTP/1.0 status line.
	Old bool
	// Quiet leaves out "Connection: close" for an HTTP/1.0 client that did not ask to stay, and so knows it.
	Quiet bool
	// Bad is the whole answer to something that is not HTTP. {date} is the time.
	Bad string
	// NoHost is the same for an HTTP/1.1 request with n Host headers instead of one, if the server minds.
	NoHost func(n int) string
	// JSON is the format of bodies and JSONType their content type, if not application/json.
	JSON     Format
	JSONType string
	// Types are the content types of files by their extension, where they are not what Go says.
	Types [][2]string
}

// What Python's mimetypes says.
var python = [][2]string{{".js", "text/javascript"}, {".css", "text/css"}, {".ico", "image/vnd.microsoft.icon"}}

const goBad = "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n400 Bad Request"

// The servers the products are built on.
var (
	// GoHTTP is Go's net/http.
	GoHTTP = Style{Order: []string{"*", "Date", "Content-Length", "Connection", "Transfer-Encoding"}, Sorted: true, Old: true, Quiet: true, JSON: GoLine,
		Bad: goBad, NoHost: func(n int) string {
			if n > 1 {
				return goBad + ": too many Host headers"
			}
			return goBad + ": missing required Host header"
		}}
	// Uvicorn runs FastAPI and Starlette applications.
	Uvicorn = Style{Order: []string{"date", "server", "content-length", "content-type", "*", "connection", "transfer-encoding"}, Fixed: map[string]string{"server": "uvicorn"},
		JSON: Compact, Types: [][2]string{{".ico", "image/vnd.microsoft.icon"}}, Bad: "HTTP/1.1 400 Bad Request\r\ncontent-type: text/plain; charset=utf-8\r\nconnection: close\r\n\r\nInvalid HTTP request received."}
	// Aiohttp runs Ray's dashboard and ComfyUI.
	Aiohttp = Style{Order: []string{"*", "Content-Type", "Content-Length", "Transfer-Encoding", "Date", "Server", "Connection"}, Fixed: map[string]string{"Server": "Python/3.12 aiohttp/3.13.2"}, Old: true,
		JSON: Python, Types: python, JSONType: "application/json; charset=utf-8", Bad: "HTTP/1.0 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 15\r\nDate: {date}\r\nServer: Python/3.12 aiohttp/3.13.2\r\nConnection: close\r\n\r\n400 Bad Request"}
	// Tornado runs Jupyter.
	Tornado = Style{Order: []string{"Server", "Content-Type", "Date", "*", "Content-Length", "Transfer-Encoding", "Connection"}, Fixed: map[string]string{"Server": "TornadoServer/6.5.4"}, JSON: Python, Types: python,
		Bad: "HTTP/1.1 400 Bad Request\r\n\r\n"}
	// Node is Node.js with Express or something like it.
	Node = Style{Order: []string{"*", "Content-Type", "Content-Length", "Date", "Connection", "Keep-Alive", "Transfer-Encoding"}, Keep: [][2]string{{"Connection", "keep-alive"}, {"Keep-Alive", "timeout=5"}}, JSON: Compact,
		Types:    [][2]string{{".js", "application/javascript; charset=UTF-8"}, {".css", "text/css; charset=UTF-8"}},
		JSONType: "application/json; charset=utf-8", Bad: "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n", NoHost: func(int) string {
			return "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nDate: {date}\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
		}}
	// Rust is a hyper or actix server: lower-case names.
	Rust = Style{Order: []string{"content-type", "*", "content-length", "transfer-encoding", "connection", "date"}, JSON: Compact, Bad: "HTTP/1.1 400 Bad Request\r\ncontent-length: 0\r\nconnection: close\r\ndate: {date}\r\n\r\n"}
)

// With returns the style with some fixed headers added, put in the order given before the first of Order.
func (s Style) With(kv ...string) Style {
	f := map[string]string{}
	for k, v := range s.Fixed {
		f[k] = v
	}
	var names []string
	for i := 0; i+1 < len(kv); i += 2 {
		if !slices.Contains(s.Order, kv[i]) {
			names = append(names, kv[i])
		}
		f[kv[i]] = kv[i+1]
	}
	s.Order, s.Fixed = append(names, s.Order...), f
	return s
}

// arrange puts a response head in the server's order.
func (s *Style) arrange(h *httpx.Head) {
	var rest, out [][2]string
	listed := map[string]string{}
	known := map[string]string{} // lower case to the order's own casing
	for _, k := range s.Order {
		known[strings.ToLower(k)] = k
	}
	for _, f := range h.Fields {
		if h.Old && s.Quiet && strings.EqualFold(f[0], "connection") && strings.EqualFold(f[1], "close") {
			continue
		}
		if x, ok := known[strings.ToLower(f[0])]; ok && h.Code != http.StatusSwitchingProtocols {
			listed[x] = f[1]
		} else if !strings.EqualFold(f[0], "connection") || !strings.EqualFold(f[1], "keep-alive") {
			rest = append(rest, f)
		}
	}
	if s.Sorted {
		slices.SortStableFunc(rest, func(a, b [2]string) int { return strings.Compare(a[0], b[0]) })
	}
	for _, k := range s.Order {
		v, ok := listed[k]
		if f, fixed := s.Fixed[k]; fixed && !ok {
			v, ok = f, true
		}
		switch strings.ToLower(k) {
		case "*":
			if h.Code != http.StatusSwitchingProtocols { // those of a WebSocket come last
				out = append(out, rest...)
			}
			continue
		case "date":
			v, ok = date(), true
		case "keep-alive":
			continue
		case "connection":
			if strings.EqualFold(v, "keep-alive") && (!h.Old || s.Keep != nil) { // HTTP/1.0 has to be told
				out = append(out, s.Keep...)
				continue
			}
		}
		if ok {
			out = append(out, [2]string{k, v})
		}
	}
	if h.Code == http.StatusSwitchingProtocols {
		out = append(out, rest...)
	}
	h.Fields = out
}
