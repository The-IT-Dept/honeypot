package web

import (
	"bytes"
	"net"
	"net/http"
	"slices"
	"sort"
	"strings"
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
	Keep string
	// Old answers an HTTP/1.0 request with an HTTP/1.0 status line.
	Old bool
	// Bad is the whole answer to something that is not HTTP. {date} is the time.
	Bad string
	// JSON is the format of bodies and JSONType their content type, if not application/json.
	JSON     Format
	JSONType string
}

// The servers the products are built on.
var (
	// GoHTTP is Go's net/http.
	GoHTTP = Style{Order: []string{"*", "Date", "Content-Length", "Connection", "Transfer-Encoding"}, Sorted: true, Old: true, JSON: GoLine,
		Bad: "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n400 Bad Request"}
	// Uvicorn runs FastAPI and Starlette applications.
	Uvicorn = Style{Order: []string{"date", "server", "content-length", "content-type", "*", "connection", "transfer-encoding"}, Fixed: map[string]string{"server": "uvicorn"},
		JSON: Compact, Bad: "HTTP/1.1 400 Bad Request\r\ncontent-type: text/plain; charset=utf-8\r\nconnection: close\r\n\r\nInvalid HTTP request received."}
	// Aiohttp runs Ray's dashboard and ComfyUI.
	Aiohttp = Style{Order: []string{"*", "Content-Type", "Content-Length", "Transfer-Encoding", "Date", "Server", "Connection"}, Fixed: map[string]string{"Server": "Python/3.12 aiohttp/3.13.2"}, Old: true,
		JSON: Python, JSONType: "application/json; charset=utf-8", Bad: "HTTP/1.0 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 15\r\nDate: {date}\r\nServer: Python/3.12 aiohttp/3.13.2\r\nConnection: close\r\n\r\n400 Bad Request"}
	// Tornado runs Jupyter.
	Tornado = Style{Order: []string{"Server", "Content-Type", "Date", "*", "Content-Length", "Transfer-Encoding", "Connection"}, Fixed: map[string]string{"Server": "TornadoServer/6.5.4"}, JSON: Python,
		Bad: "HTTP/1.1 400 Bad Request\r\n\r\n"}
	// Node is Node.js with Express or something like it.
	Node = Style{Order: []string{"*", "Content-Type", "Content-Length", "Date", "Connection", "Keep-Alive", "Transfer-Encoding"}, Keep: "Connection: keep-alive\r\nKeep-Alive: timeout=5\r\n", JSON: Compact,
		JSONType: "application/json; charset=utf-8", Bad: "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n"}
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

// wire sits between httpx and the connection and rewrites the head of each response in the server's style. httpx sends
// a head in one write, and it is the first after a request has been read.
type wire struct {
	net.Conn
	style *Style
	armed bool
	old   bool // the request was HTTP/1.0
}

func (w *wire) arm(r *http.Request) { w.armed, w.old = true, r.ProtoMajor == 1 && r.ProtoMinor == 0 }

func (w *wire) Write(p []byte) (int, error) {
	if !w.armed || !bytes.HasPrefix(p, []byte("HTTP/1.1 ")) {
		return w.Conn.Write(p)
	}
	w.armed = false
	if _, err := w.Conn.Write(w.style.head(p, w.old)); err != nil {
		return 0, err
	}
	return len(p), nil
}

// head puts a response head in order.
func (s *Style) head(p []byte, old bool) []byte {
	lines := strings.Split(strings.TrimSuffix(string(p), "\r\n\r\n"), "\r\n")
	status := lines[0]
	if s.Old && old {
		status = "HTTP/1.0" + strings.TrimPrefix(status, "HTTP/1.1")
	}
	type field struct{ k, v string }
	var rest []field
	listed := map[string]string{}
	known := map[string]string{} // lower case to the order's own casing
	for _, k := range s.Order {
		known[strings.ToLower(k)] = k
	}
	for _, l := range lines[1:] {
		k, v, _ := strings.Cut(l, ": ")
		if x, ok := known[strings.ToLower(k)]; ok {
			listed[x] = v
		} else if !strings.EqualFold(k, "connection") || !strings.EqualFold(v, "keep-alive") {
			rest = append(rest, field{k, v})
		}
	}
	if s.Sorted {
		sort.SliceStable(rest, func(i, j int) bool { return rest[i].k < rest[j].k })
	}
	var b bytes.Buffer
	b.WriteString(status + "\r\n")
	for _, k := range s.Order {
		v, ok := listed[k]
		if f, fixed := s.Fixed[k]; fixed && !ok {
			v, ok = f, true
		}
		switch strings.ToLower(k) {
		case "*":
			for _, f := range rest {
				b.WriteString(f.k + ": " + f.v + "\r\n")
			}
			continue
		case "date":
			v, ok = date(), true
		case "keep-alive":
			continue
		case "connection":
			if strings.EqualFold(v, "keep-alive") && (!old || s.Keep != "") { // HTTP/1.0 has to be told
				b.WriteString(s.Keep)
				continue
			}
		}
		if ok {
			b.WriteString(k + ": " + v + "\r\n")
		}
	}
	b.WriteString("\r\n")
	return b.Bytes()
}
