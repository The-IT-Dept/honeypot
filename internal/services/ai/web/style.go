package web

import (
	"crypto/sha1" //nolint:gosec // what Express takes
	"encoding/base64"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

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
	// Plain is what a client gets that speaks plain HTTP where TLS is: Go's words if it is nil, and nothing if it is empty.
	Plain []byte
	// NoHost is the same for an HTTP/1.1 request with n Host headers instead of one, if the server minds.
	NoHost func(n int) string
	// Engine reads the requests in place of those two, and Refuse is its answer to one that it does not take.
	Engine *httpx.Engine
	Refuse func(*Style, httpx.Fault) string
	// Chunk is how long a body may be before it goes in chunks, for a server that then does not wait to learn its length.
	Chunk int
	// Wait is how long it waits for a client that says nothing: nothing in it for a server that waits for ever.
	Wait httpx.Wait
	// JSON is the format of bodies and JSONType their content type, if not application/json.
	JSON     Format
	JSONType string
	// Types are the content types of files by their extension, where they are not what Go says.
	Types [][2]string
	// HeadApart is a server that does not answer HEAD where it answers GET.
	HeadApart bool
	// FileHead sets what it says of a file besides its type and length.
	FileHead func(r *Req, name string, size int64)
}

// What Python's mimetypes says.
var python = [][2]string{{".js", "text/javascript"}, {".css", "text/css"}, {".ico", "image/vnd.microsoft.icon"}}

// refusals of the servers below, as they were recorded.
func goRefuses(_ *Style, f httpx.Fault) string {
	if f.Words == "preface" {
		return "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nDate: {date}\r\nContent-Length: 0\r\n\r\n"
	}
	const head = "Content-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n"
	line := strconv.Itoa(f.Code) + " " + http.StatusText(f.Code)
	if f.Code == http.StatusNotImplemented {
		return "HTTP/1.1 " + line + "\r\n" + head + f.Words
	}
	if f.Words != "" {
		line += ": " + f.Words
	}
	return "HTTP/1.1 " + line + "\r\n" + head + line
}

func aiohttpRefuses(s *Style, f httpx.Fault) string {
	text := httpx.PyFault(f)
	if f.Code != http.StatusBadRequest {
		text = "Got more than 8190 bytes (" + strconv.Itoa(len(f.Before)) + ") when reading " + f.Words + "."
	}
	return "HTTP/1.0 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: " + strconv.Itoa(len(text)) + "\r\nDate: {date}\r\nServer: " + s.Fixed["Server"] + "\r\n\r\n" + text
}

// sniffed stands for the Content-Type of a body whose handler did not name one: Go looks at the bytes, and puts what it
// finds after its own headers.
const sniffed = "\x00type"

// tagged stands for the ETag of an answer that Express made itself, which comes after its length; that of a file is among
// the headers of the file.
const tagged = "\x00etag"

// early stands for the content type of an error of Micronaut's, which it sets before anything else.
const early = "\x00early"

func always(s string) func(*Style, httpx.Fault) string {
	return func(*Style, httpx.Fault) string { return s }
}

// The servers the products are built on.
var (
	// GoHTTP is Go's net/http.
	GoHTTP = Style{Order: []string{"*", "Date", "Content-Length", sniffed, "Connection", "Transfer-Encoding"}, Sorted: true, Old: true, Quiet: true, JSON: GoLine, Chunk: 2048,
		Engine: &httpx.Go, Refuse: goRefuses}
	// Uvicorn runs FastAPI and Starlette applications, with httptools where that is installed.
	Uvicorn = Style{Order: []string{"date", "server", "allow", "content-length", "content-type", "*", "connection", "transfer-encoding"}, Fixed: map[string]string{"server": "uvicorn"}, Wait: httpx.Wait{Next: 5 * time.Second}, HeadApart: true,
		JSON: Compact, Types: [][2]string{{".ico", "image/vnd.microsoft.icon"}}, Engine: &httpx.LLHTTP,
		Refuse: always("HTTP/1.1 400 Bad Request\r\ndate: {date}\r\nserver: uvicorn\r\ncontent-type: text/plain; charset=utf-8\r\ncontent-length: 30\r\nconnection: close\r\n\r\nInvalid HTTP request received.")}
	// UvicornH11 is Uvicorn without httptools.
	UvicornH11 = func() Style {
		s := Uvicorn
		s.Order = append(slices.Clone(s.Order[:len(s.Order)-2]), "Connection", "Transfer-Encoding")
		s.Engine, s.Refuse = &httpx.H11, always("HTTP/1.1 400 Bad Request\r\ncontent-type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\nInvalid HTTP request received.")
		return s
	}()
	// Aiohttp runs Ray's dashboard and ComfyUI.
	Aiohttp = Style{Order: []string{"*", "Content-Type", "Allow", "Content-Length", "Transfer-Encoding", "Date", "Server", "Connection"}, Fixed: map[string]string{"Server": "Python/3.12 aiohttp/3.13.2"}, Old: true, Quiet: true,
		JSON: Python, Types: python, JSONType: "application/json; charset=utf-8", Engine: &httpx.Aiohttp, Refuse: aiohttpRefuses}
	// Tornado runs Jupyter.
	Tornado = Style{Order: []string{"Server", "Content-Type", "Date", "*", "Content-Length", "Transfer-Encoding", "Set-Cookie", "Connection"}, Fixed: map[string]string{"Server": "TornadoServer/6.6.2"}, Quiet: true, JSON: Python, Types: python,
		Engine: &httpx.Tornado, Refuse: func(_ *Style, f httpx.Fault) string {
			if f.Code != http.StatusBadRequest { // too long
				return ""
			}
			return "HTTP/1.1 400 Bad Request\r\n\r\n"
		}}
	// Node is Node.js with Express or something like it.
	Node = Style{Order: []string{"*", "Content-Type", "Content-Length", "Date", "Connection", "Keep-Alive", "Transfer-Encoding"}, Keep: [][2]string{{"Connection", "keep-alive"}, {"Keep-Alive", "timeout=5"}}, JSON: Compact, Wait: httpx.Wait{First: 75 * time.Second, Next: 6 * time.Second, Late: "HTTP/1.1 408 Request Timeout\r\nConnection: close\r\n\r\n"}, // a second more than it says
		Types:    [][2]string{{".js", "application/javascript; charset=UTF-8"}, {".css", "text/css; charset=UTF-8"}},
		JSONType: "application/json; charset=utf-8", Engine: &httpx.Node, Refuse: func(_ *Style, f httpx.Fault) string {
			switch f.Words {
			case "no host":
				return "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nDate: {date}\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
			case "hang up":
				return ""
			}
			return "HTTP/1.1 " + strconv.Itoa(f.Code) + " " + http.StatusText(f.Code) + "\r\nConnection: close\r\n\r\n"
		}}
	// Express is Node with Express, of an application that npm unpacked: all its files are of one date.
	Express = func() Style {
		s := Node
		s.Order = slices.Insert(slices.Clone(s.Order), 3, tagged)
		s.Types = append(slices.Clone(s.Types), [2]string{".html", "text/html; charset=UTF-8"}, [2]string{".json", "application/json; charset=UTF-8"})
		s.FileHead = func(r *Req, _ string, size int64) {
			r.W.Set("Accept-Ranges", "bytes")
			r.W.Set("Cache-Control", "public, max-age=0")
			r.W.Set("Last-Modified", "Sat, 26 Oct 1985 08:15:00 GMT")
			r.W.Set("ETag", `W/"`+strconv.FormatInt(size, 16)+`-7438674ba0"`)
		}
		return s
	}()
	// Micronaut is that of Java, on Netty. It dates only what a handler made: an empty date is none.
	Micronaut = Style{Order: []string{sniffed, early, "date", "content-type", "*", "content-length", "connection", "transfer-encoding"}, JSON: Compact, Types: [][2]string{{".ico", "image/x-icon"}},
		Bad: "HTTP/1.1 400 Bad Request\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"}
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

// Waits returns the style of a server that hangs up on a client which says nothing for so long: before its first request
// and after an answer. 0 is never.
func (s Style) Waits(first, next time.Duration) Style {
	s.Wait = httpx.Wait{First: first, Next: next}
	return s
}

// Arrange is arrange for a server that is not an App: Go's, in front of the machine's site.
func (s Style) Arrange(h *httpx.Head) { s.arrange(h) }

// Refusing is the style's engine with its answers.
func (s Style) Refusing() *httpx.Engine {
	return s.Engine.With(func(f httpx.Fault) string { return s.Refuse(&s, f) })
}

// arrange puts a response head in the server's order.
func (s *Style) arrange(h *httpx.Head) {
	var rest, out [][2]string
	listed := map[string]string{}
	var cookies []string
	known := map[string]string{} // lower case to the order's own casing
	for _, k := range s.Order {
		known[strings.ToLower(k)] = k
	}
	for _, f := range h.Fields {
		if h.Old && s.Quiet && strings.EqualFold(f[0], "connection") && strings.EqualFold(f[1], "close") {
			continue
		}
		x, ok := known[strings.ToLower(f[0])]
		ok = ok && (x != "Content-Length" || !s.Sorted || h.Counted) // what a handler of Go's says is among its own
		if ok && x == "Set-Cookie" {
			cookies = append(cookies, f[1])
		} else if ok && h.Code != http.StatusSwitchingProtocols {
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
		case "set-cookie":
			for _, c := range cookies {
				out = append(out, [2]string{k, c})
			}
			continue
		case "date":
			if ok && v == "" {
				continue
			}
			v, ok = date(), true
			if h.Code == http.StatusSwitchingProtocols && slices.ContainsFunc(rest, func(f [2]string) bool { return f[0] == k }) {
				continue // that of a server behind this one
			}
		case "keep-alive":
			continue
		case "connection":
			if strings.EqualFold(v, "keep-alive") && (!h.Old || s.Keep != nil) { // HTTP/1.0 has to be told
				out = append(out, s.Keep...)
				continue
			}
		}
		if ok {
			switch k {
			case sniffed:
				k = "Content-Type"
			case tagged:
				k = "ETag"
			case early:
				k = "content-type"
			}
			out = append(out, [2]string{k, v})
		}
	}
	if h.Code == http.StatusSwitchingProtocols {
		out = append(out, rest...)
	}
	h.Fields = out
}

// Early puts the content type of an error first. It is for After, with Micronaut.
func Early(r *Req) {
	code, _, _ := r.W.Whole()
	kind := r.W.Header().Get("Content-Type")
	switch {
	case kind == "text/html": // a page of its own disk, which it does not date
		r.W.Set(sniffed, kind)
		r.W.Set("date", "")
	case kind != "" && code >= http.StatusBadRequest:
		r.W.Set(early, kind)
	default:
		return
	}
	r.W.Del("Content-Type")
}

// Tag gives an answer the ETag that Express works out of its body. It is for After.
func Tag(r *Req) {
	if _, b, ok := r.W.Whole(); ok && len(b) > 0 && !r.W.Has("ETag") && !r.W.Has("Content-Security-Policy") {
		h := sha1.Sum(b) //nolint:gosec // what Express takes
		r.W.Set(tagged, `W/"`+strconv.FormatInt(int64(len(b)), 16)+"-"+base64.StdEncoding.EncodeToString(h[:])[:27]+`"`)
	}
}
