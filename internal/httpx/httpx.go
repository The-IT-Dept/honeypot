// Package httpx is a small HTTP/1.1 server that looks like somebody else's. net/http sorts response headers and answers
// bad requests in its own words, which gives a Go server away; this one writes headers in the order they were set and
// lets each service say what a bad request looks like.
package httpx

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/quarantine"
	"github.com/the-it-dept/honeypot/internal/svc"
)

// Handler answers a request. The body has been read already: use r.Body as usual, or Body(r).
type Handler func(w *Response, r *http.Request)

// Server is an svc.Service over a Handler.
type Server struct {
	Handler Handler
	// Header is written first, in order, on every response: {"Server", "nginx/1.24.0 (Ubuntu)"}, {"Date", ""}. An empty
	// Date value is replaced by the current time. A handler may override or remove one (Set, or Del).
	Header [][2]string
	// BadRequest is the whole response, status and all, to something that is not HTTP. Nil sends nginx's.
	BadRequest []byte
	// TLS makes the listener speak TLS. With TLSOptional a plain HTTP request is served too.
	TLS         *tls.Config
	TLSOptional bool
	// MaxBody is the most of a request body that is kept (default 1 MiB); more is an error 413.
	MaxBody    int64
	Quarantine *quarantine.Store // bodies over 4 KiB go here
	// NoLog leaves recording requests to the handler.
	NoLog bool
}

type bodyKey struct{}

// Body returns the request's whole body.
func Body(r *http.Request) []byte { b, _ := r.Context().Value(bodyKey{}).([]byte); return b }

type connKey struct{}

// Conn returns the connection a request came on, for its session.
func Conn(r *http.Request) *svc.Conn { c, _ := r.Context().Value(connKey{}).(*svc.Conn); return c }

// Log records e on the request's session.
func Log(r *http.Request, e event.Event) {
	if c := Conn(r); c != nil {
		c.Sess.Log(e)
	}
}

const nginxBad = "HTTP/1.1 400 Bad Request\r\nServer: nginx/1.24.0 (Ubuntu)\r\nDate: %s\r\nContent-Type: text/html\r\nContent-Length: 166\r\nConnection: close\r\n\r\n" +
	"<html>\r\n<head><title>400 Bad Request</title></head>\r\n<body>\r\n<center><h1>400 Bad Request</h1></center>\r\n<hr><center>nginx/1.24.0 (Ubuntu)</center>\r\n</body>\r\n</html>\r\n"

// Serve implements svc.Service.
func (s *Server) Serve(ctx context.Context, c *svc.Conn) {
	br := bufio.NewReaderSize(c, 4096)
	if s.TLS != nil {
		first, err := br.Peek(1)
		if err != nil {
			return
		}
		if first[0] == 0x16 {
			pre := &peeked{Conn: c, r: br}
			var hello string
			var tc *tls.Conn
			up := c.Upgrade(func(net.Conn) net.Conn {
				tc = tls.Server(pre, s.TLS)
				return tc
			})
			if err := tc.HandshakeContext(ctx); err != nil {
				c.Sess.Log(event.Event{Kind: "tls.failed", Data: map[string]any{"error": err.Error()}})
				return
			}
			hello = tc.ConnectionState().ServerName
			c.Sess.Log(event.Event{Kind: "tls.hello", Host: hello, Data: map[string]any{
				"version": tls.VersionName(tc.ConnectionState().Version), "alpn": tc.ConnectionState().NegotiatedProtocol}})
			c = up
			br = bufio.NewReaderSize(c, 4096)
		} else if !s.TLSOptional {
			b, _ := br.Peek(min(br.Buffered(), 512))
			c.Sess.Log(event.Event{Kind: event.Payload, Data: map[string]any{"raw": b}})
			_, _ = io.WriteString(c, "HTTP/1.1 400 Bad Request\r\nServer: nginx/1.24.0 (Ubuntu)\r\nDate: "+date()+"\r\nContent-Type: text/html\r\nContent-Length: 264\r\nConnection: close\r\n\r\n"+
				"<html>\r\n<head><title>400 The plain HTTP request was sent to HTTPS port</title></head>\r\n<body>\r\n<center><h1>400 Bad Request</h1></center>\r\n<center>The plain HTTP request was sent to HTTPS port</center>\r\n<hr><center>nginx/1.24.0 (Ubuntu)</center>\r\n</body>\r\n</html>\r\n")
			return
		}
	}
	for range 1000 { // requests on one connection
		if !s.one(ctx, c, br) {
			return
		}
	}
}

func date() string { return time.Now().UTC().Format(http.TimeFormat) }

// headLimit refuses a request head larger than 64 KiB, which http.ReadRequest would otherwise keep reading.
type headLimit struct {
	r *bufio.Reader
	n int
}

func (h *headLimit) Read(p []byte) (int, error) {
	if h.n <= 0 {
		return 0, errors.New("request head too large")
	}
	n, err := h.r.Read(p[:min(len(p), h.n)])
	h.n -= n
	return n, err
}

func (s *Server) one(ctx context.Context, c *svc.Conn, br *bufio.Reader) bool {
	if _, err := br.Peek(1); err != nil {
		return false
	}
	head, _ := br.Peek(br.Buffered())
	raw := bytes.Clone(head[:min(len(head), 1024)])
	hl := &headLimit{r: br, n: 64 << 10}
	hr := bufio.NewReaderSize(hl, 4096)
	r, err := http.ReadRequest(hr)
	if err != nil {
		c.Sess.Log(event.Event{Kind: event.Payload, Data: map[string]any{"raw": raw, "error": err.Error()}})
		if s.BadRequest != nil {
			_, _ = c.Write(s.BadRequest)
		} else {
			_, _ = fmt.Fprintf(c, nginxBad, date())
		}
		return false
	}
	if strings.EqualFold(r.Header.Get("Expect"), "100-continue") {
		_, _ = io.WriteString(c, "HTTP/1.1 100 Continue\r\n\r\n")
	}
	maxBody := s.MaxBody
	if maxBody == 0 {
		maxBody = 1 << 20
	}
	hl.n = 1 << 62 / 2
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if err != nil {
		return false
	}
	tooBig := int64(len(body)) > maxBody
	if tooBig {
		body = body[:maxBody]
	}
	r.RemoteAddr = c.Sess.Src.String()
	if tc, ok := c.Conn.(*tls.Conn); ok {
		cs := tc.ConnectionState()
		r.TLS = &cs
	}
	ctx = context.WithValue(context.WithValue(ctx, bodyKey{}, body), connKey{}, c)
	r = r.WithContext(ctx)
	r.Body = io.NopCloser(bytes.NewReader(body))
	if !s.NoLog {
		s.log(c, r, body)
	}
	keep := !tooBig && !r.Close && !strings.EqualFold(r.Header.Get("Connection"), "close")
	if r.ProtoMajor == 1 && r.ProtoMinor == 0 {
		keep = strings.EqualFold(r.Header.Get("Connection"), "keep-alive")
	}
	w := &Response{c: c, br: hr, req: r, keep: keep, code: 200, base: s.Header}
	for _, h := range s.Header {
		v := h[1]
		if h[0] == "Date" && v == "" {
			v = date()
		}
		w.Set(h[0], v)
	}
	if tooBig {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
	} else {
		s.Handler(w, r)
	}
	// hr may hold the start of a pipelined request; put it back in front of the connection.
	if n := hr.Buffered(); n > 0 && !w.hijacked {
		rest, _ := hr.Peek(n)
		*br = *bufio.NewReaderSize(io.MultiReader(bytes.NewReader(bytes.Clone(rest)), remainder(br), c), 4096)
	}
	return w.finish() && keep
}

func remainder(br *bufio.Reader) io.Reader {
	b, _ := br.Peek(br.Buffered())
	return bytes.NewReader(bytes.Clone(b))
}

func (s *Server) log(c *svc.Conn, r *http.Request, body []byte) {
	h := make(map[string]string, len(r.Header))
	for k, v := range r.Header {
		h[k] = strings.Join(v, ", ")
	}
	e := event.Event{Kind: event.HTTPRequest, Method: r.Method, Host: r.Host, Path: r.RequestURI, UserAgent: r.UserAgent(),
		Size: int64(len(body)), Data: map[string]any{"headers": h, "tls": r.TLS != nil}}
	if len(body) > 0 {
		e.Data["body"] = body[:min(len(body), event.MaxField)]
		if len(body) > 4096 {
			e.SHA256, _ = s.Quarantine.Put(body)
		}
	}
	if u, p, ok := r.BasicAuth(); ok {
		e.User, e.Password = u, p
	}
	c.Sess.Log(e)
}

type peeked struct {
	net.Conn
	r *bufio.Reader
}

func (p *peeked) Read(b []byte) (int, error) { return p.r.Read(b) }

// Response builds one response. It implements http.ResponseWriter, http.Flusher and http.Hijacker, so libraries that
// need those work; headers set through Header() go after those set through Set, in sorted order.
type Response struct {
	c        *svc.Conn
	br       *bufio.Reader
	req      *http.Request
	base     [][2]string
	h        [][2]string
	std      http.Header
	code     int
	buf      bytes.Buffer
	sent     bool // the head has gone
	chunked  bool
	keep     bool
	hijacked bool
	err      error
}

// Set replaces a header, keeping its place, or adds it at the end.
func (w *Response) Set(k, v string) {
	for i := range w.h {
		if strings.EqualFold(w.h[i][0], k) {
			w.h[i][1] = v
			return
		}
	}
	w.h = append(w.h, [2]string{k, v})
}

// Add appends a header, allowing repeats (Set-Cookie).
func (w *Response) Add(k, v string) { w.h = append(w.h, [2]string{k, v}) }

// Del removes a header.
func (w *Response) Del(k string) {
	out := w.h[:0]
	for _, h := range w.h {
		if !strings.EqualFold(h[0], k) {
			out = append(out, h)
		}
	}
	w.h = out
}

// Header implements http.ResponseWriter.
func (w *Response) Header() http.Header {
	if w.std == nil {
		w.std = http.Header{}
	}
	return w.std
}

// WriteHeader sets the status. The head is sent with the first flush, or at the end.
func (w *Response) WriteHeader(code int) { w.code = code }

// Write buffers body bytes. After the first Flush it streams, as chunks.
func (w *Response) Write(p []byte) (int, error) {
	if w.err != nil {
		return 0, w.err
	}
	w.buf.Write(p)
	if w.buf.Len() > 64<<10 {
		w.Flush()
	}
	return len(p), w.err
}

// Send is the usual whole answer: a status, a type and a body.
func (w *Response) Send(code int, contentType, body string) {
	w.code = code
	if contentType != "" {
		w.Set("Content-Type", contentType)
	}
	_, _ = w.Write([]byte(body))
}

// Flush sends what has been written so far, switching to chunked encoding.
func (w *Response) Flush() {
	if w.hijacked || w.err != nil {
		return
	}
	if !w.sent {
		w.chunked = w.req.ProtoMinor > 0
		if w.chunked {
			w.Set("Transfer-Encoding", "chunked")
		} else {
			w.keep = false
		}
		w.head()
	}
	if w.buf.Len() == 0 || w.req.Method == http.MethodHead {
		w.buf.Reset()
		return
	}
	if w.chunked {
		_, w.err = fmt.Fprintf(w.c, "%x\r\n%s\r\n", w.buf.Len(), w.buf.Bytes())
	} else {
		_, w.err = w.c.Write(w.buf.Bytes())
	}
	w.buf.Reset()
}

// clean keeps attacker text placed in a header from ending it.
var clean = strings.NewReplacer("\r", "", "\n", "")

func (w *Response) head() {
	w.sent = true
	var b bytes.Buffer
	reason := http.StatusText(w.code)
	fmt.Fprintf(&b, "HTTP/1.1 %d %s\r\n", w.code, reason)
	for _, h := range w.h {
		b.WriteString(clean.Replace(h[0]) + ": " + clean.Replace(h[1]) + "\r\n")
	}
	if len(w.std) > 0 {
		_ = w.std.Write(&b)
	}
	hasConn := w.std.Get("Connection") != ""
	for _, h := range w.h {
		hasConn = hasConn || strings.EqualFold(h[0], "Connection")
	}
	if !hasConn {
		if w.keep {
			b.WriteString("Connection: keep-alive\r\n")
		} else {
			b.WriteString("Connection: close\r\n")
		}
	}
	b.WriteString("\r\n")
	_, w.err = w.c.Write(b.Bytes())
}

func (w *Response) finish() bool {
	if w.hijacked {
		return false
	}
	if w.sent {
		w.Flush()
		if w.chunked && w.err == nil {
			_, w.err = io.WriteString(w.c, "0\r\n\r\n")
		}
		return w.err == nil && w.keep
	}
	if w.code != http.StatusNoContent && w.code != http.StatusNotModified && w.code >= 200 {
		has := w.std.Get("Content-Length") != ""
		for _, h := range w.h {
			has = has || strings.EqualFold(h[0], "Content-Length")
		}
		if !has {
			w.Set("Content-Length", strconv.Itoa(w.buf.Len()))
		}
	}
	w.head()
	if w.err == nil && w.buf.Len() > 0 && w.req.Method != http.MethodHead {
		_, w.err = w.c.Write(w.buf.Bytes())
	}
	return w.err == nil
}

// Hijack hands over the connection (WebSocket).
func (w *Response) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if w.sent {
		return nil, nil, errors.New("httpx: the response has started")
	}
	w.hijacked = true
	return w.c, bufio.NewReadWriter(w.br, bufio.NewWriter(w.c)), nil
}
