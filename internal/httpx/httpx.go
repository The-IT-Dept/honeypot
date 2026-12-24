// Package httpx is a small HTTP/1.1 server that looks like somebody else's. net/http sorts response headers and answers
// bad requests in its own words, which gives a Go server away; this one writes headers in the order they were set and
// lets each service say what a bad request looks like. It can also be as particular as nginx about what it accepts.
package httpx

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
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
	// Nginx, if set, is the name on nginx's own pages ("nginx/1.24.0 (Ubuntu)"). The server then takes and refuses what
	// nginx does, with the same answers, and closes the connection when it does.
	Nginx string
	// Refused, if set, is shown a request that is answered with code before it gets to the handler, when it could be
	// read at all: CONNECT to an nginx, for one. It cannot answer.
	Refused func(r *http.Request, code int)
	// BadRequest is the whole response, status and all, to something that is not HTTP; "{date}" in it is the time. It is
	// not used with Nginx, which is also what the answer looks like without either.
	BadRequest []byte
	// TLS makes the listener speak TLS. A plain HTTP request is served too with TLSOptional; otherwise it is answered
	// with Plain, or as nginx does if that is nil.
	TLS         *tls.Config
	TLSOptional bool
	Plain       []byte
	// Silent leaves out "Connection: keep-alive", which only some servers send.
	Silent bool
	// Old answers an HTTP/1.0 request with an HTTP/1.0 status line.
	Old bool
	// Arrange, if set, has the last word on each response head: the order of its headers and how they are written.
	Arrange func(*Head)
	// NoHost, if set, is the whole response to an HTTP/1.1 request that does not have one Host header but n, from a
	// server that refuses it; "{date}" in it is the time. Nginx needs none.
	NoHost func(n int) string
	// MaxBody is how much of a request body the handler gets (default 1 MiB). Room, if set, may allow a request more,
	// or 0 for the usual: an upload that the handler has to unpack. It is charged to Budget.
	MaxBody int64
	Room    func(r *http.Request) int64
	Budget  *budget.Account
	// Live says which requests are answered while their body still comes: Request.Body reads it from the connection,
	// which ends with the answer.
	Live func(r *http.Request) bool
	// Largest is the largest body the server takes; more is an error 413. The default is MaxBody. When a body is larger
	// than the handler gets, the whole of it is in the quarantine and the handler sees the start: Sample has the rest.
	Largest    int64
	Quarantine *quarantine.Store // bodies over 4 KiB go here
	// NoLog leaves recording requests to the handler, except for those that are too large for it.
	NoLog bool
}

// Head is the start of a response as it is about to be written.
type Head struct {
	Code   int
	Reason string
	Fields [][2]string
	Old    bool // the request was HTTP/1.0
	http10 bool // and so is the status line
}

func (h *Head) bytes() []byte {
	var b bytes.Buffer
	b.WriteString("HTTP/1.1 ")
	if h.http10 {
		b.Bytes()[7] = '0'
	}
	b.WriteString(itoa(h.Code) + " " + clean.Replace(h.Reason) + "\r\n")
	for _, f := range h.Fields {
		b.WriteString(clean.Replace(f[0]) + ": " + clean.Replace(f[1]) + "\r\n")
	}
	b.WriteString("\r\n")
	return b.Bytes()
}

// clean keeps attacker text placed in a header from ending it.
var clean = strings.NewReplacer("\r", "", "\n", "")

type connKey struct{}

// Conn returns the connection a request came on, for its session.
func Conn(r *http.Request) *svc.Conn { c, _ := r.Context().Value(connKey{}).(*svc.Conn); return c }

// Log records e on the request's session.
func Log(r *http.Request, e event.Event) {
	if c := Conn(r); c != nil {
		c.Sess.Log(e)
	}
}

func date() string { return time.Now().UTC().Format(http.TimeFormat) }

// Serve implements svc.Service.
func (s *Server) Serve(ctx context.Context, c *svc.Conn) {
	br := bufio.NewReaderSize(c, 4096)
	if s.TLS != nil {
		first, err := br.Peek(1)
		if err != nil {
			return
		}
		switch {
		case first[0] == 0x16:
			if c = s.handshake(ctx, c, br); c == nil {
				return
			}
			br = bufio.NewReaderSize(c, 4096)
		case !s.TLSOptional:
			s.plain(ctx, c, br)
			return
		}
	}
	for range 1000 { // requests on one connection
		if !s.one(ctx, c, br, false) {
			return
		}
	}
}

func (s *Server) handshake(ctx context.Context, c *svc.Conn, br *bufio.Reader) *svc.Conn {
	var tc *tls.Conn
	up := c.Upgrade(func(net.Conn) net.Conn {
		tc = tls.Server(&peeked{Conn: c, r: br}, s.TLS)
		return tc
	})
	if err := tc.HandshakeContext(ctx); err != nil {
		c.Sess.Log(event.Event{Kind: "tls.failed", Data: map[string]any{"error": err.Error()}})
		return nil
	}
	st := tc.ConnectionState()
	c.Sess.Log(event.Event{Kind: "tls.hello", Host: st.ServerName, Data: map[string]any{
		"version": tls.VersionName(st.Version), "alpn": st.NegotiatedProtocol}})
	return up
}

// plain answers a client that does not speak TLS on a port where it should.
func (s *Server) plain(ctx context.Context, c *svc.Conn, br *bufio.Reader) {
	if s.Plain == nil {
		s.one(ctx, c, br, true)
		return
	}
	b, _ := br.Peek(min(br.Buffered(), 512))
	c.Sess.Log(event.Event{Kind: event.Payload, Data: map[string]any{"raw": bytes.Clone(b)}})
	if bytes.Contains(b, []byte("HTTP/1.")) {
		_, _ = c.Write(s.Plain)
		linger(c, br)
	}
}

type peeked struct {
	net.Conn
	r *bufio.Reader
}

func (p *peeked) Read(b []byte) (int, error) { return p.r.Read(b) }

// CloseWrite lets a TLS connection over p end its half too.
func (p *peeked) CloseWrite() error {
	if c, ok := p.Conn.(interface{ CloseWrite() error }); ok {
		return c.CloseWrite()
	}
	return errors.ErrUnsupported
}

// linger ends our half of the connection and takes in, for a few seconds, what the client is still sending. Closing
// with some of it unread would make the client's system throw away the answer.
func linger(c *svc.Conn, br *bufio.Reader) {
	if c.CloseWrite() != nil {
		return
	}
	c.SetIdle(5 * time.Second)
	_, _ = io.Copy(io.Discard, io.LimitReader(br, 1<<20))
}

// one answers one request, and reports whether to wait for another. plain says that it came without TLS to a port that
// wants it.
func (s *Server) one(ctx context.Context, c *svc.Conn, br *bufio.Reader, plain bool) bool {
	if s.Nginx != "" {
		c.SetIdle(75 * time.Second) // keepalive_timeout; the head itself gets 60
	}
	if _, err := br.Peek(1); err != nil {
		return false
	}
	var h *head
	if s.Nginx != "" || plain {
		h = readStrict(br)
	} else {
		h = readLoose(br)
	}
	if plain && h.code == 0 && !h.gone {
		h.code = plainOnTLS
	}
	r, err := h.request()
	if err != nil && h.code == 0 {
		h.code = http.StatusBadRequest
	}
	if n := h.hosts; s.Nginx == "" && s.NoHost != nil && (n > 1 || n == 0 && r != nil && h.code == 0 && r.ProtoMinor > 0) {
		h.code, h.badHost = http.StatusBadRequest, true
	}
	if r == nil && h.code != 0 { // refused part of the way, but the rest of it is worth recording: CONNECT, for one
		more, _ := br.Peek(min(br.Buffered(), 4096))
		h.raw = append(h.raw, more...)
		r, _ = http.ReadRequest(bufio.NewReader(bytes.NewReader(h.raw)))
	}
	if r != nil {
		r.RemoteAddr = c.Sess.Src.String()
		if tc, ok := c.Conn.(*tls.Conn); ok {
			cs := tc.ConnectionState()
			r.TLS = &cs
		}
		r = r.WithContext(context.WithValue(ctx, connKey{}, c))
	}
	if h.code != 0 || h.gone {
		s.refuse(c, br, h, r, err)
		return false
	}
	w := s.response(c, br, r)
	w.bare = h.bare
	return s.answer(w, h, r)
}

func (s *Server) response(c *svc.Conn, br *bufio.Reader, r *http.Request) *Response {
	keep := !r.Close
	if r.ProtoMinor == 0 {
		keep = strings.EqualFold(r.Header.Get("Connection"), "keep-alive")
	}
	w := &Response{srv: s, c: c, br: br, req: r, keep: keep, code: http.StatusOK, start: time.Now()}
	for _, h := range s.Header {
		v := h[1]
		if h[0] == "Date" && v == "" {
			v = date()
		}
		w.Set(h[0], v)
	}
	return w
}

// refuse answers something that will not get to the handler.
func (s *Server) refuse(c *svc.Conn, br *bufio.Reader, h *head, r *http.Request, err error) {
	if h.gone && s.Nginx != "" || r == nil {
		e := event.Event{Kind: event.Payload, Data: map[string]any{"raw": bytes.Clone(h.raw[:min(len(h.raw), 1024)])}}
		if err != nil {
			e.Data["error"] = err.Error()
		}
		c.Sess.Log(e)
		if h.gone && s.Nginx != "" {
			return // nginx says nothing to a client that left in the middle
		}
	} else {
		if !s.NoLog {
			s.log(r, &payload{}, h.code, time.Now(), nil, h.odd)
		}
		if s.Refused != nil {
			s.Refused(r, h.code)
		}
	}
	switch {
	case h.badHost:
		_, _ = io.WriteString(c, strings.ReplaceAll(s.NoHost(h.hosts), "{date}", date()))
	case s.Nginx == "" && s.BadRequest != nil && h.code != plainOnTLS:
		_, _ = c.Write(bytes.ReplaceAll(s.BadRequest, []byte("{date}"), []byte(date())))
	default:
		_, _ = c.Write(nginxAnswer(s.nginx(), h, r))
	}
	linger(c, br)
}

func (s *Server) nginx() string {
	if s.Nginx == "" {
		return "nginx/1.24.0 (Ubuntu)"
	}
	return s.Nginx
}

func (s *Server) answer(w *Response, h *head, r *http.Request) bool {
	room := or(s.MaxBody, 1<<20)
	largest := or(s.Largest, room)
	if s.Room != nil {
		room = or(s.Room(r), room)
		largest = max(largest, room)
	}
	ctx, hold := s.Budget.Open(r.Context(), w.c.Sess.Src.Addr())
	defer hold.Close()
	w.req = r.WithContext(ctx)
	if s.Nginx != "" && r.ContentLength > largest {
		return s.tooBig(w, room, hold)
	}
	if strings.EqualFold(r.Header.Get("Expect"), "100-continue") && r.ProtoMinor > 0 && w.br.Buffered() == 0 {
		_, _ = io.WriteString(w.c, "HTTP/1.1 100 Continue\r\n\r\n")
	}
	if s.Live != nil && s.Live(r) {
		return s.live(w)
	}
	body := s.read(w.br, r, room, hold)
	if body.bad || body.cut {
		w.keep = false // nginx answers before it looks at the body, and then finds that it cannot tell where it ends
	}
	r = w.with(body)
	tooBig := body.size > largest
	if !s.NoLog || tooBig || body.cut || body.bad && s.Nginx == "" {
		defer func() { w.log() }() // if nothing has been sent
		w.log = func() {
			w.log = func() {}
			s.log(r, body, w.code, w.start, w.tags, h.odd)
		}
	}
	if body.cut || body.bad && s.Nginx == "" {
		w.code = 499 // which nginx writes in its log when the client has left
		return false
	}
	switch {
	case tooBig && s.Nginx != "":
		w.Fail(http.StatusRequestEntityTooLarge)
	case tooBig:
		w.keep = false
		w.WriteHeader(http.StatusRequestEntityTooLarge)
	default:
		s.Handler(w, r)
	}
	keep := w.finish()
	if !keep && !w.hijacked && w.err == nil && (tooBig || w.br.Buffered() > 0) {
		linger(w.c, w.br)
	}
	return keep
}

func (s *Server) live(w *Response) bool {
	r := w.with(&payload{})
	r.Body = io.NopCloser(sourceOf(w.br, r))
	w.keep = false
	if !s.NoLog {
		s.log(r, &payload{size: max(r.ContentLength, 0)}, http.StatusOK, w.start, w.tags, nil)
	}
	s.Handler(w, r)
	w.finish()
	return false
}

func or(n, d int64) int64 {
	if n == 0 {
		return d
	}
	return n
}

// tooBig refuses a body by its length alone, as nginx does. What the client sends all the same is still worth having.
func (s *Server) tooBig(w *Response, room int64, hold *budget.Hold) bool {
	w.Fail(http.StatusRequestEntityTooLarge)
	w.finish()
	w.c.SetIdle(5 * time.Second)
	body := s.read(w.br, w.req, room, hold)
	r := w.with(body)
	s.log(r, body, w.code, w.start, nil, nil)
	if s.Refused != nil {
		s.Refused(r, w.code)
	}
	return false
}

func (s *Server) log(r *http.Request, body *payload, status int, at time.Time, tags, odd []string) {
	h := make(map[string]string, len(r.Header))
	for k, v := range r.Header {
		h[k] = strings.Join(v, ", ")
	}
	e := event.Event{Time: at.UTC(), Kind: event.HTTPRequest, Method: r.Method, Host: r.Host, Path: r.RequestURI, UserAgent: r.UserAgent(),
		Size: body.size, Tags: tags, Data: map[string]any{"headers": h, "tls": r.TLS != nil, "status": status}}
	if status == plainOnTLS {
		e.Data["status"] = http.StatusBadRequest
	}
	if len(odd) > 0 {
		e.Data["odd_headers"] = odd
	}
	if n := r.ContentLength; n > body.size {
		e.Data["declared"] = n // the client promised more than it sent
	}
	if len(body.kept) > 0 {
		e.Data["body"] = body.kept[:min(len(body.kept), event.MaxField)]
	}
	switch {
	case !body.whole():
		e.SHA256, e.Data["saved"] = body.sum, body.saved
	case body.size > 4096:
		e.SHA256, _ = s.Quarantine.Put(body.kept)
	}
	if u, p, ok := r.BasicAuth(); ok {
		e.User, e.Password = u, p
	}
	Log(r, e)
}
