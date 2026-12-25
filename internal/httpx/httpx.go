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
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/quarantine"
	"github.com/the-it-dept/honeypot/internal/services/net/wire"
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
	// Two is a server that speaks HTTP/2 as well, to clients that ask for it by ALPN or, without TLS, begin with it. It
	// does so as net/http does.
	Two bool
	// Heads is the largest head taken, for an Engine that is Go's: http.Server's MaxHeaderBytes. 0 is Go's usual one.
	Heads int
	// Silent leaves out "Connection: keep-alive", which only some servers send.
	Silent bool
	// Old answers an HTTP/1.0 request with an HTTP/1.0 status line.
	Old bool
	// Arrange, if set, has the last word on each response head: the order of its headers and how they are written.
	Arrange func(*Head)
	// Engine, if set, reads requests as another program does.
	Engine *Engine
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
	// Unread says, for an Engine that is Go's, which requests are answered without a look at their body: a client that waits
	// to be told to send it is not told.
	Unread func(r *http.Request) bool
	// Largest is the largest body the server takes; more is an error 413. The default is MaxBody. When a body is larger
	// than the handler gets, the whole of it is in the quarantine and the handler sees the start: Sample has the rest.
	Largest    int64
	Quarantine *quarantine.Store // bodies over 4 KiB go here
	// Wait is how long the server waits for a client that says nothing.
	Wait Wait
	// Chunk is how long a body may be before it goes in chunks instead of with its length: Go does so.
	Chunk int
	// After, if set, is told of each request that the handler had, once it is answered, and how long that took.
	After func(w *Response, r *http.Request, took time.Duration)
	// NoLog leaves recording requests to the handler, except for those that are too large for it.
	NoLog bool
}

// Wait is how long a server waits for a client: until the head of the first request has come, between an answer and the
// next request, and within a head and a body. 0 is for ever, as far as the listener's limits allow.
type Wait struct {
	First, Next, Part time.Duration
	Late              string // the answer to one who has not said anything by First
}

// nginxWait is client_header_timeout, keepalive_timeout and client_body_timeout.
var nginxWait = Wait{First: time.Minute, Next: 75 * time.Second, Part: time.Minute}

// Head is the start of a response as it is about to be written.
type Head struct {
	Code   int
	Reason string
	Fields [][2]string
	Old    bool // the request was HTTP/1.0
	// Counted is a Content-Length that we worked out, and not the handler.
	Counted bool
	http10  bool // and so is the status line
	two     bool // that says HTTP/2.0
}

func (h *Head) bytes() []byte {
	var b bytes.Buffer
	b.WriteString("HTTP/1.1 ")
	if h.http10 {
		b.Bytes()[7] = '0'
	}
	if h.two {
		copy(b.Bytes()[5:], "2.0")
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
		c.SetIdle(s.wait().First)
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
			if tc, ok := c.Conn.(*tls.Conn); ok && s.Two && tc.ConnectionState().NegotiatedProtocol == "h2" {
				s.two(ctx, c, br, tc.ConnectionState)
				return
			}
		case !s.TLSOptional:
			s.plain(ctx, c, br)
			return
		}
	}
	for n := 1; ; n++ {
		w := s.wait()
		if n == 1 {
			w.Next = w.First
		}
		c.SetIdle(w.Next)
		if _, err := br.Peek(1); err != nil {
			if late := net.Error(nil); n == 1 && w.Late != "" && errors.As(err, &late) && late.Timeout() {
				_, _ = io.WriteString(c, w.Late)
			}
			return
		}
		c.SetIdle(w.Part)
		if n == 1 && s.Two && s.TLS == nil {
			var two bool
			if br, two = asked(br); two {
				s.two(ctx, c, br, nil)
				return
			}
		}
		if !s.one(ctx, c, br, false, s.Nginx != "" && n == 1000) { // keepalive_requests
			return
		}
	}
}

func (s *Server) wait() Wait {
	if s.Nginx != "" && s.Wait == (Wait{}) {
		return nginxWait
	}
	return s.Wait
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
		s.one(ctx, c, br, true, true)
		return
	}
	start, _ := br.Peek(5) // the head of a TLS record, which is what Go judges it by
	b, _ := br.Peek(min(br.Buffered(), 512))
	c.Sess.Log(event.Event{Kind: event.Payload, Data: map[string]any{"raw": bytes.Clone(b)}})
	if slices.Contains([]string{"GET /", "HEAD ", "POST ", "PUT /", "OPTIO"}, string(start)) {
		_, _ = c.Write(bytes.ReplaceAll(s.Plain, []byte("{date}"), []byte(date())))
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
// wants it, last that the connection is to end with the answer.
func (s *Server) one(ctx context.Context, c *svc.Conn, br *bufio.Reader, plain, last bool) bool {
	var h *head
	switch {
	case s.Nginx != "" || plain:
		h = readStrict(br)
	case s.Engine != nil:
		e := *s.Engine
		if s.Heads > 0 {
			e.most = s.Heads + 4096 // Go allows for the first line
		}
		if h = e.read(br); h.fault != nil {
			h.code = h.fault.Code
		}
		h.two, h.any = s.Engine.Two, s.Engine.Any
	default:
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
		if tc, ok := c.Conn.(interface{ ConnectionState() tls.ConnectionState }); ok {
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
	w.keep = w.keep && !last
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
	silent := h.gone && (s.Nginx != "" || s.Engine != nil)
	if silent || r == nil {
		raw := bytes.Clone(h.raw[:min(len(h.raw), 1024)])
		e := event.Event{Kind: event.Payload, Data: map[string]any{"raw": raw}}
		if what := wire.Guess(raw); what != "" && what != "http" {
			c.Sess.Tag("speaks-" + what)
			e.Data["protocol"] = what
		}
		if err != nil {
			e.Data["error"] = err.Error()
		}
		c.Sess.Log(e)
		if silent {
			return // nothing is said to a client that left in the middle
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
	case s.Engine != nil && h.code != plainOnTLS:
		if h.fault == nil {
			h.fault = bad("", "", "")
		}
		_, _ = io.WriteString(c, strings.ReplaceAll(s.Engine.Refuse(*h.fault), "{date}", date()))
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
	w.c.Sess.Doing(r.Method + " " + r.RequestURI)
	if s.Nginx != "" && r.ContentLength > largest {
		return s.tooBig(w, room, hold)
	}
	if s.Engine != nil && s.Engine.Late {
		switch x := r.Header.Get("Expect"); {
		case x != "" && !hasToken(x, "100-continue"):
			return s.early(w, room, hold, func() {
				_, _ = fmt.Fprintf(w.c, "HTTP/1.%d 417 Expectation Failed\r\nConnection: close\r\nDate: %s\r\nContent-Length: 0\r\n\r\n", r.ProtoMinor, date())
				w.code = http.StatusExpectationFailed
				if s.Refused != nil {
					s.Refused(w.req, w.code)
				}
			})
		case x != "" && r.ProtoMinor > 0 && r.ContentLength != 0 && s.Unread != nil && s.Unread(r):
			return s.early(w, room, hold, func() {
				w.keep = false
				s.Handler(w, w.req)
				s.after(w)
				w.finish()
			})
		case r.Method == http.MethodOptions && r.RequestURI == "*":
			if s.Refused != nil {
				s.Refused(r, http.StatusOK)
			}
			w.h = nil
			w.Set("Content-Length", "0")
			w.Set("Date", date())
			body := s.read(w.br, r, room, hold)
			s.log(r, body, w.code, w.start, nil, nil)
			return w.finish()
		}
	}
	if strings.EqualFold(r.Header.Get("Expect"), "100-continue") && r.ProtoMinor > 0 && w.br.Buffered() == 0 {
		_, _ = io.WriteString(w.c, "HTTP/1.1 100 Continue\r\n\r\n")
	}
	if s.Live != nil && s.Live(r) {
		return s.live(w)
	}
	start, _ := w.br.Peek(min(w.br.Buffered(), 128))
	start = bytes.Clone(start)
	body := s.read(w.br, r, room, hold)
	if s.Engine != nil && s.Engine.Late {
		w.keep = w.keep && !body.bad
		body.bad = false
	}
	if body.bad || body.cut {
		w.keep = false // nginx answers before it looks at the body, and then finds that it cannot tell where it ends
	}
	r = w.with(body)
	tooBig := body.size > largest
	if !behind(r.Context()) && (!s.NoLog || tooBig || body.cut || body.bad && s.Nginx == "") {
		over := func() {}
		defer func() { w.log(); over() }() // if nothing has been sent
		w.log = func() {
			w.log = func() {}
			e := s.record(r, body, w.code, w.start, w.tags, h.odd)
			if w.product != "" {
				e.Data["product"] = w.product
			}
			Log(r, e)
		}
		r = r.WithContext(budget.WithBegin(r.Context(), func(ctx context.Context) (context.Context, func()) {
			over() // the record must not wait for work that may be the end of the process
			over = w.c.Sess.Begin(s.record(r, body, 0, w.start, w.tags, h.odd))
			return ctx, nil
		}))
		w.req = r
	}
	if body.cut || body.bad && s.Nginx == "" {
		w.code = 499 // which nginx writes in its log when the client has left
		if s.Engine != nil && !body.cut {
			line, _, _ := bytes.Cut(start, []byte("\r\n"))
			_, _ = io.WriteString(w.c, strings.ReplaceAll(s.Engine.Refuse(*bad("Invalid character in chunk size", "", string(line))), "{date}", date()))
			linger(w.c, w.br)
		}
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
		s.after(w)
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

func (s *Server) after(w *Response) {
	if s.After != nil && !w.hijacked {
		s.After(w, w.req, time.Since(w.start))
	}
}

// Proto is what the client spoke. A request that came in HTTP/2 is put to a Handler as one of HTTP/1.1.
func Proto(r *http.Request) string {
	if r.Context().Value(twoKey{}) != nil {
		return "HTTP/2.0"
	}
	return r.Proto
}

// early answers before the body is there, as net/http does if nobody asks for it, and then takes the body in for the record.
func (s *Server) early(w *Response, room int64, hold *budget.Hold, answer func()) bool {
	w.with(&payload{})
	at := w.start
	answer()
	if w.hijacked || w.err != nil {
		return false
	}
	body := s.read(w.br, w.req, room, hold)
	s.log(w.with(body), body, w.code, at, w.tags, nil)
	return false
}

func (s *Server) log(r *http.Request, body *payload, status int, at time.Time, tags, odd []string) {
	if behind(r.Context()) { // the server in front has
		return
	}
	Log(r, s.record(r, body, status, at, tags, odd))
}

func (s *Server) record(r *http.Request, body *payload, status int, at time.Time, tags, odd []string) event.Event {
	h := make(map[string]string, len(r.Header))
	for k, v := range r.Header {
		h[k] = strings.Join(v, ", ")
	}
	e := event.Event{Time: at.UTC(), Kind: event.HTTPRequest, Method: r.Method, Host: r.Host, Path: r.RequestURI, UserAgent: r.UserAgent(),
		Size: body.size, Tags: tags, Data: map[string]any{"headers": h, "tls": r.TLS != nil, "status": status}}
	switch status {
	case plainOnTLS:
		e.Data["status"] = http.StatusBadRequest
	case 0:
		delete(e.Data, "status")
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
	case body.size > keptWith:
		e.SHA256, _ = s.Quarantine.Put(body.kept)
	}
	if u, p, ok := r.BasicAuth(); ok {
		e.User, e.Password = u, p
	}
	return e
}
