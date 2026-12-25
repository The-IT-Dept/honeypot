package httpx

import (
	"bufio"
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/svc"
)

func itoa(n int) string { return strconv.Itoa(n) }

// Response builds one response. It implements http.ResponseWriter, http.Flusher and http.Hijacker, so libraries that
// need those work; headers set through Header() go after those set through Set, in sorted order.
type Response struct {
	srv      *Server
	c        *svc.Conn
	br       *bufio.Reader
	req      *http.Request
	h        [][2]string
	std      http.Header
	code     int
	size     int // of the body as sent
	reason   *string
	buf      bytes.Buffer
	sent     bool // the head has gone
	chunked  bool
	keep     bool
	bare     bool // HTTP/0.9: the body is all there is
	hijacked bool
	counted  bool // the length was not the handler's word
	piece    int  // the size of a chunk, if not all of a write
	err      error
	start    time.Time
	tags     []string
	product  string // that answers for the server
	log      func() // records the request, once
	first    func() // what is to happen before the first byte
}

// Before has f called before anything goes to the client, or the connection to somebody else.
func (w *Response) Before(f func()) { w.first = f }

func (w *Response) begin() {
	if f := w.first; f != nil {
		w.first = nil
		f()
	}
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

// get is what a header is set to, by either way.
func (w *Response) get(k string) (string, bool) {
	for _, h := range w.h {
		if strings.EqualFold(h[0], k) {
			return h[1], true
		}
	}
	v, ok := w.std[http.CanonicalHeaderKey(k)]
	return strings.Join(v, ", "), ok
}

// WriteHeader sets the status. The head is sent with the first flush, or at the end.
func (w *Response) WriteHeader(code int) { w.code = code }

// Reason sets the words after the status, which are otherwise the usual ones. They may be empty.
func (w *Response) Reason(s string) { w.reason = &s }

// Tag marks the record of this request. Call it before anything is flushed.
func (w *Response) Tag(t string) { w.tags = append(w.tags, t) }

// As says in the record of this request which program answered it, for a server that has many behind it. Call it before
// anything is flushed.
func (w *Response) As(product string) { w.product = product }

// KeepAlive tells whether the connection is to stay open after this response.
func (w *Response) KeepAlive() bool { return w.keep }

// Last makes the connection end with this response, without saying so if its head has gone.
func (w *Response) Last() { w.keep = false }

// Write buffers body bytes. After the first Flush it streams, as chunks.
func (w *Response) Write(p []byte) (int, error) { return write(w, p) }

// WriteString implements io.StringWriter.
func (w *Response) WriteString(s string) (int, error) { return write(w, s) }

// held is how much of a body stays here before it goes out, and the size from which one is charged for as long as the
// client takes to read it.
const held = 64 << 10

func write[T []byte | string](w *Response, p T) (int, error) {
	if w.err != nil {
		return 0, w.err
	}
	w.size += len(p)
	if w.c != nil && w.buf.Len()+len(p) > held {
		flush(w, p)
	} else {
		w.buf.Write([]byte(p))
	}
	return len(p), w.err
}

// Send is the usual whole answer: a status, a type and a body. A large one is charged while it is on its way, as a
// hundred clients that each read theirs slowly would otherwise have a hundred of them: without room for it the
// connection ends.
func (w *Response) Send(code int, contentType, body string) {
	w.code = code
	if contentType != "" {
		w.Set("Content-Type", contentType)
	}
	if _, ok := w.get("Content-Length"); !ok && len(body) > 64<<10 && w.srv.Chunk == 0 { // the first part goes before the last is written
		w.Set("Content-Length", itoa(len(body)))
	}
	if len(body) > held && w.c != nil && w.err == nil {
		if err := w.c.Hold.Charge(int64(len(body))); err != nil {
			w.Abort(err)
			return
		}
		defer w.c.Hold.Release(int64(len(body)))
	}
	_, _ = w.WriteString(body)
}

// Abort is the end of a server that has no memory left: the connection closes, and nothing more is said on it.
func (w *Response) Abort(why error) {
	w.keep = false
	if w.buf.Reset(); w.err == nil {
		w.err = why
	}
}

// Pieces makes chunks of n bytes: the server's program wrote the body bit by bit.
func (w *Response) Pieces(n int) { w.piece = n }

// Has reports whether a header is set.
func (w *Response) Has(k string) bool { _, ok := w.get(k); return ok }

// Whole is the answer as it stands, if it is all there and nothing of it has gone out yet.
func (w *Response) Whole() (code int, body []byte, ok bool) {
	return w.code, w.buf.Bytes(), !w.sent && !w.hijacked
}

// Replace puts another body in the place of what is there.
func (w *Response) Replace(b []byte) {
	w.buf.Reset()
	w.buf.Write(b)
	w.size = len(b)
}

// Unchanged turns the answer into a 304.
func (w *Response) Unchanged() {
	w.buf.Reset()
	w.code = http.StatusNotModified
}

// Dry is a response that goes nowhere, to find out what a Handler has to say. It may do nothing that needs a connection.
func Dry(header [][2]string, r *http.Request) *Response {
	return (&Server{Header: header}).response(nil, nil, r)
}

// Told is what the answer is, or was: its status, how much of a body the client got, and the headers.
func (w *Response) Told() (code, size int, fields [][2]string) {
	if w.silent() {
		return w.code, 0, w.fields()
	}
	return w.code, w.size, w.fields()
}

// Status is that of the answer.
func (w *Response) Status() int { return w.code }

// Fail answers with one of nginx's own pages. Those for a bad request end the connection, as its do.
func (w *Response) Fail(code int) {
	switch code {
	case http.StatusBadRequest, http.StatusRequestEntityTooLarge, http.StatusRequestURITooLong, http.StatusInternalServerError,
		http.StatusNotImplemented, http.StatusHTTPVersionNotSupported:
		w.keep = false
	}
	w.Send(code, "text/html", nginxPage(w.srv.nginx(), code, w.req.UserAgent()))
	w.Set("Content-Length", itoa(w.buf.Len()))
}

// silent reports whether the response may have no body, whatever the handler wrote.
func (w *Response) silent() bool {
	return w.req.Method == http.MethodHead || w.code < 200 || w.code == http.StatusNoContent || w.code == http.StatusNotModified
}

// Flush sends what has been written so far, switching to chunked encoding.
func (w *Response) Flush() { flush(w, "") }

// flush sends what has been written, and more after it, without another copy of that.
func flush[T []byte | string](w *Response, more T) {
	if w.hijacked || w.err != nil {
		return
	}
	if !w.sent {
		_, sized := w.get("Content-Length")
		switch {
		case w.silent() || sized || w.bare:
		case w.req.ProtoMinor > 0:
			w.chunked = true
			w.Set("Transfer-Encoding", "chunked")
		default:
			w.keep = false
		}
		w.head()
	}
	n := w.buf.Len() + len(more)
	if n == 0 || w.silent() || w.err != nil {
		w.buf.Reset()
		return
	}
	out := bufio.NewWriterSize(w.c, min(n+64, held/2))
	part := func(n int) {
		b := w.buf.Next(n)
		_, _ = out.Write(b)
		for n -= len(b); n > 0; {
			k := min(n, 4<<10) // for a string this is a copy
			_, _ = out.Write([]byte(more[:k]))
			more, n = more[k:], n-k
		}
	}
	if !w.chunked {
		part(n)
	}
	for w.chunked && n > 0 {
		k := min(cmp.Or(w.piece, n), n)
		_, _ = fmt.Fprintf(out, "%x\r\n", k)
		part(k)
		_, _ = out.WriteString("\r\n")
		n -= k
	}
	w.err = out.Flush()
	w.buf.Reset()
}

// fields are the headers in the order they were set.
func (w *Response) fields() [][2]string {
	out := append([][2]string(nil), w.h...)
	var names []string
	for k := range w.std {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		for _, v := range w.std[k] {
			out = append(out, [2]string{k, v})
		}
	}
	return out
}

func (w *Response) head() {
	w.begin()
	w.sent = true
	if v, ok := w.get("Connection"); ok && w.code != http.StatusSwitchingProtocols {
		w.keep = w.keep && !hasToken(v, "close")
	}
	if w.log != nil {
		w.log()
	}
	if w.bare {
		w.keep = false
		return
	}
	h := &Head{Code: w.code, Reason: http.StatusText(w.code), Fields: w.fields(), Old: w.req.ProtoMinor == 0, Counted: w.counted}
	h.two = w.req.ProtoMajor == 2 && w.srv.Engine != nil && w.srv.Engine.Same
	h.http10 = h.Old && w.srv.Old && !h.two
	if r, ok := nginxReasons[w.code]; ok && w.srv.Nginx != "" {
		h.Reason = r
	}
	if w.reason != nil {
		h.Reason = *w.reason
	}
	if _, ok := w.get("Connection"); !ok {
		switch {
		case !w.keep:
			h.Fields = append(h.Fields, [2]string{"Connection", "close"})
		case !w.srv.Silent:
			h.Fields = append(h.Fields, [2]string{"Connection", "keep-alive"})
		}
	}
	if w.srv.Arrange != nil {
		w.srv.Arrange(h)
	}
	_, w.err = w.c.Write(h.bytes())
}

func hasToken(list, word string) bool {
	for t := range strings.SplitSeq(list, ",") {
		if strings.EqualFold(strings.TrimSpace(t), word) {
			return true
		}
	}
	return false
}

// finish sends what is left, and reports whether another request may follow.
func (w *Response) finish() bool {
	if w.hijacked || w.err != nil {
		return false
	}
	_, sized := w.get("Content-Length")
	if n := w.srv.Chunk; n > 0 && !sized && !w.bare && !w.silent() && w.buf.Len() > n {
		w.Flush()
	}
	if w.sent {
		w.Flush()
		if w.chunked && w.err == nil {
			_, w.err = io.WriteString(w.c, "0\r\n\r\n")
		}
		return w.err == nil && w.keep
	}
	if !sized && w.code != http.StatusNoContent && w.code != http.StatusNotModified && w.code >= 200 && (w.srv.Chunk == 0 || w.req.Method != http.MethodHead) {
		w.Set("Content-Length", itoa(w.buf.Len()))
		w.counted = true
	}
	w.head()
	if w.err == nil && w.buf.Len() > 0 && !w.silent() {
		_, w.err = w.c.Write(w.buf.Bytes())
	}
	return w.err == nil && w.keep
}

// Hijack hands over the connection. If the status has been set to 101, as WebSocket libraries do, the head of that
// answer is sent first; otherwise the taker writes the whole of it.
func (w *Response) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if w.sent {
		return nil, nil, errors.New("httpx: the response has started")
	}
	w.begin()
	if w.code == http.StatusSwitchingProtocols {
		if w.head(); w.err != nil {
			return nil, nil, w.err
		}
	} else if w.log != nil {
		w.log()
	}
	w.hijacked = true
	return w.c, bufio.NewReadWriter(w.br, bufio.NewWriter(w.c)), nil
}
