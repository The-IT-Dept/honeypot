package httpx

import (
	"bufio"
	"bytes"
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
	reason   *string
	buf      bytes.Buffer
	sent     bool // the head has gone
	chunked  bool
	keep     bool
	bare     bool // HTTP/0.9: the body is all there is
	hijacked bool
	err      error
	start    time.Time
	tags     []string
	log      func() // records the request, once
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

// KeepAlive tells whether the connection is to stay open after this response.
func (w *Response) KeepAlive() bool { return w.keep }

// Last makes the connection end with this response, without saying so if its head has gone.
func (w *Response) Last() { w.keep = false }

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
func (w *Response) Flush() {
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
	if w.buf.Len() == 0 || w.silent() || w.err != nil {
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
	h := &Head{Code: w.code, Reason: http.StatusText(w.code), Fields: w.fields(), Old: w.req.ProtoMinor == 0}
	h.http10 = h.Old && w.srv.Old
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
		if _, ok := w.get("Content-Length"); !ok {
			w.Set("Content-Length", itoa(w.buf.Len()))
		}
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
