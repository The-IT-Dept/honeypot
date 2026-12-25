package httpx

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httputil"

	"github.com/the-it-dept/honeypot/internal/budget"
)

// payload is the body of a request. What does not fit in memory has gone to the quarantine as it came.
type payload struct {
	kept  []byte
	size  int64  // of all of it
	sum   string // of all of it, if it is more than is kept
	saved bool
	cut   bool // the client left before the end
	bad   bool // its end cannot be found: a broken chunk
}

// whole reports whether kept is all there was.
func (p *payload) whole() bool { return p.size == int64(len(p.kept)) }

type bodyKey struct{}

func payloadOf(r *http.Request) *payload {
	if p, ok := r.Context().Value(bodyKey{}).(*payload); ok {
		return p
	}
	return &payload{}
}

// Body returns the request's body, or the first Server.MaxBody of it.
func Body(r *http.Request) []byte { return payloadOf(r).kept }

// Sample says how large the whole body was and, if Body has only the start of it, by what hash the rest is known.
func Sample(r *http.Request) (size int64, sum string) { p := payloadOf(r); return p.size, p.sum }

// keptWith is the longest body that is only in the event. A longer one is in the quarantine too.
const keptWith = 4096

// Stored is Sample, but with the hash of any body that the quarantine was given.
func Stored(r *http.Request) (size int64, sum string) {
	p := payloadOf(r)
	if p.whole() && p.size > keptWith {
		h := sha256.Sum256(p.kept)
		return p.size, hex.EncodeToString(h[:])
	}
	return p.size, p.sum
}

// with gives the request its body.
func (w *Response) with(p *payload) *http.Request {
	r := w.req.WithContext(context.WithValue(w.req.Context(), bodyKey{}, p))
	r.Body = io.NopCloser(bytes.NewReader(p.kept))
	w.req = r
	return r
}

// bodyMax is the most that is read of one body. svc's limits are lower, unless an operator raised them.
const bodyMax = 256 << 20

// read takes in a request's body: up to room of it in memory, and all of it in the quarantine if there is more. A
// budget that is spent makes less room.
func (s *Server) read(br *bufio.Reader, r *http.Request, room int64, hold *budget.Hold) *payload {
	p := &payload{}
	if len(r.TransferEncoding) == 0 && r.ContentLength <= 0 {
		return p
	}
	in := sourceOf(br, r)
	b, _ := hold.ReadAll(in, room)
	p.kept, p.size = b, int64(len(b))
	if !in.done { // it may just have fitted
		first := make([]byte, 1)
		if n, _ := in.Read(first); n > 0 {
			q := s.Quarantine.Stream()
			_, _ = q.Write(b)
			_, _ = q.Write(first)
			_, _ = io.Copy(q, io.LimitReader(in, bodyMax))
			p.sum, p.size, p.saved = q.Close()
		}
	}
	p.cut, p.bad = in.cut, in.bad
	return p
}

// source reads the bytes of a body, and learns how it ended.
type source struct {
	r        io.Reader
	br       *bufio.Reader // for the trailer of a chunked one
	left     int64         // or -1
	done     bool
	cut, bad bool
}

func sourceOf(br *bufio.Reader, r *http.Request) *source {
	if len(r.TransferEncoding) > 0 {
		return &source{r: httputil.NewChunkedReader(br), br: br, left: -1}
	}
	n := max(r.ContentLength, 0)
	return &source{r: io.LimitReader(br, n), left: n, done: n == 0}
}

func (s *source) Read(b []byte) (int, error) {
	if s.done {
		return 0, io.EOF
	}
	n, err := s.r.Read(b)
	if s.left >= 0 {
		s.left -= int64(n)
		s.done = err != nil || s.left == 0
		s.cut = s.done && s.left > 0
		return n, err
	}
	if err == nil {
		return n, nil
	}
	s.done = true
	var ne net.Error
	switch {
	case errors.Is(err, io.ErrUnexpectedEOF) || errors.As(err, &ne):
		s.cut = true
	case !errors.Is(err, io.EOF):
		s.bad = true
	default:
		for i := 0; ; i++ { // the trailer
			l, err := s.br.ReadSlice('\n')
			if err != nil || i > 100 {
				s.bad = true
				break
			}
			if len(bytes.TrimRight(l, "\r\n")) == 0 {
				break
			}
		}
	}
	return n, err
}
