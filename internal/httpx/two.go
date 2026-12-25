package httpx

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/http2"

	"github.com/the-it-dept/honeypot/internal/svc"
)

// asked reports whether the client's first words are those of HTTP/2. net/http waits for as many bytes as the first line
// of them has before it looks at any, so that a client which says less, as scanners do, hears nothing until its time is
// up. What it said then is judged as if it had left: go on with the reader that asked returns.
func asked(br *bufio.Reader) (*bufio.Reader, bool) {
	for _, n := range []int{len("PRI * HTTP/2.0"), len(http2.ClientPreface)} {
		b, err := br.Peek(n)
		if err != nil {
			return bufio.NewReaderSize(io.MultiReader(bytes.NewReader(bytes.Clone(b)), failing{err}), 4096), false
		}
		if string(b) != http2.ClientPreface[:n] {
			return br, false
		}
	}
	return br, true
}

// failing is what is left of a connection that has failed.
type failing struct{ err error }

func (f failing) Read([]byte) (int, error) { return 0, f.err }

// atOnce is how many requests of one HTTP/2 connection are worked on at a time. The others wait: a client may ask two
// hundred things in one packet.
const atOnce = 8

// two serves an HTTP/2 connection. The frames are net/http's own affair, which makes them those of any server written in
// Go. Each request is then put to the same code as one that came in HTTP/1.1, so that it is recorded, limited and
// answered like it.
func (s *Server) two(ctx context.Context, c *svc.Conn, br *bufio.Reader, state func() tls.ConnectionState) {
	c.SetIdle(s.wait().Next)
	turns := make(chan struct{}, atOnce)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case turns <- struct{}{}:
			defer func() { <-turns }()
		case <-r.Context().Done():
			return
		}
		s.stream(c, w, r, state)
	})
	var nc net.Conn = &peeked{Conn: c, r: br}
	if state != nil {
		nc = &secured{Conn: nc, state: state}
	}
	(&http2.Server{IdleTimeout: s.wait().Next}).ServeConn(nc, &http2.ServeConnOpts{Context: ctx, Handler: h, BaseConfig: &http.Server{MaxHeaderBytes: s.Heads, ErrorLog: log.New(io.Discard, "", 0), ReadHeaderTimeout: s.wait().Part}}) //nolint:staticcheck // http.Server takes a listener, and this is one connection whose handshake is done
}

type twoKey struct{}

// secured is a connection that says how it is encrypted.
type secured struct {
	net.Conn
	state func() tls.ConnectionState
}

func (c *secured) ConnectionState() tls.ConnectionState { return c.state() }

// stream answers one request: what it would be in HTTP/1.1 goes in at one end, and the answer comes out at the other.
func (s *Server) stream(c *svc.Conn, w http.ResponseWriter, r *http.Request, state func() tls.ConnectionState) {
	out, in := io.Pipe()
	defer func() { _ = out.Close() }() // whoever still writes finds nobody there
	var nc net.Conn = &pipe{Conn: c, r: io.MultiReader(strings.NewReader(oldHead(r)), oldBody(r)), w: in}
	if state != nil {
		nc = &secured{Conn: nc, state: state}
	}
	one := svc.NewConn(nc, c.Sess, svc.Limits{}) // the limits are those of the connection under it
	one.Hold = c.Hold
	c.Sess.Go(func() {
		defer func() { _ = in.Close() }()
		s.one(context.WithValue(r.Context(), twoKey{}, true), one, bufio.NewReaderSize(one, 4096), false, true)
	})
	res, err := http.ReadResponse(bufio.NewReader(out), r)
	if err != nil {
		panic(http.ErrAbortHandler) // there is no answer: the stream is reset, as when a handler of net/http gives up
	}
	defer func() { _ = res.Body.Close() }()
	h := w.Header()
	h["Content-Type"] = nil // or net/http would work one out
	for k, v := range res.Header {
		if k != "Connection" && k != "Date" && k != "Keep-Alive" { // the second it adds itself, at the end
			h[k] = v
		}
	}
	w.WriteHeader(res.StatusCode)
	b := make([]byte, 16<<10)
	for {
		n, err := res.Body.Read(b)
		if n > 0 {
			if _, err := w.Write(b[:n]); err != nil {
				return
			}
			if slices.Contains(res.TransferEncoding, "chunked") {
				_ = http.NewResponseController(w).Flush()
			}
		}
		if errors.Is(err, io.EOF) {
			return
		}
		if err != nil {
			panic(http.ErrAbortHandler)
		}
	}
}

// pipe is a connection within the process: it has the addresses of the one that the request came on.
type pipe struct {
	net.Conn
	r io.Reader
	w *io.PipeWriter
}

func (p *pipe) Read(b []byte) (int, error)  { return p.r.Read(b) }
func (p *pipe) Write(b []byte) (int, error) { return p.w.Write(b) }
func (p *pipe) Close() error                { return p.w.Close() }
func (p *pipe) CloseWrite() error           { return errors.ErrUnsupported }

// The time that a client may take is counted on the connection itself.
func (p *pipe) SetDeadline(time.Time) error      { return nil }
func (p *pipe) SetReadDeadline(time.Time) error  { return nil }
func (p *pipe) SetWriteDeadline(time.Time) error { return nil }

// oldHead is the request's head as HTTP/1.1 has it. net/http has made sure that nothing in it ends a line.
func oldHead(r *http.Request) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s HTTP/1.1\r\nHost: %s\r\n", r.Method, r.RequestURI, r.Host)
	for k, l := range r.Header {
		if k == "Expect" || k == "Transfer-Encoding" || k == "Content-Length" || k == "Connection" || k == "Host" {
			continue
		}
		for _, v := range l {
			b.WriteString(k + ": " + clean.Replace(v) + "\r\n")
		}
	}
	switch {
	case r.ContentLength > 0 || r.ContentLength == 0 && r.Method != http.MethodGet && r.Method != http.MethodHead:
		fmt.Fprintf(&b, "Content-Length: %d\r\n", r.ContentLength)
	case r.ContentLength < 0:
		b.WriteString("Transfer-Encoding: chunked\r\n")
	}
	return b.String() + "\r\n"
}

func oldBody(r *http.Request) io.Reader {
	if r.ContentLength < 0 {
		return &chunks{r: r.Body}
	}
	return r.Body
}

// chunks gives what r has in the chunked coding.
type chunks struct {
	r    io.Reader
	left []byte
	done bool
}

func (c *chunks) Read(p []byte) (int, error) {
	if len(c.left) == 0 {
		if c.done {
			return 0, io.EOF
		}
		b := make([]byte, 8<<10)
		n, err := c.r.Read(b)
		if n > 0 {
			c.left = fmt.Appendf(nil, "%x\r\n%s\r\n", n, b[:n])
		}
		if errors.Is(err, io.EOF) {
			c.left, c.done = append(c.left, "0\r\n\r\n"...), true
		} else if err != nil {
			return 0, err
		}
	}
	n := copy(p, c.left)
	c.left = c.left[n:]
	return n, nil
}
