package httpx

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/svc"
)

// behindKey is in the context of a request that a server in front has recorded already.
type behindKey struct{}

func behind(ctx context.Context) bool { return ctx.Value(behindKey{}) != nil }

// Hops are the headers that are between two servers, and that one in front does not pass on.
var Hops = []string{"Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "Proxy-Connection", "Te", "Trailer", "Transfer-Encoding", "Upgrade"}

// Forward puts a request to another service of this process, as a server in front of it does, and gives its answer to the
// client. The conversation stays the client's own session, and the request is recorded once, here. more are headers for
// the service, in place of what the client sent under those names. answer writes the head of what comes back to w, but
// for the length of the body. The error says that there was no answer, and then nothing has been written.
//
// The two are joined by a pipe in memory: no connection is made.
func Forward(w *Response, r *http.Request, to svc.Service, more [][2]string, answer func(res *http.Response)) error {
	here, there := net.Pipe()
	defer func() { _ = here.Close() }()
	c := w.c
	one := svc.NewConn(&tail{Conn: there, c: c}, c.Sess, svc.Limits{}) // the limits are those of the connection in front
	one.Hold = c.Hold
	ctx, cancel := context.WithCancel(context.WithValue(r.Context(), behindKey{}, true))
	defer cancel()
	c.Sess.Go(func() {
		defer func() { _ = there.Close() }()
		to.Serve(ctx, one)
	})
	upgrade := r.Header.Get("Upgrade")
	if !hasToken(r.Header.Get("Connection"), "upgrade") || Proto(r) == "HTTP/2.0" {
		upgrade = ""
	}
	head := forwarded(r, more, upgrade)
	body := Body(r)
	c.Sess.Go(func() { // the service may answer before it has read all of it
		if _, err := io.WriteString(here, head); err == nil && len(body) > 0 {
			_, _ = here.Write(body)
		}
	})
	br := bufio.NewReader(here)
	back := budget.Away(r.Context()) // the service works on the same visitor's account
	res, err := http.ReadResponse(br, r)
	back()
	if err != nil {
		return fmt.Errorf("no answer: %w", err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode == http.StatusSwitchingProtocols {
		return w.join(res, here, br, upgrade, answer)
	}
	w.WriteHeader(res.StatusCode)
	answer(res)
	if v := res.Header.Get("Content-Length"); v != "" { // a 304 has none, or that of what it stands for
		w.Set("Content-Length", v)
	}
	if r.Method == http.MethodHead {
		return nil
	}
	stream := res.ContentLength < 0
	if stream && strings.HasPrefix(res.Header.Get("Content-Type"), "text/event-stream") {
		w.Flush()
		defer w.watch(r, here)()
	}
	b := make([]byte, 16<<10)
	for {
		back := budget.Away(r.Context())
		n, err := res.Body.Read(b)
		back()
		if n > 0 {
			if _, err := w.Write(b[:n]); err != nil {
				return nil //nolint:nilerr // the client has left
			}
			if stream {
				w.Flush()
			}
		}
		if err != nil {
			if err != io.EOF { //nolint:errorlint // which is all that a body ends with
				w.Last()
			}
			if stream && !w.sent { // nothing at all, and yet in chunks
				w.Flush()
			}
			return nil
		}
	}
}

// tail is the service's end of the pipe, with the addresses of the client's connection. That one's encryption ends in front.
type tail struct {
	net.Conn
	c *svc.Conn
}

func (t *tail) LocalAddr() net.Addr  { return t.c.LocalAddr() }
func (t *tail) RemoteAddr() net.Addr { return t.c.RemoteAddr() }

// forwarded is the head of the request as the service gets it.
func forwarded(r *http.Request, more [][2]string, upgrade string) string {
	var b bytes.Buffer
	fmt.Fprintf(&b, "%s %s HTTP/1.1\r\nHost: %s\r\n", r.Method, clean.Replace(r.RequestURI), clean.Replace(r.Host))
	names := make([]string, 0, len(r.Header))
	for k := range r.Header {
		names = append(names, k)
	}
	slices.Sort(names)
	for _, k := range names {
		if k == "Expect" || k == "Content-Length" || k == "Host" || slices.Contains(Hops, k) || slices.ContainsFunc(more, func(h [2]string) bool { return h[0] == k }) {
			continue
		}
		for _, v := range r.Header[k] {
			b.WriteString(clean.Replace(k) + ": " + clean.Replace(v) + "\r\n")
		}
	}
	for _, h := range more {
		if h[1] != "" {
			b.WriteString(h[0] + ": " + clean.Replace(h[1]) + "\r\n")
		}
	}
	if n := len(Body(r)); n > 0 || r.Method != http.MethodGet && r.Method != http.MethodHead {
		fmt.Fprintf(&b, "Content-Length: %d\r\n", n)
	}
	if upgrade != "" {
		b.WriteString("Connection: Upgrade\r\nUpgrade: " + clean.Replace(upgrade) + "\r\n\r\n")
	} else {
		b.WriteString("Connection: close\r\n\r\n")
	}
	return b.String()
}

// join is the rest of a conversation that is no longer HTTP: each side gets what the other says, until one hangs up.
func (w *Response) join(res *http.Response, here net.Conn, br *bufio.Reader, upgrade string, answer func(*http.Response)) error {
	w.WriteHeader(http.StatusSwitchingProtocols)
	answer(res)
	if !slices.ContainsFunc(w.h, func(h [2]string) bool { return strings.EqualFold(h[0], "Connection") }) {
		w.Set("Connection", "Upgrade")
	}
	w.Set("Upgrade", res.Header.Get("Upgrade"))
	if upgrade == "" {
		return fmt.Errorf("no answer: nobody asked for another protocol")
	}
	conn, brw, err := w.Hijack()
	if err != nil {
		return err
	}
	w.c.SetIdle(0) // the service hangs up when it has waited long enough
	w.c.Sess.Go(func() {
		defer func() { _ = here.Close() }()
		_, _ = io.Copy(here, brw.Reader)
	})
	_, _ = io.Copy(struct{ io.Writer }{conn}, br)
	return nil
}

// watch closes the pipe when the client of an endless stream leaves, which nobody would notice while the service says
// nothing. The head has gone, and nothing else is answered on the connection.
func (w *Response) watch(r *http.Request, here net.Conn) (stop func()) {
	if Proto(r) == "HTTP/2.0" {
		off := context.AfterFunc(r.Context(), func() { _ = here.Close() })
		return func() { off() }
	}
	w.Last()
	w.c.SetIdle(0)
	w.c.Sess.Go(func() {
		defer func() { _ = here.Close() }()
		_, _ = io.Copy(io.Discard, w.c)
	})
	return func() {}
}
