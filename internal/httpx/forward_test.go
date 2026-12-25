package httpx

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/svc"
)

// inFront is a server that hands everything on to one behind it, which does as f says.
func inFront(f Handler) *Server {
	behind := &Server{Handler: f}
	return &Server{Handler: func(w *Response, r *http.Request) {
		err := Forward(w, r, behind, [][2]string{{"X-Forwarded-For", "192.0.2.7"}}, func(res *http.Response) {
			for k, l := range res.Header {
				for _, v := range l {
					if k != "Content-Length" && k != "Transfer-Encoding" && k != "Connection" && k != "Upgrade" {
						w.Add(k, v)
					}
				}
			}
		})
		if err != nil {
			w.Send(http.StatusBadGateway, "", "nobody")
		}
	}}
}

func TestForward(t *testing.T) {
	left := make(chan struct{})
	s := inFront(func(w *Response, r *http.Request) {
		switch r.URL.Path {
		case "/echo":
			w.Set("X-Told", r.Host+" "+r.Method+" "+r.Header.Get("X-Forwarded-For")+" "+r.Header.Get("Connection")+" "+r.URL.RawQuery)
			w.Send(http.StatusTeapot, "text/plain", string(Body(r)))
		case "/unchanged":
			w.WriteHeader(http.StatusNotModified)
		case "/pieces":
			for _, p := range []string{"one", "two"} {
				_, _ = w.WriteString(p)
				w.Flush()
			}
		case "/empty":
			w.Flush()
		case "/events":
			w.Set("Content-Type", "text/event-stream")
			_, _ = w.WriteString("data: 1\n\n")
			w.Flush()
			<-r.Context().Done()
			close(left)
		case "/gone":
			conn, _, _ := w.Hijack()
			_ = conn.Close()
		}
	})
	c, log, wait := svc.ServeTest(s, "http")
	br := bufio.NewReader(c)
	ask := func(in string) (*http.Response, string) {
		t.Helper()
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		_, _ = io.WriteString(c, in)
		method, _, _ := strings.Cut(in, " ")
		res, err := http.ReadResponse(br, &http.Request{Method: method})
		if err != nil {
			t.Fatalf("%q: %v", in, err)
		}
		b, err := io.ReadAll(res.Body)
		if err != nil {
			t.Fatalf("%q: %v", in, err)
		}
		return res, string(b)
	}
	const host = " HTTP/1.1\r\nHost: a.example.com\r\nX-Forwarded-For: 192.0.2.99\r\n"
	if r, b := ask("POST /echo?q=1" + host + "Content-Length: 5\r\n\r\nhello"); r.StatusCode != http.StatusTeapot || b != "hello" || r.Header.Get("X-Told") != "a.example.com POST 192.0.2.7 close q=1" || r.ContentLength != 5 {
		t.Errorf("%d %q %v", r.StatusCode, b, r.Header)
	}
	if r, b := ask("HEAD /echo" + host + "\r\n"); r.StatusCode != http.StatusTeapot || b != "" {
		t.Errorf("HEAD: %d %q", r.StatusCode, b)
	}
	if r, _ := ask("GET /unchanged" + host + "\r\n"); r.StatusCode != http.StatusNotModified || r.Header.Get("Content-Length") != "" {
		t.Errorf("304: %v", r.Header)
	}
	if _, b := ask("GET /pieces" + host + "\r\n"); b != "onetwo" {
		t.Errorf("pieces: %q", b)
	}
	if r, b := ask("GET /empty" + host + "\r\n"); b != "" || r.ContentLength > 0 {
		t.Errorf("empty: %q %v", b, r.Header)
	}
	if r, b := ask("GET /gone" + host + "\r\n"); r.StatusCode != http.StatusBadGateway || b != "nobody" {
		t.Errorf("a service that hangs up: %d %q", r.StatusCode, b)
	}
	_, _ = io.WriteString(c, "GET /events"+host+"\r\n")
	res, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 9)
	if _, err := io.ReadFull(res.Body, b); err != nil || string(b) != "data: 1\n\n" {
		t.Errorf("events: %q %v", b, err)
	}
	_ = c.Close() // while nothing is said
	select {
	case <-left:
	case <-time.After(5 * time.Second):
		t.Error("the service does not know that nobody listens")
	}
	wait()
	n := 0
	for _, e := range log.Events() {
		if e.Kind == event.HTTPRequest {
			n++
		}
	}
	if n != 7 {
		t.Errorf("%d requests are recorded, of 7", n)
	}
}

func TestForwardSocket(t *testing.T) {
	s := inFront(func(w *Response, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		kind, b, err := c.Read(r.Context())
		if err == nil {
			_ = c.Write(r.Context(), kind, append([]byte("heard "), b...))
		}
		_ = c.Close(websocket.StatusNormalClosure, "")
	})
	c, _, wait := svc.ServeTest(s, "http")
	defer wait()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	client := &http.Client{Transport: &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) { return c, nil }}}
	ws, _, err := websocket.Dial(ctx, "ws://a.example.com/x", &websocket.DialOptions{HTTPClient: client}) //nolint:bodyclose // it has none
	if err != nil {
		t.Fatal(err)
	}
	if err := ws.Write(ctx, websocket.MessageText, []byte("you")); err != nil {
		t.Fatal(err)
	}
	if _, b, err := ws.Read(ctx); err != nil || string(b) != "heard you" {
		t.Errorf("%q %v", b, err)
	}
	_ = ws.CloseNow()
}
