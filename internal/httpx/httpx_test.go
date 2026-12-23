package httpx

import (
	"bufio"
	"crypto/tls"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/certs"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/svc"
)

func echo(w *Response, r *http.Request) {
	if r.URL.Path == "/stream" {
		for range 3 {
			_, _ = io.WriteString(w, "tick\n")
			w.Flush()
		}
		return
	}
	w.Set("X-Custom", r.URL.Query().Get("x"))
	w.Send(200, "text/plain", r.Method+" "+string(Body(r)))
}

var srv = &Server{Handler: echo, Header: [][2]string{{"Server", "nginx/1.24.0 (Ubuntu)"}, {"Date", ""}}}

func TestHeaderOrderKeepAliveAndPipelining(t *testing.T) {
	c, log, wait := svc.ServeTest(srv, "http")
	_, _ = io.WriteString(c, "POST /a HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\nUser-Agent: zgrab\r\n\r\nhelloGET /b HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n")
	b, _ := io.ReadAll(c)
	_ = c.Close()
	wait()
	s := string(b)
	if !strings.HasPrefix(s, "HTTP/1.1 200 OK\r\nServer: nginx/1.24.0 (Ubuntu)\r\nDate: ") {
		t.Fatalf("head: %q", s)
	}
	if !strings.Contains(s, "POST hello") || !strings.HasSuffix(s, "GET ") {
		t.Fatalf("bodies: %q", s)
	}
	ev := log.Events(event.HTTPRequest)
	if len(ev) != 2 || ev[0].UserAgent != "zgrab" || ev[0].Data["body"] != "hello" || ev[1].Path != "/b" {
		t.Fatalf("%+v", ev)
	}
}

func TestResponseSplittingIsNotPossible(t *testing.T) {
	c, _, wait := svc.ServeTest(srv, "http")
	_, _ = io.WriteString(c, "GET /?x=a%0d%0aEvil:1%0d%0a%0d%0ahi HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n")
	b, _ := io.ReadAll(c)
	_ = c.Close()
	wait()
	if strings.Contains(string(b), "\r\nEvil") {
		t.Fatalf("%q", b)
	}
}

func TestStreamAndTLS(t *testing.T) {
	s := *srv
	s.TLS, s.TLSOptional = (&certs.SelfSigned{}).Config(), true
	c, log, wait := svc.ServeTest(&s, "https")
	tc := tls.Client(c, &tls.Config{ServerName: "a.example", InsecureSkipVerify: true}) //nolint:gosec // a test
	_, _ = io.WriteString(tc, "GET /stream HTTP/1.1\r\nHost: a.example\r\nConnection: close\r\n\r\n")
	res, err := http.ReadResponse(bufio.NewReader(tc), nil)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	_ = tc.Close()
	wait()
	if string(b) != "tick\ntick\ntick\n" || len(res.TransferEncoding) != 1 {
		t.Fatalf("%q %v", b, res.TransferEncoding)
	}
	if ev := log.Events("tls.hello"); len(ev) != 1 || ev[0].Host != "a.example" {
		t.Fatalf("%+v", ev)
	}
}

func TestRubbishIsRecorded(t *testing.T) {
	c, log, wait := svc.ServeTest(srv, "http")
	_, _ = io.WriteString(c, "\x03\x00\x00\x13\x0e\xe0\r\n\r\n")
	b, _ := io.ReadAll(c)
	_ = c.Close()
	wait()
	if !strings.HasPrefix(string(b), "HTTP/1.1 400 Bad Request\r\nServer: nginx") || len(log.Events(event.Payload)) != 1 {
		t.Fatalf("%q", b)
	}
}

func TestEndlessHeadIsCut(t *testing.T) {
	c, _, wait := svc.ServeTest(srv, "http")
	go func() { _, _ = io.WriteString(c, "GET / HTTP/1.1\r\nX: "+strings.Repeat("a", 1<<20)) }()
	b, _ := io.ReadAll(c)
	_ = c.Close()
	wait()
	_ = b
}
