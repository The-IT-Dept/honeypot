package httpx

import (
	"bufio"
	"bytes"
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

// talk sends in and returns all that comes back.
func talk(t *testing.T, s *Server, in string) (string, *event.Memory) {
	t.Helper()
	c, log, wait := svc.ServeTest(s, "http")
	_, _ = io.WriteString(c, in)
	b, _ := io.ReadAll(c)
	_ = c.Close()
	wait()
	return string(b), log
}

// read parses a request head from memory.
func read(in []byte, strict bool) *head {
	br := bufio.NewReader(bytes.NewReader(in))
	if strict {
		return readStrict(br)
	}
	return readLoose(br)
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

func TestHeads(t *testing.T) {
	one := func(h func(*Response, *http.Request)) *Server {
		return &Server{Handler: h, Header: [][2]string{{"Server", "x"}}}
	}
	const get, get10 = "GET / HTTP/1.1\r\nHost: h\r\n\r\n", "GET / HTTP/1.0\r\n\r\n"
	hello := one(func(w *Response, _ *http.Request) { w.Send(200, "", "hello") })
	silent, old, arranged := *hello, *hello, *hello
	silent.Silent, old.Old = true, true
	arranged.Arrange = func(h *Head) { h.Fields = [][2]string{{"content-length", "5"}}; h.Reason = "Fine" }
	for name, c := range map[string]struct {
		s        *Server
		in, want string
	}{
		"reason": {one(func(w *Response, _ *http.Request) {
			w.Reason("Nope")
			w.WriteHeader(http.StatusMethodNotAllowed)
			w.Set("Connection", "close")
		}), get, "HTTP/1.1 405 Nope\r\nServer: x\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"},
		"no reason":  {one(func(w *Response, _ *http.Request) { w.Reason(""); w.Set("Connection", "close") }), get, "HTTP/1.1 200 \r\nServer: x\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"},
		"silent":     {&silent, get + get10, "HTTP/1.1 200 OK\r\nServer: x\r\nContent-Length: 5\r\n\r\nhelloHTTP/1.1 200 OK\r\nServer: x\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello"},
		"old":        {&old, get10, "HTTP/1.0 200 OK\r\nServer: x\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello"},
		"old, new":   {&old, "GET / HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n", "HTTP/1.1 200 OK\r\nServer: x\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello"},
		"arranged":   {&arranged, get10, "HTTP/1.1 200 Fine\r\ncontent-length: 5\r\n\r\nhello"},
		"head":       {hello, "HEAD / HTTP/1.0\r\n\r\n", "HTTP/1.1 200 OK\r\nServer: x\r\nContent-Length: 5\r\nConnection: close\r\n\r\n"},
		"no content": {one(func(w *Response, _ *http.Request) { w.Send(204, "", "ignored") }), get10, "HTTP/1.1 204 No Content\r\nServer: x\r\nConnection: close\r\n\r\n"},
		"head, flushed": {one(func(w *Response, _ *http.Request) {
			_, _ = io.WriteString(w, "a")
			w.Flush()
			_, _ = io.WriteString(w, "b")
		}), "HEAD / HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n",
			"HTTP/1.1 200 OK\r\nServer: x\r\nConnection: close\r\n\r\n"},
		"sized, flushed": {one(func(w *Response, _ *http.Request) {
			w.Set("Content-Length", "2")
			_, _ = io.WriteString(w, "a")
			w.Flush()
			_, _ = io.WriteString(w, "b")
		}), "GET / HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n",
			"HTTP/1.1 200 OK\r\nServer: x\r\nContent-Length: 2\r\nConnection: close\r\n\r\nab"},
	} {
		if got, _ := talk(t, c.s, c.in); got != c.want {
			t.Errorf("%s:\n got %q\nwant %q", name, got, c.want)
		}
	}
}

func TestCloseSetByTheHandlerCloses(t *testing.T) {
	s := &Server{Handler: func(w *Response, _ *http.Request) { w.Set("Connection", "close"); w.Send(200, "", "x") }}
	got, _ := talk(t, s, strings.Repeat("GET / HTTP/1.1\r\nHost: h\r\n\r\n", 2)) // ReadAll returns, so it closed
	if strings.Count(got, "HTTP/1.1 200") != 1 {
		t.Fatalf("%q", got)
	}
}

func TestHijackSendsTheUpgrade(t *testing.T) {
	s := &Server{Header: [][2]string{{"Server", "x"}}, Handler: func(w *Response, _ *http.Request) {
		w.Header().Set("Upgrade", "websocket")
		w.Header().Set("Connection", "Upgrade")
		w.WriteHeader(http.StatusSwitchingProtocols)
		c, rw, err := w.Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		b := make([]byte, 4)
		_, _ = io.ReadFull(rw, b)
		_, _ = c.Write(bytes.ToUpper(b))
	}}
	got, log := talk(t, s, "GET / HTTP/1.1\r\nHost: h\r\n\r\nping")
	if got != "HTTP/1.1 101 Switching Protocols\r\nServer: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\nPING" {
		t.Fatalf("%q", got)
	}
	if ev := log.Events(event.HTTPRequest); len(ev) != 1 || ev[0].Data["status"] != 101 {
		t.Fatalf("%+v", ev)
	}
}

func TestRecordHasStatusAndTags(t *testing.T) {
	s := &Server{Handler: func(w *Response, _ *http.Request) { w.Tag("scanner"); w.Send(403, "", "no") }}
	_, log := talk(t, s, "GET / HTTP/1.0\r\n\r\n")
	ev := log.Events(event.HTTPRequest)
	if len(ev) != 1 || ev[0].Data["status"] != 403 || len(ev[0].Tags) != 1 || ev[0].Tags[0] != "scanner" {
		t.Fatalf("%+v", ev)
	}
	s.Handler = func(*Response, *http.Request) { panic("a bug") }
	if _, log = talk(t, s, "GET /a HTTP/1.0\r\n\r\n"); len(log.Events(event.HTTPRequest)) != 1 {
		t.Fatal("a request that broke its handler was not recorded")
	}
}

func TestPlainRequestToTLS(t *testing.T) {
	s := *srv
	s.TLS, s.Plain = (&certs.SelfSigned{}).Config(), []byte("HTTP/1.0 400 Bad Request\r\n\r\nClient sent an HTTP request to an HTTPS server.\n")
	if got, log := talk(t, &s, "GET / HTTP/1.1\r\nHost: h\r\n\r\n"); got != string(s.Plain) || len(log.Events(event.Payload)) != 1 {
		t.Fatalf("%q", got)
	}
	if got, _ := talk(t, &s, "\x03\x00\r\n"); got != "" {
		t.Fatalf("answered rubbish with %q", got)
	}
}

// An answer sent before all of a request was read still arrives.
func TestRefusalSurvivesUnreadInput(t *testing.T) {
	got, _ := talk(t, &Server{Handler: echo, BadRequest: []byte("no: {date}")}, "rubbish\r\n"+strings.Repeat("x", 500<<10))
	if !strings.HasPrefix(got, "no: ") || !strings.HasSuffix(got, " GMT") {
		t.Fatalf("%q", got)
	}
}

// nginx stops reading a CONNECT at the second character of the host, but where it was meant to go is worth knowing.
func TestRefusedIsRecorded(t *testing.T) {
	var to string
	s := &Server{Nginx: "nginx", Handler: func(*Response, *http.Request) { t.Error("handled") }, Refused: func(r *http.Request, code int) { to = r.Method + " " + r.Host + " " + itoa(code) }}
	c, log, wait := svc.ServeTest(s, "http")
	_, _ = io.WriteString(c, "CONNECT 198.51.100.7:25 HTTP/1.1\r\nHost: 198.51.100.7:25\r\nUser-Agent: Mozilla/5.0 Chrome/140.0\r\n\r\n")
	b, _ := io.ReadAll(c)
	_ = c.Close()
	wait()
	if to != "CONNECT 198.51.100.7:25 400" || !strings.HasPrefix(string(b), "HTTP/1.1 400 Bad Request\r\n") || strings.Contains(string(b), "padding") {
		t.Errorf("%q %q", to, b)
	}
	for _, e := range log.Events() {
		if e.Kind == event.HTTPRequest && e.Data["status"] == 400 && e.Method == http.MethodConnect {
			return
		}
	}
	t.Error("no record")
}
