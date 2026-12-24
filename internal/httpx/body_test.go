package httpx

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/quarantine"
	"github.com/the-it-dept/honeypot/internal/svc"
)

// send makes a request of its own connection, and returns the start of the answer and what was recorded.
func send(t *testing.T, s *Server, in string) (string, []event.Event) {
	t.Helper()
	c, log, wait := svc.ServeTest(s, "http")
	go func() { _, _ = io.WriteString(c, in) }()
	b, _ := io.ReadAll(c)
	_ = c.Close()
	wait()
	return string(b), log.Events(event.HTTPRequest)
}

// A dropped tool is usually larger than what a handler wants to see. Every byte is in the quarantine all the same, with
// the request beside it, whoever keeps the log.
func TestLargeBodiesAreKept(t *testing.T) {
	body := strings.Repeat("0123456789abcdef", 200<<10) // 3.2 MB
	h := sha256.Sum256([]byte(body))
	want := hex.EncodeToString(h[:])
	var chunks strings.Builder
	for i := 0; i < len(body); i += 100_000 {
		p := body[i:min(i+100_000, len(body))]
		fmt.Fprintf(&chunks, "%x\r\n%s\r\n", len(p), p)
	}
	sized := fmt.Sprintf("PUT /big HTTP/1.1\r\nHost: h\r\nX-Mark: MARK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
	chunked := "PUT /big HTTP/1.1\r\nHost: h\r\nX-Mark: MARK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n" + chunks.String() + "0\r\n\r\n"
	for name, c := range map[string]struct {
		nginx, in       string
		largest, status int64
		room            func(*http.Request) int64
	}{
		"refused":              {in: sized, status: 413},
		"refused, chunked":     {in: chunked, status: 413},
		"refused by nginx":     {nginx: "nginx", in: sized, status: 413},
		"nginx, chunked":       {nginx: "nginx", in: chunked, status: 413},
		"taken, but not shown": {in: sized, largest: 8 << 20, status: 200},
		"taken, chunked":       {nginx: "nginx", in: chunked, largest: 8 << 20, status: 200},
		"an upload":            {in: sized, status: 200, room: func(r *http.Request) int64 { return map[string]int64{"/big": 8 << 20}[r.URL.Path] }},
	} {
		dir := t.TempDir()
		seen, size, sum := 0, int64(0), ""
		s := &Server{Nginx: c.nginx, NoLog: true, MaxBody: 64 << 10, Largest: c.largest, Room: c.room, Budget: budget.New(budget.Options{}), Quarantine: &quarantine.Store{Dir: dir}}
		s.Handler = func(w *Response, r *http.Request) {
			seen = len(Body(r))
			size, sum = Sample(r)
			w.Send(200, "", "ok")
		}
		got, ev := send(t, s, c.in)
		if !strings.HasPrefix(got, fmt.Sprint("HTTP/1.1 ", c.status)) {
			t.Errorf("%s: %.100q", name, got)
		}
		switch {
		case c.status == 200 && (size != int64(len(body)) || c.room == nil && (seen != 64<<10 || sum != want) || c.room != nil && seen != len(body)):
			t.Errorf("%s: the handler saw %d of %d, %s", name, seen, size, sum)
		case c.status == 413 && (len(ev) != 1 || ev[0].Size != int64(len(body)) || ev[0].SHA256 != want || ev[0].Data["saved"] != true || ev[0].Data["headers"].(map[string]string)["X-Mark"] != "MARK"):
			t.Errorf("%s: %+.300v", name, ev)
		}
		if b, _ := os.ReadFile(filepath.Join(dir, want)); string(b) != body && c.room == nil {
			t.Errorf("%s: %d bytes in the quarantine", name, len(b))
		}
		if _, all := s.Budget.Used(netip.Addr{}); all != 0 {
			t.Errorf("%s: %d bytes are still charged", name, all)
		}
	}
}

// With the budget spent, an upload goes the way of any large body.
func TestBodyOverTheBudget(t *testing.T) {
	s := &Server{MaxBody: 8 << 20, Budget: budget.New(budget.Options{PerSource: 1 << 20, Total: 1 << 20}), Quarantine: &quarantine.Store{Dir: t.TempDir()}}
	s.Handler = func(w *Response, r *http.Request) {
		size, _ := Sample(r)
		w.Send(200, "", fmt.Sprint(len(Body(r)) <= 1<<20, size))
	}
	if got, ev := send(t, s, "POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 4000000\r\nConnection: close\r\n\r\n"+strings.Repeat("a", 4_000_000)); !strings.HasSuffix(got, "true 4000000") || len(ev) != 1 || ev[0].Data["saved"] != true {
		t.Errorf("%.200q %+.300v", got, ev)
	}
}

// What a client had sent before it left is evidence too.
func TestHalfABodyIsRecorded(t *testing.T) {
	s := &Server{Handler: func(*Response, *http.Request) { t.Error("handled") }}
	c, log, wait := svc.ServeTest(s, "http")
	_, _ = io.WriteString(c, "POST /half HTTP/1.1\r\nHost: h\r\nContent-Length: 100\r\n\r\nrm -rf")
	_ = c.Close()
	wait()
	if ev := log.Events(event.HTTPRequest); len(ev) != 1 || ev[0].Data["body"] != "rm -rf" || ev[0].Data["declared"] != int64(100) || ev[0].Data["status"] != 499 {
		t.Errorf("%+v", log.Events())
	}
}

func TestHostIsRequired(t *testing.T) {
	s := &Server{Handler: echo, NoHost: func(n int) string {
		return map[bool]string{true: "400 Bad Request: missing required Host header", false: "400 Bad Request: too many Host headers"}[n == 0]
	}}
	for in, want := range map[string]string{
		"GET / HTTP/1.1\r\n\r\n":                                                "400 Bad Request: missing required Host header",
		"GET / HTTP/1.1\r\nHost: a\r\nhost: b\r\n\r\n":                          "400 Bad Request: too many Host headers",
		"GET / HTTP/1.0\r\n\r\n":                                                "GET ",
		"GET / HTTP/1.1\r\nHost:\r\nConnection: close\r\n\r\n":                  "GET ",
		"GET / HTTP/1.1\r\nX-Host: a\r\nHOST: a\r\nConnection: close\r\n\r\n":   "GET ",
		"POST / HTTP/1.1\r\nContent-Length: 3\r\nHost: a\r\nHost: a\r\n\r\nabc": "400 Bad Request: too many Host headers",
	} {
		if got, _ := send(t, s, in); !strings.HasSuffix(got, want) {
			t.Errorf("%q: %q", in, got)
		}
	}
	s.NoHost = nil // uvicorn, for one, does not mind
	if got, _ := send(t, s, "GET / HTTP/1.1\r\nConnection: close\r\n\r\n"); !strings.HasPrefix(got, "HTTP/1.1 200") {
		t.Errorf("%q", got)
	}
}
