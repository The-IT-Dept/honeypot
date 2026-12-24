package httpx

import (
	"crypto/tls"
	"io"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/certs"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/svc"
)

// site is an nginx with one page.
func site(w *Response, r *http.Request) {
	p, ok := CleanPath(r.URL.Path)
	if r.URL.Path == "" {
		p, ok = "/", true
	}
	switch {
	case !ok:
		w.Fail(400)
	case p != "/":
		w.Fail(404)
	case r.Method == http.MethodGet || r.Method == http.MethodHead:
		w.Send(200, "text/html", "home")
	default:
		w.Fail(405)
	}
}

func nginx() *Server {
	return &Server{Handler: site, Nginx: "nginx/1.24.0 (Ubuntu)", Header: [][2]string{{"Server", "nginx/1.24.0 (Ubuntu)"}, {"Date", ""}}}
}

var (
	many    = regexp.MustCompile(`\{a\*(\d+)\}`)
	escaped = regexp.MustCompile(`\\(r|n|x..)`)
	dated   = regexp.MustCompile(`Date: [^\r]*`)
)

// decode undoes the escapes of testdata/nginx-cases.txt.
func decode(s string) string {
	s = many.ReplaceAllStringFunc(s, func(m string) string {
		n, _ := strconv.Atoi(m[3 : len(m)-1])
		return strings.Repeat("a", n)
	})
	return escaped.ReplaceAllStringFunc(s, func(m string) string {
		switch m[1] {
		case 'r':
			return "\r"
		case 'n':
			return "\n"
		}
		b, _ := strconv.ParseUint(m[2:], 16, 8)
		return string([]byte{byte(b)})
	})
}

func lines(t *testing.T, name string) [][]string {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	var out [][]string
	for l := range strings.Lines(string(b)) {
		out = append(out, strings.Split(strings.TrimSuffix(l, "\n"), "\t"))
	}
	return out
}

// TestAnswersAsNginxDoes compares with what testdata/record-nginx.sh recorded: every byte but the date, and whether the
// connection stays open.
func TestAnswersAsNginxDoes(t *testing.T) {
	want := map[string][]string{}
	for _, l := range lines(t, "nginx-golden.txt") {
		want[l[0]] = l[1:]
	}
	for _, l := range lines(t, "nginx-cases.txt") {
		t.Run(l[1], func(t *testing.T) {
			t.Parallel()
			s := nginx()
			if l[0] == "443" {
				s.TLS = (&certs.SelfSigned{}).Config()
			}
			c, _, wait := svc.ServeTest(s, "http")
			if _, err := io.WriteString(c, decode(l[2])); err != nil {
				t.Fatal(err)
			}
			state := "closed"
			_ = c.SetReadDeadline(time.Now().Add(700 * time.Millisecond))
			b, err := io.ReadAll(c)
			if err != nil {
				state = "open"
			}
			_ = c.Close()
			wait()
			got := strings.NewReplacer("\r", `\r`, "\n", `\n`).Replace(dated.ReplaceAllString(string(b), "Date: now"))
			if w := want[l[1]]; state != w[0] || got != w[1] {
				t.Errorf("%s\n got %s\nwant %s %s", state, got, w[0], w[1])
			}
		})
	}
}

func TestRefusedRequestsAreRecorded(t *testing.T) {
	s := nginx()
	var refused []string
	s.Refused = func(r *http.Request, code int) { refused = append(refused, r.Method+" "+r.Host+" "+itoa(code)) }
	for _, c := range []struct{ in, kind, refused, host string }{
		{"CONNECT / HTTP/1.1\r\nHost: smtp.example:25\r\n\r\n", "http.request", "CONNECT smtp.example:25 405", "smtp.example:25"},
		{"GET / HTTP/2.0\r\n", "http.request", "GET  505", ""},
		{"GET / HTTP/1.1\r\nA: b\r\n\r\n", "http.request", "GET  400", ""},
		{"\x16\x03\x01", "payload", "", ""},
		{"GET /half", "payload", "", ""},
	} {
		refused = nil
		cl, log, wait := svc.ServeTest(s, "http")
		_, _ = io.WriteString(cl, c.in)
		if c.in == "GET /half" {
			_ = cl.Close()
		} else {
			_, _ = io.ReadAll(cl)
			_ = cl.Close()
		}
		wait()
		ev := log.Events(event.Kind(c.kind))
		if len(ev) != 1 || ev[0].Host != c.host || strings.Join(refused, ",") != c.refused {
			t.Errorf("%q: %+v, told of %q", c.in, ev, refused)
		}
	}
}

func TestOddHeadersAreKeptInTheRecord(t *testing.T) {
	_, log := talk(t, nginx(), "GET / HTTP/1.1\r\nHost: h\r\na_b: ${jndi:ldap://x}\r\nConnection: close\r\n\r\n")
	if ev := log.Events(event.HTTPRequest); len(ev) != 1 || ev[0].Data["odd_headers"].([]string)[0] != "a_b: ${jndi:ldap://x}" {
		t.Fatalf("%+v", ev)
	}
}

func TestBodyOverTheLimitIsRefusedButKept(t *testing.T) {
	s := nginx()
	s.MaxBody, s.Largest = 1<<10, 1<<20
	body := strings.Repeat("b", 1<<20+5)
	c, log, wait := svc.ServeTest(s, "http")
	_, _ = io.WriteString(c, "POST /u HTTP/1.1\r\nHost: h\r\nContent-Length: "+itoa(len(body))+"\r\n\r\n"+body)
	b, _ := io.ReadAll(c)
	_ = c.Close()
	wait()
	ev := log.Events(event.HTTPRequest)
	if !strings.HasPrefix(string(b), "HTTP/1.1 413 Request Entity Too Large\r\n") || len(ev) != 1 || ev[0].Size != int64(len(body)) || ev[0].Data["status"] != 413 {
		t.Fatalf("%.200q %+v", b, ev)
	}
}

func FuzzStrict(f *testing.F) {
	for _, s := range []string{"GET / HTTP/1.1\r\nHost: x\r\n\r\n", "GET http://[::1]:80/a?b HTTP/1.0\n\n", "GET /\r\n", "PRI * HTTP/2.0\r\n", "POST /a HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\na_b: c\r\n\r\nabc", "\x16\x03"} {
		f.Add([]byte(s))
	}
	s := nginx()
	s.TLS = &tls.Config{} //nolint:gosec // never gets that far
	f.Fuzz(func(t *testing.T, in []byte) {
		for _, strict := range []bool{true, false} {
			h := read(in, strict)
			if len(h.raw) > maxHead+4096 {
				t.Fatalf("%d bytes held", len(h.raw))
			}
			r, err := h.request()
			if err == nil && r == nil && h.code == 0 {
				t.Fatalf("neither a request nor a refusal: %q", in)
			}
			if r != nil && strict && h.code == 0 && r.ProtoMajor != 1 {
				t.Fatalf("version %s let through", r.Proto)
			}
			_ = nginxAnswer("n", h, r)
		}
	})
}
