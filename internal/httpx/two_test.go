package httpx

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"

	"golang.org/x/net/http2"

	"github.com/the-it-dept/honeypot/internal/certs"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/svc"
)

// goLike is a server that says what one written in Go would, in HTTP/1.1 and HTTP/2.
func goLike() *Server {
	return &Server{Handler: echo, Header: [][2]string{{"Server", "Caddy"}, {"Date", ""}}, Two: true, Engine: Go.With(func(Fault) string { return "HTTP/1.1 400 Bad Request\r\n\r\n" })}
}

func TestHTTP2(t *testing.T) {
	for name, over := range map[string]bool{"tls": true, "plain": false} {
		t.Run(name, func(t *testing.T) {
			s := goLike()
			if over {
				s.TLS = certs.Caddy(&certs.SelfSigned{Default: "h"})
			}
			c, log, wait := svc.ServeTest(s, "https")
			if over {
				tc := tls.Client(c, &tls.Config{ServerName: "h", InsecureSkipVerify: true, NextProtos: []string{"h2"}}) //nolint:gosec // a test
				if err := tc.Handshake(); err != nil || tc.ConnectionState().NegotiatedProtocol != "h2" {
					t.Fatal(err, tc.ConnectionState().NegotiatedProtocol)
				}
				c = tc
			}
			tr := &http2.Transport{AllowHTTP: true, DialTLSContext: func(context.Context, string, string, *tls.Config) (net.Conn, error) { return c, nil }} //nolint:staticcheck // as in two.go
			do := func(method, path string, body io.Reader) (string, *http.Response) {
				r, _ := http.NewRequestWithContext(t.Context(), method, "http://h"+path, body)
				res, err := tr.RoundTrip(r) //nolint:staticcheck // as in two.go
				if err != nil {
					t.Fatal(err)
				}
				defer res.Body.Close()
				b, _ := io.ReadAll(res.Body)
				return string(b), res
			}
			b, res := do("POST", "/a?x=1", strings.NewReader("hello"))
			if b != "POST hello" || res.Header.Get("Server") != "Caddy" || res.Header.Get("X-Custom") != "1" || res.ContentLength != 10 || res.Header.Get("Connection") != "" || len(res.Header["Date"]) != 1 {
				t.Errorf("%q %v", b, res.Header)
			}
			if b, _ := do("PUT", "/b", io.MultiReader(strings.NewReader("of no"), strings.NewReader(" known length"))); b != "PUT of no known length" {
				t.Errorf("%q", b)
			}
			if b, _ := do("GET", "/stream", nil); b != "tick\ntick\ntick\n" {
				t.Errorf("%q", b)
			}
			var wg sync.WaitGroup
			for range 30 {
				wg.Go(func() {
					if b, _ := do("GET", "/c", nil); b != "GET " {
						t.Errorf("%q", b)
					}
				})
			}
			wg.Wait()
			tr.CloseIdleConnections() //nolint:staticcheck // as in two.go
			_ = c.Close()
			wait()
			l := log.Events(event.HTTPRequest)
			if len(l) != 33 || l[0].Path != "/a?x=1" || l[0].Data["body"] != "hello" && string(l[0].Data["body"].([]byte)) != "hello" || l[0].Data["tls"] != over {
				t.Errorf("%d requests recorded, the first %+v", len(l), l[0])
			}
		})
	}
}

// A client that leaves in the middle of a body, or breaks the rules of HTTP/2, costs nothing but its own connection.
func TestHTTP2Broken(t *testing.T) {
	for _, in := range []string{http2.ClientPreface, http2.ClientPreface + "\x00\x00\x00\x04\x00\x00\x00\x00\x00", http2.ClientPreface + strings.Repeat("\xff", 4096), "PRI * HTTP/2.0\r\n\r\nXX\r\n\r\n"} {
		talkAndLeave(t, goLike(), in)
	}
}

func talkAndLeave(t *testing.T, s *Server, in string) {
	t.Helper()
	c, _, wait := svc.ServeTest(s, "http")
	go func() { _, _ = io.Copy(io.Discard, c) }()
	_, _ = io.WriteString(c, in)
	_ = c.Close()
	wait()
}
