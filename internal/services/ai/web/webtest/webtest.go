// Package webtest talks to the HTTP services in tests.
package webtest

import (
	"bufio"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit"
)

// Client sends requests to one service, each on a connection of its own.
type Client struct {
	T      *testing.T
	Name   string
	Deps   svc.Deps
	Events []event.Event     // of the last request
	Pairs  []tls.Certificate // that it shows to a service with TLS
	svc    svc.Service
	tls    bool
}

// New starts the service called name on the test machine. Pretended delays are off.
func New(t *testing.T, name string) *Client {
	t.Helper()
	d, _, stop := testkit.Deps()
	t.Cleanup(stop)
	return With(t, name, d)
}

// With is New with dependencies of the test's own.
func With(t *testing.T, name string, d svc.Deps) *Client {
	t.Helper()
	old := web.Pace
	web.Pace = 0
	t.Cleanup(func() { web.Pace = old })
	f, ok := svc.Lookup(name)
	if !ok {
		t.Fatalf("no service %q", name)
	}
	s, err := f(d)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := s.(*web.App)
	return &Client{T: t, Name: name, Deps: d, svc: s.(svc.Service), tls: a != nil && a.TLS != nil}
}

// OverTLS is for a service that is more than one web.App, whose first speaks TLS.
func (c *Client) OverTLS() *Client { c.tls = true; return c }

// Dial opens a connection. Call done to end it and collect the events.
func (c *Client) Dial() (conn net.Conn, done func()) {
	nc, log, wait := svc.ServeTest(c.svc, c.Name)
	_ = nc.SetDeadline(time.Now().Add(20 * time.Second))
	conn = nc
	if c.tls {
		conn = tls.Client(nc, &tls.Config{InsecureSkipVerify: true, Certificates: c.Pairs}) //nolint:gosec // a test
	}
	return conn, func() {
		_ = conn.Close()
		_ = nc.Close()
		wait()
		c.Events = log.Events()
	}
}

// AtOnce has n visitors run f at the same time, each with a client of its own. The race detector then judges what they
// share.
func (c *Client) AtOnce(n int, f func(c *Client, i int)) {
	var wg sync.WaitGroup
	for i := range n {
		one := *c
		wg.Go(func() { f(&one, i) })
	}
	wg.Wait()
}

// Raw sends bytes as they are and returns everything that comes back before the service hangs up.
func (c *Client) Raw(s string) string {
	c.T.Helper()
	conn, done := c.Dial()
	defer done()
	if _, err := io.WriteString(conn, s); err != nil {
		c.T.Fatal(err)
	}
	b, _ := io.ReadAll(conn)
	return string(b)
}

// Do makes a request. Headers are "Name: value".
func (c *Client) Do(method, path, body string, headers ...string) (*http.Response, string) {
	c.T.Helper()
	h := ""
	for _, x := range headers {
		h += x + "\r\n"
	}
	if !strings.Contains(h, "User-Agent:") {
		h = "User-Agent: python-requests/2.32.5\r\n" + h
	}
	if body != "" && !strings.Contains(h, "Content-Length") {
		h += "Content-Length: " + strconv.Itoa(len(body)) + "\r\n"
	}
	raw := c.Raw(method + " " + path + " HTTP/1.1\r\nHost: gpu.example.test\r\nConnection: close\r\n" + h + "\r\n" + body)
	res, err := http.ReadResponse(bufio.NewReader(strings.NewReader(raw)), &http.Request{Method: method})
	if err != nil {
		c.T.Fatalf("%s %s: %v in %.300q", method, path, err, raw)
	}
	b, err := io.ReadAll(res.Body)
	if err != nil {
		c.T.Fatalf("%s %s: body: %v", method, path, err)
	}
	_ = res.Body.Close()
	return res, string(b)
}

// JSON makes a request and decodes its answer, which must have the given status.
func (c *Client) JSON(code int, method, path, body string, headers ...string) any {
	c.T.Helper()
	res, b := c.Do(method, path, body, headers...) //nolint:bodyclose // Do has closed it
	if res.StatusCode != code {
		c.T.Fatalf("%s %s: %d, want %d: %.500s", method, path, res.StatusCode, code, b)
	}
	var v any
	if err := json.Unmarshal([]byte(b), &v); err != nil {
		c.T.Fatalf("%s %s: %v in %.500q", method, path, err, b)
	}
	return v
}

// Find returns the first event of a kind that the last request made.
func (c *Client) Find(kind event.Kind) (event.Event, bool) {
	for _, e := range c.Events {
		if e.Kind == kind {
			return e, true
		}
	}
	return event.Event{}, false
}

// Ran reports whether the shell ran a command line holding s in the last request.
func (c *Client) Ran(s string) bool {
	for _, e := range c.Events {
		if e.Kind == event.Command && e.Data["status"] != nil && strings.Contains(e.Command, s) {
			return true
		}
	}
	return false
}

var asset = regexp.MustCompile(`(?:src|href)="([^"]+)"`)

// Page opens a product's page as a browser does and fetches every file that it names from the product itself. It returns
// the page and what became of the files: how many there are, and how many of them the product has. One that is there is
// a script or a sheet of its real size, and one that is not is refused like any other missing file.
func (c *Client) Page(path string, headers ...string) (body string, named, there int) {
	c.T.Helper()
	headers = append(headers, "Accept: text/html,application/xhtml+xml,*/*;q=0.8")
	res, body := c.Do("GET", path, "", headers...) //nolint:bodyclose // Do has closed it
	for range 3 {
		if to := res.Header.Get("Location"); to != "" {
			path = to
			res, body = c.Do("GET", path, "", headers...) //nolint:bodyclose // Do has closed it
		}
	}
	if res.StatusCode != http.StatusOK {
		c.T.Fatalf("%s: %s is %d", c.Name, path, res.StatusCode)
	}
	base, _ := url.Parse("http://gpu.example.test" + path)
	if strings.Contains(body, `<base href="/"`) {
		base, _ = url.Parse("http://gpu.example.test/")
	}
	for _, m := range asset.FindAllStringSubmatch(body, -1) {
		u, err := base.Parse(m[1])
		if err != nil || u.Host != base.Host || m[1] == "/" {
			continue
		}
		named++
		r, text := c.Do("GET", u.RequestURI(), "", "Accept: */*") //nolint:bodyclose // Do has closed it
		if r.StatusCode != http.StatusOK {
			continue
		}
		if text == body { // an application of one page gives that for whatever it has not
			continue
		}
		there++
		if t := r.Header.Get("Content-Type"); strings.HasPrefix(t, "text/html") || t == "" {
			c.T.Errorf("%s: %s names %s, which is %s", c.Name, path, u.Path, t)
		}
		if (strings.HasSuffix(u.Path, ".js") || strings.HasSuffix(u.Path, ".css")) && len(text) > 0 && len(text) < 1000 && !strings.Contains(text, "BASE_PATH") && !strings.Contains(text, "TURBOPACK") {
			c.T.Errorf("%s: %s names %s, which is %d bytes of %.60q", c.Name, path, u.Path, len(text), text)
		}
	}
	return body, named, there
}
