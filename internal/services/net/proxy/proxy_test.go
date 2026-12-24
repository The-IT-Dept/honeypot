package proxy

import (
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/net/wire/wiretest"
	"github.com/the-it-dept/honeypot/internal/testkit"
)

func target(want, via string) func(event.Event) bool {
	return func(e event.Event) bool { return e.Data["target"] == want && e.Data["via"] == via }
}

func TestSOCKS(t *testing.T) {
	s := wiretest.Make(t, NewSOCKS)
	c := wiretest.Dial(t, s, "socks5")
	c.Ask("\x05\x02\x00\x02", "\x05\x02")
	c.Ask("\x01\x05admin\x04pass", "\x01\x00")
	c.Ask("\x05\x01\x00\x03\x0bexample.com\x01\xbb", "\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
	if got := c.All(); got != "" {
		t.Errorf("then %q", got)
	}
	ev := c.End()
	wiretest.Login(t, ev, "admin", "pass")
	wiretest.Find(t, ev, event.Forward, target("example.com:443", "SOCKS5 connect"))
	c = wiretest.Dial(t, s, "socks5")
	c.Ask("\x05\x01\x00", "\x05\x00")
	c.Ask("\x05\x01\x00\x04\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x19", "\x05\x05")
	wiretest.Find(t, c.End(), event.Forward, target("[2001:db8::1]:25", "SOCKS5 connect"))
	c = wiretest.Dial(t, s, "socks5")
	c.Ask("\x04\x01\x00\x50\x00\x00\x00\x01me\x00example.net\x00", "\x00\x5b\x00\x00\x00\x00\x00\x00")
	wiretest.Find(t, c.End(), event.Forward, target("example.net:80", "SOCKS4 connect"))
	wiretest.Junk(t, s, "\x05\x00", "\x05\xff\x02", "\x05\x01\x02\x01\xffa", "\x05\x01\x00\x05\x01\x00\x09", "\x04\x01\x00\x50\x01\x01\x01\x01"+strings.Repeat("a", 9000))
}

func TestHTTP(t *testing.T) {
	s := wiretest.Make(t, NewHTTP)
	c := wiretest.Dial(t, s, "http-proxy")
	c.Send("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
	if got := c.Until("</html>\n"); !strings.HasPrefix(got, "HTTP/1.1 407 Proxy Authentication Required\r\nServer: squid/6.13\r\n") {
		t.Errorf("%q", got)
	}
	c.Send("GET http://example.net/<script> HTTP/1.1\r\nHost: example.net\r\nProxy-Authorization: Basic dTpw\r\nConnection: close\r\n\r\n")
	if got := c.All(); !strings.HasPrefix(got, "HTTP/1.1 503 ") || !strings.Contains(got, "X-Squid-Error: ERR_CONNECT_FAIL 110\r\n") || strings.Contains(got, "<script>") {
		t.Errorf("%q", got)
	}
	ev := c.End()
	wiretest.Find(t, ev, event.Forward, target("example.com:443", "HTTP CONNECT"))
	wiretest.Find(t, ev, event.Forward, target("example.net:80", "HTTP GET"))
	wiretest.Login(t, ev, "u", "p")
	wiretest.Junk(t, s, "CONNECT  HTTP/1.1\r\n\r\n", "CONNECT :::::: HTTP/1.1\r\nHost: x\r\n\r\n", "GET http:// HTTP/1.1\r\n\r\n")
}

func FuzzSOCKS(f *testing.F) {
	f.Add([]byte("\x05\x02\x00\x02\x01\x01a\x01b\x05\x01\x00\x03\x01x\x00\x50"))
	f.Add([]byte("\x04\x01\x00\x50\x00\x00\x00\x01me\x00h\x00"))
	d, _, stop := testkit.Deps()
	f.Cleanup(stop)
	s, _ := NewSOCKS(d)
	f.Fuzz(func(t *testing.T, b []byte) { wiretest.Script(t, s, b) })
}
