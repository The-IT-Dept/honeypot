package proxy

import (
	"crypto/tls"
	"encoding/binary"
	"io"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/quarantine"
	"github.com/the-it-dept/honeypot/internal/services/net/wire/wiretest"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit"
)

func target(want, via string) func(event.Event) bool {
	return func(e event.Event) bool { return e.Data["target"] == want && e.Data["via"] == via }
}

func TestSOCKS(t *testing.T) {
	s := wiretest.Make(t, NewSOCKS, "targets", "refuse")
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

// shut are dependencies whose web proxy asks for a login.
func shut(t *testing.T) svc.Deps {
	t.Helper()
	d, _, stop := testkit.Deps()
	t.Cleanup(stop)
	for i := 0; Open(d); i++ {
		d.Machine = identity.New(identity.Seed(strconv.Itoa(i)), "b300", d.Machine.PublicIP, testkit.Now.Add(-48*time.Hour))
	}
	return d
}

func TestHTTP(t *testing.T) {
	d := shut(t)
	d.Options["targets"] = "refuse"
	s := wiretest.With(t, NewHTTP, d)
	c := wiretest.Dial(t, s, "http-proxy")
	c.Send("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
	if got := c.Until("</html>\n"); !strings.HasPrefix(got, "HTTP/1.1 407 Proxy Authentication Required\r\nServer: squid/6.14\r\n") {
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

// tunnel opens a SOCKS connection to a target.
func tunnel(t *testing.T, s any, host string, port uint16) *wiretest.Client {
	t.Helper()
	c := wiretest.Dial(t, s, "socks5")
	c.Ask("\x05\x01\x00", "\x05\x00")
	c.Ask(string(binary.BigEndian.AppendUint16([]byte("\x05\x01\x00\x03"+string(rune(len(host)))+host), port)), "\x05\x00\x00\x01")
	c.Read(6)
	return c
}

// TestFar goes on through the proxies, which get nowhere: something here answers for the other side.
func TestFar(t *testing.T) {
	d, _, stop := testkit.Deps()
	t.Cleanup(stop)
	d.Quarantine = &quarantine.Store{Dir: t.TempDir()}
	s := wiretest.With(t, NewSOCKS, d)
	c := tunnel(t, s, "mx.example.com", 25)
	c.Ask("EHLO me\r\n", "220 mx.example.com ESMTP Postfix (Ubuntu)\r\n250-mx.example.com\r\n")
	c.Until("CHUNKING\r\n")
	c.Ask("MAIL FROM:<a@example.com>\r\nRCPT TO:<root@localhost>\r\nDATA\r\n", "250 2.1.0 Ok\r\n250 2.1.5 Ok\r\n354 ")
	c.Until("\n")
	c.Ask("Subject: spam\r\n\r\nbuy\r\n.\r\n", "250 2.0.0 Ok: queued as ")
	wiretest.Find(t, c.End(), "mail.message", func(e event.Event) bool { return e.Data["subject"] == "spam" && e.SHA256 != "" })
	c = tunnel(t, s, "example.com", 80)
	c.Send("GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
	if got := c.All(); !strings.HasPrefix(got, "HTTP/1.1 200 OK\r\n") || !strings.Contains(got, "<h1>Example Domain</h1>") {
		t.Errorf("%q", got)
	}
	wiretest.Find(t, c.End(), event.HTTPRequest, func(e event.Event) bool { return e.Host == "example.com" })
	c = tunnel(t, s, "secret.example.com", 443)
	tc := tls.Client(c.Conn, &tls.Config{ServerName: "secret.example.com", InsecureSkipVerify: true}) //nolint:gosec // a test
	_, _ = io.WriteString(tc, "GET /?format=json HTTP/1.1\r\nHost: api.ipify.org\r\nConnection: close\r\n\r\n")
	if b, _ := io.ReadAll(tc); !strings.HasSuffix(string(b), `{"ip":"203.0.113.10"}`) {
		t.Errorf("%q", b)
	}
	wiretest.Find(t, c.End(), "tls.hello", func(e event.Event) bool { return e.Host == "secret.example.com" })
	c = tunnel(t, s, "example.com", 4444)
	c.Send("open sesame")
	wiretest.Find(t, c.End(), event.Payload, func(e event.Event) bool { return e.Data["raw"] == "open sesame" })
	// Nothing listens on the machine itself in a test, and nobody plays its neighbours.
	c = wiretest.Dial(t, s, "socks5")
	c.Ask("\x05\x01\x00\x05\x01\x00\x01\x7f\x00\x00\x01\x18\xeb", "\x05\x00\x05\x05\x00\x01")
	c.End()
	c = wiretest.Dial(t, s, "socks5")
	c.Ask("\x04\x01\x00\x50\x00\x00\x00\x01me\x00example.net\x00", "\x00\x5a\x00\x00\x00\x00\x00\x00")
	c.Ask("HEAD / HTTP/1.0\r\n\r\n", "HTTP/1.1 200 OK\r\n")
	c.End()

	d = shut(t)
	d.Quarantine = &quarantine.Store{Dir: t.TempDir()}
	s = wiretest.With(t, NewHTTP, d)
	c = wiretest.Dial(t, s, "http-proxy")
	c.Send("GET http://api.ipify.org/ HTTP/1.1\r\nHost: api.ipify.org\r\nProxy-Authorization: Basic dTpw\r\n\r\n")
	if got := c.Until("203.0.113.10"); !strings.HasPrefix(got, "HTTP/1.1 200 OK\r\n") || !strings.Contains(got, "(squid/6.14)\r\n") {
		t.Errorf("%q", got)
	}
	c.Send("CONNECT smtp.example.com:587 HTTP/1.1\r\nHost: smtp.example.com:587\r\nProxy-Authorization: Basic dTpw\r\n\r\n")
	c.Ask("", "HTTP/1.1 200 Connection established\r\n\r\n220 smtp.example.com ESMTP")
	c.End()
	c = wiretest.Dial(t, s, "http-proxy")
	c.Send("GET http://example.net/ HTTP/1.1\r\nHost: example.net\r\nProxy-Authorization: Basic dTpx\r\nConnection: close\r\n\r\n")
	if got := c.All(); !strings.HasPrefix(got, "HTTP/1.1 407 ") {
		t.Errorf("a second password: %q", got)
	}
	c.End()
}

// TestCheckers asks for what those who look for open proxies ask first.
func TestCheckers(t *testing.T) {
	d, _, stop := testkit.Deps()
	t.Cleanup(stop)
	s := wiretest.With(t, NewHTTP, d)
	for url, want := range map[string]string{
		"http://azenv.example.com/azenv.php":  "REMOTE_ADDR = 203.0.113.10\n",
		"http://judge.example.com/":           "HTTP_VIA = 1.1 ",
		"http://httpbin.org/get?a=b":          "\"origin\": \"203.0.113.10\"",
		"http://httpbin.org/get?z=1&k=2&k=3":  "\"args\": {\n    \"k\": [\n      \"2\", \n      \"3\"\n    ], \n    \"z\": \"1\"\n  }",
		"http://httpbin.org/ip":               "\"origin\": \"203.0.113.10\"",
		"http://ipinfo.io/json":               "HTTP/1.1 429 ",
		"http://cloudflare.com/cdn-cgi/trace": "\nip=203.0.113.10\n",
		"http://example.com/generate_204":     "204 No Content",
		"http://azenv.example.com/?<script>x": "REQUEST_URI = /?",
	} {
		c := wiretest.Dial(t, s, "http-proxy")
		c.Send("GET " + url + " HTTP/1.1\r\nHost: other.example.com\r\nConnection: close\r\n\r\n")
		if got := c.All(); !strings.Contains(got, want) || strings.Contains(got, "<script>") {
			t.Errorf("%s: %q", url, got)
		}
		c.End()
	}
}

func FuzzSOCKS(f *testing.F) {
	f.Add([]byte("\x05\x02\x00\x02\x01\x01a\x01b\x05\x01\x00\x03\x01x\x00\x50"))
	f.Add([]byte("\x04\x01\x00\x50\x00\x00\x00\x01me\x00h\x00"))
	d, _, stop := testkit.Deps()
	f.Cleanup(stop)
	s, _ := NewSOCKS(d)
	f.Fuzz(func(t *testing.T, b []byte) { wiretest.Script(t, s, b) })
}
