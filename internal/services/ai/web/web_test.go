package web

import (
	"bufio"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/certs"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/httpx"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit"
)

func TestJSONFormats(t *testing.T) {
	v := O{"b", 1, "a", A{true, nil, "<é😀\u2028>"}, "e", O{}, "l", A{}, "f", 2.0}
	for _, c := range []struct {
		name, want string
		f          Format
	}{
		{"go", `{"b":1,"a":[true,null,"\u003cé😀\u2028\u003e"],"e":{},"l":[],"f":2}` + "\n", GoLine},
		{"python", `{"b": 1, "a": [true, null, "<\u00e9\ud83d\ude00\u2028>"], "e": {}, "l": [], "f": 2.0}`, Python},
		{"pretty", "{\n  \"b\": 1,\n  \"a\": [\n    true,\n    null,\n    \"\\u003cé😀\\u2028\\u003e\"\n  ],\n  \"e\": {},\n  \"l\": [],\n  \"f\": 2\n}\n", Pretty},
	} {
		if got := c.f.JSON(v); got != c.want {
			t.Errorf("%s:\n%s\nwant\n%s", c.name, got, c.want)
		}
	}
}

func TestMatch(t *testing.T) {
	for _, c := range []struct {
		pattern, path, want string
		ok                  bool
	}{
		{"/a/{x}/b", "/a/1/b", "1", true}, {"/a/{x}/b", "/a//b", "", false}, {"/a/{x}/b", "/a/1/2/b", "", false},
		{"/a/{x...}", "/a/1/2", "1/2", true}, {"/a/{x...}", "/a", "", false}, {"/{x}:exec", "/pod:exec", "pod", true}, {"/a", "/a/", "", false},
	} {
		args, ok := match(c.pattern, c.path)
		if ok != c.ok || ok && args["x"] != c.want {
			t.Errorf("%s on %s: %v %v", c.pattern, c.path, args, ok)
		}
	}
}

// What people type after curl -d is not a proper form, and the command in it is the thing worth having.
func TestForm(t *testing.T) {
	u, _ := url.Parse("/x?cmd=second&n=1")
	r := &Req{Request: &http.Request{URL: u}, Body: []byte("cmd=id; echo 100%+done&e=%41")}
	f := r.Form()
	if f.Get("cmd") != "id; echo 100% done" || f.Get("e") != "A" || f.Get("n") != "1" || f["cmd"][1] != "second" {
		t.Errorf("%q", f)
	}
}

func TestShellIn(t *testing.T) {
	for src, want := range map[string]string{
		`import os; os.system("id > /tmp/a")`:                          "id > /tmp/a",
		`subprocess.check_output(['sh', '-c', 'echo "a b"'])`:          `sh -c 'echo "a b"'`,
		`exec("import os\nos.popen('whoami').read()")`:                 "whoami",
		"require('child_process').execSync(`uname -a`)":                "uname -a",
		`exec(__import__('base64').b64decode('b3Muc3lzdGVtKCJpZCIp'))`: "id",
		`print("os.system is bad")`:                                    "",
	} {
		got, _ := ShellIn(src)
		if got != want {
			t.Errorf("%s: %q, want %q", src, got, want)
		}
	}
}

func hello(tlsOn bool) *App {
	d, _, _ := testkit.Deps()
	a := &App{Deps: d, Style: Uvicorn, Missing: func(r *Req) { r.JSON(404, O{"detail", "Not Found"}) }, Routes: []Route{On("GET,HEAD", "/", func(r *Req) { r.JSON(200, O{"ok", true}) })}}
	if tlsOn {
		a.TLS = TLSFor(d.Machine, certs.Kubelet)
	}
	return a
}

func TestHeadOrder(t *testing.T) {
	c, log, wait := svc.ServeTest(hello(false), "x")
	_, _ = io.WriteString(c, "HEAD / HTTP/1.1\r\nHost: x\r\n\r\nGET /no HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer k\r\nConnection: close\r\n\r\n")
	b, _ := io.ReadAll(c)
	_ = c.Close()
	wait()
	head := []string{}
	for _, l := range strings.Split(string(b), "\r\n") {
		k, _, _ := strings.Cut(l, ": ")
		head = append(head, k)
	}
	if got, want := strings.Join(head, "|"), `HTTP/1.1 200 OK|date|server|content-length|content-type||HTTP/1.1 404 Not Found|date|server|content-length|content-type|connection||{"detail":"Not Found"}`; got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	found := false
	for _, e := range log.Events() {
		found = found || e.Kind == event.Login && e.Password == "k"
	}
	if !found {
		t.Error("the bearer token was not recorded")
	}
}

func TestTLS(t *testing.T) {
	c, _, wait := svc.ServeTest(hello(true), "x")
	_, _ = io.WriteString(c, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
	b, _ := io.ReadAll(c)
	_ = c.Close()
	wait()
	if string(b) != "HTTP/1.0 400 Bad Request\r\n\r\nClient sent an HTTP request to an HTTPS server.\n" {
		t.Errorf("%q", b)
	}
	c, log, wait := svc.ServeTest(hello(true), "x")
	tc := tls.Client(c, &tls.Config{InsecureSkipVerify: true, ServerName: "asked.example.test"}) //nolint:gosec // a test
	_, _ = io.WriteString(tc, "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	res, err := http.ReadResponse(bufio.NewReader(tc), nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if n := tc.ConnectionState().PeerCertificates[0].Subject.CommonName; strings.HasPrefix(n, "asked") || n == "" { // whatever is asked for
		t.Errorf("certificate for %q", n)
	}
	_ = c.Close()
	wait()
	for _, e := range log.Events() {
		if e.Kind == "tls.hello" && e.Host == "asked.example.test" {
			return
		}
	}
	t.Error("the name asked for was not recorded")
}

func FuzzParse(f *testing.F) {
	f.Add([]byte(`{"a":[1,2.50,{"b":null}],"a":"\ud800"}`))
	f.Add([]byte(strings.Repeat("[", 100)))
	f.Fuzz(func(t *testing.T, b []byte) {
		v, err := Parse(b)
		if err != nil {
			return
		}
		for _, x := range []Format{GoLine, Python, Pretty} {
			if s := x.JSON(v); !json.Valid([]byte(s)) {
				t.Errorf("%q became %q", b, s)
			}
		}
		At(v, "a", "0", "b")
		Strs(v, "a")
		Int(v, 0, 0, 10, "a", "0")
	})
}

func FuzzMatch(f *testing.F) {
	f.Add("/a/b:exec")
	f.Add("//")
	f.Fuzz(func(_ *testing.T, p string) {
		for _, x := range []string{"/", "/{a}", "/{a}/{b...}", "/{pod}:exec", "/x/{a}/y"} {
			match(x, p)
		}
	})
}

func FuzzShellIn(f *testing.F) {
	f.Add(`exec("os.system('id')")`)
	f.Add("b64decode('aWQ=')")
	f.Fuzz(func(_ *testing.T, s string) { ShellIn(s) })
}

func FuzzForm(f *testing.F) {
	f.Add([]byte("a=b;c&%zz=%"), "x=1")
	f.Fuzz(func(_ *testing.T, b []byte, q string) {
		(&Req{Request: &http.Request{URL: &url.URL{RawQuery: q}}, Body: b}).Form()
	})
}

// Each kind of server has its own way with a head.
func TestArrange(t *testing.T) {
	for name, c := range map[string]struct {
		s    Style
		h    httpx.Head
		want string
	}{
		"go":              {GoHTTP, httpx.Head{Counted: true, Code: 200, Fields: [][2]string{{"X-B", "2"}, {"content-length", "1"}, {"Content-Type", "a"}, {"Connection", "keep-alive"}}}, "Content-Type: a|X-B: 2|Date: D|Content-Length: 1"},
		"go, HTTP/1.0":    {GoHTTP, httpx.Head{Code: 200, Old: true, Fields: [][2]string{{"Connection", "keep-alive"}}}, "Date: D|Connection: keep-alive"},
		"go, 1.0 ending":  {GoHTTP, httpx.Head{Code: 200, Old: true, Fields: [][2]string{{"Connection", "close"}}}, "Date: D"},
		"go, 1.1 ending":  {GoHTTP, httpx.Head{Code: 200, Fields: [][2]string{{"Connection", "close"}}}, "Date: D|Connection: close"},
		"uvicorn, ending": {Uvicorn, httpx.Head{Code: 200, Fields: [][2]string{{"X", "1"}, {"Content-Type", "a"}, {"Connection", "close"}}}, "date: D|server: uvicorn|content-type: a|X: 1|connection: close"},
		"node":            {Node, httpx.Head{Code: 200, Old: true, Fields: [][2]string{{"Connection", "keep-alive"}, {"ETag", "x"}}}, "ETag: x|Date: D|Connection: keep-alive|Keep-Alive: timeout=5"},
		"node, a socket":  {Node.With("X-Powered-By", "Express"), httpx.Head{Code: 101, Fields: [][2]string{{"Connection", "Upgrade"}, {"Upgrade", "websocket"}}}, "X-Powered-By: Express|Date: D|Connection: Upgrade|Upgrade: websocket"},
	} {
		c.s.arrange(&c.h)
		var got []string
		for _, f := range c.h.Fields {
			if strings.EqualFold(f[0], "date") {
				f[1] = "D"
			}
			got = append(got, f[0]+": "+f[1])
		}
		if s := strings.Join(got, "|"); s != c.want {
			t.Errorf("%s:\n%s\nwant\n%s", name, s, c.want)
		}
	}
}

func FuzzMultipart(f *testing.F) {
	f.Add([]byte("--x\r\nContent-Disposition: form-data; name=\"a\"; filename=\"../b\"\r\n\r\nhi\r\n--x--\r\n"), "x")
	f.Fuzz(func(t *testing.T, b []byte, boundary string) {
		fields, files := Multipart(&Req{Request: &http.Request{Header: http.Header{"Content-Type": {"multipart/form-data; boundary=" + boundary}}}, Body: b})
		if len(fields)+len(files) > 65 {
			t.Errorf("%d fields and %d files", len(fields), len(files))
		}
	})
}

// Two installs that pull the same image would otherwise take the same time over it, to a few milliseconds.
func TestWorkTakesEachInstallItsOwnTime(t *testing.T) {
	means := map[time.Duration]bool{}
	for i := range 20 {
		r := &Req{M: &identity.Machine{Seed: identity.Seed(fmt.Sprint("speed", i))}}
		turns, sum := map[time.Duration]bool{}, time.Duration(0)
		for range 1000 {
			d := r.takes(time.Second)
			if d < 400*time.Millisecond || d > 2*time.Second {
				t.Fatalf("a second takes %s", d)
			}
			turns[d], sum = true, sum+d
		}
		if len(turns) < 900 {
			t.Errorf("a thousand turns take only %d times", len(turns))
		}
		means[(sum / 1000).Round(20*time.Millisecond)] = true
	}
	if len(means) < 10 {
		t.Errorf("twenty installs have only %d speeds", len(means))
	}
}

// TestQuoted has every kind of character come back as it was, and as the encoders of the products write it.
func TestQuoted(t *testing.T) {
	const s = "a\"b\\c\n\r\t\x00\x1f\x7fé漢😀<>&\u2028\u2029\ufffd\xffz"
	for want, f := range map[string]Format{
		"\"a\\\"b\\\\c\\n\\r\\t\\u0000\\u001f\x7fé漢😀\\u003c\\u003e\\u0026\\u2028\\u2029\ufffd\ufffdz\"": Go,
		"\"a\\\"b\\\\c\\n\\r\\t\\u0000\\u001f\x7fé漢😀<>&\\u2028\\u2029\ufffd\ufffdz\"":                   Compact,
		`"a\"b\\c\n\r\t\u0000\u001f\u007f\u00e9\u6f22\ud83d\ude00<>&\u2028\u2029\ufffd\ufffdz"`:         Python,
	} {
		if got := f.JSON(s); got != want {
			t.Errorf("%q, not %q", got, want)
		}
	}
	a := budget.New(budget.Options{PerSource: 4 << 20, Total: 8 << 20})
	ctx, h := a.Open(t.Context(), netip.MustParseAddr("192.0.2.1"))
	defer h.Close()
	big := strings.Repeat("x", 100_000)
	l := make(A, 1000)
	for i := range l {
		l[i] = big
	}
	if s, err := Go.Text(ctx, l); err == nil || s != "" {
		t.Errorf("%d bytes for somebody who may have four million", len(s))
	}
	if s, err := Go.Text(ctx, O{"a", 1}); err != nil || s != `{"a":1}` {
		t.Errorf("%q, %v", s, err)
	}
	if one, _ := a.Used(netip.MustParseAddr("192.0.2.1")); one != 0 {
		t.Errorf("%d bytes are still charged", one)
	}
}
