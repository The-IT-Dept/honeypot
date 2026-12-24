package web

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/event"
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
	a := &App{Deps: d, Style: Uvicorn, Missing: func(r *Req) { r.JSON(404, O{"detail", "Not Found"}) }, Routes: []Route{On("GET", "/", func(r *Req) { r.JSON(200, O{"ok", true}) })}}
	if tlsOn {
		a.TLS = TLSFor(d.Machine, "x.example.test")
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
	if n := tc.ConnectionState().PeerCertificates[0].Subject.CommonName; n != "x.example.test" {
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

func FuzzHead(f *testing.F) {
	f.Add([]byte("HTTP/1.1 200 OK\r\nContent-Type: a\r\nConnection: keep-alive\r\n\r\n"))
	f.Add([]byte("HTTP/1.1 "))
	f.Fuzz(func(t *testing.T, b []byte) {
		for _, s := range []Style{GoHTTP, Uvicorn, Node} {
			if out := s.head(b, true); !bytes.HasSuffix(out, []byte("\r\n\r\n")) {
				t.Errorf("%q", out)
			}
		}
	})
}
