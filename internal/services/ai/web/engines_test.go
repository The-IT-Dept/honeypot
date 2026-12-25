package web

import (
	"io"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit"
)

var (
	many    = regexp.MustCompile(`\{a\*(\d+)\}`)
	escaped = regexp.MustCompile(`\\(r|n|x..)`)
	dated   = regexp.MustCompile(`([Dd]ate): [^\r]*`)
)

// decode undoes the escapes of testdata/engines-cases.txt.
func decode(s string) string {
	s = many.ReplaceAllStringFunc(s, func(m string) string {
		n, _ := strconv.Atoi(m[3 : len(m)-1])
		return strings.Repeat("a", n)
	})
	return escaped.ReplaceAllStringFunc(s, func(m string) string {
		if len(m) == 2 {
			return map[byte]string{'r': "\r", 'n': "\n"}[m[1]]
		}
		b, _ := strconv.ParseUint(m[2:], 16, 8)
		return string([]byte{byte(b)})
	})
}

func lines(t *testing.T, name string) (out [][]string) {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	for l := range strings.Lines(string(b)) {
		out = append(out, strings.Split(strings.TrimSuffix(l, "\n"), "\t"))
	}
	return out
}

// Where we are content to differ: the answer is right and what follows is not, or it is of the application.
var differ = map[string]string{
	"h11 preface": "a second answer to what follows", "h11 chunk-bad": "its answer comes in chunks",
	"tornado v12": "hangs up without saying so", "tornado connect": "", "tornado expect-bad": "",
	"node no-host10": "sends no length", "node v20": "sends no length", "node expect-bad": "417", "node te-bad": "answers before it finds out", "node chunk-bad": "answers before it finds out",
	"go expect-bad": "has another order",
}

// TestAnswersAsTheEnginesDo compares with what testdata/record-engines.sh recorded of the servers themselves.
func TestAnswersAsTheEnginesDo(t *testing.T) {
	d, _, stop := testkit.Deps()
	defer stop()
	cases := map[string]string{}
	for _, l := range lines(t, "engines-cases.txt") {
		cases[l[0]] = decode(l[1])
	}
	fast := func(s Style) Style { s.JSON.End = ""; return s }
	ok := func(kind, body string) []Route {
		return []Route{On("GET", "/", func(r *Req) { r.W.Send(200, kind, body) })}
	}
	text := func(kind string, code int, body string, kv ...string) Handler {
		return func(r *Req) {
			for i := 0; i < len(kv); i += 2 {
				r.W.Set(kv[i], kv[i+1])
			}
			r.W.Send(code, kind, body)
		}
	}
	const plain, js = "text/plain; charset=utf-8", "application/json"
	fastapi := func(s Style) *App {
		return &App{Style: s, Routes: ok(js, `"ok"`), Missing: text(js, 404, `{"detail":"Not Found"}`), WrongMethod: text(js, 405, `{"detail":"Method Not Allowed"}`, "allow", "GET")}
	}
	tornado := func(code int) Handler {
		s := strconv.Itoa(code) + ": " + http.StatusText(code)
		return text("text/html; charset=UTF-8", code, "<html><title>"+s+"</title><body>"+s+"</body></html>")
	}
	apps := map[string]*App{
		"go": {Style: GoHTTP, Routes: []Route{On("GET", "/", func(r *Req) { r.Bare(200, "ok") })}, Missing: text(plain, 404, "404 page not found\n", "X-Content-Type-Options", "nosniff"),
			WrongMethod: text(plain, 405, "Method Not Allowed\n", "X-Content-Type-Options", "nosniff", "Allow", "GET, HEAD")},
		"aio":       {Style: Aiohttp, Routes: ok(plain, "ok"), Missing: text(plain, 404, "404: Not Found"), WrongMethod: text(plain, 405, "405: Method Not Allowed", "Allow", "GET,HEAD")},
		"httptools": fastapi(fast(Uvicorn)), "h11": fastapi(fast(UvicornH11)),
		"tornado": {Style: Tornado, Routes: []Route{On("GET", "/", text("text/html; charset=UTF-8", 200, "ok", "Etag", `"7a85f4764bbd6daf1c3545efbbf0f279a6dc0beb"`))}, Missing: tornado(404), WrongMethod: tornado(405)},
		"node":    {Style: Node, Missing: text("", 200, "ok")},
	}
	for _, l := range lines(t, "engines-golden.txt") {
		t.Run(l[0]+" "+l[1], func(t *testing.T) {
			if _, ok := differ[l[0]+" "+l[1]]; ok {
				t.Skip()
			}
			t.Parallel()
			a := *apps[l[0]]
			a.Deps = d
			c, _, wait := svc.ServeTest(&a, "http")
			_, _ = io.WriteString(c, cases[l[1]])
			state := "closed"
			_ = c.SetReadDeadline(time.Now().Add(700 * time.Millisecond))
			b, err := io.ReadAll(c)
			if err != nil {
				state = "open"
			}
			_ = c.Close()
			wait()
			got := strings.NewReplacer("\\", `\\`, "\r", `\r`, "\n", `\n`).Replace(dated.ReplaceAllString(string(b), "$1: now"))
			want := []string{strings.Replace(l[2], "reset", "closed", 1), l[3]}
			if l[0] == "node" { // where Express has a type and its own order
				got, want[1] = sorted(got), sorted(want[1])
			}
			if state != want[0] || got != want[1] {
				t.Errorf("%s\n got %.600s\nwant %s %.600s", state, got, want[0], want[1])
			}
		})
	}
}

func sorted(s string) string {
	head, body, _ := strings.Cut(s, `\r\n\r\n`)
	l := strings.Split(head, `\r\n`)
	out := l[0]
	for _, k := range []string{"Date: now", "Connection: keep-alive", "Connection: close", "Content-Length: 2"} {
		for _, x := range l {
			if x == k {
				out += k
			}
		}
	}
	return out + body
}
