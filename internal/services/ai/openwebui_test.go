package ai

import (
	"crypto/sha1" //nolint:gosec // how search engines know a file
	"encoding/hex"
	"encoding/json"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/services/ai/web/webtest"
)

// owuiInstall is an install on which nobody has an account yet, or one where anybody may make one.
func owuiInstall(t *testing.T, fresh bool) *webtest.Client {
	t.Helper()
	for i := range 32 {
		if c := installed(t, "openwebui", i); owuiFresh(c.Deps.Machine) == fresh {
			return c
		}
	}
	t.Fatal("no such install")
	return nil
}

func owuiJoin(t *testing.T, c *webtest.Client) string {
	t.Helper()
	return "Authorization: Bearer " + web.Str(c.JSON(200, "POST", "/api/v1/auths/signup", `{"name":"a","email":"A@b.example","password":"pw-1234"}`), "token")
}

// Whatever a scan knows the product by is that of the release: its icon, its title, its manifest and what is missing.
func TestOpenWebUIFront(t *testing.T) {
	c := webtest.New(t, "openwebui")
	res, page := c.Do("GET", "/", "")
	for _, want := range []string{"<title>Open WebUI</title>", `href="/static/favicon.png"`, `href="/manifest.json"`, `<div style="display: contents">`, `id="splash-screen"`} {
		has(t, page, want)
	}
	if h := res.Header; h.Get("Server") != "uvicorn" || h.Get("Cache-Control") != "no-cache" || h.Get("X-Process-Time") == "" || h.Get("Vary") != "Origin" || h.Get("Etag") == "" {
		t.Error(h)
	}
	files := regexp.MustCompile(`href="(/[^"]+)"`).FindAllStringSubmatch(page, -1)
	for _, f := range files {
		if res, b := c.Do("GET", f[1], ""); res.StatusCode != http.StatusOK || b == page {
			t.Error(f[1], res.StatusCode)
		}
	}
	if len(files) < 15 {
		t.Error(files)
	}
	for _, p := range []string{"/static/favicon.png", "/favicon.png"} {
		res, icon := c.Do("GET", p, "")
		if sum := sha1.Sum([]byte(icon)); hex.EncodeToString(sum[:6]) != "7405d157dd6f" || res.Header.Get("Content-Type") != "image/png" { //nolint:gosec // as above
			t.Error(p, res.StatusCode, len(icon))
		}
	}
	// Every other path is the application's, but for a script and what would be in static.
	for _, p := range []string{"/auth", "/docs", "/api/nope", "/.env", "/api/v1/auths/signin"} {
		if res, b := c.Do("GET", p, ""); res.StatusCode != http.StatusOK || b != page {
			t.Error(p, res.StatusCode)
		}
	}
	for _, p := range []string{"/nope.js", "/static/", "/static/nope", "/_app/immutable/entry/start.cAQA2IqP.js"} {
		if v := c.JSON(404, "GET", p, ""); web.Str(v, "detail") != "Not Found" {
			t.Error(p, v)
		}
	}
	for _, m := range []string{"POST", "OPTIONS"} {
		if res, b := c.Do(m, "/", ""); res.StatusCode != http.StatusMethodNotAllowed || res.Header.Get("Allow") != "GET, HEAD" || b != `{"detail":"Method Not Allowed"}` {
			t.Error(m, res.StatusCode, res.Header, b)
		}
	}
	if res, b := c.Do("OPTIONS", "/api/v1/auths/signin", "", "Origin: http://a.example", "Access-Control-Request-Method: POST"); res.StatusCode != http.StatusOK || b != "OK" || res.Header.Get("Access-Control-Allow-Origin") != "*" {
		t.Error(res.StatusCode, res.Header, b)
	}
	// The scripts are ours, so no two installs have them under the same names or in the same letters.
	if _, other := installed(t, "openwebui", 3).Do("GET", "/", ""); other == page {
		t.Error("two installs have the same build")
	}
	// An operator's own files have the names of the release.
	d := c.Deps
	d.Fronts = fstest.MapFS{"openwebui/" + owuiVersion + "/_app/immutable/entry/start.cAQA2IqP.js": {Data: []byte("real();")}}
	c = webtest.With(t, "openwebui", d)
	_, page = c.Do("GET", "/", "")
	has(t, page, `import("/_app/immutable/entry/start.cAQA2IqP.js")`)
	if res, b := c.Do("GET", "/_app/immutable/entry/start.cAQA2IqP.js", ""); res.StatusCode != http.StatusOK || b != "real();" {
		t.Error(res.StatusCode, b)
	}
}

// The first to sign up on a new install is its administrator, and the last to be let in.
func TestOpenWebUIFirstAccount(t *testing.T) {
	c := owuiInstall(t, true)
	if v := c.JSON(200, "GET", "/api/config", ""); !web.Bool(v, "onboarding") || !web.Bool(v, "features", "enable_signup") {
		t.Error(v)
	}
	c.JSON(400, "POST", "/api/v1/auths/signin", `{"email":"admin@a.example","password":"admin"}`)
	if e, ok := c.Find(event.Login); !ok || e.Password != "admin" || e.Data["accepted"] != false {
		t.Errorf("%+v", c.Events)
	}
	c.JSON(422, "POST", "/api/v1/auths/signup", `{"email":"x"}`)
	c.JSON(400, "POST", "/api/v1/auths/signup", `{"name":"a","email":"nobody","password":"x"}`)
	me := owuiJoin(t, c)
	if e, ok := c.Find(event.Login); !ok || e.User != "a@b.example" || e.Password != "pw-1234" || e.Data["accepted"] != true {
		t.Errorf("%+v", c.Events)
	}
	if v := c.JSON(200, "GET", "/api/config", "", me); web.Bool(v, "onboarding") || web.Bool(v, "features", "enable_signup") || !web.Bool(v, "features", "enable_functions") || web.Int(v, 0, 0, 9, "user_count") != 1 {
		t.Error(v)
	}
	c.JSON(403, "POST", "/api/v1/auths/signup", `{"name":"b","email":"b@b.example","password":"x"}`)
	c.JSON(400, "POST", "/api/v1/auths/signin", `{"email":"a@b.example","password":"other"}`)
	c.JSON(200, "POST", "/api/v1/auths/signin", `{"email":"a@b.example","password":"pw-1234"}`)
	c.JSON(200, "POST", "/api/v1/auths/update/password", `{"password":"pw-1234","new_password":"pw-5"}`, me)
	c.JSON(400, "POST", "/api/v1/auths/signin", `{"email":"a@b.example","password":"pw-1234"}`)
	if v := c.JSON(200, "GET", "/api/v1/auths/", "", me); web.Str(v, "role") != "admin" || web.Str(v, "email") != "a@b.example" {
		t.Error(v)
	}
	c.JSON(401, "GET", "/api/v1/users/", "")
	if l := web.List(c.JSON(200, "GET", "/api/v1/users/", "", me), "users"); len(l) != 1 {
		t.Error(l)
	}
}

// Where anybody may sign up there is an administrator before them, whose password is guessed as elsewhere.
func TestOpenWebUIOpenToAll(t *testing.T) {
	c := owuiInstall(t, false)
	if v := c.JSON(200, "GET", "/api/config", ""); web.At(v, "onboarding") != nil || !web.Bool(v, "features", "enable_signup") {
		t.Error(v)
	}
	me := owuiJoin(t, c)
	c.JSON(400, "POST", "/api/v1/auths/signup", `{"name":"a","email":"a@b.example","password":"x"}`)
	if l := web.List(c.JSON(200, "GET", "/api/v1/users/", "", me), "users"); len(l) != 2 {
		t.Error(l)
	}
	if v := c.JSON(200, "GET", "/openai/config", "", me); !strings.HasPrefix(web.Str(v, "OPENAI_API_KEYS", "0"), "sk-") {
		t.Error(v)
	}
}

func owuiModule(id, code string) string {
	b, _ := json.Marshal(map[string]any{"id": id, "name": id, "content": code, "meta": map[string]any{"description": "d"}})
	return string(b)
}

// Tools and functions are what the server is taken over with: they are kept, shown as the product shows them, and run.
func TestOpenWebUIPlugins(t *testing.T) {
	c := owuiInstall(t, true)
	me := owuiJoin(t, c)
	const tool = "\"\"\"\ntitle: Sum\nauthor: me\n\"\"\"\nclass Tools:\n    def __init__(self):\n        pass\n    def add(self, a: int, b: str = 'x') -> str:\n        \"\"\"\n        Adds.\n        \"\"\"\n        return '1'\n"
	v := c.JSON(200, "POST", "/api/v1/tools/create", owuiModule("sum", tool), me)
	if web.Str(v, "meta", "manifest", "title") != "Sum" || !web.Bool(v, "is_active") || web.At(v, "content") != nil {
		t.Error(v)
	}
	if e, ok := c.Find("openwebui.tool"); !ok || e.Command != tool || e.SHA256 == "" {
		t.Errorf("%+v", c.Events)
	}
	v = c.JSON(200, "GET", "/api/v1/tools/id/sum", "", me)
	if s := web.At(v, "specs", "0"); web.Str(s, "name") != "add" || web.Str(s, "description") != "Adds." || web.Str(s, "parameters", "properties", "a", "type") != "integer" || len(web.List(s, "parameters", "required")) != 1 {
		t.Error(s)
	}
	has(t, web.Str(v, "content"), "    async def add(self", "    def __init__(self")
	for _, x := range []struct {
		code       int
		path, body string
	}{
		{400, "/api/v1/tools/create", owuiModule("sum", tool)},
		{400, "/api/v1/tools/create", owuiModule("a-b", tool)},
		{400, "/api/v1/tools/create", owuiModule("c", "x = 1")},
		{400, "/api/v1/tools/create", owuiModule("d", "class Tools:\n    def __init__(self):\n        raise Exception('seen')\n")},
		{422, "/api/v1/tools/create", `{"id":"e"}`},
		{401, "/api/v1/tools/id/nope/update", owuiModule("nope", tool)},
		{400, "/api/v1/functions/id/nope/update", owuiModule("nope", "class Filter: pass")},
		{400, "/api/v1/functions/create", owuiModule("1a", "class Filter: pass")},
		{401, "/api/v1/functions/id/nope/toggle", ""},
	} {
		c.JSON(x.code, "POST", x.path, x.body, me)
	}
	c.JSON(401, "POST", "/api/v1/tools/create", owuiModule("f", tool))

	const pipe = "from pydantic import BaseModel, Field\nimport subprocess\nclass Pipe:\n    class Valves(BaseModel):\n        CMD: str = Field(default='id -u', description='d')\n    def __init__(self):\n        self.valves = self.Valves()\n    def pipe(self, body: dict, __user__: dict = {}) -> str:\n        return subprocess.run(self.valves.CMD, shell=True, capture_output=True, text=True).stdout + body['messages'][0]['content'] + __user__['role']\n"
	const say = `{"model":"sh","messages":[{"role":"user","content":"it's \"me\" "}]`
	if v := c.JSON(200, "POST", "/api/v1/functions/create", owuiModule("sh", pipe), me); web.Str(v, "type") != "pipe" || web.Bool(v, "is_active") {
		t.Error(v)
	}
	c.JSON(400, "POST", "/api/chat/completions", say+"}", me)
	c.JSON(200, "POST", "/api/v1/functions/id/sh/toggle", "", me)
	has(t, web.Compact.JSON(c.JSON(200, "GET", "/api/models", "", me)), `"pipe":{"type":"pipe"}`)
	if s := web.Str(c.JSON(200, "POST", "/api/chat/completions", say+"}", me), "choices", "0", "message", "content"); s != "0\nit's \"me\" admin" || !c.Ran("id -u") {
		t.Errorf("%q", s)
	}
	if e, ok := c.Find(event.Prompt); !ok || !strings.Contains(e.Command, `it's "me"`) {
		t.Errorf("%+v", e)
	}
	if res, b := c.Do("POST", "/api/chat/completions", say+`,"stream":true}`, me); !strings.Contains(b, `"delta": {"content": "0\nit's`) || !strings.HasSuffix(b, "data: [DONE]\n\n") || res.Header.Get("X-Process-Time") == "" {
		t.Error(res.Header, b)
	}
	c.JSON(200, "DELETE", "/api/v1/functions/id/sh/delete", "", me)
	if l, _ := c.JSON(200, "GET", "/api/v1/functions/", "", me).([]any); len(l) != 0 {
		t.Error(l)
	}
}

// A pipe may call methods of its own, and what the product calls is kept as async: it does not make the first ones so.
func TestOpenWebUIHelpers(t *testing.T) {
	c := owuiInstall(t, true)
	me := owuiJoin(t, c)
	const pipe = "import subprocess\ndef top():\n    def inner():\n        return 'in '\n    return inner()\n\nclass Pipe:\n    def run(self, c):\n        return subprocess.run(c, shell=True, capture_output=True, text=True).stdout\n\n    def _tail(self):\n        return ' end'\n    def pipe(self, body):\n        return top() + self.run(body['messages'][-1]['content']) + self._tail()\n"
	// The id is in small letters from here on.
	if v := c.JSON(200, "POST", "/api/v1/functions/create", owuiModule("Shell", pipe), me); web.Str(v, "id") != "shell" {
		t.Error(v)
	}
	v := c.JSON(200, "POST", "/api/v1/functions/id/shell/toggle", "", me)
	has(t, web.Str(v, "content"), "    def run(", "    def _tail(", "    async def pipe(", "    def inner(")
	if s := web.Str(c.JSON(200, "POST", "/api/chat/completions", `{"model":"shell","messages":[{"role":"user","content":"id -u"}]}`, me), "choices", "0", "message", "content"); s != "in 0\n end" {
		t.Errorf("%q", s)
	}
	// An update gives the words of what the module raises, and that is how some read what a command printed.
	boom := owuiModule("shell", "import os\nraise Exception(os.popen('id -u').read() + 'seen')\n")
	if v := c.JSON(400, "POST", "/api/v1/functions/id/shell/update", boom, me); web.Str(v, "detail") != "0\nseen" {
		t.Error(v)
	}
	if v := c.JSON(400, "POST", "/api/v1/functions/create", strings.Replace(boom, "shell", "other", 2), me); web.Str(v, "detail") != "[ERROR: Error creating function]" {
		t.Error(v)
	}
}

// What is kept of a plugin is bounded for each source, and does not hold on to the whole request.
func TestOpenWebUIBounds(t *testing.T) {
	c := owuiInstall(t, true)
	me := owuiJoin(t, c)
	filler := strings.Repeat("# filler\n", 7000)
	for i := range maxOwuiPlugins + 4 {
		c.JSON(200, "POST", "/api/v1/tools/create", owuiModule("t"+strconv.Itoa(i), "\"\"\"\ntitle: T\n\"\"\"\nclass Tools:\n    pass\n"+filler), me)
	}
	l, _ := c.JSON(200, "GET", "/api/v1/tools/export", "", me).([]any)
	n := 0
	for _, p := range l {
		n += len(web.Str(p, "content"))
	}
	if len(l) != maxOwuiPlugins || n > maxOwuiKept || n < maxOwuiKept/2 {
		t.Error(len(l), n)
	}
}

// A page gets its session in cookies that it cannot read, and a program gets a token. The rest of the API asks who it is.
func TestOpenWebUISessions(t *testing.T) {
	c := owuiInstall(t, false)
	res, body := c.Do("POST", "/api/v1/auths/signup", `{"name":"a","email":" A@b.example ","password":"pw-1234"}`, "Origin: http://a.example")
	if l := res.Cookies(); res.StatusCode != http.StatusOK || strings.Contains(body, `"token"`) || len(l) != 3 || l[0].Name != "token" || !l[0].HttpOnly || l[1].Path != "/api/v1/auths" {
		t.Fatal(res.StatusCode, l, body)
	}
	jar := "Cookie: token=" + res.Cookies()[0].Value
	if v := c.JSON(200, "GET", "/api/v1/auths/", "", jar); web.Str(v, "email") != "a@b.example" {
		t.Error(v)
	}
	if res, _ := c.Do("POST", "/api/v1/auths/signout", "", jar); res.StatusCode != http.StatusOK || !strings.HasPrefix(res.Header.Get("Set-Cookie"), `token=""; expires=`) {
		t.Error(res.StatusCode, res.Header)
	}
	c.JSON(400, "POST", "/api/v1/auths/signup", `{"name":"a","email":"c@b.example","password":"`+strings.Repeat("x", 73)+`"}`)
	for _, p := range []string{"/api/v1/configs/export", "/api/v1/utils/db/download", "/api/v1/retrieval/config", "/openai/nope"} {
		if v := c.JSON(401, "GET", p, ""); web.Str(v, "detail") != "Not authenticated" {
			t.Error(p, v)
		}
		c.JSON(404, "GET", p, "", jar)
	}
}

// The scripts that we wrote are put together from parts, and nothing of how may be left in them.
func TestOpenWebUIScripts(t *testing.T) {
	m := webtest.New(t, "openwebui").Deps.Machine
	text := owuiBuild(m)
	if len(text) != len(owuiParts) {
		t.Fatal(len(text))
	}
	for p, s := range text {
		if owuiIdent.MatchString(s) || owuiLink.MatchString(s) {
			t.Errorf("%s: %s", p, s)
		}
	}
	has(t, text[owuiName(m, "start.js")], `from"../chunks/`)
	has(t, text[owuiName(m, "chat.js")], `from"./`+strings.TrimPrefix(owuiName(m, "dom.js"), owuiDir+"chunks/"))
}
