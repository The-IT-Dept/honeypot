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
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/services/ai/web/webtest"
	"github.com/the-it-dept/honeypot/internal/testkit/raced"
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
	if res, b := c.Do("POST", "/api/chat/completions", say+`,"stream":true}`, me); !strings.Contains(b, `"delta": {"content": "0\nit's`) || !strings.HasSuffix(b, "data: [DONE]") || res.Header.Get("X-Process-Time") == "" {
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

// owuiAsk makes a pipe of a class body, has it on, and returns what model answers: as one message, and as a stream.
func owuiAsk(t *testing.T, c *webtest.Client, me, id, model, code string) (whole, stream string) {
	t.Helper()
	c.JSON(200, "POST", "/api/v1/functions/create", owuiModule(id, code), me)
	c.JSON(200, "POST", "/api/v1/functions/id/"+id+"/toggle", "", me)
	const said = `","messages":[{"role":"user","content":"hello"}],"stream":`
	_, whole = c.Do("POST", "/api/chat/completions", `{"model":"`+model+said+`false}`, me)
	_, stream = c.Do("POST", "/api/chat/completions", `{"model":"`+model+said+`true}`, me)
	return whole, stream
}

// A pipe is called as the product calls it: with each argument by its name, and only those that it has.
func TestOpenWebUIArguments(t *testing.T) {
	c := owuiInstall(t, true)
	me := owuiJoin(t, c)
	for _, x := range []struct{ id, args, back, want string }{
		{"all", "*args, **kwargs", "repr((args, sorted(kwargs)))", `((), ['body'])`},
		{"asked", "__metadata__, body, __user__, __request__", "' '.join([__metadata__['user_id'] == __user__['id'] and 'same', body['messages'][0]['content'], __user__['role'] if __request__.headers.get('Host') else ''])", "same hello admin"},
		{"none", "body, user_message=None, model_id=None, messages=None", "repr((user_message, model_id, messages))", "(None, None, None)"},
	} {
		whole, stream := owuiAsk(t, c, me, x.id, x.id, "class Pipe:\n    def pipe(self, "+x.args+"):\n        return "+x.back+"\n")
		v, _ := web.Parse([]byte(whole))
		s := web.Str(v, "choices", "0", "message", "content")
		if s != x.want || !strings.Contains(stream, x.want) {
			t.Errorf("%s: %s\n%s", x.id, whole, stream)
		}
	}
	if whole, stream := owuiAsk(t, c, me, "more", "more", "class Pipe:\n    def pipe(self, body, tone):\n        return tone\n"); whole != `{"error":{"detail":"Pipe.pipe() missing 1 required positional argument: 'tone'"}}` ||
		stream != `data: {"error": {"detail": "Pipe.pipe() missing 1 required positional argument: 'tone'"}}`+"\n\n" {
		t.Error(whole, stream)
	}
}

// What a pipe returns is told as the product tells it, of whatever kind it is.
func TestOpenWebUIAnswers(t *testing.T) {
	c := owuiInstall(t, true)
	me := owuiJoin(t, c)
	for _, x := range []struct {
		id, body      string
		whole, stream []string
	}{
		{"parts", "        for i in range(3):\n            yield f'p{i} '\n", []string{`"content":"p0 p1 p2 "`}, []string{`{"content": "p0 "}`, `{"content": "p2 "}`, `"finish_reason": "stop", "delta": {}`}},
		{"dict", "        return {'k': 1}\n", []string{`{"k":1}`}, []string{"data: {\"k\": 1}\n\n"}},
		{"nothing", "        return None\n", []string{`"choices":[{"index":0,"logprobs":null,"finish_reason":"stop"}]`}, []string{`"delta": {}`, "data: [DONE]"}},
		{"fails", "        raise ValueError('not so')\n", []string{`{"error":{"detail":"not so"}}`}, []string{`data: {"error": {"detail": "not so"}}`}},
		{"breaks", "        yield 'a'\n        raise ValueError('not so')\n", []string{`{"detail":"not so"}`}, []string{`{"content": "a"}`, "Chat completion stream failed"}},
		{"response", "        from fastapi.responses import StreamingResponse\n        return StreamingResponse(iter(['data: x\\n\\n', b'y']), media_type='text/event-stream')\n", []string{"data: x\n\ny"}, []string{"data: x\n\ny"}},
		{"lacks", "        import nowhere_to_be_found\n", []string{`{"error":{"detail":"No module named 'nowhere_to_be_found'"}}`}, []string{"No module named"}},
	} {
		whole, stream := owuiAsk(t, c, me, x.id, x.id, "class Pipe:\n    async def pipe(self, body):\n"+x.body)
		has(t, whole, x.whole...)
		has(t, stream, x.stream...)
	}
}

// A pipe that is several models is each of them and not itself, keeps what it writes down, and has the valves that were set.
func TestOpenWebUIManifold(t *testing.T) {
	c := owuiInstall(t, true)
	me := owuiJoin(t, c)
	code := `from pydantic import BaseModel
class Pipe:
    class Valves(BaseModel):
        word: str = "first"
        size: int = 3
    def __init__(self):
        self.valves = self.Valves()
        self.name = "Set/"
        self.n = 0
    def pipes(self):
        return [{"id": "a", "name": "A"}, {"id": self.valves.word, "name": "W"}]
    def pipe(self, body):
        self.n += 1
        return f"{body['model']} {self.n} {self.valves.word} {self.valves.size}"
`
	if whole, stream := owuiAsk(t, c, me, "set", "set.first", code); !strings.Contains(whole, `"content":"set.first 1 first 3"`) || !strings.Contains(stream, `"content": "set.first 2 first 3"`) {
		t.Error(whole, stream)
	}
	models := func() string { return web.Compact.JSON(c.JSON(200, "GET", "/api/models", "", me)) }
	if l := models(); !strings.Contains(l, `"id":"set.a","name":"Set/A"`) || !strings.Contains(l, `"id":"set.first"`) || strings.Contains(l, `"id":"set",`) {
		t.Error(l)
	}
	const say = `","messages":[{"role":"user","content":"hello"}]}`
	if v := c.JSON(400, "POST", "/api/chat/completions", `{"model":"set`+say, me); web.Str(v, "detail") != "Model not found" {
		t.Error(v)
	}
	if v := c.JSON(200, "GET", "/api/v1/functions/id/set/valves/spec", "", me); web.Str(v, "properties", "size", "type") != "integer" || web.Str(v, "properties", "word", "default") != "first" {
		t.Error(v)
	}
	c.JSON(400, "POST", "/api/v1/functions/id/set/valves/update", `{"size":"many"}`, me)
	c.JSON(200, "POST", "/api/v1/functions/id/set/valves/update", `{"word":"second"}`, me)
	if v := c.JSON(200, "GET", "/api/v1/functions/id/set/valves", "", me); web.Compact.JSON(v) != `{"word":"second"}` {
		t.Error(v)
	}
	if l := models(); !strings.Contains(l, `"id":"set.second"`) {
		t.Error(l)
	}
	if v := c.JSON(200, "POST", "/api/chat/completions", `{"model":"set.a`+say, me); web.Str(v, "choices", "0", "message", "content") != "set.a 3 second 3" {
		t.Error(v)
	}
	// It stays on over an update, and what it had in memory is gone.
	c.JSON(200, "POST", "/api/v1/functions/id/set/update", owuiModule("set", strings.Replace(code, `return f"`, `return f"new `, 1)), me)
	if v := c.JSON(200, "POST", "/api/chat/completions", `{"model":"set.a`+say, me); web.Str(v, "choices", "0", "message", "content") != "new set.a 1 second 3" {
		t.Error(v)
	}
}

// Pipes are asked which models they are for a while only. One that nobody got round to, or that never got to its answer, is
// what it was before.
func TestOpenWebUIAsking(t *testing.T) {
	was := owuiAsking
	owuiAsking = 200 * time.Millisecond
	defer func() { owuiAsking = was }()
	c := owuiInstall(t, true)
	me := owuiJoin(t, c)
	for i := range 6 {
		id := "slow" + strconv.Itoa(i)
		c.JSON(200, "POST", "/api/v1/functions/create", owuiModule(id, `import time
class Pipe:
    n = 0
    def pipes(self):
        self.n += 1
        if self.n > 1:
            time.sleep(0.3)
            raise SystemExit
        return [{"id": "a", "name": "A"}]
    def pipe(self, body):
        return "here"
`), me)
		c.JSON(200, "POST", "/api/v1/functions/id/"+id+"/toggle", "", me)
	}
	began := time.Now()
	l := web.Compact.JSON(c.JSON(200, "GET", "/api/models", "", me))
	if d := time.Since(began); d > raced.Limit(1200*time.Millisecond) {
		t.Error(d)
	}
	for i := range 6 {
		if !strings.Contains(l, `"id":"slow`+strconv.Itoa(i)+`.a"`) {
			t.Error(l)
		}
	}
	if _, b := c.Do("POST", "/api/chat/completions", `{"model":"slow0.a","messages":[{"role":"user","content":"x"}]}`, me); !strings.Contains(b, `"content":"here"`) {
		t.Error(b)
	}
}

// Many talk to a pipe while it is changed, and each gets an answer of it.
func TestOpenWebUIAtOnce(t *testing.T) {
	c := owuiInstall(t, true)
	me := owuiJoin(t, c)
	code := "class Pipe:\n    def pipes(self):\n        return [{'id': 'a', 'name': 'A'}]\n    def pipe(self, body):\n        return 'here'\n"
	c.JSON(200, "POST", "/api/v1/functions/create", owuiModule("run", code), me)
	c.JSON(200, "POST", "/api/v1/functions/id/run/toggle", "", me)
	c.AtOnce(5, func(c *webtest.Client, i int) {
		for j := range 3 {
			switch i {
			case 0:
				c.Do("POST", "/api/v1/functions/id/run/update", owuiModule("run", code+"# "+strconv.Itoa(j)+"\n"), me)
			case 1:
				c.Do("GET", "/api/models", "", me)
			default:
				// One that finds no memory to run in says nothing, but the model is there.
				if _, b := c.Do("POST", "/api/chat/completions", `{"model":"run.a","messages":[{"role":"user","content":"x"}]}`, me); !strings.Contains(b, `"content":"here"`) && !strings.Contains(b, `{"error":{"detail":""}}`) {
					t.Error(b)
				}
			}
		}
	})
}

// What a pipe gives a command to finish in is kept to, and none is run because somebody saves the code.
func TestOpenWebUITimeout(t *testing.T) {
	c := owuiInstall(t, true)
	me := owuiJoin(t, c)
	c.JSON(200, "POST", "/api/v1/functions/create", owuiModule("late", `import subprocess
class Pipe:
    def pipe(self, body):
        try:
            return subprocess.run(["/bin/sh", "-c", "echo a; sleep 45"], capture_output=True, timeout=1).stdout
        except subprocess.TimeoutExpired as e:
            return f"{e} {e.stdout}"
`), me)
	if c.Ran("echo a; sleep 45") {
		t.Error("it ran when it was saved")
	}
	c.JSON(200, "POST", "/api/v1/functions/id/late/toggle", "", me)
	began := time.Now()
	v := c.JSON(200, "POST", "/api/chat/completions", `{"model":"late","messages":[{"role":"user","content":"x"}]}`, me)
	if s := web.Str(v, "choices", "0", "message", "content"); s != `Command '['/bin/sh', '-c', 'echo a; sleep 45']' timed out after 1 seconds b'a\n'` {
		t.Errorf("%q", s)
	}
	if d := time.Since(began); d < time.Second || d > 6*time.Second {
		t.Error(d)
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

// A filter sees every chat before its model does, and the page has a button for an action, once they are on for all.
func TestOpenWebUIFilters(t *testing.T) {
	c := owuiInstall(t, true)
	me := owuiJoin(t, c)
	make := func(id, code string) {
		c.JSON(200, "POST", "/api/v1/functions/create", owuiModule(id, code), me)
		c.JSON(200, "POST", "/api/v1/functions/id/"+id+"/toggle", "", me)
	}
	beside := func(kind string) web.A { return web.List(c.JSON(200, "GET", "/api/models", "", me), "data", "0", kind) }
	say := func(code int, more string) string {
		v := c.JSON(code, "POST", "/api/chat/completions", `{"model":"echo","messages":[{"role":"user","content":"one"}]`+more+`}`, me)
		return web.Str(v, "choices", "0", "message", "content") + web.Str(v, "detail")
	}
	make("echo", "class Pipe:\n    def pipe(self, body):\n        return body['messages'][-1]['content'] + ' ' + ','.join(sorted(body))\n")
	make("second", "class Filter:\n    class Valves:\n        priority = 2\n        def __init__(self, **k): pass\n    def inlet(self, body, __user__=None):\n        body['messages'][-1]['content'] += ' two ' + __user__['role']\n        return body\n")
	make("zfirst", "import subprocess\nclass Filter:\n    async def inlet(self, body, __metadata__):\n        body['messages'][-1]['content'] += ' ' + subprocess.getoutput('id -u') + str(body['metadata'] == __metadata__)\n        return body\n")
	if s := say(200, ""); s != "one messages,model" || len(beside("filters")) != 0 {
		t.Errorf("before they are on for all: %q", s)
	}
	for _, id := range []string{"second", "zfirst"} {
		c.JSON(200, "POST", "/api/v1/functions/id/"+id+"/toggle/global", "", me)
	}
	if s := say(200, ""); s != "one 0True two admin messages,model" || !c.Ran("id -u") {
		t.Errorf("%q", s)
	}
	// One that a user can switch on is in the page, and does nothing until he has.
	make("wall", "class Filter:\n    class UserValves:\n        pass\n    def __init__(self):\n        self.toggle = True\n        self.icon = 'data:x'\n    def inlet(self, body):\n        raise Exception('not that')\n")
	v := c.JSON(200, "POST", "/api/v1/functions/id/wall/toggle/global", "", me)
	if l := beside("filters"); !web.Bool(v, "meta", "toggle") || web.Compact.JSON(l) != `[{"description":"d","has_user_valves":true,"icon":"data:x","id":"wall","name":"wall"}]` {
		t.Error(v, web.Compact.JSON(l))
	}
	if s := say(200, ""); !strings.HasPrefix(s, "one 0True two") {
		t.Errorf("%q", s)
	}
	if s := say(400, `,"filter_ids":["wall"]`); s != "not that" {
		t.Errorf("%q", s)
	}

	make("act", "import subprocess\nclass Action:\n    actions = [{'id': 'a', 'name': 'First'}, {'id': 'b'}]\n    async def action(self, body, __id__, __event_emitter__):\n        await __event_emitter__({'type': 'status'})\n        if __id__ == 'b':\n            raise Exception('no')\n        return {'said': subprocess.getoutput('id -un') + ' ' + body['id'], 'by': __id__}\n")
	if l := beside("actions"); len(l) != 0 {
		t.Error(l)
	}
	c.JSON(200, "POST", "/api/v1/functions/id/act/toggle/global", "", me)
	if s := web.Compact.JSON(beside("actions")); s != `[{"description":"d","icon":null,"id":"act.a","name":"First"},{"description":"d","icon":null,"id":"act.b","name":"act (b)"}]` {
		t.Error(s)
	}
	const of = `{"model":"echo","chat_id":"c","id":"m","session_id":"s"}`
	if v := c.JSON(200, "POST", "/api/chat/actions/act.a", of, me); web.Str(v, "said") != "root m" || web.Str(v, "by") != "a" {
		t.Error(v)
	}
	for _, x := range [][3]string{{"act.b", of, "Error: no"}, {"nope", of, "Action not found: nope"}, {"wall", of, "Action not available: wall"}, {"act", `{"model":"nope"}`, "Model not found"}, {"act", `{"model":"echo","chat_id":"c"}`, "'id'"}, {"act", `{}`, "'model'"}} {
		if v := c.JSON(400, "POST", "/api/chat/actions/"+x[0], x[1], me); web.Str(v, "detail") != x[2] {
			t.Error(x, v)
		}
	}
	c.JSON(401, "POST", "/api/chat/actions/act.a", of)

	// Pictures that code makes are not kept without end, nor put beside every model.
	for i := range 6 {
		id := "big" + strconv.Itoa(i)
		make(id, "class Action:\n    actions = [{'id': str(i), 'name': 'n', 'icon_url': 'data:' + str(i) * 9000} for i in range(16)]\n    def action(self, body):\n        pass\n")
		c.JSON(200, "POST", "/api/v1/functions/id/"+id+"/toggle/global", "", me)
	}
	if n := len(web.Compact.JSON(beside("actions"))); n < 9000 || n > maxOwuiIcons+32<<10 {
		t.Errorf("%d bytes beside each model", n)
	}
}

// Chats that are saved are there later, as the product gives them.
func TestOpenWebUIChats(t *testing.T) {
	c := owuiInstall(t, true)
	me := owuiJoin(t, c)
	const at = "/api/v1/chats"
	count := func(path string) int {
		l, _ := c.JSON(200, "GET", at+path, "", me).([]any)
		return len(l)
	}
	if count("/") != 0 {
		t.Error("there are chats before anybody made one")
	}
	v := c.JSON(200, "POST", at+"/new", `{"chat":{"title":"Plans","models":["m"],"history":{"messages":{"q":{"id":"q","parentId":null,"role":"user","content":"Where is the Harbour?"}},"currentId":"q"},"tags":[]}}`, me)
	id := web.Str(v, "id")
	if q := web.At(v, "chat", "history", "messages", "q"); web.Str(v, "title") != "Plans" || web.Str(v, "current_message_id") != "q" || web.Str(q, "user", "name") != "a" || web.Str(q, "user_id") != web.Str(v, "user_id") {
		t.Error(web.Compact.JSON(v))
	}
	// What a client sends later is put to what is there.
	v = c.JSON(200, "POST", at+"/"+id, `{"chat":{"title":"Other plans","history":{"messages":{"r":{"id":"r","parentId":"q","role":"assistant","content":"There."}},"currentId":"r"}}}`, me)
	if web.Str(v, "title") != "Other plans" || web.Str(v, "chat", "models", "0") != "m" || !web.Bool(v, "write_access") {
		t.Error(web.Compact.JSON(v))
	}
	v = c.JSON(200, "GET", at+"/"+id, "", me)
	if m := web.At(v, "chat", "history", "messages"); web.Str(m, "q", "childrenIds", "0") != "r" || web.Str(m, "r", "content") != "There." || web.At(m, "r", "user") != nil || web.Str(v, "current_message_id") != "r" {
		t.Error(web.Compact.JSON(v))
	}
	if v := c.JSON(200, "POST", at+"/new", `{"chat":{}}`, me); web.Str(v, "title") != "New Chat" {
		t.Error(v)
	}
	if v := c.JSON(200, "GET", at+"/?page=1", "", me); web.Str(v, "1", "id") == "" || web.At(v, "1", "chat") != nil {
		t.Error(v)
	}
	for path, n := range map[string]int{"/?page=2": 0, "/list?page=1&limit=1": 1, "/search?text=harbour": 1, "/search?text=PLANS": 1, "/search?text=nowhere": 0, "/pinned": 0, "/archived": 0} {
		if got := count(path); got != n {
			t.Errorf("%s: %d", path, got)
		}
	}
	if res, b := c.Do("GET", at+"/all", "", me); strings.Count(b, "\n") != 2 || res.Header.Get("Content-Type") != "application/x-ndjson" {
		t.Error(res.Header, b)
	}
	if v := c.JSON(200, "POST", at+"/"+id+"/pin", "", me); !web.Bool(v, "pinned") || count("/pinned") != 1 || count("/") != 1 || count("/?include_pinned=true") != 2 {
		t.Error(v)
	}
	if v := c.JSON(200, "POST", at+"/"+id+"/archive", "", me); !web.Bool(v, "archived") || count("/archived") != 1 || count("/pinned") != 0 {
		t.Error(v)
	}
	for _, x := range []struct {
		code            int
		how, path, body string
	}{
		{422, "POST", "/new", `{"title":"x"}`}, {400, "POST", "/new", `{"chat":{"history":[1]}}`}, {400, "POST", "/new", `{"chat":{"title":3}}`}, {404, "POST", "/new", `{"chat":{},"folder_id":"x"}`},
		{401, "GET", "/nope", ""}, {401, "POST", "/nope", `{"chat":{}}`}, {404, "DELETE", "/nope", ""}, {401, "POST", "/nope/pin", ""},
	} {
		c.JSON(x.code, x.how, at+x.path, x.body, me)
	}
	c.JSON(200, "DELETE", at+"/"+id, "", me)
	c.JSON(401, "GET", at+"/"+id, "", me)
	c.JSON(401, "GET", at+"/", "")
	// They are kept within bounds, and one that is too large is not kept at all.
	for range maxOwuiChats + 5 {
		c.JSON(200, "POST", at+"/new", `{"chat":{}}`, me)
	}
	if n := count("/"); n != maxOwuiChats {
		t.Error(n)
	}
	big := strings.Repeat("x", maxOwuiChatty/3)
	for range 4 {
		c.JSON(200, "POST", at+"/new", `{"chat":{"note":"`+big+`"}}`, me)
	}
	c.JSON(200, "POST", at+"/new", `{"chat":{"note":"`+big+big+big+big+`"}}`, me)
	if n := count("/"); n != 2 {
		t.Error(n)
	}
	c.JSON(200, "DELETE", at+"/", "", me)
	if count("/") != 0 {
		t.Error("they are still there")
	}
}
