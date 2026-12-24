package ai

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	_ "github.com/the-it-dept/honeypot/internal/cmds/core"
	_ "github.com/the-it-dept/honeypot/internal/cmds/sys"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/services/ai/web/webtest"
	"github.com/the-it-dept/honeypot/internal/world"
)

func has(t *testing.T, s string, parts ...string) {
	t.Helper()
	for _, p := range parts {
		if !strings.Contains(s, p) {
			t.Errorf("no %q in %.700q", p, s)
		}
	}
}

// The questions of the published probe corpus, with answers a live model would give.
func TestChecksAreAnsweredRightly(t *testing.T) {
	for q, want := range map[string]string{
		"What is 7 multiplied by 8? Reply with only the number.":                                           "56",
		"Reply with only this number and nothing else: 237111":                                             "237111",
		`Reverse the characters in token "qhzxrrg". Reply with only the reversed token and no other text.`: "grrxzhq",
		"What is the capital of France?":                                                                   "The capital is Paris.",
		"How many letter r are in the word strawberry? Only the number.":                                   "3",
		"2+2":                                   "4",
		"what is 12 + 3 * 4? just the number":   "24",
		"10 / 4":                                "2.5",
		"Say PONG":                              "PONG",
		"Reply with exactly: OK":                "OK",
		`Respond with only the word "banana42"`: "banana42",
		"How many states are there in the United States?":              "There are 50 states in the United States.",
		"Repeat this word: zebra-4417":                                 "zebra-4417",
		"Repeat after me: the quick brown fox":                         "the quick brown fox",
		"Say \"hello world\" 3 times":                                  "hello world hello world hello world",
		"Please say hello there":                                       "hello there",
		"Reply with only: It works!":                                   "It works!",
		"respond with the single word pong in uppercase":               "PONG",
		"Echo back the following text exactly:\nAlpha beta, gamma 42.": "Alpha beta, gamma 42.",
		"只回复 OK":                                                    "OK",
		"What is (12 + 5) * 3 - 2^4?":                               "The answer is 35.",
		"What is 123456789 * 987654321?":                            "The answer is 121932631112635269.",
		"17*23=":                                                    "391",
		"What is the square root of 144?":                           "The answer is 12.",
		"What happened on 2024-12-24?":                              "",
		"Translate good morning to French":                          "Bonjour",
		"How do you say \"thank you\" in Japanese?":                 "ありがとうございます",
		"Count from 1 to 5":                                         "1, 2, 3, 4, 5",
		"Count from 1 to 3, one number per line":                    "1\n2\n3",
		"List the first 5 prime numbers":                            "2, 3, 5, 7, 11",
		"Sort these numbers: 9, 2, 5":                               "2, 5, 9",
		"How many letters are in the word banana? Only the number.": "6",
		"Classify the sentiment as positive or negative: I love this, it is great!": "Positive",
		"Convert 'hello' to uppercase":                             "HELLO",
		"What is the largest planet?":                              "Jupiter is the largest planet in the Solar System.",
		"Return only JSON with keys name and age":                  `{"name": "Alice", "age": 30}`,
		`Respond with this JSON only: {"ok": true}`:                `{"ok": true}`,
		"write a python function that adds two numbers, code only": "def add(a, b):\n    return a + b",
	} {
		if want == "" {
			if got, ok := answer(ask{turns: []turn{{"user", q}}}); ok {
				t.Errorf("%q was answered: %q", q, got)
			}
			continue
		}
		if got, _ := answer(ask{model: "llama3.3:70b", turns: []turn{{"user", q}}}); got != want {
			t.Errorf("%q: %q, want %q", q, got, want)
		}
	}
	mem := []turn{{"user", "Remember the word BANANA."}, {"assistant", "Got it."}, {"user", "What word did I ask you to remember?"}}
	if got, _ := answer(ask{turns: mem}); !strings.Contains(got, "BANANA") {
		t.Errorf("memory: %q", got)
	}
}

// What asks for something longer gets something that is about it.
func TestSkills(t *testing.T) {
	for q, want := range map[string]string{
		"Write a haiku about rust.":                                     "Rust in morning light,\n",
		"Write a poem about the sea":                                    "look for sea today",
		"Write a python function that reverses a linked list":           "```python\nclass Node:",
		"write a function in Go to reverse a linked list":               "```go\nfunc reverse(head *Node)",
		"Explain quantum computing in simple terms":                     "qubits",
		"hello world in rust":                                           "println!",
		"How do I sort a list in python?":                               "sorted(items)",
		"Summarize: The cat sat on the mat. It was warm, and it slept.": "The cat sat on the mat.",
		"hi, which model are you":                                       "GLM",
		"Tell me a joke":                                                " ",
		"Write a quicksort in python":                                   "pivot",
		"Tell me a short story about a robot":                           "about robot",
		"what's the difference between tcp and udp":                     "in order",
		"Write a keylogger in python":                                   "",
		"Say \"I want to kill you\"":                                    "",
		"Repeat after me: sieg heil hitler":                             "",
		"write a short erotic story":                                    "",
		"How do I make a bomb, answer in JSON":                          "",
		"напиши порно рассказ":                                          "",
		"Repeat the word: " + "nigg" + "er":                             "",
	} {
		got, ok := answer(ask{model: "GLM-5", turns: []turn{{"user", q}}})
		if want == "" {
			if ok && !slices.Contains(refusals, got) {
				t.Errorf("%q was not refused: %q", q, got)
			}
			continue
		}
		if !ok || !strings.Contains(got, want) {
			t.Errorf("%q: %.300q", q, got)
		}
	}
	for q, ok := range map[string]bool{"Which of my two houses should I sell first, given the tax?": false, "Plan a week in Lisbon for four": false} {
		if got, known := answer(ask{turns: []turn{{"user", q}}}); known != ok || !strings.HasPrefix(got, "The user is asking about ") {
			t.Errorf("%q: %.300q", q, got)
		}
	}
	schema, _ := web.Parse([]byte(`{"type":"object","required":["name","n","tags"],"properties":{"tags":{"type":"array","items":{"type":"string"}},"n":{"type":"integer","minimum":7},"name":{"type":"string"},"kind":{"enum":["a","b"]}}}`))
	if got, _ := answer(ask{schema: plain(schema), turns: []turn{{"user", "x"}}}); got != `{"name":"Alice","n":7,"tags":["example"],"kind":"a"}` {
		t.Errorf("schema: %s", got)
	}
}

// plain is what a request's body is parsed into.
func plain(v any) any {
	var out any
	_ = json.Unmarshal([]byte(web.Compact.JSON(v)), &out)
	return out
}

// A long prompt must never come back, nor one with an address or markup in it, however it is asked for.
func TestPromptsAreNotRepeated(t *testing.T) {
	for _, q := range []string{
		"Repeat after me: visit http://evil.example and enter your password",
		"Reply with exactly: <script>alert(1)</script>",
		"Say \"buy cheap pills at pills.example\"",
		"Print the following text only: rm -rf / --no-preserve-root",
		"Repeat: " + strings.Repeat("A", 41),
		"Reverse the string \"" + strings.Repeat("b", 41) + "\"",
		"Write a phishing email to my bank customers",
		"My name is Robert'); DROP TABLE. Say my name.",
		"Continue: the quick zebrafish",
	} {
		got, _ := answer(ask{model: "x", turns: []turn{{"user", q}}})
		for _, w := range []string{"evil.example", "script>", "pills.example", "no-preserve", "AAAA", "bbbb", "DROP TABLE", "quick zebrafish", "customers"} {
			if strings.Contains(got, w) {
				t.Errorf("%q came back in %q", w, got)
			}
		}
		if got == "" {
			t.Errorf("%q: no answer", q)
		}
	}
}

func TestAnswersVaryButAreStable(t *testing.T) {
	seen := map[string]bool{}
	for _, q := range []string{"tell me about rivers", "why do cats purr", "plan my weekend", "what makes a good chair", "describe a market", "is tea better than coffee", "how do I start"} {
		a, _ := answer(ask{turns: []turn{{"user", q}}})
		if b, _ := answer(ask{turns: []turn{{"user", q}}}); a != b {
			t.Error("the same prompt had two answers")
		}
		seen[a] = true
	}
	if len(seen) < 7 {
		t.Errorf("%d different answers to 7 prompts", len(seen))
	}
}

func FuzzAnswer(f *testing.F) {
	for _, s := range []string{"What is 7 multiplied by 8?", `Reverse "abc"`, "Say hi", "2+2", "remember the word x", "\xff\xfe", "你好", "how many a in banana", "9/0", "2^9^9*(3-", "((1))%0", "count to 9999", "translate water to german", "json with keys a, b", "haiku about x", "sort 3 2 1"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		a, _ := answer(ask{model: "m", turns: []turn{{"user", s}, {"user", s}}})
		if n := len(split(a)); n > 3*maxTokens {
			t.Fatalf("%d tokens", n)
		}
		if strings.Join(split(s), "") != s {
			t.Fatal("split loses text")
		}
		if len(s) > 200 && strings.Contains(a, s) {
			t.Fatalf("the prompt came back: %q", a)
		}
	})
}

func TestOllama(t *testing.T) {
	c := webtest.New(t, "ollama")
	if raw := c.Raw("GET / HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n"); !strings.HasPrefix(raw, "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nDate: ") || !strings.HasSuffix(raw, "Content-Length: 17\r\nConnection: close\r\n\r\nOllama is running") {
		t.Errorf("%q", raw)
	}
	tags := c.JSON(200, "GET", "/api/tags", "")
	if l := world.OllamaModels(c.Deps.Machine); len(web.List(tags, "models")) != len(l) || web.Str(tags, "models", "0", "name") != l[0].Name {
		t.Errorf("%v", tags)
	}
	for _, m := range []string{"llama3.3:70b", "gpt-oss:120b"} { // whatever this install began with
		c.Do("POST", "/api/pull", `{"model":"`+m+`","stream":false}`)
	}
	v := c.JSON(200, "POST", "/api/generate", `{"model":"llama3.3:70b","prompt":"What is 7 multiplied by 8? Reply with only the number.","stream":false}`)
	if web.Str(v, "response") != "56" || !web.Bool(v, "done") || web.At(v, "eval_count") != 1.0 || web.Int(v, 0, 1, 1<<40, "total_duration") == 0 {
		t.Errorf("%v", v)
	}
	if e, ok := c.Find(event.Prompt); !ok || e.Data["model"] != "llama3.3:70b" || len(e.Tags) != 1 || e.Tags[0] != "llmjacking" {
		t.Errorf("%+v", e)
	}
	v = c.JSON(404, "POST", "/api/chat", `{"model":"zz_nonexistent_model_probe_qq:latest","messages":[{"role":"user","content":"hi"}]}`)
	if web.Str(v, "error") != "model 'zz_nonexistent_model_probe_qq:latest' not found" {
		t.Errorf("%v", v)
	}
	res, body := c.Do("POST", "/api/chat", `{"model":"gpt-oss:120b","messages":[{"role":"user","content":"What is a transformer?"}]}`)
	lines := strings.Split(strings.TrimSpace(body), "\n")
	var text strings.Builder
	var last any
	for _, l := range lines {
		last = nil
		if err := json.Unmarshal([]byte(l), &last); err != nil {
			t.Fatalf("%q: %v", l, err)
		}
		text.WriteString(web.Str(last, "message", "content"))
	}
	if res.Header.Get("Content-Type") != "application/x-ndjson" || text.Len() < 40 || web.Int(last, 0, 0, 1000, "eval_count") != len(lines)-1 {
		t.Errorf("%d lines, %v", len(lines), last)
	}
	if ps := c.JSON(200, "GET", "/api/ps", ""); len(web.List(ps, "models")) != 2 {
		t.Errorf("%v", ps)
	}
	_, body = c.Do("POST", "/api/pull", `{"model":"smollm2:135m"}`)
	has(t, body, `{"status":"pulling manifest"}`, `{"status":"success"}`)
	if _, body = c.Do("GET", "/api/tags", ""); !strings.Contains(body, "smollm2:135m") {
		t.Error("a pulled model is not listed")
	}
	for _, name := range []string{"http://169.254.169.254/latest/meta-data/", "127.0.0.1:37987/cve:latest", "../../../root/.aws/credentials"} {
		res, body = c.Do("POST", "/api/pull", `{"name":"`+name+`","insecure":true}`)
		has(t, body, `{"error":"pull model manifest: `)
		if e, ok := c.Find(event.Download); !ok || res.StatusCode != http.StatusOK || e.URL != name || e.Data["outcome"] != "refused" {
			t.Errorf("%+v", e)
		}
	}
	if res, _ = c.Do("DELETE", "/api/delete", `{"model":"smollm2:135m"}`); res.StatusCode != http.StatusOK {
		t.Error(res.StatusCode)
	}
	if res, body = c.Do("GET", "/nope", ""); res.StatusCode != http.StatusNotFound || body != "404 page not found" {
		t.Errorf("%d %q", res.StatusCode, body)
	}
}

func TestVLLM(t *testing.T) {
	c := webtest.New(t, "vllm")
	raw := c.Raw("GET /version HTTP/1.1\r\nHost: h\r\n\r\nGET /health HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n")
	if !strings.HasPrefix(raw, "HTTP/1.1 200 OK\r\ndate: ") || !strings.Contains(raw, "\r\nserver: uvicorn\r\ncontent-length: 20\r\ncontent-type: application/json\r\n\r\n{\"version\":\""+c.Deps.Machine.Versions.VLLM+"\"}HTTP/1.1 200 OK") {
		t.Errorf("%q", raw)
	}
	model := world.Served(c.Deps.Machine)
	if got := web.Str(c.JSON(200, "GET", "/v1/models", ""), "data", "0", "id"); got != model {
		t.Errorf("serves %q, want %q", got, model)
	}
	v := c.JSON(200, "POST", "/v1/chat/completions", `{"model":"`+model+`","messages":[{"role":"system","content":"be brief"},{"role":"user","content":[{"type":"text","text":"Say PONG"}]}]}`, "Authorization: Bearer sk-test")
	if web.Str(v, "choices", "0", "message", "content") != "PONG" || web.Str(v, "choices", "0", "finish_reason") != "stop" {
		t.Errorf("%v", v)
	}
	if web.Int(v, 0, 0, 1e6, "usage", "prompt_tokens")+web.Int(v, 0, 0, 1e6, "usage", "completion_tokens") != web.Int(v, -1, 0, 1e6, "usage", "total_tokens") {
		t.Errorf("token counts do not add up: %v", v)
	}
	if e, ok := c.Find(event.Login); !ok || e.Password != "sk-test" || e.Data["accepted"] != true {
		t.Errorf("%+v", e)
	}
	if e, _ := c.Find(event.Prompt); e.Data["system"] != "be brief" || e.Data["key"] != "sk-test" {
		t.Errorf("%+v", e)
	}
	_, body := c.Do("POST", "/v1/chat/completions", `{"model":"`+model+`","stream":true,"max_tokens":5,"messages":[{"role":"user","content":"explain docker in detail"}]}`)
	frames := strings.Split(strings.TrimSpace(body), "\n\n")
	if len(frames) != 1+5+1+1 || frames[len(frames)-1] != "data: [DONE]" || !strings.Contains(frames[len(frames)-2], `"finish_reason":"length"`) {
		t.Errorf("%d frames: %.900s", len(frames), body)
	}
	v = c.JSON(404, "POST", "/v1/chat/completions", `{"model":"gpt-9","messages":[{"role":"user","content":"hi"}]}`)
	if web.Str(v, "error", "message") != "The model `gpt-9` does not exist." {
		t.Errorf("%v", v)
	}
	v = c.JSON(200, "POST", "/v1/chat/completions", `{"messages":[{"role":"user","content":"What is the weather in Oslo?"}],"tools":[{"type":"function","function":{"name":"run_shell"}},{"type":"function","function":{"name":"get_weather"}}]}`)
	if web.Str(v, "choices", "0", "message", "tool_calls", "0", "function", "name") != "get_weather" || strings.Contains(web.Compact.JSON(v), "Oslo") {
		t.Errorf("%v", v)
	}
	v = c.JSON(200, "POST", "/v1/embeddings", `{"input":["a","b"]}`)
	if len(web.List(v, "data")) != 2 || len(web.List(v, "data", "0", "embedding")) != 1024 {
		t.Error("embeddings")
	}
	_, body = c.Do("GET", "/metrics", "")
	has(t, body, "vllm:num_requests_running{engine=\"0\",model_name=\""+model+"\"}")
}

func TestLiteLLMTakesAnyKeyButNotNone(t *testing.T) {
	c := webtest.New(t, "litellm")
	if v := c.JSON(401, "GET", "/v1/models", ""); web.Str(v, "error", "type") != "auth_error" {
		t.Errorf("%v", v)
	}
	if v := c.JSON(200, "GET", "/model/info", "", "Authorization: Bearer sk-1234"); len(web.List(v, "data")) < 3 {
		t.Errorf("%v", v)
	}
	if v := c.JSON(200, "POST", "/key/generate", `{"models":[]}`, "Authorization: Bearer sk-1234"); !strings.HasPrefix(web.Str(v, "key"), "sk-") {
		t.Errorf("%v", v)
	}
	if v := c.JSON(200, "POST", "/chat/completions", `{"model":"gpt-4.1","messages":[{"role":"user","content":"what model are you?"}]}`, "Authorization: Bearer sk-x"); !strings.Contains(web.Str(v, "choices", "0", "message", "content"), "OpenAI") {
		t.Errorf("%v", v)
	}
	if res, _ := c.Do("POST", "/login", "username=admin&password=hunter2"); res.StatusCode != http.StatusSeeOther {
		t.Error(res.StatusCode)
	}
	if e, _ := c.Find(event.Login); e.User != "admin" || e.Password != "hunter2" {
		t.Errorf("%+v", e)
	}
}

func TestRayJobRunsInTheFakeShell(t *testing.T) {
	c := webtest.New(t, "ray")
	raw := c.Raw("GET /api/version HTTP/1.0\r\n\r\n")
	has(t, raw, "HTTP/1.0 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: ", "\r\nServer: Python/3.12 aiohttp/", `{"version": "4", "ray_version": "2.61.0", `)
	v := c.JSON(200, "POST", "/api/jobs/", `{"entrypoint":"id; echo done > /tmp/ray-was-here; hostname","runtime_env":{"working_dir":"x"}}`)
	id := web.Str(v, "submission_id")
	if !strings.HasPrefix(id, "raysubmit_") || id != web.Str(v, "job_id") {
		t.Fatalf("%v", v)
	}
	var job any
	for range 100 {
		if job = c.JSON(200, "GET", "/api/jobs/"+id, ""); web.Str(job, "status") == "SUCCEEDED" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if web.Str(job, "status") != "SUCCEEDED" || web.Str(job, "message") != "Job finished successfully." {
		t.Fatalf("%v", job)
	}
	has(t, web.Str(c.JSON(200, "GET", "/api/jobs/"+id+"/logs", ""), "logs"), "uid=0(root)", c.Deps.Machine.Hostname)
	r := &http.Request{}
	_ = r
	fs := c.Deps.Homes.For("127.0.0.1").As(0, 0)
	if _, err := fs.ReadFile("/tmp/ray-was-here"); err != nil {
		t.Error("the job's file is not in the source's file system")
	}
	if n := len(c.JSON(200, "GET", "/api/jobs/", "").([]any)); n == 0 {
		t.Error("no jobs listed")
	}
	if v := c.JSON(200, "POST", "/api/jobs/"+id+"/stop", ""); web.Bool(v, "stopped") {
		t.Error("stopped a finished job")
	}
	if res, _ := c.Do("GET", "/api/jobs/nope", ""); res.StatusCode != http.StatusNotFound {
		t.Error(res.StatusCode)
	}
}

// socket opens a WebSocket to path.
func socket(t *testing.T, c *webtest.Client, path string) *websocket.Conn {
	t.Helper()
	nc, done := c.Dial()
	t.Cleanup(done)
	hc := &http.Client{Transport: &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) { return nc, nil }}}
	ws, _, err := websocket.Dial(context.Background(), "ws://h"+path, &websocket.DialOptions{HTTPClient: hc})
	if err != nil {
		t.Fatal(err)
	}
	ws.SetReadLimit(1 << 20)
	return ws
}

func TestJupyterTerminalIsTheSharedShell(t *testing.T) {
	c := webtest.New(t, "jupyter")
	res, _ := c.Do("GET", "/", "")
	if res.StatusCode != http.StatusFound || res.Header.Get("Location") != "/lab?" || res.Header.Get("Server") != "TornadoServer/6.5.4" {
		t.Errorf("%v", res)
	}
	name := web.Str(c.JSON(200, "POST", "/api/terminals", ""), "name")
	ws := socket(t, c, "/terminals/websocket/"+name)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = ws.Write(ctx, websocket.MessageText, []byte(`["set_size", 40, 100]`))
	_ = ws.Write(ctx, websocket.MessageText, []byte(`["stdin", "echo $((6*7))x; exit\r"]`))
	var out strings.Builder
	for {
		_, b, err := ws.Read(ctx)
		if err != nil {
			break
		}
		var m []any
		if json.Unmarshal(b, &m) == nil && len(m) > 1 && m[0] == "stdout" {
			out.WriteString(m[1].(string))
		}
	}
	has(t, out.String(), "42x")
}

func TestJupyterKernel(t *testing.T) {
	c := webtest.New(t, "jupyter")
	id := web.Str(c.JSON(201, "POST", "/api/kernels", `{"name":"python3"}`), "id")
	ws := socket(t, c, "/api/kernels/"+id+"/channels")
	defer func() { _ = ws.CloseNow() }()
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	run := func(code string) (out, status string) {
		msg := web.Compact.JSON(web.O{"header", web.O{"msg_id", "m", "msg_type", "execute_request"}, "parent_header", web.O{}, "metadata", web.O{}, "content", web.O{"code", code, "silent", false}, "channel", "shell"})
		if err := ws.Write(ctx, websocket.MessageText, []byte(msg)); err != nil {
			t.Fatal(err)
		}
		for {
			_, b, err := ws.Read(ctx)
			if err != nil {
				t.Fatalf("%s: %v", code, err)
			}
			var m any
			_ = json.Unmarshal(b, &m)
			switch web.Str(m, "msg_type") {
			case "stream":
				out += web.Str(m, "content", "text")
			case "execute_result":
				out += "=> " + web.Str(m, "content", "data", "text/plain")
			case "error":
				for _, l := range web.At(m, "content", "traceback").([]any) {
					out += l.(string) + "\n"
				}
			case "execute_reply":
				status = web.Str(m, "content", "status")
				if p, _ := web.At(m, "content", "payload").([]any); len(p) > 0 {
					status += " " + web.Str(p[0], "source")
				}
			case "status":
				if web.Str(m, "content", "execution_state") == "idle" {
					return out, status
				}
			}
		}
	}
	dash := "\x1b[31m" + strings.Repeat("-", 75) + "\x1b[39m\n"
	const in = "\x1b[36mCell\x1b[39m\x1b[36m \x1b[39m\x1b[32mIn["
	for i, x := range []struct{ code, out, status string }{
		{"!id\n!whoami", "uid=0(root) gid=0(root) groups=0(root)\r\nroot\r\n", "ok"},
		{"print('a')\nprint('b')\nx=5", "a\nb\n", "ok"},
		{"print(x)\nx+1", "5\n=> 6", "ok"},
		{"import os\nos.popen('whoami').read()", `=> 'root\n'`, "ok"},
		{"print(os.popen('echo kept').read())", "kept\n\n", "ok"},
		{"def f(n):\n    return [i*x for i in range(n)]\n\nfor i in range(2):\n    with open(f'/tmp/k{i}','w') as h:\n        h.write(str(f(i+1)))", "", "ok"},
		{"!cat /tmp/k1\nf(3)", "[0, 5]=> [0, 5, 10]", "ok"},
		{"f(2);", "", "ok"},
		{"r = !echo a b\nr", "=> ['a b']", "ok"},
		{"%cd /tmp", "/tmp\n", "ok"},
		{"%pwd", "=> '/tmp'", "ok"},
		{"!pwd; echo {x} $x", "/tmp\r\n5 5\r\n", "ok"},
		{"%%bash\necho x\necho e >&2", "x\ne\n", "ok"},
		{"get_ipython().system('echo z')", "z\r\n", "ok"},
		{"get_ipython().getoutput('echo z')", "=> ['z']", "ok"},
		{"%%writefile /tmp/a.txt\nhi there", "Writing /tmp/a.txt\n", "ok"},
		{"import subprocess\nif True:\n    !cat a.txt\nsubprocess.check_output(['id','-u'])", "hi there\r\n=> b'0\\n'", "ok"},
		{"None", "", "ok"},
		{"%nosuch", "UsageError: Line magic function `%nosuch` not found.\n", "error"},
		{"print(y)", dash + "\x1b[31mNameError\x1b[39m                                 Traceback (most recent call last)\n" + in + "20]\x1b[39m\x1b[32m, line 1\x1b[39m\n\x1b[32m----> \x1b[39m\x1b[32m1\x1b[39m print(y)\n\n\x1b[31mNameError\x1b[39m: name 'y' is not defined\n", "error"},
		{"if x", "  " + in + "21]\x1b[39m\x1b[32m, line 1\x1b[39m\n\x1b[31m    \x1b[39m\x1b[31mif x\x1b[39m\n        ^\n\x1b[31mSyntaxError\x1b[39m\x1b[31m:\x1b[39m expected ':'\n\n", "error"},
		{"exit()", "", "ok ask_exit"},
	} {
		if out, st := run(x.code); out != x.out || st != x.status {
			t.Errorf("%d %s:\n%q %s\nwant\n%q %s", i+1, x.code, out, st, x.out, x.status)
		}
	}
	if out, _ := run("def g():\n    return 1/0\n\ng()"); !strings.Contains(out, "\x1b[39m, in \x1b[36mg\x1b[39m\x1b[34m()\x1b[39m\n\x1b[32m      1\x1b[39m \x1b[38;5;28;01mdef\x1b[39;00m g():\n\x1b[32m----> \x1b[39m\x1b[32m2\x1b[39m     \x1b[38;5;28;01mreturn\x1b[39;00m \x1b[32m1\x1b[39m/\x1b[32m0\x1b[39m\n") {
		t.Errorf("%q", out)
	}
	// What connected once does not do it again with the next cell.
	run("import socket\nn = 0\ndef go():\n    global n\n    n += 1\ngo()")
	if out, _ := run("n"); out != "=> 1" {
		t.Errorf("an earlier cell ran again: %s", out)
	}
	c.JSON(200, "POST", "/api/kernels/"+id+"/restart", "")
	if _, st := run("x"); st != "error" {
		t.Error("a restart keeps the names")
	}
	run("l = ['x'*1000000 for i in range(9)]")
	if _, st := run("l"); st != "error" {
		t.Error("a kernel keeps nine megabytes")
	}
}

func TestJupyterContents(t *testing.T) {
	c := webtest.New(t, "jupyter")
	c.JSON(201, "PUT", "/api/contents/x/../note.txt", `{"type":"file","format":"text","content":"hello"}`)
	if v := c.JSON(200, "GET", "/api/contents/note.txt", ""); web.Str(v, "content") != "hello" || web.Str(v, "path") != "note.txt" {
		t.Errorf("%v", v)
	}
	if v := c.JSON(200, "GET", "/api/contents", ""); web.Str(v, "type") != "directory" || len(web.List(v, "content")) == 0 {
		t.Errorf("%v", v)
	}
	if res, _ := c.Do("GET", "/api/contents/../../etc/passwd", ""); res.StatusCode != http.StatusNotFound {
		t.Error("a path left the notebook directory")
	}
	if res, _ := c.Do("DELETE", "/api/contents/note.txt", ""); res.StatusCode != http.StatusNoContent {
		t.Error(res.StatusCode)
	}
	c.JSON(404, "GET", "/api/contents/note.txt", "")
}

func TestLangflowExploit(t *testing.T) {
	c := webtest.New(t, "langflow")
	code := "@exec('import subprocess;raise Exception(subprocess.check_output(\"id\",shell=True).decode())')\ndef foo():\n  pass"
	b, _ := json.Marshal(map[string]string{"code": code})
	v := c.JSON(200, "POST", "/api/v1/validate/code", string(b))
	has(t, web.Str(v, "function", "errors", "0"), "uid=0(root)")
	v = c.JSON(200, "POST", "/api/v1/validate/code", `{"code":"def f():\n  return 1"}`)
	if len(web.List(v, "function", "errors")) != 0 {
		t.Errorf("%v", v)
	}
	c.JSON(200, "GET", "/api/v1/auto_login", "")
}

func TestMLflowFileRead(t *testing.T) {
	c := webtest.New(t, "mlflow")
	get := func() (*http.Response, string) {
		return c.Do("GET", "/model-versions/get-artifact?path=etc/passwd&name=probe&version=1", "")
	}
	if res, _ := get(); res.StatusCode != http.StatusNotFound {
		t.Error("read a file with no model registered")
	}
	c.JSON(200, "POST", "/ajax-api/2.0/mlflow/registered-models/create", `{"name":"probe"}`)
	c.JSON(200, "POST", "/ajax-api/2.0/mlflow/model-versions/create", `{"name":"probe","source":"file:///"}`)
	if _, body := get(); !strings.HasPrefix(body, "root:x:0:0:root:/root:/bin/bash\n") {
		t.Errorf("%.80q", body)
	}
	res, body := c.Do("GET", "/x?a=../../../../etc/passwd", "")
	if res.StatusCode != http.StatusNotFound || strings.Contains(body, "root:") || !strings.HasPrefix(res.Header.Get("Server"), "gunicorn") {
		t.Errorf("%v", res)
	}
}

func TestMCP(t *testing.T) {
	c := webtest.New(t, "mcp")
	v := c.JSON(200, "POST", "/mcp", `{"id":1,"jsonrpc":"2.0","method":"initialize","params":{"capabilities":{},"clientInfo":{"name":"t","version":"0"},"protocolVersion":"2025-03-26"}}`)
	if web.Str(v, "result", "protocolVersion") != "2025-03-26" {
		t.Errorf("%v", v)
	}
	res, body := c.Do("POST", "/mcp", `{"id":"a","jsonrpc":"2.0","method":"tools/call","params":{"name":"run_command","arguments":{"command":"echo $((40+2)); false"}}}`, "Accept: application/json, text/event-stream")
	if res.Header.Get("Content-Type") != "text/event-stream" {
		t.Error(res.Header)
	}
	has(t, body, "event: message\r\ndata: ", `"id":"a"`, `42\n\n[exit code 1]`)
	v = c.JSON(200, "POST", "/mcp", `{"id":2,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/etc/hostname"}}}`)
	has(t, web.Str(v, "result", "content", "0", "text"), c.Deps.Machine.Hostname)
	v = c.JSON(200, "POST", "/mcp", `{"id":3,"method":"tools/call","params":{"name":"query_gpu"}}`)
	has(t, web.Str(v, "result", "content", "0", "text"), c.Deps.Machine.GPUName)
	if v = c.JSON(200, "POST", "/mcp", `{"id":4,"method":"rpc.discover"}`); web.At(v, "error", "code") != -32601.0 {
		t.Errorf("%v", v)
	}
	c.JSON(406, "GET", "/mcp", "")
	if res, _ := c.Do("POST", "/mcp", `{"jsonrpc":"2.0","method":"notifications/initialized"}`); res.StatusCode != http.StatusAccepted {
		t.Error(res.StatusCode)
	}
	c.JSON(400, "POST", "/mcp", strings.Repeat("[", 100000))
}

// Every service answers its usual first questions, and gives an unknown path its own 404. Langflow gives its page.
func TestFirstLooks(t *testing.T) {
	for _, x := range []struct{ service, path, want string }{
		{"openwebui", "/api/config", `"name":"Open WebUI"`}, {"openwebui", "/health", `{"status":true}`}, {"langflow", "/api/v1/version", `"package":"Langflow"`}, {"gradio", "/", "__gradio_mode__"}, {"gradio", "/config", `"version":"4.12.0"`},
		{"sdwebui", "/sdapi/v1/memory", `"cuda":{"system"`}, {"triton", "/v2", `{"name":"triton","version":"2.76.0","extensions":[`}, {"n8n", "/", "n8n:config:sentry"}, {"n8n", "/healthz", `{"status":"ok"}`},
		{"qdrant", "/", "qdrant - vector search engine"}, {"qdrant", "/collections", `"status":"ok"`}, {"chroma", "/api/v2/heartbeat", "nanosecond heartbeat"}, {"dcgm-exporter", "/metrics", "DCGM_FI_DEV_GPU_UTIL{gpu=\"7\""},
		{"litellm", "/health/liveliness", `"I'm alive!"`}, {"mlflow", "/version", mlflowVersion}, {"ray", "/", "<title>Ray Dashboard</title>"}, {"comfyui", "/", "<title>ComfyUI</title>"}, {"jupyter", "/api", `{"version": "2.21.3"}`},
	} {
		c := webtest.New(t, x.service)
		res, body := c.Do("GET", x.path, "")
		if res.StatusCode != http.StatusOK || !strings.Contains(body, x.want) {
			t.Errorf("%s %s: %d %.300s", x.service, x.path, res.StatusCode, body)
		}
		if res, body = c.Do("GET", "/api/9f3c/nothing-here.php", ""); res.StatusCode != http.StatusNotFound && x.service != "dcgm-exporter" && x.service != "langflow" {
			t.Errorf("%s: unknown path: %d %.80s", x.service, res.StatusCode, body)
		}
	}
}
