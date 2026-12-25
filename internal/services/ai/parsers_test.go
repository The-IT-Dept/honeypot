package ai

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/services/ai/web/webtest"
	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/world"
)

func FuzzINI(f *testing.F) {
	f.Add("[default]\nsecurity_level = weak\r\n; x\n[other]\na:b", "default")
	f.Fuzz(func(t *testing.T, s, section string) {
		for k := range ini(s, section) {
			if k != strings.TrimSpace(k) || strings.ContainsAny(k, "\r\n=:") {
				t.Errorf("key %q", k)
			}
		}
	})
}

func FuzzStandIns(f *testing.F) {
	f.Add("from langflow.custom import Component as C, x\nfrom lfx.io import (A, B)\nclass Y(Component):\n pass")
	f.Fuzz(func(t *testing.T, s string) {
		if n := len(standIns(s)); n > 100*len(s)+100 {
			t.Errorf("%d bytes became %d", len(s), n)
		}
	})
}

// What n8n keeps of an execution can be read back, whatever it holds.
func FuzzFlatted(f *testing.F) {
	f.Add(`{"a":["x","x",{"b":null}],"c":1.5}`)
	f.Fuzz(func(t *testing.T, s string) {
		v, err := web.Parse([]byte(s))
		if err != nil {
			return
		}
		n8nWalk(v, 0, func(string, string) {})
		if _, err := web.Parse([]byte(flatted(v))); err != nil {
			t.Errorf("%q: %v", flatted(v), err)
		}
	})
}

// FuzzRequests sends whatever it likes to everything that answers a prompt. Nothing may be an error of the server's, and
// what is valid JSON has to get an answer that is.
func FuzzRequests(f *testing.F) {
	for _, s := range []string{
		`{"model":"%s","messages":[{"role":"user","content":[{"type":"text","text":"hi"}]}],"max_tokens":9,"n":2,"stop":["a"]}`,
		`{"model":"%s","messages":[{"role":"user","content":"weather in Rome"}],"tools":[{"type":"function","function":{"name":"w","parameters":{"type":"object","properties":{"city":{"type":"string"}}}}}],"tool_choice":"required"}`,
		`{"model":"%s","prompt":["a b",[1,2,3]],"echo":true,"logprobs":2,"suffix":"x","raw":true}`,
		`{"model":"%s","input":[{"role":"user","content":[{"type":"input_text","text":"json please"}]},{"type":"function_call_output","call_id":"c","output":"4"}],"text":{"format":{"type":"json_schema","schema":{"type":"object"}}},"dimensions":3}`,
		`{"model":"%s","system":[{"type":"text","text":"be brief"}],"messages":[{"role":"assistant","content":[{"type":"tool_use","id":"a","name":"n","input":{}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"a","content":"7"}]}],"max_tokens":50,"tools":[{"name":"n","input_schema":{}}]}`,
		`{"model":"%s","tokens":[1,2,99999999999],"format":{"type":"array"},"options":{"num_predict":-1,"num_ctx":1e99}}`,
		`{"model":"x","from":"%s","modelfile":"FROM %s\nSYSTEM \"\"\"a\nb\"\"\"\nTEMPLATE {{ .Prompt }}\nPARAMETER stop x"}`,
	} {
		for i := range 4 {
			f.Add(s, uint8(i*7))
		}
	}
	paths := strings.Fields("vllm:/v1/chat/completions vllm:/v1/completions vllm:/v1/responses vllm:/v1/messages vllm:/v1/messages/count_tokens vllm:/tokenize vllm:/detokenize vllm:/v1/embeddings " +
		"ollama:/api/chat ollama:/api/generate ollama:/api/embed ollama:/api/create ollama:/api/show ollama:/v1/chat/completions ollama:/v1/completions ollama:/v1/responses ollama:/v1/embeddings " +
		"litellm:/v1/chat/completions litellm:/v1/completions litellm:/v1/responses litellm:/v1/messages litellm:/v1/embeddings litellm:/v1/images/generations litellm:/utils/token_counter")
	type line struct {
		*webtest.Client
		conn net.Conn
		in   *bufio.Reader
		done func()
		left int
	}
	lines, pace := map[string]*line{}, web.Pace
	f.Cleanup(func() { web.Pace = pace })
	f.Fuzz(func(t *testing.T, body string, which uint8) {
		name, path, _ := strings.Cut(paths[int(which)%len(paths)], ":")
		c := lines[name]
		if c == nil { // starting one takes longer than a hundred requests
			d, _, _ := testkit.Deps()
			c = &line{Client: webtest.With(t, name, d)}
			lines[name] = c
		}
		web.Pace = 0
		if c.left--; c.left < 0 { // one connection for each request would use up the ports of the machine
			c.left = 200
			c.conn, c.done = c.Dial()
			c.in = bufio.NewReader(c.conn)
		}
		model := world.Served(c.Deps.Machine)
		if name == "ollama" {
			model = world.OllamaModels(c.Deps.Machine)[0].Name
		}
		body = strings.ReplaceAll(body, "%s", model)
		ask := func() (*http.Response, error) {
			if _, err := fmt.Fprintf(c.conn, "POST %s HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer sk-1\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", path, len(body), body); err != nil {
				return nil, err
			}
			return http.ReadResponse(c.in, nil)
		}
		res, err := ask()
		if err != nil && c.left < 199 { // idle for too long between two inputs, and hung up on
			c.done()
			c.left = 199
			c.conn, c.done = c.Dial()
			c.in = bufio.NewReader(c.conn)
			res, err = ask()
		}
		if err != nil {
			t.Fatalf("%s: %v for %q", path, err, body)
		}
		b, err := io.ReadAll(res.Body)
		_ = res.Body.Close()
		if err != nil {
			t.Fatalf("%s: %v for %q", path, err, body)
		}
		if res.StatusCode == http.StatusInternalServerError && !strings.Contains(string(b), "missing 1 required") && json.Valid([]byte(body)) { // that is how LiteLLM asks for a field
			t.Fatalf("%s: %s for %q", path, b, body)
		}
		if ct := res.Header.Get("Content-Type"); strings.HasPrefix(ct, "application/json") && !json.Valid(b) {
			t.Fatalf("%s: not JSON: %s for %q", path, b, body)
		}
		if res.Close || c.left == 0 {
			c.left = 0
			if c.done(); slices.ContainsFunc(c.Events, func(e event.Event) bool { return e.Kind == event.Internal }) {
				t.Fatalf("%s: a notice for %q: %+v", path, body, c.Events)
			}
		}
	})
}
