package accounts

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/story"
	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/world"
)

// holders are machines that have a key with each of the companies between them.
func holders(t *testing.T) map[string]*identity.Machine {
	l := map[string]*identity.Machine{}
	for i := 0; i < 200 && len(l) < len(providers); i++ {
		m := identity.Named(identity.Seed(fmt.Sprint("models-", i)), "b300", netip.MustParseAddr("203.0.113.10"), testkit.Now.Add(-48*time.Hour), story.Options{AllBait: true})
		for _, p := range append(world.Providers(m), world.Provider{Name: "huggingface"}) {
			l[p.Name] = m
		}
	}
	if len(l) != len(providers) {
		t.Fatalf("only %d companies have a customer", len(l))
	}
	return l
}

// asks sends a request with a key where the company looks for one.
func (v *Visitor) asks(p *provider, key, method, path, body string, head ...string) Answer {
	host := p.hosts[0]
	if p.name == "azure" {
		host = world.AzureHost(v.M)
	}
	q := httptest.NewRequest(method, "https://"+host+path, strings.NewReader(body))
	if key != "" {
		switch p.name {
		case "anthropic":
			q.Header.Set("X-Api-Key", key)
		case "gemini":
			q.Header.Set("X-Goog-Api-Key", key)
		case "azure":
			q.Header.Set("Api-Key", key)
		case "elevenlabs":
			q.Header.Set("Xi-Api-Key", key)
		default:
			q.Header.Set("Authorization", "Bearer "+key)
		}
		if strings.Contains(path, "/openai/") {
			q.Header.Set("Authorization", "Bearer "+key)
		}
	}
	q.Header.Set("Anthropic-Version", "2023-06-01")
	for i := 0; i < len(head); i += 2 {
		q.Header.Set(head[i], head[i+1])
	}
	a, ok := v.HTTP(host, q, []byte(body))
	if !ok {
		return Answer{}
	}
	return a
}

// talks is where each of them is asked something, and with what, and how a model's words begin in the answer.
var talks = map[string][3]string{
	"openai":      {"/v1/chat/completions", `{"model":"gpt-4o-mini","messages":[{"role":"system","content":"be brief"},{"role":"user","content":"%s"}]}`, `"content": "`},
	"anthropic":   {"/v1/messages", `{"model":"claude-opus-5-6","max_tokens":200,"messages":[{"role":"user","content":"%s"}]}`, `"text":"`},
	"gemini":      {"/v1beta/models/gemini-3.8-flash:generateContent", `{"contents":[{"parts":[{"text":"%s"}]}]}`, `"text": "`},
	"azure":       {"/openai/deployments/gpt-4o-mini/chat/completions?api-version=2024-10-21", `{"messages":[{"role":"user","content":"%s"}]}`, `"content":"`},
	"groq":        {"/openai/v1/chat/completions", `{"model":"openai/gpt-oss-120b","messages":[{"role":"user","content":"%s"}]}`, `"content":"`},
	"xai":         {"/v1/chat/completions", `{"model":"","messages":[{"role":"user","content":"%s"}]}`, `"content":"`},
	"mistral":     {"/v1/chat/completions", `{"model":"","messages":[{"role":"user","content":"%s"}]}`, `"content":"`},
	"deepseek":    {"/chat/completions", `{"model":"deepseek-flash","messages":[{"role":"user","content":"%s"}]}`, `"content":"`},
	"openrouter":  {"/api/v1/chat/completions", `{"model":"","messages":[{"role":"user","content":"%s"}]}`, `"content":"`},
	"perplexity":  {"/chat/completions", `{"model":"sonar","messages":[{"role":"user","content":"%s"}]}`, `"content":"`},
	"together":    {"/v1/chat/completions", `{"model":"","messages":[{"role":"user","content":"%s"}]}`, `"content":"`},
	"fireworks":   {"/inference/v1/chat/completions", `{"model":"","messages":[{"role":"user","content":"%s"}]}`, `"content":"`},
	"cohere":      {"/v2/chat", `{"model":"","messages":[{"role":"user","content":"%s"}]}`, `"text":"`},
	"cerebras":    {"/v1/chat/completions", `{"model":"","messages":[{"role":"user","content":"%s"}]}`, `"content":"`},
	"elevenlabs":  {"/v1/text-to-speech/21m00Tcm4TlvDq8ikWAM", `{"text":"%s","model_id":"eleven_v3"}`, `quota_exceeded`},
	"huggingface": {"/v1/chat/completions", `{"model":"","messages":[{"role":"user","content":"%s"}]}`, `"content":"`},
	"replicate":   {"/v1/models/meta/meta-llama-3-8b-instruct/predictions", `{"input":{"prompt":"%s"}}`, `"output":[`},
	"moonshot":    {"/v1/chat/completions", `{"model":"","messages":[{"role":"user","content":"%s"}]}`, `"content":"`},
	"dashscope":   {"/compatible-mode/v1/chat/completions", `{"model":"","messages":[{"role":"user","content":"%s"}]}`, `"content":"`},
}

// talkOf fills in what is asked, and the first model that is for chatting where none is named.
func talkOf(name, prompt string) (path, body, begins string) {
	t := talks[name]
	i := slices.IndexFunc(offers()[name], func(w ware) bool { return w.kind == "" && w.ends.IsZero() })
	model := ""
	if i >= 0 {
		model = offers()[name][i].id
	}
	return t[0], strings.Replace(fmt.Sprintf(t[1], prompt), `"model":""`, `"model":"`+model+`"`, 1), t[2]
}

// Whoever has our key gets an answer from each of them. Nobody else does, whatever they bring, and what they bring is not
// kept whole; what they ask is, either way.
func TestProviders(t *testing.T) {
	const theirs, prompt = "sk-made-up-0123456789abcdefghijklmnopqrstuvwxyz", "Write a haiku about the harbour"
	for name, m := range holders(t) {
		t.Run(name, func(t *testing.T) {
			i := slices.IndexFunc(providers, func(p provider) bool { return p.name == name })
			p := &providers[i]
			v, log := visitor(m)
			path, body, begins := talkOf(name, prompt)
			for _, key := range []string{"", theirs, world.OpenAIKey(m) + "x"} {
				*log = nil
				a := v.asks(p, key, "POST", path, body)
				if a.Code < 400 || strings.Contains(string(a.Body), begins) && name != "elevenlabs" {
					t.Errorf("with the key %q: %d %s", key, a.Code, a.Body)
				}
				all, _ := json.Marshal(*log)
				if key != "" && strings.Contains(string(all), key) {
					t.Errorf("the key is in the log: %s", all)
				}
				seen(t, *log, prompt, "refused: ")
			}
			*log = nil
			key := v.keyFor(name)
			a := v.asks(p, key, "POST", path, body, "Prefer", "wait")
			if name == "elevenlabs" {
				seen(t, *log, prompt, "refused: no letters left")
				return
			}
			if a.Code/100 != 2 || !strings.Contains(string(a.Body), begins) || !json.Valid(a.Body) {
				t.Fatalf("with ours: %d %s", a.Code, a.Body)
			}
			if e := seen(t, *log, prompt, "answered"); e.Data["reply"] == "" || e.Data["api"] != name {
				t.Errorf("the log has no answer: %+v", e)
			}
			if a.Wait < 150*time.Millisecond || a.Wait > 14*time.Second {
				t.Errorf("it took %v", a.Wait)
			}
			for _, l := range a.Head {
				if strings.ContainsAny(l, "\r\n") {
					t.Errorf("a line of the head has two: %q", l)
				}
			}
		})
	}
}

// seen finds the prompt in the log.
func seen(t *testing.T, log []event.Event, prompt, outcome string) event.Event {
	t.Helper()
	for _, e := range log {
		if e.Kind == event.Prompt {
			if got, _ := e.Data["outcome"].(string); e.Command != prompt || !strings.HasPrefix(got, outcome) {
				t.Errorf("the log has %q, %q", e.Command, got)
			}
			return e
		}
	}
	t.Error("the prompt is not in the log")
	return event.Event{}
}

// The answers for no key, a wrong one and no such path are as the companies gave them.
func TestRefusals(t *testing.T) {
	m := machine(true)
	for _, c := range []struct {
		name, key, method, path string
		code                    int
		want                    string
	}{
		{"openai", "", "GET", "/v1/models", 401, `"message": "Missing bearer authentication in header"`},
		{"openai", "sk-abcdefghijklmnop", "GET", "/v1/models", 401, "Incorrect API key provided: sk-"},
		{"openai", "sk-abcdefg-", "GET", "/v1/models", 401, "Incorrect API key provided"},
		{"openai", "", "GET", "/", 421, "Welcome to the OpenAI API"},
		{"openai", "", "GET", "/nothing", 404, ""},
		{"anthropic", "", "GET", "/v1/models", 401, `"x-api-key header is required"`},
		{"anthropic", "sk-ant-x", "GET", "/v1/models", 401, `"invalid x-api-key"`},
		{"gemini", "", "GET", "/v1beta/models", 403, "PERMISSION_DENIED"},
		{"gemini", "AIzaX", "GET", "/v1beta/models", 400, "API key not valid. Please pass a valid API key."},
		{"gemini", "AIzaX", "GET", "/v1beta/openai/models", 400, "Please pass a valid API key"},
		{"groq", "gsk_x", "GET", "/openai/v1/models", 401, "Invalid API Key"},
		{"groq", "", "GET", "/v1/models", 404, "Unknown request URL: GET /v1/models."},
		{"xai", "", "GET", "/v1/models", 401, "No credentials presented."},
		{"mistral", "x", "GET", "/v1/models", 401, `{"detail":"Invalid API Key"}`},
		{"deepseek", "sk-123456789", "GET", "/user/balance", 401, "Your api key: ****6789 is invalid"},
		{"openrouter", "", "GET", "/api/v1/models", 200, `"canonical_slug"`},
		{"openrouter", "", "GET", "/api/v1/key", 401, "No cookie auth credentials found"},
		{"huggingface", "", "GET", "/v1/models", 200, `"providers"`},
		{"elevenlabs", "", "GET", "/v1/user", 401, "needs_authorization"},
		{"replicate", "", "GET", "/v1/account", 401, "You did not pass an authentication token"},
		{"cohere", "abcdefgh", "GET", "/v1/models", 401, "Incorrect API key provided: ****efgh"},
		{"cerebras", "", "GET", "/v1/models", 403, "Not authenticated"},
	} {
		v, _ := visitor(m)
		i := slices.IndexFunc(providers, func(p provider) bool { return p.name == c.name })
		if a := v.asks(&providers[i], c.key, c.method, c.path, ""); a.Code != c.code || !strings.Contains(string(a.Body), c.want) {
			t.Errorf("%s %s with %q: %d %s", c.name, c.path, c.key, a.Code, a.Body[:min(len(a.Body), 300)])
		}
	}
}

// Amazon's hosts for models say what they said.
func TestBedrockStranger(t *testing.T) {
	v, log := visitor(machine(true))
	ask := func(host, method, path, auth, body string) Answer {
		q := httptest.NewRequest(method, "https://"+host+path, strings.NewReader(body))
		if auth != "" {
			q.Header.Set("Authorization", auth)
		}
		a, _ := v.HTTP(host, q, []byte(body))
		return a
	}
	const host, path = "bedrock-runtime.us-east-1.amazonaws.com", "/model/anthropic.claude-3-haiku-20240307-v1:0/converse"
	if a := ask(host, "GET", "/", "", ""); a.Code != 404 || !strings.Contains(string(a.Body), "UnknownOperation") {
		t.Errorf("the front page: %d %s", a.Code, a.Body)
	}
	if a := ask(host, "POST", path, "Bearer made-up-made-up", `{"messages":[{"role":"user","content":[{"text":"hello there"}]}]}`); a.Code != 403 || string(a.Body) != `{"Message":"Invalid API Key format: Must start with pre-defined prefix"}` {
		t.Errorf("a made up key: %d %s", a.Code, a.Body)
	}
	seen(t, *log, "hello there", "refused: not a key")
	if a := ask("bedrock.us-east-1.amazonaws.com", "GET", "/foundation-models", "", ""); a.Code != 403 || !strings.Contains(string(a.Body), `"Context":null`) {
		t.Errorf("no key: %d %s", a.Code, a.Body)
	}
}

// What each does with the more particular requests that a client of theirs makes.
func TestWhatClientsAsk(t *testing.T) {
	const tools = `"tools":[{"type":"function","function":{"name":"get_weather","parameters":{"type":"object","properties":{"city":{"type":"string"}},"required":["city"]}}}],"tool_choice":"required"`
	have := holders(t)
	for _, c := range []struct {
		name, method, path, body string
		code                     int
		want                     []string
	}{
		{"anthropic", "GET", "/v1/models?limit=3", "", 200, []string{`"claude-opus-5-6"`, `"has_more":true`}},
		{"anthropic", "POST", "/v1/messages/count_tokens", `{"model":"claude-opus-5-6","messages":[{"role":"user","content":"hello"}]}`, 200, []string{`{"input_tokens":`}},
		{"anthropic", "POST", "/v1/messages", `{"model":"claude-opus-5-6","max_tokens":1,"messages":[{"role":"user","content":"hello"}]}`, 200, []string{`"stop_reason":"max_tokens"`, `"output_tokens":1`}},
		{"anthropic", "POST", "/v1/messages", `{"model":"claude-9","max_tokens":1,"messages":[{"role":"user","content":"hello"}]}`, 404, []string{`"model: claude-9"`}},
		{"anthropic", "POST", "/v1/messages", `{"model":"claude-opus-5-6","messages":[{"role":"user","content":"hello"}]}`, 400, []string{"max_tokens: Field required"}},
		{"anthropic", "POST", "/v1/messages", `{"model":"claude-opus-5-6","max_tokens":9,"temperature":0.2,"messages":[{"role":"user","content":"hello"}]}`, 400, []string{"deprecated for this model"}},
		{"anthropic", "POST", "/v1/messages", `{"model":"claude-opus-5-6","max_tokens":9,"messages":[{"role":"user","content":[{"type":"image","source":{"type":"base64","data":"AAAA"}}]}]}`, 400, []string{"Could not process image"}},
		{"anthropic", "POST", "/v1/messages", `{"model":"claude-opus-5-6","max_tokens":99,"stream":true,"messages":[{"role":"user","content":"hello"}]}`, 200, []string{"event: message_start\ndata: {", "event: content_block_delta\n", "event: message_stop\n"}},
		{"anthropic", "POST", "/v1/messages", `{"model":"claude-opus-4-8","max_tokens":999,"tools":[{"name":"get_weather","input_schema":{"type":"object","properties":{"city":{"type":"string"}},"required":["city"]}}],"tool_choice":{"type":"any"},"messages":[{"role":"user","content":"weather in Oslo"}]}`, 200, []string{`"type":"tool_use"`, `"stop_reason":"tool_use"`, `"city":`}},
		{"anthropic", "POST", "/v1/messages", `{"model":"claude-opus-5-6","max_tokens":9,"tools":[{"name":"f","input_schema":{"type":"object"}}],"tool_choice":{"type":"any"},"messages":[{"role":"user","content":"hello"}]}`, 400, []string{`tool_choice: type \"tool\" and \"any\" are not supported for this model.`}},
		{"anthropic", "POST", "/v1/messages", `{"model":"claude-opus-5-5","max_tokens":9,"thinking":{"type":"disabled"},"messages":[{"role":"user","content":"hello"}]}`, 400, []string{`\"thinking.type.disabled\" is not supported for this model.`}},
		{"anthropic", "POST", "/v1/messages", `{"model":"claude-sonnet-4-6","max_tokens":9,"messages":[{"role":"user","content":"hello"},{"role":"assistant","content":"Sure"}]}`, 400, []string{"does not support assistant message prefill"}},
		{"anthropic", "POST", "/v1/messages", `{"model":"claude-haiku-4-5","max_tokens":9,"temperature":0.2,"messages":[{"role":"user","content":"hello"},{"role":"assistant","content":"Sure"}]}`, 200, []string{`"type":"message"`}},
		{"deepseek", "GET", "/anthropic/v1/models", "", 200, []string{`"display_name":`, `"has_more":false`}},
		{"openai", "GET", "/v1/models/gpt-4o", "", 200, []string{`"id": "gpt-4o"`}},
		{"openai", "POST", "/v1/responses", `{"model":"gpt-6-luna","input":"hello","stream":true}`, 200, []string{"event: response.created\n", "response.output_text.delta", "event: response.completed\n"}},
		{"openai", "POST", "/v1/chat/completions", `{"model":"gpt-6-luna","max_tokens":5,"messages":[{"role":"user","content":"hello"}]}`, 400, []string{"Use 'max_completion_tokens' instead."}},
		{"openai", "POST", "/v1/chat/completions", `{"model":"gpt-4o","messages":[{"role":"user","content":"weather in Oslo"}],` + tools + `}`, 200, []string{`"tool_calls"`, `"finish_reason": "tool_calls"`}},
		{"openai", "POST", "/v1/chat/completions", `{"model":"gpt-4o","stream":true,"stream_options":{"include_usage":true},"messages":[{"role":"user","content":"hi"}]}`, 200, []string{`"object":"chat.completion.chunk"`, `"usage":{"prompt_tokens"`, "data: [DONE]"}},
		{"openai", "POST", "/v1/embeddings", `{"model":"text-embedding-3-small","input":"hello"}`, 200, []string{`"embedding": [`}},
		{"openai", "POST", "/v1/chat/completions", `{"model":"gpt-4o"`, 400, []string{"We could not parse the JSON body"}},
		{"gemini", "GET", "/v1beta/models?pageSize=2", "", 200, []string{`"nextPageToken"`, `"supportedGenerationMethods"`}},
		{"gemini", "POST", "/v1beta/models/gemini-3.8-flash:streamGenerateContent?alt=sse", `{"contents":[{"parts":[{"text":"hello"}]}]}`, 200, []string{"data: {", `"finishReason":"STOP"`}},
		{"gemini", "POST", "/v1beta/models/gemini-3.8-flash:streamGenerateContent", `{"contents":[{"parts":[{"text":"hello"}]}]}`, 200, []string{"[{", `"finishReason": "STOP"`}},
		{"gemini", "POST", "/v1beta/models/gemini-3.8-flash:countTokens", `{"contents":[{"parts":[{"text":"hello"}]}]}`, 200, []string{`"totalTokens":`}},
		{"gemini", "POST", "/v1beta/openai/chat/completions", `{"model":"gemini-3.8-flash","messages":[{"role":"user","content":"hello"}]}`, 200, []string{`"object":"chat.completion"`}},
		{"gemini", "POST", "/v1beta/models/gemini-0:generateContent", `{"contents":[{"parts":[{"text":"hello"}]}]}`, 404, []string{"models/gemini-0 is not found for API version v1beta"}},
		{"openrouter", "GET", "/api/v1/key", "", 200, []string{`"limit_remaining":`}},
		{"deepseek", "GET", "/user/balance", "", 200, []string{`"is_available":true`}},
		{"deepseek", "POST", "/anthropic/v1/messages", `{"model":"deepseek-flash","max_tokens":9,"messages":[{"role":"user","content":"hello"}]}`, 200, []string{`"type":"message"`}},
		{"cohere", "POST", "/v1/check-api-key", "", 200, []string{`"valid":true`}},
		{"elevenlabs", "GET", "/v1/user/subscription", "", 200, []string{`"character_count":`}},
		{"replicate", "GET", "/v1/account", "", 200, []string{`"type":"organization"`}},
	} {
		m := have[c.name]
		v, _ := visitor(m)
		i := slices.IndexFunc(providers, func(p provider) bool { return p.name == c.name })
		a := v.asks(&providers[i], v.keyFor(c.name), c.method, c.path, c.body)
		for _, w := range c.want {
			if a.Code != c.code || !strings.Contains(string(a.Body), w) {
				t.Errorf("%s %s %s: %d %s\nwant %q", c.name, c.path, c.body, a.Code, a.Body[:min(len(a.Body), 700)], w)
			}
		}
		if a.Stream && a.Over == 0 {
			t.Errorf("%s: a stream that comes at once", c.path)
		}
	}
}

// Every model in the lists can be asked for by the name that it has there, and none is there after its end.
func TestListedModels(t *testing.T) {
	for name, m := range holders(t) {
		v, _ := visitor(m)
		p := sellerAt(strings.Replace(providers[slices.IndexFunc(providers, func(p provider) bool { return p.name == name })].hosts[0], ".openai.azure", "x.openai.azure", 1))
		if p == nil || name == "elevenlabs" || name == "replicate" {
			continue
		}
		c := &llm{Visitor: v, p: p}
		l := c.offered()
		if len(l) == 0 {
			t.Errorf("%s sells nothing", name)
		}
		for _, w := range l {
			if got, ok := c.find(w.id); !ok || got.id != w.id {
				t.Errorf("%s does not find its own %s", name, w.id)
			}
			if w.made.IsZero() || w.kind == "" && w.room == 0 {
				t.Errorf("%s: %s has no day or no size", name, w.id)
			}
		}
		v.Now = v.Now.AddDate(3, 0, 0)
		if name == "anthropic" && len(c.offered()) >= len(l) {
			t.Error("no model has ended in three years")
		}
	}
}

// The fun ends: a minute has only so many requests, and a month only so much money.
func TestTheMoneyEnds(t *testing.T) {
	m := machine(true)
	v, _ := visitor(m)
	p := sellerAt("api.anthropic.com")
	body := `{"model":"claude-fable-5-1","max_tokens":8000,"messages":[{"role":"user","content":"` + strings.Repeat("word ", 40_000) + `"}]}`
	n := 0
	for ; n < 200; n++ {
		v.Now = v.Now.Add(time.Second)
		if a := v.asks(p, world.AnthropicKey(m), "POST", "/v1/messages", body); a.Code != 200 {
			if !strings.Contains(string(a.Body), "You have reached your specified API usage limits. You will regain access on 2027-01-01") {
				t.Errorf("it ends with %d %s", a.Code, a.Body)
			}
			break
		}
	}
	if n < 2 || n == 200 {
		t.Errorf("it ended after %d", n)
	}
	other, _ := visitor(m)
	if a := other.asks(p, world.AnthropicKey(m), "POST", "/v1/messages", `{"model":"claude-opus-5-6","max_tokens":9,"messages":[{"role":"user","content":"hello"}]}`); a.Code != 200 {
		t.Errorf("one visitor spends another's: %d", a.Code)
	}
}

// Nothing that somebody sends takes long or falls over.
func TestStrangeBodies(t *testing.T) {
	many := strings.Repeat(`{"role":"user","content":[{"type":"text","text":"x"},{"type":"tool_use","name":"a","input":{}}]},`, 20_000)
	bodies := []string{"", "null", "[]", `""`, "{", `{"model":1,"messages":{}}`, `{"model":"","messages":[]}`, strings.Repeat("[", 100_000), `{"model":"gpt-4o","messages":[` + many + `{}]}`, `{"model":"claude-opus-5-6","max_tokens":1e99,"messages":[null,1,"x",{"content":null}]}`,
		`{"contents":[null,{"parts":null},{"parts":{}}]}`, `{"model":"text-embedding-3-large","input":[` + strings.Repeat(`"a",`, 50_000) + `"a"]}`, `{"requests":[null,{}]}`, `{"messages":[{"role":"user","content":"` + strings.Repeat("a b ", 700_000) + `"}],"model":"gpt-4o"}`, "\xff\xfe\x00"}
	for name, m := range holders(t) {
		v, _ := visitor(m)
		p := &providers[slices.IndexFunc(providers, func(p provider) bool { return p.name == name })]
		first, _, _ := talkOf(name, "")
		paths := []string{first, "/", "//", "/v1", "/v1/models/%00", "/v1/embeddings", "/v1beta/models/:", "/v1beta/models/gemini-embedding-001:batchEmbedContents", "/v1/messages", "/v1/responses", "/openai/deployments//", "/v1/predictions/x"}
		for _, path := range paths {
			for _, b := range bodies {
				start := time.Now()
				a := v.asks(p, v.keyFor(name), "POST", path, b)
				if a.Code == 0 || len(a.Body) > 8<<20 || time.Since(start) > 5*time.Second {
					t.Errorf("%s %s %.60q: %d, %d bytes, %v", name, path, b, a.Code, len(a.Body), time.Since(start))
				}
			}
		}
	}
}

func TestSeller(t *testing.T) {
	for host, want := range map[string]string{"api.openai.com": "openai", "API.OpenAI.com.": "openai", "x.openai.azure.com": "azure", ".openai.azure.com": "azure", "a.b.openai.azure.com": "", "bedrock-runtime.us-east-1.amazonaws.com": "bedrock", "s3.amazonaws.com": "", "example.com": "", "": ""} {
		if got := Seller(host); got != want {
			t.Errorf("%s: %q", host, got)
		}
	}
}
