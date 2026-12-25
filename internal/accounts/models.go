package accounts

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/world"
)

// This file is OpenAI and Anthropic. Their keys are sold on to people who want a model for nothing: what they ask it is
// recorded, and what it answers comes from internal/services/ai/mind like every answer here.

func (v *Visitor) json(code int, o O, more ...string) Answer {
	return Answer{Code: code, Head: append([]string{v.date(), "Content-Type: application/json"}, more...), Body: []byte(compact(o))}
}

var gpts = []string{"gpt-3.5-turbo", "gpt-4", "gpt-4-turbo", "gpt-4.1", "gpt-4.1-mini", "gpt-4.1-nano", "gpt-4o", "gpt-4o-mini", "gpt-5", "gpt-5-mini", "gpt-5-nano", "gpt-5.1", "o1", "o3", "o3-mini", "o4-mini", "text-embedding-3-large", "text-embedding-3-small", "whisper-1", "dall-e-3", "gpt-image-1"}

func sse(l []O, named bool, end string) []byte {
	var b strings.Builder
	for _, e := range l {
		if named {
			fmt.Fprintf(&b, "event: %s\n", e[0])
		}
		fmt.Fprintf(&b, "data: %s\n\n", compact(e[1]))
	}
	return []byte(b.String() + end)
}

func (v *Visitor) openAI(q *http.Request, body []byte) Answer {
	key := bearer(q)
	id := hex(v.M, "openai/"+v.Src+v.Now.String(), 32)
	org := "user-" + strings.ToLower(world.Token(v.M.Seed, "openai/org", "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", 24))
	more := []string{"openai-organization: " + org, "openai-version: 2020-10-01", "x-request-id: req_" + id, "Server: cloudflare", "x-ratelimit-limit-requests: 5000", "x-ratelimit-limit-tokens: 800000", "x-ratelimit-remaining-requests: 4999"}
	path := strings.TrimSuffix(q.URL.Path, "/")
	log := func(what, outcome string, more ...any) { v.call("openai", what, hint(key), Bait, outcome, more...) }
	fail := func(code int, kind, param, name, f string, a ...any) Answer {
		log(q.Method+" "+path, name)
		p := any(param)
		if param == "" {
			p = nil
		}
		return v.json(code, O{"error", O{"message", fmt.Sprintf(f, a...), "type", kind, "param", p, "code", name}}, more...)
	}
	if key != world.OpenAIKey(v.M) {
		return fail(401, "invalid_request_error", "", "invalid_api_key", "Incorrect API key provided: %s. You can find your API key at https://platform.openai.com/account/api-keys.", hint(key))
	}
	model := func(n string) O {
		return O{"id", n, "object", "model", "created", 1_677_610_602 + 8_000_000*slices.Index(gpts, n), "owned_by", "system"}
	}
	in := parse(body)
	name, _ := in["model"].(string)
	switch {
	case path == "/v1/models":
		log("models", "ok")
		l := A{}
		for _, n := range gpts {
			l = append(l, model(n))
		}
		return v.json(200, O{"object", "list", "data", l}, more...)
	case strings.HasPrefix(path, "/v1/models/"):
		n := strings.TrimPrefix(path, "/v1/models/")
		if !slices.Contains(gpts, n) {
			return fail(404, "invalid_request_error", "model", "model_not_found", "The model '%s' does not exist", n)
		}
		log("models", "ok")
		return v.json(200, model(n), more...)
	case path == "/v1/organization/costs", path == "/dashboard/billing/subscription", path == "/dashboard/billing/credit_grants", path == "/v1/dashboard/billing/subscription":
		return fail(403, "invalid_request_error", "", "missing_scope", "You have insufficient permissions for this operation. Missing scopes: api.usage.read. Check that you have the correct role in your organization, and if you're using a restricted API key, that it has the necessary scopes.")
	case path == "/v1/me":
		log("me", "ok")
		return v.json(200, O{"object", "user", "id", org, "email", world.Staff(v.M)[1] + "@" + v.M.Domain, "name", v.M.Story.People[0].Name(), "orgs", O{"object", "list", "data", A{O{"object", "organization", "id", "org-" + world.Token(v.M.Seed, "openai/orgid", "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", 24), "title", v.M.Story.Organisation, "role", "owner"}}}}, more...)
	case path != "/v1/chat/completions" && path != "/v1/responses" && path != "/v1/completions" && path != "/v1/embeddings":
		return fail(404, "invalid_request_error", "", "", "Invalid URL (%s %s)", q.Method, path)
	case q.Method != http.MethodPost:
		return fail(405, "invalid_request_error", "", "method_not_supported", "Not allowed to %s on %s.", q.Method, path)
	case in == nil:
		return fail(400, "invalid_request_error", "", "", "We could not parse the JSON body of your request. (HINT: This likely means you aren't using your HTTP library correctly. The OpenAI API expects a JSON payload, but what was sent was not valid JSON. If you have trouble figuring out how to fix this, please contact us through our help center at help.openai.com.)")
	case name == "":
		return fail(400, "invalid_request_error", "", "", "you must provide a model parameter")
	case !slices.ContainsFunc(gpts, func(n string) bool { return n == name || strings.HasPrefix(name, n+"-20") }):
		return fail(404, "invalid_request_error", "", "model_not_found", "The model `%s` does not exist or you do not have access to it.", name)
	}
	at := v.Now.Unix()
	if path == "/v1/embeddings" {
		log("embeddings", "ok", "model", name)
		size := pick(name == "text-embedding-3-large", 3072, 1536)
		r := v.M.Seed.Rand("openai/embed/" + fmt.Sprint(in["input"]))
		e := A{}
		for range size {
			e = append(e, float64(int((r.Float64()-0.5)*1e6))/1e7)
		}
		n := 1 + len(fmt.Sprint(in["input"]))/4
		return v.json(200, O{"object", "list", "data", A{O{"object", "embedding", "index", 0, "embedding", e}}, "model", name, "usage", O{"prompt_tokens", n, "total_tokens", n}}, more...)
	}
	t := turnsOf(in)
	if len(t) == 0 {
		return fail(400, "invalid_request_error", "messages", "missing_required_parameter", "Missing required parameter: '%s'.", pick(path == "/v1/responses", "input", "messages"))
	}
	long := 0
	for _, k := range []string{"max_tokens", "max_completion_tokens", "max_output_tokens"} {
		long = max(long, number(fmt.Sprint(in[k])))
	}
	s := v.talk("openai", hint(key), name, t, long)
	usage := O{"prompt_tokens", s.in, "completion_tokens", s.out, "total_tokens", s.in + s.out}
	why := pick(s.stop, "length", "stop")
	stream := in["stream"] == true
	if path == "/v1/responses" {
		o := O{"id", "resp_" + id, "object", "response", "created_at", at, "status", pick(s.stop, "incomplete", "completed"), "error", nil, "model", name, "output", A{O{"id", "msg_" + id, "type", "message", "status", "completed", "content", A{O{"type", "output_text", "annotations", A{}, "text", s.text}}, "role", "assistant"}}, "usage", O{"input_tokens", s.in, "output_tokens", s.out, "total_tokens", s.in + s.out}}
		if stream {
			return Answer{Code: 200, Head: append([]string{v.date(), "Content-Type: text/event-stream; charset=utf-8"}, more...), Body: sse([]O{{"response.created", O{"type", "response.created", "response", O{"id", "resp_" + id, "object", "response", "status", "in_progress", "model", name}}}, {"response.output_text.delta", O{"type", "response.output_text.delta", "item_id", "msg_" + id, "output_index", 0, "content_index", 0, "delta", s.text}}, {"response.completed", O{"type", "response.completed", "response", o}}}, true, "")}
		}
		return v.json(200, o, more...)
	}
	kind, cid := "chat.completion", "chatcmpl-"+id[:29]
	if path == "/v1/completions" {
		return v.json(200, O{"id", "cmpl-" + id[:29], "object", "text_completion", "created", at, "model", name, "choices", A{O{"text", s.text, "index", 0, "logprobs", nil, "finish_reason", why}}, "usage", usage}, more...)
	}
	if stream {
		chunk := func(delta O, why any) O {
			return O{"", O{"id", cid, "object", kind + ".chunk", "created", at, "model", name, "service_tier", "default", "choices", A{O{"index", 0, "delta", delta, "logprobs", nil, "finish_reason", why}}}}
		}
		l := []O{chunk(O{"role", "assistant", "content", "", "refusal", nil}, nil)}
		for _, w := range strings.SplitAfter(s.text, " ") {
			l = append(l, chunk(O{"content", w}, nil))
		}
		return Answer{Code: 200, Head: append([]string{v.date(), "Content-Type: text/event-stream; charset=utf-8"}, more...), Body: sse(append(l, chunk(O{}, why)), false, "data: [DONE]\n\n")}
	}
	return v.json(200, O{"id", cid, "object", kind, "created", at, "model", name, "choices", A{O{"index", 0, "message", O{"role", "assistant", "content", s.text, "refusal", nil, "annotations", A{}}, "logprobs", nil, "finish_reason", why}}, "usage", usage, "service_tier", "default", "system_fingerprint", "fp_" + hex(v.M, "openai/print", 10)}, more...)
}

var claudes = [][2]string{{"claude-opus-4-5-20251101", "Claude Opus 4.5"}, {"claude-haiku-4-5-20251001", "Claude Haiku 4.5"}, {"claude-sonnet-4-5-20250929", "Claude Sonnet 4.5"}, {"claude-opus-4-1-20250805", "Claude Opus 4.1"}, {"claude-opus-4-20250514", "Claude Opus 4"}, {"claude-sonnet-4-20250514", "Claude Sonnet 4"}, {"claude-3-haiku-20240307", "Claude Haiku 3"}}

func (v *Visitor) anthropic(q *http.Request, body []byte) Answer {
	key := q.Header.Get("X-Api-Key")
	if key == "" {
		key = bearer(q)
	}
	id := "req_011C" + world.Token(v.M.Seed, "anthropic/"+v.Src+v.Now.String(), "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz123456789", 20)
	more := []string{"request-id: " + id, "anthropic-organization-id: " + v.M.Seed.UUID("anthropic/org"), "Server: cloudflare", "anthropic-ratelimit-requests-limit: 1000", "anthropic-ratelimit-requests-remaining: 999"}
	path := strings.TrimSuffix(q.URL.Path, "/")
	fail := func(code int, kind, f string, a ...any) Answer {
		v.call("anthropic", q.Method+" "+path, hint(key), Bait, kind)
		return v.json(code, O{"type", "error", "error", O{"type", kind, "message", fmt.Sprintf(f, a...)}, "request_id", id}, more...)
	}
	model := func(x [2]string) O {
		at, _ := time.Parse("20060102", x[0][strings.LastIndexByte(x[0], '-')+1:])
		return O{"type", "model", "id", x[0], "display_name", x[1], "created_at", at.Format("2006-01-02T00:00:00Z")}
	}
	find := func(n string) int {
		return slices.IndexFunc(claudes, func(x [2]string) bool {
			return x[0] == n || strings.HasPrefix(x[0], strings.TrimSuffix(n, "-latest")+"-20")
		})
	}
	in := parse(body)
	name, _ := in["model"].(string)
	switch {
	case key != world.AnthropicKey(v.M):
		return fail(401, "authentication_error", "invalid x-api-key")
	case path == "/v1/models" && q.Method == http.MethodGet:
		v.call("anthropic", "models", hint(key), Bait, "ok")
		l := A{}
		for _, x := range claudes {
			l = append(l, model(x))
		}
		return v.json(200, O{"data", l, "has_more", false, "first_id", claudes[0][0], "last_id", claudes[len(claudes)-1][0]}, more...)
	case strings.HasPrefix(path, "/v1/models/") && find(path[11:]) >= 0:
		v.call("anthropic", "models", hint(key), Bait, "ok")
		return v.json(200, model(claudes[find(path[11:])]), more...)
	case path != "/v1/messages" && path != "/v1/messages/count_tokens":
		return fail(404, "not_found_error", "Not Found")
	case q.Method != http.MethodPost:
		return fail(405, "invalid_request_error", "Method Not Allowed")
	case q.Header.Get("Anthropic-Version") == "":
		return fail(400, "invalid_request_error", "anthropic-version: header is required")
	case in == nil:
		return fail(400, "invalid_request_error", "The request body is not valid JSON: expected value at line 1 column 1 (char 0)")
	case name == "":
		return fail(400, "invalid_request_error", "model: Field required")
	case find(name) < 0:
		return fail(404, "not_found_error", "model: %s", name)
	case len(list(in["messages"])) == 0:
		return fail(400, "invalid_request_error", "messages: %s", pick(in["messages"] == nil, "Field required", "at least one message is required"))
	}
	t := turnsOf(in)
	if path != "/v1/messages" {
		n := 0
		for _, x := range t {
			n += 4 + len(x.Text)/4
		}
		return v.json(200, O{"input_tokens", n}, more...)
	}
	long := number(fmt.Sprint(in["max_tokens"]))
	if long < 1 {
		return fail(400, "invalid_request_error", "max_tokens: %s", pick(in["max_tokens"] == nil, "Field required", "must be greater than or equal to 1"))
	}
	s := v.talk("anthropic", hint(key), claudes[find(name)][0], t, long)
	o := claude(id[8:], claudes[find(name)][0], s, "msg_01")
	if in["stream"] == true {
		p := strings.SplitAfter(s.text, " ")
		return Answer{Code: 200, Head: append([]string{v.date(), "Content-Type: text/event-stream; charset=utf-8", "Cache-Control: no-cache"}, more...), Body: sse(claudeEvents(parse([]byte(compact(o))), p), true, "")}
	}
	return v.json(200, o, more...)
}
