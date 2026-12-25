package ai

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/mind"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

// lite is the proxy's side of the models: each answer has the fields that its provider sends, as LiteLLM 1.82.3 passes
// them on, and so has each error.
type lite struct {
	models []world.Proxied
}

const hosted = "hosted_vllm" // the provider that is this machine

// exceptions are LiteLLM's names for the providers in its errors.
var exceptions = map[string]string{hosted: "Hosted_vllmException", "openai": "OpenAIException", "anthropic": "AnthropicException", "gemini": "GeminiException", "xai": "XaiException", "deepseek": "DeepseekException", "mistral": "MistralException", "groq": "GroqException"}

func (l lite) find(name string) (world.Proxied, bool) {
	i := slices.IndexFunc(l.models, func(m world.Proxied) bool { return m.Name == name || m.Target == name })
	if i < 0 {
		return world.Proxied{}, false
	}
	return l.models[i], true
}

func (l lite) model(_ *web.Req, name string) (string, bool) {
	m, ok := l.find(name)
	return m.Name, ok
}

func (l lite) api() openai {
	return openai{model: l.model, fail: l.fail, prepare: l.prepare, provider: l.provider, heads: l.heads}
}

func (l lite) provider(model string) string { m, _ := l.find(model); return m.Provider }

// passed is an error of a provider as the proxy passes it on.
func passed(class, provider, model, msg string) string {
	twice := class
	switch provider {
	case "anthropic": // whose errors LiteLLM words itself
		return "litellm." + class + ": AnthropicException - " + msg + ". Received Model Group=" + model + "\nAvailable Model Group Fallbacks=None"
	case "gemini":
		twice = "litellm." + class
	}
	return "litellm." + class + ": " + twice + ": " + exceptions[provider] + " - " + msg + ". Received Model Group=" + model + "\nAvailable Model Group Fallbacks=None"
}

// busy says whether a provider has had enough of this customer at the moment, and how it says so. It depends on the
// clock alone: whoever tries again a few seconds later is served.
func (l lite) busy(r *web.Req, model string, tokens int) (msg string, yes bool) {
	const turn = 3 // seconds
	p := l.provider(model)
	if p == hosted || mind.Hash(r.M.Seed.Hex("litellm/busy", 16), p, strconv.FormatInt(r.Now.Unix()/turn, 10))%60 != 0 {
		return "", false
	}
	_, target, _ := strings.Cut(l.target(model), "/")
	limit := []int{30000, 200000, 450000, 800000}[r.M.Seed.Int("litellm/limit/"+p, 4)]
	want := tokens + 1024
	had := limit - rand.IntN(want) //nolint:gosec // not a secret
	raw := map[string]string{
		"openai": fmt.Sprintf("Rate limit reached for %s in organization org-%s on tokens per min (TPM): Limit %d, Used %d, Requested %d. Please try again in %.3fs. Visit https://platform.openai.com/account/rate-limits to learn more.",
			target, world.Token(r.M.Seed, "openai/org", alnum, 24), limit, had, want, float64(had+want-limit)/float64(limit)*60),
		"anthropic": fmt.Sprintf(`{"type":"error","error":{"type":"rate_limit_error","message":"This request would exceed your organization's rate limit of %s input tokens per minute (org: %s, model: %s). For details, refer to: https://docs.claude.com/en/api/rate-limits."},"request_id":"req_011C%s"}`, thousands(limit), r.M.Seed.UUID("anthropic/org"), target, web.RandomToken(20)),
		"gemini":    `{"error": {"code": 429, "message": "You exceeded your current quota, please check your plan and billing details.", "status": "RESOURCE_EXHAUSTED"}}`,
		"xai":       fmt.Sprintf(`{"code":"Some resource has been exhausted","error":"Too many requests for team %s and model %s. Your team's rate limit is: Requests per Minute (actual/limit): 480/480"}`, r.M.Seed.UUID("xai/team"), target),
		"mistral":   `{"object":"error","message":"Rate limit exceeded","type":"rate_limited","param":null,"code":"1300"}`,
		"groq":      fmt.Sprintf(`{"error":{"message":"Rate limit reached for model `+"`%s`"+` in organization org_01%s service tier on_demand on tokens per minute (TPM): Limit 12000, Used 11874, Requested %d. Please try again in 2.1s.","type":"tokens","code":"rate_limit_exceeded"}}`, target, strings.ToLower(world.Token(r.M.Seed, "groq/org", alnum, 24)), want),
		"deepseek":  `{"error":{"message":"Rate limit reached, please pace your requests","type":"rate_limit_error","param":null,"code":"rate_limit_error"}}`,
	}[p]
	return passed("RateLimitError", p, model, raw), true
}

func thousands(n int) string { return itoa(n/1000) + ",000" }

func (l lite) target(model string) string { m, _ := l.find(model); return m.Target }

// prepare sets how a provider's model behaves, and finds what it would refuse.
func (l lite) prepare(a *ask) *fault {
	r, p := a.r, l.provider(a.Model)
	a.args = web.Compact
	bad := func(code int, class, kind, msg string) *fault {
		return &fault{code, kind, passed(class, p, a.Model, msg), ""}
	}
	if p == hosted {
		a.args = web.Format{Comma: ", ", Colon: ": "}
		if !box.Answers(r.Deps, r.Sess.Src.Addr(), 8000, r.Now) {
			return bad(500, "InternalServerError", "None", "Connection error.")
		}
		if f := vllmPrepare(a); f != nil {
			return bad(400, "BadRequestError", "None", web.Compact.JSON(web.O{"error", web.O{"message", f.msg, "type", f.kind, "param", or(f.param), "code", f.code}}))
		}
		return nil
	}
	a.desk = &othersDesk
	a.pace(time.Duration((0.35+0.7*rand.Float64()+float64(a.tokens)/60000)*1e9), time.Duration((5+float64(mind.Hash(a.Model)%14))*1e6)) //nolint:gosec // jitter
	a.Thinks = strings.Contains(a.Model, "reasoner")
	if strings.Contains(a.Model, "embedding") {
		return bad(404, "NotFoundError", "None", "This is not a chat model and thus not supported in the v1/chat/completions endpoint. Did you mean to use v1/completions?")
	}
	if t, ok := number(a.in, "temperature"); ok && (t < 0 || t > 2) {
		says := pick(t < 0, "below minimum value. Expected a value >= 0", "above maximum value. Expected a value <= 2")
		return bad(400, "BadRequestError", "None", fmt.Sprintf("Invalid 'temperature': decimal %s, but got %s instead.", says, strconv.FormatFloat(t, 'f', -1, 64)))
	}
	if msg, yes := l.busy(r, a.Model, a.tokens); yes {
		a.outcome["provider"] = "busy"
		return &fault{429, "throttling_error", msg, ""}
	}
	return nil
}

func (l lite) fail(r *web.Req, code int, kind, msg, _ string) {
	var param any = "None"
	switch {
	case code == 404 && kind == "NotFoundError": // the proxy has no such model, which it finds before all else
		path := strings.TrimPrefix(r.URL.Path, "/v1")
		msg = "{'error': '" + path + ": Invalid model name passed in model=" + event.Cut(web.Str(r.In(), "model"), 256) + ". Call `/v1/models` to view available models for your key.'}"
		if strings.HasPrefix(path, "/images") {
			msg = "400: {'error': '/image/generations" + strings.TrimPrefix(msg, "{'error': '"+path)
		}
		code, kind = 400, "None"
	case strings.HasSuffix(msg, ": Field required"):
		field := strings.TrimSuffix(msg, ": Field required")
		if field == "input" {
			field = "input' and 'model"
		}
		code, kind, msg = 500, "None", "Router.acompletion() missing 1 required positional argument: '"+field+"'"
	case strings.HasPrefix(msg, "Invalid request body"):
		code, kind, msg = 400, "None", "Invalid JSON payload"
	case code == 429:
		param = nil
	case code == 503:
		msg = "litellm.ServiceUnavailableError: ServiceUnavailableError: " + msg
	}
	r.JSON(code, web.O{"error", web.O{"message", msg, "type", kind, "param", param, "code", itoa(code)}})
}

// heads are what the proxy says of a request in the headers of its answer.
func (l lite) heads(a *ask) {
	r, m := a.r, a.Model
	x, _ := l.find(m)
	base := map[string]string{"openai": "https://api.openai.com", "anthropic": "https://api.anthropic.com", "gemini": "https://generativelanguage.googleapis.com/v1beta/" + strings.Replace(x.Target, "gemini/", "models/", 1) + ":generateContent", "xai": "https://api.x.ai/v1", "deepseek": "https://api.deepseek.com/beta", "mistral": "https://api.mistral.ai/v1", "groq": "https://api.groq.com/openai/v1", hosted: x.Base}[x.Provider]
	spent := strconv.FormatFloat(a.cost(x), 'g', -1, 64)
	took := func(d time.Duration) string { return strconv.FormatFloat(float64(d.Microseconds())/1000, 'f', 3, 64) }
	for _, h := range [][2]string{{"x-litellm-model-id", liteModelID(r, m)}, {"x-litellm-model-api-base", base},
		{"x-litellm-response-cost", spent}, {"x-litellm-response-cost-original", spent}, {"x-litellm-response-cost-discount-amount", "0.0"}, {"x-litellm-response-cost-margin-amount", "0.0"}, {"x-litellm-response-cost-margin-percent", "0.0"},
		{"x-litellm-key-spend", "0.0"}, {"x-litellm-response-duration-ms", took(time.Since(a.start) + a.next*time.Duration(a.out()/len(a.says)))}, {"x-litellm-overhead-duration-ms", took(time.Duration(2e6 + rand.IntN(6e6)))}, //nolint:gosec // jitter
		{"x-litellm-callback-duration-ms", took(time.Duration(9e4 + rand.IntN(3e5)))}, {"x-litellm-model-group", m}, {"x-litellm-attempted-retries", "0"}, {"x-litellm-attempted-fallbacks", "0"}} { //nolint:gosec // jitter
		r.W.Set(h[0], h[1])
	}
}

func liteModelID(r *web.Req, name string) string { return r.M.Seed.Hex("litellm/"+name, 64) }

// cost is about what the provider asks for the tokens, in dollars. The model that runs here costs nothing.
func (a *ask) cost(m world.Proxied) float64 {
	if m.Provider == hosted {
		return 0
	}
	in, out := 1.25, 10.0 // a million
	for _, x := range []struct {
		name    string
		in, out float64
	}{{"opus", 5, 25}, {"sonnet", 3, 15}, {"haiku", 1, 5}, {"flash-lite", 0.1, 0.4}, {"flash", 0.3, 2.5}, {"nano", 0.05, 0.4}, {"gpt-4o-mini", 0.15, 0.6}, {"gpt-4.1-mini", 0.4, 1.6}, {"o4-mini", 1.1, 4.4}, {"mini", 0.25, 2}, {"gpt-4o", 2.5, 10}, {"gpt-4.1", 2, 8}, {"o3", 2, 8}, {"grok", 3, 15}, {"deepseek", 0.28, 0.42}, {"mistral-large", 0.5, 1.5}, {"mistral-small", 0.1, 0.3}, {"llama", 0.59, 0.79}} {
		if strings.Contains(m.Name, x.name) {
			in, out = x.in, x.out
			break
		}
	}
	return float64(int((float64(a.tokens)*in+float64(a.out())*out)*100)) / 1e8
}

// message is an answer in the fields that a provider's model comes with.
func (l lite) message(a *ask, s saying, calls web.A) web.O {
	var text any = s.Text
	if s.Text == "" && len(calls) > 0 {
		text = nil
	}
	m := web.O{"content", text, "role", "assistant"}
	if len(calls) > 0 {
		m = append(m, "tool_calls", calls, "function_call", nil)
	}
	thought := or(s.Thought)
	switch p := l.provider(a.Model); p {
	case hosted, "deepseek":
		extra := web.O{"refusal", nil}
		if s.Thought != "" {
			m = append(m, "reasoning_content", thought)
			extra = web.O{"reasoning", thought, "refusal", nil, "reasoning_content", thought}
			if p == "deepseek" {
				extra = web.O{"refusal", nil, "reasoning_content", thought}
			}
		}
		return append(m, "provider_specific_fields", extra)
	case "openai":
		return append(m, "provider_specific_fields", web.O{"refusal", nil}, "annotations", web.A{})
	case "xai":
		return append(m, "provider_specific_fields", web.O{"refusal", nil})
	case "anthropic":
		return append(m, "provider_specific_fields", web.O{"citations", nil, "thinking_blocks", nil})
	case "gemini":
		return append(m, "images", web.A{}, "thinking_blocks", web.A{}, "provider_specific_fields", nil)
	}
	return m
}

func (l lite) usage(a *ask) web.O {
	out, thought := a.out(), 0
	for _, s := range a.says {
		thought += s.musing
	}
	u := web.O{"completion_tokens", out, "prompt_tokens", a.tokens, "total_tokens", a.tokens + out}
	switch l.provider(a.Model) {
	case hosted:
		if reasons(a.Model) {
			u = append(u, "completion_tokens_details", web.O{"reasoning_tokens", thought})
		}
	case "openai", "xai":
		u = append(u, "completion_tokens_details", web.O{"accepted_prediction_tokens", 0, "audio_tokens", 0, "reasoning_tokens", 0, "rejected_prediction_tokens", 0}, "prompt_tokens_details", web.O{"audio_tokens", 0, "cached_tokens", 0})
	case "deepseek":
		u = append(u, "prompt_tokens_details", web.O{"cached_tokens", 0}, "prompt_cache_hit_tokens", 0, "prompt_cache_miss_tokens", a.tokens)
	case "anthropic":
		u = append(u, "completion_tokens_details", web.O{"reasoning_tokens", 0, "text_tokens", out}, "prompt_tokens_details", web.O{"cached_tokens", 0, "cache_creation_tokens", 0, "cache_creation_token_details", web.O{"ephemeral_5m_input_tokens", 0, "ephemeral_1h_input_tokens", 0}},
			"cache_creation_input_tokens", 0, "cache_read_input_tokens", 0)
	case "gemini":
		u = append(u, "completion_tokens_details", web.O{"text_tokens", out}, "prompt_tokens_details", web.O{"text_tokens", a.tokens})
	}
	return u
}

// ids are the names of an answer and of its calls, which are the provider's.
func (l lite) ids(a *ask) (id string, call func(i int, name string) string) {
	switch l.provider(a.Model) {
	case hosted:
		return "chatcmpl-" + web.RandomHex(16), func(i int, name string) string { return openai{}.callID(a, i, name) }
	case "anthropic":
		return "chatcmpl-" + web.UUID(), func(int, string) string { return "toolu_01" + web.RandomToken(22) }
	case "gemini":
		return web.RandomToken(22), func(int, string) string { return "call_" + web.RandomHex(14) }
	}
	return "chatcmpl-" + web.RandomToken(29), func(int, string) string { return "call_" + web.RandomToken(24) }
}

// mark is the fingerprint of the provider's system.
func (l lite) mark(r *web.Req, model string) (string, bool) {
	switch p := l.provider(model); p {
	case hosted:
		return fingerprint(r), true
	case "openai", "xai", "deepseek", "groq":
		return "fp_" + r.M.Seed.Hex("litellm/fp/"+model, 10), true
	}
	return "", false
}

func (l lite) chat(r *web.Req) {
	o := l.api()
	a := o.begin(r, func(in any) []mind.Turn { return mind.Messages(web.List(in, "messages")) })
	if a == nil {
		return
	}
	if len(a.Turns) == 0 {
		a.refuse("refused: no messages")
		l.fail(r, 500, "", "messages: Field required", "")
		return
	}
	in := a.in
	a.n = web.Int(in, 1, 1, maxSays, "n")
	leave, ok := o.ready(a)
	if !ok {
		return
	}
	defer leave()
	id, name := l.ids(a)
	now, p := r.Now.Unix(), l.provider(a.Model)
	tools := func(s saying, index bool) (out web.A) {
		for i, c := range s.Calls {
			v := web.O{"function", web.O{"arguments", a.args.JSON(c.Args), "name", c.Name}, "id", name(i, c.Name), "type", "function"}
			if index {
				v = append(v, "index", i)
			}
			out = append(out, v)
		}
		return out
	}
	if !web.Bool(in, "stream") {
		if !a.speak(nil) {
			return
		}
		var choices web.A
		for i, s := range a.says {
			c := web.O{"finish_reason", finish(a, s), "index", i, "message", l.message(a, s, tools(s, p == "anthropic" || p == "gemini"))}
			if web.Bool(in, "logprobs") {
				c = append(c, "logprobs", o.odds(a, s.pieces))
			}
			switch p {
			case hosted:
				c = append(c, "provider_specific_fields", web.O{"stop_reason", or(s.stopped), "token_ids", nil, "routed_experts", nil})
			case "openai", "xai", "deepseek":
				c = append(c, "provider_specific_fields", web.O{})
			}
			choices = append(choices, c)
		}
		v := web.O{"id", id, "created", now, "model", a.Model, "object", "chat.completion"}
		if f, has := l.mark(r, a.Model); has {
			v = append(v, "system_fingerprint", f)
		}
		v = append(v, "choices", choices, "usage", l.usage(a))
		switch p {
		case "openai":
			v = append(v, "service_tier", "default")
		case "gemini":
			v = append(v, "vertex_ai_grounding_metadata", web.A{}, "vertex_ai_url_context_metadata", web.A{}, "vertex_ai_safety_results", web.A{}, "vertex_ai_citation_metadata", web.A{})
		}
		r.JSON(200, v)
		return
	}
	calls := make([]web.A, len(a.says))
	for i, s := range a.says {
		calls[i] = tools(s, true)
	}
	chunk := func(choices web.A, more ...any) bool {
		v := web.O{"id", id, "created", now, "model", a.Model, "object", "chat.completion.chunk"}
		if f, has := l.mark(r, a.Model); has && p != hosted {
			v = append(v, "system_fingerprint", f)
		}
		return sse(r, append(append(v, "choices", choices), more...))
	}
	begun := make([]bool, len(a.says))
	ok = a.speak(func(i int, p piece, last bool) bool {
		d := web.O{}
		switch p.kind {
		case thinking:
			d = web.O{"reasoning_content", p.text}
		case saysText:
			d = web.O{"content", p.text}
		case names:
			c, _ := calls[i][p.call].(web.O)
			d = web.O{"tool_calls", web.A{web.O{"id", c.Get("id"), "function", web.O{"arguments", "", "name", p.text}, "type", "function", "index", p.call}}}
		case arguments:
			d = web.O{"tool_calls", web.A{web.O{"function", web.O{"arguments", p.text}, "type", "function", "index", p.call}}}
		}
		if len(d) > 0 {
			if !begun[i] {
				begun[i], d = true, append(d, "role", "assistant")
			}
			if !chunk(web.A{web.O{"index", i, "delta", d}}) {
				return false
			}
		}
		return !last || chunk(web.A{web.O{"finish_reason", finish(a, a.says[i]), "index", i, "delta", web.O{}}})
	})
	if !ok {
		return
	}
	if web.Bool(in, "stream_options", "include_usage") {
		chunk(web.A{web.O{"index", 0, "delta", web.O{}}}, "usage", l.usage(a))
	}
	r.Stream("", "data: [DONE]\n\n")
}

// complete is the older call. Only the model that runs here has it; for the others the proxy makes a conversation of
// it.
func (l lite) complete(r *web.Req) {
	o := l.api()
	a := o.begin(r, promptTurns)
	if a == nil {
		return
	}
	in := a.in
	if a.Turns, a.texts = nil, prompts(in); len(a.texts) == 0 {
		a.refuse("refused: no prompt")
		l.fail(r, 500, "", "prompt: Field required", "")
		return
	}
	a.n, a.echoes, a.tokens = web.Int(in, 1, 1, maxSays, "n"), web.Bool(in, "echo"), 0
	for _, t := range a.texts {
		a.tokens += max(1, mind.Count(r.Context(), a.Model, t))
	}
	if a.limit == 0 && l.provider(a.Model) == hosted {
		a.limit = 16
	}
	leave, ok := o.ready(a)
	if !ok {
		return
	}
	defer leave()
	id, now := "cmpl-"+web.RandomHex(16), r.Now.Unix()
	if web.Bool(in, "stream") {
		if a.speak(func(i int, p piece, last bool) bool {
			var end any
			if last {
				end = a.says[i].finish
			}
			return sse(r, web.O{"id", id, "object", "text_completion", "created", now, "model", a.Model, "choices", web.A{web.O{"text", p.text, "index", i, "logprobs", nil, "finish_reason", end}}})
		}) {
			r.Stream("", "data: [DONE]\n\n")
		}
		return
	}
	if !a.speak(nil) {
		return
	}
	var choices web.A
	for i, s := range a.says {
		choices = append(choices, web.O{"finish_reason", s.finish, "index", i, "logprobs", nil, "text", s.Text})
	}
	r.JSON(200, web.O{"id", id, "object", "text_completion", "created", now, "model", a.Model, "choices", choices, "usage", l.usage(a)})
}

// count is the calls that count tokens: the proxy's own, and Anthropic's.
func (l lite) count(r *web.Req) {
	in := parsed(r)
	turns := anthropicTurns(in)
	if s := web.Str(in, "prompt"); s != "" {
		turns = append(turns, mind.Turn{Role: "user", Text: s})
	}
	name, ok := l.model(r, web.Str(in, "model"))
	a := newAsk(r, name, turns, in)
	if !ok {
		a.refuse("no such model")
		l.fail(r, 404, "NotFoundError", "", "")
		return
	}
	a.note("counted")
	if strings.HasSuffix(r.URL.Path, "/count_tokens") {
		r.JSON(200, web.O{"input_tokens", a.tokens})
		return
	}
	_, used, _ := strings.Cut(l.target(name), "/")
	r.JSON(200, web.O{"total_tokens", a.tokens, "request_model", name, "model_used", used, "tokenizer_type", "openai_tokenizer", "original_response", nil, "error", false, "error_message", nil, "status_code", nil})
}

// embed answers for the models that make embeddings.
func (l lite) embed(r *web.Req) {
	in := parsed(r)
	texts := web.Strs(in, "input")
	m, ok := l.find(web.Str(in, "model"))
	n := 0
	for _, t := range texts {
		n += max(1, mind.Count(r.Context(), web.Str(in, "model"), t))
	}
	switch {
	case !ok:
		noteEmbedding(r, "", texts, n, "no such model")
		l.fail(r, 404, "NotFoundError", "", "")
		return
	case !strings.Contains(m.Name, "embedding"):
		noteEmbedding(r, m.Name, texts, n, "refused: it makes none")
		l.fail(r, 400, "None", passed("BadRequestError", m.Provider, m.Name, pick(m.Provider == "openai", "You are not allowed to generate embeddings from this model", `{"error":{"message":"Not Found","type":"Not Found","param":null,"code":404}}`)), "")
		return
	case len(texts) == 0 || len(texts) > maxInputs:
		noteEmbedding(r, m.Name, texts[:min(len(texts), 1)], n, "refused: no input")
		l.fail(r, 400, "None", passed("BadRequestError", m.Provider, m.Name, "'$.input' is invalid. Please check the API reference: https://platform.openai.com/docs/api-reference."), "")
		return
	}
	noteEmbedding(r, m.Name, texts, n, "answered")
	if !r.Work(300 * time.Millisecond) {
		return
	}
	width := pick(strings.Contains(m.Name, "large"), 3072, 1536)
	var data web.A
	for i, t := range texts {
		if budget.Rest(r.Context()) != nil || !r.Hold(max(24*width, 64<<10)) {
			r.W.Abort(budget.ErrSpent)
			return
		}
		v := mind.Vector(m.Target+"\x00"+t, width)
		if short := web.Int(in, 0, 1, width, "dimensions"); short > 0 {
			v = mind.Shorter(v, short)
		}
		data = append(data, web.O{"embedding", embedding(in, v), "index", i, "object", "embedding"})
	}
	r.JSON(200, web.O{"model", m.Name, "data", data, "object", "list", "usage", web.O{"completion_tokens", 0, "prompt_tokens", n, "total_tokens", n, "completion_tokens_details", nil, "prompt_tokens_details", nil}})
}

// draw is asked for pictures, which none of the models here makes. The prompt is kept.
func (l lite) draw(r *web.Req) {
	in := parsed(r)
	m, ok := l.find(web.Str(in, "model"))
	a := newAsk(r, m.Name, []mind.Turn{{Role: "user", Text: web.Str(in, "prompt")}}, in)
	a.outcome["picture"] = true
	if !ok {
		a.refuse("no such model")
		l.fail(r, 404, "NotFoundError", "", "")
		return
	}
	a.refuse("refused: it makes no pictures")
	l.fail(r, 400, "None", passed("BadRequestError", m.Provider, m.Name, "Invalid value: '"+m.Name+"'. Value must be 'dall-e-2', 'dall-e-3', 'gpt-image-1', 'gpt-image-1-mini', 'gpt-image-1.5', or 'gpt-image-2'."), "")
}
