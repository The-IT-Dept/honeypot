package accounts

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"
	"math/rand/v2"
	"net/http"
	"slices"
	"strings"

	"github.com/the-it-dept/honeypot/internal/services/ai/mind"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/world"
)

// This file is OpenAI's API, which nearly all of the others have copied, each with something of its own in the answers.

// openRoute finds what answers a path of that API, after what it begins with.
func (c *llm) openRoute(s string) func() Answer {
	has := func(what string) bool { return slices.Contains(strings.Fields(c.p.has), what) }
	post := func(do func() Answer) func() Answer {
		if c.q.Method == http.MethodPost {
			return do
		}
		return func() Answer { return c.fail("method") }
	}
	switch {
	case s == "models" && c.p.name != "perplexity":
		return c.models
	case strings.HasPrefix(s, "models/") && c.p.name != "perplexity":
		return func() Answer { return c.oneModel(s[7:]) }
	case s == "chat/completions" && has("chat"):
		return post(func() Answer { return c.chat("chat") })
	case s == "completions" && has("old"):
		return post(func() Answer { return c.chat("old") })
	case s == "responses" && has("responses"):
		return post(func() Answer { return c.chat("responses") })
	case s == "embeddings" && has("embed"):
		return post(c.embed)
	case s == "images/generations" && has("image"), c.p.name == "openai" && slices.Contains([]string{"audio/speech", "audio/transcriptions", "videos"}, s):
		return post(func() Answer {
			c.read()
			return c.fail("verify")
		})
	}
	if c.p.name != "openai" {
		return nil
	}
	switch {
	case s == "me":
		return c.me
	case s == "moderations":
		return post(c.moderate)
	case strings.HasPrefix(s, "organization/"), strings.HasPrefix(s, "dashboard/"), s == "usage", s == "fine_tuning/jobs", s == "files", s == "batches", s == "assistants", s == "vector_stores":
		return func() Answer {
			return c.fail("scope", "what", map[bool]string{true: "api.usage.read", false: "api." + strings.ReplaceAll(s, "/", ".") + ".read"}[strings.HasPrefix(s, "organization/") || strings.HasPrefix(s, "dashboard/")])
		}
	}
	return nil
}

func (c *llm) me() Answer {
	c.note("me", "ok")
	org := O{"object", "organization", "id", "org-" + world.Token(c.M.Seed, "openai/orgid", letters, 24), "title", c.M.Story.Organisation, "role", "owner"}
	return c.made(200, indented, O{"object", "user", "id", c.organisation(), "email", world.Staff(c.M)[1] + "@" + c.M.Domain, "name", c.M.Story.People[0].Name(), "orgs", O{"object", "list", "data", A{org}}})
}

func (c *llm) moderate() Answer {
	c.note("moderations", "ok")
	kinds := strings.Fields("harassment harassment/threatening sexual hate hate/threatening illicit illicit/violent self-harm/intent self-harm/instructions self-harm sexual/minors violence violence/graphic")
	flags, scores := O{}, O{}
	for _, k := range kinds {
		flags, scores = append(flags, k, false), append(scores, k, float64(rand.IntN(9000))/1e7) //nolint:gosec // not a secret
	}
	return c.made(200, indented, O{"id", "modr-" + web.RandomHex(16), "model", "omni-moderation-latest", "results", A{O{"flagged", false, "categories", flags, "category_scores", scores}}})
}

// entry is a model in the list of a company.
func (c *llm) entry(o ware) O {
	at := o.made.Unix() + int64(mind.Hash(o.id)%80_000) //nolint:gosec // small
	owner, _, _ := strings.Cut(o.id, "/")
	switch c.p.name {
	case "openai", "azure":
		return O{"id", o.id, "object", "model", "created", at, "owned_by", pick(o.made.Year() < 2024, "openai-internal", "system")}
	case "groq":
		return O{"id", o.id, "object", "model", "created", at, "owned_by", o.name, "active", true, "context_window", o.room, "public_apps", nil, "max_completion_tokens", o.out}
	case "mistral":
		sees := !strings.Contains(o.id, "codestral") && o.kind == ""
		return O{"id", o.id, "object", "model", "created", c.Now.Unix(), "owned_by", "mistralai", "capabilities", O{"completion_chat", o.kind == "", "completion_fim", strings.Contains(o.id, "codestral"), "function_calling", o.kind == "", "fine_tuning", false, "vision", sees, "classification", false}, "name", strings.TrimSuffix(o.id, "-latest"), "description", "Official " + o.id + " Mistral AI model", "max_context_length", o.room, "aliases", A{}, "deprecation", nil, "deprecation_replacement_model", nil, "default_model_temperature", 0.3, "type", "base"}
	case "deepseek":
		in, efforts := A{"text"}, A{"low", "high", "max"}
		if o.id == "deepseek-flash" {
			in = A{"text", "image"}
		}
		return O{"id", o.id, "object", "model", "owned_by", "deepseek", "name", o.name, "context_window", o.room, "max_output_tokens", o.out, "input_modalities", in, "output_modalities", A{"text"}, "effort", O{"supported_levels", efforts, "default_level", "high"}}
	case "openrouter":
		price := func(f float64) string {
			return strings.TrimRight(strings.TrimRight(fmt.Sprintf("%.10f", f/1e6), "0"), ".")
		}
		return O{"id", o.id, "canonical_slug", o.id + "-" + o.made.Format("20060102"), "hugging_face_id", nil, "name", o.name, "created", at, "context_length", o.room, "architecture", O{"modality", "text->text", "input_modalities", A{"text"}, "output_modalities", A{"text"}, "tokenizer", "Other", "instruct_type", nil}, "pricing", O{"prompt", price(o.in), "completion", price(o.says)}, "top_provider", O{"context_length", o.room, "max_completion_tokens", pick[any](o.out > 0, o.out, nil), "is_moderated", owner == "openai" || owner == "anthropic"}, "per_request_limits", nil, "supported_parameters", A{"max_tokens", "response_format", "stop", "temperature", "tool_choice", "tools", "top_p"}}
	case "together":
		return O{"id", o.id, "object", "model", "created", at, "type", pick(o.kind == "embed", "embedding", "chat"), "running", false, "display_name", o.name, "organization", owner, "link", "https://huggingface.co/" + o.id, "context_length", o.room, "config", O{"chat_template", nil, "stop", A{}, "bos_token", nil, "eos_token", nil}, "pricing", O{"hourly", 0, "input", o.in, "output", o.says, "base", 0, "finetune", 0}}
	case "fireworks":
		return O{"id", o.id, "object", "model", "owned_by", "fireworks", "created", at, "kind", "HF_BASE_MODEL", "supports_chat", true, "supports_image_input", false, "supports_tools", true, "context_length", o.room}
	case "moonshot":
		return O{"id", o.id, "object", "model", "created", at, "owned_by", "moonshot", "context_length", o.room, "supports_image_in", true, "supports_video_in", false, "supports_reasoning", true}
	case "huggingface":
		return O{"id", o.id, "object", "model", "created", at, "owned_by", owner, "architecture", O{"input_modalities", A{"text"}, "output_modalities", A{"text"}}, "providers", A{O{"provider", pickBy(o.id, "together", "fireworks-ai", "novita", "deepinfra"), "status", "live", "context_length", o.room, "pricing", O{"input", o.in, "output", o.says}, "supports_tools", true, "supports_structured_output", true, "is_model_author", false}}}
	case "gemini":
		return O{"id", "models/" + o.id, "object", "model", "owned_by", "google", "display_name", o.name}
	}
	return O{"id", o.id, "object", "model", "created", at, "owned_by", map[string]string{"xai": "xai", "cerebras": "Cerebras", "dashscope": "system", "cohere": "cohere"}[c.p.name]}
}

// pickBy is one of several, always the same one for a name.
func pickBy(name string, l ...string) string { return l[mind.Hash(name)%uint64(len(l))] }

// form is how a company writes its JSON.
func (c *llm) form() web.Format {
	switch c.p.name {
	case "openai":
		return web.Format{Comma: ",", Colon: ": ", Indent: "  ", End: "\n"}
	case "groq", "perplexity":
		return web.GoLine
	}
	return web.Compact
}

func (c *llm) models() Answer {
	c.note("models", "ok")
	l := A{}
	for _, o := range c.offered() {
		l = append(l, c.entry(o))
		if c.p.name == "openai" && snapshotOf(o.id) != o.id {
			x := o
			x.id = snapshotOf(o.id)
			l = append(l, c.entry(x))
		}
	}
	if c.p.name == "together" { // which gives the bare list
		return c.made(200, web.Compact, l)
	}
	if c.p.name == "openrouter" {
		return c.made(200, web.Compact, O{"data", l})
	}
	return c.made(200, pick(c.p.name == "openai", web.Format{Comma: ",", Colon: ": ", Indent: "  "}, c.form()), O{"object", "list", "data", l})
}

func (c *llm) oneModel(name string) Answer {
	c.asked = name
	o, ok := c.find(name)
	if !ok {
		return c.fail("unknown")
	}
	c.note("models", "ok")
	if snapshots[name] != "" {
		o.id = name
	}
	return c.made(200, c.form(), c.entry(o))
}

// newer reports whether a model of OpenAI's is one of those that think, and take less from a client.
func newer(id string) bool { return strings.HasPrefix(id, "gpt-5") || strings.HasPrefix(id, "gpt-6") }

// checked finds what is wrong with a request for an answer, before a model is asked.
func (c *llm) checked(kind string) (a Answer, bad bool) {
	c.read()
	in := c.in
	_, whole := in.(web.O)
	switch {
	case !whole:
		return c.fail("json"), true
	case c.asked == "":
		return c.fail("model"), true
	}
	o, ok := c.find(c.asked)
	if !ok {
		return c.fail("unknown"), true
	}
	c.model = o
	if o.kind != "" {
		return c.fail("kind"), true
	}
	if len(c.ask.Turns) == 0 {
		return c.fail("messages", "what", map[string]string{"chat": "messages", "old": "prompt", "responses": "input"}[kind]), true
	}
	if c.p.name == "openai" || c.p.name == "azure" {
		if heat, _ := web.At(in, "temperature").(json.Number); newer(o.id) && heat != "" && !slices.Contains([]string{"1", "1.0"}, heat.String()) {
			return c.fail("heat", "what", clipped(heat.String(), 20)), true
		}
		if kind == "chat" && newer(o.id) && web.At(in, "max_tokens") != nil {
			return c.fail("max"), true
		}
	}
	if i := picture(in); i >= 0 {
		return c.fail("image", "at", i), true
	}
	if why := c.allowed(); why != "" {
		return c.fail(why), true
	}
	return a, false
}

// chat answers /chat/completions, the older /completions, and the newer /responses.
func (c *llm) chat(kind string) Answer {
	if a, bad := c.checked(kind); bad {
		return a
	}
	in := c.in
	long := 0
	for _, k := range []string{"max_tokens", "max_completion_tokens", "max_output_tokens"} {
		long = max(long, web.Int(in, 0, 0, 1<<24, k))
	}
	s := c.answered(long, web.Strs(in, "stop")...)
	if kind == "responses" {
		return c.response(s)
	}
	first, rest := c.takes(s.in, s.out)
	name := c.model.id
	switch c.p.name {
	case "openai", "azure":
		name = pick(snapshots[c.asked] != "", c.asked, snapshotOf(name))
	case "huggingface", "cohere", "mistral":
		name = c.asked
	}
	id, at, why := c.chatID(), c.Now.Unix(), s.why()
	head := func(object string) O {
		o := O{"id", id, "object", object, "created", at, "model", name}
		if c.p.name == "openrouter" {
			o = O{"id", id, "provider", c.maker(), "model", name, "object", object, "created", at}
		}
		return o
	}
	print := "fp_" + c.M.Seed.Hex("models/print/"+c.p.name+c.model.id, 10)
	tail := func(o O) O {
		switch c.p.name {
		case "openai":
			return append(o, "service_tier", "default", "system_fingerprint", pick[any](newer(c.model.id), nil, print))
		case "azure", "xai":
			return append(o, "system_fingerprint", print)
		case "deepseek":
			return append(o, "system_fingerprint", print+"_prod0820_fp8_kvcache")
		case "cerebras":
			return append(o, "system_fingerprint", print, "time_info", O{"queue_time", 0.0002, "prompt_time", 0.0011, "completion_time", rest.Seconds(), "total_time", (first + rest).Seconds(), "created", float64(c.Now.UnixMicro()) / 1e6})
		case "groq":
			return append(o, "usage_breakdown", nil, "system_fingerprint", print, "x_groq", O{"id", c.id}, "service_tier", "on_demand")
		case "perplexity":
			return append(o, "citations", A{}, "search_results", A{})
		}
		return o
	}
	usage := c.usage(s, first.Seconds(), rest.Seconds())
	calls := A{}
	for i, k := range s.calls {
		x := O{"id", c.callID(), "type", "function", "function", O{"name", k.Name, "arguments", web.Compact.JSON(k.Args)}}
		if c.p.name == "mistral" || c.p.name == "deepseek" || c.p.name == "openrouter" {
			x = append(x, "index", i)
		}
		calls = append(calls, x)
	}
	if web.Bool(in, "stream") {
		return c.chunks(kind, head, tail, usage, s, calls)
	}
	var choice O
	if kind == "old" {
		choice = O{"text", s.text, "index", 0, "logprobs", nil, "finish_reason", why}
	} else {
		m := O{"role", "assistant", "content", pick[any](s.text == "" && len(calls) > 0, nil, s.text)}
		if len(calls) > 0 {
			m = append(m, "tool_calls", calls)
		} else if c.p.name == "mistral" {
			m = O{"role", "assistant", "tool_calls", nil, "content", s.text}
		}
		if c.p.name == "openai" || c.p.name == "azure" || c.p.name == "openrouter" || c.p.name == "xai" {
			m = append(m, "refusal", nil)
		}
		if c.p.name == "openai" || c.p.name == "azure" {
			m = append(m, "annotations", A{})
		}
		choice = O{"index", 0, "message", m, "logprobs", nil, "finish_reason", why}
		switch c.p.name {
		case "openrouter":
			choice = O{"logprobs", nil, "finish_reason", why, "native_finish_reason", why, "index", 0, "message", append(m, "reasoning", nil)}
		case "mistral", "gemini", "moonshot", "cohere":
			choice = O{"index", 0, "finish_reason", why, "message", m}
		case "perplexity":
			choice = O{"index", 0, "finish_reason", why, "message", m, "delta", O{"role", "assistant", "content", ""}}
		}
	}
	o := append(head(pick(kind == "old", "text_completion", "chat.completion")), "choices", A{choice}, "usage", usage)
	a := c.made(200, c.form(), tail(o))
	a.Wait = min(first+rest, 11_500_000_000)
	return a
}

// maker is who runs a model for OpenRouter.
func (c *llm) maker() string {
	owner, _, _ := strings.Cut(c.model.id, "/")
	if s := map[string]string{"openai": "OpenAI", "anthropic": "Anthropic", "google": "Google", "x-ai": "xAI", "deepseek": "DeepSeek", "mistralai": "Mistral", "moonshotai": "Moonshot AI", "qwen": "Alibaba", "cohere": "Cohere", "perplexity": "Perplexity"}[owner]; s != "" {
		return s
	}
	return pickBy(c.model.id, "DeepInfra", "Together", "Novita", "Fireworks")
}

func (c *llm) chatID() string {
	switch c.p.name {
	case "openai", "azure":
		return "chatcmpl-" + some(letters, 29)
	case "openrouter":
		c.id = fmt.Sprintf("gen-%d-%s", c.Now.Unix(), some(letters, 20))
		return c.id
	case "mistral":
		return web.RandomHex(16)
	case "deepseek", "perplexity", "xai", "cohere":
		return web.UUID()
	case "gemini":
		return some(letters+"_-", 22)
	case "moonshot":
		return "chatcmpl-" + web.RandomHex(12)
	case "fireworks":
		c.id = "chatcmpl-" + web.RandomHex(16)
		return c.id
	case "together":
		return some(letters, 7) + "-" + some(letters, 6) + "-" + some("0123456789abcdef", 16)
	}
	return "chatcmpl-" + web.UUID()
}

func (c *llm) callID() string {
	switch c.p.name {
	case "mistral":
		return some(letters, 9)
	case "groq":
		return "fc_" + web.UUID()
	case "deepseek":
		return "call_00_" + some(letters, 24)
	}
	return "call_" + some(letters, 24)
}

// usage is what an answer took, with what each company tells of it.
func (c *llm) usage(s said, first, rest float64) O {
	u := O{"prompt_tokens", s.in, "completion_tokens", s.out, "total_tokens", s.in + s.out}
	round := func(f float64) float64 { return math.Round(f*1e9) / 1e9 }
	switch c.p.name {
	case "openai", "azure", "xai", "openrouter":
		u = append(u, "prompt_tokens_details", O{"cached_tokens", 0, "audio_tokens", 0}, "completion_tokens_details", O{"reasoning_tokens", 0, "audio_tokens", 0, "accepted_prediction_tokens", 0, "rejected_prediction_tokens", 0})
		if c.p.name == "xai" {
			u = append(u, "num_sources_used", 0)
		}
		if c.p.name == "openrouter" {
			u = append(u, "cost", round((float64(s.in)*c.model.in+float64(s.out)*c.model.says)/1e6), "is_byok", false)
		}
	case "groq":
		u = O{"queue_time", round(0.02 + rand.Float64()/10), "prompt_tokens", s.in, "prompt_time", round(first / 40), "completion_tokens", s.out, "completion_time", round(rest), "total_tokens", s.in + s.out, "total_time", round(first/40 + rest)} //nolint:gosec // not a secret
	case "mistral":
		u = O{"prompt_tokens", s.in, "total_tokens", s.in + s.out, "completion_tokens", s.out, "num_cached_tokens", 0}
	case "deepseek":
		u = append(u, "prompt_tokens_details", O{"cached_tokens", 0}, "prompt_cache_hit_tokens", 0, "prompt_cache_miss_tokens", s.in)
	case "perplexity":
		u = append(u, "search_context_size", "low", "cost", O{"input_tokens_cost", round(float64(s.in) * c.model.in / 1e6), "output_tokens_cost", round(float64(s.out) * c.model.says / 1e6), "request_cost", 0.005, "total_cost", round(0.005 + (float64(s.in)*c.model.in+float64(s.out)*c.model.says)/1e6)})
	case "dashscope":
		u = append(u, "prompt_tokens_details", O{"cached_tokens", 0})
	}
	return u
}

// sse writes events. The first of a pair is the name of the event, or "" for none.
func sse(l []O, end string) []byte {
	var b strings.Builder
	for _, e := range l {
		if e[0] != "" {
			fmt.Fprintf(&b, "event: %s\n", e[0])
		}
		b.WriteString("data: " + web.Compact.JSON(e[1]) + "\n\n")
	}
	return []byte(b.String() + end)
}

// parts are the pieces that an answer is sent in: the tokens, some together when there are very many.
func (s said) parts(most int) []string {
	if len(s.pieces) <= most {
		return s.pieces
	}
	n := (len(s.pieces) + most - 1) / most
	var l []string
	for i := 0; i < len(s.pieces); i += n {
		l = append(l, strings.Join(s.pieces[i:min(len(s.pieces), i+n)], ""))
	}
	return l
}

func (c *llm) chunks(kind string, head func(string) O, tail func(O) O, usage O, s said, calls A) Answer {
	object := pick(kind == "old", "text_completion", "chat.completion.chunk")
	base := head(object)
	asked := web.Bool(c.in, "stream_options", "include_usage")
	chunk := func(delta O, why any) O {
		x := O{"index", 0, "delta", delta, "logprobs", nil, "finish_reason", why}
		if kind == "old" {
			x = O{"text", pick[any](delta.Get("content") == nil, "", delta.Get("content")), "index", 0, "logprobs", nil, "finish_reason", why}
		}
		o := slices.Clone(base)
		switch c.p.name {
		case "openai":
			o = append(o, "service_tier", "default", "system_fingerprint", tail(O{}).Get("system_fingerprint"), "choices", A{x})
			if asked {
				o = append(o, "usage", nil)
			}
		case "openrouter", "mistral":
			o = append(o, "choices", A{x})
		default:
			o = append(o, "choices", A{x})
			if p := tail(O{}).Get("system_fingerprint"); p != nil {
				o = append(o, "system_fingerprint", p)
			}
		}
		return O{"", o}
	}
	first := O{"role", "assistant", "content", pick[any](len(calls) > 0 && s.text == "", nil, "")}
	if c.p.name == "openai" || c.p.name == "azure" {
		first = append(first, "refusal", nil)
	}
	l := []O{chunk(first, nil)}
	for _, p := range s.parts(2000) {
		l = append(l, chunk(O{"content", p}, nil))
	}
	for i, x := range calls {
		k := x.(O)
		f := k.Get("function").(O)
		args, _ := f.Get("arguments").(string)
		l = append(l, chunk(O{"tool_calls", A{O{"index", i, "id", k.Get("id"), "type", "function", "function", O{"name", f.Get("name"), "arguments", ""}}}}, nil))
		for len(args) > 0 {
			n := min(len(args), 24)
			for n < len(args) && args[n]&0xc0 == 0x80 {
				n++
			}
			l = append(l, chunk(O{"tool_calls", A{O{"index", i, "function", O{"arguments", args[:n]}}}}, nil))
			args = args[n:]
		}
	}
	last := chunk(O{}, s.why())
	always := !slices.Contains([]string{"openai", "azure", "gemini", "dashscope", "together", "fireworks", "huggingface"}, c.p.name)
	if always {
		last[1] = append(last[1].(O), "usage", usage)
		if c.p.name == "groq" {
			last[1] = append(last[1].(O), "x_groq", O{"id", c.id, "usage", usage})
		}
	}
	l = append(l, last)
	if asked && !always {
		l = append(l, O{"", append(append(slices.Clone(base), pick(c.p.name == "openai", O{"service_tier", "default", "system_fingerprint", tail(O{}).Get("system_fingerprint")}, O{})...), "choices", A{}, "usage", usage)})
	}
	return c.told(sse(l, "data: [DONE]\n\n"), s.in, s.out)
}

// response is an answer of the newer API, whose stream tells of each part when it begins, grows and ends.
func (c *llm) response(s said) Answer {
	id := "resp_" + web.RandomHex(25)
	name := pick(snapshots[c.asked] != "", c.asked, snapshotOf(c.model.id))
	out := A{}
	if s.text != "" || len(s.calls) == 0 {
		out = append(out, O{"id", "msg_" + web.RandomHex(25), "type", "message", "status", "completed", "content", A{O{"type", "output_text", "annotations", A{}, "logprobs", A{}, "text", s.text}}, "role", "assistant"})
	}
	for _, k := range s.calls {
		out = append(out, O{"id", "fc_" + web.RandomHex(25), "type", "function_call", "status", "completed", "arguments", web.Compact.JSON(k.Args), "call_id", c.callID(), "name", k.Name})
	}
	given := func(k string, def any) any {
		if v := web.At(c.in, k); v != nil {
			return v
		}
		return def
	}
	whole := func(status string, out A, usage any) O {
		var why any
		if status == "incomplete" {
			why = O{"reason", "max_output_tokens"}
		}
		return O{"id", id, "object", "response", "created_at", c.Now.Unix(), "status", status, "background", false, "error", nil, "incomplete_details", why, "instructions", given("instructions", nil), "max_output_tokens", given("max_output_tokens", nil), "max_tool_calls", nil, "model", name, "output", out, "parallel_tool_calls", given("parallel_tool_calls", true), "previous_response_id", nil, "prompt_cache_key", nil, "reasoning", O{"effort", pick[any](newer(c.model.id), "medium", nil), "summary", nil}, "safety_identifier", nil, "service_tier", "default", "store", given("store", true), "temperature", given("temperature", json.Number("1.0")), "text", O{"format", O{"type", "text"}, "verbosity", "medium"}, "tool_choice", given("tool_choice", "auto"), "tools", given("tools", A{}), "top_logprobs", 0, "top_p", given("top_p", json.Number("1.0")), "truncation", "disabled", "usage", usage, "user", nil, "metadata", given("metadata", O{})}
	}
	usage := O{"input_tokens", s.in, "input_tokens_details", O{"cached_tokens", 0}, "output_tokens", s.out, "output_tokens_details", O{"reasoning_tokens", 0}, "total_tokens", s.in + s.out}
	end := pick(s.stop, "incomplete", "completed")
	if !web.Bool(c.in, "stream") {
		a := c.made(200, c.form(), whole(end, out, usage))
		first, rest := c.takes(s.in, s.out)
		a.Wait = min(first+rest, 11_500_000_000)
		return a
	}
	var l []O
	send := func(kind string, kv ...any) {
		l = append(l, O{"response." + kind, append(O{"type", "response." + kind, "sequence_number", len(l)}, kv...)})
	}
	begun := whole("in_progress", A{}, nil)
	send("created", "response", begun)
	send("in_progress", "response", begun)
	for i, v := range out {
		x := v.(O)
		item, _ := x.Get("id").(string)
		if x.Get("type") == "message" {
			part := func(t string) O { return O{"type", "output_text", "annotations", A{}, "logprobs", A{}, "text", t} }
			send("output_item.added", "output_index", i, "item", O{"id", item, "type", "message", "status", "in_progress", "content", A{}, "role", "assistant"})
			send("content_part.added", "item_id", item, "output_index", i, "content_index", 0, "part", part(""))
			for _, p := range s.parts(1000) {
				send("output_text.delta", "item_id", item, "output_index", i, "content_index", 0, "delta", p, "logprobs", A{}, "obfuscation", some(letters, max(1, 16-len(p))))
			}
			send("output_text.done", "item_id", item, "output_index", i, "content_index", 0, "text", s.text, "logprobs", A{})
			send("content_part.done", "item_id", item, "output_index", i, "content_index", 0, "part", part(s.text))
		} else {
			send("output_item.added", "output_index", i, "item", O{"id", item, "type", "function_call", "status", "in_progress", "arguments", "", "call_id", x.Get("call_id"), "name", x.Get("name")})
			send("function_call_arguments.delta", "item_id", item, "output_index", i, "delta", x.Get("arguments"), "obfuscation", some(letters, 8))
			send("function_call_arguments.done", "item_id", item, "output_index", i, "arguments", x.Get("arguments"))
		}
		send("output_item.done", "output_index", i, "item", x)
	}
	send(end, "response", whole(end, out, usage))
	return c.told(sse(l, ""), s.in, s.out)
}

// maxFloats bounds what the embeddings of one request take.
const maxFloats = 200_000

func (c *llm) embed() Answer {
	c.read()
	if _, ok := c.in.(web.O); !ok {
		return c.fail("json")
	}
	if c.asked == "" {
		return c.fail("model")
	}
	o, ok := c.find(c.asked)
	if !ok || o.kind != "embed" {
		return c.fail("unknown")
	}
	c.model = o
	texts := web.Strs(c.in, "input")
	if n := len(web.List(c.in, "input")); len(texts) == 0 && n > 0 { // the numbers of tokens
		texts = []string{web.Compact.JSON(web.At(c.in, "input"))}
	}
	if len(texts) == 0 {
		return c.fail("messages", "what", "input")
	}
	size := web.Int(c.in, widthOf(o.id), 1, 4096, "dimensions")
	if len(web.List(c.in, "input")) > 2048 || len(texts)*size > maxFloats {
		return c.fail("many")
	}
	if why := c.allowed(); why != "" {
		return c.fail(why)
	}
	l, n := A{}, 0
	for i, t := range texts {
		n += 1 + len(t)/4
		l = append(l, O{"object", "embedding", "index", i, "embedding", floats(mind.Vector(t[:min(len(t), 32<<10)], size), web.Str(c.in, "encoding_format") == "base64")})
	}
	c.spend(n, 0)
	c.note("embeddings", "ok", "model", o.id, "texts", len(texts), "first", texts[0])
	return c.made(200, c.form(), O{"object", "list", "data", l, "model", o.id, "usage", O{"prompt_tokens", n, "total_tokens", n}})
}

// widthOf is how many numbers a model makes of a text.
func widthOf(id string) int {
	for _, x := range []struct {
		in string
		n  int
	}{{"3-large", 3072}, {"text-embedding", 1536}, {"gemini-embedding", 3072}, {"embed-v", 1536}, {"embed-", 1024}, {"codestral-embed", 1536}} {
		if strings.Contains(id, x.in) {
			return x.n
		}
	}
	return 1024
}

// floats is a vector as numbers of eight digits, or as the bytes of single ones, which OpenAI's own client asks for.
func floats(v []float64, packed bool) any {
	if packed {
		b := make([]byte, 0, 4*len(v))
		for _, f := range v {
			b = binary.LittleEndian.AppendUint32(b, math.Float32bits(float32(f)))
		}
		return base64.StdEncoding.EncodeToString(b)
	}
	l := make(A, len(v))
	for i, f := range v {
		l[i] = math.Round(f*1e8) / 1e8
	}
	return l
}
