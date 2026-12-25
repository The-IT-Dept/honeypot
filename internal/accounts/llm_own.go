package accounts

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/ai/mind"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/world"
)

// This file is what some companies have in a shape of their own, and what they say of an account: that is what a stolen
// key is tried with first.

func (c *llm) nativeRoute() func() Answer {
	get, post := c.q.Method == http.MethodGet || c.q.Method == http.MethodHead, c.q.Method == http.MethodPost
	tell := func(what string, o func() O) func() Answer {
		return func() Answer {
			c.note(what, "ok")
			return c.made(200, c.form(), o())
		}
	}
	left := func() float64 { return max(0, c.allowance()-c.use.Spent) }
	switch c.p.name + " " + c.path {
	case "openrouter /api/v1/key", "openrouter /api/v1/auth/key":
		if get {
			return tell("key", func() O {
				used := c.use.Spent + float64(c.M.Seed.Int("openrouter/used", 9000))/100
				return O{"data", O{"label", c.key[:12] + "..." + c.key[len(c.key)-3:], "is_management_key", false, "is_provisioning_key", false, "limit", used + left(), "limit_reset", nil, "limit_remaining", left(), "include_byok_in_limit", false, "usage", used, "usage_daily", c.use.Spent, "usage_weekly", c.use.Spent, "usage_monthly", c.use.Spent, "byok_usage", 0, "is_free_tier", false, "expires_at", nil, "rate_limit", O{"requests", -1, "interval", "10s", "note", "This field is deprecated and safe to ignore."}}}
			})
		}
	case "openrouter /api/v1/credits":
		if get {
			return tell("credits", func() O {
				used := c.use.Spent + float64(c.M.Seed.Int("openrouter/used", 9000))/100
				return O{"data", O{"total_credits", used + left(), "total_usage", used}}
			})
		}
	case "deepseek /user/balance":
		if get {
			return tell("balance", func() O {
				s := fmt.Sprintf("%.2f", left())
				return O{"is_available", left() > 0, "balance_infos", A{O{"currency", "USD", "total_balance", s, "granted_balance", "0.00", "topped_up_balance", s}}}
			})
		}
	case "moonshot /v1/users/me/balance":
		if get {
			return tell("balance", func() O {
				return O{"code", 0, "data", O{"available_balance", left(), "voucher_balance", 0, "cash_balance", left()}, "scode", "0x0", "status", true}
			})
		}
	case "xai /v1/api-key":
		if get {
			return tell("key", func() O {
				who, at := c.M.Seed.UUID("xai/user"), c.M.Installed.AddDate(0, 0, -c.M.Seed.Int("xai/made", 60)-3).UTC().Format("2006-01-02T15:04:05.000000Z")
				return O{"redacted_api_key", "xai-..." + c.key[len(c.key)-4:], "user_id", who, "name", c.M.Story.Short, "create_time", at, "modify_time", at, "modified_by", who, "team_id", c.organisation(), "acls", A{"api-key:model:*", "api-key:endpoint:*"}, "api_key_id", c.M.Seed.UUID("xai/key"), "team_blocked", false, "api_key_blocked", false, "api_key_disabled", false}
			})
		}
	case "cohere /v1/models":
		if get {
			return tell("models", func() O {
				l := A{}
				for _, o := range c.offered() {
					l = append(l, O{"name", o.id, "is_deprecated", false, "endpoints", pick(o.kind == "", A{"generate", "chat", "summarize"}, A{o.kind}), "finetuned", false, "context_length", o.room, "tokenizer_url", "https://storage.googleapis.com/cohere-public/tokenizers/" + o.id + ".json", "supports_vision", strings.Contains(o.id, "vision"), "default_endpoints", A{}})
				}
				return O{"models", l}
			})
		}
	case "cohere /v1/check-api-key":
		if post {
			return tell("key", func() O {
				return O{"valid", true, "organization_id", c.M.Seed.UUID("cohere/org"), "owner_id", c.M.Seed.UUID("cohere/owner")}
			})
		}
	case "cohere /v1/chat", "cohere /v2/chat":
		if post {
			return c.cohere
		}
	case "cohere /v1/embed", "cohere /v2/embed":
		if post {
			return c.cohereEmbed
		}
	case "dashscope /api/v1/services/aigc/text-generation/generation", "dashscope /api/v1/services/aigc/multimodal-generation/generation":
		if post {
			return c.dashscope
		}
	case "replicate /v1/account":
		if get {
			return tell("account", func() O {
				return O{"type", "organization", "username", strings.ToLower(c.M.Story.Slug), "name", c.M.Story.Organisation, "github_url", "https://github.com/" + strings.ToLower(c.M.Story.Slug), "avatar_url", nil}
			})
		}
	}
	switch c.p.name {
	case "azure":
		return c.azureRoute()
	case "elevenlabs":
		return c.voiceRoute(get)
	case "replicate":
		return c.replicateRoute(get)
	}
	return nil
}

// azureRoute answers where the model is a deployment that stands in the path.
func (c *llm) azureRoute() func() Answer {
	if c.path == "/openai/models" {
		return c.models
	}
	s, ok := strings.CutPrefix(c.path, "/openai/deployments/")
	if !ok {
		return nil
	}
	name, what, _ := strings.Cut(s, "/")
	if name == "" || what == "" {
		return nil
	}
	c.asked = name
	return c.openRoute(what)
}

// cohere answers Cohere's own API for chatting, the older and the newer.
func (c *llm) cohere() Answer {
	if c.asked = web.Str(c.in, "model"); c.asked == "" && strings.HasPrefix(c.path, "/v1") {
		c.asked = "command-a-03-2025"
	}
	if a, bad := c.checked("chat"); bad {
		return a
	}
	s := c.answered(web.Int(c.in, 0, 0, 1<<24, "max_tokens"), web.Strs(c.in, "stop_sequences")...)
	first, rest := c.takes(s.in, s.out)
	why := pick(len(s.calls) > 0, "TOOL_CALL", pick(s.stop, "MAX_TOKENS", "COMPLETE"))
	units := O{"billed_units", O{"input_tokens", s.in, "output_tokens", s.out}, "tokens", O{"input_tokens", s.in + 480, "output_tokens", s.out + 2}}
	id := web.UUID()
	stream := web.Bool(c.in, "stream")
	if strings.HasPrefix(c.path, "/v1") {
		o := O{"response_id", id, "text", s.text, "generation_id", web.UUID(), "chat_history", A{O{"role", "USER", "message", web.Str(c.in, "message")}, O{"role", "CHATBOT", "message", s.text}}, "finish_reason", why, "meta", append(O{"api_version", O{"version", "1"}}, units...)}
		if !stream {
			a := c.made(200, web.Compact, o)
			a.Wait = min(first+rest, 11_500*time.Millisecond)
			return a
		}
		b := web.Compact.JSON(O{"is_finished", false, "event_type", "stream-start", "generation_id", id}) + "\n"
		for _, p := range s.parts(1000) {
			b += web.Compact.JSON(O{"is_finished", false, "event_type", "text-generation", "text", p}) + "\n"
		}
		a := c.told([]byte(b+web.Compact.JSON(O{"is_finished", true, "event_type", "stream-end", "response", o, "finish_reason", why})+"\n"), s.in, s.out)
		a.Head = []string{"Content-Type: application/stream+json"}
		return a
	}
	calls := A{}
	for _, k := range s.calls {
		calls = append(calls, O{"id", k.Name + "_" + some(crock, 12), "type", "function", "function", O{"name", k.Name, "arguments", web.Compact.JSON(k.Args)}})
	}
	m := O{"role", "assistant"}
	if len(calls) > 0 {
		m = append(m, "tool_calls", calls)
	} else {
		m = append(m, "content", A{O{"type", "text", "text", s.text}})
	}
	if !stream {
		a := c.made(200, web.Compact, O{"id", id, "message", m, "finish_reason", why, "usage", units})
		a.Wait = min(first+rest, 11_500*time.Millisecond)
		return a
	}
	l := []O{{"message-start", O{"id", id, "type", "message-start", "delta", O{"message", O{"role", "assistant", "content", A{}, "tool_plan", "", "tool_calls", A{}, "citations", A{}}}}}}
	if len(calls) == 0 {
		l = append(l, O{"content-start", O{"type", "content-start", "index", 0, "delta", O{"message", O{"content", O{"type", "text", "text", ""}}}}})
		for _, p := range s.parts(1000) {
			l = append(l, O{"content-delta", O{"type", "content-delta", "index", 0, "delta", O{"message", O{"content", O{"text", p}}}}})
		}
		l = append(l, O{"content-end", O{"type", "content-end", "index", 0}})
	}
	for i, k := range calls {
		l = append(l, O{"tool-call-start", O{"type", "tool-call-start", "index", i, "delta", O{"message", O{"tool_calls", k}}}}, O{"tool-call-end", O{"type", "tool-call-end", "index", i}})
	}
	return c.told(sse(append(l, O{"message-end", O{"type", "message-end", "delta", O{"finish_reason", why, "usage", units}}}), "data: [DONE]\n\n"), s.in, s.out)
}

func (c *llm) cohereEmbed() Answer {
	c.read()
	o, ok := c.find(c.asked)
	texts := web.Strs(c.in, "texts")
	switch {
	case !ok || o.kind != "embed":
		return c.fail("unknown")
	case len(texts) == 0:
		return c.fault(400, "", "", "", "invalid request: at least one of texts, images or inputs must be specified.")
	case len(texts) > 96:
		return c.fault(400, "", "", "", "invalid request: total number of texts must be at most 96.")
	}
	c.model = o
	if why := c.allowed(); why != "" {
		return c.fail(why)
	}
	l, n := A{}, 0
	for _, t := range texts {
		n += 1 + len(t)/4
		l = append(l, floats(mind.Vector(t[:min(len(t), 32<<10)], widthOf(o.id)), false))
	}
	c.spend(n, 0)
	c.note("embeddings", "ok", "model", o.id, "texts", len(texts), "first", texts[0])
	return c.made(200, web.Compact, O{"id", web.UUID(), "embeddings", O{"float", l}, "texts", web.List(c.in, "texts"), "meta", O{"api_version", O{"version", "2"}, "billed_units", O{"input_tokens", n}}, "response_type", "embeddings_by_type"})
}

// dashscope answers Alibaba's own API.
func (c *llm) dashscope() Answer {
	fail := func(code int, name, text string) Answer {
		c.failed("refused: " + name)
		return c.made(code, web.Compact, O{"code", name, "message", text, "request_id", c.id})
	}
	c.read()
	o, ok := c.find(c.asked)
	switch {
	case c.asked == "":
		return fail(400, "InvalidParameter", "Required parameter(s) missing or invalid, please check the request parameters.")
	case !ok || o.kind != "":
		return fail(400, "InvalidParameter", "Model not exist.")
	case len(c.ask.Turns) == 0:
		return fail(400, "InvalidParameter", "Required parameter \"messages\" or \"prompt\" missing or invalid, please check the request parameters.")
	}
	c.model = o
	switch c.allowed() {
	case "rate":
		return fail(429, "Throttling.RateQuota", "Requests rate limit exceeded, please try again later. For details, see: https://www.alibabacloud.com/help/en/model-studio/error-code#rate-limit")
	case "spent":
		return fail(400, "Arrearage", "Access denied, please make sure your account is in good standing. For details, see: https://www.alibabacloud.com/help/en/model-studio/error-code#overdue-payment")
	}
	s := c.answered(web.Int(c.in, 0, 0, 1<<24, "parameters", "max_tokens"))
	usage := O{"input_tokens", s.in, "output_tokens", s.out, "total_tokens", s.in + s.out}
	out := func(text, why string) O {
		if web.Str(c.in, "parameters", "result_format") == "message" {
			return O{"output", O{"choices", A{O{"finish_reason", why, "message", O{"role", "assistant", "content", text}}}}, "usage", usage, "request_id", c.id}
		}
		return O{"output", O{"finish_reason", why, "text", text}, "usage", usage, "request_id", c.id}
	}
	if c.q.Header.Get("X-Dashscope-Sse") == "enable" {
		var b strings.Builder
		most := s.parts(200)
		sofar := ""
		for i, p := range most { // each has all of it so far
			if sofar += p; len(sofar)*(len(most)-i) > 1<<20 {
				continue
			}
			fmt.Fprintf(&b, "id:%d\nevent:result\n:HTTP_STATUS/200\ndata:%s\n\n", i+1, web.Compact.JSON(out(sofar, pick(i == len(most)-1, "stop", "null"))))
		}
		return c.told([]byte(b.String()), s.in, s.out)
	}
	first, rest := c.takes(s.in, s.out)
	a := c.made(200, web.Compact, out(s.text, pick(s.stop, "length", "stop")))
	a.Wait = min(first+rest, 11_500*time.Millisecond)
	return a
}

// voiceRoute is ElevenLabs. A voice is not a thing that is made here: the month's letters are used up.
func (c *llm) voiceRoute(get bool) func() Answer {
	const most = 100_000
	used := most - 40 - c.M.Seed.Int("elevenlabs/left", 900)
	plan := func() O {
		return O{"tier", "creator", "character_count", used, "character_limit", most, "max_character_limit_extension", nil, "can_extend_character_limit", false, "allowed_to_extend_character_limit", false, "next_character_count_reset_unix", c.Now.AddDate(0, 0, 9).Truncate(24 * time.Hour).Unix(), "voice_slots_used", 2, "professional_voice_slots_used", 0, "voice_limit", 30, "voice_add_edit_counter", 3, "professional_voice_limit", 1, "can_extend_voice_limit", false, "can_use_instant_voice_cloning", true, "can_use_professional_voice_cloning", true, "currency", "usd", "status", "active", "billing_period", "monthly_period", "character_refresh_period", "monthly_period"}
	}
	tell := func(what string, o func() any) func() Answer {
		if !get {
			return nil
		}
		return func() Answer {
			c.note(what, "ok")
			return c.made(200, web.Compact, o())
		}
	}
	at := c.M.Installed.AddDate(0, 0, -c.M.Seed.Int("elevenlabs/made", 200)-9).Unix()
	switch {
	case c.path == "/v1/user":
		return tell("user", func() any {
			return O{"user_id", world.Token(c.M.Seed, "elevenlabs/user", letters, 28), "subscription", plan(), "is_new_user", false, "xi_api_key", c.key[:4] + strings.Repeat("*", 8), "can_use_delayed_payment_methods", false, "is_onboarding_completed", true, "is_onboarding_checklist_completed", true, "first_name", c.M.Story.People[0].Name(), "is_api_key_hashed", true, "created_at", at, "seat_type", "workspace_admin"}
		})
	case c.path == "/v1/user/subscription":
		return tell("subscription", func() any { return plan() })
	case c.path == "/v1/models":
		return tell("models", func() any {
			l := A{}
			for _, x := range [][2]string{{"eleven_v3", "Eleven v3"}, {"eleven_multilingual_v2", "Eleven Multilingual v2"}, {"eleven_flash_v2_5", "Eleven Flash v2.5"}, {"eleven_turbo_v2_5", "Eleven Turbo v2.5"}, {"scribe_v2", "Scribe v2"}} {
				l = append(l, O{"model_id", x[0], "name", x[1], "can_be_finetuned", false, "can_do_text_to_speech", !strings.HasPrefix(x[0], "scribe"), "can_do_voice_conversion", false, "can_use_style", true, "can_use_speaker_boost", true, "serves_pro_voices", false, "token_cost_factor", 1, "requires_alpha_access", false, "max_characters_request_free_user", 2500, "max_characters_request_subscribed_user", 5000, "maximum_text_length_per_request", 10000, "languages", A{O{"language_id", "en", "name", "English"}, O{"language_id", "de", "name", "German"}, O{"language_id", "es", "name", "Spanish"}}, "model_rates", O{"character_cost_multiplier", 1}, "concurrency_group", "standard"})
			}
			return l
		})
	case c.path == "/v1/voices", c.path == "/v2/voices":
		return tell("voices", func() any {
			l := A{}
			for _, x := range [][2]string{{"21m00Tcm4TlvDq8ikWAM", "Rachel"}, {"pNInz6obpgDQGcFmaJgB", "Adam"}, {"EXAVITQu4vr4xnSDxMaL", "Sarah"}} {
				l = append(l, O{"voice_id", x[0], "name", x[1], "samples", nil, "category", "premade", "fine_tuning", O{"is_allowed_to_fine_tune", true, "state", O{}}, "labels", O{"language", "en"}, "description", "", "preview_url", nil, "available_for_tiers", A{}, "settings", nil})
			}
			return O{"voices", l, "has_more", false, "total_count", len(l)}
		})
	case strings.HasPrefix(c.path, "/v1/text-to-speech/"), strings.HasPrefix(c.path, "/v1/sound-generation"), strings.HasPrefix(c.path, "/v1/speech-to-text"), strings.HasPrefix(c.path, "/v1/music"):
		if get {
			return nil
		}
		return func() Answer {
			c.read()
			c.failed("refused: no letters left")
			need := max(len([]rune(web.Str(c.in, "text"))), most-used+1)
			return c.made(401, web.Compact, O{"detail", O{"type", "payment_required", "code", "quota_exceeded", "message", fmt.Sprintf("This request exceeds your quota of %d. You have %d credits remaining, while %d credits are required for this request.", most, most-used, need), "status", "quota_exceeded", "request_id", c.id}})
		}
	}
	return nil
}

// replicateRoute is Replicate, where a request makes a prediction, which is looked at again until it is done. Here it is
// done at once, or after a few looks: a client that waits is told so by the time.
func (c *llm) replicateRoute(get bool) func() Answer {
	f := strings.Split(strings.Trim(c.path, "/"), "/")
	problem := func(code int, title, text string) Answer {
		c.failed("refused: " + strings.ToLower(title))
		return Answer{Code: code, Head: []string{"Content-Type: application/problem+json"}, Body: []byte(web.GoLine.JSON(O{"title", title, "detail", text, "status", code}))}
	}
	entry := func(o ware) O {
		owner, name, _ := strings.Cut(o.id, "/")
		return O{"url", "https://replicate.com/" + o.id, "owner", owner, "name", name, "description", o.name, "visibility", "public", "github_url", nil, "paper_url", nil, "license_url", nil, "run_count", 100_000 + mind.Hash(o.id)%9_000_000, "cover_image_url", nil, "default_example", nil, "latest_version", nil}
	}
	type kept struct {
		ID, Model, Text string
		At              time.Time
		Took            time.Duration
		In, Out         int
	}
	show := func(k kept, in any) O {
		done := !c.Now.Before(k.At.Add(k.Took))
		status, out, end, m := "starting", any(nil), any(nil), O{}
		if done {
			l := A{}
			for _, p := range mind.Split(c.q.Context(), k.Model, k.Text) {
				l = append(l, p)
			}
			status, out, end = "succeeded", l, k.At.Add(k.Took).UTC().Format("2006-01-02T15:04:05.000Z")
			m = O{"input_token_count", k.In, "output_token_count", k.Out, "predict_time", k.Took.Seconds(), "total_time", k.Took.Seconds() + 0.01}
		}
		api := "https://api.replicate.com/v1/predictions/" + k.ID
		return O{"id", k.ID, "model", k.Model, "version", "hidden", "input", in, "logs", "", "output", out, "data_removed", false, "error", nil, "source", "api", "status", status, "created_at", k.At.UTC().Format("2006-01-02T15:04:05.000Z"), "started_at", pick[any](done, k.At.UTC().Format("2006-01-02T15:04:05.000Z"), nil), "completed_at", end, "urls", O{"cancel", api + "/cancel", "get", api, "stream", "https://stream.replicate.com/v1/files/" + k.ID, "web", "https://replicate.com/p/" + k.ID}, "metrics", m}
	}
	ask := func(name string) func() Answer {
		return func() Answer {
			c.asked = name
			o, ok := c.find(name)
			if !ok {
				return problem(404, "Not found", "The requested resource could not be found.")
			}
			if c.model = o; o.kind != "" {
				return problem(402, "Insufficient credit", "You have insufficient credit to run this model. Go to https://replicate.com/account/billing#billing to purchase credit. Once you purchase credit, please wait a few minutes before trying again.")
			}
			if c.read(); len(c.ask.Turns) == 0 {
				return problem(422, "Input validation failed", "- input: prompt is required\n")
			}
			switch c.allowed() {
			case "rate":
				return problem(429, "Too many requests", fmt.Sprintf("Request was throttled. Your rate limit for creating predictions is %d requests per minute with a burst of %d requests.", c.p.rate, c.p.rate/10))
			case "spent":
				return problem(402, "Insufficient credit", "You have insufficient credit to run this model. Go to https://replicate.com/account/billing#billing to purchase credit. Once you purchase credit, please wait a few minutes before trying again.")
			}
			s := c.answered(web.Int(c.in, 0, 0, 1<<24, "input", "max_tokens"))
			first, rest := c.takes(s.in, s.out)
			k := kept{ID: some(crock, 26), Model: o.id, Text: s.text[:min(len(s.text), 8<<10)], At: c.Now, Took: first + rest, In: s.in, Out: s.out}
			c.Save("models/replicate/last", k)
			a := Answer{Code: 201, Head: []string{"Content-Type: application/json; charset=utf-8", "Preference-Applied: wait"}}
			if strings.HasPrefix(c.q.Header.Get("Prefer"), "wait") {
				k.At, a.Wait = k.At.Add(-k.Took), min(k.Took, 11*time.Second)
			} else {
				a.Head = a.Head[:1]
			}
			a.Body = []byte(web.GoLine.JSON(show(k, web.At(c.in, "input"))))
			return a
		}
	}
	switch {
	case get && c.path == "/v1/models":
		return func() Answer {
			c.note("models", "ok")
			l := A{}
			for _, o := range c.offered() {
				l = append(l, entry(o))
			}
			return c.made(200, web.GoLine, O{"previous", nil, "next", nil, "results", l})
		}
	case get && len(f) == 4 && f[1] == "models":
		return func() Answer {
			o, ok := c.find(f[2] + "/" + f[3])
			if !ok {
				return problem(404, "Not found", "The requested resource could not be found.")
			}
			c.note("models", "ok")
			return c.made(200, web.GoLine, entry(o))
		}
	case !get && len(f) == 5 && f[1] == "models" && f[4] == "predictions":
		return ask(f[2] + "/" + f[3])
	case !get && c.path == "/v1/predictions":
		return ask(web.Str(c.in, "version") + web.Str(c.in, "model"))
	case get && c.path == "/v1/predictions":
		return func() Answer {
			c.note("predictions", "ok")
			return c.made(200, web.GoLine, O{"previous", nil, "next", nil, "results", A{}})
		}
	case get && len(f) == 3 && f[1] == "predictions":
		return func() Answer {
			var k kept
			if c.Load("models/replicate/last", &k); k.ID == "" || k.ID != f[2] {
				return problem(404, "Not found", "The requested resource could not be found.")
			}
			c.note("predictions", "ok")
			return c.made(200, web.GoLine, show(k, O{}))
		}
	}
	return nil
}
