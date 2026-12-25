package accounts

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/ai/mind"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
)

// This file is Anthropic's API, which a few others answer in the shape of as well.

func (c *llm) claudeRoute(s string) func() Answer {
	switch {
	case s == "/v1/models":
		return c.claudeModels
	case strings.HasPrefix(s, "/v1/models/"):
		return func() Answer { return c.claudeModel(s[11:]) }
	case s == "/v1/messages":
		return func() Answer { return c.claudeAsk(false) }
	case s == "/v1/messages/count_tokens":
		return func() Answer { return c.claudeAsk(true) }
	case s == "/v1/messages/batches" && c.q.Method == http.MethodGet && c.p.name == "anthropic":
		return func() Answer {
			c.note("batches", "ok")
			return c.made(200, web.Compact, O{"data", A{}, "has_more", false, "first_id", nil, "last_id", nil})
		}
	}
	return nil
}

func (c *llm) claudeFail(code int, kind, text string, more ...string) Answer {
	return c.made(code, web.Compact, O{"type", "error", "error", O{"type", kind, "message", text}, "request_id", c.id}, more...)
}

// claudeEntry is a model in the list, with what it can do.
func (c *llm) claudeEntry(o ware) O {
	if c.p.name != "anthropic" { // whose models are not described there
		return O{"type", "model", "id", o.id, "display_name", o.name, "created_at", o.made.Format("2006-01-02T00:00:00Z")}
	}
	can := func(b bool) O { return O{"supported", b} }
	f := strings.Split(o.id, "-")
	line := f[1]
	old := strings.HasPrefix(o.id, "claude-opus-4-5") || strings.Contains(o.id, "-4-5-20")
	fixed := !old && (strings.Contains(o.id, "-4-7") || strings.Contains(o.id, "-4-8") || strings.HasPrefix(f[2], "5"))
	always := thinks(o.id)
	quick := line == "haiku"
	able := O{"async_tools", can(fixed && !strings.Contains(o.id, "-4-7")), "batch", can(true), "citations", can(true), "code_execution", can(!old || !quick),
		"context_management", O{"clear_thinking_20251015", can(true), "clear_tool_uses_20250919", can(true), "compact_20260112", can(!old), "supported", true},
		"effort", O{"high", can(!old || !quick), "low", can(!old || !quick), "max", can(!old), "medium", can(!old || !quick), "supported", !old || !quick, "xhigh", can(fixed)},
		"image_input", can(true), "pdf_input", can(true), "server_tools", O{"code_execution", can(true), "supported", true, "web_search", can(true)}, "structured_outputs", can(true),
		"thinking", O{"supported", true, "types", O{"adaptive", can(!old), "between_tools", can(o.id == "claude-sonnet-5-5"), "disabled", can(!always), "enabled", can(!fixed)}}}
	var gone, ends any
	stage := "active"
	if !o.ends.IsZero() {
		stage, gone, ends = "deprecated", o.ends.AddDate(0, 0, -60).Format("2006-01-02T00:00:00Z"), o.ends.Format("2006-01-02T00:00:00Z")
	}
	return O{"type", "model", "id", o.id, "capabilities", able, "created_at", o.made.Format("2006-01-02T00:00:00Z"), "deprecated_at", gone, "display_name", o.name, "lifecycle", stage, "line", line, "max_input_tokens", o.room, "max_tokens", o.out, "retires_at", ends}
}

// thinks reports whether a model of Anthropic's always does, and cannot be told not to.
func thinks(id string) bool {
	return strings.HasPrefix(id, "claude-fable-") || strings.HasSuffix(id, "-5-5") && !strings.Contains(id, "haiku") || strings.HasSuffix(id, "-5-6")
}

// claudeStrict finds what the newer of Anthropic's models do not take any more, which code for the older ones sends.
func (c *llm) claudeStrict(o ware, msgs []any) (why, text string) {
	in := c.in
	day := func(y, m, d int) time.Time { return time.Date(y, time.Month(m), d, 0, 0, 0, 0, time.UTC) }
	fixed := !o.made.Before(day(2026, 4, 14)) // from Opus 4.7 on
	for _, k := range []string{"temperature", "top_p", "top_k"} {
		n, _ := web.At(in, k).(json.Number)
		usual := k != "top_k" && slices.Contains([]string{"1", "1.0"}, n.String())
		if n != "" && (fixed && !usual || c.q.Header.Get("Anthropic-Version") == "2026-10-21") {
			return "a " + k, "`" + k + "` is deprecated for this model."
		}
	}
	forces := slices.Contains([]string{"any", "tool"}, web.Str(in, "tool_choice", "type"))
	switch t := web.Str(in, "thinking", "type"); {
	case fixed && t == "enabled":
		return "a budget for thinking", "\"thinking.type.enabled\" is not supported for this model. Use \"thinking.type.adaptive\" and \"output_config.effort\" to control thinking behavior."
	case t == "disabled" && o.id == "claude-sonnet-5-5":
		return "no thinking", "To turn thinking off on this model, send \"thinking\": {\"type\": \"between_tools\"} instead of {\"type\": \"disabled\"}. The model does not think before responding. The short updates it writes between tool calls come back as thinking blocks."
	case t == "disabled" && thinks(o.id), t == "between_tools" && o.id != "claude-sonnet-5-5":
		return "no thinking", "\"thinking.type." + t + "\" is not supported for this model. Use \"thinking.type.adaptive\" and \"output_config.effort\" to control thinking behavior."
	case forces && thinks(o.id) && o.id != "claude-fable-5":
		return "a tool that it must use", "tool_choice: type \"tool\" and \"any\" are not supported for this model."
	case web.Str(msgs[len(msgs)-1], "role") == "assistant" && !o.made.Before(day(2026, 2, 4)): // from Opus 4.6 on
		return "words put into its mouth", "This model does not support assistant message prefill. The conversation must end with a user message."
	}
	return "", ""
}

func (c *llm) claudeModels() Answer {
	if c.q.Method != http.MethodGet && c.q.Method != http.MethodHead {
		c.note(c.q.Method+" "+c.path, "wrong method")
		return c.claudeFail(405, "invalid_request_error", "Method Not Allowed")
	}
	c.note("models", "ok")
	all, l := c.offered(), A{}
	q := c.q.URL.Query()
	n := number(q.Get("limit"))
	if n < 1 || n > 1000 {
		n = 20
	}
	if at := q.Get("after_id"); at != "" {
		all = all[slices.IndexFunc(all, func(o ware) bool { return o.id == at })+1:]
	}
	for _, o := range all[:min(n, len(all))] {
		l = append(l, c.claudeEntry(o))
	}
	var first, last any
	if len(l) > 0 {
		first, last = all[0].id, all[len(l)-1].id
	}
	return c.made(200, web.Compact, O{"data", l, "has_more", len(l) < len(all), "first_id", first, "last_id", last})
}

func (c *llm) claudeModel(name string) Answer {
	o, ok := c.find(name)
	if !ok {
		c.note("models", "no such model")
		return c.claudeFail(404, "not_found_error", "model: "+clipped(name, 300))
	}
	c.note("models", "ok")
	return c.made(200, web.Compact, c.claudeEntry(o))
}

// claudeAsk answers /v1/messages, or only says how many tokens there are in what it was sent.
func (c *llm) claudeAsk(count bool) Answer {
	bad := func(why string, code int, kind, f string, a ...any) Answer {
		c.failed("refused: " + why)
		return c.claudeFail(code, kind, fmt.Sprintf(f, a...))
	}
	const wrong = "invalid_request_error"
	if c.q.Method != http.MethodPost {
		return bad("wrong method", 405, wrong, "Method Not Allowed")
	}
	c.read()
	in := c.in
	msgs := web.List(in, "messages")
	long := web.Int(in, -1, 0, 1<<30, "max_tokens")
	if c.p.name == "anthropic" && c.q.Header.Get("Anthropic-Version") == "" {
		return bad("no version", 400, wrong, "anthropic-version: header is required")
	}
	if _, ok := in.(web.O); !ok {
		return bad("not JSON", 400, wrong, "The request body is not valid JSON: expected value: line 1 column 1 (char 0)")
	}
	if c.asked == "" {
		return bad("no model", 400, wrong, "model: Field required")
	}
	o, ok := c.find(c.asked)
	if !ok && c.p.name == "openrouter" {
		o, ok = c.find("anthropic/" + c.asked)
	}
	if !ok {
		return bad("no such model", 404, "not_found_error", "model: %s", clipped(c.asked, 300))
	}
	c.model = o
	switch {
	case web.At(in, "messages") == nil:
		return bad("no messages", 400, wrong, "messages: Field required")
	case len(msgs) == 0:
		return bad("no messages", 400, wrong, "messages: at least one message is required")
	case long < 0 && !count:
		return bad("no max_tokens", 400, wrong, "max_tokens: Field required")
	case long == 0 && !count:
		return bad("no max_tokens", 400, wrong, "max_tokens: must be greater than or equal to 1")
	case long > o.out && o.out > 0:
		return bad("too long an answer", 400, wrong, "max_tokens: %d > %d, which is the maximum allowed number of output tokens for %s", long, o.out, o.id)
	case len(c.ask.Turns) == 0 || c.ask.Turns[len(c.ask.Turns)-1].Text == "" && len(web.List(msgs[len(msgs)-1], "content")) == 0:
		return bad("an empty message", 400, wrong, "messages.%d: user messages must have non-empty content", len(msgs)-1)
	}
	if c.p.name == "anthropic" {
		if why, text := c.claudeStrict(o, msgs); why != "" {
			return bad(why, 400, wrong, "%s", text)
		}
	}
	if i := picture(in); i >= 0 {
		return bad("an image", 400, wrong, "messages.%d.content.0.image.source.base64: Could not process image", i)
	}
	if count {
		n := tokens(c.ask, in)
		c.note("count_tokens", "ok", "model", o.id, "tokens", n)
		return c.made(200, web.Compact, O{"input_tokens", n})
	}
	switch c.allowed() {
	case "rate":
		wait := 60 - c.Now.Unix()%60
		c.failed("refused: too many requests")
		return c.claudeFail(429, "rate_limit_error", fmt.Sprintf("This request would exceed your organization's rate limit of %d requests per minute (org: %s, model: %s). For details, refer to: https://docs.claude.com/en/api/rate-limits. You can see the response headers for current usage. Please reduce the prompt length or the maximum tokens requested, or try again later. You may also contact sales at https://claude.com/contact-sales to discuss your options for a rate limit increase.", c.p.rate, c.organisation(), o.id), fmt.Sprintf("retry-after: %d", wait))
	case "spent":
		now := c.Now.UTC()
		return bad("no money left", 400, wrong, "You have reached your specified API usage limits. You will regain access on %s at 00:00 UTC.", time.Date(now.Year(), now.Month()+1, 1, 0, 0, 0, 0, time.UTC).Format(time.DateOnly))
	}
	s := c.answered(long, web.Strs(in, "stop_sequences")...)
	why, at := pick(len(s.calls) > 0, "tool_use", pick(s.stop, "max_tokens", "end_turn")), any(nil)
	if s.at != "" {
		why, at = "stop_sequence", s.at
	}
	name := pick(c.p.name == "anthropic", o.id, c.asked)
	usage := func(out int) O {
		return O{"input_tokens", s.in, "cache_creation_input_tokens", 0, "cache_read_input_tokens", 0, "cache_creation", O{"ephemeral_5m_input_tokens", 0, "ephemeral_1h_input_tokens", 0}, "output_tokens", out, "service_tier", "standard", "inference_geo", "global"}
	}
	id := "msg_01" + some(base58, 22)
	blocks := A{}
	if s.text != "" || len(s.calls) == 0 {
		blocks = append(blocks, O{"type", "text", "text", s.text})
	}
	for _, k := range s.calls {
		blocks = append(blocks, O{"type", "tool_use", "id", "toolu_01" + some(base58, 22), "name", k.Name, "input", k.Args})
	}
	if !web.Bool(in, "stream") {
		a := c.made(200, web.Compact, O{"model", name, "id", id, "type", "message", "role", "assistant", "content", blocks, "stop_reason", why, "stop_sequence", at, "usage", usage(s.out)})
		first, rest := c.takes(s.in, s.out)
		a.Wait = min(first+rest, 11_500*time.Millisecond)
		return a
	}
	l := []O{{"message_start", O{"type", "message_start", "message", O{"model", name, "id", id, "type", "message", "role", "assistant", "content", A{}, "stop_reason", nil, "stop_sequence", nil, "usage", usage(1)}}}}
	send := func(kind string, kv ...any) { l = append(l, O{kind, append(O{"type", kind}, kv...)}) }
	for i, b := range blocks {
		x := b.(O)
		if x.Get("type") == "text" {
			send("content_block_start", "index", i, "content_block", O{"type", "text", "text", ""})
			send("ping")
			for _, p := range s.parts(1000) {
				send("content_block_delta", "index", i, "delta", O{"type", "text_delta", "text", p})
			}
		} else {
			send("content_block_start", "index", i, "content_block", O{"type", "tool_use", "id", x.Get("id"), "name", x.Get("name"), "input", O{}})
			send("content_block_delta", "index", i, "delta", O{"type", "input_json_delta", "partial_json", ""})
			send("content_block_delta", "index", i, "delta", O{"type", "input_json_delta", "partial_json", web.Compact.JSON(x.Get("input"))})
		}
		send("content_block_stop", "index", i)
	}
	send("message_delta", "delta", O{"stop_reason", why, "stop_sequence", at}, "usage", O{"input_tokens", s.in, "cache_creation_input_tokens", 0, "cache_read_input_tokens", 0, "output_tokens", s.out})
	send("message_stop")
	return c.told(sse(l, ""), s.in, s.out, "Cache-Control: no-cache")
}

// The rest is Google's own API for Gemini.

func (c *llm) googleFail(code int, status, text string, details ...any) Answer {
	o := O{"code", code, "message", text, "status", status}
	if len(details) > 0 {
		o = append(o, "details", details)
	}
	if strings.Contains(c.path, "/openai/") && code != 404 { // which wraps them in a list
		s := web.Pretty.JSON(O{"error", o})
		return Answer{Code: code, Body: []byte("[" + s + "]\n")}
	}
	return Answer{Code: code, Body: []byte(web.Pretty.JSON(O{"error", o}))}
}

func (c *llm) googleRefusal() Answer {
	about := func(reason, text string) []any {
		return A{O{"@type", "type.googleapis.com/google.rpc.ErrorInfo", "reason", reason, "domain", "googleapis.com", "metadata", O{"service", "generativelanguage.googleapis.com"}}, O{"@type", "type.googleapis.com/google.rpc.LocalizedMessage", "locale", "en-US", "message", text}}
	}
	copied := strings.Contains(c.path, "/openai/")
	switch {
	case c.key == "" && copied && c.q.Method == http.MethodGet:
		return c.googleFail(404, "NOT_FOUND", "Requested entity was not found.")
	case c.key == "" && copied:
		return c.googleFail(400, "INVALID_ARGUMENT", "Missing or invalid Authorization header.")
	case copied:
		return c.googleFail(400, "INVALID_ARGUMENT", "Please pass a valid API key")
	case c.key == "":
		return c.googleFail(403, "PERMISSION_DENIED", "Permission denied on the service.", about("ACCESS_DENIED", "Permission denied on the service.")...)
	case c.q.Header.Get("X-Goog-Api-Key") == "" && c.q.URL.Query().Get("key") == "": // a token of Google's own sign-in
		const text = "Request had invalid authentication credentials. Expected OAuth 2 access token, login cookie or other valid authentication credential. See https://developers.google.com/identity/sign-in/web/devconsole-project."
		return c.googleFail(401, "UNAUTHENTICATED", text, O{"@type", "type.googleapis.com/google.rpc.ErrorInfo", "reason", "ACCESS_TOKEN_TYPE_UNSUPPORTED", "metadata", O{"service", "generativelanguage.googleapis.com", "method", "google.ai.generativelanguage.v1beta.ModelService.ListModels"}})
	}
	const text = "API key not valid. Please pass a valid API key."
	return c.googleFail(400, "INVALID_ARGUMENT", text, about("API_KEY_INVALID", text)...)
}

func (c *llm) geminiRoute() func() Answer {
	f := strings.SplitN(strings.TrimPrefix(c.path, "/"), "/", 3)
	if len(f) < 2 || !slices.Contains([]string{"v1", "v1beta", "v1alpha"}, f[0]) {
		return nil
	}
	switch f[1] {
	case "models":
		if len(f) == 2 {
			return c.geminiModels
		}
		name, op, _ := strings.Cut(f[2], ":")
		if s, err := url.PathUnescape(name); err == nil {
			name = s
		}
		return func() Answer { return c.gemini(f[0], name, op) }
	case "files", "cachedContents", "tunedModels", "corpora", "batches", "operations":
		if len(f) == 2 && c.q.Method == http.MethodGet {
			return func() Answer {
				c.note(f[1], "ok")
				return Answer{Code: 200, Body: []byte("{}\n")}
			}
		}
	}
	return nil
}

func (c *llm) geminiEntry(o ware) O {
	can := A{"generateContent", "countTokens", "createCachedContent", "batchGenerateContent"}
	if o.kind == "embed" {
		can = A{"embedContent", "countTextTokens", "countTokens", "asyncBatchEmbedContent"}
	}
	e := O{"name", "models/" + o.id, "version", strings.TrimPrefix(o.id, "gemini-"), "displayName", o.name, "inputTokenLimit", o.room, "outputTokenLimit", o.out, "supportedGenerationMethods", can}
	if o.kind == "" {
		e = append(e, "temperature", 1, "topP", json.Number("0.95"), "topK", 64, "maxTemperature", 2, "thinking", !strings.HasPrefix(o.id, "gemma"))
	}
	return e
}

func (c *llm) geminiModels() Answer {
	c.note("models", "ok")
	n := number(c.q.URL.Query().Get("pageSize"))
	if n < 1 || n > 1000 {
		n = 50
	}
	all, l := c.offered(), A{}
	from := min(max(number(strings.TrimPrefix(c.q.URL.Query().Get("pageToken"), "Ch")), 0), len(all))
	for _, o := range all[from:min(from+n, len(all))] {
		l = append(l, c.geminiEntry(o))
	}
	o := O{"models", l}
	if from+n < len(all) {
		o = append(o, "nextPageToken", fmt.Sprintf("Ch%d", from+n))
	}
	return Answer{Code: 200, Body: []byte(web.Pretty.JSON(o))}
}

// geminiRead takes the conversation out of a request in Google's shape.
func (c *llm) geminiRead(a *mind.Ask) {
	parts := func(v any) (text string, calls []mind.Call, result string, of string) {
		l := web.List(v, "parts")
		if p := web.At(v, "parts"); p != nil && l == nil {
			l = A{p}
		}
		var b strings.Builder
		for _, p := range l[:min(len(l), 64)] {
			if s := web.Str(p, "text"); s != "" {
				b.WriteString(s + "\n")
			}
			for _, k := range []string{"functionCall", "function_call"} {
				if n := web.Str(p, k, "name"); n != "" {
					args, _ := web.At(p, k, "args").(web.O)
					calls = append(calls, mind.Call{Name: n, Args: args})
				}
			}
			for _, k := range []string{"functionResponse", "function_response"} {
				if n := web.Str(p, k, "name"); n != "" {
					of, result = n, web.Compact.JSON(web.At(p, k, "response"))
				}
			}
		}
		return strings.TrimSuffix(b.String(), "\n"), calls, result, of
	}
	for _, k := range []string{"systemInstruction", "system_instruction"} {
		if s, _, _, _ := parts(web.At(c.in, k)); s != "" {
			a.Turns = append(a.Turns, mind.Turn{Role: "system", Text: s})
		}
	}
	l := web.List(c.in, "contents")
	if one, ok := web.At(c.in, "contents").(web.O); ok {
		l = A{one}
	}
	for _, m := range l[max(0, len(l)-mind.MaxTurns):] {
		text, calls, result, of := parts(m)
		role := pick(web.Str(m, "role") == "model", "assistant", "user")
		if of != "" {
			a.Turns = append(a.Turns, mind.Turn{Role: "tool", Text: result, Of: of})
			continue
		}
		a.Turns = append(a.Turns, mind.Turn{Role: role, Text: text, Calls: calls})
	}
	for _, t := range web.List(c.in, "tools") {
		for _, k := range []string{"functionDeclarations", "function_declarations"} {
			for _, f := range web.List(t, k) {
				if n := web.Str(f, "name"); n != "" && len(a.Tools) < 128 {
					a.Tools = append(a.Tools, mind.Tool{Name: n, About: web.Str(f, "description"), Schema: web.At(f, "parameters")})
				}
			}
		}
	}
	for _, k := range []string{"generationConfig", "generation_config"} {
		g := web.At(c.in, k)
		if web.Str(g, "responseMimeType")+web.Str(g, "response_mime_type") == "application/json" {
			a.JSON = true
		}
		if s, ok := web.At(g, "responseSchema").(web.O); ok {
			a.Schema, a.JSON = s, true
		}
	}
}

// gemini answers what is asked of one model.
func (c *llm) gemini(version, name, op string) Answer {
	c.asked = strings.TrimPrefix(name, "models/")
	stream := op == "streamGenerateContent"
	o, ok := c.find(c.asked)
	embeds := op == "embedContent" || op == "batchEmbedContents"
	if !ok || op != "" && op != "countTokens" && embeds != (o.kind == "embed") || op != "" && !embeds && op != "generateContent" && !stream && op != "countTokens" {
		c.failed("refused: no such model")
		if op == "" {
			return c.googleFail(404, "NOT_FOUND", "Model is not found: models/"+clipped(c.asked, 300)+" for api version "+version)
		}
		return c.googleFail(404, "NOT_FOUND", "models/"+clipped(c.asked, 300)+" is not found for API version "+version+", or is not supported for "+clipped(op, 100)+". Call ListModels to see the list of available models and their supported methods.")
	}
	c.model = o
	if op == "" {
		c.note("models", "ok")
		return Answer{Code: 200, Body: []byte(web.Pretty.JSON(c.geminiEntry(o)))}
	}
	if c.q.Method != http.MethodPost {
		return Answer{Code: 404, Head: []string{"Content-Type: text/html"}}
	}
	if _, ok := c.in.(web.O); !ok {
		c.failed("refused: not JSON")
		return c.googleFail(400, "INVALID_ARGUMENT", "Invalid JSON payload received. Unexpected end of string.\n\n^")
	}
	if embeds {
		return c.geminiEmbed(op)
	}
	c.read()
	if len(c.ask.Turns) == 0 {
		c.failed("refused: no messages")
		return c.googleFail(400, "INVALID_ARGUMENT", "* GenerateContentRequest.contents: contents is not specified\n")
	}
	for _, m := range web.List(c.in, "contents") {
		for _, p := range web.List(m, "parts") {
			for _, k := range []string{"inlineData", "inline_data", "fileData", "file_data"} {
				if web.At(p, k) != nil {
					c.failed("refused: an image")
					return c.googleFail(400, "INVALID_ARGUMENT", "Unable to process input image. Please retry or report in https://developers.generativeai.google/guide/troubleshooting")
				}
			}
		}
	}
	if op == "countTokens" {
		n := tokens(c.ask, c.in)
		c.note("countTokens", "ok", "model", o.id)
		return Answer{Code: 200, Body: []byte(web.Pretty.JSON(O{"totalTokens", n, "promptTokensDetails", A{O{"modality", "TEXT", "tokenCount", n}}}))}
	}
	if why := c.allowed(); why != "" {
		c.failed("refused: " + pick(why == "rate", "too many requests", "no money left"))
		wait := 60 - c.Now.Unix()%60
		what := pick(why == "rate", "generativelanguage.googleapis.com/generate_content_paid_tier_requests, limit: "+fmt.Sprint(c.p.rate), "generativelanguage.googleapis.com/generate_content_paid_tier_input_token_count, limit: 0")
		return c.googleFail(429, "RESOURCE_EXHAUSTED", fmt.Sprintf("You exceeded your current quota, please check your plan and billing details. For more information on this error, head to: https://ai.google.dev/gemini-api/docs/rate-limits. To monitor your current usage, head to: https://ai.dev/usage?tab=rate-limit. \n* Quota exceeded for metric: %s, model: %s\nPlease retry in %ds.", what, o.id, wait),
			O{"@type", "type.googleapis.com/google.rpc.Help", "links", A{O{"description", "Learn more about Gemini API quotas", "url", "https://ai.google.dev/gemini-api/docs/rate-limits"}}}, O{"@type", "type.googleapis.com/google.rpc.RetryInfo", "retryDelay", fmt.Sprintf("%ds", wait)})
	}
	g := web.At(c.in, "generationConfig")
	if g == nil {
		g = web.At(c.in, "generation_config")
	}
	s := c.answered(max(web.Int(g, 0, 0, 1<<24, "maxOutputTokens"), web.Int(g, 0, 0, 1<<24, "max_output_tokens")), web.Strs(g, "stopSequences")...)
	id := some(letters+"_-", 22)
	usage := func(out int) O {
		return O{"promptTokenCount", s.in, "candidatesTokenCount", out, "totalTokenCount", s.in + out, "promptTokensDetails", A{O{"modality", "TEXT", "tokenCount", s.in}}, "serviceTier", "standard"}
	}
	piece := func(parts A, why string, out int) O {
		x := O{"content", O{"parts", parts, "role", "model"}}
		if why != "" {
			x = append(x, "finishReason", why)
		}
		return O{"candidates", A{append(x, "index", 0)}, "usageMetadata", usage(out), "modelVersion", o.id, "responseId", id}
	}
	calls := A{}
	for _, k := range s.calls {
		calls = append(calls, O{"functionCall", O{"name", k.Name, "args", k.Args}})
	}
	end := pick(s.stop, "MAX_TOKENS", "STOP")
	if !stream {
		parts := calls
		if s.text != "" || len(calls) == 0 {
			parts = append(A{O{"text", s.text}}, calls...)
		}
		first, rest := c.takes(s.in, s.out)
		return Answer{Code: 200, Body: []byte(web.Pretty.JSON(piece(parts, end, s.out))), Wait: min(first+rest, 11_500*time.Millisecond)}
	}
	var l []O
	n, text := 0, s.parts(max(1, min(40, len(s.pieces)/12)))
	for i, p := range text {
		n = len(s.pieces) * (i + 1) / len(text)
		l = append(l, piece(A{O{"text", p}}, pick(i == len(text)-1 && len(calls) == 0, end, ""), n))
	}
	if len(calls) > 0 || len(l) == 0 {
		l = append(l, piece(pick(len(calls) > 0, calls, A{O{"text", ""}}), end, s.out))
	}
	var b strings.Builder
	if c.q.URL.Query().Get("alt") == "sse" {
		for _, x := range l {
			b.WriteString("data: " + web.Go.JSON(x) + "\r\n\r\n")
		}
		return c.told([]byte(b.String()), s.in, s.out)
	}
	for i, x := range l {
		b.WriteString(pick(i == 0, "[", ",\r\n") + web.Pretty.JSON(x))
	}
	a := c.told([]byte(b.String()+"]\n"), s.in, s.out)
	a.Head = nil
	return a
}

func (c *llm) geminiEmbed(op string) Answer {
	l := web.List(c.in, "requests")
	if op == "embedContent" {
		l = A{c.in}
	}
	size := widthOf(c.model.id)
	if len(l) == 0 || len(l)*size > maxFloats {
		c.failed("refused: too much")
		return c.googleFail(400, "INVALID_ARGUMENT", "* BatchEmbedContentsRequest.requests: at most 100 requests can be in one batch\n")
	}
	if why := c.allowed(); why != "" {
		return c.fail(why)
	}
	out, first := A{}, ""
	for i, x := range l {
		var b strings.Builder
		for _, p := range web.List(x, "content", "parts") {
			b.WriteString(web.Str(p, "text"))
		}
		t := b.String()
		if i == 0 {
			first = t
		}
		n := web.Int(x, size, 1, size, "outputDimensionality")
		c.spend(1+len(t)/4, 0)
		out = append(out, O{"values", floats(mind.Vector(t[:min(len(t), 32<<10)], n), false)})
	}
	c.note("embeddings", "ok", "model", c.model.id, "texts", len(l), "first", first)
	return Answer{Code: 200, Body: []byte(web.Pretty.JSON(pick(op == "embedContent", O{"embedding", out[0]}, O{"embeddings", out})))}
}
