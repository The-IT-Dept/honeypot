package ai

import (
	"github.com/the-it-dept/honeypot/internal/services/ai/mind"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
)

// Anthropic's own API, which vLLM and LiteLLM have as well: Claude Code and what is built like it speaks nothing else.

// anthropicTurns are the messages of such a request, with its system prompt, which stands apart.
func anthropicTurns(in any) []mind.Turn {
	turns := mind.Messages(web.List(in, "messages"))
	if s := mind.Content(web.At(in, "system")); s != "" {
		turns = append([]mind.Turn{{Role: "system", Text: s}}, turns...)
	}
	return turns
}

// anthropicFault says what is wrong in the words of that API.
func anthropicFault(r *web.Req, code int, _, msg, _ string) {
	kind := map[int]string{400: "invalid_request_error", 401: "authentication_error", 404: "not_found_error", 429: "rate_limit_error", 503: "overloaded_error", 529: "overloaded_error"}[code]
	r.JSON(code, web.O{"type", "error", "error", web.O{"type", pick(kind == "", "api_error", kind), "message", msg}})
}

// countTokens is what clients ask before they send a long conversation.
func (o openai) countTokens(r *web.Req) {
	a := o.begin(r, anthropicTurns)
	if a == nil {
		return
	}
	a.outcome["count_tokens"] = true
	a.note("counted")
	r.JSON(200, web.O{"input_tokens", a.tokens})
}

// Why a model stopped, in this API.
var whyStopped = map[string]string{"stop": "end_turn", "length": "max_tokens", "tool_calls": "tool_use"}

func (o openai) anthropic(r *web.Req) {
	a := o.begin(r, anthropicTurns)
	if a == nil {
		return
	}
	in := a.in
	if len(web.List(in, "messages")) == 0 {
		a.refuse("refused: no messages")
		o.fail(r, 400, "BadRequestError", "messages: Field required", "messages")
		return
	}
	leave, ok := o.ready(a)
	if !ok {
		return
	}
	defer leave()
	provider, claude, format := "", false, web.Compact
	if o.provider != nil {
		provider = o.provider(a.Model)
		claude, format = provider == "anthropic", web.Python
	}
	id := "chatcmpl-" + web.RandomHex(16)
	switch stream := web.Bool(in, "stream"); {
	case claude:
		id = "msg_01" + web.RandomToken(22)
	case provider != "" && stream:
		id = "msg_" + web.UUID()
	case provider != "" && provider != "hosted_vllm":
		id = "chatcmpl-" + web.RandomToken(29)
	}
	s := a.says[0]
	why := pick(s.stopped != "", "stop_sequence", whyStopped[s.finish])
	block := func(k pieceKind, call int, full bool) web.O {
		switch k {
		case thinking:
			v := web.O{"type", "thinking", "thinking", pick(full, s.Thought, "")}
			if provider != "" {
				return append(v, "signature", pick[any](full, nil, ""))
			}
			if full {
				v = append(v, "signature", web.RandomHex(16))
			}
			return v
		case names:
			c := s.Calls[call]
			tool := "toolu_01" + web.RandomToken(22)
			if !claude {
				tool = o.callID(a, call, c.Name)
			}
			var input any = web.O{}
			if full {
				input = c.Args
			}
			return web.O{"type", "tool_use", "id", tool, "name", c.Name, "input", input}
		}
		return web.O{"type", "text", "text", pick(full, s.Text, "")}
	}
	usage := func(out int) web.O {
		u := web.O{"input_tokens", a.tokens, "output_tokens", out}
		if claude {
			u = web.O{"input_tokens", a.tokens, "cache_creation_input_tokens", 0, "cache_read_input_tokens", 0, "cache_creation", web.O{"ephemeral_5m_input_tokens", 0, "ephemeral_1h_input_tokens", 0}, "output_tokens", out, "service_tier", "standard"}
		}
		return u
	}
	if !web.Bool(in, "stream") {
		if !a.speak(nil) {
			return
		}
		var l web.A
		if s.Thought != "" {
			l = append(l, block(thinking, 0, true))
		}
		if s.Text != "" || len(s.Calls) == 0 {
			l = append(l, block(saysText, 0, true))
		}
		for i := range s.Calls {
			l = append(l, block(names, i, true))
		}
		switch u := usage(s.out); {
		case claude:
			r.JSON(200, web.O{"model", a.Model, "id", id, "type", "message", "role", "assistant", "content", l, "stop_reason", why, "stop_sequence", or(s.stopped), "usage", append(u, "total_tokens", a.tokens+s.out)})
		case provider != "":
			r.JSON(200, web.O{"id", id, "type", "message", "role", "assistant", "model", a.Model, "stop_sequence", or(s.stopped), "usage", append(u, "total_tokens", a.tokens+s.out), "content", l, "stop_reason", why})
		default:
			v := web.O{"id", id, "type", "message", "role", "assistant", "content", l, "model", a.Model, "stop_reason", why}
			if s.stopped != "" {
				v = append(v, "stop_sequence", s.stopped)
			}
			r.JSON(200, append(v, "usage", u))
		}
		return
	}
	send := func(kind string, v ...any) bool {
		r.W.Set("Cache-Control", "no-cache")
		return r.Stream("text/event-stream; charset=utf-8", "event: "+kind+"\ndata: "+format.JSON(append(web.O{"type", kind}, v...))+"\n\n")
	}
	send("message_start", "message", web.O{"id", id, "type", "message", "role", "assistant", "content", web.A{}, "model", a.Model, "stop_reason", nil, "stop_sequence", nil, "usage", usage(0)})
	at, open := -1, pieceKind(-1) // the block that is being sent
	shut := func() {
		if open == thinking && provider == "" {
			send("content_block_delta", "index", at, "delta", web.O{"type", "signature_delta", "signature", web.RandomHex(16)})
		}
		if open >= 0 {
			send("content_block_stop", "index", at)
		}
	}
	ok = a.speak(func(_ int, p piece, last bool) bool {
		if p.kind == ending && open >= 0 {
			return true
		}
		if kind := pick(p.kind == ending, saysText, p.kind); p.kind == names || kind != open && (kind != arguments || open != names) {
			shut()
			at, open = at+1, kind
			send("content_block_start", "index", at, "content_block", block(kind, p.call, false))
			if claude && at == 0 {
				send("ping")
			}
		}
		d := web.O{"type", "text_delta", "text", p.text}
		switch p.kind {
		case names, ending:
			return true
		case thinking:
			d = web.O{"type", "thinking_delta", "thinking", p.text}
		case arguments:
			d = web.O{"type", "input_json_delta", "partial_json", p.text}
		}
		return send("content_block_delta", "index", at, "delta", d)
	})
	if !ok {
		return
	}
	shut()
	send("message_delta", "delta", web.O{"stop_reason", why, "stop_sequence", or(s.stopped)}, "usage", web.O{"input_tokens", a.tokens, "output_tokens", s.out})
	send("message_stop")
}
