package ai

import (
	"math/rand/v2"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/mind"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
)

// OpenAI's newer API, /v1/responses, as vLLM, Ollama and LiteLLM copy it. An answer is a list of items, and a stream
// tells of each part of each item when it begins, grows and ends.

func responseTurns(in any) []mind.Turn {
	var turns []mind.Turn
	if s := web.Str(in, "input"); s != "" {
		turns = []mind.Turn{{Role: "user", Text: s}}
	} else {
		turns = mind.Messages(web.List(in, "input"))
	}
	if s := web.Str(in, "instructions"); s != "" {
		turns = append([]mind.Turn{{Role: "system", Text: s}}, turns...)
	}
	return turns
}

// item is one thing in the answer.
type item struct {
	kind     pieceKind
	id, call string // its own name, and that of the call
	name     string
	text     string
}

// shape is how a server writes an item, and the part in it. done is false when it has only begun.
func (o openai) shape(x item, done bool) (whole, part web.O) {
	status, text := pick(done, "completed", "in_progress"), pick(done, x.text, "")
	switch {
	case x.kind == thinking && o.ollama:
		whole = web.O{"id", x.id, "type", "reasoning", "summary", web.A{}}
		if done {
			whole = web.O{"id", x.id, "type", "reasoning", "summary", web.A{web.O{"type", "summary_text", "text", text}}, "encrypted_content", text}
		}
	case x.kind == thinking:
		part = web.O{"text", text, "type", "reasoning_text"}
		whole = web.O{"id", x.id, "summary", web.A{}, "type", "reasoning", "content", pick(done, web.A{part}, nil), "encrypted_content", nil, "status", status}
	case x.kind == names && o.ollama:
		whole = web.O{"id", x.id, "type", "function_call", "status", status, "call_id", x.call, "name", x.name, "arguments", text}
	case x.kind == names:
		whole = web.O{"arguments", text, "call_id", x.call, "name", x.name, "type", "function_call", "id", x.id, "status", status}
	case o.ollama:
		part = web.O{"type", "output_text", "text", text}
		whole = web.O{"id", x.id, "type", "message", "status", status, "role", "assistant", "content", pick(done, web.A{part}, web.A{})}
	default:
		part = web.O{"annotations", web.A{}, "text", text, "type", "output_text", "logprobs", pick[any](o.provider != nil || !done, web.A{}, nil)}
		whole = web.O{"id", x.id, "content", pick(done, web.A{part}, web.A{}), "role", "assistant", "status", status, "type", "message"}
		if o.provider != nil {
			whole = append(whole, "phase", nil)
		}
	}
	return whole, part
}

// items are the parts of an answer.
func (o openai) items(a *ask) []item {
	s := a.says[0]
	name := func(prefix string) string {
		return prefix + pick(o.ollama, itoa(rand.IntN(999999)), web.RandomHex(16)) //nolint:gosec // Ollama's own are this short
	}
	var l []item
	if s.Thought != "" {
		l = append(l, item{kind: thinking, id: name("rs_"), text: s.Thought})
	}
	if s.Text != "" || len(s.Calls) == 0 {
		l = append(l, item{kind: saysText, id: name("msg_"), text: s.Text})
	}
	for i, c := range s.Calls {
		id := name("fc_")
		if o.ollama {
			id += "_" + itoa(i)
		}
		l = append(l, item{kind: names, id: id, call: "call_" + pick(o.ollama, web.RandomToken(8), web.RandomHex(16)), name: c.Name, text: a.args.JSON(c.Args)})
	}
	return l
}

func (o openai) responses(r *web.Req) {
	a := o.begin(r, responseTurns)
	if a == nil {
		return
	}
	in := a.in
	if len(a.Turns) == 0 {
		a.refuse("refused: no input")
		o.fail(r, 400, "BadRequestError", pick(o.ollama, "input must be a string or array: unexpected end of JSON input", "input: Field required"), "input")
		return
	}
	if id := web.Str(in, "previous_response_id"); id != "" && !o.ollama && o.provider == nil { // it keeps none
		a.refuse("refused: no such response")
		noResponse(r, id)
		return
	}
	leave, ok := o.ready(a)
	if !ok {
		return
	}
	defer leave()
	id := "resp_" + pick(o.ollama, itoa(rand.IntN(999999)), web.RandomHex(16)) //nolint:gosec // Ollama's own are this short
	if o.provider != nil {
		id = "resp_" + web.RandomToken(300)
	}
	list := o.items(a)
	whole := func(status string) web.O {
		out := web.A{}
		if status != "in_progress" {
			for _, x := range list {
				v, _ := o.shape(x, true)
				out = append(out, v)
			}
		}
		return o.response(a, id, status, out)
	}
	end := pick(a.says[0].finish == "length" && !o.ollama, "incomplete", "completed")
	if !web.Bool(in, "stream") {
		if a.speak(nil) {
			r.JSON(200, whole(end))
		}
		return
	}
	n := 0
	send := func(kind string, v ...any) bool {
		o := append(web.O{}, v...)
		o = append(o, "sequence_number", n, "type", "response."+kind)
		n++
		return r.StreamJSON("text/event-stream; charset=utf-8", "event: response."+kind+"\ndata: ", web.Compact, o, "\n\n")
	}
	if o.ollama { // which makes them of maps, whose keys come in the order of the alphabet
		send = func(kind string, v ...any) bool {
			m := mapped(web.O(v)).(map[string]any)
			m["sequence_number"], m["type"] = n, "response."+kind
			n++
			return r.StreamJSON("text/event-stream", "event: response."+kind+"\ndata: ", web.Go, m, "\n\n")
		}
	}
	proxied := o.provider != nil && o.provider(a.Model) != "openai"
	if proxied { // the proxy makes them up from another API's stream
		send = func(kind string, v ...any) bool {
			return sse(r, append(append(web.O{"type", "response." + kind}, v...), "model", a.Model))
		}
	}
	r.W.Set("Cache-Control", "no-cache")
	begun := whole("in_progress")
	if o.ollama {
		begun = web.O{"id", id, "object", "response", "status", "in_progress", "output", web.A{}}
	}
	send("created", "response", begun)
	send("in_progress", "response", begun)
	at := -1
	open := func() {
		at++
		v, part := o.shape(list[at], false)
		send("output_item.added", "output_index", at, "item", v)
		switch {
		case part == nil || proxied:
		case list[at].kind == thinking:
			send("reasoning_part.added", "content_index", 0, "item_id", list[at].id, "output_index", at, "part", part)
		default:
			send("content_part.added", "content_index", 0, "item_id", list[at].id, "output_index", at, "part", part)
		}
	}
	shut := func() {
		x := list[at]
		v, part := o.shape(x, true)
		switch {
		case x.kind == thinking && o.ollama:
			send("reasoning_summary_text.done", "item_id", x.id, "output_index", at, "text", x.text)
		case x.kind == thinking:
			send("reasoning_text.done", "content_index", 0, "item_id", x.id, "output_index", at, "text", x.text)
			send("reasoning_part.done", "content_index", 0, "item_id", x.id, "output_index", at, "part", part)
		case x.kind == names && o.ollama:
			send("function_call_arguments.done", "item_id", x.id, "output_index", at, "arguments", x.text)
		case x.kind == names:
			send("function_call_arguments.done", "arguments", x.text, "item_id", x.id, "name", x.name, "output_index", at)
		default:
			done := web.O{"content_index", 0, "item_id", x.id, "output_index", at, "text", x.text}
			if !o.ollama {
				done = web.O{"content_index", 0, "item_id", x.id, "logprobs", web.A{}, "output_index", at, "text", x.text}
			}
			send("output_text.done", done...)
			send("content_part.done", "content_index", 0, "item_id", x.id, "output_index", at, "part", part)
		}
		send("output_item.done", "output_index", at, "item", v)
	}
	ok = a.speak(func(_ int, p piece, _ bool) bool {
		if p.kind == ending && at >= 0 {
			return true
		}
		if at < 0 || p.kind == names || p.kind != list[at].kind && p.kind != arguments {
			if at >= 0 {
				shut()
			}
			open()
		}
		x := list[at]
		switch {
		case p.kind == thinking && o.ollama:
			return send("reasoning_summary_text.delta", "item_id", x.id, "output_index", at, "delta", p.text)
		case p.kind == thinking:
			return send("reasoning_text.delta", "content_index", 0, "delta", p.text, "item_id", x.id, "output_index", at)
		case p.kind == saysText && o.ollama:
			return send("output_text.delta", "item_id", x.id, "output_index", at, "content_index", 0, "delta", p.text)
		case p.kind == saysText:
			return send("output_text.delta", "content_index", 0, "delta", p.text, "item_id", x.id, "logprobs", web.A{}, "output_index", at)
		case p.kind == names && o.ollama: // all of them at once
			return send("function_call_arguments.delta", "item_id", x.id, "output_index", at, "delta", x.text)
		case p.kind == arguments && !o.ollama:
			return send("function_call_arguments.delta", "delta", p.text, "item_id", x.id, "output_index", at)
		}
		return true
	})
	if !ok {
		return
	}
	shut()
	final := whole(end)
	if o.ollama {
		final = web.O{"id", id, "object", "response", "status", "completed", "output", final.Get("output"), "usage", final.Get("usage")}
	}
	send(pick(end == "incomplete", "incomplete", "completed"), "response", final)
	if o.provider != nil {
		r.Stream("", "data: [DONE]\n\n")
	}
}

// mapped is a value with its objects as maps.
func mapped(v any) any {
	switch t := v.(type) {
	case web.O:
		m := map[string]any{}
		for i := 0; i+1 < len(t); i += 2 {
			k, _ := t[i].(string)
			m[k] = mapped(t[i+1])
		}
		return m
	case []any:
		l := make([]any, len(t))
		for i, x := range t {
			l[i] = mapped(x)
		}
		return l
	}
	return v
}

// response is the object that holds the items.
func (o openai) response(a *ask, id, status string, out web.A) web.O {
	in, used := a.in, a.out()
	given := func(key string, or any) any {
		if v := web.At(in, key); v != nil {
			return v
		}
		return or
	}
	finished := status != "in_progress"
	if o.ollama {
		return web.O{"id", id, "object", "response", "created_at", a.r.Now.Unix(), "status", status, "model", a.Model, "output", out,
			"usage", web.O{"input_tokens", a.tokens, "output_tokens", used, "total_tokens", a.tokens + used}}
	}
	var why any
	if status == "incomplete" {
		why = web.O{"reason", "max_output_tokens"}
	}
	thought := a.says[0].musing
	if o.provider != nil {
		v := web.O{"id", id, "created_at", a.r.Now.Unix(), "error", nil, "incomplete_details", why, "instructions", given("instructions", nil), "metadata", given("metadata", web.O{}), "model", a.Model, "object", "response", "output", out,
			"parallel_tool_calls", true, "temperature", given("temperature", json1), "tool_choice", given("tool_choice", "auto"), "tools", given("tools", web.A{}), "top_p", given("top_p", json1), "max_output_tokens", given("max_output_tokens", nil),
			"previous_response_id", given("previous_response_id", nil), "reasoning", web.O{"effort", nil, "summary", nil}, "status", status, "text", web.O{"format", web.O{"type", "text"}, "verbosity", "medium"}, "truncation", "disabled"}
		if finished {
			v = append(v, "usage", web.O{"input_tokens", a.tokens, "input_tokens_details", web.O{"audio_tokens", nil, "cached_tokens", 0, "text_tokens", nil}, "output_tokens", used, "output_tokens_details", web.O{"reasoning_tokens", thought, "text_tokens", nil}, "total_tokens", a.tokens + used, "cost", nil})
		} else {
			v = append(v, "usage", nil)
		}
		return append(v, "user", nil, "store", true, "background", false, "service_tier", "default", "top_logprobs", 0)
	}
	most := given("max_output_tokens", room(a.r)-a.tokens)
	v := web.O{"id", id, "created_at", a.r.Now.Unix(), "incomplete_details", why, "instructions", given("instructions", nil), "metadata", given("metadata", nil), "model", a.Model, "object", "response", "output", out,
		"parallel_tool_calls", given("parallel_tool_calls", true), "temperature", given("temperature", json1), "tool_choice", given("tool_choice", "auto"), "tools", given("tools", web.A{}), "top_p", given("top_p", json1), "background", false, "max_output_tokens", most, "max_tool_calls", nil,
		"previous_response_id", nil, "prompt", nil, "reasoning", given("reasoning", nil), "service_tier", "auto", "status", status, "text", given("text", nil), "top_logprobs", nil, "truncation", "disabled"}
	if finished {
		v = append(v, "usage", web.O{"input_tokens", a.tokens, "input_tokens_details", web.O{"cached_tokens", 0, "cache_write_tokens", 0, "input_tokens_per_turn", web.A{}, "cached_tokens_per_turn", web.A{}},
			"output_tokens", used, "output_tokens_details", web.O{"reasoning_tokens", thought, "tool_output_tokens", 0, "output_tokens_per_turn", web.A{}, "tool_output_tokens_per_turn", web.A{}}, "total_tokens", a.tokens + used})
	} else {
		v = append(v, "usage", nil)
	}
	return append(v, "user", nil, "presence_penalty", given("presence_penalty", nil), "frequency_penalty", given("frequency_penalty", nil), "kv_transfer_params", nil, "ec_transfer_params", nil, "input_messages", nil, "output_messages", nil)
}

// noResponse is what vLLM says of an answer that it has not kept, and it keeps none unless told to.
func noResponse(r *web.Req, id string) {
	vllmError(r, 404, "invalid_request_error", "Response with id '"+event.Cut(id, 100)+"' not found.", "response_id")
}
