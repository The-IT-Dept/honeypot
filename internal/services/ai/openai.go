package ai

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"
	"math/rand/v2"
	"strings"
	"unicode/utf8"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/mind"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
)

// openai serves the API that OpenAI made common, in the words of one of the servers that copy it.
type openai struct {
	// model resolves a requested name. ok is false when there is no such model.
	model func(r *web.Req, name string) (string, bool)
	// fail answers with an error. param is the part of the request that it is about.
	fail func(r *web.Req, code int, kind, msg, param string)
	// prepare sets what depends on the server and its model, and says what is wrong with the request, if anything is.
	prepare func(a *ask) *fault
	// ollama is for the fields of that server. The others are vLLM's.
	ollama bool
	// provider is, at a proxy, whose model it is.
	provider func(model string) string
	// heads sets what else it says in the headers of an answer.
	heads func(a *ask)
	// named makes the number of an answer, and dress turns what vLLM says into what this server does.
	named func(r *web.Req) string
	dress func(a *ask, v web.O) web.O
}

// as is an answer, or a part of one that is streamed, in the server's own words.
func (o openai) as(a *ask, v web.O) web.O {
	if o.dress == nil {
		return v
	}
	return o.dress(a, v)
}

// keep takes some keys of v in the order of names, each as "key" or "key:what it is called here".
func keep(v any, names string) web.O {
	o, _ := v.(web.O)
	l := web.O{}
	for n := range strings.FieldsSeq(names) {
		k, as, ok := strings.Cut(n, ":")
		l = append(l, pick(ok, as, k), o.Get(k))
	}
	return l
}

// choices does so for the choices of an answer.
func choices(v web.O, do func(c web.O) web.O) web.A {
	l := web.A{}
	from, _ := v.Get("choices").(web.A)
	for _, c := range from {
		l = append(l, do(c.(web.O)))
	}
	return l
}

// fault is why a request is refused.
type fault struct {
	code             int
	kind, msg, param string
}

func (o openai) routes() []web.Route {
	return []web.Route{
		web.On("POST", "/v1/chat/completions", o.chat),
		web.On("POST", "/v1/completions", o.complete),
		web.On("POST", "/v1/responses", o.responses),
	}
}

const busyText = "The server is overloaded, please try again later."

// begin reads a request and finds its model. turns takes the messages out of the body. The answer is nil if the client
// has been told what is wrong already.
func (o openai) begin(r *web.Req, turns func(in any) []mind.Turn) *ask {
	in := parsed(r)
	if in == nil {
		o.fail(r, 400, "BadRequestError", pick(o.ollama, pick(len(r.Body) == 0, "EOF", "invalid character '"+event.Cut(string(r.Body), 1)+"' looking for beginning of value"), "Invalid request body: expected a JSON object"), "")
		return nil
	}
	asked := web.Str(in, "model")
	name, ok := o.model(r, asked)
	a := newAsk(r, name, turns(in), in)
	if !ok {
		a.Model = ""
		a.refuse("no such model")
		o.fail(r, 404, "NotFoundError", "The model `"+event.Cut(asked, 256)+"` does not exist.", "model")
		return nil
	}
	return a
}

// ready prepares it and waits for its turn. It reports false when the client has been told that it will not have one.
func (o openai) ready(a *ask) (leave func(), ok bool) {
	if f := o.prepare(a); f != nil {
		a.refuse("refused: " + f.msg)
		o.fail(a.r, f.code, f.kind, f.msg, f.param)
		return nil, false
	}
	leave, ok = a.sit()
	switch {
	case ok && o.heads != nil:
		o.heads(a)
	case !ok:
		o.fail(a.r, 503, "ServiceUnavailableError", pick(o.ollama, "server busy, please try again.  maximum pending requests exceeded", busyText), "")
	}
	return leave, ok
}

// callID is the name that a server gives to a call of a tool.
func (o openai) callID(a *ask, i int, name string) string {
	switch {
	case o.ollama:
		return "call_" + strings.ToLower(web.RandomToken(8))
	case strings.Contains(strings.ToLower(a.Model), "kimi"):
		return "functions." + name + ":" + itoa(i)
	}
	return "chatcmpl-tool-" + web.RandomHex(16)
}

// fingerprint is what vLLM calls its own configuration, once and for all.
func fingerprint(r *web.Req) string {
	return fmt.Sprintf("vllm-%s-tp%d-%s", r.M.Versions.VLLM, len(r.M.GPUs), r.M.Seed.Hex("vllm/fingerprint", 8))
}

func (o openai) chat(r *web.Req) {
	a := o.begin(r, func(in any) []mind.Turn { return mind.Messages(web.List(in, "messages")) })
	if a == nil {
		return
	}
	if len(a.Turns) == 0 {
		a.refuse("refused: no messages")
		o.fail(r, 400, "BadRequestError", pick(o.ollama, "[] is too short - 'messages'", "messages: Field required"), "")
		return
	}
	a.n = pick(o.ollama, 1, web.Int(a.in, 1, 1, maxSays, "n"))
	o.converse(a)
}

// batch is vLLM's call for several conversations at once, each of which gets a choice of the one answer.
func (o openai) batch(r *web.Req) {
	a := o.begin(r, func(in any) []mind.Turn { return mind.Messages(web.List(in, "messages", "0")) })
	if a == nil {
		return
	}
	l := web.List(a.in, "messages")
	if len(l) == 0 || len(a.Turns) == 0 {
		a.refuse("refused: no messages")
		o.fail(r, 400, "BadRequestError", "messages: Field required", "")
		return
	}
	for i, x := range l[:min(len(l), maxSays)] {
		turns, _ := x.([]any)
		b := newAsk(r, a.Model, mind.Messages(turns), a.in)
		o.prepare(b)
		b.think()
		if i > 0 {
			a.tokens += b.tokens
			b.replied()
			b.note("answered in a batch")
		}
		a.says = append(a.says, b.says[0])
	}
	o.converse(a)
}

func (o openai) converse(a *ask) {
	r, in := a.r, a.in
	leave, ok := o.ready(a)
	if !ok {
		return
	}
	defer leave()
	id, now := "chatcmpl-"+pick(o.ollama, itoa(rand.IntN(999)), web.RandomHex(16)), r.Now.Unix() //nolint:gosec // Ollama's own are this short
	if o.named != nil {
		id = o.named(r)
	}
	ids := make([][]string, len(a.says))
	for i, s := range a.says {
		for k, c := range s.Calls {
			ids[i] = append(ids[i], o.callID(a, k, c.Name))
		}
	}
	logs := web.Bool(in, "logprobs")
	if !web.Bool(in, "stream") {
		if !a.speak(nil) {
			return
		}
		var l web.A
		for i, s := range a.says {
			l = append(l, o.choice(a, i, s, ids[i], logs))
		}
		v := web.O{"id", id, "object", "chat.completion", "created", now, "model", a.Model}
		if o.ollama {
			r.JSON(200, append(v, "system_fingerprint", "fp_ollama", "choices", l, "usage", o.usage(a, true)))
			return
		}
		r.JSON(200, o.as(a, append(v, "choices", l, "service_tier", nil, "system_fingerprint", fingerprint(r), "usage", o.usage(a, true),
			"prompt_logprobs", nil, "prompt_token_ids", nil, "prompt_text", nil, "kv_transfer_params", nil, "ec_transfer_params", nil, "metrics", nil)))
		return
	}
	counted := web.Bool(in, "stream_options", "include_usage")
	chunk := func(choices web.A, more ...any) bool {
		v := web.O{"id", id, "object", "chat.completion.chunk", "created", now, "model", a.Model}
		if o.ollama {
			v = append(v, "system_fingerprint", "fp_ollama")
		}
		return sse(r, o.as(a, append(append(v, "choices", choices), more...)))
	}
	if !o.ollama {
		for i := range a.says {
			chunk(web.A{web.O{"index", i, "delta", web.O{"role", "assistant", "content", ""}, "logprobs", nil, "finish_reason", nil}})
		}
	}
	ok = a.speak(func(i int, p piece, last bool) bool {
		s := a.says[i]
		if o.ollama {
			d := web.O{"role", "assistant", "content", pick(p.kind == saysText, p.text, "")}
			switch p.kind {
			case thinking:
				d = append(d, "reasoning", p.text)
			case names: // the whole call comes at once
				d = append(d, "tool_calls", o.calls(a, s, ids[i])[p.call:p.call+1])
			case arguments:
				return true
			}
			c := web.O{"index", 0, "delta", d, "finish_reason", nil}
			if last && p.kind != ending {
				if !chunk(web.A{c}) {
					return false
				}
				c = web.O{"index", 0, "delta", web.O{"role", "assistant", "content", ""}}
			}
			if last {
				c = c.Set("finish_reason", s.finish)
			}
			return chunk(web.A{c})
		}
		d := web.O{}
		switch p.kind {
		case thinking:
			d = web.O{"reasoning", p.text}
		case names:
			d = web.O{"tool_calls", web.A{web.O{"id", ids[i][p.call], "type", "function", "index", p.call, "function", web.O{"name", p.text}}}}
		case arguments:
			d = web.O{"tool_calls", web.A{web.O{"index", p.call, "function", web.O{"arguments", p.text}}}}
		case saysText:
			d = web.O{"content", p.text}
		case ending:
			if len(s.Calls) == 0 {
				d = web.O{"content", ""}
			}
		}
		c := web.O{"index", i, "delta", d, "logprobs", nil, "finish_reason", nil}
		if logs {
			defer r.Passing()()
			c = c.Set("logprobs", o.odds(a, []piece{p}))
		}
		if !last {
			return chunk(web.A{append(c, "token_ids", nil)})
		}
		c = append(c.Set("finish_reason", finish(a, s)), "stop_reason", or(s.stopped), "token_ids", nil)
		if counted {
			return chunk(web.A{c})
		}
		return chunk(web.A{c}, "system_fingerprint", fingerprint(r))
	})
	if !ok {
		return
	}
	if counted {
		if o.ollama {
			chunk(web.A{}, "usage", o.usage(a, true))
		} else {
			chunk(web.A{}, "usage", o.usage(a, false), "system_fingerprint", fingerprint(r))
		}
	}
	r.Stream("", "data: [DONE]\n\n")
}

// finish is "stop" for a tool that the client chose itself.
func finish(a *ask, s saying) string {
	if s.finish == "tool_calls" && a.Must != "" && a.Must != "required" {
		return "stop"
	}
	return s.finish
}

// calls are the tools of an answer.
func (o openai) calls(a *ask, s saying, ids []string) web.A {
	var l web.A
	for i, c := range s.Calls {
		v := web.O{"id", ids[i]}
		if o.ollama {
			v = append(v, "index", i)
		}
		l = append(l, append(v, "type", "function", "function", web.O{"name", c.Name, "arguments", a.args.JSON(c.Args)}))
	}
	return l
}

// choice is an answer in full.
func (o openai) choice(a *ask, i int, s saying, ids []string, logs bool) web.O {
	if o.ollama {
		m := web.O{"role", "assistant", "content", s.Text}
		if s.Thought != "" {
			m = append(m, "reasoning", s.Thought)
		}
		if len(ids) > 0 {
			m = append(m, "tool_calls", o.calls(a, s, ids))
		}
		return web.O{"index", i, "message", m, "finish_reason", s.finish}
	}
	var text any = s.Text
	if s.Text == "" && (len(ids) > 0 || s.Thought != "") {
		text = nil
	}
	m := web.O{"role", "assistant", "content", text, "refusal", nil, "annotations", nil, "audio", nil, "function_call", nil}
	if len(ids) > 0 {
		m = append(m, "tool_calls", o.calls(a, s, ids))
	}
	m = append(m, "reasoning", or(s.Thought))
	var odds any
	if logs {
		odds = o.odds(a, s.pieces)
	}
	return web.O{"index", i, "message", m, "logprobs", odds, "finish_reason", finish(a, s), "stop_reason", or(s.stopped), "token_ids", nil, "routed_experts", nil}
}

// or is null for no text.
func or(s string) any { return pick[any](s == "", nil, s) }

// sse sends a server-sent event with a JSON body.
func sse(r *web.Req, v any) bool {
	r.W.Set("Cache-Control", "no-cache")
	return r.StreamJSON("text/event-stream; charset=utf-8", "data: ", web.Compact, v, "\n\n")
}

// usage counts the tokens. nulls is for vLLM's answers in full, which say of what is not counted that it is not.
func (o openai) usage(a *ask, nulls bool) web.O {
	out, thought := a.out(), 0
	for _, s := range a.says {
		thought += s.musing
	}
	if o.ollama {
		return web.O{"prompt_tokens", a.tokens, "completion_tokens", out, "total_tokens", a.tokens + out}
	}
	v := web.O{"prompt_tokens", a.tokens, "total_tokens", a.tokens + out, "completion_tokens", out}
	if nulls {
		v = append(v, "prompt_tokens_details", nil)
	}
	if reasons(a.Model) {
		return append(v, "completion_tokens_details", web.O{"reasoning_tokens", thought})
	}
	if nulls {
		v = append(v, "completion_tokens_details", nil)
	}
	return v
}

// likely are tokens that a model might have said instead, for those who ask how sure it was.
var likely = strings.Split(" the| a| and| of| to| is|,|.| in| I| It|The| that| for|\n| on| with| as| this| an", "|")

// chances is how sure the model was of a token, and of the ones it did not say.
func chances(a *ask, at int, token string, top int) (sure float64, others []string, each []float64) {
	h := mind.Hash(a.Model, token, itoa(at))
	sure = -math.Pow(float64(h%1000)/1000, 6) * 2.4
	left := math.Log(max(1-math.Exp(sure), 1e-6))
	for i := range top {
		t := likely[(int(h>>10%20)+i*7)%len(likely)] //nolint:gosec // small
		if t == token {
			t += "s"
		}
		left -= 0.4 + float64(h>>(12+i*4)%16)/6
		others, each = append(others, t), append(each, math.Round(left*1e6)/1e6)
	}
	return math.Round(sure*1e6) / 1e6, others, each
}

// room charges for how likely some of the n tokens of an answer were, before it is worked out for token i. That is far
// more than the token: every one of up to 128 answers may tell it of each token of a long question, with 20 others.
func (a *ask) room(i, n, top int) bool {
	const step = 64
	if i%step != 0 {
		return true
	}
	why := budget.Rest(a.r.Context())
	if why == nil && !a.r.Hold(min(n-i, step)*(400+500*top)) {
		why = budget.ErrSpent
	}
	if why != nil {
		a.r.W.Abort(why)
	}
	return why == nil
}

func (o openai) odds(a *ask, l []piece) web.O {
	top := web.Int(a.in, 0, 0, 20, "top_logprobs")
	one := func(t string, p float64) web.O {
		var b web.A
		for _, c := range []byte(t) {
			b = append(b, int(c))
		}
		return web.O{"token", t, "logprob", p, "bytes", b}
	}
	out := web.A{}
	for i, p := range l {
		if p.kind == ending {
			continue
		}
		if !a.room(i, len(l), top) {
			break
		}
		sure, others, each := chances(a, i, p.text, max(top-1, 0))
		alt := web.A{}
		if top > 0 {
			alt = append(alt, one(p.text, sure))
		}
		for k, t := range others {
			alt = append(alt, one(t, each[k]))
		}
		out = append(out, one(p.text, sure).With("top_logprobs", alt))
	}
	return web.O{"content", out}
}

// prompts are what the older call has to go on with: one text, several, or the numbers of tokens, which here have no
// words to them.
func prompts(in any) []string {
	switch t := web.At(in, "prompt").(type) {
	case string:
		return []string{t}
	case []any:
		var l []string
		for _, x := range t[:min(len(t), maxSays)] {
			switch x := x.(type) {
			case string:
				l = append(l, x)
			case []any:
				l = append(l, detokenized(x))
			case json.Number:
				return []string{detokenized(t)}
			}
		}
		return l
	}
	return nil
}

// promptTurns are the same as a conversation, for the record of a request that goes no further.
func promptTurns(in any) (l []mind.Turn) {
	for _, s := range prompts(in) {
		l = append(l, mind.Turn{Role: "user", Text: s})
	}
	return l
}

func (o openai) complete(r *web.Req) {
	a := o.begin(r, promptTurns)
	if a == nil {
		return
	}
	in := a.in
	a.Turns, a.texts, a.suffix = nil, prompts(in), web.Str(in, "suffix")
	if len(a.texts) == 0 || a.texts[0] == "" && !o.ollama {
		a.refuse("refused: no prompt")
		o.fail(r, 400, "BadRequestError", "Either prompt or prompt_embeds must be provided and non-empty.", "")
		return
	}
	a.tokens = 0
	for _, t := range a.texts {
		a.tokens += max(1, mind.Count(r.Context(), a.Model, t))
	}
	silent := false // only the prompt is wanted, with how likely it was
	if !o.ollama {
		a.n, a.echoes = web.Int(in, 1, 1, maxSays, "n"), web.Bool(in, "echo")
		if most, set := number(in, "max_tokens"); !set {
			a.limit = 16 // the default of this older call
		} else {
			silent = a.echoes && most == 0
		}
	}
	leave, ok := o.ready(a)
	if !ok {
		return
	}
	defer leave()
	if silent {
		for i := range a.says {
			a.says[i] = saying{Answer: mind.Answer{Text: a.texts[i/a.n]}, finish: "length", pieces: []piece{{kind: saysText, text: a.texts[i/a.n]}}}
		}
	}
	id, now := "cmpl-"+pick(o.ollama, itoa(rand.IntN(999)), web.RandomHex(16)), r.Now.Unix() //nolint:gosec // Ollama's own are this short
	if o.named != nil {
		id = o.named(r)
	}
	top, logs := number(in, "logprobs")
	part := func(l web.A, more ...any) web.O {
		v := web.O{"id", id, "object", "text_completion", "created", now, "model", a.Model}
		if o.ollama {
			return append(append(v, "system_fingerprint", "fp_ollama", "choices", l), more...)
		}
		return append(append(v, "choices", l), more...)
	}
	counted := web.Bool(in, "stream_options", "include_usage")
	if web.Bool(in, "stream") {
		offsets := make([]int, len(a.says))
		ok := a.speak(func(i int, p piece, last bool) bool {
			s := a.says[i]
			var end any
			if last {
				end = s.finish
			}
			if o.ollama {
				return sse(r, part(web.A{web.O{"text", p.text, "index", 0, "finish_reason", end}}))
			}
			c := web.O{"index", i, "text", p.text, "logprobs", nil, "finish_reason", end, "stop_reason", nil, "prompt_token_ids", nil, "token_ids", nil}
			if logs {
				defer r.Passing()()
				c = c.Set("logprobs", o.oldOdds(a, mind.Split(r.Context(), a.Model, p.text), offsets[i], int(top)))
			}
			offsets[i] += utf8.RuneCountInString(p.text)
			if last {
				c = c.Set("stop_reason", or(s.stopped))
				if !counted {
					return sse(r, o.as(a, part(web.A{c}, "system_fingerprint", fingerprint(r))))
				}
			}
			return sse(r, o.as(a, part(web.A{c})))
		})
		if !ok {
			return
		}
		if counted {
			v := part(web.A{}, "usage", o.usage(a, false))
			if !o.ollama {
				v = append(v, "system_fingerprint", fingerprint(r))
			}
			sse(r, o.as(a, v))
		}
		r.Stream("", "data: [DONE]\n\n")
		return
	}
	if !a.speak(nil) {
		return
	}
	var l web.A
	for i, s := range a.says {
		if o.ollama {
			l = append(l, web.O{"text", s.Text, "index", i, "finish_reason", s.finish})
			continue
		}
		var odds any
		if logs {
			if !a.room(0, 1, 0) {
				return
			}
			odds = o.oldOdds(a, mind.Split(r.Context(), a.Model, s.Text), 0, int(top))
		}
		l = append(l, web.O{"index", i, "text", s.Text, "logprobs", odds, "finish_reason", s.finish, "stop_reason", or(s.stopped), "token_ids", nil, "prompt_logprobs", nil, "prompt_token_ids", nil, "routed_experts", nil})
	}
	if o.ollama {
		r.JSON(200, part(l, "usage", o.usage(a, true)))
		return
	}
	r.JSON(200, o.as(a, part(l, "service_tier", nil, "system_fingerprint", fingerprint(r), "usage", o.usage(a, true).Set("completion_tokens_details", nil), "kv_transfer_params", nil, "ec_transfer_params", nil, "metrics", nil)))
}

// oldOdds is the same in the older call's shape. Nothing says how likely the first token of all was.
func (o openai) oldOdds(a *ask, tokens []string, offset, top int) web.O {
	at, sure, said, others := web.A{}, web.A{}, web.A{}, web.A{}
	for i, t := range tokens {
		if !a.room(i, len(tokens), min(max(top-1, 0), 4)) {
			break
		}
		at, said = append(at, offset), append(said, t)
		offset += utf8.RuneCountInString(t)
		if a.echoes && at[i] == 0 {
			sure, others = append(sure, nil), append(others, nil)
			continue
		}
		p, alt, each := chances(a, i, t, min(max(top-1, 0), 4))
		all := web.O{t, p}
		for k, x := range alt {
			all = all.Set(x, each[k])
		}
		sure, others = append(sure, p), append(others, all)
	}
	return web.O{"text_offset", at, "token_logprobs", sure, "tokens", said, "top_logprobs", others}
}

// embedding is a vector in the form that a client asked for.
func embedding(in any, v []float64) any {
	if !strings.EqualFold(web.Str(in, "encoding_format"), "base64") {
		return v
	}
	b := make([]byte, 0, 4*len(v))
	for _, f := range v {
		b = binary.LittleEndian.AppendUint32(b, math.Float32bits(float32(f)))
	}
	return base64.StdEncoding.EncodeToString(b)
}

// noteEmbedding records texts that somebody wanted numbers for.
func noteEmbedding(r *web.Req, model string, texts []string, tokens int, why string) {
	a := &ask{r: r, in: parsed(r), texts: texts, tokens: tokens, outcome: map[string]any{"embedding": true, "inputs": len(texts)}}
	a.Model = model
	a.note(why)
}
