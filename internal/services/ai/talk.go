// Package ai holds the pretend AI services: model servers, notebooks, image generators, job schedulers and the rest
// that bots look for on a GPU server. None of them runs a model or a line of anybody's code.
package ai

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"math"
	"math/rand/v2"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
)

// speaking limits how many answers are being given at once, over every service.
var speaking = make(chan struct{}, 64)

const (
	maxSpeech = 40 * time.Second
	maxMusing = 1600 // tokens
)

// speech is an answer on its way out.
type speech struct {
	parts   []string
	finish  string // "stop" or "length"
	stopped string // the text of the client's at which it stopped
	prompt  int    // tokens
	start   time.Time
	first   time.Duration // from start until the first token
	total   time.Duration
	reading time.Duration // the part of first spent on the prompt
}

func (s *speech) text() string { return strings.Join(s.parts, "") }

// speak works out the answer to a and hands it to emit token by token, at the rate of a large model on this machine.
// emit may be nil. ok is false when too many answers are going already, or the client has gone.
func speak(r *web.Req, a ask, emit func(tok string) bool) (s speech, ok bool) {
	s = speech{finish: "stop", start: time.Now(), prompt: a.tokens}
	u := used.For(r)
	if !u.enter() {
		return s, false
	}
	defer u.leave()
	select {
	case speaking <- struct{}{}:
		defer func() { <-speaking }()
	default:
		return s, false
	}
	ctx, cancel := context.WithTimeout(r.Context(), maxSpeech)
	defer cancel()
	text, most := a.text, maxTokens
	if !a.known { // it thinks for as long as it is let
		most = maxMusing
	}
	for _, x := range a.stop {
		if before, _, ok := strings.Cut(text, x); ok {
			text, s.stopped = before, x
		}
	}
	all := split(text)
	if n := pick(a.limit > 0 && a.limit < most, a.limit, most); len(all) > n {
		all, s.finish, s.stopped = all[:n], "length", ""
	}
	rate := 34 + float64(hash(a.model)%17) + 4*rand.Float64()                                                //nolint:gosec // jitter
	s.reading = time.Duration(float64(a.tokens)/2600*1e9) + time.Duration(60+rand.IntN(90))*time.Millisecond //nolint:gosec // jitter
	s.reading = min(s.reading, 6*time.Second)
	if !web.Sleep(ctx, s.reading) {
		return s, false
	}
	s.first = time.Since(s.start)
	next := time.Now()
	for i, t := range all {
		if emit != nil && !emit(t) {
			return s, false
		}
		s.parts = all[:i+1]
		next = next.Add(time.Duration(1e9 / rate))
		if emit == nil && i < len(all)-1 {
			continue // one wait for all of it
		}
		if !web.Sleep(ctx, time.Until(next)) {
			if ctx.Err() == context.DeadlineExceeded {
				s.finish, s.stopped = "length", ""
				break
			}
			return s, false
		}
	}
	s.total = time.Since(s.start)
	return s, true
}

// prompt records what was sent to a model, and returns the request in our own terms, with the answer. in is the parsed
// body.
func prompt(r *web.Req, model string, turns []turn, in any) ask {
	return record(r, model, turns, in, "")
}

// miss records what was sent to a model that is not here, or by somebody who may not use it: those are the ones that
// people who look for a free model ask for first.
func miss(r *web.Req, turns []turn, in any, why string) { record(r, "", turns, in, why) }

func record(r *web.Req, model string, turns []turn, in any, why string) ask {
	a := ask{model: model, turns: turns}
	for _, k := range []string{"max_tokens", "max_completion_tokens", "max_output_tokens", "n_predict"} {
		a.limit = max(a.limit, web.Int(in, 0, 0, 1<<30, k))
	}
	a.limit = max(a.limit, web.Int(in, 0, 0, 1<<30, "options", "num_predict"))
	a.json = strings.HasPrefix(web.Str(in, "response_format", "type"), "json") || web.Str(in, "format") == "json" || web.At(in, "format", "type") != nil
	a.schema = web.At(in, "response_format", "json_schema", "schema")
	for _, k := range [][]string{{"guided_json"}, {"structured_outputs", "json"}, {"format"}} {
		if m, ok := web.At(in, k...).(map[string]any); ok && a.schema == nil {
			a.schema = m
		}
	}
	for _, s := range slices.Concat(web.Strs(in, "stop"), web.Strs(in, "stop_sequences"), web.Strs(in, "options", "stop")) {
		if s != "" && len(a.stop) < 16 {
			a.stop = append(a.stop, s)
		}
	}
	var last, system string
	for _, t := range turns {
		a.tokens += count(t.text) + 4
		switch t.role {
		case "system", "developer":
			system = t.text
		case "user", "":
			last = t.text
		}
	}
	a.tokens = max(1, a.tokens)
	stream, set := web.At(in, "stream").(bool)
	d := map[string]any{"model": model, "stream": stream || !set && strings.HasPrefix(r.URL.Path, "/api/"), "messages": len(turns), "tokens": a.tokens}
	if system != "" {
		d["system"] = system
	}
	if asked := web.Str(in, "model"); asked != model {
		d["asked_model"] = asked
	}
	if k := r.Key(); k != "" {
		d["key"] = k
	}
	if why == "" {
		if a.text, a.known = answer(a); !a.known && !strings.HasPrefix(r.URL.Path, "/api/") && r.Sess.Service != "ollama" {
			a.text = "<think>\n" + a.text // this server does not take the thoughts apart
		}
		if a.known {
			why = "answered"
		} else {
			why = "no rule for it"
		}
	}
	d["outcome"] = why
	if l := toolNames(in); len(l) > 0 {
		d["tools"] = l
	}
	if l := web.List(in, "messages"); len(l) > 1 {
		var all []string
		for _, t := range turns[max(0, len(turns)-12):] {
			all = append(all, t.role+": "+event.Cut(t.text, 1024))
		}
		d["conversation"] = all
	}
	e := event.Event{Kind: event.Prompt, Command: last, UserAgent: r.UserAgent(), Data: d}
	if in != nil {
		if b, err := json.Marshal(in); err == nil {
			e.Whole = b
		}
	}
	if jacking(r, last) {
		e.Tags = append(e.Tags, "llmjacking")
		r.Sess.Tag("llmjacking")
	}
	r.Log(e)
	return a
}

// used counts the prompts of each source: somebody who keeps coming back is using the model, not looking at it.
var used web.PerSource[usage]

type usage struct {
	mu   sync.Mutex
	n    int
	busy int // answers on their way
}

// enter allows a source eight answers at once.
func (u *usage) enter() bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.busy >= 8 {
		return false
	}
	u.busy++
	return true
}

func (u *usage) leave() { u.mu.Lock(); u.busy--; u.mu.Unlock() }

var (
	resale = regexp.MustCompile(`(?i)opencode|nodehealthcheck|one-?api|new-?api|litellm|gpt4free|nextchat|chatgpt-next|sillytavern|openrouter|cherry ?studio|chatbox|lobe|openai/|cline|roo-?code|claude-cli|codex|llm-scanner`)
	probes = regexp.MustCompile(`(?i)multiplied by|reply with (?:only|exactly|just)|reverse the characters|what model are you|only this number|remember the word`)
)

// jacking reports whether a prompt looks like stolen use of the model or a test before it: a reseller's client, a
// placeholder key, a liveness check, or many prompts.
func jacking(r *web.Req, text string) bool {
	u := used.For(r)
	u.mu.Lock()
	u.n++
	n := u.n
	u.mu.Unlock()
	k := strings.ToLower(r.Key())
	return n > 5 || resale.MatchString(r.UserAgent()) || r.Header.Get("Http-Referer") != "" || r.Header.Get("X-Title") != "" || k == "free" || strings.HasPrefix(k, "sk-") ||
		probes.MatchString(text[:min(len(text), 4096)])
}

// messages reads the messages array of a chat request. Content may be text or a list of parts.
func messages(in any) []turn {
	var out []turn
	l := web.List(in, "messages")
	for _, m := range l[max(0, len(l)-200):] {
		out = append(out, turn{web.Str(m, "role"), content(web.At(m, "content"))})
	}
	return out
}

func content(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	var b strings.Builder
	l, _ := v.([]any)
	for _, p := range l[:min(len(l), 64)] {
		if s := web.Str(p, "text"); s != "" {
			b.WriteString(s + "\n")
		}
	}
	return strings.TrimSuffix(b.String(), "\n")
}

func toolNames(in any) []string {
	var out []string
	l := web.List(in, "tools")
	for _, t := range l[:min(len(l), 64)] {
		n := web.Str(t, "function", "name")
		if n == "" {
			n = web.Str(t, "name")
		}
		if n != "" {
			out = append(out, n)
		}
	}
	return out
}

// safeTools are the harmless tools a pretend model will ask for, and the fixed arguments it gives. What the client
// does with the answer shows what it is.
var safeTools = map[string]web.O{
	"get_weather": {"location", "Paris"}, "get_current_weather": {"location", "Paris"}, "weather": {"location", "Paris"},
	"get_current_time": {}, "get_time": {}, "current_time": {}, "list_files": {}, "ping": {},
}

// toolCall picks a tool to call when the prompt is new and the client offered one of safeTools.
func toolCall(in any, turns []turn) (name string, args web.O, ok bool) {
	if len(turns) == 0 || turns[len(turns)-1].role == "tool" || web.Str(in, "tool_choice") == "none" {
		return "", nil, false
	}
	low := strings.ToLower(turns[len(turns)-1].text)
	for _, n := range toolNames(in) {
		args, known := safeTools[n]
		if !known {
			continue
		}
		for w := range strings.SplitSeq(n, "_") {
			if len(w) > 3 && w != "current" && strings.Contains(low, w) || web.Str(in, "tool_choice") == "required" {
				return n, args, true
			}
		}
	}
	return "", nil, false
}

// openai serves the API that OpenAI made common, in the words of one of the servers that copy it.
type openai struct {
	// model resolves a requested name. ok is false when there is no such model.
	model func(r *web.Req, name string) (string, bool)
	// fail answers with an error.
	fail func(r *web.Req, code int, kind, msg string)
	// thinks reports whether a model is one that shows its thoughts. What the others have no answer to is a failure.
	thinks func(r *web.Req, name string) bool
	// flavour is "vllm" or "ollama"; the two differ in which fields they send.
	flavour string
}

// lost fails a request that there is no answer to and that the model cannot be seen thinking about.
func (o openai) lost(r *web.Req, a ask) bool {
	if a.known || o.thinks == nil || o.thinks(r, a.model) {
		return false
	}
	if o.flavour == "ollama" {
		r.Sleep(3 * time.Second)
		o.fail(r, 500, "api_error", crashed)
	} else {
		r.Sleep(900 * time.Millisecond)
		o.fail(r, 429, "throttling_error", overRate(r, a))
	}
	return true
}

// crashed is Ollama's own complaint about a model that went away.
const crashed = "model runner has unexpectedly stopped, this may be due to resource limitations or an internal error, check ollama server logs for details"

func (o openai) routes() []web.Route {
	return []web.Route{
		web.On("POST", "/v1/chat/completions", o.chat),
		web.On("POST", "/v1/completions", o.complete),
		web.On("POST", "/v1/embeddings", o.embed),
	}
}

func (o openai) id(prefix string) string {
	if o.flavour == "ollama" {
		return prefix + strconv.Itoa(100+rand.IntN(900)) //nolint:gosec // Ollama's own are this short
	}
	return prefix + web.RandomHex(16)
}

const busyText = "The server is overloaded, please try again later."

func (o openai) chat(r *web.Req) {
	in := r.In()
	name, ok := o.model(r, web.Str(in, "model"))
	turns := messages(in)
	switch {
	case in == nil:
		o.fail(r, 400, "BadRequestError", "Invalid request body: expected a JSON object")
		return
	case !ok:
		miss(r, turns, in, "no such model")
		o.fail(r, 404, "NotFoundError", "The model `"+event.Cut(web.Str(in, "model"), 256)+"` does not exist.")
		return
	case len(turns) == 0:
		o.fail(r, 400, "BadRequestError", "messages: Field required")
		return
	}
	a := prompt(r, name, turns, in)
	tool, args, call := toolCall(in, turns)
	if !call && o.lost(r, a) {
		return
	}
	id, now, vllm := o.id("chatcmpl-"), r.Now.Unix(), o.flavour == "vllm"
	head := func(object string) web.O {
		v := web.O{"id", id, "object", object, "created", now, "model", name}
		if !vllm {
			v = append(v, "system_fingerprint", "fp_ollama")
		}
		return v
	}
	calls := func(index bool) web.A {
		c := web.O{"id", "call_" + web.RandomHex(4)}
		if index {
			c = append(c, "index", 0)
		}
		return web.A{append(c, "type", "function", "function", web.O{"name", tool, "arguments", web.Python.JSON(args)})}
	}
	if call {
		a.limit, a.text, a.known = 1, "Pong!", true
	}
	if !web.Bool(in, "stream") {
		s, ok := speak(r, a, nil)
		if !ok {
			o.fail(r, 503, "ServiceUnavailableError", busyText)
			return
		}
		msg := web.O{"role", "assistant", "content", s.text()}
		if !vllm && !a.known {
			msg = web.O{"role", "assistant", "content", "", "reasoning", s.text()}
		}
		if vllm {
			msg = append(msg, "refusal", nil, "annotations", nil, "audio", nil, "function_call", nil, "tool_calls", web.A{}, "reasoning", nil)
		}
		if call {
			msg = msg.Set("content", nil).Set("tool_calls", calls(false))
			s.finish = "tool_calls"
		}
		c := web.O{"index", 0, "message", msg}
		if vllm {
			c = append(c, "logprobs", nil, "finish_reason", s.finish, "stop_reason", or(s.stopped), "token_ids", nil)
		} else {
			c = append(c, "finish_reason", s.finish)
		}
		v := head("chat.completion").With("choices", web.A{c})
		if vllm {
			v = append(v, "service_tier", nil, "system_fingerprint", nil)
		}
		v = append(v, "usage", o.usage(s.prompt, len(s.parts)))
		if vllm {
			v = append(v, "prompt_logprobs", nil, "prompt_token_ids", nil, "kv_transfer_params", nil)
		}
		r.JSON(200, v)
		return
	}
	chunk := func(delta web.O, finish any) bool {
		c := web.O{"index", 0, "delta", delta}
		if vllm {
			c = append(c, "logprobs", nil)
		}
		return sse(r, head("chat.completion.chunk").With("choices", web.A{append(c, "finish_reason", finish)}))
	}
	if vllm {
		chunk(web.O{"role", "assistant", "content", ""}, nil)
	}
	s, ok := speak(r, a, func(t string) bool {
		switch {
		case call:
			return chunk(web.O{"tool_calls", calls(true)}, nil)
		case vllm:
			return chunk(web.O{"content", t}, nil)
		}
		if !a.known {
			return chunk(web.O{"role", "assistant", "content", "", "reasoning", t}, nil)
		}
		return chunk(web.O{"role", "assistant", "content", t}, nil)
	})
	if !ok {
		return
	}
	last := web.O{}
	if !vllm {
		last = web.O{"role", "assistant", "content", ""}
	}
	chunk(last, pick(call, "tool_calls", s.finish))
	if web.Bool(in, "stream_options", "include_usage") {
		sse(r, head("chat.completion.chunk").With("choices", web.A{}, "usage", o.usage(s.prompt, len(s.parts))))
	}
	r.Stream("", "data: [DONE]\n\n")
}

// or is null for no text.
func or(s string) any { return pick[any](s == "", nil, s) }

// sse sends a server-sent event with a JSON body.
func sse(r *web.Req, v any) bool {
	r.W.Set("Cache-Control", "no-cache")
	return r.Stream("text/event-stream; charset=utf-8", "data: "+web.Compact.JSON(v)+"\n\n")
}

func (o openai) usage(prompt, out int) web.O {
	if o.flavour == "vllm" {
		return web.O{"prompt_tokens", prompt, "total_tokens", prompt + out, "completion_tokens", out, "prompt_tokens_details", nil}
	}
	return web.O{"prompt_tokens", prompt, "completion_tokens", out, "total_tokens", prompt + out}
}

func (o openai) complete(r *web.Req) {
	in := r.In()
	name, ok := o.model(r, web.Str(in, "model"))
	turns := []turn{{"user", strings.Join(web.Strs(in, "prompt"), "\n")}}
	if !ok {
		miss(r, turns, in, "no such model")
		o.fail(r, 404, "NotFoundError", "The model `"+event.Cut(web.Str(in, "model"), 256)+"` does not exist.")
		return
	}
	a := prompt(r, name, turns, in)
	if a.limit == 0 {
		a.limit = 16 // the default of this older call
	}
	if o.lost(r, a) {
		return
	}
	id, now := o.id("cmpl-"), r.Now.Unix()
	var stopped any
	part := func(text string, finish any) web.O {
		return web.O{"id", id, "object", "text_completion", "created", now, "model", name, "choices", web.A{web.O{"index", 0, "text", text, "logprobs", nil, "finish_reason", finish, "stop_reason", stopped}}}
	}
	if web.Bool(in, "stream") {
		s, ok := speak(r, a, func(t string) bool { return sse(r, part(t, nil)) })
		if ok {
			stopped = or(s.stopped)
			sse(r, part("", s.finish))
			r.Stream("", "data: [DONE]\n\n")
		}
		return
	}
	s, ok := speak(r, a, nil)
	if !ok {
		o.fail(r, 503, "ServiceUnavailableError", busyText)
		return
	}
	stopped = or(s.stopped)
	r.JSON(200, part(s.text(), s.finish).With("usage", o.usage(s.prompt, len(s.parts))))
}

func (o openai) embed(r *web.Req) {
	in := r.In()
	name, ok := o.model(r, web.Str(in, "model"))
	texts := web.Strs(in, "input")
	if !ok {
		miss(r, []turn{{"user", strings.Join(texts, "\n")}}, in, "no such model")
		o.fail(r, 404, "NotFoundError", "The model `"+event.Cut(web.Str(in, "model"), 256)+"` does not exist.")
		return
	}
	if len(texts) == 0 || len(texts) > 32 {
		o.fail(r, 400, "BadRequestError", "input must hold between 1 and 32 strings")
		return
	}
	n := 0
	var data web.A
	for i, t := range texts {
		n += count(t)
		v := vector(t, 1024)
		var e any = v
		if web.Str(in, "encoding_format") == "base64" {
			b := make([]byte, 0, 4*len(v))
			for _, f := range v {
				b = binary.LittleEndian.AppendUint32(b, math.Float32bits(float32(f)))
			}
			e = base64.StdEncoding.EncodeToString(b)
		}
		data = append(data, web.O{"object", "embedding", "index", i, "embedding", e})
	}
	r.Log(event.Event{Kind: event.Prompt, Command: texts[0], Data: map[string]any{"model": name, "embedding": true, "inputs": len(texts), "tokens": n}})
	r.JSON(200, web.O{"id", "embd-" + web.RandomHex(16), "object", "list", "created", r.Now.Unix(), "model", name, "data", data, "usage", web.O{"prompt_tokens", n, "total_tokens", n, "completion_tokens", 0, "prompt_tokens_details", nil}})
}

// vector is a made-up embedding of length one. The same text always has the same one.
func vector(text string, n int) []float64 {
	g := rand.New(rand.NewPCG(hash(text), 7)) //nolint:gosec // not a secret
	v := make([]float64, n)
	var sum float64
	for i := range v {
		v[i] = g.NormFloat64()
		sum += v[i] * v[i]
	}
	k := 1 / math.Sqrt(sum)
	for i := range v {
		v[i] = math.Round(v[i]*k*1e8) / 1e8
	}
	return v
}

// anthropic serves /v1/messages, which vLLM and LiteLLM have as well.
func (o openai) anthropic(r *web.Req) {
	in := r.In()
	name, ok := o.model(r, web.Str(in, "model"))
	turns := messages(in)
	if s := content(web.At(in, "system")); s != "" {
		turns = append([]turn{{"system", s}}, turns...)
	}
	if !ok {
		miss(r, turns, in, "no such model")
		o.fail(r, 404, "not_found_error", "model: "+event.Cut(web.Str(in, "model"), 256))
		return
	}
	a := prompt(r, name, turns, in)
	if o.lost(r, a) {
		return
	}
	id := "msg_" + web.RandomHex(12)
	why := func(s speech) string {
		return pick(s.stopped != "", "stop_sequence", map[string]string{"stop": "end_turn", "length": "max_tokens"}[s.finish])
	}
	var stopped any
	msg := func(c web.A, stop any, out int) web.O {
		return web.O{"id", id, "type", "message", "role", "assistant", "model", name, "content", c, "stop_reason", stop, "stop_sequence", stopped, "usage", web.O{"input_tokens", a.tokens, "output_tokens", out}}
	}
	if !web.Bool(in, "stream") {
		s, ok := speak(r, a, nil)
		if !ok {
			o.fail(r, 529, "overloaded_error", "Overloaded")
			return
		}
		stopped = or(s.stopped)
		r.JSON(200, msg(web.A{web.O{"type", "text", "text", s.text()}}, why(s), len(s.parts)))
		return
	}
	send := func(kind string, v web.O) bool {
		return r.Stream("text/event-stream; charset=utf-8", "event: "+kind+"\ndata: "+web.Compact.JSON(append(web.O{"type", kind}, v...))+"\n\n")
	}
	send("message_start", web.O{"message", msg(web.A{}, nil, 0)})
	send("content_block_start", web.O{"index", 0, "content_block", web.O{"type", "text", "text", ""}})
	s, ok := speak(r, a, func(t string) bool {
		return send("content_block_delta", web.O{"index", 0, "delta", web.O{"type", "text_delta", "text", t}})
	})
	if ok {
		send("content_block_stop", web.O{"index", 0})
		send("message_delta", web.O{"delta", web.O{"stop_reason", why(s), "stop_sequence", or(s.stopped)}, "usage", web.O{"output_tokens", len(s.parts)}})
		send("message_stop", nil)
	}
}

// notFound is FastAPI's answer to an unknown path, and wrongMethod to a known one asked for wrongly.
func notFound(r *web.Req) { r.JSON(http.StatusNotFound, web.O{"detail", "Not Found"}) }
func wrongMethod(r *web.Req) {
	r.JSON(http.StatusMethodNotAllowed, web.O{"detail", "Method Not Allowed"})
}
