// Package ai holds the pretend AI services: model servers, notebooks, image generators, job schedulers and the rest
// that bots look for on a GPU server. None of them runs a model or a line of anybody's code.
package ai

import (
	"context"
	"encoding/json"
	"math/rand/v2"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/httpx"
	"github.com/the-it-dept/honeypot/internal/services/ai/mind"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/telemetry"
)

// ask is a request to a model in our own terms, whatever API it came by, and what becomes of it. The order is: reading,
// refusing if something is wrong with it, sit, which waits for a turn, and speak.
type ask struct {
	mind.Ask
	r  *web.Req
	in any // the body, its keys in the client's order

	limit  int // most tokens in an answer; 0 for no wish
	stop   []string
	tokens int // of the prompt
	n      int // answers wanted: this many to each prompt
	texts  []string
	suffix string // what comes after texts, for those who want something put between
	echoes bool   // each answer starts with its prompt

	desk       *desk
	read, next time.Duration // how long the model takes to read the prompt, and for each token
	args       web.Format    // how the server writes the arguments of a tool

	says                 []saying
	start                time.Time
	waited, first, total time.Duration // for a turn, until the first token, and in all
	loaded               time.Duration // spent on having the model in memory before that
	noted                bool
	said                 int            // bytes of all answers
	outcome              map[string]any // what the record says besides
}

// saying is one of the answers.
type saying struct {
	mind.Answer
	finish  string // "stop", "length" or "tool_calls"
	stopped string // the text of the client's at which it stopped
	pieces  []piece
	musing  int // pieces of thought
	out     int // tokens that came out of the model
}

// piece is what comes with one token.
type piece struct {
	kind pieceKind
	call int // which tool, for the last two
	text string
}

type pieceKind int

const (
	thinking pieceKind = iota
	saysText
	names     // a tool, whose arguments follow
	arguments // of it
	ending    // the token that says that this was all
)

const (
	maxSpeech = 3 * time.Minute
	maxTurns  = 200       // the last ones of a conversation
	maxSays   = 128       // answers to one request
	maxOne    = 160 << 10 // bytes of one answer: what a model has room for
	maxText   = 1 << 20   // and of all of them together
)

// desk seats the requests of each source at one model server: so many are answered at once, and the others wait.
type desk struct {
	together, most int
	lines          web.PerSource[line]
}

type line struct {
	once    sync.Once
	seats   chan struct{}
	waiting atomic.Int32
}

// The model servers take turns as the real ones do: vLLM works on hundreds at once, Ollama on a few.
var (
	vllmDesk   = desk{together: 256, most: 1024}
	ollamaDesk = desk{together: 4, most: 512}
	othersDesk = desk{together: 512, most: 512} // somebody else's machines
	sdDesk     = desk{together: 1, most: 64}
	everybody  atomic.Int32 // over all of them
)

const maxEverybody = 4096

func (d *desk) line(r *web.Req) *line {
	l := d.lines.For(r)
	l.once.Do(func() { l.seats = make(chan struct{}, d.together) })
	return l
}

// counts is how many requests of a source are being answered, and how many wait.
func (d *desk) counts(r *web.Req) (busy, waiting int) {
	l := d.line(r)
	return len(l.seats), int(l.waiting.Load())
}

// enter waits for a seat. Without one, why says so.
func (d *desk) enter(r *web.Req) (leave func(), why string) {
	l := d.line(r)
	if everybody.Add(1) > maxEverybody || int(l.waiting.Load()) >= d.most {
		everybody.Add(-1)
		return nil, "refused: busy"
	}
	leave = func() { <-l.seats; everybody.Add(-1) }
	select {
	case l.seats <- struct{}{}:
		return leave, ""
	default:
	}
	l.waiting.Add(1)
	defer l.waiting.Add(-1)
	t := time.NewTimer(5 * time.Minute)
	defer t.Stop()
	select {
	case l.seats <- struct{}{}:
		return leave, ""
	case <-t.C:
	case <-r.Context().Done():
	}
	everybody.Add(-1)
	return nil, "left while waiting"
}

// newAsk reads what every one of the APIs says in its own words. in is the parsed body, or nil.
func newAsk(r *web.Req, model string, turns []mind.Turn, in any) *ask {
	a := &ask{Ask: mind.Ask{Model: model, Turns: turns, Tools: tools(in), Must: must(in), Home: uint64(r.M.Seed.Int("mind", 1<<62))}, //nolint:gosec // not negative
		r: r, in: in, n: 1, desk: &vllmDesk, args: web.Format{Comma: ", ", Colon: ": "}, outcome: map[string]any{}}
	for _, k := range [][]string{{"max_tokens"}, {"max_completion_tokens"}, {"max_output_tokens"}, {"n_predict"}, {"options", "num_predict"}} {
		a.limit = max(a.limit, web.Int(in, 0, 0, 1<<30, k...))
	}
	a.Long = a.limit
	a.format()
	for _, s := range slices.Concat(web.Strs(in, "stop"), web.Strs(in, "stop_sequences"), web.Strs(in, "options", "stop")) {
		if s != "" && len(a.stop) < 16 {
			a.stop = append(a.stop, s)
		}
	}
	// Asked in the same way for what is most likely, a model says the same again.
	a.Dice = rand.Uint64() //nolint:gosec // not a secret
	for _, at := range []any{in, web.At(in, "options")} {
		seed, set := number(at, "seed")
		if t, ok := number(at, "temperature"); set || ok && t == 0 {
			a.Dice = mind.Hash(model, strconv.FormatFloat(seed, 'g', -1, 64))
		}
	}
	a.tokens = size(r.Context(), a.Model, turns, in)
	a.pace(vllmPace(r, a.tokens))
	return a
}

// pace sets how fast the model is: how long it takes to read the prompt, and for each token that it writes.
func (a *ask) pace(read, next time.Duration) { a.read, a.next = read, next }

// vllmPace is what the metrics of the model server say of its speed.
func vllmPace(r *web.Req, tokens int) (read, next time.Duration) {
	t := telemetry.TrafficOf(r.M)
	const least = 0.018
	each := (t.Prefill - least) / (t.Prompt * (1 - t.Cached))
	s := (t.Queue + least + each*float64(tokens)) * (0.8 + 0.5*rand.Float64()) //nolint:gosec // jitter
	return time.Duration(s * 1e9), time.Duration(t.Next * 1e9)
}

// number is a number of the body, if there is one.
func number(v any, keys ...string) (float64, bool) {
	switch n := web.At(v, keys...).(type) {
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
	case float64:
		return n, true
	}
	return 0, false
}

// size is how many tokens a conversation has, with the tools and the marks between its messages. Every call that counts
// them comes to the same number.
func size(ctx context.Context, model string, turns []mind.Turn, in any) (n int) {
	long := 0
	for _, t := range turns {
		long += len(t.Text)
	}
	if long > 512<<10 { // about right, and cheap
		for _, t := range turns {
			n += mind.Count(ctx, model, t.Text) + 4
		}
		return n
	}
	for _, p := range pieces(ctx, model, turns, in) {
		n += mind.Weight(model, p)
	}
	return n
}

// format is the form that the client wants the answer in.
func (a *ask) format() {
	in := a.in
	kind := web.Str(in, "response_format", "type")
	a.JSON = strings.HasPrefix(kind, "json") || web.Str(in, "format") == "json" || web.Str(in, "text", "format", "type") == "json_object" || web.Bool(in, "structured_outputs", "json_object") || web.Bool(in, "guided_json_object")
	for _, k := range [][]string{{"response_format", "json_schema", "schema"}, {"response_format", "schema"}, {"guided_json"}, {"structured_outputs", "json"}, {"format"}, {"text", "format", "schema"}, {"output_config", "format", "schema"}, {"output_format", "schema"}} {
		v := web.At(in, k...)
		if s, ok := v.(string); ok && strings.HasPrefix(strings.TrimSpace(s), "{") { // a schema may come as text
			v, _ = web.Parse([]byte(s))
		}
		if o, ok := v.(web.O); ok && a.Schema == nil {
			a.Schema, a.JSON = o, true
		}
	}
	a.Choice = append(web.Strs(in, "structured_outputs", "choice"), web.Strs(in, "guided_choice")...)
	a.Regex = web.Str(in, "structured_outputs", "regex") + web.Str(in, "guided_regex")
}

// tools are those that the client offers, in the shape of any of the APIs.
func tools(in any) []mind.Tool {
	var out []mind.Tool
	l := web.List(in, "tools")
	for _, t := range l[:min(len(l), 128)] {
		f := t
		if x := web.At(t, "function"); x != nil {
			f = x
		}
		schema := web.At(f, "parameters")
		if schema == nil {
			schema = web.At(f, "input_schema")
		}
		if n := web.Str(f, "name"); n != "" {
			out = append(out, mind.Tool{Name: n, About: web.Str(f, "description"), Schema: schema})
		}
	}
	return out
}

// must is what the client says of the tools: "none", "required", or the name of one.
func must(in any) string {
	c := web.At(in, "tool_choice")
	s, ok := c.(string)
	if !ok {
		s = web.Str(c, "type")
		if n := web.Str(c, "function", "name") + web.Str(c, "name"); n != "" {
			return n
		}
	}
	return pick(s == "any", "required", pick(s == "none" || s == "required", s, ""))
}

// messages reads the messages of a chat request, in the shape of any of the APIs. Content may be text or a list of
// parts, and a result names the tool that it is of by the call's id.
func messages(l []any) []mind.Turn {
	var out []mind.Turn
	called := map[string]string{}
	add := func(role, id string, c mind.Call) { // a call by the model
		if called[id] = c.Name; len(out) == 0 || out[len(out)-1].Role != "assistant" {
			out = append(out, mind.Turn{Role: role})
		}
		out[len(out)-1].Calls = append(out[len(out)-1].Calls, c)
	}
	result := func(id, name, text string) {
		if called[id] != "" {
			name = called[id]
		}
		out = append(out, mind.Turn{Role: "tool", Text: text, Of: name})
	}
	for _, m := range l[max(0, len(l)-maxTurns):] {
		if s, ok := m.(string); ok {
			out = append(out, mind.Turn{Role: "user", Text: s})
			continue
		}
		role, c := web.Str(m, "role"), web.At(m, "content")
		switch web.Str(m, "type") {
		case "function_call":
			add("assistant", web.Str(m, "call_id"), mind.Call{Name: web.Str(m, "name"), Args: given(web.At(m, "arguments"))})
			continue
		case "function_call_output":
			result(web.Str(m, "call_id"), "", content(web.At(m, "output")))
			continue
		case "reasoning":
			continue
		}
		if role == "tool" || role == "function" {
			result(web.Str(m, "tool_call_id"), web.Str(m, "tool_name")+web.Str(m, "name"), content(c))
			continue
		}
		text := content(c)
		parts, _ := c.([]any)
		results := false
		for _, p := range parts[:min(len(parts), 64)] {
			if web.Str(p, "type") == "tool_result" {
				result(web.Str(p, "tool_use_id"), "", content(web.At(p, "content")))
				results = true
			}
		}
		if text != "" || !results {
			out = append(out, mind.Turn{Role: role, Text: text})
		}
		for _, p := range parts[:min(len(parts), 64)] {
			if web.Str(p, "type") == "tool_use" {
				add(role, web.Str(p, "id"), mind.Call{Name: web.Str(p, "name"), Args: given(web.At(p, "input"))})
			}
		}
		calls := web.List(m, "tool_calls")
		for _, x := range calls[:min(len(calls), 64)] {
			add(role, web.Str(x, "id"), mind.Call{Name: web.Str(x, "function", "name"), Args: given(web.At(x, "function", "arguments"))})
		}
	}
	return out
}

// given are the arguments of a call, which some APIs have as text.
func given(v any) web.O {
	if s, ok := v.(string); ok {
		v, _ = web.Parse([]byte(s))
	}
	o, _ := v.(web.O)
	return o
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

// parsed is the request as JSON with its keys in the order they came in: the first name in a schema should be the first
// in the answer.
func parsed(r *web.Req) any {
	if r.In() == nil { // which has looked at its size as well
		return nil
	}
	v, _ := web.Parse(r.Body)
	return v
}

// think works out the answers.
func (a *ask) think() {
	if a.says != nil {
		return
	}
	n, size := max(a.n, 1), 0
	for _, t := range a.Turns {
		size += len(t.Text)
	}
	had := map[int]mind.Answer{}
	for i := range min(n*max(len(a.texts), 1), maxSays) {
		if budget.Rest(a.r.Context()) != nil {
			break
		}
		text, dice := "", i
		if a.texts != nil {
			text = a.texts[i/n]
			size = len(text)
		}
		if size > longAsk { // each answer to it is some work, and the client wants them for something else than to compare
			dice = i/n*n + i%n%4
		}
		w, ok := had[dice]
		if !ok {
			q := a.Ask
			if dice > 0 {
				q.Dice = mind.Hash(string(rune(dice)), string(rune(a.Dice&0xffff)), string(rune(a.Dice>>16&0xffff)))
			}
			if a.texts == nil {
				w = mind.Reply(q)
			} else {
				w.Text, w.Known = mind.Continue(q, text, a.suffix)
			}
			had[dice] = w
		}
		w.Calls = slices.Clone(w.Calls)
		a.says = append(a.says, a.cut(w, pick(a.echoes, text, "")))
	}
	if len(a.says) == 0 { // nobody waits for it any more
		a.says = append(a.says, a.cut(mind.Answer{}, ""))
	}
}

// longAsk is what a model reads for some time.
const longAsk = 2 << 10

// cut makes an answer end where the client wants it to, and takes it apart into tokens.
func (a *ask) cut(w mind.Answer, before string) saying {
	s := saying{Answer: w, finish: "stop"}
	for _, x := range a.stop {
		if t, _, ok := strings.Cut(s.Text, x); ok {
			s.Text, s.stopped, s.Calls = t, x, nil
		}
	}
	full := false
	if most := max(maxText-a.said, 64); len(s.Text) > most || len(s.Text) > maxOne {
		s.Text, full = strings.ToValidUTF8(s.Text[:min(most, maxOne)], ""), true
	}
	a.said += len(s.Text)
	if !a.r.Hold(12 * len(s.Text)) { // its tokens, and the answer that is made of them
		s.Text, full = "", true
	}
	for _, t := range mind.Split(a.r.Context(), a.Model, s.Thought) {
		s.pieces = append(s.pieces, piece{kind: thinking, text: t})
	}
	s.musing = len(s.pieces)
	if len(s.Calls) == 0 || s.Text != "" {
		for _, t := range mind.Split(a.r.Context(), a.Model, s.Text) {
			s.pieces = append(s.pieces, piece{kind: saysText, text: t})
		}
	}
	for i, c := range s.Calls {
		if a.desk == &ollamaDesk {
			c.Args = alphabetical(c.Args)
			s.Calls[i] = c
		}
		s.pieces = append(s.pieces, piece{kind: names, call: i, text: c.Name})
		for _, t := range mind.Split(a.r.Context(), a.Model, a.args.JSON(c.Args)) {
			s.pieces = append(s.pieces, piece{kind: arguments, call: i, text: t})
		}
	}
	if len(s.Calls) > 0 {
		s.finish = "tool_calls"
	}
	if a.limit > 0 && len(s.pieces) >= a.limit {
		s.pieces, s.finish, s.stopped = s.pieces[:a.limit], "length", ""
		s.musing = min(s.musing, a.limit)
		s.Thought, s.Text, s.Calls = "", "", nil // half a call is none
		s.pieces = slices.DeleteFunc(s.pieces, func(p piece) bool { return p.kind == names || p.kind == arguments })
		for _, p := range s.pieces {
			if p.kind == thinking {
				s.Thought += p.text
			} else {
				s.Text += p.text
			}
		}
	} else if full && len(s.pieces) > 0 {
		s.finish = "length"
	} else {
		s.pieces = append(s.pieces, piece{kind: ending})
	}
	s.out = len(s.pieces)
	if before != "" { // it comes with the first token
		if s.Text = before + s.Text; s.pieces[0].kind == ending {
			s.pieces = append([]piece{{kind: saysText}}, s.pieces...)
		}
		s.pieces[0].text = before + s.pieces[0].text
	}
	return s
}

// out is how many tokens came out of the model.
func (a *ask) out() (n int) {
	for _, s := range a.says {
		n += s.out
	}
	return n
}

// refuse records a request that is not answered, and why. Somebody who asks for a model that is not here, or who may
// not use it, is just the one whose question we want.
func (a *ask) refuse(why string) { a.note(why) }

// sit waits for a turn, records the request with what became of it, and then for the model to read it. ok is false if it
// is not to be answered. After it, leave has to be called.
func (a *ask) sit() (leave func(), ok bool) {
	a.start = time.Now()
	a.think()
	leave, why := a.desk.enter(a.r)
	if a.waited = time.Since(a.start); why != "" {
		a.note(why)
		return nil, false
	}
	if a.waited > 100*time.Millisecond {
		a.outcome["waited_seconds"] = a.waited.Seconds()
	}
	if !a.noted {
		a.note(a.became())
	}
	if !web.Sleep(a.r.Context(), a.read) {
		leave()
		return nil, false
	}
	a.first = time.Since(a.start)
	return leave, true
}

// became is what is recorded of a request that is answered.
func (a *ask) became() string {
	a.think()
	a.replied()
	switch s := a.says[0]; {
	case len(s.Calls) > 0:
		a.outcome["called"] = s.Calls[0].Name + " " + web.Compact.JSON(s.Calls[0].Args)
		return "asked for a tool"
	case !s.Known:
		return "answered in general"
	}
	return "answered"
}

// replied puts what is about to be said in the record.
func (a *ask) replied() {
	const most = 8 // answers to one request
	s := a.says[0]
	a.outcome["reply"] = event.Cut(s.Text, event.MaxField)
	if s.Thought != "" {
		a.outcome["thought"] = event.Cut(s.Thought, event.MaxField)
	}
	if n := len(a.says); n > 1 {
		var l []string
		for _, s := range a.says[1:min(n, most)] {
			l = append(l, event.Cut(s.Text, 1024))
		}
		a.outcome["replies"], a.outcome["replies_others"] = n, l
	}
}

// speak hands the answers to emit token by token, those to the same question side by side, and slower when many are
// being answered. last is the end of the answer i. emit may be nil. ok is false when the client has gone.
func (a *ask) speak(emit func(i int, p piece, last bool) bool) (ok bool) {
	ctx, cancel := context.WithTimeout(a.r.Context(), maxSpeech)
	defer cancel()
	steps := 0
	for _, s := range a.says {
		steps = max(steps, len(s.pieces))
	}
	at := time.Now()
	for n := range steps {
		if n > 0 {
			busy, _ := a.desk.counts(a.r)
			at = at.Add(time.Duration(float64(a.next) * (1 + float64(busy-1)/float64(a.desk.together)) * (0.85 + 0.3*rand.Float64()))) //nolint:gosec // jitter
		}
		if emit == nil {
			continue // one wait for all of it
		}
		if !web.Sleep(ctx, time.Until(at)) && a.r.Context().Err() != nil {
			return false
		}
		for i, s := range a.says {
			if n < len(s.pieces) && !emit(i, s.pieces[n], n == len(s.pieces)-1) {
				return false
			}
		}
	}
	if emit == nil && !web.Sleep(ctx, time.Until(at)) && a.r.Context().Err() != nil {
		return false
	}
	a.total = time.Since(a.start)
	return true
}

// say is for the services that only want one answer as text.
func (a *ask) say() (text string, ok bool) {
	leave, ok := a.sit()
	if !ok {
		return "", false
	}
	defer leave()
	return a.says[0].Text, a.speak(nil)
}

// note records what was sent to a model and what became of it.
func (a *ask) note(why string) {
	a.noted = true
	r, in := a.r, a.in
	var last, system string
	for _, t := range a.Turns {
		switch t.Role {
		case "system", "developer":
			system = t.Text
		case "user", "":
			last = t.Text
		}
	}
	if a.texts != nil {
		last = strings.Join(a.texts, "\n")
	}
	stream, set := web.At(in, "stream").(bool)
	d := a.outcome
	d["model"], d["stream"], d["messages"], d["tokens"], d["outcome"] = a.Model, stream || !set && strings.Contains(r.URL.Path, "/api/"), max(len(a.Turns), len(a.texts)), a.tokens, why
	if system != "" {
		d["system"] = system
	}
	if asked := web.Str(in, "model"); asked != a.Model {
		d["asked_model"] = asked
	}
	if k := r.Key(); k != "" {
		d["key"] = k
	}
	if len(a.Tools) > 0 {
		var l []string
		for _, t := range a.Tools {
			l = append(l, t.Name)
		}
		d["tools"] = l
	}
	if len(a.Turns) > 1 {
		var all []string
		for _, t := range a.Turns[max(0, len(a.Turns)-12):] {
			s := t.Role + ": " + event.Cut(t.Text, 1024)
			for _, c := range t.Calls {
				s += event.Cut(" "+c.Name+web.Compact.JSON(c.Args), 1024)
			}
			all = append(all, s)
		}
		d["conversation"] = all
	}
	e := event.Event{Kind: event.Prompt, Command: last, UserAgent: r.UserAgent(), Data: d}
	if in != nil && len(r.Body) <= event.MaxWhole {
		e.Whole = []byte(web.Compact.JSON(in))
	}
	if len(e.Whole) == 0 || len(e.Whole) > event.MaxWhole { // it is only in the quarantine
		e.Whole = nil
		e.Size, e.SHA256 = httpx.Stored(r.Request)
	}
	if jacking(r, last) {
		e.Tags = append(e.Tags, "llmjacking")
		r.Sess.Tag("llmjacking")
	}
	r.Log(e)
}

// used counts the prompts of each source: somebody who keeps coming back is using the model, not looking at it.
var used web.PerSource[atomic.Int32]

var (
	resale = regexp.MustCompile(`(?i)opencode|nodehealthcheck|one-?api|new-?api|litellm|gpt4free|nextchat|chatgpt-next|sillytavern|openrouter|cherry ?studio|chatbox|lobe|openai/|cline|roo-?code|claude-cli|codex|llm-scanner`)
	probes = regexp.MustCompile(`(?i)multiplied by|reply with (?:only|exactly|just)|reverse the characters|what model are you|only this number|remember the word`)
)

// jacking reports whether a prompt looks like stolen use of the model or a test before it: a reseller's client, a
// placeholder key, a liveness check, or many prompts.
func jacking(r *web.Req, text string) bool {
	n := used.For(r).Add(1)
	k := strings.ToLower(r.Key())
	return n > 5 || resale.MatchString(r.UserAgent()) || r.Header.Get("Http-Referer") != "" || r.Header.Get("X-Title") != "" || k == "free" || strings.HasPrefix(k, "sk-") ||
		probes.MatchString(text[:min(len(text), 4096)])
}

// notFound is FastAPI's answer to an unknown path, and wrongMethod to a known one asked for wrongly.
func notFound(r *web.Req) { r.JSON(http.StatusNotFound, web.O{"detail", "Not Found"}) }
func wrongMethod(r *web.Req) {
	allowed, _, _ := strings.Cut(r.Allowed(), ",") // it stops at the first route of that path
	r.W.Set("allow", allowed)
	r.JSON(http.StatusMethodNotAllowed, web.O{"detail", "Method Not Allowed"})
}
