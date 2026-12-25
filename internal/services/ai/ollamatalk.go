package ai

import (
	"embed"
	"encoding/json"
	"fmt"
	"maps"
	"math/rand/v2"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/mind"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/world"
)

// r3 is a version like 0.13.5 as one number.
func r3(v string) (n int) {
	for f := range strings.SplitSeq(v, ".") {
		x, _ := strconv.Atoi(f)
		n = n*100 + x
	}
	return n
}

// asks is what a request says to a model, or the texts it wants embedded.
func asks(r *web.Req) (turns []mind.Turn, texts []string) {
	in := parsed(r)
	switch strings.TrimPrefix(r.URL.Path, "/ollama") {
	case "/api/chat":
		turns = mind.Messages(web.List(in, "messages"))
	case "/api/generate":
		if s := web.Str(in, "system"); s != "" {
			turns = append(turns, mind.Turn{Role: "system", Text: s})
		}
		if s := web.Str(in, "prompt"); s != "" {
			turns = append(turns, mind.Turn{Role: "user", Text: s})
		}
	case "/api/embed", "/api/embeddings":
		texts = append(web.Strs(in, "input"), web.Strs(in, "prompt")...)
	}
	return turns, texts
}

//go:embed layers
var ollamaLayers embed.FS

// kin are the models of the library whose templates others use as well, by the beginning of the name.
var kin = [][2]string{{"gpt-oss", "gpt-oss:20b"}, {"deepseek-r1", "deepseek-r1:70b"}, {"deepseek", "deepseek-v3.1:671b"}, {"qwen3-coder", "qwen3-coder:30b"}, {"qwen3", "qwen3:32b"}, {"qwq", "qwen3:32b"},
	{"qwen2.5-coder", "qwen2.5-coder:32b"}, {"qwen", "qwen2.5:72b"}, {"gemma", "gemma3:27b"}, {"mistral", "mistral:7b"}, {"mixtral", "mistral:7b"}, {"phi", "phi4:latest"}, {"", "llama3.1:8b"}}

// layer is a small part of a model: its template, its parameters, its system prompt or its licence.
func (w weights) layer(kind string) string {
	from := w.Like
	if _, ok := world.OllamaKnows(from); !ok {
		if kind == "license" || w.Embeds {
			return ""
		}
		base := strings.ToLower(from[strings.LastIndexByte(from, '/')+1:])
		from = kin[slices.IndexFunc(kin, func(k [2]string) bool { return strings.HasPrefix(base, k[0]) })][1]
	}
	var m struct {
		Layers []struct{ MediaType, Digest string }
	}
	if json.Unmarshal(world.OllamaManifest(from, w.Blob, w.Size), &m) != nil {
		return ""
	}
	for _, l := range m.Layers {
		if _, sum, _ := strings.Cut(l.Digest, ":"); strings.HasSuffix(l.MediaType, "."+kind) && len(sum) == 64 {
			b, _ := ollamaLayers.ReadFile("layers/" + sum[:12]) // a licence that may not be copied is not there
			return string(b)
		}
	}
	return ""
}

// renders is what a few models have instead of a template: code of Ollama's own.
func (w weights) renders() string {
	if strings.HasPrefix(w.Like, "qwen3-coder") {
		return "qwen3-coder"
	}
	return ""
}

func (w weights) template() string {
	if w.Template != "" {
		return w.Template
	}
	if s := w.layer("template"); s != "" {
		return s
	}
	return "{{ .Prompt }}"
}

// can are the capabilities of a model, which Ollama reads off its weights and its template.
func (w weights) can() []string {
	if w.Embeds {
		return []string{"embedding"}
	}
	l, t := []string{"completion"}, w.template()
	if strings.HasPrefix(w.Family, "gemma3") || w.Family == "mllama" {
		l = append(l, "vision")
	}
	if strings.Contains(t, ".Tools") || w.renders() != "" {
		l = append(l, "tools")
	}
	if strings.Contains(t, ".Suffix") {
		l = append(l, "insert")
	}
	if strings.Contains(t, ".Thinking") {
		l = append(l, "thinking")
	}
	return l
}

// lacks is Ollama's complaint about a model that cannot do something.
func (w weights) lacks(what string) string {
	return "registry.ollama.ai/library/" + w.Name + " does not support " + what
}

// ollamaPrepare looks at what a model can do and at what the client wants of its thoughts. It has loaded the model
// when it returns.
func ollamaPrepare(a *ask) *fault {
	bad := func(msg string) *fault { return &fault{400, "invalid_request_error", msg, ""} }
	in := a.in
	w, _ := shelves.For(a.r).find(a.r.M, a.Model)
	can := w.can()
	generate := strings.HasSuffix(a.r.URL.Path, "/generate") || a.texts != nil
	if w.Embeds {
		return bad(strconv.Quote(w.Name) + " does not support " + pick(generate, "generate", "chat"))
	}
	thinks := slices.Contains(can, "thinking")
	want := web.At(in, "think")
	effort := web.Str(in, "reasoning_effort") + web.Str(in, "reasoning", "effort")
	switch effort {
	case "":
	case "none":
		want = false
	case "high", "medium", "low":
		want = pick[any](thinks && w.Family != "gpt-oss", true, effort)
	default:
		return bad("invalid reasoning value: '" + event.Cut(effort, 100) + "' (must be \"high\", \"medium\", \"low\", or \"none\")")
	}
	switch t := want.(type) {
	case bool:
		if t && !thinks {
			return bad(strconv.Quote(w.Name) + " does not support thinking")
		}
		thinks = t
	case string:
		if !slices.Contains([]string{"high", "medium", "low"}, t) {
			return bad("invalid think value: " + strconv.Quote(event.Cut(t, 100)) + " (must be \"high\", \"medium\", \"low\", true, or false)")
		}
		if w.Family != "gpt-oss" {
			return bad("think value " + strconv.Quote(t) + " is not supported for this model")
		}
	}
	if len(a.Tools) > 0 && !slices.Contains(can, "tools") {
		return bad(w.lacks("tools"))
	}
	if a.suffix != "" && !slices.Contains(can, "insert") {
		return bad(w.lacks("insert"))
	}
	if n := web.Int(in, 0, -1<<30, 1<<30, "top_logprobs"); n < 0 || n > 20 {
		return bad("top_logprobs must be between 0 and 20")
	}
	a.Thinks, a.desk, a.args = thinks && a.texts == nil, &ollamaDesk, web.Go
	if w.System != "" && !slices.ContainsFunc(a.Turns, func(t mind.Turn) bool { return t.Role == "system" }) {
		a.Turns = append([]mind.Turn{{Role: "system", Text: w.System}}, a.Turns...)
	}
	a.pace(w.pace(a.tokens))
	load, ok := ollamaLoad(a.r, w)
	if !ok {
		return bad("context canceled")
	}
	a.loaded = load
	return nil
}

// pace is how fast this machine runs a model of that size: what holds it up is reading the weights once for each token,
// of which a mixture of experts reads only some.
func (w weights) pace(tokens int) (read, next time.Duration) {
	gb := float64(w.Size) / 1e9
	if gb > 15 && (strings.Contains(w.Family, "moe") || w.Family == "gpt-oss" || strings.HasPrefix(w.Family, "deepseek")) {
		gb = 6 + gb/12
	}
	each := (0.0042 + gb/2100) * (0.9 + 0.2*rand.Float64())                                                                          //nolint:gosec // jitter
	return time.Duration((0.02 + float64(tokens)*(0.00006+gb/250000)) * (0.8 + 0.5*rand.Float64()) * 1e9), time.Duration(each * 1e9) //nolint:gosec // how long something seems to take is no secret
}

// ollamaFind and ollamaV1Error are its side of the API that OpenAI made common.
func ollamaFind(r *web.Req, name string) (string, bool) {
	w, ok := shelves.For(r).find(r.M, name)
	return w.Name, ok
}

func ollamaV1Error(r *web.Req, code int, _, msg, _ string) {
	kind := map[int]string{400: "invalid_request_error", 404: "not_found_error"}[code]
	if code == 404 {
		msg = "model '" + event.Cut(pick(r.Method == http.MethodGet, r.Arg("name"), web.Str(r.In(), "model")), 256) + "' not found"
	}
	r.JSON(code, web.O{"error", web.O{"message", msg, "type", pick(kind == "", "api_error", kind), "param", nil, "code", nil}})
}

func ollamaPS(r *web.Req) {
	s := shelves.For(r)
	type row struct {
		until time.Time
		v     web.O
	}
	var l []row
	for _, w := range s.list(r.M) {
		s.mu.Lock()
		at := s.loaded[w.Name]
		s.mu.Unlock()
		if at.until.After(r.Now) {
			size := w.Size + w.Size/40 + int64(at.room)*int64(w.Width)*24
			l = append(l, row{at.until, web.O{"name", w.Name, "model", w.Name, "size", size, "digest", w.Digest, "details", w.details(), "expires_at", at.until.UTC().Format(time.RFC3339Nano), "size_vram", size, "context_length", at.room}})
		}
	}
	slices.SortStableFunc(l, func(a, b row) int { return b.until.Compare(a.until) }) // what stays longest comes first
	out := web.A{}
	for _, x := range l {
		out = append(out, x.v)
	}
	r.JSON(200, web.O{"models", out})
}

// modelfile is what the model could be made from again.
func (w weights) modelfile(tmpl, system string, params [][2]string) string {
	quote := func(s string) string {
		if !strings.Contains(s, "\n") && !strings.HasPrefix(s, " ") && !strings.HasSuffix(s, " ") {
			return s
		}
		if strings.Contains(s, `"`) {
			return `"""` + s + `"""`
		}
		return `"` + s + `"`
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# Modelfile generated by \"ollama show\"\n# To build a new Modelfile based on this, replace FROM with:\n# FROM %s\n\nFROM /usr/share/ollama/.ollama/models/blobs/sha256-%s\nTEMPLATE %s\n", w.Name, w.Blob, quote(tmpl))
	if system != "" {
		b.WriteString("SYSTEM " + quote(system) + "\n")
	}
	if x := w.renders(); x != "" {
		b.WriteString("RENDERER " + x + "\nPARSER " + x + "\n")
	}
	for _, p := range params {
		b.WriteString("PARAMETER " + p[0] + " " + quote(p[1]) + "\n")
	}
	if s := w.layer("license"); s != "" {
		b.WriteString("LICENSE " + quote(s) + "\n")
	}
	return b.String()
}

func ollamaShow(r *web.Req) {
	w, ok := want(r)
	if !ok {
		return
	}
	tmpl, system := w.template(), pick(w.System != "", w.System, w.layer("system"))
	set := map[string]any{}
	_ = json.Unmarshal([]byte(w.layer("params")), &set) // some have none
	var params [][2]string
	var lines []string
	for k, v := range set { // in no order, as there
		l, ok := v.([]any)
		if !ok {
			l = []any{v}
		}
		for _, x := range l {
			params = append(params, [2]string{k, fmt.Sprint(x)})
			lines = append(lines, fmt.Sprintf("%-30s %#v", k, x))
		}
	}
	v := web.O{}
	add := func(k, s string) {
		if s != "" {
			v = append(v, k, s)
		}
	}
	add("license", w.layer("license"))
	add("modelfile", w.modelfile(tmpl, system, params))
	add("parameters", strings.Join(lines, "\n"))
	add("template", tmpl)
	add("system", system)
	add("renderer", w.renders())
	add("parser", w.renders())
	n, _ := strconv.ParseFloat(strings.TrimRight(w.Params, "BM"), 64)
	n *= pick(strings.HasSuffix(w.Params, "M"), 1e6, 1e9)
	arch := strings.ReplaceAll(w.Family, "-", "") // gptoss, though the details say gpt-oss
	info := map[string]any{"general.architecture": arch, "general.file_type": 15, "general.parameter_count": int64(n), "general.quantization_version": 2, arch + ".context_length": w.Context, arch + ".embedding_length": w.Width}
	if w.Embeds {
		info[arch+".pooling_type"] = 1
	}
	can := web.A{}
	for _, c := range w.can() {
		can = append(can, c)
	}
	r.JSON(200, append(v, "details", w.details(), "model_info", info, "capabilities", can, "modified_at", w.At.UTC().Format(time.RFC3339Nano)))
}

// ollamaSay answers /api/generate and /api/chat, which differ only in where the text goes.
func ollamaSay(r *web.Req) {
	w, ok := want(r)
	if !ok {
		return
	}
	chat, in, s := strings.HasSuffix(r.URL.Path, "/api/chat"), parsed(r), shelves.For(r)
	turns, _ := asks(r)
	stream := web.At(in, "stream") != false
	stamp := func() string { return time.Now().UTC().Format(time.RFC3339Nano) }
	part := func(text, thought string, calls web.A, done bool) web.O {
		v := web.O{"model", w.Name, "created_at", stamp()}
		say := web.O{pick(chat, "content", "response"), text}
		if thought != "" {
			say = append(say, "thinking", thought)
		}
		if len(calls) > 0 {
			say = append(say, "tool_calls", calls)
		}
		if chat {
			return append(v, "message", append(web.O{"role", "assistant"}, say...), "done", done)
		}
		return append(append(v, say...), "done", done)
	}
	asked := chat && len(turns) > 0 || !chat && web.Str(in, "prompt") != "" // or it only loads the model, or unloads it
	unload := web.At(in, "keep_alive") != nil && kept(in) == 0
	if !asked && unload {
		s.free(w)
		r.JSON(200, part("", "", nil, true).With("done_reason", "unload"))
		return
	}
	a := newAsk(r, w.Name, turns, in)
	if !chat && asked {
		if web.Bool(in, "raw") {
			if web.Str(in, "template")+web.Str(in, "system") != "" || web.At(in, "context") != nil {
				a.refuse("refused: raw")
				ollamaError(r, 400, "raw mode does not support template, system, or context")
				return
			}
			a.texts = []string{web.Str(in, "prompt")}
		}
		if a.suffix = web.Str(in, "suffix"); a.suffix != "" {
			a.texts = []string{web.Str(in, "prompt")}
		}
		if ids := web.List(in, "context"); len(ids) > 0 {
			s.mu.Lock()
			a.Turns = append(slices.Clone(s.talks[contextOf(ids)]), a.Turns...)
			s.mu.Unlock()
			a.tokens += len(ids)
		}
	}
	if f := ollamaPrepare(a); f != nil {
		a.refuse("refused: " + f.msg)
		ollamaError(r, f.code, f.msg)
		return
	}
	if !asked {
		r.JSON(200, part("", "", nil, true).With("done_reason", "load"))
		return
	}
	leave, ok := a.sit()
	if !ok {
		ollamaError(r, 503, "server busy, please try again.  maximum pending requests exceeded")
		return
	}
	defer leave()
	said := a.says[0]
	calls := func(from, to int) (l web.A) {
		for i, c := range said.Calls[from:to] {
			l = append(l, web.O{"id", "call_" + strings.ToLower(web.RandomToken(8)), "function", web.O{"index", from + i, "name", c.Name, "arguments", mapped(c.Args)}})
		}
		return l
	}
	logs, v1 := web.Bool(in, "logprobs"), openai{ollama: true}
	var emit func(int, piece, bool) bool
	if stream {
		emit = func(_ int, p piece, _ bool) bool {
			var v web.O
			switch p.kind {
			case thinking:
				v = part("", p.text, nil, false)
			case saysText:
				v = part(p.text, "", nil, false)
			case names:
				v = part("", "", calls(p.call, p.call+1), false)
			default:
				return true
			}
			if logs {
				defer r.Passing()()
				v = append(v, "logprobs", v1.odds(a, []piece{p}).Get("content"))
			}
			return r.StreamJSON("application/x-ndjson", "", web.Go, v, "\n")
		}
	}
	if !a.speak(emit) {
		return
	}
	v := part("", "", nil, true)
	if !stream {
		v = part(said.Text, said.Thought, calls(0, len(said.Calls)), true)
	}
	v = append(v, "done_reason", pick(said.finish == "length", "length", "stop"))
	if !chat && a.texts == nil {
		v = append(v, "context", s.remember(string(r.M.Seed), a))
	}
	work := a.total - a.first // of writing
	v = append(v, "total_duration", max(1, int64(a.total+a.loaded)), "load_duration", int64(a.loaded), "prompt_eval_count", a.tokens, "prompt_eval_duration", int64(a.first-a.waited), "eval_count", said.out, "eval_duration", int64(work))
	if unload {
		s.free(w)
	}
	if stream {
		r.StreamJSON("", "", web.Go, v, "\n")
		return
	}
	if logs {
		v = append(v, "logprobs", v1.odds(a, said.pieces).Get("content"))
	}
	r.JSON(200, v)
}

// contextOf tells one "context" from another: the numbers of a conversation's tokens, which the client sends back to
// go on with it.
func contextOf(ids []any) uint64 { return mind.Hash(web.Compact.JSON(ids[max(0, len(ids)-64):])) }

// remember gives a conversation its numbers, and keeps what they stand for.
func (s *shelf) remember(seed string, a *ask) web.A {
	turns := append(slices.Clone(a.Turns), mind.Turn{Role: "assistant", Text: a.says[0].Text})
	ids := make(web.A, 0, 256)
	for _, t := range turns {
		for _, x := range mind.IDs(a.r.Context(), seed, a.Model, event.Cut(t.Text, 16<<10)+"\n"+t.Role) {
			ids = append(ids, x)
		}
	}
	kept := turns[max(0, len(turns)-20):]
	for i := range kept {
		kept[i].Text = event.Cut(kept[i].Text, 16<<10)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.talks == nil || len(s.talks) >= 32 {
		s.talks = map[uint64][]mind.Turn{}
	}
	s.talks[contextOf(ids)] = kept
	return ids
}

const maxInputs = 2048 // texts to embed at once

// embedAll is the vectors of texts, which a client may want shorter.
func (w weights) embedAll(r *web.Req, in any, texts []string) (l [][]float64, tokens int) {
	short := web.Int(in, 0, 1, w.Width, "dimensions")
	for _, t := range texts {
		if budget.Rest(r.Context()) != nil || !r.Hold(max(8*w.Width, 64<<10)) {
			return nil, tokens
		}
		tokens += max(1, mind.Count(r.Context(), w.Name, t)) + 2 // with the marks at both ends
		v := mind.Vector(w.Like+"\x00"+t, w.Width)
		if short > 0 {
			v = mind.Shorter(v, short)
		}
		l = append(l, v)
	}
	return l, tokens
}

func ollamaEmbed(r *web.Req) {
	w, ok := want(r)
	if !ok {
		return
	}
	began, in := time.Now(), parsed(r)
	_, texts := asks(r)
	if len(texts) > maxInputs {
		noteEmbedding(r, w.Name, texts[:maxInputs], 0, "refused: too many")
		ollamaError(r, 400, "invalid input type")
		return
	}
	load, ok := ollamaLoad(r, w)
	if !ok {
		return
	}
	l, n := w.embedAll(r, in, texts)
	if len(l) < len(texts) {
		noteEmbedding(r, w.Name, texts, n, "refused: no memory")
		r.W.Abort(budget.ErrSpent)
		return
	}
	noteEmbedding(r, w.Name, texts, n, "answered")
	if strings.HasSuffix(r.URL.Path, "/api/embeddings") {
		r.JSON(200, web.O{"embedding", append(l, []float64{})[0]})
		return
	}
	// The runner reads the texts, a batch at a time, and only the first batch has to wait for the GPU to wake up.
	think := time.Duration((6e6 + 8e4*float64(n) + 2.5e6*float64(len(texts))) * (0.7 + 0.9*rand.Float64()) * (0.8 + r.M.Story.Gauge("ollama/pace", 0, 0.7, r.Now))) //nolint:gosec // a pretended time
	if !r.Sleep(think) {
		return
	}
	r.JSON(200, web.O{"model", w.Name, "embeddings", append([][]float64{}, l...), "total_duration", int64(max(think, time.Since(began)) + load), "load_duration", int64(load), "prompt_eval_count", n})
}

// ollamaV1Embed is the same in OpenAI's words.
func ollamaV1Embed(r *web.Req) {
	in := parsed(r)
	texts := web.Strs(in, "input")
	bad := func(code int, msg string) {
		noteEmbedding(r, "", texts, 0, pick(code == 404, "no such model", "refused: "+msg))
		ollamaV1Error(r, code, "", msg, "")
	}
	w, ok := shelves.For(r).find(r.M, web.Str(in, "model"))
	switch format := web.Str(in, "encoding_format"); {
	case in == nil:
		ollamaV1Error(r, 400, "", "EOF", "")
		return
	case !slices.Contains([]string{"", "float", "base64"}, strings.ToLower(format)):
		bad(400, "Invalid value for 'encoding_format' = "+event.Cut(format, 100)+". Supported values: ['float', 'base64'].")
		return
	case len(texts) == 0 || len(texts) > maxInputs:
		bad(400, "invalid input")
		return
	case !ok:
		bad(404, "")
		return
	}
	if _, ok := ollamaLoad(r, w); !ok {
		return
	}
	l, n := w.embedAll(r, in, texts)
	if len(l) < len(texts) {
		noteEmbedding(r, w.Name, texts, n, "refused: no memory")
		r.W.Abort(budget.ErrSpent)
		return
	}
	noteEmbedding(r, w.Name, texts, n, "answered")
	if !r.Work(time.Duration(6e6 + 8e4*float64(n))) {
		return
	}
	var data web.A
	for i, v := range l {
		data = append(data, web.O{"object", "embedding", "embedding", embedding(in, v), "index", i})
	}
	r.JSON(200, web.O{"object", "list", "data", data, "model", web.Str(in, "model"), "usage", web.O{"prompt_tokens", n, "total_tokens", n}})
}

// ollamaLoad is how long the server took to have a model in the GPU's memory: a few milliseconds to see that it is
// there, or the time to read it, which it then takes.
func ollamaLoad(r *web.Req, w weights) (took time.Duration, ok bool) {
	if !shelves.For(r).use(w, parsed(r), r.Now) {
		return time.Duration((0.9 + rand.ExpFloat64()) * (2 + r.M.Story.Gauge("ollama/check", 0, 5, r.Now)) * 1e6), true //nolint:gosec // a pretended time
	}
	took = min(time.Duration((0.32e9+float64(w.Size)/18)*(1+0.4*rand.Float64())), 9*time.Second) //nolint:gosec // 18 bytes a nanosecond from /raid
	return took, r.Sleep(took)
}

// alphabetical puts the keys of an object in the order in which Go writes those of a map.
func alphabetical(o web.O) web.O {
	m, _ := mapped(o).(map[string]any)
	out := web.O{}
	for _, k := range slices.Sorted(maps.Keys(m)) {
		out = append(out, k, m[k])
	}
	return out
}
