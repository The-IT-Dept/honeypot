package ai

import (
	"crypto/sha256"
	_ "embed" // ollama.txt
	"encoding/hex"
	"fmt"
	"math"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
)

// The version a server set up a year ago has; the shell's curl gives the same one.
const ollamaVersion = "0.13.5"

func init() { web.Register("ollama", ollama) } // 11434

// weights is a model on disk.
type weights struct {
	Name, Digest, Blob, Family, Params, Quant string // Blob is the digest of the weights
	Size                                      int64
	Context, Width                            int
	Embeds                                    bool
	At                                        time.Time
}

// shelf is what a source sees of the models: ours, less what it deleted, with what it added.
type shelf struct {
	mu     sync.Mutex
	added  []weights
	gone   map[string]bool
	loaded map[string]time.Time // when it was last used
}

var shelves web.PerSource[shelf]

// ollamaModels lists the models an install starts with.
func ollamaModels(m *identity.Machine) []weights {
	var l []weights
	for _, x := range world.OllamaModels(m) {
		w, _ := libraryModel(x.Name)
		w.At = x.At
		l = append(l, w)
	}
	return l
}

// ollama.txt is what registry.ollama.ai says of the models people run: the digest of the manifest, which is the one that
// Ollama shows, that of the weights, the size, the family, the parameters and the quantisation. They are the same for
// everybody, so no seed may choose them.
//
//go:embed ollama.txt
var ollamaLibrary string

var library = sync.OnceValue(func() map[string]weights {
	out := map[string]weights{}
	for l := range strings.Lines(ollamaLibrary) {
		if f := strings.Fields(l); len(f) == 7 {
			size, _ := strconv.ParseInt(f[3], 10, 64)
			out[f[0]] = weights{Name: f[0], Digest: f[1], Blob: f[2], Size: size, Family: f[4], Params: f[5], Quant: f[6]}
		}
	}
	return out
})

func libraryModel(name string) (weights, bool) {
	w, ok := library()[name]
	w.Context, w.Width, w.Embeds = 131072, 4096, strings.Contains(w.Family, "bert")
	if x, known := world.OllamaKnows(name); known {
		w.Context, w.Width = x.Context, x.Width
	}
	return w, ok
}

func (s *shelf) list(m *identity.Machine) []weights {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := append(slices.Clone(s.added), ollamaModels(m)...)
	return slices.DeleteFunc(l, func(w weights) bool { return s.gone[w.Name] })
}

// find looks a model up as Ollama does: without a tag it means latest.
func (s *shelf) find(m *identity.Machine, name string) (weights, bool) {
	if !strings.Contains(path.Base(name), ":") {
		name += ":latest"
	}
	for _, w := range s.list(m) {
		if strings.EqualFold(w.Name, name) {
			return w, true
		}
	}
	return weights{}, false
}

func (s *shelf) use(w weights, now time.Time) (cold bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loaded == nil {
		s.loaded = map[string]time.Time{}
	}
	cold = now.Sub(s.loaded[w.Name]) > keepAlive
	s.loaded[w.Name] = now
	return cold
}

const keepAlive = 5 * time.Minute

func (s *shelf) add(w weights) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.added = slices.DeleteFunc(s.added, func(x weights) bool { return x.Name == w.Name })
	if len(s.added) < 32 {
		s.added = append([]weights{w}, s.added...)
	}
	delete(s.gone, w.Name)
}

func (w weights) details() web.O {
	return web.O{"parent_model", "", "format", "gguf", "family", w.Family, "families", web.A{w.Family}, "parameter_size", w.Params, "quantization_level", w.Quant}
}

func ollamaError(r *web.Req, code int, msg string) { r.JSON(code, web.O{"error", msg}) }

// modelName is the model a request is about.
func modelName(r *web.Req) string {
	in := r.In()
	if s := web.Str(in, "model"); s != "" {
		return s
	}
	return web.Str(in, "name")
}

// want finds the requested model, or answers that there is none.
func want(r *web.Req) (weights, bool) {
	name := modelName(r)
	switch {
	case len(r.Body) == 0:
		ollamaError(r, 400, "missing request body")
	case r.In() == nil:
		ollamaError(r, 400, "invalid character '"+event.Cut(string(r.Body[:1]), 4)+"' looking for beginning of value")
	case name == "":
		ollamaError(r, 400, "model is required")
	default:
		if w, ok := shelves.For(r).find(r.M, name); ok {
			return w, true
		}
		if turns, texts := asks(r); len(turns) > 0 || len(texts) > 0 {
			miss(r, append(turns, turn{"user", strings.Join(texts, "\n")})[:max(len(turns), 1)], r.In(), "no such model")
		} else {
			r.Command(strings.TrimPrefix(r.URL.Path, "/api/")+" "+name, map[string]any{"outcome": "no such model"})
		}
		ollamaError(r, 404, "model '"+event.Cut(name, 256)+"' not found")
	}
	return weights{}, false
}

// asks is what a request says to a model, or the texts it wants embedded.
func asks(r *web.Req) (turns []turn, texts []string) {
	in := r.In()
	switch strings.TrimPrefix(r.URL.Path, "/ollama") {
	case "/api/chat":
		turns = messages(in)
	case "/api/generate":
		if s := web.Str(in, "system"); s != "" {
			turns = append(turns, turn{"system", s})
		}
		if s := web.Str(in, "prompt"); s != "" {
			turns = append(turns, turn{"user", s})
		}
	case "/api/embed", "/api/embeddings":
		texts = append(web.Strs(in, "input"), web.Strs(in, "prompt")...)
		texts = texts[:min(len(texts), 32)]
	}
	return turns, texts
}

// thinks reports whether Ollama shows what a model thinks.
func (w weights) thinks() bool {
	return w.Family == "gpt-oss" || strings.HasPrefix(w.Family, "qwen3") || strings.HasPrefix(w.Name, "deepseek-")
}

func ollamaThinks(r *web.Req, name string) bool {
	w, _ := shelves.For(r).find(r.M, name)
	return w.thinks()
}

func ollama(d svc.Deps) *web.App {
	style := web.GoHTTP
	style.JSON, style.JSONType = web.Go, "application/json; charset=utf-8"
	v1 := openai{flavour: "ollama", thinks: ollamaThinks,
		model: func(r *web.Req, name string) (string, bool) {
			w, ok := shelves.For(r).find(r.M, name)
			if ok {
				shelves.For(r).use(w, r.Now)
			}
			return w.Name, ok
		},
		fail: func(r *web.Req, code int, kind, msg string) {
			if code == 404 {
				kind, msg = "not_found_error", "model '"+event.Cut(web.Str(r.In(), "model"), 256)+"' not found"
			}
			r.JSON(code, web.O{"error", web.O{"message", msg, "type", kind, "param", nil, "code", nil}})
		}}
	return &web.App{Style: style, Room: web.Uploads(32<<20, "/api/blobs/"), Missing: func(r *web.Req) { r.W.Send(404, "text/plain", "404 page not found") },
		WrongMethod: func(r *web.Req) { r.W.Send(405, "text/plain", "405 method not allowed") },
		Routes: append(v1.routes(),
			web.On("GET", "/", func(r *web.Req) { r.Text(200, "Ollama is running") }),
			web.On("GET", "/api/version", func(r *web.Req) { r.JSON(200, web.O{"version", ollamaVersion}) }),
			web.On("GET", "/api/tags", ollamaTags), web.On("GET", "/api/ps", ollamaPS), web.On("POST", "/api/show", ollamaShow),
			web.On("POST", "/api/generate", ollamaSay), web.On("POST", "/api/chat", ollamaSay),
			web.On("POST", "/api/embed", ollamaEmbed), web.On("POST", "/api/embeddings", ollamaEmbed),
			web.On("POST", "/api/pull", ollamaPull), web.On("POST", "/api/push", ollamaPush), web.On("POST", "/api/create", ollamaCreate),
			web.On("POST", "/api/copy", ollamaCopy), web.On("DELETE", "/api/delete", ollamaDelete),
			web.On("GET", "/api/blobs/{digest}", func(r *web.Req) { r.W.WriteHeader(404) }),
			web.On("POST", "/api/blobs/{digest}", ollamaBlob),
			web.On("GET", "/v1/models", func(r *web.Req) {
				var l web.A
				for _, w := range shelves.For(r).list(r.M) {
					l = append(l, web.O{"id", w.Name, "object", "model", "created", w.At.Unix(), "owned_by", "library"})
				}
				r.JSON(200, web.O{"object", "list", "data", l})
			}),
			web.On("GET", "/v1/models/{name...}", func(r *web.Req) {
				w, ok := shelves.For(r).find(r.M, r.Arg("name"))
				if !ok {
					v1.fail(r, 404, "", "")
					return
				}
				r.JSON(200, web.O{"id", w.Name, "object", "model", "created", w.At.Unix(), "owned_by", "library"})
			}),
		)}
}

func ollamaTags(r *web.Req) {
	l := web.A{}
	for _, w := range shelves.For(r).list(r.M) {
		l = append(l, web.O{"name", w.Name, "model", w.Name, "modified_at", w.At.UTC().Format(time.RFC3339Nano), "size", w.Size, "digest", w.Digest, "details", w.details()})
	}
	r.JSON(200, web.O{"models", l})
}

func ollamaPS(r *web.Req) {
	s := shelves.For(r)
	l := web.A{}
	for _, w := range s.list(r.M) {
		s.mu.Lock()
		at := s.loaded[w.Name]
		s.mu.Unlock()
		if left := at.Add(keepAlive); left.After(r.Now) {
			l = append(l, web.O{"name", w.Name, "model", w.Name, "size", w.Size + w.Size/9, "digest", w.Digest, "details", w.details(), "expires_at", left.UTC().Format(time.RFC3339Nano), "size_vram", w.Size + w.Size/9, "context_length", min(w.Context, 32768)})
		}
	}
	r.JSON(200, web.O{"models", l})
}

func ollamaShow(r *web.Req) {
	w, ok := want(r)
	if !ok {
		return
	}
	tmpl := "{{- if .System }}<|start_header_id|>system<|end_header_id|>\n\n{{ .System }}<|eot_id|>{{ end }}{{ range .Messages }}<|start_header_id|>{{ .Role }}<|end_header_id|>\n\n{{ .Content }}<|eot_id|>{{ end }}<|start_header_id|>assistant<|end_header_id|>\n\n"
	caps := web.A{"completion", "tools"}
	if w.Embeds {
		caps, tmpl = web.A{"embedding"}, "{{ .Prompt }}"
	}
	n, _ := strconv.ParseFloat(strings.TrimRight(w.Params, "BM"), 64)
	n *= pick(strings.HasSuffix(w.Params, "M"), 1e6, 1e9)
	arch := strings.ReplaceAll(w.Family, "-", "") // gptoss, though the details say gpt-oss
	r.JSON(200, web.O{"modelfile", "# Modelfile generated by \"ollama show\"\n# To build a new Modelfile based on this, replace FROM with:\n# FROM " + w.Name + "\n\nFROM /usr/share/ollama/.ollama/models/blobs/sha256-" + w.Blob + "\nTEMPLATE \"\"\"" + tmpl + "\"\"\"\n",
		"template", tmpl, "details", w.details(),
		"model_info", web.O{"general.architecture", arch, "general.file_type", 15, "general.parameter_count", int64(n), "general.quantization_version", 2, arch + ".context_length", w.Context, arch + ".embedding_length", w.Width},
		"capabilities", caps, "modified_at", w.At.UTC().Format(time.RFC3339Nano)})
}

// ollamaSay answers /api/generate and /api/chat, which differ only in where the text goes.
func ollamaSay(r *web.Req) {
	w, ok := want(r)
	if !ok {
		return
	}
	chat := strings.HasSuffix(r.URL.Path, "/api/chat")
	if w.Embeds {
		ollamaError(r, 400, strconv.Quote(w.Name)+" does not support "+pick(chat, "chat", "generate"))
		return
	}
	in := r.In()
	turns, _ := asks(r)
	stamp := func() string { return time.Now().UTC().Format(time.RFC3339Nano) }
	muses := false
	part := func(text string, done bool) web.O {
		v, thought := web.O{"model", w.Name, "created_at", stamp()}, ""
		if muses {
			text, thought = "", text
		}
		say := web.O{pick(chat, "content", "response"), text}
		if thought != "" {
			say = append(say, "thinking", thought)
		}
		if chat {
			v = append(v, "message", append(web.O{"role", "assistant"}, say...))
		} else {
			v = append(v, say...)
		}
		return append(v, "done", done)
	}
	if len(turns) == 0 { // a request only to load the model, or to unload it
		unload := web.At(in, "keep_alive") == 0.0
		if !unload {
			shelves.For(r).use(w, r.Now)
		}
		r.JSON(200, part("", true).With("done_reason", pick(unload, "unload", "load")))
		return
	}
	a := prompt(r, w.Name, turns, in)
	muses = !a.known
	stream := web.At(in, "stream") != false
	load := time.Duration(5_200_000 + hash(web.UUID())%3_000_000)
	if shelves.For(r).use(w, r.Now) {
		load = time.Duration(1.6e9 + float64(w.Size)/18) // 18 bytes a nanosecond from /raid
		if load = min(load, 9*time.Second); !r.Sleep(load) {
			return
		}
	}
	if muses && !w.thinks() {
		r.Sleep(3 * time.Second)
		ollamaError(r, 500, crashed)
		return
	}
	var emit func(string) bool
	if stream {
		emit = func(t string) bool { return r.Stream("application/x-ndjson", web.Go.JSON(part(t, false))+"\n") }
	}
	s, ok := speak(r, a, emit)
	if !ok {
		if !stream {
			ollamaError(r, 503, "server busy, please try again.  maximum pending requests exceeded")
		}
		return
	}
	v := part(pick(stream, "", s.text()), true).With("done_reason", s.finish)
	if !chat {
		ids := make(web.A, 0, 128)
		for _, t := range append(split(turns[len(turns)-1].text[:min(len(turns[len(turns)-1].text), 400)]), s.parts...) {
			ids = append(ids, tokenID(t))
		}
		v = append(v, "context", ids)
	}
	v = append(v, "total_duration", int64(s.total+load), "load_duration", int64(load), "prompt_eval_count", s.prompt, "prompt_eval_duration", int64(s.first), "eval_count", len(s.parts), "eval_duration", int64(s.total-s.first))
	if stream {
		r.Stream("", web.Go.JSON(v)+"\n")
		return
	}
	r.JSON(200, v)
}

// tokenID gives a piece of text a number, as a tokenizer would.
func tokenID(t string) int { return int(hash(t) % 128000) }

func ollamaEmbed(r *web.Req) {
	w, ok := want(r)
	if !ok {
		return
	}
	_, texts := asks(r)
	n := 0
	l := web.A{}
	for _, t := range texts {
		n += count(t)
		var v web.A
		for _, f := range vector(t, pick(w.Width > 1024, 1024, w.Width)) {
			v = append(v, f)
		}
		l = append(l, v)
	}
	r.Log(event.Event{Kind: event.Prompt, Command: strings.Join(texts, "\n"), Data: map[string]any{"model": w.Name, "embedding": true, "tokens": n}})
	if strings.HasSuffix(r.URL.Path, "/api/embeddings") {
		r.JSON(200, web.O{"embedding", append(l, web.A{})[0]})
		return
	}
	r.JSON(200, web.O{"model", w.Name, "embeddings", l, "total_duration", 21_000_000 + n*90_000, "load_duration", 1_020_000, "prompt_eval_count", n})
}

// families are the beginnings of the names of models in Ollama's library.
var families = []string{"llama", "tinyllama", "codellama", "qwen", "qwq", "deepseek", "gemma", "mistral", "mixtral", "ministral", "codestral", "devstral", "magistral", "phi", "gpt-oss", "glm", "kimi", "nomic", "smollm", "command-r", "granite", "minimax", "nemotron", "dolphin", "hermes", "nous", "bge", "mxbai", "vicuna", "orca", "starcoder", "yi", "falcon", "solar", "wizard", "zephyr", "openchat", "olmo", "llava", "moondream", "snowflake", "all-minilm", "cogito", "exaone", "aya", "stablelm"}

// ollamaPull shows a model arriving. Nothing is fetched. Names that are really addresses are attempts to make the
// server ask for something on their behalf.
func ollamaPull(r *web.Req) {
	name := modelName(r)
	if name == "" {
		ollamaError(r, 400, pick(len(r.Body) == 0, "missing request body", "invalid model name"))
		return
	}
	stream := web.At(r.In(), "stream") != false
	outcome := "pretended"
	var fail string
	host := ""
	if i := strings.Index(name, "://"); i >= 0 {
		if u, err := url.Parse(name); err == nil {
			host = u.Host
		}
	} else if f := strings.SplitN(name, "/", 2); len(f) == 2 && strings.ContainsAny(f[0], ".:") && f[0] != "registry.ollama.ai" && f[0] != "hf.co" && f[0] != "huggingface.co" {
		host = f[0]
	}
	base := strings.ToLower(path.Base(name))
	switch {
	case host != "" || strings.Contains(name, ".."):
		outcome = "refused"
		if fail = "file does not exist"; host != "" {
			fail = fmt.Sprintf("Get %q: dial tcp: lookup %s: i/o timeout", "https://"+event.Cut(host, 200)+"/v2/", event.Cut(host, 200))
		}
		r.Sess.Tag("ssrf")
	case !strings.HasPrefix(name, "hf.co/") && !slices.ContainsFunc(families, func(f string) bool { return strings.HasPrefix(base, f) }):
		fail = "file does not exist"
	}
	r.Log(event.Event{Kind: event.Download, URL: name, Data: map[string]any{"outcome": outcome, "tool": "ollama pull", "insecure": web.Bool(r.In(), "insecure")}})
	say := func(v web.O) bool {
		return !stream || r.Stream("application/x-ndjson", web.Go.JSON(v)+"\n")
	}
	if !say(web.O{"status", "pulling manifest"}) || !r.Sleep(900*time.Millisecond) {
		return
	}
	if fail != "" {
		v := web.O{"error", "pull model manifest: " + fail}
		if stream {
			say(v)
		} else {
			r.JSON(500, v)
		}
		return
	}
	w := guess(r, name)
	_, have := shelves.For(r).find(r.M, name)
	digest := "sha256:" + w.Blob
	total := w.Size
	if !have {
		took := min(time.Duration(float64(total)/0.9), 90*time.Second) // 900 MB a second, but never for long
		steps := max(2, int(took/(500*time.Millisecond)))
		for i := range steps + 1 {
			done := int64(float64(total) * float64(i) / float64(steps))
			v := web.O{"status", "pulling " + w.Blob[:12], "digest", digest, "total", total}
			if done > 0 {
				v = append(v, "completed", done)
			}
			if !say(v) || !r.Sleep(500*time.Millisecond) {
				return
			}
		}
	}
	for _, s := range []string{"verifying sha256 digest", "writing manifest", "success"} {
		if s == "success" {
			if !have {
				shelves.For(r).add(w)
			}
			if !stream {
				r.JSON(200, web.O{"status", s})
				return
			}
		}
		if !say(web.O{"status", s}) || !r.Sleep(150*time.Millisecond) {
			return
		}
	}
}

// guess makes up the facts of a model from its name: 8b is eight billion parameters, about 0.6 bytes each.
func guess(r *web.Req, name string) weights {
	name = event.Cut(name, 200)
	if !strings.Contains(path.Base(name), ":") {
		name += ":latest"
	}
	if w, ok := libraryModel(strings.TrimPrefix(strings.TrimPrefix(name, "registry.ollama.ai/"), "library/")); ok {
		w.Name, w.At = name, r.Now
		return w
	}
	sum := func(what string) string {
		h := sha256.Sum256([]byte(what + " " + name))
		return hex.EncodeToString(h[:])
	}
	base := path.Base(name)
	billions := 8.0
	for _, f := range strings.FieldsFunc(strings.ToLower(base), func(c rune) bool { return c == ':' || c == '-' || c == '_' }) {
		if n, err := strconv.ParseFloat(strings.TrimSuffix(f, "b"), 64); err == nil && strings.HasSuffix(f, "b") && n > 0 && n < 2000 {
			billions = n
		}
	}
	family := "llama"
	for _, f := range families {
		if strings.HasPrefix(strings.ToLower(base), f) {
			family = strings.ReplaceAll(f, "-", "")
			break
		}
	}
	return weights{Name: name, Digest: sum("manifest"), Blob: sum("weights"), Family: family, Params: strconv.FormatFloat(math.Round(billions*10)/10, 'f', -1, 64) + "B", Quant: "Q4_K_M",
		Size: int64(billions*6.02e8) + int64(r.M.Seed.Int("ollama/size/"+name, 9e6)), Context: 131072, Width: 4096, At: r.Now}
}

func ollamaPush(r *web.Req) {
	name := modelName(r)
	r.Command("push "+name, map[string]any{"outcome": "refused", "insecure": web.Bool(r.In(), "insecure")})
	if _, ok := want(r); !ok {
		return
	}
	const ct = "application/x-ndjson"
	if r.Stream(ct, "{\"status\":\"retrieving manifest\"}\n") && r.Sleep(700*time.Millisecond) {
		r.Stream(ct, "{\"error\":\"you are not authorized to push to this namespace, create the model under a namespace you own\"}\n")
	}
}

func ollamaCreate(r *web.Req) {
	in := r.In()
	name := modelName(r)
	if name == "" {
		ollamaError(r, 400, "invalid model name")
		return
	}
	file := web.Str(in, "modelfile")
	from := web.Str(in, "from")
	for l := range strings.Lines(file[:min(len(file), 64<<10)]) {
		if f := strings.Fields(l); len(f) == 2 && strings.EqualFold(f[0], "from") {
			from = f[1]
		}
	}
	r.Command("create "+name, map[string]any{"from": from, "path": web.Str(in, "path"), "modelfile": file, "system": web.Str(in, "system")})
	src, ok := shelves.For(r).find(r.M, from)
	if !ok {
		if from == "" {
			ollamaError(r, 400, "neither 'from' or 'files' was specified")
			return
		}
		src = guess(r, from)
	}
	src.Name, src.At = guess(r, name).Name, r.Now
	const ct = "application/x-ndjson"
	for _, s := range []string{"using existing layer sha256:" + src.Digest, "creating new layer sha256:" + web.RandomHex(32), "writing manifest"} {
		if !r.Stream(ct, web.Go.JSON(web.O{"status", s})+"\n") || !r.Sleep(80*time.Millisecond) {
			return
		}
	}
	shelves.For(r).add(src)
	r.Stream(ct, "{\"status\":\"success\"}\n")
}

func ollamaCopy(r *web.Req) {
	src, dst := web.Str(r.In(), "source"), web.Str(r.In(), "destination")
	r.Command("cp "+src+" "+dst, nil)
	w, ok := shelves.For(r).find(r.M, src)
	if !ok || dst == "" {
		ollamaError(r, 404, fmt.Sprintf("model %q not found", event.Cut(src, 256)))
		return
	}
	w.Name, w.At = guess(r, dst).Name, r.Now
	shelves.For(r).add(w)
}

func ollamaDelete(r *web.Req) {
	w, ok := want(r)
	if !ok {
		return
	}
	r.Command("rm "+w.Name, nil)
	s := shelves.For(r)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gone == nil || len(s.gone) > 64 {
		s.gone = map[string]bool{}
	}
	s.gone[w.Name] = true
	s.added = slices.DeleteFunc(s.added, func(x weights) bool { return x.Name == w.Name })
}

// ollamaBlob takes part of a model that a client sends before it creates one.
func ollamaBlob(r *web.Req) {
	sum, _ := r.Deps.Quarantine.Put(r.Body)
	r.Log(event.Event{Kind: event.FileUpload, File: r.Arg("digest"), SHA256: sum, Size: int64(len(r.Body))})
	if r.Arg("digest") != "sha256:"+sum && r.Arg("digest") != "sha256-"+sum {
		ollamaError(r, 400, "digest mismatch, expected \""+event.Cut(r.Arg("digest"), 100)+"\", got \"sha256:"+sum+"\"")
		return
	}
	r.W.WriteHeader(201)
}
