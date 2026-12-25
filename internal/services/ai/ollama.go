package ai

import (
	"crypto/sha256"
	_ "embed" // ollama.txt
	"encoding/hex"
	"fmt"
	"math"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/ai/mind"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
)

func init() { web.Register("ollama", ollama) } // 11434

// weights is a model on disk.
type weights struct {
	Name, Digest, Blob, Family, Params, Quant string // Blob is the digest of the weights
	Size                                      int64
	Context, Width                            int
	Embeds                                    bool
	At                                        time.Time

	Like     string // the model of the library that it has its template and so on from; its own name if that is one
	System   string // what somebody made it say of itself
	Template string // and their own template
}

// shelf is what a source sees of the models: ours, less what it deleted, with what it added.
type shelf struct {
	mu     sync.Mutex
	added  []weights
	gone   map[string]bool
	loaded map[string]loaded
	talks  map[uint64][]mind.Turn // what the numbers in a "context" stood for
}

// loaded is a model in the GPUs' memory.
type loaded struct {
	until time.Time
	room  int // tokens of its context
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

// talker is the first of them that is one to talk to.
func talker(m *identity.Machine) string {
	l := ollamaModels(m)
	return l[max(0, slices.IndexFunc(l, func(w weights) bool { return !w.Embeds }))].Name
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
	w.Like = name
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

const keepAlive = 5 * time.Minute

// use loads a model for as long as the request says, and reports whether it was not there yet.
func (s *shelf) use(w weights, in any, now time.Time) (cold bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loaded == nil {
		s.loaded = map[string]loaded{}
	}
	cold = !s.loaded[w.Name].until.After(now)
	least := 4096
	if w.Family == "gpt-oss" {
		least = 8192
	}
	s.loaded[w.Name] = loaded{now.Add(max(kept(in), time.Second)), min(max(web.Int(in, 4096, 1, 1<<24, "options", "num_ctx"), pick(least > 4096, least, 1)), w.Context)}
	return cold
}

// free takes a model out of the memory.
func (s *shelf) free(w weights) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.loaded, w.Name)
}

// kept is how long a request wants its model to stay loaded: seconds, or a time like "10m", or for good if it is
// negative.
func kept(in any) time.Duration {
	d := keepAlive
	if n, ok := number(in, "keep_alive"); ok {
		d = time.Duration(min(n, 1e9) * 1e9)
	} else if s := web.Str(in, "keep_alive"); s != "" {
		if x, err := time.ParseDuration(s); err == nil {
			d = x
		}
	}
	if d < 0 {
		d = 292 * 365 * 24 * time.Hour // as far as its clock goes
	}
	return d
}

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
		if turns, texts := asks(r); len(turns) > 0 {
			newAsk(r, "", turns, parsed(r)).refuse("no such model")
		} else if len(texts) > 0 {
			noteEmbedding(r, "", texts, mind.Count(r.Context(), "", strings.Join(texts, " ")), "no such model")
		} else {
			r.Command(strings.TrimPrefix(r.URL.Path, "/api/")+" "+name, map[string]any{"outcome": "no such model"})
		}
		ollamaError(r, 404, "model '"+event.Cut(name, 256)+"' not found")
	}
	return weights{}, false
}

func ollama(d svc.Deps) *web.App {
	style := web.GoHTTP
	style.JSON, style.JSONType = web.Go, "application/json; charset=utf-8"
	v1 := openai{ollama: true, model: ollamaFind, fail: ollamaV1Error, prepare: ollamaPrepare}
	talk := v1.routes()
	if version := r3(d.Machine.Story.Release("ollama").Version); version < 1303 { // it came with 0.13.3
		talk = talk[:2]
	}
	return &web.App{Style: style, Room: web.Uploads(32<<20, "/api/blobs/"), Missing: func(r *web.Req) { r.W.Send(404, "text/plain", "404 page not found") },
		WrongMethod: func(r *web.Req) { r.W.Send(405, "text/plain", "405 method not allowed") },
		Routes: append(talk,
			web.On("POST", "/v1/embeddings", ollamaV1Embed),
			web.On("GET", "/", func(r *web.Req) { r.Text(200, "Ollama is running") }),
			web.On("GET", "/api/version", func(r *web.Req) { r.JSON(200, web.O{"version", r.M.Story.Release("ollama").Version}) }),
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
					v1.fail(r, 404, "", "", "")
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
	if !say(web.O{"status", "pulling manifest"}) || !r.Work(900*time.Millisecond) {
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
			if !say(v) || !r.Work(500*time.Millisecond) {
				return
			}
		}
	}
	for _, s := range []string{"verifying sha256 digest", "writing manifest", "success"} {
		if s == "success" {
			if !have {
				shelves.For(r).add(w)
				_ = world.OllamaKeep(r.FS(), w.Name, world.OllamaManifest(w.Name, w.Blob, w.Size)) // a full disk is told of nowhere
			}
			if !stream {
				r.JSON(200, web.O{"status", s})
				return
			}
		}
		if !say(web.O{"status", s}) || !r.Work(150*time.Millisecond) {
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
		if n, err := strconv.ParseFloat(strings.TrimSuffix(f, "m"), 64); err == nil && strings.HasSuffix(f, "m") && n > 0 && n < 2000 {
			billions = n / 1000
		}
	}
	family := "llama"
	for _, f := range families {
		if strings.HasPrefix(strings.ToLower(base), f) {
			family = strings.ReplaceAll(f, "-", "")
			break
		}
	}
	w := weights{Name: name, Blob: sum("weights"), Family: family, Params: strconv.FormatFloat(math.Round(billions*10)/10, 'f', -1, 64) + "B", Quant: "Q4_K_M",
		Size: int64(billions*6.02e8) + int64(r.M.Seed.Int("ollama/size/"+name, 9e6)), Context: 131072, Width: 4096, At: r.Now, Like: name}
	manifest := sha256.Sum256(world.OllamaManifest(name, w.Blob, w.Size))
	w.Digest = hex.EncodeToString(manifest[:])
	return w
}

func ollamaPush(r *web.Req) {
	name := modelName(r)
	r.Command("push "+name, map[string]any{"outcome": "refused", "insecure": web.Bool(r.In(), "insecure")})
	if _, ok := want(r); !ok {
		return
	}
	const ct = "application/x-ndjson"
	if r.Stream(ct, "{\"status\":\"retrieving manifest\"}\n") && r.Work(700*time.Millisecond) {
		r.Stream(ct, "{\"error\":\"you are not authorized to push to this namespace, create the model under a namespace you own\"}\n")
	}
}

// modelfile finds what a model is made from and what it is told to be. The text may stand between three quotes.
var modelfile = regexp.MustCompile(`(?mis)^\s*(from|system)[ \t]+("""(?:.*?)"""|[^\n]*)`)

func ollamaCreate(r *web.Req) {
	in := r.In()
	name := modelName(r)
	if name == "" {
		ollamaError(r, 400, "invalid model name")
		return
	}
	file := web.Str(in, "modelfile")
	from, system := web.Str(in, "from"), web.Str(in, "system")
	for _, m := range modelfile.FindAllStringSubmatch(file[:min(len(file), 64<<10)], 64) {
		if v := strings.Trim(m[2], "\" \r\n"); strings.EqualFold(m[1], "from") {
			from = v
		} else {
			system = v
		}
	}
	r.Command("create "+name, map[string]any{"from": from, "path": web.Str(in, "path"), "modelfile": file, "system": system})
	src, ok := shelves.For(r).find(r.M, from)
	if !ok {
		if from == "" {
			ollamaError(r, 400, "neither 'from' or 'files' was specified")
			return
		}
		src = guess(r, from)
	}
	src.Name, src.At = guess(r, name).Name, r.Now
	if system != "" {
		src.System = event.Cut(system, 16<<10)
	}
	if t := web.Str(in, "template"); t != "" {
		src.Template = event.Cut(t, 16<<10)
	}
	const ct = "application/x-ndjson"
	for _, s := range []string{"using existing layer sha256:" + src.Digest, "creating new layer sha256:" + web.RandomHex(32), "writing manifest"} {
		if !r.Stream(ct, web.Go.JSON(web.O{"status", s})+"\n") || !r.Work(80*time.Millisecond) {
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
	world.OllamaDrop(r.FS(), w.Name)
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
