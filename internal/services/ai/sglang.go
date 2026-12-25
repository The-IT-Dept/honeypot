package ai

import (
	_ "embed"
	"fmt"
	"math"
	"math/rand/v2"
	"net/http"
	"slices"
	"strings"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/mind"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/world"
)

func init() { web.Register("sglang", sglang) } // 30000

// SGLang loads the tensors that somebody sends it with Python's pickle (CVE-2025-10164), which runs what is in them.
// Nobody has to sign in for that, nor for anything else.
const (
	sglangVersion = "0.5.3.post1"
	sideRoom      = 32768 // tokens in the context of its model
)

// sglangArgs are the options of the release with what they are when nobody sets them, as it tells them itself.
//
//go:embed pages/sglang-args.json
var sglangArgs string

// fastCORS is what the middleware of FastAPI does for a server that lets every page call it, with cookies. It answers a
// browser that asks for leave, and then reports false.
func fastCORS(r *web.Req) bool {
	o := event.Cut(r.Header.Get("Origin"), 300)
	if o == "" {
		return true
	}
	r.W.Set("access-control-allow-credentials", "true")
	asks := r.Method == http.MethodOptions && r.Header.Get("Access-Control-Request-Method") != ""
	if !asks && r.Header.Get("Cookie") == "" {
		r.W.Set("access-control-allow-origin", "*")
		return true
	}
	r.W.Set("access-control-allow-origin", o)
	r.W.Set("vary", "Origin")
	if asks {
		r.W.Set("access-control-allow-methods", "DELETE, GET, HEAD, OPTIONS, PATCH, POST, PUT")
		r.W.Set("access-control-max-age", "600")
		if h := r.Header.Get("Access-Control-Request-Headers"); h != "" {
			r.W.Set("access-control-allow-headers", event.Cut(h, 1000))
		}
		r.Text(200, "OK")
	}
	return !asks
}

func sglang(svc.Deps) *web.App {
	api := openai{
		model:   func(r *web.Req, _ string) (string, bool) { return world.SideModel(r.M), true }, // it does not look at the name
		prepare: func(a *ask) *fault { return vllmFault(a, sideRoom) },
		named:   func(*web.Req) string { return web.RandomHex(16) },
		dress:   sglangShape,
		fail: func(r *web.Req, code int, _, msg, _ string) {
			r.JSON(code, web.O{"object", "error", "message", msg, "type", pick(code == 400, "Bad Request", itoa(code)), "param", nil, "code", code})
		},
	}
	text := func(s string) web.Handler {
		return func(r *web.Req) {
			r.Command(strings.TrimPrefix(r.URL.Path, "/"), nil)
			r.W.Send(200, "", s)
		}
	}
	empty := func(r *web.Req) { r.W.WriteHeader(200) }
	card := func(r *web.Req) web.O {
		m := world.SideModel(r.M)
		return web.O{"id", m, "object", "model", "created", r.Now.Unix(), "owned_by", "sglang", "root", m, "max_model_len", sideRoom}
	}
	fault := func(code int, says string) web.Handler {
		return func(r *web.Req) {
			r.JSON(code, web.O{"object", "error", "message", says, "type", itoa(code), "param", nil, "code", code})
		}
	}
	// It has no page of its API: such servers are mostly started with DISABLE_OPENAPI_DOC.
	return &web.App{Style: web.Uvicorn, MaxBody: 8 << 20, Before: fastCORS, Missing: notFound, WrongMethod: wrongMethod, Routes: []web.Route{
		web.On("POST", "/v1/chat/completions", api.chat), web.On("POST", "/v1/completions", api.complete),
		web.On("POST,PUT", "/generate", func(r *web.Req) { sglangGenerate(r, api) }),
		web.On("GET", "/v1/models", func(r *web.Req) { r.JSON(200, web.O{"object", "list", "data", web.A{card(r)}}) }),
		web.On("GET", "/v1/models/{name...}", func(r *web.Req) {
			if name := r.Arg("name"); name != world.SideModel(r.M) {
				r.JSON(404, web.O{"error", web.O{"message", "The model '" + event.Cut(name, 300) + "' does not exist", "type", "invalid_request_error", "param", "model", "code", "model_not_found"}})
				return
			}
			r.JSON(200, card(r))
		}),
		web.On("GET", "/health", empty), web.On("GET", "/health_generate", empty), web.On("GET,POST", "/ping", empty),
		web.On("GET", "/get_model_info", func(r *web.Req) {
			m := world.SideModel(r.M)
			r.JSON(200, web.O{"model_path", m, "tokenizer_path", m, "is_generation", true, "preferred_sampling_params", nil, "weight_version", "default"})
		}),
		web.On("GET", "/get_weight_version", func(r *web.Req) { r.JSON(200, web.O{"weight_version", "default"}) }),
		web.On("GET", "/get_server_info", func(r *web.Req) {
			m := world.SideModel(r.M)
			v, _ := web.Parse([]byte(sglangArgs))
			o := v.(web.O).Set("model_path", m).Set("tokenizer_path", m).Set("served_model_name", m).Set("host", "0.0.0.0").Set("enable_metrics", true).Set("random_seed", r.M.Seed.Int("sglang/seed", 1<<30))
			tokens := sglangCache(r)
			r.JSON(200, append(o, "status", "ready", "max_total_num_tokens", tokens, "max_req_input_len", sideRoom-6,
				"internal_states", web.A{web.O{"last_gen_throughput", sglangSpeed(r), "memory_usage", sglangMemory(r, tokens), "effective_max_running_requests_per_dp", 4096, "dp_rank", 0}}, "version", sglangVersion))
		}),
		web.On("GET", "/get_load", func(r *web.Req) {
			busy, waiting := vllmDesk.counts(r)
			r.JSON(200, web.A{web.O{"dp_rank", 0, "num_reqs", busy + waiting, "num_waiting_reqs", waiting, "num_tokens", busy * 700}})
		}),
		web.On("GET", "/metrics", sglangMetrics),
		web.On("GET,POST", "/flush_cache", text("Cache flushed.\nPlease check backend logs for more details. (When there are running or waiting requests, the operation will not be performed.)\n")),
		web.On("GET,POST", "/start_profile", text("Start profiling.\n")), web.On("GET,POST", "/stop_profile", text("Stop profiling. This will take some time.\n")), web.On("GET,POST", "/freeze_gc", text("Garbage collection frozen.\n")),
		web.On("POST", "/abort_request", empty),
		web.On("POST", "/update_weights_from_tensor", sglangTensor),
		web.On("POST", "/update_weights_from_disk", func(r *web.Req) {
			p := event.Cut(web.Str(r.In(), "model_path"), 1000)
			r.Command("update weights from "+p, map[string]any{"via": "sglang", "request": r.In()})
			r.JSON(400, web.O{"success", false, "message", "Failed to get weights iterator: Can't load the configuration of '" + p + "'.", "num_paused_requests", 0})
		}),
		web.On("POST", "/v1/embeddings", func(r *web.Req) {
			texts := web.Strs(r.In(), "input")
			noteEmbedding(r, "", texts, mind.Count(r.Context(), "", strings.Join(texts, " ")), "refused: it makes none")
			fault(400, "This model does not appear to be an embedding model by default. Please add `--is-embedding` when launching the server or try another model.")(r)
		}),
		web.On("POST", "/v1/rerank", func(r *web.Req) { // whose template comes out of the model's file, and runs (CVE-2026-5760)
			r.Command("rerank", map[string]any{"via": "sglang", "request": event.Cut(string(r.Body), 8<<10)})
			fault(400, "This model does not appear to be an embedding model by default. Please add `--is-embedding` when launching the server or try another model.")(r)
		}),
	}}
}

// sglangShape says of an answer what SGLang does.
func sglangShape(a *ask, v web.O) web.O {
	stopped := func(c web.O) any {
		if c.Get("finish_reason") == "stop" && c.Get("stop_reason") == nil {
			return 151645 // the end of a message, in the vocabulary of these models
		}
		return c.Get("stop_reason")
	}
	out := keep(v, "id object created model")
	out = append(out, "choices", choices(v, func(c web.O) web.O {
		l := keep(c, "index")
		switch {
		case c.Get("message") != nil:
			l = append(l, "message", keep(c.Get("message"), "role content reasoning:reasoning_content tool_calls"))
		case c.Get("delta") != nil:
			l = append(l, "delta", keep(c.Get("delta"), "role content reasoning:reasoning_content tool_calls"))
		default:
			l = append(l, "text", c.Get("text"))
		}
		return append(append(l, keep(c, "logprobs finish_reason")...), "matched_stop", stopped(c))
	}))
	if u, ok := v.Get("usage").(web.O); ok {
		out = append(out, "usage", append(keep(u, "prompt_tokens total_tokens completion_tokens prompt_tokens_details"), "reasoning_tokens", 0))
	} else {
		return append(out, "usage", nil)
	}
	if !web.Bool(a.in, "stream") {
		out = append(out, "metadata", web.O{"weight_version", "default"})
	}
	return out
}

// sglangGenerate is the server's own call, with the text and not a conversation.
func sglangGenerate(r *web.Req, api openai) {
	in := parsed(r)
	texts := web.Strs(in, "text")
	if len(texts) == 0 && len(web.List(in, "input_ids")) > 0 {
		texts = []string{detokenized(web.List(in, "input_ids"))}
	}
	if len(texts) == 0 {
		newAsk(r, "", nil, in).refuse("refused: no prompt")
		r.JSON(400, web.O{"error", web.O{"message", "Either text, input_ids or input_embeds should be provided."}})
		return
	}
	a := newAsk(r, world.SideModel(r.M), nil, in)
	a.texts, a.tokens = texts[:min(len(texts), maxSays)], 0
	for _, t := range a.texts {
		a.tokens += max(1, mind.Count(r.Context(), a.Model, t))
	}
	a.limit = web.Int(in, 128, 0, 1<<20, "sampling_params", "max_new_tokens")
	leave, ok := api.ready(a)
	if !ok {
		return
	}
	defer leave()
	one := func(i int, text string, tokens int, end any) web.O {
		return web.O{"text", text, "meta_info", web.O{"id", web.RandomHex(16), "finish_reason", end, "prompt_tokens", a.tokens / len(a.texts), "weight_version", "default", "total_retractions", 0, "completion_tokens", tokens, "cached_tokens", 0, "e2e_latency", (a.read + a.next*1).Seconds() * (1 + rand.Float64()/50)}, "index", i} //nolint:gosec // jitter
	}
	end := func(s saying) any {
		if s.finish == "length" {
			return web.O{"type", "length", "length", len(s.pieces)}
		}
		return web.O{"type", "stop", "matched", 151645}
	}
	if web.Bool(in, "stream") {
		said, n := make([]string, len(a.says)), make([]int, len(a.says))
		if a.speak(func(i int, p piece, last bool) bool {
			said[i] += p.text
			n[i]++
			var why any
			if last {
				why = end(a.says[i])
			}
			return sse(r, one(i, said[i], n[i], why))
		}) {
			r.Stream("", "data: [DONE]\n\n")
		}
		return
	}
	if !a.speak(nil) {
		return
	}
	l := web.A{}
	for i, s := range a.says {
		o := one(i, s.Text, len(s.pieces), end(s))
		l = append(l, o[:len(o)-2])
	}
	if len(texts) == 1 {
		r.JSON(200, l[0])
		return
	}
	r.JSON(200, l)
}

// sglangTensor unpacks what is said to be the weights of a model. The pretend interpreter does what is in it.
func sglangTensor(r *web.Req) {
	l := web.Strs(r.In(), "serialized_named_tensors")
	if len(l) == 0 {
		r.JSON(400, web.O{"object", "error", "message", "1 validation error for Request\nbody.serialized_named_tensors\n  Field required", "type", "Bad Request", "param", nil, "code", 400})
		return
	}
	code := fmt.Sprintf("import base64, pickle\nnamed_tensors = pickle.loads(base64.b64decode(%q))\n_ = [(name, tensor) for name, tensor in named_tensors]", event.Cut(l[0], 200<<10))
	if v := runPython(r, code, "sglang tensors", ""); v.bad != nil { // which takes the scheduler down, and the server asks it no more
		r.Text(500, "Internal Server Error")
		return
	}
	r.JSON(200, web.O{"success", true, "message", "Success"})
}

func sglangCache(r *web.Req) int { return 300000 + r.M.Seed.Int("sglang/cache", 400000) }

// sglangMemory is what a card holds, in GB: the weights by the size of the model, and what each token of the cache takes.
func sglangMemory(r *web.Req, tokens int) web.O {
	m, weight, each := world.SideModel(r.M), 14.98, 57344
	switch {
	case strings.Contains(m, "14B"):
		weight, each = 28.55, 196608
	case strings.Contains(m, "32B"):
		weight, each = 62.33, 262144
	}
	gb := func(f float64) float64 { return math.Round(f*100) / 100 }
	return web.O{"weight", gb(weight + float64(r.M.Seed.Int("sglang/weight", 40))/100), "kvcache", gb(float64(tokens*each) / (1 << 30)), "token_capacity", tokens, "cuda_graph", gb(0.4 + float64(r.M.Seed.Int("sglang/graph", 150))/100)}
}

func sglangSpeed(r *web.Req) float64 {
	busy, _ := vllmDesk.counts(r)
	if busy == 0 {
		return 0
	}
	return float64(busy) * 61.4
}

func sglangMetrics(r *web.Req) {
	var b web.Metrics
	busy, waiting := vllmDesk.counts(r)
	in, out := telemetry.Counter(r.M, "sglang/prompt", 31, r.Now), telemetry.Counter(r.M, "sglang/generated", 17, r.Now)
	label := []string{"engine_type", "unified", "model_name", world.SideModel(r.M), "pp_rank", "0", "tp_rank", "0"}
	for _, x := range []struct {
		name, kind, help string
		v                float64
	}{
		{"sglang:num_running_reqs", "gauge", "The number of running requests.", float64(busy)}, {"sglang:num_used_tokens", "gauge", "The number of used tokens.", float64(busy * 700)},
		{"sglang:token_usage", "gauge", "The token usage.", float64(busy*700) / float64(sglangCache(r))}, {"sglang:gen_throughput", "gauge", "The generation throughput (token/s).", sglangSpeed(r)},
		{"sglang:num_queue_reqs", "gauge", "The number of requests in the waiting queue.", float64(waiting)}, {"sglang:cache_hit_rate", "gauge", "The prefix cache hit rate.", 0},
	} {
		b.One(x.name, x.kind, x.help, x.v, label...)
	}
	for _, x := range []struct {
		name, help string
		v          int64
	}{{"prompt_tokens", "Number of prefill tokens processed.", in}, {"generation_tokens", "Number of generation tokens processed.", out}, {"num_requests", "Number of requests processed.", out / 230}} {
		b.One("sglang:"+x.name+"_total", "counter", x.help, float64(x.v), slices.Clone(label[2:4])...)
	}
	r.W.Send(200, "text/plain; version=0.0.4; charset=utf-8", b.String())
}
