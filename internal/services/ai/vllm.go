package ai

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"math"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/ai/mind"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

func init() { web.Register("vllm", vllm) } // 8000

func vllm(d svc.Deps) *web.App {
	served := func(r *web.Req, name string) (string, bool) {
		j := job(r)
		return j.Served, name == "" || name == j.Served || name == j.Model
	}
	api := openai{fail: vllmFail, prepare: vllmPrepare, model: served}
	claude := openai{fail: anthropicFault, prepare: vllmPrepare, model: served}
	plain := func(code int, msg string) web.Handler {
		return func(r *web.Req) {
			r.JSON(code, web.O{"error", web.O{"message", msg, "type", msg, "param", nil, "code", code}})
		}
	}
	empty := func(r *web.Req) { r.W.WriteHeader(200) }
	// It runs with --disable-fastapi-docs, as one that faces a network should: /docs and /openapi.json are not there.
	return &web.App{Up: published(d, 8000), Style: web.Uvicorn, MaxBody: 4 << 20, Missing: plain(404, "Not Found"), WrongMethod: plain(405, "Method Not Allowed"),
		Routes: append(api.routes(),
			web.On("POST", "/v1/chat/completions/batch", api.batch),
			web.On("GET", "/v1/responses/{id}", func(r *web.Req) { noResponse(r, r.Arg("id")) }), web.On("POST", "/v1/responses/{id}/cancel", func(r *web.Req) { noResponse(r, r.Arg("id")) }),
			web.On("POST", "/v1/messages", claude.anthropic), web.On("POST", "/v1/messages/count_tokens", claude.countTokens),
			// The route for embeddings is only there when the model makes them. What is sent to it is wanted all the same.
			web.On("POST", "/v1/embeddings", func(r *web.Req) {
				texts := web.Strs(r.In(), "input")
				noteEmbedding(r, "", texts, mind.Count(r.Context(), "", strings.Join(texts, " ")), pick(web.Str(r.In(), "model") == job(r).Served, "refused: it makes none", "no such model"))
				plain(404, "Not Found")(r)
			}),
			web.On("GET", "/v1/models", vllmModels),
			web.On("GET", "/health", empty), web.On("GET,POST", "/ping", empty),
			web.On("GET", "/version", func(r *web.Req) { r.JSON(200, web.O{"version", r.M.Versions.VLLM}) }),
			web.On("GET", "/load", func(r *web.Req) {
				busy, waiting := vllmDesk.counts(r)
				r.JSON(200, web.O{"server_load", job(r).Requests(r.M, r.Now) + busy + waiting})
			}),
			web.On("GET", "/metrics", func(r *web.Req) {
				r.W.Send(200, "text/plain; version=1.0.0; charset=utf-8", VLLMMetrics(r, nil))
			}),
			web.On("POST", "/tokenize", api.tokenize), web.On("POST", "/detokenize", api.detokenize),
		)}
}

func vllmModels(r *web.Req) {
	j := job(r)
	r.JSON(200, web.O{"object", "list", "data", web.A{web.O{"id", j.Served, "object", "model", "created", r.Now.Unix(), "owned_by", "vllm",
		"root", j.Model, "parent", nil, "max_model_len", telemetry.JobOf(r.M).Room,
		"permission", web.A{web.O{"id", "modelperm-" + web.RandomHex(16), "object", "model_permission", "created", r.Now.Unix(), "allow_create_engine", false, "allow_sampling", true,
			"allow_logprobs", true, "allow_search_indices", false, "allow_view", true, "allow_fine_tuning", false, "organization", "*", "group", nil, "is_blocking", false}}}}})
}

//go:embed pages/vllm-metrics.txt
var vllmScrape string

// vllmPage is what vLLM 0.35.0 serves at /metrics, with the families that its web framework adds.
var vllmPage = sync.OnceValue(func() *web.Scrape { return web.ParseScrape(vllmScrape) })

var vllmProcess = process{name: "vllm", virtual: 38412904, resident: 3120448, busy: 0.068, files: 90, alive: 240}

// VLLMMetrics is that page for this machine at r.Now, or only the families that somebody wants.
func VLLMMetrics(r *web.Req, only func(string) bool) string {
	m, now, j := r.M, r.Now, job(r)
	since := j.Since
	if since.Before(m.Boot) {
		since = m.Boot
	}
	t, r0 := telemetry.TrafficOf(m), m.Seed.Rand("vllm/metrics")
	if j.Container.ID != "" && j.Phase == box.Up && since.Equal(j.Container.Created) { // the machine's own: it has read its weights
		since = since.Add(8 * time.Minute)
	}
	since = since.Add(time.Duration((2 + 5*r0.Float64()) * float64(time.Second)))
	vary := func(lo, hi float64) float64 { return lo + (hi-lo)*r0.Float64() }
	n := func(label string, rate float64) int64 { // from nothing at the server's start
		return max(0, telemetry.Counter(m, "vllm/"+label, rate, now)-telemetry.Counter(m, "vllm/"+label, rate, since))
	}
	why := map[string]int64{"stop": n("stop", t.Rate*0.9), "length": n("length", t.Rate*vary(0.02, 0.2)), "abort": n("abort", t.Rate*vary(0.001, 0.02)),
		"error": 0, "repetition": 0}
	done := why["stop"] + why["length"] + why["abort"]
	models, astray := n("models", vary(0.01, 0.07)), n("astray", vary(0.00004, 0.0009))
	own, waiting := vllmDesk.counts(r)
	running := j.Requests(m, now) + own

	// What a histogram adds up to is what the counters say.
	shapes := map[string]web.Shape{}
	add := func(name string, count int64, mean, spread float64, whole bool) float64 {
		h := web.Shape{N: count, Mean: mean, Spread: spread, Whole: whole, Like: name}
		h.Sum = vllmPage().Sum(m.Story, name, h)
		shapes[name] = h
		return h.Sum
	}
	computed := add("vllm:request_prefill_kv_computed_tokens", done, t.Prompt*(1-t.Cached), vary(0.9, 1.5), true)
	hits := vllmPage().Sum(m.Story, "vllm:request_prefill_kv_computed_tokens", web.Shape{N: done, Mean: t.Prompt * t.Cached, Spread: vary(0.9, 1.5), Whole: true, Like: "cached"})
	prompt := hits + computed
	shapes["vllm:request_prompt_tokens"] = web.Shape{N: done, Mean: t.Prompt, Spread: vary(0.7, 1.3), Sum: prompt, Whole: true}
	output := add("vllm:request_generation_tokens", done, t.Output, vary(0.8, 1.4), true)
	shapes["vllm:request_max_num_generation_tokens"] = shapes["vllm:request_generation_tokens"] // the longest of the one answer
	add("vllm:request_params_max_tokens", done, t.Output*vary(2, 6), vary(0.5, 1), true)
	shapes["vllm:request_params_n"] = web.Shape{N: done, Mean: 0.5, Spread: 0.01, Sum: float64(done)}
	shapes["vllm:request_num_preemptions"] = web.Shape{N: done, Mean: 1e-9, Spread: 0.1, Sum: 0.1, Whole: true}
	steps := max(1, n("steps", 0.8/t.Next))
	shapes["vllm:iteration_tokens_total"] = web.Shape{N: steps, Mean: t.Rate * (t.Prompt*(1-t.Cached) + t.Output) * t.Next / 0.8, Spread: vary(1, 1.6), Sum: computed + output}
	queue := add("vllm:request_queue_time_seconds", done, t.Queue, vary(0.6, 1.2), false)
	prefill := add("vllm:request_prefill_time_seconds", done, t.Prefill, vary(0.5, 0.9), false)
	decode := add("vllm:request_decode_time_seconds", done, t.Next*t.Output, vary(0.8, 1.4), false)
	shapes["vllm:request_inference_time_seconds"] = web.Shape{N: done, Mean: t.Seconds(), Spread: 1.1, Sum: prefill + decode}
	whole := queue + prefill + decode + float64(done)*vary(0.002, 0.006)
	shapes["vllm:e2e_request_latency_seconds"] = web.Shape{N: done, Mean: t.Seconds(), Spread: 1.1, Sum: whole}
	add("vllm:time_to_first_token_seconds", done+int64(running), t.Queue+t.Prefill+vary(0.004, 0.02), vary(0.4, 0.8), false)
	add("vllm:inter_token_latency_seconds", int64(output)-done, t.Next, vary(0.25, 0.5), false)
	add("vllm:request_time_per_output_token_seconds", done, t.Next, vary(0.2, 0.4), false)
	chat, list, none := whole+float64(done)*vary(0.003, 0.02), float64(models)*vary(0.0015, 0.006), float64(astray)*vary(0.0006, 0.002)
	shapes["http_request_duration_highr_seconds"] = web.Shape{N: done + models + astray, Mean: t.Seconds(), Spread: 1.2, Sum: chat + list + none}

	asked, told, listed := math.Floor(t.Prompt*vary(2.8, 7)), math.Floor(t.Output*vary(110, 330)), 480+float64(len(j.Served)*2+len(j.Model))
	came := [2]float64{vary(20, 90), vary(2000, 9000)} // the first requests of either kind
	made, order := float64(since.UnixMicro())/1e6-vary(1.1, 4), 0.0
	per := func(labels string, chat, list, none float64) float64 {
		switch {
		case strings.Contains(labels, "chat"):
			return chat
		case strings.Contains(labels, "models"):
			return list
		}
		return none
	}
	flags := telemetry.JobOf(m)
	return vllmPage().Page(m.Story, web.Reading{Number: web.PyNumber, Only: only,
		Labels: strings.NewReplacer("MODEL", strings.Trim(strconv.Quote(j.Served), `"`), "UTILISATION", web.PyNumber(flags.Share), "TOKENS", strconv.Itoa(int(t.Cache)), "BLOCKS", strconv.Itoa(int(t.Cache/64)),
			"CONCURRENCY", web.PyNumber(t.Cache/float64(flags.Room))),
		Histogram: func(name, labels string) web.Shape {
			if name != "http_request_duration_seconds" {
				return shapes[name]
			}
			return web.Shape{N: int64(per(labels, float64(done), float64(models), float64(astray))), Mean: per(labels, t.Seconds(), 0.003, 0.0011), Spread: 1, Sum: per(labels, chat, list, none)}
		},
		Value: func(name, labels string, was float64) float64 {
			if strings.HasSuffix(name, "_created") {
				order += float64(4+m.Seed.Int("vllm/created/"+name+labels, 30)) / 1e6
				if strings.HasPrefix(name, "http_") && !strings.Contains(name, "highr") { // with the first request
					return made + 9 + per(labels, came[0], 4, came[1]) + order
				}
				return made + order
			}
			switch name {
			case "vllm:num_requests_running":
				return float64(running)
			case "vllm:num_requests_waiting":
				return float64(waiting)
			case "vllm:num_requests_waiting_by_reason":
				return float64(waiting * strings.Count(labels, `"capacity"`))
			case "vllm:kv_cache_usage_perc":
				return t.CacheUse(m, now)
			case "vllm:prefix_cache_queries_total", "vllm:prompt_tokens_total":
				return prompt
			case "vllm:prefix_cache_hits_total", "vllm:prompt_tokens_cached_total":
				return hits
			case "vllm:prompt_tokens_by_source_total":
				return (prompt-hits)*float64(strings.Count(labels, "local_compute")) + hits*float64(strings.Count(labels, "local_cache_hit"))
			case "vllm:prompt_tokens_cached_by_source_total":
				return hits * float64(strings.Count(labels, `"device"`))
			case "vllm:generation_tokens_total":
				return output + math.Floor(float64(running)*t.Output*0.4)
			case "vllm:request_success_total":
				_, reason, _ := strings.Cut(labels, `finished_reason="`)
				reason, _, _ = strings.Cut(reason, `"`)
				return float64(why[reason])
			case "http_requests_total", "http_request_size_bytes_count", "http_response_size_bytes_count":
				return per(labels, float64(done), float64(models), float64(astray))
			case "http_request_size_bytes_sum":
				return per(labels, float64(done)*asked, 0, 0)
			case "http_response_size_bytes_sum":
				return per(labels, float64(done)*told, float64(models)*listed, float64(astray)*22)
			}
			return vllmProcess.value(m, name, labels, was, since, now)
		}})
}

func sha40(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:20]) }
