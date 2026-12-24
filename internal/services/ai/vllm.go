package ai

import (
	"crypto/sha256"
	"encoding/hex"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/world"
)

func init() { web.Register("vllm", vllm) } // 8000

func vllmError(r *web.Req, code int, kind, msg string) {
	var param any
	if kind == "NotFoundError" {
		param = "model"
	}
	r.JSON(code, web.O{"error", web.O{"message", msg, "type", kind, "param", param, "code", code}})
}

func vllm(d svc.Deps) *web.App {
	served := world.Served(d.Machine)
	api := openai{flavour: "vllm", fail: vllmError, model: func(_ *web.Req, name string) (string, bool) {
		return served, name == "" || name == served || name == telemetry.JobOf(d.Machine).Model
	}}
	plain := func(code int, msg string) web.Handler {
		return func(r *web.Req) {
			r.JSON(code, web.O{"error", web.O{"message", msg, "type", msg, "param", nil, "code", code}})
		}
	}
	empty := func(r *web.Req) { r.W.WriteHeader(200) }
	return &web.App{Style: web.Uvicorn, MaxBody: 4 << 20, Missing: plain(404, "Not Found"), WrongMethod: plain(405, "Method Not Allowed"),
		Routes: append(api.routes(),
			web.On("POST", "/v1/messages", api.anthropic),
			web.On("GET", "/v1/models", vllmModels),
			web.On("GET", "/health", empty), web.On("GET,POST", "/ping", empty),
			web.On("GET", "/version", func(r *web.Req) { r.JSON(200, web.O{"version", r.M.Versions.VLLM}) }),
			web.On("GET", "/load", func(r *web.Req) { r.JSON(200, web.O{"server_load", running(r.M, r.Now)}) }),
			web.On("GET", "/metrics", vllmMetrics),
			web.On("POST", "/tokenize", func(r *web.Req) {
				text := web.Str(r.In(), "prompt")
				for _, t := range messages(r.In()) {
					text += t.text
				}
				ids := web.A{}
				for _, t := range split(text[:min(len(text), 64<<10)]) {
					ids = append(ids, tokenID(t))
				}
				r.JSON(200, web.O{"count", len(ids), "max_model_len", 131072, "tokens", ids, "token_strs", nil})
			}),
			web.On("GET", "/openapi.json", func(r *web.Req) { r.Raw(200, openAPI("FastAPI", "0.1.0", api.paths())) }),
			web.On("GET", "/docs", func(r *web.Req) { r.HTML(200, swagger("FastAPI", "/openapi.json")) }),
		)}
}

func (o openai) paths() []string {
	return []string{"/health", "/load", "/ping", "/tokenize", "/v1/models", "/version", "/v1/chat/completions", "/v1/completions", "/v1/embeddings", "/v1/messages"}
}

func vllmModels(r *web.Req) {
	r.JSON(200, web.O{"object", "list", "data", web.A{web.O{"id", world.Served(r.M), "object", "model", "created", r.Now.Unix(), "owned_by", "vllm",
		"root", telemetry.JobOf(r.M).Model, "parent", nil, "max_model_len", 131072,
		"permission", web.A{web.O{"id", "modelperm-" + web.RandomHex(16), "object", "model_permission", "created", r.Now.Unix(), "allow_create_engine", false, "allow_sampling", true,
			"allow_logprobs", true, "allow_search_indices", false, "allow_view", true, "allow_fine_tuning", false, "organization", "*", "group", nil, "is_blocking", false}}}}})
}

// running is how many requests the pretend server has in hand. The GPUs are busy, so it is never none.
func running(m *identity.Machine, now time.Time) int {
	return 9 + (int(now.Unix()/3)*7+m.Seed.Int("vllm/running", 17))%17
}

func vllmMetrics(r *web.Req) {
	var b web.Metrics
	m, now := r.M, r.Now
	l := []string{"engine", "0", "model_name", world.Served(m)}
	n := func(label string, rate float64) float64 { return float64(telemetry.Counter(m, label, rate, now)) }
	b.One("process_start_time_seconds", "gauge", "Start time of the process since unix epoch in seconds.", float64(telemetry.JobOf(m).Start.Unix()))
	b.One("vllm:num_requests_running", "gauge", "Number of requests in model execution batches.", float64(running(m, now)), l...)
	b.One("vllm:num_requests_waiting", "gauge", "Number of requests waiting to be processed.", 0, l...)
	b.One("vllm:kv_cache_usage_perc", "gauge", "KV-cache usage. 1 means 100 percent usage.", float64(running(m, now))/61, l...)
	b.One("vllm:prompt_tokens_total", "counter", "Number of prefill tokens processed.", n("vllm/prompt", 41000), l...)
	b.One("vllm:generation_tokens_total", "counter", "Number of generation tokens processed.", n("vllm/gen", 2900), l...)
	b.Head("vllm:request_success_total", "counter", "Count of successfully processed requests.")
	for _, x := range []struct {
		why  string
		rate float64
	}{{"stop", 5.1}, {"length", 0.7}, {"abort", 0.05}} {
		b.Add("vllm:request_success_total", n("vllm/"+x.why, x.rate), append(l, "finished_reason", x.why)...)
	}
	b.Head("vllm:time_to_first_token_seconds", "histogram", "Histogram of time to first token in seconds.")
	total := n("vllm/stop", 5.85)
	for _, x := range [][2]float64{{0.05, 0.02}, {0.1, 0.21}, {0.25, 0.71}, {0.5, 0.9}, {1, 0.97}, {2.5, 0.995}} {
		b.Add("vllm:time_to_first_token_seconds_bucket", float64(int(total*x[1])), append(l, "le", web.Number(x[0]))...)
	}
	b.Add("vllm:time_to_first_token_seconds_bucket", total, append(l, "le", "+Inf")...)
	b.Add("vllm:time_to_first_token_seconds_count", total, l...)
	b.Add("vllm:time_to_first_token_seconds_sum", float64(int(total*0.217)), l...)
	r.W.Send(200, "text/plain; version=1.0.0; charset=utf-8", b.String())
}

// openAPI is a small description of a FastAPI application.
func openAPI(title, version string, paths []string) string {
	p := web.O{}
	for _, x := range paths {
		p = append(p, x, web.O{"get", web.O{"summary", x, "operationId", "op_" + sha40(x)[:8], "responses", web.O{"200", web.O{"description", "Successful Response", "content", web.O{"application/json", web.O{"schema", web.O{}}}}}}})
	}
	return web.Compact.JSON(web.O{"openapi", "3.1.0", "info", web.O{"title", title, "version", version}, "paths", p})
}

// swagger is the page FastAPI serves at /docs.
func swagger(title, spec string) string {
	return "\n    <!DOCTYPE html>\n    <html>\n    <head>\n    <link type=\"text/css\" rel=\"stylesheet\" href=\"https://cdn.jsdelivr.net/npm/swagger-ui-dist@5/swagger-ui.css\">\n    <link rel=\"shortcut icon\" href=\"https://fastapi.tiangolo.com/img/favicon.png\">\n    <title>" + title + " - Swagger UI</title>\n    </head>\n    <body>\n    <div id=\"swagger-ui\">\n    </div>\n    <script src=\"https://cdn.jsdelivr.net/npm/swagger-ui-dist@5/swagger-ui-bundle.js\"></script>\n    <!-- `SwaggerUIBundle` is now available on the page -->\n    <script>\n    const ui = SwaggerUIBundle({\n        url: '" + spec + "',\n    \"dom_id\": \"#swagger-ui\",\n\"layout\": \"BaseLayout\",\n\"deepLinking\": true,\n\"showExtensions\": true,\n\"showCommonExtensions\": true,\noauth2RedirectUrl: window.location.origin + '/docs/oauth2-redirect',\n    presets: [\n        SwaggerUIBundle.presets.apis,\n        SwaggerUIBundle.SwaggerUIStandalonePreset\n        ],\n    })\n    </script>\n    </body>\n    </html>\n    "
}

func sha40(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:20]) }
