package ai

import (
	"strings"
	"sync/atomic"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/mind"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/world"
)

func init() { web.Register("lmdeploy", lmdeploy) } // 23333

// LMDeploy serves a model that sees. It fetches each picture that a question names, from wherever that is, or opens the
// file (CVE-2026-33626). Hours after that was told, somebody had such servers look about in their own networks.

// lmdeployDocs is the page of its web framework, which this server has at /.
const lmdeployDocs = "\n    <!DOCTYPE html>\n    <html>\n    <head>\n    <meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">\n    <link type=\"text/css\" rel=\"stylesheet\" href=\"https://cdn.jsdelivr.net/npm/swagger-ui-dist@5/swagger-ui.css\">\n    <link rel=\"shortcut icon\" href=\"https://fastapi.tiangolo.com/img/favicon.png\">\n    <title>FastAPI - Swagger UI</title>\n    </head>\n    <body>\n    <div id=\"swagger-ui\">\n    </div>\n    <script src=\"https://cdn.jsdelivr.net/npm/swagger-ui-dist@5/swagger-ui-bundle.js\"></script>\n    <!-- `SwaggerUIBundle` is now available on the page -->\n    <script>\n    const ui = SwaggerUIBundle({\n        url: '/openapi.json',\n    \"dom_id\": \"#swagger-ui\",\n\"layout\": \"BaseLayout\",\n\"deepLinking\": true,\n\"showExtensions\": true,\n\"showCommonExtensions\": true,\noauth2RedirectUrl: window.location.origin + '/docs/oauth2-redirect',\n    presets: [\n        SwaggerUIBundle.presets.apis,\n        SwaggerUIBundle.SwaggerUIStandalonePreset\n        ],\n    })\n    </script>\n    </body>\n    </html>\n    "

// lmdeployCalls are its routes, with their functions.
var lmdeployCalls = strings.Fields(`get /v1/models available_models get /health health get /terminate terminate post /v1/chat/completions chat_completions_v1 post /v1/completions completions_v1 post /generate generate post /v1/embeddings create_embeddings
	post /v1/encode encode post /pooling pooling post /update_weights update_params post /sleep sleep post /wakeup wakeup get /is_sleeping is_sleeping get /distserve/engine_info engine_info post /distserve/p2p_initialize p2p_initialize
	post /distserve/p2p_connect p2p_connect post /distserve/p2p_drop_connect p2p_drop_connect post /distserve/free_cache free_cache post /abort_request abort_request`)

func lmdeploy(svc.Deps) *web.App {
	fail := func(r *web.Req, code int, _, msg, _ string) {
		r.JSON(code, web.O{"message", msg, "type", "invalid_request_error", "code", code, "param", nil, "object", "error"})
	}
	var asked atomic.Int64
	api := openai{fail: fail,
		model: func(r *web.Req, name string) (string, bool) {
			m := world.VisionModel(r.M)
			return m, name == "" || name == m
		},
		prepare: func(a *ask) *fault {
			lmdeployLook(a)
			return vllmFault(a, sideRoom)
		},
		named: func(r *web.Req) string { // it counts them
			return itoa(int(telemetry.Counter(r.M, "lmdeploy/session", 0.03, r.Now) + asked.Add(1)))
		},
		dress: lmdeployShape,
	}
	say := func(v any) web.Handler { return func(r *web.Req) { r.JSON(200, v) } }
	return &web.App{Style: web.Uvicorn, MaxBody: 8 << 20, Before: fastCORS, Missing: notFound, WrongMethod: wrongMethod, Routes: []web.Route{
		web.On("GET,HEAD", "/", func(r *web.Req) { r.HTML(200, lmdeployDocs) }),
		web.On("GET", "/openapi.json", func(r *web.Req) {
			r.JSON(200, web.O{"openapi", "3.1.0", "info", web.O{"title", "FastAPI", "version", "0.1.0"}, "paths", fastPaths(lmdeployCalls)})
		}),
		web.On("GET", "/v1/models", func(r *web.Req) {
			m := world.VisionModel(r.M)
			r.JSON(200, web.O{"object", "list", "data", web.A{web.O{"id", m, "object", "model", "created", r.Now.Unix(), "owned_by", "lmdeploy", "root", m, "parent", nil,
				"permission", web.A{web.O{"id", "modelperm-" + web.RandomToken(22), "object", "model_permission", "created", r.Now.Unix(), "allow_create_engine", false, "allow_sampling", true, "allow_logprobs", true, "allow_search_indices", true, "allow_view", true, "allow_fine_tuning", false, "organization", "*", "group", nil, "is_blocking", false}}}}})
		}),
		web.On("GET", "/health", func(r *web.Req) { r.W.WriteHeader(200) }),
		web.On("POST", "/v1/chat/completions", api.chat), web.On("POST", "/v1/completions", api.complete),
		web.On("GET", "/terminate", func(r *web.Req) {
			r.Command("terminate", map[string]any{"via": "lmdeploy"})
			fail(r, 400, "", "The server can not be terminated. Please add --allow-terminate-by-client when start the server.", "")
		}),
		web.On("POST", "/generate", func(r *web.Req) {
			in := parsed(r)
			text := web.Str(in, "prompt")
			a := newAsk(r, world.VisionModel(r.M), []mind.Turn{{Role: "user", Text: text}}, in)
			if text == "" && len(web.List(in, "input_ids")) == 0 {
				a.refuse("refused: no prompt")
				fail(r, 400, "", "You must specify exactly one of prompt or input_ids", "")
				return
			}
			lmdeploySee(a, web.At(in, "image_data"))
			if text, ok := a.say(); ok {
				r.JSON(200, web.O{"text", text, "output_ids", nil, "meta_info", web.O{"finish_reason", web.O{"type", a.says[0].finish}, "output_token_logprobs", nil, "prompt_tokens", a.tokens, "completion_tokens", len(a.says[0].pieces)}, "routed_experts", nil})
			}
		}),
		web.On("POST", "/v1/embeddings", func(r *web.Req) {
			texts := web.Strs(r.In(), "input")
			noteEmbedding(r, "", texts, mind.Count(r.Context(), "", strings.Join(texts, " ")), "refused: it makes none")
			fail(r, 400, "", "Unsupported by turbomind.", "")
		}),
		web.On("GET", "/is_sleeping", say(web.O{"is_sleeping", false})),
		web.On("GET", "/distserve/engine_info", say(nil)),
		web.On("POST", "/abort_request", func(r *web.Req) { r.W.WriteHeader(200) }),
	}}
}

// fastPaths are routes in the words that FastAPI makes of the names of their functions.
func fastPaths(calls []string) web.O {
	paths, ok := web.O{}, web.O{"200", web.O{"description", "Successful Response", "content", web.O{"application/json", web.O{"schema", web.O{}}}}}
	for i := 0; i < len(calls); i += 3 {
		method, p, name := calls[i], calls[i+1], calls[i+2]
		words := strings.Split(name, "_")
		for k, w := range words {
			words[k] = strings.ToUpper(w[:1]) + w[1:]
		}
		paths = append(paths, p, web.O{method, web.O{"summary", strings.Join(words, " "), "operationId", name + notWord.ReplaceAllString(p, "_") + "_" + method, "responses", ok}})
	}
	return paths
}

// lmdeployLook has the pictures of a conversation looked at.
func lmdeployLook(a *ask) {
	l := web.List(a.in, "messages")
	for _, m := range l[max(0, len(l)-mind.MaxTurns):] {
		for _, p := range web.List(m, "content") {
			if web.Str(p, "type") == "image_url" {
				lmdeploySee(a, web.At(p, "image_url", "url"))
			}
		}
	}
}

// blank is what the model sees where a picture could not be loaded: a black square, which the server puts in its place.
var blank = []string{
	"The image is completely black. There are no visible objects, text or other details in it.",
	"This picture is just a black square, so there is nothing in it that I could describe.",
	"I see a solid black image with no discernible content.",
	"The image appears to be entirely black, without any shapes or text.",
}

// lmdeploySee loads a picture as the server does: over the network, from the disk, or out of the request. What a client
// has it ask for is asked for with the pretend machine's own curl, which goes no further than that does.
func lmdeploySee(a *ask, picture any) {
	at, ok := picture.(string)
	if !ok || at == "" {
		return
	}
	a.tokens += 258 // a tile of the picture, between two marks
	if !strings.HasPrefix(at, "data:") {
		at = event.Cut(at, 2000)
		pics, _ := a.outcome["pictures"].([]string)
		if len(pics) >= 4 {
			return
		}
		a.outcome["pictures"] = append(pics, at)
		a.r.Sess.Tag("ssrf")
		if strings.HasPrefix(at, "http") {
			a.r.Output("curl -s -m 10 -o /dev/null "+web.Quote(at), "lmdeploy picture")
		} else {
			a.r.Command("open picture "+at, map[string]any{"via": "lmdeploy picture"})
		}
	}
	a.says = []saying{a.cut(mind.Answer{Text: blank[a.Dice%uint64(len(blank))], Known: true}, "")}
}

// lmdeployShape says of an answer what LMDeploy does.
func lmdeployShape(_ *ask, v web.O) web.O {
	out := append(keep(v, "id object created model"), "choices", choices(v, func(c web.O) web.O {
		l := keep(c, "index")
		switch {
		case c.Get("message") != nil:
			l = append(l, "message", keep(c.Get("message"), "role content gen_tokens reasoning:reasoning_content tool_calls"))
		case c.Get("delta") != nil:
			d := keep(c.Get("delta"), "role content reasoning:reasoning_content gen_tokens tool_calls")
			if d.Get("tool_calls") == nil {
				d = d.Set("tool_calls", web.A{})
			}
			l = append(l, "delta", d.Set("role", "assistant"))
		default:
			l = append(l, "text", c.Get("text"))
		}
		return append(l, keep(c, "logprobs finish_reason")...)
	}))
	if u, ok := v.Get("usage").(web.O); ok {
		return append(out, "usage", keep(u, "prompt_tokens total_tokens completion_tokens"))
	}
	return append(out, "usage", nil)
}
