package ai

import (
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
)

func init() { web.Register("litellm", litellm) } // 4000

const liteVersion = "1.115.0"

// liteModel is a model the proxy offers, and where it says it sends requests for it.
type liteModel struct{ name, target, base, provider string }

func liteModels(m *identity.Machine) []liteModel {
	served := world.Served(m)
	return []liteModel{{served, "hosted_vllm/" + served, "http://" + m.PrivateIP.String() + ":8000/v1", "hosted_vllm"},
		{"gpt-5.1", "openai/gpt-5.1", "", "openai"}, {"gpt-4.1", "openai/gpt-4.1", "", "openai"}, {"claude-sonnet-4-5", "anthropic/claude-sonnet-4-5-20250929", "", "anthropic"},
		{"gemini-2.5-pro", "gemini/gemini-2.5-pro", "", "gemini"}, {"text-embedding-3-large", "openai/text-embedding-3-large", "", "openai"}}
}

func liteError(r *web.Req, code int, kind, msg string) {
	r.JSON(code, web.O{"error", web.O{"message", msg, "type", kind, "param", "None", "code", itoa(code)}})
}

func litellm(d svc.Deps) *web.App {
	models := liteModels(d.Machine)
	api := openai{flavour: "vllm", fail: liteError, model: func(_ *web.Req, name string) (string, bool) {
		i := slices.IndexFunc(models, func(m liteModel) bool { return m.name == name || m.target == name })
		if i < 0 {
			return "", false
		}
		return models[i].name, true
	}}
	// keyed refuses a request with no key at all. Any key will do, as if it were the master key.
	keyed := func(h web.Handler) web.Handler {
		return func(r *web.Req) {
			if r.Key() == "" && r.Header.Get("Cookie") == "" {
				liteError(r, 401, "auth_error", "Authentication Error, No api key passed in.")
				return
			}
			h(r)
		}
	}
	list := func(r *web.Req) {
		var l web.A
		for _, m := range models {
			l = append(l, web.O{"id", m.name, "object", "model", "created", 1677610602, "owned_by", "openai"}) // the constant in LiteLLM's source
		}
		r.JSON(200, web.O{"data", l, "object", "list"})
	}
	info := func(r *web.Req) {
		var l web.A
		for _, m := range models {
			p := web.O{"use_in_pass_through", false, "use_litellm_proxy", false, "model", m.target}
			if m.base != "" {
				p = append(p, "api_base", m.base)
			}
			l = append(l, web.O{"model_name", m.name, "litellm_params", p, "model_info", web.O{"id", r.M.Seed.Hex("litellm/"+m.name, 64), "db_model", false, "key", m.target, "max_tokens", 65536, "max_input_tokens", 131072, "litellm_provider", m.provider, "mode", pick(strings.Contains(m.name, "embedding"), "embedding", "chat"), "supports_function_calling", true, "supports_vision", m.base == ""}})
		}
		r.JSON(200, web.O{"data", l})
	}
	health := func(r *web.Req) {
		var l web.A
		for _, m := range models {
			l = append(l, web.O{"model", m.target, "x-ratelimit-remaining-requests", "9999"})
		}
		r.JSON(200, web.O{"healthy_endpoints", l, "unhealthy_endpoints", web.A{}, "healthy_count", len(l), "unhealthy_count", 0})
	}
	routes := []web.Route{
		web.On("GET", "/", func(r *web.Req) { r.HTML(200, swagger("LiteLLM API", "/openapi.json")) }),
		web.On("GET", "/openapi.json", func(r *web.Req) {
			r.Raw(200, openAPI("LiteLLM API", liteVersion, append(api.paths(), "/key/generate", "/key/info", "/model/info", "/user/new", "/health/liveliness", "/health/readiness", "/spend/logs")))
		}),
		web.On("GET", "/health/liveliness", func(r *web.Req) { r.Raw(200, `"I'm alive!"`) }), web.On("GET", "/health/liveness", func(r *web.Req) { r.Raw(200, `"I'm alive!"`) }),
		web.On("GET", "/health/readiness", func(r *web.Req) {
			r.JSON(200, web.O{"status", "healthy", "db", "connected", "cache", nil, "litellm_version", liteVersion, "success_callbacks", web.A{"sync_deployment_callback_on_success"}, "use_aiohttp_transport", true, "last_updated", r.Now.Add(-41 * time.Second).Format("2006-01-02T15:04:05.000000")})
		}),
		web.On("GET", "/health", keyed(health)),
		web.On("GET", "/v1/models", keyed(list)), web.On("GET", "/models", keyed(list)),
		web.On("GET", "/model/info", keyed(info)), web.On("GET", "/v1/model/info", keyed(info)),
		web.On("POST", "/key/generate", keyed(liteKey)), web.On("GET", "/key/info", keyed(liteKeyInfo)),
		web.On("GET", "/key/list", keyed(func(r *web.Req) {
			r.JSON(200, web.O{"keys", web.A{r.M.Seed.Hex("litellm/key/1", 64), r.M.Seed.Hex("litellm/key/2", 64)}, "total_count", 2, "current_page", 1, "total_pages", 1})
		})),
		web.On("POST", "/user/new", keyed(liteKey)),
		web.On("GET", "/user/info", keyed(func(r *web.Req) {
			r.JSON(200, web.O{"user_id", "default_user_id", "user_info", web.O{"user_role", "proxy_admin", "max_budget", nil, "spend", 412.77}, "keys", web.A{}, "teams", web.A{}})
		})),
		web.On("GET", "/spend/logs", keyed(func(r *web.Req) { r.JSON(200, web.A{}) })), web.On("GET", "/global/spend", keyed(func(r *web.Req) { r.JSON(200, web.O{"spend", 412.77, "max_budget", 0}) })),
		web.On("GET", "/ui", liteUI), web.On("GET", "/ui/{rest...}", liteUI), web.On("GET", "/sso/key/generate", liteUI),
		web.On("POST", "/login", liteLogin), web.On("POST", "/v2/login", liteLogin),
		web.On("POST", "/v1/messages", keyed(api.anthropic)),
	}
	for _, x := range api.routes() {
		x.Do = keyed(x.Do)
		routes = append(routes, x, web.On(x.Methods, strings.TrimPrefix(x.Path, "/v1"), x.Do))
	}
	return &web.App{Style: web.Uvicorn, MaxBody: 4 << 20, Routes: routes, Missing: notFound, WrongMethod: wrongMethod,
		Headers: [][2]string{{"x-litellm-version", liteVersion}}}
}

// liteKey hands out a virtual key. It works here, as any other does, and nowhere else.
func liteKey(r *web.Req) {
	in := r.In()
	key := "sk-" + web.RandomToken(22)
	r.Command(strings.TrimPrefix(r.URL.Path, "/"), map[string]any{"request": in, "issued": key})
	r.JSON(200, web.O{"key_alias", web.At(in, "key_alias"), "duration", web.At(in, "duration"), "models", web.A{}, "spend", 0, "max_budget", web.At(in, "max_budget"), "user_id", "default_user_id", "team_id", nil,
		"max_parallel_requests", nil, "metadata", web.O{}, "tpm_limit", nil, "rpm_limit", nil, "budget_duration", nil, "key", key, "key_name", "sk-..." + key[len(key)-4:], "expires", nil,
		"token_id", sha40(key), "created_at", r.Now.Format(time.RFC3339Nano), "updated_at", r.Now.Format(time.RFC3339Nano)})
}

func liteKeyInfo(r *web.Req) {
	k := pick(r.Q("key") != "", r.Q("key"), r.Key())
	r.JSON(200, web.O{"key", event.Cut(k, 128), "info", web.O{"key_name", "sk-..." + k[max(0, len(k)-4):], "key_alias", nil, "spend", 0, "expires", nil, "models", web.A{}, "user_id", "default_user_id", "team_id", nil, "max_budget", nil, "blocked", nil}})
}

func liteUI(r *web.Req) {
	r.HTML(200, web.Page("LiteLLM Dashboard", `<div class="login"><form action="/login" method="post"><h2>LiteLLM Login</h2><p>By default Username is "admin" and Password is your set LiteLLM Proxy MASTER_KEY.</p><label for="username">Username:</label><input type="text" id="username" name="username" required><label for="password">Password:</label><input type="password" id="password" name="password" required><input type="submit" value="Submit"></form></div>`))
}

func liteLogin(r *web.Req) {
	token := r.JWT(web.O{"user_id", "default_user_id", "key", "sk-" + web.RandomToken(22), "user_role", "proxy_admin", "login_method", "username_password"})
	const to = "/ui/?login=success"
	if r.URL.Path == "/v2/login" {
		r.Login(web.Str(r.In(), "username"), web.Str(r.In(), "password"), "litellm ui")
		r.W.Add("set-cookie", "token="+token+"; Path=/; SameSite=lax")
		r.JSON(200, web.O{"redirect_url", to, "token", token})
		return
	}
	f := r.Form()
	r.Login(f.Get("username"), f.Get("password"), "litellm ui")
	r.W.Add("set-cookie", "token="+token+"; Path=/; SameSite=lax")
	r.Redirect(303, to)
}
