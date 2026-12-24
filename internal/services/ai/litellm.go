package ai

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

func init() { web.Register("litellm", litellm) } // 4000

// liteVersion is one that the chains of 2026 work on: the SQL in a key, the tool server that is a command, the way out of
// the guardrails' Python and the templates.
const liteVersion = "1.82.3"

// liteModel is a model the proxy offers, and where it says it sends requests for it.
type liteModel struct{ name, target, base, provider string }

func liteModels(m *identity.Machine) []liteModel {
	served := world.Served(m)
	return []liteModel{{served, "hosted_vllm/" + served, "http://" + m.PrivateIP.String() + ":8000/v1", "hosted_vllm"},
		{"gpt-5.1", "openai/gpt-5.1", "", "openai"}, {"gpt-5-mini", "openai/gpt-5-mini", "", "openai"}, {"gpt-4.1", "openai/gpt-4.1", "", "openai"}, {"gpt-4o", "openai/gpt-4o", "", "openai"}, {"gpt-4o-mini", "openai/gpt-4o-mini", "", "openai"}, {"o3", "openai/o3", "", "openai"},
		{"claude-opus-4-5", "anthropic/claude-opus-4-5-20251101", "", "anthropic"}, {"claude-sonnet-4-5", "anthropic/claude-sonnet-4-5-20250929", "", "anthropic"}, {"claude-haiku-4-5", "anthropic/claude-haiku-4-5-20251001", "", "anthropic"},
		{"gemini-2.5-pro", "gemini/gemini-2.5-pro", "", "gemini"}, {"gemini-2.5-flash", "gemini/gemini-2.5-flash", "", "gemini"}, {"grok-4", "xai/grok-4", "", "xai"}, {"deepseek-chat", "deepseek/deepseek-chat", "", "deepseek"}, {"text-embedding-3-large", "openai/text-embedding-3-large", "", "openai"}}
}

// overRate is what a provider says when it has had enough, as the proxy passes it on: the end of every question that a
// model of somebody else's has no answer to here.
func overRate(r *web.Req, a ask) string {
	const limit = 30000
	used := limit - 200 - int(hash(a.text)%900)
	want := max(a.tokens+pick(a.limit > 0, a.limit, 1024), limit-used+40)
	return fmt.Sprintf("litellm.RateLimitError: RateLimitError: OpenAIException - Rate limit reached for %s in organization org-%s on tokens per min (TPM): Limit %d, Used %d, Requested %d. Please try again in %.3fs. Visit https://platform.openai.com/account/rate-limits to learn more.. Received Model Group=%[1]s\nAvailable Model Group Fallbacks=None",
		a.model, world.Token(r.M.Seed, "openai/org", alnum, 24), limit, used, want, float64(used+want-limit)/limit*60)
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
	}, thinks: func(_ *web.Req, name string) bool { return name == models[0].name }}
	// keyed refuses a request with no key, or with one that is not of the right form. Any other will do, as if it were the
	// master key.
	keyed := func(h web.Handler) web.Handler {
		return func(r *web.Req) {
			k, why := r.Key(), ""
			switch {
			case k == "" && r.Token(r.Bearer("token")): // somebody who signed in with a browser
			case k == "":
				why = "Authentication Error, No api key passed in."
			case k != "" && !strings.HasPrefix(k, "sk-"):
				if m := asleep.FindStringSubmatch(k); m != nil { // CVE-2026-42208: the key goes into a query as it is
					r.Sess.Tag("sql-injection")
					n, _ := strconv.ParseFloat(m[1], 64)
					r.Sleep(time.Duration(min(n, 10) * float64(time.Second)))
				}
				why = "Authentication Error, LiteLLM Virtual Key expected. Received=" + masked(k) + ", expected to start with 'sk-'."
			}
			if why != "" {
				if turns := messages(r.In()); len(turns) > 0 {
					miss(r, turns, r.In(), "refused")
				}
				liteError(r, 401, "auth_error", why)
				return
			}
			h(r)
		}
	}
	// served is for requests that end at our own model server, which may be down.
	served := func(h web.Handler) web.Handler {
		return func(r *web.Req) {
			if n, ok := api.model(r, web.Str(r.In(), "model")); ok && n == models[0].name && !box.Answers(r.Deps, r.Sess.Src.Addr(), 8000, r.Now) {
				miss(r, messages(r.In()), r.In(), "the model server is down")
				liteError(r, 500, "None", "litellm.InternalServerError: InternalServerError: Hosted_vllmException - Connection error.. Received Model Group="+n+"\nAvailable Model Group Fallbacks=None")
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
			r.JSON(200, web.O{"status", "healthy", "db", "connected", "cache", nil, "litellm_version", liteVersion, "success_callbacks", web.A{"sync_deployment_callback_on_success"}, "use_aiohttp_transport", true, "log_level", "WARNING", "is_detailed_debug", false})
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
		web.On("POST", "/login", liteLogin), web.On("POST", "/v2/login", liteLogin),
		web.On("POST", "/v1/messages", keyed(served(api.anthropic))),
		web.On("POST", "/mcp-rest/test/connection", keyed(liteMCP)), web.On("POST", "/mcp-rest/test/tools/list", keyed(liteMCP)),
		web.On("POST", "/guardrails/test_custom_code", keyed(liteGuard)), web.On("POST", "/prompts/test", keyed(func(r *web.Req) { liteTemplate(r, served(api.chat)) })),
		web.On("POST", "/config/update", keyed(liteConfig)),
		web.On("GET", "/config/yaml", keyed(func(r *web.Req) {
			l := web.A{}
			for _, m := range models {
				l = append(l, web.O{"model_name", m.name, "litellm_params", web.O{"model", m.target, "api_key", pick(m.base == "", "os.environ/"+strings.ToUpper(m.provider)+"_API_KEY", "none")}})
			}
			r.JSON(200, web.O{"model_list", l, "general_settings", web.O{"master_key", "os.environ/LITELLM_MASTER_KEY", "database_url", "os.environ/DATABASE_URL"}, "litellm_settings", web.O{"drop_params", true}})
		})),
	}
	routes = append(routes, litePages()...)
	for _, x := range api.routes() {
		x.Do = keyed(served(x.Do))
		routes = append(routes, x, web.On(x.Methods, strings.TrimPrefix(x.Path, "/v1"), x.Do))
	}
	return &web.App{Style: web.Uvicorn, MaxBody: 4 << 20, Routes: routes, Missing: notFound, WrongMethod: wrongMethod,
		Headers: [][2]string{{"x-litellm-version", liteVersion}}}
}

var asleep = regexp.MustCompile(`(?i)pg_sleep\(\s*(\d+(?:\.\d+)?)\s*\)`)

// masked is how the proxy shows a key that it refuses.
func masked(k string) string {
	k = event.Cut(k, 200)
	if len(k) <= 8 {
		return "****"
	}
	return k[:4] + "****" + k[len(k)-4:]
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
