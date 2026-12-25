package ai

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/url"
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

func init() { web.Register("litellm", litellm) } // 4000

// liteVersion is one that the chains of 2026 work on: the SQL in a key, the tool server that is a command, the way out of
// the guardrails' Python and the templates.
const liteVersion = "1.82.3"

func liteError(r *web.Req, code int, kind, msg string) {
	r.JSON(code, web.O{"error", web.O{"message", msg, "type", kind, "param", "None", "code", itoa(code)}})
}

func litellm(d svc.Deps) *web.App {
	models := world.ProxiedModels(d.Machine)
	l := lite{models}
	api := l.api()
	// keyed refuses a request with no key, or with one that is not of the right form. Any other will do, as if it were the
	// master key.
	keyed := func(h web.Handler) web.Handler {
		return func(r *web.Req) {
			k, why := r.Key(), ""
			switch {
			case liteAstray(r):
				r.Sess.Tag("auth-bypass")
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
				if in := parsed(r); in != nil {
					turns := anthropicTurns(in)
					if turns = append(turns, responseTurns(in)...); len(turns) == 0 && web.Str(in, "prompt") != "" {
						turns = []mind.Turn{{Role: "user", Text: web.Str(in, "prompt")}}
					}
					if len(turns) > 0 {
						newAsk(r, "", turns, in).refuse("refused")
					}
				}
				liteError(r, 401, "auth_error", why)
				return
			}
			h(r)
		}
	}
	list := func(r *web.Req) {
		var l web.A
		for _, m := range models {
			l = append(l, web.O{"id", m.Name, "object", "model", "created", 1677610602, "owned_by", "openai"}) // the constant in LiteLLM's source
		}
		r.JSON(200, web.O{"data", l, "object", "list"})
	}
	info := func(r *web.Req) {
		var l web.A
		for _, m := range models {
			p := web.O{"use_in_pass_through", false, "use_litellm_proxy", false, "model", m.Target}
			if m.Base != "" {
				p = append(p, "api_base", m.Base)
			}
			l = append(l, web.O{"model_name", m.Name, "litellm_params", p, "model_info", web.O{"id", liteModelID(r, m.Name), "db_model", false, "key", m.Target, "max_tokens", 65536, "max_input_tokens", 131072, "litellm_provider", m.Provider, "mode", pick(strings.Contains(m.Name, "embedding"), "embedding", "chat"), "supports_function_calling", true, "supports_vision", m.Base == ""}})
		}
		r.JSON(200, web.O{"data", l})
	}
	health := func(r *web.Req) {
		var l web.A
		for _, m := range models {
			l = append(l, web.O{"model", m.Target, "x-ratelimit-remaining-requests", "9999"})
		}
		r.JSON(200, web.O{"healthy_endpoints", l, "unhealthy_endpoints", web.A{}, "healthy_count", len(l), "unhealthy_count", 0})
	}
	spec := sync.OnceValue(func() string { return liteSpec(d.Machine) })
	routes := []web.Route{
		web.On("GET,HEAD", "/", func(r *web.Req) { r.HTML(200, liteDocs) }),
		web.On("GET,HEAD", "/openapi.json", func(r *web.Req) { r.Raw(200, spec()) }),
		web.On("GET", "/health/liveliness", func(r *web.Req) { r.Raw(200, `"I'm alive!"`) }), web.On("GET", "/health/liveness", func(r *web.Req) { r.Raw(200, `"I'm alive!"`) }),
		web.On("GET", "/health/readiness", func(r *web.Req) {
			r.JSON(200, web.O{"status", "healthy", "db", "connected", "cache", nil, "litellm_version", liteVersion, "success_callbacks", web.A{"sync_deployment_callback_on_success"}, "use_aiohttp_transport", true, "log_level", "WARNING", "is_detailed_debug", false})
		}),
		web.On("GET", "/health", keyed(health)),
		web.On("GET", "/v1/models", keyed(list)), web.On("GET", "/models", keyed(list)),
		web.On("GET", "/model/info", keyed(info)), web.On("GET", "/v1/model/info", keyed(info)),
		web.On("POST", "/key/generate", keyed(liteKey)), web.On("GET", "/key/info", keyed(liteKeyInfo)),
		web.On("GET", "/key/list", keyed(func(r *web.Req) {
			r.JSON(200, web.O{"keys", web.A{world.ProxyKey(r.M, 1), world.ProxyKey(r.M, 2)}, "total_count", 2, "current_page", 1, "total_pages", 1})
		})),
		web.On("POST", "/user/new", keyed(liteKey)),
		web.On("GET", "/user/info", keyed(func(r *web.Req) {
			r.JSON(200, web.O{"user_id", "default_user_id", "user_info", web.O{"user_role", "proxy_admin", "max_budget", nil, "spend", world.ProxySpent(r.M)}, "keys", web.A{}, "teams", web.A{}})
		})),
		web.On("GET", "/spend/logs", keyed(func(r *web.Req) { r.JSON(200, web.A{}) })), web.On("GET", "/global/spend", keyed(func(r *web.Req) { r.JSON(200, web.O{"spend", world.ProxySpent(r.M), "max_budget", 0}) })),
		web.On("POST", "/login", liteLogin), web.On("POST", "/v2/login", liteLogin),
		web.On("POST", "/mcp-rest/test/connection", keyed(liteMCP)), web.On("POST", "/mcp-rest/test/tools/list", keyed(liteMCP)),
		web.On("POST", "/guardrails/test_custom_code", keyed(liteGuard)), web.On("POST", "/prompts/test", keyed(func(r *web.Req) { liteTemplate(r, l.chat) })),
		web.On("POST", "/config/update", keyed(liteConfig)), web.On("GET", "/get_image", liteLogo),
		web.On("GET", "/public/model_hub/info", func(r *web.Req) {
			r.JSON(200, web.O{"docs_title", "LiteLLM API", "custom_docs_description", nil, "litellm_version", liteVersion, "useful_links", web.O{}})
		}),
		web.On("GET", "/public/mcp_hub", liteHub),
		web.On("POST", "/mcp", liteTools), web.On("POST", "/mcp/", liteTools), web.On("GET", "/mcp", liteTools), web.On("GET", "/mcp/", liteTools),
		web.On("GET", "/config/yaml", keyed(func(r *web.Req) {
			l := web.A{}
			for _, m := range models {
				l = append(l, web.O{"model_name", m.Name, "litellm_params", web.O{"model", m.Target, "api_key", pick(m.Base == "", "os.environ/"+strings.ToUpper(m.Provider)+"_API_KEY", "none")}})
			}
			r.JSON(200, web.O{"model_list", l, "general_settings", web.O{"master_key", "os.environ/LITELLM_MASTER_KEY", "database_url", "os.environ/DATABASE_URL"}, "litellm_settings", web.O{"drop_params", true}})
		})),
	}
	routes = append(routes, litePages()...)
	for _, x := range []struct {
		path string
		do   web.Handler
	}{{"/chat/completions", l.chat}, {"/completions", l.complete}, {"/responses", api.responses}, {"/embeddings", l.embed}, {"/images/generations", l.draw}, {"/messages", api.anthropic}, {"/messages/count_tokens", l.count}, {"/utils/token_counter", l.count}} {
		do := keyed(func(r *web.Req) {
			r.W.Set("x-litellm-call-id", web.UUID())
			r.W.Set("x-litellm-version", liteVersion)
			x.do(r)
		})
		if !strings.HasPrefix(x.path, "/utils") {
			routes = append(routes, web.On("POST", "/v1"+x.path, do))
		}
		if !strings.HasPrefix(x.path, "/messages") {
			routes = append(routes, web.On("POST", x.path, do))
		}
	}
	style := web.UvicornH11
	style.FileHead = func(r *web.Req, name string, size int64) {
		at := r.M.Installed.Add(r.M.Story.Offset("litellm/image", -240*time.Hour, -24*time.Hour)) // when its image was built
		r.W.Set("accept-ranges", "bytes")
		r.W.Set("last-modified", at.UTC().Format(http.TimeFormat))
		r.W.Set("etag", `"`+sha40(fmt.Sprint(name, at.Unix(), size))[:32]+`"`)
	}
	return &web.App{Front: "litellm/" + liteVersion, Style: style, MaxBody: 4 << 20, Routes: append(routes, liteOthers(keyed)...), Missing: litePass, WrongMethod: wrongMethod,
		Headers: [][2]string{{"vary", "Origin"}}}
}

// liteDocs is the page of the release at /, which draws the description of its API.
const liteDocs = `
    <!DOCTYPE html>
    <html>
    <head>
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <link type="text/css" rel="stylesheet" href="/swagger/swagger-ui.css">
    <link rel="shortcut icon" href="/swagger/favicon.png">
    <title>LiteLLM API - Swagger UI</title>
    </head>
    <body>
    <div id="swagger-ui">
    </div>
    <script src="/swagger/swagger-ui-bundle.js"></script>
    <!-- ` + "`SwaggerUIBundle`" + ` is now available on the page -->
    <script>
    const ui = SwaggerUIBundle({
        url: '/openapi.json',
    "dom_id": "#swagger-ui",
"layout": "BaseLayout",
"deepLinking": true,
"showExtensions": true,
"showCommonExtensions": true,
oauth2RedirectUrl: window.location.origin + '/docs/oauth2-redirect',
    presets: [
        SwaggerUIBundle.presets.apis,
        SwaggerUIBundle.SwaggerUIStandalonePreset
        ],
    })
    </script>
    </body>
    </html>
    `

var liteAny = regexp.MustCompile(`\{"\*":(.+?),"\*end":\d\}`)

// liteSpec is what the release says of its API. Its routes that take any method keep them in a set, whose order differs
// between two starts of the real server, so here it does between two machines.
func liteSpec(m *identity.Machine) string {
	spec := web.Recorded("litellm-" + liteVersion + ".json")
	methods := func(l ...string) []string {
		r := m.Seed.Rand("litellm/methods/" + itoa(len(l)))
		r.Shuffle(len(l), func(i, j int) { l[i], l[j] = l[j], l[i] })
		return l
	}
	five := methods("get", "post", "put", "patch", "delete")
	seven := append(methods("get", "post", "put", "patch", "delete", "options"), "head")
	return liteAny.ReplaceAllStringFunc(spec, func(s string) string {
		l := five
		if strings.HasSuffix(s, ":7}") {
			l = seven
		}
		op := strings.Replace(liteAny.FindStringSubmatch(s)[1], `_*"`, "_"+l[0]+`"`, 1)
		var b strings.Builder
		for i, x := range l {
			b.WriteString(pick(i == 0, "{", ",") + `"` + x + `":` + op)
		}
		return b.String() + "}"
	})
}

// liteOthers are the routes that the release has and we do not answer: they ask for a key like the rest, and to who has
// one they fail as they do where the tables of the database are of another release.
func liteOthers(keyed func(web.Handler) web.Handler) []web.Route {
	var spec struct {
		Paths map[string]map[string]json.RawMessage
	}
	if err := json.Unmarshal([]byte(web.Recorded("litellm-"+liteVersion+".json")), &spec); err != nil {
		panic(err) // a file of our own
	}
	var l []web.Route
	for _, p := range slices.Sorted(maps.Keys(spec.Paths)) {
		ms := slices.Sorted(maps.Keys(spec.Paths[p]))
		if ms[0] == "*" {
			ms = []string{"get", "post", "put", "patch", "delete"}
		}
		l = append(l, web.On(strings.ToUpper(strings.Join(ms, ",")), p, keyed(func(r *web.Req) {
			if len(r.Body) > 0 {
				r.Command(r.Method+" "+event.Cut(r.URL.Path, 300), map[string]any{"request": event.Cut(string(r.Body), 16<<10)})
			}
			r.Text(500, "Internal Server Error")
		})))
	}
	// Those with a name in them would hide the plain ones after them.
	slices.SortStableFunc(l, func(a, b web.Route) int { return strings.Count(a.Path, "{") - strings.Count(b.Path, "{") })
	return l
}

// liteAstray reports whether the way to the proxy's own idea of the path is through a Host header with a path in it
// (CVE-2026-49468, of the web framework): it looks whether "/" needs a key, and the router goes by the real one.
func liteAstray(r *web.Req) bool {
	i := strings.IndexAny(r.Host, "/?#")
	if i < 0 {
		return false
	}
	u, err := url.Parse("http://" + r.Host + r.URL.Path)
	return err == nil && slices.Contains(litePublic, pick(u.Path == "", "/", u.Path))
}

// litePublic are the pages that need no key.
var litePublic = strings.Fields("/ /routes /health/liveliness /health/liveness /health/readiness /test /config/yaml /metrics /litellm/.well-known/litellm-ui-config /.well-known/litellm-ui-config /public/model_hub /public/agent_hub /public/mcp_hub /public/litellm_model_cost_map")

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
	if k == "" { // of somebody who came past the lock
		r.JSON(404, web.O{"error", web.O{"message", "Key not found in database", "type", "not_found_error", "param", "key", "code", "404"}})
		return
	}
	r.JSON(200, web.O{"key", event.Cut(k, 128), "info", web.O{"key_name", "sk-..." + k[max(0, len(k)-4):], "key_alias", nil, "spend", 0, "expires", nil, "models", web.A{}, "user_id", "default_user_id", "team_id", nil, "max_budget", nil, "blocked", nil}})
}
