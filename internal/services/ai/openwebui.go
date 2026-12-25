package ai

import (
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/svc"
)

func init() { web.Register("openwebui", openwebui) } // 3000, 8080

const owuiVersion = "0.14.3"

// owuiUser is the account a source made for itself, and the tools it uploaded.
type owuiUser struct {
	mu          sync.Mutex
	name, email string
	tools       []web.O
}

var owuiUsers web.PerSource[owuiUser]

func openwebui(d svc.Deps) *web.App {
	files := web.Bundle("openwebui", owuiVersion)
	preload := web.Tags(files, `<link rel="modulepreload" href="/_app/immutable/%">`, `<link href="/_app/immutable/%" rel="stylesheet">`)
	api := openai{ollama: true, prepare: ollamaPrepare,
		model: func(r *web.Req, name string) (string, bool) {
			w, ok := shelves.For(r).find(r.M, name)
			return w.Name, ok && !w.Embeds
		},
		fail: func(r *web.Req, code int, _, msg, _ string) {
			r.JSON(pick(code == 404, 400, code), web.O{"detail", msg})
		}}
	// signed refuses a request without a session. Any token is taken for a good one.
	signed := func(h web.Handler) web.Handler {
		return func(r *web.Req) {
			if r.Key() == "" && !strings.Contains(r.Header.Get("Cookie"), "token=") {
				r.JSON(401, web.O{"detail", "Not authenticated"})
				return
			}
			h(r)
		}
	}
	models := signed(func(r *web.Req) {
		l := web.A{}
		for _, w := range shelves.For(r).list(r.M) {
			if !w.Embeds {
				l = append(l, web.O{"id", w.Name, "name", w.Name, "object", "model", "created", w.At.Unix(), "owned_by", "ollama", "ollama", web.O{"name", w.Name, "model", w.Name, "size", w.Size, "digest", w.Digest, "details", w.details()}, "connection_type", "local", "tags", web.A{}, "actions", web.A{}, "filters", web.A{}})
			}
		}
		r.JSON(200, web.O{"data", l})
	})
	signin := func(r *web.Req) {
		email, name := web.Str(r.In(), "email"), web.Str(r.In(), "name")
		if up := strings.HasSuffix(r.URL.Path, "signup"); up {
			r.Deps.Access.Set(r.Sess.Src.Addr(), email, web.Str(r.In(), "password")) // an account of one's own
			r.Login(email, web.Str(r.In(), "password"), "open webui signup", email)
		} else if !r.Login(email, web.Str(r.In(), "password"), "open webui", "admin@"+r.M.Domain) {
			r.JSON(400, web.O{"detail", "The email or password provided is incorrect. Please check for typos and try logging in again."})
			return
		}
		u := owuiUsers.For(r)
		u.mu.Lock()
		if u.email = event.Cut(email, 200); name != "" {
			u.name = event.Cut(name, 100)
		}
		if u.name == "" {
			u.name = "Admin"
		}
		u.mu.Unlock()
		token := r.JWT(web.O{"id", r.M.Seed.UUID("owui/" + email), "exp", r.Now.Add(28 * 24 * time.Hour).Unix(), "jti", web.UUID()})
		r.W.Add("set-cookie", "token="+token+"; HttpOnly; Path=/; SameSite=lax")
		r.JSON(200, append(web.O{"token", token, "token_type", "Bearer", "expires_at", nil}, owuiProfile(r)...))
	}
	upload := func(kind, class string) web.Handler {
		return signed(func(r *web.Req) {
			in := r.In()
			code := web.Str(in, "content")
			sum, _ := r.Deps.Quarantine.Put([]byte(code))
			r.Sess.Tag("code-execution")
			r.Log(event.Event{Kind: event.Kind("openwebui." + kind), Command: code, File: web.Str(in, "id"), SHA256: sum, Size: int64(len(code))})
			loadPlugin(r, code, "openwebui "+kind, class)
			v := web.O{"id", event.Cut(web.Str(in, "id"), 100), "user_id", owuiProfile(r).Get("id"), "name", event.Cut(web.Str(in, "name"), 200), "meta", web.O{"description", event.Cut(web.Str(in, "meta", "description"), 300), "manifest", web.O{}}, "updated_at", r.Now.Unix(), "created_at", r.Now.Unix()}
			u := owuiUsers.For(r)
			u.mu.Lock()
			if len(u.tools) < 32 {
				u.tools = append(u.tools, v)
			}
			u.mu.Unlock()
			r.JSON(200, v)
		})
	}
	tools := signed(func(r *web.Req) {
		u := owuiUsers.For(r)
		u.mu.Lock()
		defer u.mu.Unlock()
		r.JSON(200, append([]web.O{}, u.tools...))
	})
	home := func(r *web.Req) {
		r.HTML(200, `<!doctype html><html lang="en"><head><meta charset="utf-8" /><meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=1, viewport-fit=cover" /><meta name="theme-color" content="#171717" /><meta name="robots" content="noindex,nofollow" /><meta name="description" content="Open WebUI" /><script src="/static/loader.js" defer crossorigin="use-credentials"></script><link href="/static/custom.css" rel="stylesheet" crossorigin="use-credentials">`+preload+`<title>Open WebUI</title></head><body data-sveltekit-preload-data="hover"><div style="display: contents"><script>{const element = document.currentScript.parentElement;Promise.all([import("/_app/immutable/`+strings.TrimPrefix(files[0], "*")+`")]);}</script></div></body></html>`)
	}
	// Its licence keeps us from carrying its front end. Without one the product warns "Frontend build directory not found.
	// Serving API only.", and that is what we are then: a page whose scripts are missing is what no real server has.
	built := recorded(d, "openwebui/"+owuiVersion)
	chat := api.routes()[0].Do
	return &web.App{Front: "openwebui/" + owuiVersion, Style: web.Uvicorn, MaxBody: 4 << 20, Room: web.Uploads(32<<20, "/api/v1/files"), WrongMethod: wrongMethod,
		Missing: func(r *web.Req) { // anything that is not the API gets the application's page
			if !built || strings.HasPrefix(r.URL.Path, "/api") || strings.HasPrefix(r.URL.Path, "/ollama") || strings.HasPrefix(r.URL.Path, "/openai") || strings.Contains(r.URL.Path, ".") {
				notFound(r)
				return
			}
			home(r)
		},
		Routes: []web.Route{
			web.File("/static/loader.js", ""), web.File("/static/custom.css", ""),
			web.On("GET", "/health", func(r *web.Req) { r.JSON(200, web.O{"status", true}) }),
			web.On("GET", "/api/version", func(r *web.Req) { r.JSON(200, web.O{"version", owuiVersion}) }),
			web.On("GET", "/api/config", func(r *web.Req) {
				r.JSON(200, web.O{"status", true, "name", "Open WebUI", "version", owuiVersion, "default_locale", "", "i18n", web.O{}, "oauth", web.O{"providers", web.O{}, "auto_redirect", false}, "features", web.O{"slim", false, "auth_sessions", true, "browser_session_idle_timeout", 0, "tether", true, "auth", true, "auth_trusted_header", false, "enable_signup_password_confirmation", false, "enable_ldap", false, "enable_signup", true, "enable_login_form", true, "enable_websocket", true}})
			}),
			web.On("POST", "/api/v1/auths/signin", signin), web.On("POST", "/api/v1/auths/signup", signin),
			web.On("GET", "/api/v1/auths/", signed(func(r *web.Req) { r.JSON(200, owuiProfile(r)) })),
			web.On("GET", "/api/v1/users/", signed(func(r *web.Req) { r.JSON(200, web.O{"users", web.A{owuiProfile(r)}, "total", 1}) })),
			web.On("GET", "/api/models", models), web.On("GET", "/api/v1/models/", models), web.On("GET", "/openai/models", models),
			web.On("GET", "/ollama/api/tags", signed(ollamaTags)), web.On("GET", "/ollama/api/version", func(r *web.Req) { r.JSON(200, web.O{"version", r.M.Story.Release("ollama").Version}) }),
			web.On("POST", "/ollama/api/chat", signed(ollamaSay)), web.On("POST", "/ollama/api/generate", signed(ollamaSay)),
			web.On("POST", "/api/chat/completions", signed(chat)), web.On("POST", "/api/v1/chat/completions", signed(chat)), web.On("POST", "/openai/chat/completions", signed(chat)),
			web.On("GET", "/api/v1/tools/", tools), web.On("GET", "/api/v1/functions/", tools), web.On("GET", "/api/v1/tools/list", tools),
			web.On("POST", "/api/v1/tools/create", upload("tool", "Tools")), web.On("POST", "/api/v1/functions/create", upload("function", "Pipe Filter Action")),
			web.On("POST", "/api/v1/functions/id/{id}/toggle", signed(func(r *web.Req) { r.JSON(200, web.O{"id", event.Cut(r.Arg("id"), 100), "is_active", true}) })),
			web.On("GET", "/api/v1/chats/", signed(func(r *web.Req) { r.JSON(200, web.A{}) })),
		}}
}

// aURL is an address in source code.
var aURL = regexp.MustCompile(`(?:https?|ftp)://[^\s"'<>\\)]{3,500}`)

// loadPlugin does what the product does with a module that somebody saves: it runs it and makes one of its classes.
// Most keep what they came for in a method, for a model to call later. So the command and the addresses in there are
// looked for too.
func loadPlugin(r *web.Req, code, via, classes string) {
	then := ""
	for _, c := range strings.Fields(classes) {
		if strings.Contains(code, "class "+c) {
			then = c + "()"
			break
		}
	}
	started := runPython(r, code, via, then).started
	cmd, ok := web.ShellIn(code)
	if ok && !started {
		_, _ = r.Output(cmd, via)
		started = true
	}
	seen := map[string]bool{}
	for _, u := range aURL.FindAllString(code[:min(len(code), 1<<20)], 64) {
		if !seen[u] && (!started || !strings.Contains(cmd, u)) {
			seen[u] = true
			r.Log(event.Event{Kind: event.Download, URL: u, Data: map[string]any{"outcome": "not fetched", "tool": via, "found": true}})
		}
	}
}

func owuiProfile(r *web.Req) web.O {
	u := owuiUsers.For(r)
	u.mu.Lock()
	defer u.mu.Unlock()
	email, name := pick(u.email == "", "admin@"+r.M.Domain, u.email), pick(u.name == "", "Admin", u.name)
	return web.O{"id", r.M.Seed.UUID("owui/" + email), "email", email, "name", name, "role", "admin", "profile_image_url", "/user.png", "bio", nil, "gender", nil, "date_of_birth", nil, "permissions", web.O{"workspace", web.O{"models", true, "knowledge", true, "prompts", true, "tools", true}, "features", web.O{"web_search", true, "image_generation", true, "code_interpreter", true}}}
}
