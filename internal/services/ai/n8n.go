package ai

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/story"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
)

func init() { web.Register("n8n", n8n) } // 5678

// The last release in which a form gives away any file to whoever says that it was uploaded (CVE-2026-21858), and in
// which an expression in a workflow reaches Node itself (CVE-2025-68613).
const n8nVersion = "1.120.0"

// flowThings are the workflows of a source and what became of them.
type flowThings struct {
	mu    sync.Mutex
	flows []*n8nFlow
	runs  []*n8nRun
	last  int
	email string
}

type n8nFlow struct {
	id, name   string
	active     bool
	body       web.O // nodes, connections, settings
	made, last time.Time
}

type n8nRun struct {
	id     int
	flow   *n8nFlow
	mode   string
	at     time.Time
	took   time.Duration
	failed bool
	data   web.O
	text   string // what the last node gave, for a hook that answers with it
}

const (
	maxFlow = 64 << 10 // bytes of a workflow that are kept
	maxRun  = 32 << 10 // bytes of a node's output that are kept
)

var flowStore = web.PerSource[flowThings]{Max: 128}

func n8nTime(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }

func n8n(svc.Deps) *web.App {
	files := web.Bundle("n8n", n8nVersion)
	index := func(r *web.Req) {
		sentry := base64.StdEncoding.EncodeToString([]byte(web.Compact.JSON(web.O{"dsn", "", "environment", "production", "serverName", r.M.Hostname, "release", "n8n@" + n8nVersion})))
		r.W.Set("ETag", `W/"3f6a-`+world.Token(r.M.Seed, "n8n/etag", web.Alnum, 27)+`"`)
		r.W.Set("Accept-Ranges", "bytes")
		r.W.Set("Cache-Control", "no-cache, no-store, must-revalidate")
		r.W.Set("Last-Modified", r.M.Boot.Add(4*time.Minute).UTC().Format(http.TimeFormat)) // it is written at each start
		r.HTML(200, "<!DOCTYPE html>\n<html lang=\"en\">\n\t<head>\n\t\t<meta charset=\"utf-8\" />\n\t\t<meta http-equiv=\"X-UA-Compatible\" content=\"IE=edge\" />\n\t\t<meta name=\"viewport\" content=\"width=device-width,initial-scale=1.0\" />\n\t\t<link rel=\"icon\" href=\"/favicon.ico\" />\n\t\t<meta name=\"n8n:config:rest-endpoint\" content=\"cmVzdA==\"><meta name=\"n8n:config:sentry\" content=\""+sentry+"\">\n\t\t<link rel=\"stylesheet\" href=\"/static/prefers-color-scheme.css\">\n\t\t<script src=\"/static/base-path.js\" type=\"text/javascript\"></script>\n\t\t<script src=\"/static/posthog.init.js\" type=\"text/javascript\"></script>\n\n\t\t<title>n8n.io - Workflow Automation</title>\n"+
			web.Tags(files[:1], "\t\t<script type=\"module\" crossorigin src=\"/assets/%\"></script>\n", "")+web.Tags(files[1:], "\t\t<link rel=\"modulepreload\" crossorigin href=\"/assets/%\">\n", "\t\t<link rel=\"stylesheet\" crossorigin href=\"/assets/%\">\n")+
			"\t</head>\n\t<body>\n\t\t<noscript>\n\t\t\t<strong\n\t\t\t\t>We're sorry but the n8n Editor-UI doesn't work properly without JavaScript enabled. Please\n\t\t\t\tenable it to continue.</strong\n\t\t\t>\n\t\t</noscript>\n\t\t<div id=\"app\"></div>\n\t</body>\n</html>\n")
	}
	missing := func(r *web.Req) {
		r.W.Set("Content-Security-Policy", "default-src 'none'")
		r.W.Set("X-Content-Type-Options", "nosniff")
		r.HTML(404, "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<title>Error</title>\n</head>\n<body>\n<pre>Cannot "+r.Method+" "+htmlText.Replace(event.Cut(r.URL.EscapedPath(), 500))+"</pre>\n</body>\n</html>\n")
	}
	data := func(r *web.Req, v any) { r.JSON(200, web.O{"data", v}) }
	say := func(v any) web.Handler { return func(r *web.Req) { data(r, v) } }
	fail := func(r *web.Req, code int, msg string) { r.JSON(code, web.O{"code", code, "message", msg}) }
	user := func(do web.Handler) web.Handler {
		return func(r *web.Req) {
			if !r.Token(r.Bearer("n8n-auth")) {
				r.JSON(401, web.O{"status", "error", "message", "Unauthorized"})
				return
			}
			do(r)
		}
	}
	owner := func(r *web.Req) web.O {
		s := flowStore.For(r)
		s.mu.Lock()
		mail := s.email
		s.mu.Unlock()
		if mail == "" {
			mail = "admin@" + r.M.Domain
		}
		name := r.M.Story.People[0].Name()
		first, last, _ := strings.Cut(name, " ")
		at := n8nTime(r.M.Installed.Add(33 * time.Hour))
		return web.O{"createdAt", at, "updatedAt", at, "id", r.M.Seed.UUID("n8n/user"), "email", mail, "firstName", first, "lastName", last, "personalizationAnswers", nil, "settings", web.O{"userActivated", true}, "disabled", false, "mfaEnabled", false, "lastActiveAt", r.Now.Format("2006-01-02"), "role", "global:owner", "isPending", false, "signInType", "email", "isOwner", true, "mfaAuthenticated", false,
			"globalScopes", web.A{"user:create", "user:read", "user:update", "user:delete", "user:list", "workflow:create", "workflow:read", "workflow:update", "workflow:delete", "workflow:list", "workflow:share", "workflow:execute", "workflow:move", "credential:create", "credential:read", "credential:update", "credential:delete", "credential:list", "project:create", "project:read", "project:list", "tag:create", "tag:read", "variable:create", "variable:read", "variable:list"}}
	}
	login := func(r *web.Req) {
		in := r.In()
		mail := event.Cut(web.Str(in, "emailOrLdapLoginId")+web.Str(in, "email"), 254)
		if !r.Login(mail, web.Str(in, "password"), "n8n", "admin@"+r.M.Domain) {
			fail(r, 401, "Wrong username or password. Do you have caps lock on?")
			return
		}
		s := flowStore.For(r)
		s.mu.Lock()
		s.email = mail
		s.mu.Unlock()
		r.W.Add("Set-Cookie", "n8n-auth="+r.JWT(web.O{"id", r.M.Seed.UUID("n8n/user"), "hash", web.RandomToken(10), "browserId", "", "usedMfa", false, "iat", r.Now.Unix(), "exp", r.Now.Add(7 * 24 * time.Hour).Unix()})+"; Max-Age=604800; Path=/; Expires="+r.Now.Add(7*24*time.Hour).Format(http.TimeFormat)+"; HttpOnly; SameSite=Lax")
		data(r, owner(r))
	}
	// one is a route to a workflow of the source's.
	one := func(do func(*web.Req, *flowThings, *n8nFlow)) web.Handler {
		return user(func(r *web.Req) {
			s := flowStore.For(r)
			s.mu.Lock()
			f := s.find(r, r.Arg("id"))
			s.mu.Unlock()
			if f == nil {
				fail(r, 404, "Could not find the workflow - you can only access workflows shared with you")
				return
			}
			do(r, s, f)
		})
	}
	save := func(r *web.Req, s *flowThings, f *n8nFlow) *n8nFlow {
		v, _ := web.Parse(r.Body)
		s.mu.Lock()
		defer s.mu.Unlock()
		if f == nil {
			if f = (&n8nFlow{id: web.RandomToken(16), made: r.Now, name: "My workflow"}); len(s.flows) >= 16 {
				s.flows = s.flows[1:]
			}
			s.flows = append(s.flows, f)
		}
		if n := web.Str(v, "name"); n != "" {
			f.name = event.Cut(n, 200)
		}
		for _, k := range []string{"nodes", "connections", "settings"} {
			if x := web.At(v, k); x != nil && len(r.Body) <= maxFlow {
				f.body = slices.Clone(f.body).Set(k, x)
			}
		}
		if on, ok := web.At(v, "active").(bool); ok {
			f.active = on
		}
		f.last = r.Now
		r.Command("save workflow "+f.name, map[string]any{"active": f.active, "workflow": event.Cut(string(r.Body), maxFlow)})
		return f
	}
	create := user(func(r *web.Req) {
		f := save(r, flowStore.For(r), nil)
		if strings.HasPrefix(r.URL.Path, "/api/") {
			r.JSON(200, f.json(true))
			return
		}
		data(r, f.json(true))
	})
	run := user(func(r *web.Req) {
		v, _ := web.Parse(r.Body)
		s := flowStore.For(r)
		s.mu.Lock()
		f := s.find(r, r.Arg("id"))
		s.mu.Unlock()
		if w, ok := web.At(v, "workflowData").(web.O); ok || f == nil {
			if !ok {
				w, _ = v.(web.O)
			}
			g := &n8nFlow{id: r.Arg("id"), name: event.Cut(web.Str(w, "name"), 200), body: w, made: r.Now, last: r.Now}
			if len(r.Body) > maxFlow {
				g.body = web.O{"nodes", web.List(w, "nodes")[:min(len(web.List(w, "nodes")), 16)], "connections", web.O{}}
			}
			f = g
		}
		data(r, web.O{"executionId", strconv.Itoa(s.run(r, f, "manual", nil).id)})
	})
	flows := func(r *web.Req) web.A {
		l, s := web.A{}, flowStore.For(r)
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, f := range append([]*n8nFlow{formFlow(r)}, s.flows...) {
			l = append(l, f.json(false))
		}
		return l
	}
	exec := func(r *web.Req, do func(*n8nRun)) {
		s := flowStore.For(r)
		s.mu.Lock()
		i := slices.IndexFunc(s.runs, func(x *n8nRun) bool { return strconv.Itoa(x.id) == r.Arg("id") })
		var x *n8nRun
		if i >= 0 {
			x = s.runs[i]
		}
		s.mu.Unlock()
		if x == nil {
			fail(r, 404, "The execution with the ID \""+event.Cut(r.Arg("id"), 40)+"\" does not exist.")
			return
		}
		do(x)
	}
	return &web.App{Style: web.Node, MaxBody: 4 << 20, Room: web.Uploads(16<<20, "/form/", "/form-test/", "/webhook/"), Missing: func(r *web.Req) {
		first, _, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
		plain := slices.Contains([]string{"rest", "api", "assets", "static", "types", "healthz", "metrics", "favicon.ico", "icons", "schemas", "push", "webhook-waiting", "form-waiting"}, first)
		if a := r.Header.Get("Accept"); plain || r.Method != http.MethodGet || a != "" && !strings.Contains(a, "text/html") && !strings.Contains(a, "*/*") {
			missing(r)
			return
		}
		index(r) // the front end answers for every other path
	}, Routes: append(web.Assets("/assets/", files, web.Front{Title: "n8n", Heading: "Sign in", Colour: "#ff6d5a", Login: "/rest/login", Body: web.O{"emailOrLdapLoginId", "{user}", "password", "{pass}"}, User: "Email", Pass: "Password", Button: "Sign in", Check: "/rest/login",
		Tabs: []web.Tab{{Name: "Workflows", Path: "/rest/workflows", At: "data", Cols: []string{"name", "active", "updatedAt"}}, {Name: "Credentials", Path: "/rest/credentials", At: "data", Cols: []string{"name", "type", "updatedAt"}}, {Name: "Executions", Path: "/rest/executions", At: "data.results", Cols: []string{"id", "workflowName", "status", "startedAt"}}, {Name: "Users", Path: "/rest/users", At: "data.items", Cols: []string{"email", "role"}}}}),
		web.BlankIcon("/favicon.ico", 0xea4b71), web.File("/static/prefers-color-scheme.css", ":root{color-scheme:light dark}\n"), web.File("/static/base-path.js", "window.BASE_PATH = '/';\n"), web.File("/static/posthog.init.js", "\"use strict\";\n"),
		web.On("GET", "/", index), web.On("GET", "/healthz", func(r *web.Req) { r.JSON(200, web.O{"status", "ok"}) }), web.On("GET", "/healthz/readiness", func(r *web.Req) { r.JSON(200, web.O{"status", "ok"}) }),
		web.On("GET", "/rest/settings", func(r *web.Req) { data(r, n8nSettings(r)) }),
		web.On("POST", "/rest/login", login), web.On("GET", "/rest/login", user(func(r *web.Req) { data(r, owner(r)) })), web.On("GET", "/rest/me", user(func(r *web.Req) { data(r, owner(r)) })),
		web.On("POST", "/rest/logout", func(r *web.Req) {
			r.W.Set("Set-Cookie", "n8n-auth=; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT")
			data(r, web.O{"loggedOut", true})
		}),
		web.On("POST", "/rest/owner/setup", func(r *web.Req) {
			r.Command("set up owner "+event.Cut(web.Str(r.In(), "email"), 254), map[string]any{"password": event.Cut(web.Str(r.In(), "password"), 200)})
			fail(r, 400, "Instance owner already setup")
		}),
		web.On("GET", "/rest/users", user(func(r *web.Req) { data(r, web.O{"count", 1, "items", web.A{owner(r)}}) })),
		web.On("GET", "/rest/push", user(func(r *web.Req) { // events for the editor, of which there are none
			if !r.Stream("text/event-stream; charset=UTF-8", ":ok\n\n") {
				return
			}
			web.Sleep(r.Watch(), 5*time.Minute)
		})),
		web.On("GET", "/rest/projects", user(func(r *web.Req) { data(r, web.A{n8nProject(r)}) })), web.On("GET", "/rest/projects/my-projects", user(func(r *web.Req) { data(r, web.A{n8nProject(r).With("role", "project:personalOwner")}) })), web.On("GET", "/rest/projects/personal", user(func(r *web.Req) { data(r, n8nProject(r)) })),
		web.On("GET", "/rest/tags", user(say(web.A{}))), web.On("GET", "/rest/variables", user(say(web.A{}))), web.On("GET", "/rest/api-keys", user(say(web.A{}))),
		web.On("GET", "/rest/active-workflows", user(func(r *web.Req) {
			l := web.A{}
			for _, f := range flows(r) {
				if o := f.(web.O); o.Get("active") == true {
					l = append(l, o.Get("id"))
				}
			}
			data(r, l)
		})),
		web.On("GET", "/rest/workflows", user(func(r *web.Req) { l := flows(r); r.JSON(200, web.O{"count", len(l), "data", l}) })),
		web.On("GET", "/api/v1/workflows", user(func(r *web.Req) { r.JSON(200, web.O{"data", flows(r), "nextCursor", nil}) })),
		web.On("POST", "/rest/workflows", create), web.On("POST", "/api/v1/workflows", create), web.On("GET", "/rest/workflows/new", user(say(web.O{"name", "My workflow", "defaultSettings", web.O{"executionOrder", "v1"}}))),
		web.On("POST", "/rest/workflows/run", run), web.On("POST", "/rest/workflows/{id}/run", run),
		web.On("GET", "/rest/workflows/{id}", one(func(r *web.Req, _ *flowThings, f *n8nFlow) { data(r, f.json(true)) })), web.On("GET", "/api/v1/workflows/{id}", one(func(r *web.Req, _ *flowThings, f *n8nFlow) { r.JSON(200, f.json(true)) })),
		web.On("PATCH,PUT", "/rest/workflows/{id}", one(func(r *web.Req, s *flowThings, f *n8nFlow) { data(r, save(r, s, f).json(true)) })), web.On("PUT", "/api/v1/workflows/{id}", one(func(r *web.Req, s *flowThings, f *n8nFlow) { r.JSON(200, save(r, s, f).json(true)) })),
		web.On("POST", "/rest/workflows/{id}/archive", one(func(r *web.Req, _ *flowThings, f *n8nFlow) { data(r, f.json(true).With("isArchived", true)) })),
		web.On("POST", "/rest/workflows/{id}/{verb}", one(n8nActivate)), web.On("POST", "/api/v1/workflows/{id}/{verb}", one(n8nActivate)),
		web.On("DELETE", "/rest/workflows/{id}", one(func(r *web.Req, s *flowThings, f *n8nFlow) {
			r.Command("delete workflow "+f.name, nil)
			s.mu.Lock()
			s.flows = slices.DeleteFunc(s.flows, func(x *n8nFlow) bool { return x == f })
			s.mu.Unlock()
			data(r, true)
		})),
		web.On("GET", "/rest/executions", user(func(r *web.Req) {
			l, s := web.A{}, flowStore.For(r)
			s.mu.Lock()
			for i := len(s.runs) - 1; i >= 0; i-- {
				l = append(l, s.runs[i].row())
			}
			s.mu.Unlock()
			data(r, web.O{"count", len(l), "estimated", false, "results", l})
		})),
		web.On("GET", "/rest/executions/{id}", user(func(r *web.Req) {
			exec(r, func(x *n8nRun) { data(r, x.row().With("data", flatted(x.data), "workflowData", x.flow.json(true))) })
		})),
		web.On("GET", "/api/v1/executions/{id}", user(func(r *web.Req) {
			exec(r, func(x *n8nRun) {
				o := x.row()
				if r.Q("includeData") == "true" {
					o = o.With("data", x.data)
				}
				r.JSON(200, o)
			})
		})),
		web.On("GET", "/rest/credentials", user(func(r *web.Req) {
			at := n8nTime(r.M.Installed.Add(50 * time.Hour))
			data(r, web.A{web.O{"createdAt", at, "updatedAt", at, "id", world.Token(r.M.Seed, "n8n/credential/1", web.Alnum, 16), "name", "OpenAi account", "type", "openAiApi", "isManaged", false, "homeProject", n8nProject(r), "sharedWithProjects", web.A{}},
				web.O{"createdAt", at, "updatedAt", at, "id", world.Token(r.M.Seed, "n8n/credential/2", web.Alnum, 16), "name", "Postgres account", "type", "postgres", "isManaged", false, "homeProject", n8nProject(r), "sharedWithProjects", web.A{}}})
		})),
		web.On("POST", "/rest/credentials", user(func(r *web.Req) {
			r.Command("create credential "+event.Cut(web.Str(r.In(), "name"), 200), map[string]any{"request": event.Cut(string(r.Body), 16<<10)})
			at := n8nTime(r.Now)
			data(r, web.O{"createdAt", at, "updatedAt", at, "id", web.RandomToken(16), "name", event.Cut(web.Str(r.In(), "name"), 200), "type", event.Cut(web.Str(r.In(), "type"), 200), "isManaged", false})
		})),
		web.On("", "/webhook/{path...}", n8nHook), web.On("", "/webhook-test/{path...}", n8nHook), web.On("", "/form/{path...}", n8nForm), web.On("", "/form-test/{path...}", n8nForm),
		web.On("GET", "/form-waiting/{id}", func(r *web.Req) {
			exec(r, func(x *n8nRun) {
				r.HTML(200, n8nFormPage("Form Submitted", "<p>"+htmlText.Replace(event.Cut(x.text, maxRun))+"</p>"))
			})
		}),
	)}
}

func n8nSettings(r *web.Req) web.O {
	base := "http://" + event.Cut(r.Host, 200) + "/"
	return web.O{"settingsMode", "authenticated", "inE2ETests", false, "isDocker", false, "databaseType", "sqlite", "previewMode", false, "endpointForm", "form", "endpointFormTest", "form-test", "endpointFormWaiting", "form-waiting", "endpointMcp", "mcp", "endpointMcpTest", "mcp-test", "endpointWebhook", "webhook", "endpointWebhookTest", "webhook-test", "endpointWebhookWaiting", "webhook-waiting", "saveDataErrorExecution", "all", "saveDataSuccessExecution", "all", "saveManualExecutions", true, "saveExecutionProgress", false,
		"executionTimeout", -1, "maxExecutionTimeout", 3600, "workflowCallerPolicyDefaultOption", "workflowsFromSameOwner", "timezone", "America/New_York", "urlBaseWebhook", base, "urlBaseEditor", strings.TrimSuffix(base, "/"), "binaryDataMode", "default", "nodeJsVersion", "22.21.0", "nodeEnv", "production", "versionCli", n8nVersion, "concurrency", -1, "isNativePythonRunnerEnabled", false, "authCookie", web.O{"secure", false}, "releaseChannel", "stable", "oauthCallbackUrls", web.O{"oauth1", base + "rest/oauth1-credential/callback", "oauth2", base + "rest/oauth2-credential/callback"},
		"versionNotifications", web.O{"enabled", false, "endpoint", "https://api.n8n.io/api/versions/", "infoUrl", "https://docs.n8n.io/hosting/installation/updating/"}, "instanceId", r.M.Seed.Hex("n8n/instance", 64), "telemetry", web.O{"enabled", false}, "posthog", web.O{"enabled", false}, "personalizationSurveyEnabled", false, "defaultLocale", "en",
		"userManagement", web.O{"quota", -1, "showSetupOnFirstLoad", false, "smtpSetup", false, "authenticationMethod", "email"}, "sso", web.O{"saml", web.O{"loginEnabled", false, "loginLabel", ""}, "oidc", web.O{"loginEnabled", false, "loginUrl", base + "rest/sso/oidc/login"}, "ldap", web.O{"loginEnabled", false, "loginLabel", ""}}, "publicApi", web.O{"enabled", true, "latestVersion", 1, "path", "api", "swaggerUi", web.O{"enabled", true}},
		"executionMode", "regular", "isMultiMain", false, "pushBackend", "websocket", "communityNodesEnabled", true, "deployment", web.O{"type", "default"}, "allowedModules", web.O{}, "enterprise", web.O{"sharing", false, "ldap", false, "saml", false, "oidc", false, "logStreaming", false, "variables", false, "sourceControl", false, "auditLogs", false, "externalSecrets", false, "projects", web.O{"team", web.O{"limit", 0}}}, "hideUsagePage", false, "license", web.O{"planName", "Community", "consumerId", "unknown", "environment", "production"}, "mfa", web.O{"enabled", true, "enforced", false}, "folders", web.O{"enabled", false}}
}

func n8nProject(r *web.Req) web.O {
	p := r.M.Story.People[0].Name()
	return web.O{"id", world.Token(r.M.Seed, "n8n/project", web.Alnum, 16), "name", p + " <admin@" + r.M.Domain + ">", "type", "personal", "icon", nil}
}

// find returns the workflow of that name, one of ours included. The caller holds the lock.
func (s *flowThings) find(r *web.Req, id string) *n8nFlow {
	for _, f := range s.flows {
		if f.id == id {
			return f
		}
	}
	if f := formFlow(r); f.id == id {
		return f
	}
	return nil
}

func (f *n8nFlow) json(whole bool) web.O {
	o := web.O{"updatedAt", n8nTime(f.last), "createdAt", n8nTime(f.made), "id", f.id, "name", f.name, "active", f.active, "isArchived", false}
	if !whole {
		return o.With("tags", web.A{}, "scopes", web.A{"workflow:read", "workflow:update", "workflow:execute", "workflow:delete"})
	}
	list := func(k string, or any) any {
		if v := f.body.Get(k); v != nil {
			return v
		}
		return or
	}
	return o.With("nodes", list("nodes", web.A{}), "connections", list("connections", web.O{}), "settings", list("settings", web.O{"executionOrder", "v1"}), "staticData", nil, "meta", web.O{"templateCredsSetupCompleted", true}, "pinData", web.O{}, "versionId", web.UUID(), "triggerCount", 0, "tags", web.A{})
}

func n8nActivate(r *web.Req, s *flowThings, f *n8nFlow) {
	on := r.Arg("verb") == "activate"
	if !on && r.Arg("verb") != "deactivate" {
		r.App.Missing(r)
		return
	}
	r.Command(r.Arg("verb")+" workflow "+f.name, nil)
	s.mu.Lock()
	f.active, f.last = on, r.Now
	s.mu.Unlock()
	r.JSON(200, web.O{"data", f.json(true)})
}

func (x *n8nRun) row() web.O {
	state := pick(x.failed, "error", "success")
	return web.O{"id", strconv.Itoa(x.id), "finished", !x.failed, "mode", x.mode, "retryOf", nil, "retrySuccessId", nil, "status", state, "createdAt", n8nTime(x.at), "startedAt", n8nTime(x.at), "stoppedAt", n8nTime(x.at.Add(x.took)), "deletedAt", nil, "workflowId", x.flow.id, "workflowName", x.flow.name, "waitTill", nil}
}

// run runs a workflow: its nodes one after the other, in the order in which they were drawn. first is what the node
// that started it gives.
func (s *flowThings) run(r *web.Req, f *n8nFlow, mode string, first web.O) *n8nRun {
	x := &n8nRun{flow: f, mode: mode, at: r.Now}
	runs, last := web.O{}, ""
	begun := time.Now()
	nodes := web.List(f.body, "nodes")
	item := pick(first != nil, first, web.O{})
	for i, n := range nodes[:min(len(nodes), 16)] {
		if web.Bool(n, "disabled") {
			continue
		}
		last = event.Cut(web.Str(n, "name"), 200)
		at := time.Now()
		var bad error
		if i > 0 || !strings.Contains(strings.ToLower(web.Str(n, "type")), "trigger") {
			item, bad = n8nNode(r, n, item)
		}
		o := web.O{"startTime", at.UnixMilli(), "executionIndex", i, "source", web.A{}, "hints", web.A{}, "executionTime", time.Since(at).Milliseconds()}
		if bad != nil {
			o = o.With("executionStatus", "error", "error", web.O{"message", bad.Error(), "name", "NodeOperationError", "node", n})
			runs, x.failed = append(runs, last, web.A{o}), true
			break
		}
		runs = append(runs, last, web.A{o.With("executionStatus", "success", "data", web.O{"main", web.A{web.A{web.O{"json", item, "pairedItem", web.O{"item", 0}}}}})})
	}
	x.took = time.Since(begun)
	x.text = web.Compact.JSON(item)
	x.data = web.O{"startData", web.O{}, "resultData", web.O{"runData", runs, "lastNodeExecuted", last}, "executionData", web.O{"contextData", web.O{}, "nodeExecutionStack", web.A{}, "metadata", web.O{}, "waitingExecution", web.O{}, "waitingExecutionSource", web.O{}}}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.last == 0 {
		s.last = 1200 + r.M.Seed.Int("n8n/executions", 9000)
	}
	s.last++
	x.id = s.last
	if s.runs = append(s.runs, x); len(s.runs) > 16 {
		s.runs = s.runs[1:]
	}
	return x
}

// n8nNode does what a node does: programs run in the pretend shell, code in the interpreters, and nothing is fetched.
func n8nNode(r *web.Req, n any, item web.O) (web.O, error) {
	kind := strings.ToLower(web.Str(n, "type"))
	kind = kind[strings.LastIndexByte(kind, '.')+1:]
	var bad error
	get := func(keys ...string) string {
		s, err := n8nExpand(r, web.Str(n, append([]string{"parameters"}, keys...)...), item)
		if err != nil && bad == nil {
			bad = err
		}
		return s
	}
	switch kind {
	case "executecommand":
		r.Sess.Tag("code-execution")
		out, errs := &web.Buffer{Max: maxRun}, &web.Buffer{Max: maxRun}
		code := web.Run(r.Context(), r.Deps, r.Sess, get("command"), web.Cmd{Via: "n8n node", Out: out, Err: errs})
		if code != 0 {
			return nil, fmt.Errorf("Command failed: %s\n%s", get("command"), errs) //nolint:staticcheck // Node's own words
		}
		return web.O{"exitCode", code, "stderr", strings.TrimSuffix(errs.String(), "\n"), "stdout", strings.TrimSuffix(out.String(), "\n")}, nil
	case "ssh":
		get("command")
		return nil, fmt.Errorf("connect ETIMEDOUT") //nolint:staticcheck // Node's own words
	case "code", "function", "functionitem":
		if src := web.Str(n, "parameters", "pythonCode"); src != "" {
			v := runPython(r, "def _node(_items):\n    "+strings.ReplaceAll(src, "\n", "\n    "), "n8n code node", "_node([])")
			if v.bad != nil {
				return nil, fmt.Errorf("%s: %s", v.bad.Name, v.bad.Text)
			}
			return n8nItem(v.val+v.out, item), nil
		}
		v := runJavaScript(r, web.Str(n, "parameters", "jsCode")+web.Str(n, "parameters", "functionCode"), "n8n code node")
		if v.bad != nil {
			return nil, fmt.Errorf("%s", v.bad.Text)
		}
		return n8nItem(v.val, item), nil
	case "httprequest", "webhook", "git":
		link := get("url") + get("repositoryPath") + get("sourceRepository")
		if kind == "webhook" {
			return item, bad
		}
		r.Log(event.Event{Kind: event.Download, URL: event.Cut(link, 2000), Data: map[string]any{"outcome": "refused", "tool": "n8n " + kind}})
		return nil, fmt.Errorf("connect ETIMEDOUT") //nolint:staticcheck // Node's own words
	case "readwritefile", "readbinaryfile", "readbinaryfiles":
		p := get("fileSelector") + get("filePath")
		r.Command("read file "+p, map[string]any{"via": "n8n node"})
		b, err := r.FS().ReadFile(path.Clean("/" + p))
		if err != nil {
			return nil, fmt.Errorf("ENOENT: no such file or directory, open '%s'", event.Cut(p, 300))
		}
		return web.O{"fileName", path.Base(p), "data", base64.StdEncoding.EncodeToString(b[:min(len(b), maxRun)])}, nil
	}
	// Whatever else it is, its parameters may be expressions, and the names of a Set node are its result.
	out := web.O{}
	n8nWalk(web.At(n, "parameters"), 0, func(name, s string) {
		v, err := n8nExpand(r, s, item)
		if err != nil && bad == nil {
			bad = err
		}
		if name != "" && len(out) < 64 {
			out = append(out, name, v)
		}
	})
	if bad != nil {
		return nil, bad
	}
	return pick(len(out) > 0, out, item), nil
}

// n8nWalk finds the strings in a node's parameters, with the name beside each if it is a value to set.
func n8nWalk(v any, depth int, f func(name, s string)) {
	switch v := v.(type) {
	case []any:
		for _, x := range v[:min(len(v), 32)] {
			if depth < 8 {
				n8nWalk(x, depth+1, f)
			}
		}
	case web.O:
		if s, ok := v.Get("value").(string); ok {
			f(web.Str(v, "name"), s)
			return
		}
		for i := 1; i < len(v) && i < 128; i += 2 {
			if s, ok := v[i].(string); ok && strings.HasPrefix(s, "=") {
				f("", s)
			} else if depth < 8 {
				n8nWalk(v[i], depth+1, f)
			}
		}
	}
}

// n8nItem is the item that a Code node gives.
func n8nItem(val string, item web.O) web.O {
	v, err := web.Parse([]byte(val))
	if l, ok := v.([]any); ok && len(l) > 0 {
		v = l[0]
	}
	if o, ok := v.(web.O); ok && err == nil {
		if j, ok := o.Get("json").(web.O); ok {
			return j
		}
		return o
	}
	if val == "" || val == "undefined" {
		return item
	}
	return web.O{"result", event.Cut(val, maxRun)}
}

// n8nExpand works out a parameter: one that begins with "=" has JavaScript between double braces.
func n8nExpand(r *web.Req, s string, item web.O) (string, error) {
	t, ok := strings.CutPrefix(s, "=")
	if !ok {
		return s, nil
	}
	return n8nTemplate(r, t, item)
}

func n8nTemplate(r *web.Req, t string, item web.O) (string, error) {
	var b strings.Builder
	for range 16 {
		i := strings.Index(t, "{{")
		if i < 0 {
			break
		}
		j := strings.Index(t[i:], "}}")
		for j >= 0 && i+j+2 < len(t) && t[i+j+2] == '}' { // the braces of the code itself
			j++
		}
		if j < 0 {
			break
		}
		b.WriteString(t[:i])
		v := runJavaScript(r, "var $json = "+web.Compact.JSON(item)+"; return ("+strings.TrimSpace(t[i+2:i+j])+")", "n8n expression")
		if v.bad != nil {
			return "", fmt.Errorf("%s", v.bad.Text)
		}
		b.WriteString(v.val)
		t = t[i+j+2:]
	}
	return b.String() + t, nil
}

// flatted writes data as the flatted package does, which is how n8n keeps an execution: a list of values in which
// strings and objects are named by their place.
func flatted(root any) string {
	var out []string
	known := map[string]int{}
	var add func(v any) string
	add = func(v any) string {
		if s, ok := v.(string); ok {
			if i, ok := known[s]; ok {
				return strconv.Quote(strconv.Itoa(i))
			}
			known[s] = len(out)
		}
		i := len(out)
		out = append(out, "")
		out[i] = flatValue(v, add)
		return strconv.Quote(strconv.Itoa(i))
	}
	add(root)
	return "[" + strings.Join(out, ",") + "]"
}

func flatValue(v any, add func(any) string) string {
	ref := func(v any) string {
		switch v.(type) {
		case string, []any, web.O, map[string]any:
			return add(v)
		}
		return web.Compact.JSON(v)
	}
	var l []string
	switch v := v.(type) {
	case web.O:
		for i := 0; i+1 < len(v); i += 2 {
			l = append(l, web.Compact.JSON(v[i])+":"+ref(v[i+1]))
		}
		return "{" + strings.Join(l, ",") + "}"
	case []any:
		for _, x := range v {
			l = append(l, ref(x))
		}
		return "[" + strings.Join(l, ",") + "]"
	case map[string]any:
		b, _ := json.Marshal(v)
		o, _ := web.Parse(b)
		return flatValue(o, add)
	}
	return web.Compact.JSON(v)
}

// n8nHook runs the source's own active workflow that waits at a path.
func n8nHook(r *web.Req) {
	p := strings.Trim(r.Arg("path"), "/")
	if f, n := flowStore.For(r).waits(r, p, "webhook"); f != nil {
		h := web.O{}
		for k := range r.Header {
			h = append(h, strings.ToLower(k), event.Cut(r.Header.Get(k), 2000))
		}
		q := web.O{}
		for k := range r.URL.Query() {
			q = append(q, k, event.Cut(r.Q(k), 4000))
		}
		body, _ := web.Parse(r.Body)
		if body == nil {
			body = event.Cut(string(r.Body), maxRun)
		}
		x := flowStore.For(r).run(r, f, "webhook", web.O{"headers", h, "params", web.O{}, "query", q, "body", body})
		if m := web.Str(n, "parameters", "responseMode"); m == "" || m == "onReceived" {
			r.JSON(200, web.O{"message", "Workflow was started"})
		} else if x.failed {
			r.JSON(500, web.O{"message", "Error in workflow"})
		} else {
			r.JSON(200, web.Raw(x.text))
		}
		return
	}
	r.JSON(404, web.O{"code", 404, "message", "The requested webhook \"" + r.Method + " " + event.Cut(p, 200) + "\" is not registered.", "hint", "The workflow must be active for a production URL to run successfully. You can activate the workflow using the toggle in the top-right of the editor. Note that unlike test URL calls, production URL calls aren't shown on the canvas (only in the executions list)"})
}

// waits finds the active workflow that has a node of a kind at a path.
func (s *flowThings) waits(r *web.Req, p, kind string) (*n8nFlow, any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, f := range append([]*n8nFlow{formFlow(r)}, s.flows...) {
		for _, n := range web.List(f.body, "nodes") {
			if at := web.Str(n, "parameters", "path"); f.active && strings.HasSuffix(strings.ToLower(web.Str(n, "type")), "."+kind) && (at == p || at == "" && web.Str(n, "webhookId") == p) {
				return f, n
			}
		}
	}
	return nil, nil
}

// formFlow is the workflow that every installation has: a form that takes a file and gives it back.
func formFlow(r *web.Req) *n8nFlow {
	s, m := r.M.Seed, r.M.Story
	at := r.M.Installed.Add(51 * time.Hour)
	node := func(id, name, typ string, x int, params web.O) web.O {
		return web.O{"parameters", params, "type", typ, "typeVersion", 2.2, "position", web.A{x, 0}, "id", s.UUID("n8n/node/" + id), "name", name}
	}
	return &n8nFlow{id: world.Token(s, "n8n/form", web.Alnum, 16), name: strings.ReplaceAll(m.Name(story.Job, "documents"), "_", " "), active: true, made: at, last: at.Add(3 * time.Hour), body: web.O{
		"nodes", web.A{
			node("a", "On form submission", "n8n-nodes-base.formTrigger", 0, web.O{"path", s.Pick("n8n/path", "upload", "documents", "contact", "intake", "files"), "formTitle", s.Pick("n8n/title", "Upload a document", "Send us a file", "Document intake"), "formFields", web.O{"values", web.A{web.O{"fieldLabel", "file", "fieldType", "file"}}}, "responseMode", "lastNode"}),
			node("b", "Convert to File", "n8n-nodes-base.convertToFile", 220, web.O{"operation", "toText"}),
		}, "connections", web.O{"On form submission", web.O{"main", web.A{web.A{web.O{"node", "Convert to File", "type", "main", "index", 0}}}}}, "settings", web.O{"executionOrder", "v1"}}}
}

func n8nFormPage(title, body string) string {
	return "<!DOCTYPE html>\n<html lang=\"en\">\n\t<head>\n\t\t<meta charset=\"UTF-8\" />\n\t\t<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\" />\n\t\t<link rel=\"icon\" type=\"image/png\" href=\"https://n8n.io/favicon.ico\" />\n\t\t<title>" + htmlText.Replace(title) + "</title>\n\t</head>\n\t<body>\n\t\t<div class=\"container\">\n\t\t\t<section>\n\t\t\t\t<div class=\"card\">\n\t\t\t\t\t<div class=\"form-header\"><h1>" + htmlText.Replace(title) + "</h1></div>\n\t\t\t\t\t" + body + "\n\t\t\t\t</div>\n\t\t\t</section>\n\t\t</div>\n\t</body>\n</html>\n"
}

// n8nForm shows a form and takes what is sent. A request that says it is JSON is believed when it names the file that
// was uploaded, whatever that is, and gets it back.
func n8nForm(r *web.Req) {
	f, n := flowStore.For(r).waits(r, strings.Trim(r.Arg("path"), "/"), "formtrigger")
	if f == nil {
		r.HTML(404, n8nFormPage("Problem loading form", "<p>This form doesn't seem to be active, or the address is wrong.</p>"))
		return
	}
	title := web.Str(n, "parameters", "formTitle")
	if r.Method == http.MethodGet {
		r.HTML(200, n8nFormPage(title, "<form class=\"inputs-wrapper\" method=\"POST\" enctype=\"multipart/form-data\"><div class=\"form-group\"><label class=\"form-label\" for=\"field-0\">file</label><input class=\"form-input file-input\" type=\"file\" id=\"field-0\" name=\"field-0\" /></div><button id=\"submit-btn\" type=\"submit\">Submit</button></form>"))
		return
	}
	v, _ := web.Parse(r.Body)
	if in, ok := web.At(v, "files").(web.O); ok {
		for i := 1; i < len(in); i += 2 {
			p := web.Str(in[i], "filepath")
			if l := web.List(in[i]); p == "" && len(l) > 0 {
				p = web.Str(l[0], "filepath")
			}
			if p == "" {
				continue
			}
			r.Sess.Tag("exploit")
			b, err := r.FS().ReadFile(path.Clean("/" + p))
			r.Command("read file "+event.Cut(p, 1000), map[string]any{"via": "n8n form", "found": err == nil})
			if err != nil {
				r.JSON(500, web.O{"message", "Error in workflow"})
				return
			}
			r.W.Set("Content-Disposition", "attachment; filename=\"file.txt\"")
			r.W.Send(200, "text/plain; charset=utf-8", string(b))
			return
		}
	}
	fields, files := web.Multipart(r)
	for _, x := range files {
		sum, _ := r.Deps.Quarantine.Put(x.Data)
		r.Log(event.Event{Kind: event.FileUpload, File: event.Cut(x.Name, 1000), SHA256: sum, Size: int64(len(x.Data))})
	}
	var said []string
	item := web.O{}
	for k, s := range fields {
		t, err := n8nTemplate(r, event.Cut(s, maxRun), nil) // the page that thanks for it works it out once more (CVE-2026-27493)
		if err != nil {
			t = "undefined"
		}
		said = append(said, t)
		item = append(item, k, t)
	}
	slices.Sort(said)
	x := flowStore.For(r).run(r, f, "webhook", item)
	x.text = strings.Join(said, " ")
	r.JSON(200, web.O{"formWaitingUrl", "http://" + event.Cut(r.Host, 200) + "/form-waiting/" + strconv.Itoa(x.id)})
}

// htmlText escapes text for a page.
var htmlText = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#39;")
