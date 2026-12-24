package ai

import (
	"encoding/base64"
	"net/http"
	"path"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
)

func init() {
	web.Register("langflow", langflow) // 7860
	web.Register("mlflow", mlflow)     // 5000
	web.Register("n8n", n8n)           // 5678
}

// Before 1.3 /api/v1/validate/code runs what it is given (CVE-2025-3248), which is what the scanners look for.
const langflowVersion = "1.2.0"

func langflow(svc.Deps) *web.App {
	version := func(r *web.Req) {
		r.JSON(200, web.O{"version", langflowVersion, "main_version", langflowVersion, "package", "Langflow"})
	}
	return &web.App{Style: web.Uvicorn, MaxBody: 4 << 20, WrongMethod: wrongMethod, Missing: func(r *web.Req) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			notFound(r)
			return
		}
		r.HTML(200, strings.Replace(langflowPage, "{js}", world.Token(r.M.Seed, "langflow/js", alnum, 8), 1)) // the front end answers for every other path
	}, Routes: []web.Route{
		web.On("GET", "/health", func(r *web.Req) { r.JSON(200, web.O{"status", "ok"}) }),
		web.On("GET", "/health_check", func(r *web.Req) { r.JSON(200, web.O{"status", "ok", "chat", "ok", "db", "ok"}) }),
		web.On("GET", "/api/v1/version", version), web.On("GET", "/api/v1/config", func(r *web.Req) {
			r.JSON(200, web.O{"feature_flags", web.O{"mvp_components", false}, "frontend_timeout", 0, "auto_saving", true, "auto_saving_interval", 1000, "health_check_max_retries", 5, "max_file_size_upload", 100, "event_delivery", "polling"})
		}),
		web.On("GET", "/docs", func(r *web.Req) { r.HTML(200, swagger("Langflow", "/openapi.json")) }),
		web.On("GET", "/openapi.json", func(r *web.Req) {
			r.Raw(200, openAPI("Langflow", langflowVersion, []string{"/api/v1/validate/code", "/api/v1/version", "/api/v1/auto_login", "/api/v1/flows/", "/api/v1/build_public_tmp/{flow_id}/flow", "/health"}))
		}),
		web.On("GET", "/api/v1/auto_login", func(r *web.Req) { langflowToken(r, "langflow") }),
		web.On("POST", "/api/v1/login", func(r *web.Req) {
			f := r.Form()
			r.Login(f.Get("username"), f.Get("password"), "langflow")
			langflowToken(r, f.Get("username"))
		}),
		web.On("POST", "/api/v1/validate/code", langflowValidate),
		web.On("GET", "/api/v1/flows/", func(r *web.Req) {
			r.JSON(200, web.A{web.O{"name", "Document QA", "description", "Answers questions about the runbooks.", "id", r.M.Seed.UUID("langflow/flow"), "is_component", false, "updated_at", r.M.Boot.Add(9 * 24 * time.Hour).Format("2006-01-02T15:04:05+00:00"), "folder_id", r.M.Seed.UUID("langflow/folder"), "endpoint_name", nil, "access_type", "PUBLIC", "data", web.O{"nodes", web.A{}, "edges", web.A{}}}})
		}),
		web.On("POST", "/api/v1/build_public_tmp/{flow}/flow", langflowBuild), web.On("POST", "/api/v1/build/{flow}/flow", langflowBuild),
		web.On("GET", "/api/v1/build_public_tmp/{job}/events", langflowEvents), web.On("GET", "/api/v1/build/{job}/events", langflowEvents),
		web.On("POST", "/api/v1/run/{flow}", func(r *web.Req) {
			s, ok := speak(r, prompt(r, "llama3.3:70b", []turn{{"user", web.Str(r.In(), "input_value")}}, nil), nil)
			if !ok {
				r.JSON(500, web.O{"detail", "Error running graph"})
				return
			}
			r.JSON(200, web.O{"session_id", r.Arg("flow"), "outputs", web.A{web.O{"inputs", web.O{"input_value", ""}, "outputs", web.A{web.O{"results", web.O{"message", web.O{"text", s.text(), "sender", "Machine"}}}}}}})
		}),
		web.On("GET", "/api/v1/users/whoami", func(r *web.Req) {
			r.JSON(200, web.O{"id", r.M.Seed.UUID("langflow/user"), "username", "langflow", "profile_image", nil, "is_active", true, "is_superuser", true, "create_at", r.M.Boot.Format("2006-01-02T15:04:05"), "updated_at", r.Now.Format("2006-01-02T15:04:05"), "last_login_at", nil})
		}),
	}}
}

const langflowPage = `<!doctype html><html lang="en"><head><meta charset="UTF-8" /><meta http-equiv="Content-Security-Policy" content="connect-src * 'self' data:;" /><link rel="icon" href="./favicon.ico" /><meta name="viewport" content="width=device-width, initial-scale=1" /><title>Langflow</title><script type="module" crossorigin src="./assets/index-{js}.js"></script></head><body id="body" class="dark" style="width: 100%; height: 100%"><noscript>You need to enable JavaScript to run this app.</noscript><div style="width: 100vw; height: 100vh" id="root"></div></body></html>`

func langflowToken(r *web.Req, user string) {
	t := r.JWT(web.O{"sub", r.M.Seed.UUID("langflow/user"), "type", "access", "exp", r.Now.Add(365 * 24 * time.Hour).Unix()})
	r.W.Add("set-cookie", "access_token_lf="+t+"; Path=/; SameSite=lax")
	r.W.Add("set-cookie", "apikey_tkn_lflw=sk-"+world.Token(r.M.Seed, "langflow/"+user, alnum, 43)+"; Path=/; SameSite=lax")
	r.JSON(200, web.O{"access_token", t, "refresh_token", nil, "token_type", "bearer"})
}

// runPython notes a piece of Python an attacker wants run and, if it plainly starts a program, gives what the pretend
// shell makes of that.
func runPython(r *web.Req, code, via string) (out string, ok bool) {
	r.Sess.Tag("code-execution")
	r.Log(event.Event{Kind: "python.code", Command: code, Size: int64(len(code)), Data: map[string]any{"via": via}})
	cmd, ok := web.ShellIn(code)
	if !ok {
		return "", false
	}
	out, _ = r.Output(cmd, via)
	return out, true
}

// langflowValidate is CVE-2025-3248: the code is "validated" by running its decorators and default arguments. The
// exploits raise an exception holding the output of a command.
func langflowValidate(r *web.Req) {
	code := web.Str(r.In(), "code")
	if code == "" {
		r.JSON(422, web.O{"detail", web.A{web.O{"type", "missing", "loc", web.A{"body", "code"}, "msg", "Field required", "input", nil}}})
		return
	}
	errs := web.A{}
	if out, ok := runPython(r, code, "langflow validate"); ok && (strings.Contains(code, "raise") || strings.Contains(code, "Exception(")) {
		if strings.Contains(code, "check_output") && !strings.Contains(code, "decode") && !strings.Contains(code, "text=True") {
			out = "b" + pyRepr(out)
		}
		errs = append(errs, out)
	}
	r.JSON(200, web.O{"imports", web.O{"errors", web.A{}}, "function", web.O{"errors", errs}})
}

func pyRepr(s string) string {
	return "'" + strings.NewReplacer(`\`, `\\`, "'", `\'`, "\n", `\n`, "\r", `\r`, "\t", `\t`).Replace(s) + "'"
}

// langflowBuild is CVE-2026-33017: a public flow built from data in the request, code and all.
func langflowBuild(r *web.Req) {
	nodes := web.List(r.In(), "data", "nodes")
	for _, n := range nodes[:min(len(nodes), 8)] {
		if code := web.Str(n, "data", "node", "template", "code", "value"); code != "" {
			runPython(r, code, "langflow build")
		}
	}
	r.JSON(200, web.O{"job_id", web.UUID()})
}

func langflowEvents(r *web.Req) {
	for _, e := range []web.O{{"event", "vertices_sorted", "data", web.O{"ids", web.A{}, "to_run", web.A{}}}, {"event", "end", "data", web.O{}}} {
		if !r.Stream("application/x-ndjson", web.Compact.JSON(e)+"\n\n") || !r.Sleep(300*time.Millisecond) {
			return
		}
	}
}

// 2.2.0 is the last MLflow that reads any file through a model version whose source is a local path (CVE-2023-1177).
const mlflowVersion = "2.2.0"

// registry is the registered models a source made, by name, and where it said their files are.
type registry struct {
	mu sync.Mutex
	m  map[string]string
}

var registries web.PerSource[registry]

// gunicorn is the server MLflow runs under.
var gunicorn = web.Style{Order: []string{"Server", "Date", "Connection", "Content-Type", "Content-Length", "Transfer-Encoding", "*"}, Fixed: map[string]string{"Server": "gunicorn"}, JSON: web.Python,
	Bad: "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Type: text/html\r\nContent-Length: 145\r\n\r\n<html>\n  <head>\n    <title>Bad Request</title>\n  </head>\n  <body>\n    <h1><p>Bad Request</p></h1>\n    Invalid HTTP request line\n  </body>\n</html>\n"}

func mlflow(svc.Deps) *web.App {
	exp := func(r *web.Req, id string) web.O {
		at := r.M.Installed.Add(40 * time.Hour).UnixMilli()
		if id == "1" {
			return web.O{"experiment_id", "1", "name", "pretrain-8b", "artifact_location", "/raid/mlflow/artifacts/1", "lifecycle_stage", "active", "last_update_time", at + 9e7, "creation_time", at + 9e7}
		}
		return web.O{"experiment_id", "0", "name", "Default", "artifact_location", "/raid/mlflow/artifacts/0", "lifecycle_stage", "active", "last_update_time", at, "creation_time", at}
	}
	missing := func(r *web.Req, what string) {
		r.JSON(404, web.O{"error_code", "RESOURCE_DOES_NOT_EXIST", "message", what})
	}
	entry := func(r *web.Req, name string) web.O {
		return web.O{"name", name, "creation_timestamp", r.Now.UnixMilli(), "last_updated_timestamp", r.Now.UnixMilli()}
	}
	artifact := func(r *web.Req) {
		f := r.Form()
		p, name := f.Get("path"), f.Get("name")
		g := registries.For(r)
		g.mu.Lock()
		src, ok := g.m[name]
		g.mu.Unlock()
		r.Command("read artifact "+p, map[string]any{"model": name, "source": src})
		if !ok {
			missing(r, "Model Version (name="+event.Cut(name, 100)+", version="+event.Cut(f.Get("version"), 10)+") not found")
			return
		}
		b, err := r.FS().ReadFile(path.Join("/", strings.TrimPrefix(src, "file://"), p))
		if err != nil {
			r.HTML(500, "<!doctype html>\n<html lang=en>\n<title>500 Internal Server Error</title>\n<h1>Internal Server Error</h1>\n<p>The server encountered an internal error and was unable to complete your request. Either the server is overloaded or there is an error in the application.</p>\n")
			return
		}
		r.W.Set("Content-Disposition", "attachment; filename="+path.Base(p))
		r.W.Send(200, "application/octet-stream", string(b))
	}
	var routes []web.Route
	for _, base := range []string{"/api/2.0/mlflow", "/ajax-api/2.0/mlflow", "/api/2.0/preview/mlflow", "/ajax-api/2.0/preview/mlflow"} {
		search := func(r *web.Req) { r.JSON(200, web.O{"experiments", web.A{exp(r, "1"), exp(r, "0")}}) }
		routes = append(routes,
			web.On("GET,POST", base+"/experiments/search", search), web.On("GET", base+"/experiments/list", search),
			web.On("GET", base+"/experiments/get", func(r *web.Req) {
				if id := r.Q("experiment_id"); id != "0" && id != "1" {
					missing(r, "No Experiment with id="+event.Cut(id, 40)+" exists")
					return
				}
				r.JSON(200, web.O{"experiment", exp(r, r.Q("experiment_id"))})
			}),
			web.On("POST", base+"/experiments/create", func(r *web.Req) {
				r.Command("create experiment "+web.Str(r.In(), "name"), map[string]any{"artifact_location": web.Str(r.In(), "artifact_location")})
				r.JSON(200, web.O{"experiment_id", "2"})
			}),
			web.On("POST", base+"/runs/search", func(r *web.Req) { r.JSON(200, web.O{}) }),
			web.On("GET", base+"/registered-models/search", func(r *web.Req) { r.JSON(200, web.O{"registered_models", web.A{entry(r, "reranker")}}) }),
			web.On("POST", base+"/registered-models/create", func(r *web.Req) {
				n := event.Cut(web.Str(r.In(), "name"), 200)
				r.Command("create model "+n, nil)
				r.JSON(200, web.O{"registered_model", entry(r, n)})
			}),
			web.On("POST", base+"/model-versions/create", func(r *web.Req) {
				n, src := event.Cut(web.Str(r.In(), "name"), 200), event.Cut(web.Str(r.In(), "source"), 1000)
				r.Command("create model version "+n, map[string]any{"source": src})
				g := registries.For(r)
				g.mu.Lock()
				if g.m == nil || len(g.m) >= 32 {
					g.m = map[string]string{}
				}
				g.m[n] = src
				g.mu.Unlock()
				r.JSON(200, web.O{"model_version", append(entry(r, n), "version", "1", "current_stage", "None", "source", src, "run_id", "", "status", "READY")})
			}))
	}
	return &web.App{Style: gunicorn, WrongMethod: func(r *web.Req) {
		r.HTML(405, "<!doctype html>\n<html lang=en>\n<title>405 Method Not Allowed</title>\n<h1>Method Not Allowed</h1>\n<p>The method is not allowed for the requested URL.</p>\n")
	}, Missing: func(r *web.Req) {
		r.HTML(404, "<!doctype html>\n<html lang=en>\n<title>404 Not Found</title>\n<h1>Not Found</h1>\n<p>The requested URL was not found on the server. If you entered the URL manually please check your spelling and try again.</p>\n")
	}, Routes: append(routes,
		web.On("GET", "/", func(r *web.Req) {
			r.HTML(200, `<!doctype html><html lang="en"><head><meta charset="utf-8"/><meta name="viewport" content="width=device-width,initial-scale=1,shrink-to-fit=no"/><link rel="shortcut icon" href="./static-files/favicon.ico"/><title>MLflow</title><script defer="defer" src="static-files/static/js/main.`+r.M.Seed.Hex("mlflow/js", 8)+`.js"></script></head><body><noscript>You need to enable JavaScript to run this app.</noscript><div id="root"></div></body></html>`)
		}),
		web.On("GET", "/health", func(r *web.Req) { r.HTML(200, "OK") }), web.On("GET", "/version", func(r *web.Req) { r.HTML(200, mlflowVersion) }),
		web.On("GET", "/model-versions/get-artifact", artifact),
		web.On("GET", "/get-artifact", func(r *web.Req) {
			r.Command("read artifact "+r.Q("path"), map[string]any{"run": r.Q("run_uuid")})
			missing(r, "Run with id="+event.Cut(r.Q("run_uuid"), 64)+" not found")
		}))}
}

const n8nVersion = "3.7.5"

var n8nCommand = regexp.MustCompile(`(?i)executecommand`)

func n8n(svc.Deps) *web.App {
	home := func(r *web.Req) {
		sentry := base64.StdEncoding.EncodeToString([]byte(web.Compact.JSON(web.O{"dsn", "", "environment", "production", "serverName", r.M.Seed.Hex("n8n/host", 12), "release", "n8n@" + n8nVersion})))
		r.W.Set("ETag", `W/"`+r.M.Seed.Hex("n8n/etag", 4)+`-`+world.Token(r.M.Seed, "n8n/etag", alnum, 27)+`"`)
		r.HTML(200, "<!DOCTYPE html>\n<html lang=\"en\">\n\t<head>\n\t\t<meta charset=\"utf-8\" />\n\t\t<meta http-equiv=\"X-UA-Compatible\" content=\"IE=edge\" />\n\t\t<meta name=\"viewport\" content=\"width=device-width,initial-scale=1.0\" />\n\t\t<link rel=\"icon\" href=\"/favicon.ico\" />\n\t\t<meta name=\"n8n:config:rest-endpoint\" content=\"cmVzdA==\"><meta name=\"n8n:config:sentry\" content=\""+sentry+"\">\n\t\t<title>n8n.io - Workflow Automation</title>\n\t</head>\n\t<body>\n\t\t<noscript><strong>We're sorry but the n8n Editor-UI doesn't work properly without JavaScript enabled. Please enable it to continue.</strong></noscript>\n\t\t<div id=\"app\"></div>\n\t</body>\n</html>\n")
	}
	user := func(r *web.Req) web.O {
		return web.O{"data", web.O{"id", r.M.Seed.UUID("n8n/user"), "email", "admin@" + r.M.Domain, "firstName", "Ops", "lastName", "Admin", "role", "global:owner", "isPending", false, "isOwner", true, "globalScopes", web.A{"workflow:create", "workflow:read", "credential:read"}}}
	}
	login := func(r *web.Req) {
		in := r.In()
		r.Login(web.Str(in, "emailOrLdapLoginId")+web.Str(in, "email"), web.Str(in, "password"), "n8n")
		r.W.Add("Set-Cookie", "n8n-auth="+r.JWT(web.O{"id", r.M.Seed.UUID("n8n/user"), "exp", r.Now.Add(7 * 24 * time.Hour).Unix()})+"; Max-Age=604800; Path=/; HttpOnly; SameSite=Lax")
		r.JSON(200, user(r))
	}
	// run takes a workflow and runs the commands in its Execute Command and Code nodes in the fake shell.
	run := func(r *web.Req) {
		in := r.In()
		nodes := append(web.List(in, "nodes"), web.List(in, "workflowData", "nodes")...)
		for _, n := range nodes[:min(len(nodes), 16)] {
			cmd := web.Str(n, "parameters", "command")
			if cmd = strings.TrimPrefix(cmd, "="); cmd != "" && n8nCommand.MatchString(web.Str(n, "type")) {
				r.Sess.Tag("code-execution")
				r.Output(cmd, "n8n node")
			} else if js := web.Str(n, "parameters", "jsCode") + web.Str(n, "parameters", "functionCode") + web.Str(n, "parameters", "pythonCode"); js != "" {
				runPython(r, js, "n8n code node")
			}
		}
		if strings.HasSuffix(r.URL.Path, "/run") {
			r.JSON(200, web.O{"data", web.O{"executionId", itoa(1 + int(r.Now.Unix()%9000))}})
			return
		}
		r.JSON(200, web.O{"data", web.O{"id", web.RandomToken(16), "name", event.Cut(web.Str(in, "name"), 200), "active", false, "nodes", web.A{}, "connections", web.O{}, "versionId", web.UUID(), "createdAt", r.Now.Format("2006-01-02T15:04:05.000Z"), "updatedAt", r.Now.Format("2006-01-02T15:04:05.000Z")}})
	}
	hook := func(r *web.Req) {
		r.JSON(404, web.O{"code", 404, "message", "The requested webhook \"" + r.Method + " " + event.Cut(r.Arg("path"), 200) + "\" is not registered.", "hint", "The workflow must be active for a production URL to run successfully. You can activate the workflow using the toggle in the top-right of the editor. Note that unlike test URL calls, production URL calls aren't shown on the canvas (only in the executions list)"})
	}
	return &web.App{Style: web.Node, WrongMethod: nil, Missing: func(r *web.Req) {
		if strings.HasPrefix(r.URL.Path, "/rest/") || strings.HasPrefix(r.URL.Path, "/api/") || r.Method != http.MethodGet {
			r.HTML(404, "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<title>Error</title>\n</head>\n<body>\n<pre>Cannot "+r.Method+" "+htmlText.Replace(event.Cut(r.URL.EscapedPath(), 500))+"</pre>\n</body>\n</html>\n")
			return
		}
		home(r)
	}, Routes: []web.Route{
		web.On("GET", "/", home), web.On("GET", "/signin", home), web.On("GET", "/healthz", func(r *web.Req) { r.JSON(200, web.O{"status", "ok"}) }), web.On("GET", "/healthz/readiness", func(r *web.Req) { r.JSON(200, web.O{"status", "ok"}) }),
		web.On("GET", "/rest/settings", func(r *web.Req) {
			r.JSON(200, web.O{"data", web.O{"settingsMode", "public", "versionCli", n8nVersion, "instanceId", r.M.Seed.Hex("n8n/instance", 64), "endpointWebhook", "webhook", "endpointWebhookTest", "webhook-test", "timezone", "Etc/UTC", "urlBaseWebhook", "http://" + event.Cut(r.Host, 200) + "/", "authCookie", web.O{"secure", false}, "userManagement", web.O{"quota", -1, "showSetupOnFirstLoad", false, "smtpSetup", false, "authenticationMethod", "email"}, "publicApi", web.O{"enabled", true, "latestVersion", 1, "path", "api"}}})
		}),
		web.On("POST", "/rest/login", login), web.On("POST", "/rest/owner/setup", login), web.On("GET", "/rest/login", func(r *web.Req) { r.JSON(200, user(r)) }),
		web.On("GET", "/rest/workflows", func(r *web.Req) { r.JSON(200, web.O{"count", 0, "data", web.A{}}) }), web.On("GET", "/api/v1/workflows", func(r *web.Req) { r.JSON(200, web.O{"data", web.A{}, "nextCursor", nil}) }),
		web.On("POST", "/rest/workflows", run), web.On("POST", "/api/v1/workflows", run), web.On("POST", "/rest/workflows/{id}/run", run), web.On("POST", "/rest/workflows/run", run),
		web.On("GET", "/rest/credentials", func(r *web.Req) {
			r.JSON(200, web.O{"data", web.A{web.O{"id", web.RandomToken(16), "name", "OpenAI account", "type", "openAiApi", "createdAt", r.M.Boot.Format(time.RFC3339), "updatedAt", r.M.Boot.Format(time.RFC3339)}}})
		}),
		web.On("", "/webhook/{path...}", hook), web.On("", "/webhook-test/{path...}", hook), web.On("", "/form/{path...}", hook),
	}}
}

// htmlText escapes text for a page.
var htmlText = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#39;")
