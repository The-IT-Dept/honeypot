package ai

import (
	"cmp"
	"fmt"
	"io/fs"
	"math/rand/v2"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/mind"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/story"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
)

func init() {
	web.Register("mlflow", mlflow) // 5000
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
var gunicorn = web.Style{Types: [][2]string{{".ico", "image/vnd.microsoft.icon"}}, Order: []string{"Server", "Date", "Connection", "Content-Type", "Content-Length", "Transfer-Encoding", "*"}, Fixed: map[string]string{"Server": "gunicorn"}, JSON: web.Python,
	Bad: "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Type: text/html\r\nContent-Length: 145\r\n\r\n<html>\n  <head>\n    <title>Bad Request</title>\n  </head>\n  <body>\n    <h1><p>Bad Request</p></h1>\n    Invalid HTTP request line\n  </body>\n</html>\n"}

func mlflow(d svc.Deps) *web.App {
	files := web.Bundle("mlflow", mlflowVersion)
	first := fmt.Sprint(100_000_000_000_000_000 + mind.Hash(d.Machine.Seed.Hex("mlflow/experiment", 16))%900_000_000_000_000_000) // the file store gives them such numbers
	exp := func(r *web.Req, id string) web.O {
		at := r.M.Installed.Add(r.M.Story.Offset("mlflow/begun", 20*time.Hour, 60*time.Hour)).UnixMilli()
		if id != "0" {
			at += r.M.Story.Offset("mlflow/first", 7*time.Minute, 90*time.Hour).Milliseconds()
			return web.O{"experiment_id", id, "name", r.M.Story.Name(story.Experiment, "training"), "artifact_location", "mlflow-artifacts:/" + id, "lifecycle_stage", "active", "last_update_time", at, "creation_time", at}
		}
		return web.O{"experiment_id", "0", "name", "Default", "artifact_location", "mlflow-artifacts:/0", "lifecycle_stage", "active", "last_update_time", at, "creation_time", at}
	}
	missing := func(r *web.Req, what string) {
		r.JSON(404, web.O{"error_code", "RESOURCE_DOES_NOT_EXIST", "message", what})
	}
	runs := func(r *web.Req) web.A {
		var out web.A
		run := func(id, name string, begun, ended time.Time, step int, loss float64, params ...string) {
			var p web.A
			for i := 0; i+1 < len(params); i += 2 {
				p = append(p, web.O{"key", params[i], "value", params[i+1]})
			}
			out = append(out, web.O{"info", web.O{"run_uuid", id, "experiment_id", first, "run_name", name, "user_id", r.M.Story.People[1].Login, "status", "FINISHED", "start_time", begun.UnixMilli(), "end_time", ended.UnixMilli(),
				"artifact_uri", "mlflow-artifacts:/" + first + "/" + id + "/artifacts", "lifecycle_stage", "active", "run_id", id},
				"data", web.O{"metrics", web.A{web.O{"key", "loss", "value", loss, "timestamp", ended.UnixMilli(), "step", step}}, "params", p}})
		}
		begun, ended, step, loss := world.Pretrained(r.M)
		run(r.M.Seed.Hex("mlflow/pretrain", 32), world.RunOf(r.M), begun, ended, step, loss, "dim", "4096", "n_layers", "32", "lr", "0.0003")
		t := world.TuningOf(r.M)
		run(t.ID, t.Dir, t.Begun, t.Begun.Add(time.Duration(t.Steps)*t.Each), t.Steps, t.Loss(t.Steps), "base_model", t.Base, "r", fmt.Sprint(t.Rank), "learning_rate", fmt.Sprint(t.Rate), "max_steps", fmt.Sprint(t.Steps))
		return out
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
		b, err := r.FS().Open(path.Join("/", strings.TrimPrefix(src, "file://"), p))
		if err == nil && !b.Mode.IsRegular() {
			err = fs.ErrInvalid
		}
		if err != nil {
			r.HTML(500, "<!doctype html>\n<html lang=en>\n<title>500 Internal Server Error</title>\n<h1>Internal Server Error</h1>\n<p>The server encountered an internal error and was unable to complete your request. Either the server is overloaded or there is an error in the application.</p>\n")
			return
		}
		r.W.Set("Content-Disposition", "attachment; filename="+path.Base(p))
		r.W.File(r.Request, b, "application/octet-stream", "mlflow")
	}
	var routes []web.Route
	for _, base := range []string{"/api/2.0/mlflow", "/ajax-api/2.0/mlflow", "/api/2.0/preview/mlflow", "/ajax-api/2.0/preview/mlflow"} {
		search := func(r *web.Req) { r.JSON(200, web.O{"experiments", web.A{exp(r, first), exp(r, "0")}}) }
		routes = append(routes,
			web.On("GET,POST", base+"/experiments/search", search), web.On("GET", base+"/experiments/list", search),
			web.On("GET", base+"/experiments/get", func(r *web.Req) {
				if id := r.Q("experiment_id"); id != "0" && id != first {
					missing(r, "Could not find experiment with ID "+event.Cut(id, 40))
					return
				}
				r.JSON(200, web.O{"experiment", exp(r, r.Q("experiment_id"))})
			}),
			web.On("POST", base+"/experiments/create", func(r *web.Req) {
				r.Command("create experiment "+web.Str(r.In(), "name"), map[string]any{"artifact_location": web.Str(r.In(), "artifact_location")})
				r.JSON(200, web.O{"experiment_id", fmt.Sprint(100_000_000_000_000_000 + rand.Int64N(900_000_000_000_000_000))}) //nolint:gosec // a number for a name
			}),
			web.On("POST", base+"/runs/search", func(r *web.Req) { r.JSON(200, web.O{"runs", runs(r)}) }),
			web.On("GET", base+"/runs/get", func(r *web.Req) {
				id := cmp.Or(r.Q("run_id"), r.Q("run_uuid"))
				for _, x := range runs(r) {
					if web.At(x, "info", "run_id") == id {
						r.JSON(200, web.O{"run", x})
						return
					}
				}
				missing(r, "Run with id="+event.Cut(id, 64)+" not found")
			}),
			web.On("GET", base+"/registered-models/search", func(r *web.Req) { r.JSON(200, web.O{"registered_models", web.A{entry(r, r.M.Story.Model(1))}}) }),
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
	return &web.App{Front: "mlflow/" + mlflowVersion, Style: gunicorn, WrongMethod: func(r *web.Req) {
		r.HTML(405, "<!doctype html>\n<html lang=en>\n<title>405 Method Not Allowed</title>\n<h1>Method Not Allowed</h1>\n<p>The method is not allowed for the requested URL.</p>\n")
	}, Missing: func(r *web.Req) {
		r.HTML(404, "<!doctype html>\n<html lang=en>\n<title>404 Not Found</title>\n<h1>Not Found</h1>\n<p>The requested URL was not found on the server. If you entered the URL manually please check your spelling and try again.</p>\n")
	}, Routes: append(routes,
		web.On("GET", "/", func(r *web.Req) {
			r.HTML(200, `<!doctype html><html lang="en"><head><meta charset="utf-8"/><meta name="viewport" content="width=device-width,initial-scale=1,shrink-to-fit=no"/><link rel="shortcut icon" href="./static-files/favicon.ico"/><meta name="theme-color" content="#000000"/><link rel="manifest" href="./static-files/manifest.json"/><title>MLflow</title>`+web.Tags(files, `<script defer="defer" src="static-files/static/js/%"></script>`, `<link href="static-files/static/css/%" rel="stylesheet">`)+`</head><body><noscript>You need to enable JavaScript to run this app.</noscript><div id="root"></div><div id="modal"></div></body></html>`)
		}),
		web.Icon("/static-files/favicon.ico", "mlflow.ico"), web.File("/static-files/manifest.json", `{"short_name":"MLflow","name":"MLflow","icons":[{"src":"favicon.ico","sizes":"64x64 32x32 24x24 16x16","type":"image/x-icon"}],"start_url":"./index.html","display":"standalone","theme_color":"#000000","background_color":"#ffffff"}`),
		web.On("GET", "/health", func(r *web.Req) { r.HTML(200, "OK") }), web.On("GET", "/version", func(r *web.Req) { r.HTML(200, mlflowVersion) }),
		web.On("GET", "/model-versions/get-artifact", artifact),
		web.On("GET", "/get-artifact", func(r *web.Req) {
			r.Command("read artifact "+r.Q("path"), map[string]any{"run": r.Q("run_uuid")})
			missing(r, "Run with id="+event.Cut(r.Q("run_uuid"), 64)+" not found")
		}))}
}
