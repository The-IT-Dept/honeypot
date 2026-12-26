package ai

import (
	"cmp"
	"fmt"
	"io/fs"
	"math/rand/v2"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/mind"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/services/data/sqldb"
	"github.com/the-it-dept/honeypot/internal/story"
	"github.com/the-it-dept/honeypot/internal/svc"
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
	// The head's server works on its database; one on the first machine keeps files, and has the one run that was made there.
	shared := d.Machine.Serves()
	tracked := func(r *web.Req) map[string][]map[string]string {
		t := sqldb.Tracked(r.M, r.Now.UTC())
		if shared {
			return t
		}
		id := t["experiments"][len(t["experiments"])-1]["experiment_id"]
		of := func(x map[string]string) bool { return x["experiment_id"] != id }
		runs := slices.DeleteFunc(t["runs"], of)
		for _, x := range runs {
			x["experiment_id"], x["artifact_uri"] = first, "mlflow-artifacts:/"+first+"/"+x["run_uuid"]+"/artifacts"
		}
		t["runs"] = runs
		return t
	}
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
		search := func(r *web.Req) {
			l := web.A{}
			if shared {
				t := tracked(r)["experiments"]
				for _, x := range slices.Backward(t) {
					l = append(l, experiment(x))
				}
			} else {
				l = web.A{exp(r, first), exp(r, "0")}
			}
			r.JSON(200, web.O{"experiments", l})
		}
		get := func(r *web.Req) {
			id, name := r.Q("experiment_id"), r.Q("experiment_name")
			if shared {
				for _, x := range tracked(r)["experiments"] {
					if x["experiment_id"] == id || id == "" && x["name"] == name {
						r.JSON(200, web.O{"experiment", experiment(x)})
						return
					}
				}
			} else if id == "" && name == r.M.Story.Name(story.Experiment, "training") {
				id = first
			} else if name == "Default" {
				id = "0"
			}
			if shared || id != "0" && id != first {
				missing(r, pick(id == "", "Could not find experiment with name '"+event.Cut(name, 100)+"'", pick(shared, "No Experiment with id="+event.Cut(id, 40)+" exists", "Could not find experiment with ID "+event.Cut(id, 40))))
				return
			}
			r.JSON(200, web.O{"experiment", exp(r, id)})
		}
		routes = append(routes,
			web.On("GET,POST", base+"/experiments/search", search), web.On("GET", base+"/experiments/list", search),
			web.On("GET", base+"/experiments/get", get), web.On("GET", base+"/experiments/get-by-name", get),
			web.On("POST", base+"/experiments/create", func(r *web.Req) {
				r.Command("create experiment "+web.Str(r.In(), "name"), map[string]any{"artifact_location": web.Str(r.In(), "artifact_location")})
				r.JSON(200, web.O{"experiment_id", fmt.Sprint(100_000_000_000_000_000 + rand.Int64N(900_000_000_000_000_000))}) //nolint:gosec // a number for a name
			}),
			web.On("POST", base+"/runs/search", func(r *web.Req) { searchRuns(r, tracked(r)) }),
			web.On("GET", base+"/runs/get", func(r *web.Req) {
				t := tracked(r)
				if x := runOf(t, cmp.Or(r.Q("run_id"), r.Q("run_uuid"))); x != nil {
					r.JSON(200, web.O{"run", runJSON(t, x)})
					return
				}
				missing(r, "Run with id="+event.Cut(r.Q("run_id"), 64)+" not found")
			}),
			web.On("GET", base+"/metrics/get-history", func(r *web.Req) {
				l := web.A{}
				for _, x := range tracked(r)["metrics"] {
					if x["run_uuid"] == cmp.Or(r.Q("run_id"), r.Q("run_uuid")) && x["key"] == r.Q("metric_key") {
						l = append(l, metric(x))
					}
				}
				r.JSON(200, web.O{"metrics", l})
			}),
			web.On("GET", base+"/artifacts/list", func(r *web.Req) {
				t := tracked(r)
				x := runOf(t, cmp.Or(r.Q("run_id"), r.Q("run_uuid")))
				if x == nil {
					missing(r, "Run with id="+event.Cut(r.Q("run_id"), 64)+" not found")
					return
				}
				r.JSON(200, web.O{"root_uri", x["artifact_uri"], "files", artifacts(sqldb.Left(r.M, x, t["params"]), strings.Trim(r.Q("path"), "/"))})
			}),
			web.On("GET", base+"/registered-models/search", func(r *web.Req) {
				if !shared {
					r.JSON(200, web.O{"registered_models", web.A{entry(r, r.M.Story.Model(1))}})
					return
				}
				t, l := tracked(r), web.A{}
				for _, x := range t["registered_models"] {
					o, v := web.O{"name", x["name"], "creation_timestamp", count(x["creation_time"]), "last_updated_timestamp", count(x["last_updated_time"])}, web.A{}
					for _, y := range t["model_versions"] {
						if y["name"] == x["name"] {
							v = append(v, version(y))
						}
					}
					l = append(l, append(o, "latest_versions", v))
				}
				r.JSON(200, web.O{"registered_models", l})
			}),
			web.On("GET", base+"/model-versions/search", func(r *web.Req) {
				l := web.A{}
				for _, y := range tracked(r)["model_versions"] {
					if f := r.Q("filter"); f == "" || strings.Contains(f, "'"+y["name"]+"'") {
						l = append(l, version(y))
					}
				}
				if !shared {
					l = web.A{}
				}
				r.JSON(200, web.O{"model_versions", l})
			}),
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
			t := tracked(r)
			if x := runOf(t, cmp.Or(r.Q("run_uuid"), r.Q("run_id"))); x != nil {
				for _, a := range sqldb.Left(r.M, x, t["params"]) {
					if a.Path == r.Q("path") && a.Text != "" {
						r.W.Set("Content-Disposition", "attachment; filename="+path.Base(a.Path))
						r.W.Send(200, "text/plain; charset=utf-8", a.Text)
						return
					}
				}
				// The store has no such file, or one too large to make up, and MLflow does not catch what its client says then.
				r.HTML(500, "<!doctype html>\n<html lang=en>\n<title>500 Internal Server Error</title>\n<h1>Internal Server Error</h1>\n<p>The server encountered an internal error and was unable to complete your request. Either the server is overloaded or there is an error in the application.</p>\n")
				return
			}
			missing(r, "Run with id="+event.Cut(r.Q("run_uuid"), 64)+" not found")
		}))}
}

func count(s string) int64 { n, _ := strconv.ParseInt(s, 10, 64); return n }

func experiment(x map[string]string) web.O {
	return web.O{"experiment_id", x["experiment_id"], "name", x["name"], "artifact_location", x["artifact_location"], "lifecycle_stage", x["lifecycle_stage"], "last_update_time", count(x["last_update_time"]), "creation_time", count(x["creation_time"])}
}

func version(y map[string]string) web.O {
	return web.O{"name", y["name"], "version", y["version"], "creation_timestamp", count(y["creation_time"]), "last_updated_timestamp", count(y["last_updated_time"]), "current_stage", y["current_stage"], "description", y["description"], "source", y["source"], "run_id", y["run_id"], "status", y["status"]}
}

func metric(x map[string]string) web.O {
	v, _ := strconv.ParseFloat(x["value"], 64)
	return web.O{"key", x["key"], "value", v, "timestamp", count(x["timestamp"]), "step", count(x["step"])}
}

func runOf(t map[string][]map[string]string, id string) map[string]string {
	if i := slices.IndexFunc(t["runs"], func(x map[string]string) bool { return x["run_uuid"] == id }); i >= 0 {
		return t["runs"][i]
	}
	return nil
}

// runJSON is a run with what was logged in it.
func runJSON(t map[string][]map[string]string, x map[string]string) web.O {
	info := web.O{"run_uuid", x["run_uuid"], "experiment_id", x["experiment_id"], "run_name", x["name"], "user_id", x["user_id"], "status", x["status"], "start_time", count(x["start_time"])}
	if x["end_time"] != "" {
		info = append(info, "end_time", count(x["end_time"]))
	}
	metrics, params, tags := web.A{}, web.A{}, web.A{}
	for _, y := range t["latest_metrics"] {
		if y["run_uuid"] == x["run_uuid"] {
			metrics = append(metrics, metric(y))
		}
	}
	for _, y := range t["params"] {
		if y["run_uuid"] == x["run_uuid"] {
			params = append(params, web.O{"key", y["key"], "value", y["value"]})
		}
	}
	for _, y := range t["tags"] {
		if y["run_uuid"] == x["run_uuid"] {
			tags = append(tags, web.O{"key", y["key"], "value", y["value"]})
		}
	}
	return web.O{"info", append(info, "artifact_uri", x["artifact_uri"], "lifecycle_stage", x["lifecycle_stage"], "run_id", x["run_uuid"]), "data", web.O{"metrics", metrics, "params", params, "tags", tags}}
}

// searchRuns gives the runs of the experiments that were asked for, the latest first, a page at a time. Filters are not
// understood: who sends one gets all.
func searchRuns(r *web.Req, t map[string][]map[string]string) {
	in, _ := r.In().(map[string]any)
	ids, _ := in["experiment_ids"].([]any)
	most := 1000
	if n, ok := in["max_results"].(float64); ok && n >= 1 && n < 1000 {
		most = int(n)
	}
	var l []map[string]string
	for _, x := range t["runs"] {
		if slices.Contains(ids, any(x["experiment_id"])) {
			l = append(l, x)
		}
	}
	slices.SortStableFunc(l, func(a, b map[string]string) int { return cmp.Compare(count(b["start_time"]), count(a["start_time"])) })
	from, _ := strconv.Atoi(web.Str(r.In(), "page_token"))
	from = min(max(from, 0), len(l))
	to, out := min(from+most, len(l)), web.O{}
	runs := web.A{}
	for _, x := range l[from:to] {
		runs = append(runs, runJSON(t, x))
	}
	if len(runs) > 0 {
		out = append(out, "runs", runs)
	}
	if to < len(l) {
		out = append(out, "next_page_token", strconv.Itoa(to))
	}
	r.JSON(200, out)
}

// artifacts are what lies in a directory of a run's files.
func artifacts(l []sqldb.Artifact, dir string) web.A {
	out, seen := web.A{}, map[string]bool{}
	for _, a := range l {
		rest := a.Path
		if dir != "" {
			var in bool
			if rest, in = strings.CutPrefix(a.Path, dir+"/"); !in {
				continue
			}
		}
		n, _, deeper := strings.Cut(rest, "/")
		if p := path.Join(dir, n); !seen[p] {
			seen[p] = true
			if deeper {
				out = append(out, web.O{"path", p, "is_dir", true})
			} else {
				out = append(out, web.O{"path", p, "is_dir", false, "file_size", max(a.Size, int64(len(a.Text)))})
			}
		}
	}
	return out
}
