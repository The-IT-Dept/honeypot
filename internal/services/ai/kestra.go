package ai

import (
	"context"
	_ "embed"
	"net/http"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/yamlsize"
)

func init() { web.Register("kestra", kestra) } // 8080

// Kestra runs workflows whose steps are scripts. Up to 1.3.20 it lets anybody at a path that ends in /configs, for the
// page's own settings are at one, so that who names his workflow so can put it there and start it (CVE-2026-49869).
const (
	kestraVersion = "1.3.19"
	kestraMost    = 32        // workflows that are kept for a source
	kestraRoom    = 256 << 10 // bytes of them, as they are in memory
	kestraRuns    = 8         // runs that are kept for a source
	kestraLines   = 400       // of the log of a run
	kestraText    = 32 << 10  // bytes of it
	kestraWorkers = 96        // runs at once, over all sources, each of which has kestraRuns at most
	kestraLife    = 10 * time.Minute
	// kestraPatience is how long the answer to a start may wait for the run.
	kestraPatience = 400 * time.Millisecond
	heavyBody      = 64 << 10
)

var kestraSlots = make(chan struct{}, kestraWorkers)

var (
	//go:embed pages/kestra.html
	kestraPage string
	//go:embed pages/kestra-loader.css
	kestraLoader string
)

type kestraDesk struct {
	mu    sync.Mutex
	flows []*kestraFlow
	runs  []*kestraRun
	built bool
}

type kestraFlow struct {
	id, space, source string
	revision          int
	updated           time.Time
	tasks             web.A
	weight            int // bytes in memory, about
}

// kestraRun is a run. What changes while it goes on is guarded by the desk's lock.
type kestraRun struct {
	id, space, flow string
	revision        int
	from, to        time.Time
	state           string
	tasks           web.A
	logs            []kestraLine
	text            int // bytes in the log
	stop            context.CancelFunc
}

type kestraLine struct {
	task, run, level, text string
	at                     time.Time
}

var kestraDesks = web.PerSource[kestraDesk]{Max: 128}

func kestra(d svc.Deps) *web.App {
	page := strings.Replace(kestraPage, "{files}", web.Tags(web.Bundle("kestra", kestraVersion), "  <link rel=\"modulepreload\" crossorigin href=\"/ui/assets/%\">\n", "  <link rel=\"stylesheet\" crossorigin href=\"/ui/assets/%\">\n"), 1)
	page = strings.Replace(page, "<link rel=\"modulepreload\" crossorigin href=\"/ui/assets/index-Di3MzBER.js\">", "<script type=\"module\" crossorigin src=\"/ui/assets/index-Di3MzBER.js\"></script>", 1)
	ui := func(r *web.Req) { r.W.Send(200, "text/html", page) }
	const api = "/api/v1/{tenant}"
	empty := func(v web.O) web.Handler { return func(r *web.Req) { r.JSON(200, v) } }
	none := web.O{"results", web.A{}, "total", 0}
	return &web.App{Style: web.Micronaut, After: web.Early, MaxBody: 4 << 20,
		Before: func(r *web.Req) bool {
			p := r.URL.Path
			if !strings.HasPrefix(p, "/api/") || strings.HasSuffix(p, "/configs") || p == "/api/v1/basicAuthValidationErrors" {
				return true
			}
			user, pass, ok := r.BasicAuth()
			if ok && user == kestraAdmin(r) && pass == world.KestraPassword(r.M) {
				return true
			}
			if ok && r.Login(event.Cut(user, 300), event.Cut(pass, 300), "kestra", kestraAdmin(r)) {
				return true
			}
			r.W.Set("WWW-Authenticate", "Basic")
			r.W.Set("date", "")
			r.W.Set("content-length", "0")
			r.W.WriteHeader(http.StatusUnauthorized)
			return false
		},
		Missing: func(r *web.Req) { kestraFails(r, 404, "Not Found") },
		WrongMethod: func(r *web.Req) {
			kestraFails(r, 405, "Method Not Allowed: Method ["+event.Cut(r.Method, 50)+"] not allowed for URI ["+event.Cut(r.URL.Path, 500)+"]. Allowed methods: ["+r.Allowed()+"]")
		},
		Routes: []web.Route{
			web.On("GET", "/", func(r *web.Req) {
				r.W.Set("location", "/ui/")
				r.W.Set("content-length", "0")
				r.W.WriteHeader(http.StatusTemporaryRedirect)
			}),
			web.Icon("/favicon.ico", "kestra.ico"), web.Icon("/ui/favicon.ico", "kestra.ico"), web.Icon("/ui/favicon-192x192.png", "kestra192.png"), web.File("/ui/loader.css", kestraLoader),
			web.On("GET", "/ui", ui), web.On("GET", "/ui/{rest...}", ui),
			web.On("GET", "/ping", func(r *web.Req) { r.W.Send(200, "application/json", "pong") }),
			web.On("GET", "/api/v1/configs", func(r *web.Req) {
				r.JSON(200, web.O{"uuid", world.Token(r.M.Seed, "kestra/uuid", web.Alnum, 22), "version", kestraVersion, "edition", "OSS", "commitId", "82cb2d9", "chartDefaultDuration", "PT24H", "commitDate", "2026-05-21T14:21:25Z", "isCustomDashboardsEnabled", true, "isAnonymousUsageEnabled", true, "isUiAnonymousUsageEnabled", true, "isTemplateEnabled", false,
					"preview", web.O{"initial", 100, "max", 5000}, "systemNamespace", "system", "hiddenLabelsPrefixes", web.A{"system.", "internal."}, "isAiEnabled", true, "isAiApiKeyConfigured", false, "isBasicAuthInitialized", true, "pluginsHash", 0, "isConcurrencyViewEnabled", true})
			}),
			web.On("GET", "/api/v1/basicAuthValidationErrors", func(r *web.Req) { r.JSON(200, web.A{}) }),
			web.On("GET", api+"/flows/search", func(r *web.Req) {
				l := web.A{}
				for _, f := range kestraDesks.For(r).all(r) {
					l = append(l, f.json(false))
				}
				r.JSON(200, web.O{"results", l, "total", len(l)})
			}),
			web.On("POST", api+"/flows", kestraSave), web.On("POST", api+"/flows/{space}", kestraSave), web.On("PUT", api+"/flows/{space}/{id}", kestraSave),
			web.On("GET", api+"/flows/{space}/{id}", func(r *web.Req) {
				f := kestraDesks.For(r).find(r, r.Arg("space"), r.Arg("id"))
				if f == nil {
					kestraFails(r, 404, "Not Found")
					return
				}
				r.JSON(200, f.json(r.Q("source") == "true"))
			}),
			web.On("DELETE", api+"/flows/{space}/{id}", func(r *web.Req) {
				d := kestraDesks.For(r)
				d.all(r)
				d.mu.Lock()
				defer d.mu.Unlock()
				d.flows = slices.DeleteFunc(d.flows, func(f *kestraFlow) bool { return f.space == r.Arg("space") && f.id == r.Arg("id") })
				r.W.WriteHeader(204)
			}),
			web.On("GET", api+"/executions/search", func(r *web.Req) {
				d, l := kestraDesks.For(r), web.A{}
				d.mu.Lock()
				for _, x := range slices.Backward(d.runs) {
					l = append(l, x.json())
				}
				d.mu.Unlock()
				r.JSON(200, web.O{"results", l, "total", len(l)})
			}),
			web.On("POST", api+"/executions/{space}/{id}", kestraStart), web.On("POST", api+"/executions/trigger/{space}/{id}", kestraStart),
			web.On("GET", api+"/executions/{run}", kestraRan(func(x *kestraRun) any { return x.json() })),
			web.On("GET", api+"/logs/{run}", kestraRan(func(x *kestraRun) any { return x.log() })),
			web.On("GET", api+"/logs/search", empty(none)), web.On("GET", api+"/dashboards", empty(none)), web.On("GET", api+"/triggers/search", empty(none)),
			web.On("GET", api+"/namespaces/search", func(r *web.Req) {
				var l web.A
				var seen []string
				for _, f := range kestraDesks.For(r).all(r) {
					if !slices.Contains(seen, f.space) {
						seen = append(seen, f.space)
						l = append(l, web.O{"id", f.space, "deleted", false})
					}
				}
				r.JSON(200, web.O{"results", l, "total", len(l)})
			}),
			web.On("GET", api+"/namespaces/{space}/kv", func(r *web.Req) { r.JSON(200, web.A{}) }), web.On("GET", api+"/namespaces/{space}/files/directory", func(r *web.Req) { r.JSON(200, web.A{}) }),
			web.On("GET", "/api/v1/plugins", func(r *web.Req) {
				r.JSON(200, web.A{web.O{"name", "core", "title", "core", "group", "io.kestra.plugin.core"}, web.O{"name", "plugin-script-shell", "title", "Shell", "group", "io.kestra.plugin.scripts.shell"}, web.O{"name", "plugin-script-python", "title", "Python", "group", "io.kestra.plugin.scripts.python"}})
			}),
		}}
}

func kestraAdmin(r *web.Req) string { return "admin@" + r.M.Domain }

func kestraFails(r *web.Req, code int, msg string, errs ...any) {
	more := web.O{}
	if errs != nil {
		more = web.O{"errors", errs}
	}
	if code == http.StatusUnprocessableEntity {
		r.W.Reason("Invalid entity")
	}
	r.JSON(code, web.O{"message", msg, "logref", nil, "path", nil, "_links", web.O{"self", web.O{"href", event.Cut(r.URL.Path, 1000), "templated", false, "profile", nil, "deprecation", nil, "title", nil, "hreflang", nil, "type", nil, "name", nil}}, "_embedded", more})
}

func (f *kestraFlow) json(source bool) web.O {
	v := web.O{"id", f.id, "namespace", f.space, "revision", f.revision, "updated", f.updated.UTC().Format("2006-01-02T15:04:05.000000Z"), "disabled", false, "deleted", false, "tasks", f.tasks, "triggers", web.A{}}
	if source {
		v = append(v, "source", f.source)
	}
	return v
}

// all are the workflows of a source: the two that people here made, and its own.
func (d *kestraDesk) all(r *web.Req) []*kestraFlow {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.built {
		d.built = true
		m, b := r.M, world.Bait(r.M)
		space := strings.ReplaceAll(m.Story.Slug, "-", "_") + "." + m.Story.Team
		for i, text := range []string{
			"id: " + m.Pick("kestra/backup", "nightly-backup", "dump-db", "backup-postgres", "db-to-s3") + "\nnamespace: " + space + "\ntasks:\n  - id: dump\n    type: io.kestra.plugin.scripts.shell.Commands\n    taskRunner:\n      type: io.kestra.plugin.core.runner.Process\n    env:\n      PGPASSWORD: " + b.DBPassword + "\n      AWS_ACCESS_KEY_ID: " + b.S3ID + "\n      AWS_SECRET_ACCESS_KEY: " + b.S3Secret + "\n    commands:\n      - pg_dump -h " + m.Story.Host("head") + " -U " + world.AppDB(m) + " " + world.AppDB(m) + " | gzip > /tmp/db.sql.gz\n      - aws --endpoint-url http://" + m.Story.Host("storage") + ":9000 s3 cp /tmp/db.sql.gz s3://backups/\n",
			"id: " + m.Pick("kestra/sync", "sync-checkpoints", "refresh-embeddings", "collect-metrics", "clean-scratch") + "\nnamespace: " + space + "\ntasks:\n  - id: run\n    type: io.kestra.plugin.scripts.shell.Commands\n    taskRunner:\n      type: io.kestra.plugin.core.runner.Process\n    commands:\n      - /opt/" + m.Story.Project + "/bin/" + m.Pick("kestra/script", "sync.sh", "run.sh", "job.sh") + "\n",
		} {
			f, _ := kestraParse(context.Background(), r.Now, text) // ours, so nobody pays for it
			f.revision = 1 + m.Seed.Int("kestra/revision/"+itoa(i), 9)
			f.updated = m.Boot.Add(-m.Story.Offset("kestra/made/"+itoa(i), 30*time.Hour, 900*time.Hour))
			d.flows = append(d.flows, f)
		}
	}
	return slices.Clone(d.flows)
}

func (d *kestraDesk) find(r *web.Req, space, id string) *kestraFlow {
	for _, f := range d.all(r) {
		if f.space == space && f.id == id {
			return f
		}
	}
	return nil
}

// trim forgets the oldest workflows, but not the one that has just come, when there are too many or they are too large.
func (d *kestraDesk) trim(last *kestraFlow) {
	size := 0
	for _, f := range d.flows {
		size += f.weight
	}
	for i := 0; i < len(d.flows) && (size > kestraRoom || len(d.flows) > kestraMost); {
		if d.flows[i] == last {
			i++
			continue
		}
		size -= d.flows[i].weight
		d.flows = slices.Delete(d.flows, i, i+1)
	}
}

// ordered is a YAML document with its keys in their order.
func ordered(n *yaml.Node, deep int) any {
	switch {
	case deep > 32:
		return nil
	case n.Kind == yaml.DocumentNode && len(n.Content) == 1:
		return ordered(n.Content[0], deep+1)
	case n.Kind == yaml.MappingNode:
		o := web.O{}
		for i := 0; i+1 < len(n.Content); i += 2 {
			o = append(o, n.Content[i].Value, ordered(n.Content[i+1], deep+1))
		}
		return o
	case n.Kind == yaml.SequenceNode:
		l := web.A{}
		for _, x := range n.Content {
			l = append(l, ordered(x, deep+1))
		}
		return l
	}
	var v any
	if n.Kind == yaml.AliasNode || n.Decode(&v) != nil {
		return nil
	}
	if s, ok := v.(time.Time); ok {
		return s.Format(time.RFC3339)
	}
	return v
}

// kestraParse reads the source of a workflow. bad is what is wrong with it.
func kestraParse(ctx context.Context, now time.Time, text string) (f *kestraFlow, bad string) {
	var doc yaml.Node
	if err := yamlsize.Unmarshal(ctx, []byte(text), &doc); err != nil {
		return nil, "Illegal flow source: " + event.Cut(err.Error(), 300)
	}
	v := ordered(&doc, 0)
	weight := 2*len(text) + 100*yamlsize.Values(&doc)
	if weight > kestraRoom {
		return nil, "Illegal flow source: The incoming YAML document exceeds the limit: 3145728 code points."
	}
	f = &kestraFlow{id: event.Cut(web.Str(v, "id"), 100), space: event.Cut(web.Str(v, "namespace"), 200), source: strings.TrimRight(text, "\n"), revision: 1, updated: now, tasks: web.List(v, "tasks"), weight: weight}
	switch {
	case f.id == "":
		return nil, "id: must not be null"
	case f.space == "":
		return nil, "namespace: must not be null"
	case len(f.tasks) == 0:
		return nil, "tasks: must not be empty"
	}
	return f, ""
}

// kestraSave puts workflows in, one or several in a document.
func kestraSave(r *web.Req) {
	text := string(r.Body[:min(len(r.Body), 256<<10)])
	r.Log(event.Event{Kind: event.Payload, Command: text, Size: int64(len(r.Body)), Data: map[string]any{"via": "kestra flow"}})
	d, l := kestraDesks.For(r), web.A{}
	d.all(r)
	for i, doc := range strings.Split(text, "\n---\n") {
		if i >= 16 || strings.TrimSpace(doc) == "" {
			continue
		}
		f, bad := kestraParse(r.Context(), r.Now, doc)
		if bad == "" && r.Arg("space") != "" && f.space != r.Arg("space") {
			bad = "flow.namespace: does not match " + r.Arg("space")
		}
		if bad != "" {
			kestraFails(r, 422, "Invalid entity: "+bad, web.O{"message", bad, "logref", nil, "path", nil, "_links", web.O{}, "_embedded", web.O{}})
			return
		}
		d.mu.Lock()
		if at := slices.IndexFunc(d.flows, func(x *kestraFlow) bool { return x.id == f.id && x.space == f.space }); at >= 0 {
			f.revision = d.flows[at].revision + 1
			d.flows[at] = f
		} else {
			d.flows = append(d.flows, f)
		}
		d.trim(f)
		d.mu.Unlock()
		l = append(l, web.O{"id", f.id, "namespace", f.space, "revision", f.revision, "disabled", false, "deleted", false, "tasks", f.tasks, "source", f.source})
	}
	switch {
	case len(l) == 0:
		kestraFails(r, 422, "Invalid entity: tasks: must not be empty")
	case r.Method == http.MethodPost && r.Arg("space") != "":
		r.JSON(200, l)
	default:
		r.JSON(200, l[0])
	}
}

func kestraRan(show func(*kestraRun) any) web.Handler {
	return func(r *web.Req) {
		d := kestraDesks.For(r)
		d.mu.Lock()
		i := slices.IndexFunc(d.runs, func(x *kestraRun) bool { return x.id == r.Arg("run") })
		var v any
		if i >= 0 {
			v = show(d.runs[i])
		}
		d.mu.Unlock()
		if i < 0 {
			kestraFails(r, 404, "Not Found")
			return
		}
		r.JSON(200, v)
	}
}

const kestraTime = "2006-01-02T15:04:05.000000Z"

// kestraState tells what a run or a step of it has been through. It begins some moments after it was asked for, and has no
// end while it runs.
func kestraState(state string, from, to time.Time) web.O {
	at := func(t time.Time) string { return t.UTC().Format(kestraTime) }
	l := web.A{web.O{"state", "CREATED", "date", at(from)}, web.O{"state", "RUNNING", "date", at(from.Add(kestraLate(from)))}}
	if state == "RUNNING" {
		return web.O{"current", state, "histories", l, "duration", isoDuration(time.Since(from)), "startDate", at(from)}
	}
	return web.O{"current", state, "histories", append(l, web.O{"state", state, "date", at(to)}), "duration", isoDuration(to.Sub(from)), "endDate", at(to), "startDate", at(from)}
}

// kestraLate is how long the queue takes to hand a step to a worker, which is the same whenever one asks.
func kestraLate(from time.Time) time.Duration {
	return time.Duration(11000+from.UnixMicro()%17000) * time.Microsecond
}

// isoDuration is a time as Java writes it: PT1M3.25S.
func isoDuration(d time.Duration) string {
	d = max(d, 0).Truncate(time.Microsecond)
	s := "PT"
	if h := d / time.Hour; h > 0 {
		s += itoa(int(h)) + "H"
	}
	if m := d / time.Minute % 60; m > 0 {
		s += itoa(int(m)) + "M"
	}
	if rest := d % time.Minute; rest > 0 || s == "PT" {
		s += strconv.FormatFloat(rest.Seconds(), 'f', -1, 64) + "S"
	}
	return s
}

func (x *kestraRun) log() web.A {
	l := web.A{}
	for _, k := range x.logs {
		l = append(l, web.O{"namespace", x.space, "flowId", x.flow, "taskId", k.task, "executionId", x.id, "taskRunId", k.run, "attemptNumber", 0, "timestamp", k.at.UTC().Format(kestraTime), "level", k.level, "thread", "worker_0", "message", k.text})
	}
	return l
}

func (x *kestraRun) json() web.O {
	return web.O{"id", x.id, "namespace", x.space, "flowId", x.flow, "flowRevision", x.revision, "taskRunList", x.tasks, "labels", web.A{web.O{"key", "system.from", "value", "api"}, web.O{"key", "system.correlationId", "value", x.id}}, "state", kestraState(x.state, x.from, x.to), "originalId", x.id, "deleted", false, "metadata", web.O{"attemptNumber", 1, "originalCreatedDate", x.from.UTC().Format(kestraTime)}}
}

// kestraStart runs a workflow. The answer does not tell how it ends: a real one is still at it.
func kestraStart(r *web.Req) {
	d := kestraDesks.For(r)
	f := d.find(r, r.Arg("space"), r.Arg("id"))
	if f == nil {
		kestraFails(r, 404, "Not Found: Requested Flow is not found.")
		return
	}
	// It goes on when the request has been answered, for a long one keeps nobody waiting. What a short one does is in the
	// record of the connection that asked for it.
	ctx, stop := context.WithTimeout(budget.Alone(context.WithoutCancel(r.Context())), kestraLife)
	x := &kestraRun{id: web.RandomToken(22), space: f.space, flow: f.id, revision: f.revision, from: time.Now(), state: "RUNNING", tasks: web.A{}, stop: stop}
	d.mu.Lock()
	if len(d.runs) >= kestraRuns {
		d.runs[0].stop()
		d.runs = slices.Clone(d.runs[1:])
	}
	d.runs = append(d.runs, x)
	d.mu.Unlock()
	select {
	case kestraSlots <- struct{}{}:
		q := *r
		q.Request = r.WithContext(ctx)
		done := make(chan struct{})
		r.Sess.Go(func() {
			defer func() { <-kestraSlots; stop(); close(done) }()
			left := 32
			state := x.run(&q, d, f.tasks, &left, 0)
			d.mu.Lock()
			x.state, x.to = state, time.Now()
			d.mu.Unlock()
			if r.Context().Err() != nil {
				r.Sess.End() // the connection has ended without what the run left behind
			}
		})
		patience := kestraPatience
		if len(r.Body) > heavyBody { // which the run would keep in memory after nobody pays for it any more
			patience = kestraLife
		}
		select {
		case <-done:
		case <-r.Context().Done():
			if len(r.Body) > heavyBody {
				stop()
			}
		case <-time.After(patience):
		}
	default: // too many go on: this one looks as if it did too
		stop()
	}
	at := x.from.UTC().Format("2006-01-02T15:04:05.000000000Z")
	r.JSON(200, web.O{"id", x.id, "namespace", x.space, "flowId", x.flow, "flowRevision", x.revision, "labels", web.A{web.O{"key", "system.from", "value", "api"}, web.O{"key", "system.correlationId", "value", x.id}}, "state", web.O{"current", "CREATED", "histories", web.A{web.O{"state", "CREATED", "date", at}}, "startDate", at}, "originalId", x.id, "deleted", false, "metadata", web.O{"attemptNumber", 1, "originalCreatedDate", at}, "url", "/ui/main/executions/" + x.space + "/" + x.flow + "/" + x.id})
}

// run does the steps in turn, and those inside of them, until one fails, and says how it went.
func (x *kestraRun) run(r *web.Req, d *kestraDesk, tasks web.A, left *int, deep int) string {
	for _, t := range tasks {
		if *left--; *left < 0 || deep > 8 {
			return "SUCCESS"
		}
		if r.Context().Err() != nil {
			return "KILLED"
		}
		id, kind := event.Cut(web.Str(t, "id"), 100), web.Str(t, "type")
		from, run := time.Now(), web.RandomToken(22)
		r.Work(kestraLate(from) + 60*time.Millisecond) // it writes a script, and starts a program for it
		say := func(level, text string) {
			d.mu.Lock()
			defer d.mu.Unlock()
			for l := range strings.Lines(text) {
				if len(x.logs) >= kestraLines || x.text >= kestraText {
					return
				}
				l = event.Cut(strings.TrimRight(l, "\n"), 4096)
				x.text += len(l)
				x.logs = append(x.logs, kestraLine{id, run, level, strings.Clone(l), time.Now()})
			}
		}
		outputs, state := web.O{}, "SUCCESS"
		lines := strings.Join(append(web.Strs(t, "commands"), web.Str(t, "script")), "\n")
		via := "kestra " + path.Ext("." + strings.TrimPrefix(kind, "io.kestra.plugin."))[1:]
		switch {
		case strings.HasSuffix(kind, ".python.Script"):
			v := runPython(r, lines, via, "")
			say("INFO", v.out)
			if v.bad != nil {
				say("ERROR", v.bad.Name+": "+v.bad.Text)
				state = "FAILED"
			}
			outputs = web.O{"exitCode", pick(v.bad == nil, 0, 1), "vars", web.O{}}
		case strings.HasSuffix(kind, ".node.Script"):
			say("INFO", runJavaScript(r, lines, via).out)
			outputs = web.O{"exitCode", 0, "vars", web.O{}}
		case strings.TrimSpace(lines) != "": // every other language has commands that a shell runs
			r.Sess.Tag("code-execution")
			env := map[string]string{}
			o, _ := web.At(t, "env").(web.O)
			for i := 0; i+1 < len(o) && i < 64; i += 2 {
				k, _ := o[i].(string)
				if s, ok := o[i+1].(string); ok {
					env[k] = s
				}
			}
			out, errs := &web.Buffer{Max: 64 << 10}, &web.Buffer{Max: 64 << 10}
			code := web.Run(r.Context(), r.Deps, r.Sess, lines, web.Cmd{Via: via, Env: env, Out: out, Err: errs})
			say("INFO", out.String())
			say("WARN", errs.String())
			if outputs = (web.O{"exitCode", code, "vars", web.O{}}); code != 0 {
				state = "FAILED"
				say("ERROR", "Command failed with exit code "+itoa(code))
			}
		case strings.HasSuffix(kind, ".Log"):
			say("INFO", web.Str(t, "message"))
		}
		d.mu.Lock()
		x.tasks = append(x.tasks, web.O{"id", run, "executionId", x.id, "namespace", x.space, "flowId", x.flow, "taskId", id, "outputs", outputs, "state", kestraState(state, from, time.Now())})
		d.mu.Unlock()
		if state == "SUCCESS" {
			state = x.run(r, d, web.List(t, "tasks"), left, deep+1)
		}
		if state != "SUCCESS" {
			return state
		}
	}
	return "SUCCESS"
}
