package cloud

import (
	"fmt"
	"hash/fnv"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
	"github.com/the-it-dept/honeypot/internal/world/cluster"
)

func init() { web.Register("argo-workflows", argoWorkflows) } // 2746

// argoWorkflows is Argo's server with --auth-mode=server, which many guides have: whoever comes acts as the server's own
// account. A workflow is an object of the cluster, as one made with kubectl is, and its pods are there too.
func argoWorkflows(svc.Deps) *web.App {
	style := web.GoHTTP
	style.JSON = web.Go
	style.Types = [][2]string{{".css", "text/css; charset=utf-8"}}
	files := web.Bundle("argo-workflows", strings.TrimPrefix(world.ArgoWorkflows, "v"))
	fail := func(r *web.Req, code, grpc int, msg string) { r.JSON(code, web.O{"code", grpc, "message", msg}) }
	lost := func(r *web.Req, x resource, name string) {
		fail(r, 404, 5, fmt.Sprintf("%s %q not found", x.Full(x.Name), event.Cut(name, 253)))
	}
	kinds := map[string]resource{}
	for path, name := range map[string]string{"workflows": "workflows", "workflow-templates": "workflowtemplates", "cluster-workflow-templates": "clusterworkflowtemplates", "cron-workflows": "cronworkflows"} {
		kinds[path], _ = cluster.Find(cluster.Argo, name)
	}
	list := func(x resource) web.Handler {
		return func(r *web.Req) {
			ns, items := r.Arg("ns"), web.A(nil)
			all := cluster.Labelled(kubeAll(r, x, ns), r.Q("listOptions.labelSelector"))
			slices.SortStableFunc(all, func(a, b kobj) int { // the newest first
				return strings.Compare(web.Str(b.Obj, "metadata", "creationTimestamp"), web.Str(a.Obj, "metadata", "creationTimestamp"))
			})
			for _, k := range all {
				items = append(items, k.Obj[4:]) // without what it is
			}
			r.JSON(200, web.O{"metadata", web.O{"resourceVersion", kubeRev(r.M, r.Now)}, "items", pick(items == nil, nil, any(items))})
		}
	}
	get := func(x resource) web.Handler {
		return func(r *web.Req) {
			o, ok := kubeFind(r, x, r.Arg("ns"), r.Arg("name"))
			if !ok {
				lost(r, x, r.Arg("name"))
				return
			}
			r.JSON(200, o[4:])
		}
	}
	// keep makes an object of in, whatever asked for it, and answers with it.
	keep := func(r *web.Req, x resource, ns string, in web.O) {
		name := event.Cut(web.Str(in, "metadata", "name"), 253)
		if g := web.Str(in, "metadata", "generateName"); name == "" && g != "" {
			name = event.Cut(g, 240) + strings.ToLower(web.RandomToken(5))
		}
		if x.NS && ns == "" {
			ns = web.Str(in, "metadata", "namespace")
		}
		o := box.Object{Kind: x.Name, NS: ns, Name: name, At: r.Now.Unix()}
		in = cluster.Edited(x, nil, in)
		in = cluster.Merge(in, web.O{"metadata", web.O{"labels", web.O{"workflows.argoproj.io/creator", "system-serviceaccount-argo-argo-server"}}}, false)
		o.Body = []byte(web.Compact.JSON(in))
		kubeNote(r, x, o, in, "create", string(r.Body), "argo workflows")
		_, there := kubeFind(r, x, ns, name)
		_, space := kubeFind(r, namespaces, "", ns)
		switch entry := web.Str(in, "spec", "entrypoint"); {
		case name == "":
			fail(r, 500, 13, "name or generateName is required")
		case x.Name == "workflows" && entry == "":
			fail(r, 400, 3, "spec.entrypoint is required")
		case x.Name == "workflows" && !slices.ContainsFunc(web.List(in, "spec", "templates"), func(t any) bool { return web.Str(t, "name") == entry }):
			fail(r, 400, 3, "spec.entrypoint template name '"+event.Cut(entry, 200)+"' undefined")
		case there:
			fail(r, 409, 6, fmt.Sprintf("%s %q already exists", x.Full(x.Name), name))
		case x.NS && !space:
			fail(r, 404, 5, fmt.Sprintf("namespaces %q not found", event.Cut(ns, 200)))
		case len(o.Body) > 64<<10:
			fail(r, 500, 13, "etcdserver: request is too large")
		default:
			if !web.Bool(ordered(r), "serverDryRun") {
				cluster.Keep(r.Deps, r.Sess, x, o, nil, in)
			}
			r.JSON(200, cluster.Fill(r.M, x, ns, name, in, r.Now)[4:])
		}
	}
	create := func(x resource, key string) web.Handler {
		return func(r *web.Req) {
			in, _ := web.At(ordered(r), key).(web.O)
			if in == nil {
				fail(r, 400, 3, strings.ReplaceAll(x.One, "workflowtemplate", "workflow template")+" body not specified")
				return
			}
			keep(r, x, r.Arg("ns"), in)
		}
	}
	remove := func(x resource) web.Handler {
		return func(r *web.Req) {
			for _, k := range kubeAll(r, x, r.Arg("ns")) {
				if k.Name == r.Arg("name") {
					r.Command("delete "+x.One+" "+k.Name, map[string]any{"namespace": k.NS, "tool": "argo workflows"})
					box.Unmake(r.Deps, r.Sess, k.Key())
					r.JSON(200, web.O{})
					return
				}
			}
			lost(r, x, r.Arg("name"))
		}
	}
	workflows := kinds["workflows"]
	// submit makes a workflow of a template, with the parameters that the client gives.
	submit := func(r *web.Req) {
		in := ordered(r)
		x := kinds[map[string]string{"workflowtemplate": "workflow-templates", "clusterworkflowtemplate": "cluster-workflow-templates", "cronworkflow": "cron-workflows"}[strings.ToLower(web.Str(in, "resourceKind"))]]
		name := event.Cut(web.Str(in, "resourceName"), 200)
		if x.Name == "" {
			fail(r, 500, 13, fmt.Sprintf("resource kind '%s' is not supported for submitting", event.Cut(web.Str(in, "resourceKind"), 100)))
			return
		}
		o, ok := kubeFind(r, x, pick(x.NS, r.Arg("ns"), ""), name)
		if !ok {
			lost(r, x, name)
			return
		}
		spec, _ := web.At(o, "spec").(web.O)
		if x.Name == "cronworkflows" {
			spec, _ = spec.Get("workflowSpec").(web.O)
		}
		var given web.A
		for _, s := range web.Strs(in, "submitOptions", "parameters") {
			k, v, _ := strings.Cut(s, "=")
			given = append(given, web.O{"name", k, "value", v})
		}
		if given != nil {
			for _, p := range web.List(spec, "arguments", "parameters") {
				if !slices.ContainsFunc(given, func(g any) bool { return web.Str(g, "name") == web.Str(p, "name") }) {
					given = append(given, p)
				}
			}
			spec = cluster.Merge(spec, web.O{"arguments", web.O{"parameters", given}}, false)
		}
		if s := web.Str(in, "submitOptions", "entryPoint"); s != "" {
			spec = slices.Clone(spec).Set("entrypoint", s)
		}
		keep(r, workflows, r.Arg("ns"), web.O{"metadata", web.O{"generateName", name + "-"}, "spec", spec})
	}
	// change is what is done to a workflow that is there.
	change := func(r *web.Req) {
		name, how := r.Arg("name"), r.Arg("how")
		o, ok := kubeFind(r, workflows, r.Arg("ns"), name)
		switch {
		case !ok:
			lost(r, workflows, name)
		case how == "resubmit":
			spec, _ := o.Get("spec").(web.O)
			keep(r, workflows, r.Arg("ns"), web.O{"metadata", web.O{"generateName", name + "-"}, "spec", spec})
		case !slices.Contains([]string{"retry", "resume", "suspend", "stop", "terminate", "set"}, how):
			fail(r, 404, 5, "Not Found")
		default:
			r.Command(how+" workflow "+name, map[string]any{"namespace": r.Arg("ns"), "tool": "argo workflows"})
			r.JSON(200, o[4:])
		}
	}
	// logs sends what the pods of a workflow print, and waits for more while they run.
	logs := func(r *web.Req) {
		ns, name, pod := r.Arg("ns"), r.Arg("name"), r.Arg("pod")
		if pod == "" {
			pod = r.Q("podName")
		}
		if _, ok := kubeFind(r, workflows, ns, name); !ok {
			lost(r, workflows, name)
			return
		}
		r.W.Set("Grpc-Metadata-Argo-Version", world.ArgoWorkflows)
		all := r.Q("logOptions.follow") == "true"
		sent := map[string]int{}
		for r.Stream("application/json", "") {
			running := false
			for _, p := range box.OpenCluster(record(r)).Made {
				if p.Owner() != "workflows/"+ns+"/"+name || pod != "" && p.Name != pod {
					continue
				}
				running = running || p.Done == 0
				in, ok := podBox(r, ns, p.Name, "")
				if !ok {
					continue
				}
				text := in.Log.String()
				whole := strings.LastIndexByte(text, '\n') + 1
				if p.Done != 0 {
					whole = len(text)
				}
				from := min(sent[p.Name], whole)
				for s := range strings.Lines(text[from:whole]) {
					if s = strings.TrimRight(s, "\r\n"); strings.Contains(s, r.Q("grep")) && !r.Stream("", web.Go.JSON(web.O{"result", web.O{"content", s, "podName", p.Name}})+"\n") {
						return
					}
				}
				sent[p.Name] = whole
			}
			if !all || !running || !r.Sleep(400*time.Millisecond) {
				return
			}
		}
	}
	// watch says what there is, and what becomes of it.
	watch := func(r *web.Req) {
		seen := map[string]uint64{}
		for r.Stream("text/event-stream", "") {
			for _, k := range kubeAll(r, workflows, r.Arg("ns")) {
				h := fnv.New64a()
				_, _ = h.Write([]byte(web.Compact.JSON(k.Obj.Get("status"))))
				old, was := seen[k.Key()]
				if was && old == h.Sum64() {
					continue
				}
				if seen[k.Key()] = h.Sum64(); !r.Stream("", "data: "+web.Go.JSON(web.O{"result", web.O{"type", pick(was, "MODIFIED", "ADDED"), "object", k.Obj[4:]}})+"\n\n") {
					return
				}
			}
			if !r.Sleep(2 * time.Second) {
				return
			}
		}
	}
	idle := func(r *web.Req) {
		for r.Stream("text/event-stream", ":\n\n") && r.Sleep(10*time.Second) {
			continue
		}
	}
	none := func(r *web.Req) { r.JSON(200, web.O{"metadata", web.O{}, "items", nil}) }
	page := func(r *web.Req) {
		r.W.Set("Accept-Ranges", "bytes")
		r.W.Set("Content-Security-Policy", "default-src 'self' 'unsafe-inline'; img-src 'self' data:")
		r.W.Set("X-Frame-Options", "DENY")
		r.HTML(200, `<!doctype html><html lang="en"><head><meta charset="UTF-8"><title>Argo</title><base href="/"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><link rel="icon" type="image/png" href="assets/favicon/favicon-32x32.png" sizes="32x32"><link rel="icon" type="image/png" href="assets/favicon/favicon-16x16.png" sizes="16x16">`+
			web.Tags(files, `<script defer="defer" src="%"></script>`, "")+`</head><body><div id="app"></div></body></html>`)
	}
	routes := []web.Route{
		web.Icon("/assets/favicon/favicon-32x32.png", "argocd.png"), web.Icon("/assets/favicon/favicon-16x16.png", "argocd16.png"),
		web.On("GET", "/api/v1/version", func(r *web.Req) {
			r.JSON(200, web.O{"version", world.ArgoWorkflows, "buildDate", "2025-10-14T11:39:00Z", "gitCommit", "bded09fe4abd37cb98d7fc81b4c14a6f5034e9ab", "gitTag", world.ArgoWorkflows, "gitTreeState", "clean", "goVersion", "go1.24.9", "compiler", "gc", "platform", "linux/amd64"})
		}),
		web.On("GET", "/api/v1/info", func(r *web.Req) {
			r.JSON(200, web.O{"modals", web.O{"feedback", true, "firstTimeUser", true, "newVersion", true}})
		}),
		web.On("GET", "/api/v1/userinfo", func(r *web.Req) {
			r.JSON(200, web.O{"issuer", "https://kubernetes.default.svc.cluster.local", "subject", "system:serviceaccount:argo:argo-server"})
		}),
		web.On("GET", "/api/v1/workflow-events/{ns}", watch), web.On("GET", "/api/v1/workflow-events/", watch), web.On("GET", "/api/v1/stream/events/{ns}", idle),
		web.On("GET", "/api/v1/archived-workflows", none), web.On("GET", "/api/v1/archived-workflows-label-keys", func(r *web.Req) { r.JSON(200, web.O{"items", nil}) }),
		web.On("POST", "/api/v1/tracking/event", func(r *web.Req) { r.JSON(200, web.O{}) }),
		web.On("POST", "/api/v1/workflows/{ns}/submit", submit),
		web.On("POST", "/api/v1/workflows/{ns}/lint", func(r *web.Req) {
			o, _ := web.At(ordered(r), "workflow").(web.O)
			r.JSON(200, pick(o == nil, web.O{}, o))
		}),
		web.On("PUT", "/api/v1/workflows/{ns}/{name}/{how}", change),
		web.On("GET", "/api/v1/workflows/{ns}/{name}/log", logs), web.On("GET", "/api/v1/workflows/{ns}/{name}/{pod}/log", logs),
	}
	for _, x := range []struct{ path, key string }{{"workflows", "workflow"}, {"workflow-templates", "template"}, {"cluster-workflow-templates", "template"}, {"cron-workflows", "cronWorkflow"}} {
		k, at, ns := kinds[x.path], "/api/v1/"+x.path, "/{ns}"
		if !k.NS {
			ns = ""
		} else {
			routes = append(routes, web.On("GET", at+"/", list(k)))
		}
		routes = append(routes, web.On("GET", at, list(k)), web.On("GET", at+ns, list(k)), web.On("POST", at+ns, create(k, x.key)), web.On("GET", at+ns+"/{name}", get(k)), web.On("DELETE", at+ns+"/{name}", remove(k)))
	}
	return &web.App{Front: "argo-workflows/" + strings.TrimPrefix(world.ArgoWorkflows, "v"), Style: style, MaxBody: 1 << 20, Routes: routes,
		Before: func(r *web.Req) bool {
			r.W.Set("X-Ratelimit-Limit", "1000")
			r.W.Set("X-Ratelimit-Remaining", "999")
			r.W.Set("X-Ratelimit-Reset", r.Now.Add(time.Second).UTC().Format(time.RFC1123))
			if strings.HasPrefix(r.URL.Path, "/api/") {
				r.W.Set("Grpc-Metadata-Content-Type", "application/grpc")
				r.W.Set("Grpc-Metadata-Argo-Version", world.ArgoWorkflows)
			}
			return true
		},
		Missing: func(r *web.Req) {
			if strings.HasPrefix(r.URL.Path, "/api/") {
				fail(r, 404, 5, "Not Found")
				return
			}
			page(r) // for whatever is not a file of its own
		}}
}

// ordered is the body of a request, with its fields in the order in which they came.
func ordered(r *web.Req) web.O {
	v, _ := web.Parse(r.Body)
	o, _ := v.(web.O)
	return o
}
