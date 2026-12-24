package cloud

import (
	"cmp"
	"encoding/base64"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/story"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

func init() { web.Register("argocd", argocd) } // 8080 or 80

// Before 3.1.2 anybody with a token that may read a project got the passwords of its repositories (CVE-2025-55190).
const argoVersion = "3.1.1"

// argoApp is an application that a source made, or one of ours that it changed. A sync with manifests of the client's
// own (argocd app sync --local) puts them in the cluster; nothing is fetched from a repository.
type argoApp struct {
	name, ns  string
	spec      web.O
	at        time.Time
	synced    time.Time
	resources []kobj
	texts     []string
	foreign   bool // from a repository that nobody here can reach
}

type argoState struct {
	mu    sync.Mutex
	apps  []*argoApp
	repos web.A
}

func argocd(d svc.Deps) *web.App {
	style := web.GoHTTP
	style.JSON = web.Go
	style.Types = [][2]string{{".css", "text/css; charset=utf-8"}}
	files := web.Bundle("argocd", argoVersion)
	store := &web.PerSource[argoState]{Max: 128}
	fail := func(r *web.Req, code, grpc int, msg string) {
		r.JSON(code, web.O{"error", msg, "code", grpc, "message", msg})
	}
	in := func(r *web.Req) bool { return r.Token(r.Bearer("argocd.token")) }
	user := func(do web.Handler) web.Handler {
		return func(r *web.Req) {
			switch {
			case r.Bearer("argocd.token") == "":
				fail(r, 401, 16, "no session information")
			case !in(r):
				fail(r, 401, 16, "invalid session: "+pick(strings.Count(r.Bearer("argocd.token"), ".") == 2, "token signature is invalid: signature is invalid", "token is malformed: token contains an invalid number of segments"))
			default:
				do(r)
			}
		}
	}
	list := func(r *web.Req, l web.A) {
		r.JSON(200, web.O{"metadata", web.O{"resourceVersion", kubeRev(r.M, r.Now)}, "items", l})
	}
	apps := func(r *web.Req) []*argoApp {
		s := store.For(r)
		if len(s.apps) == 0 {
			s.apps = argoOurs(r)
		}
		return s.apps
	}
	// one is a route to an application.
	one := func(do func(*web.Req, *argoState, *argoApp)) web.Handler {
		return user(func(r *web.Req) {
			s := store.For(r)
			s.mu.Lock()
			defer s.mu.Unlock()
			for _, a := range apps(r) {
				if a.name == r.Arg("app") {
					do(r, s, a)
					return
				}
			}
			fail(r, 403, 7, "permission denied") // what the real one says of an application that is not there, so as not to tell
		})
	}
	project := func(r *web.Req) web.O {
		return web.O{"metadata", web.O{"name", "default", "namespace", "argocd", "uid", r.M.Seed.UUID("argocd/project"), "resourceVersion", "1041", "generation", 1, "creationTimestamp", kubeStamp(r.M.Installed.Add(27 * time.Hour))},
			"spec", web.O{"sourceRepos", web.A{"*"}, "destinations", web.A{web.O{"server", "*", "namespace", "*"}}, "clusterResourceWhitelist", web.A{web.O{"group", "*", "kind", "*"}}}, "status", web.O{}}
	}
	cluster := func(r *web.Req) web.O {
		return web.O{"server", "https://kubernetes.default.svc", "name", "in-cluster", "config", web.O{"tlsClientConfig", web.O{"insecure", false}}, "connectionState", web.O{"status", "Successful", "message", "", "attemptedAt", kubeStamp(r.Now.Add(-time.Minute))}, "serverVersion", strings.TrimSuffix(strings.TrimPrefix(kubeVersion, "v"), kubeVersion[strings.LastIndexByte(kubeVersion, '.'):]), "info", web.O{"connectionState", web.O{"status", "Successful", "message", "", "attemptedAt", kubeStamp(r.Now.Add(-time.Minute))}, "serverVersion", "1.34", "cacheInfo", web.O{"resourcesCount", 214, "apisCount", 61, "lastCacheSyncTime", kubeStamp(r.Now.Add(-4 * time.Minute))}, "applicationsCount", 3}}
	}
	repos := func(r *web.Req, secret bool) web.A {
		o := web.O{"repo", argoRepo(r.M), "username", "deploy"}
		if secret {
			o = o.With("password", world.Bait(r.M).GitLab)
		}
		s := store.For(r)
		s.mu.Lock()
		defer s.mu.Unlock()
		return append(web.A{o.With("connectionState", web.O{"status", "Successful", "message", "", "attemptedAt", kubeStamp(r.Now.Add(-2 * time.Minute))}, "type", "git", "project", "default")}, s.repos...)
	}
	put := func(r *web.Req) {
		name := event.Cut(web.Str(r.In(), "metadata", "name"), 200)
		v, _ := web.Parse(r.Body)
		spec, _ := web.At(v, "spec").(web.O)
		link := event.Cut(web.Str(spec, "source", "repoURL"), 2000)
		r.Log(event.Event{Kind: containerRun, Command: "create application " + name, URL: link, Data: map[string]any{"manifest": string(r.Body), "tool": "argocd", "escape": false}})
		if name == "" || spec == nil {
			fail(r, 400, 3, "application spec for "+name+" is invalid: InvalidSpecError: spec.source.repoURL and either spec.source.path or spec.source.chart are required")
			return
		}
		s := store.For(r)
		s.mu.Lock()
		defer s.mu.Unlock()
		a := &argoApp{name: name, ns: event.Cut(cmp.Or(web.Str(spec, "destination", "namespace"), "default"), 63), at: r.Now, spec: spec, foreign: link != argoRepo(r.M)}
		if len(web.Compact.JSON(spec)) > 16<<10 {
			a.spec = web.O{"project", "default"}
		}
		all := slices.DeleteFunc(slices.Clone(apps(r)), func(x *argoApp) bool { return x.name == name })
		if s.apps = append(all, a); len(s.apps) > 32 {
			s.apps = s.apps[1:]
		}
		r.JSON(200, argoJSON(r, a))
	}
	sync := func(r *web.Req, _ *argoState, a *argoApp) {
		v, _ := web.Parse(r.Body)
		r.Command("sync application "+a.name, map[string]any{"request": event.Cut(string(r.Body), 32<<10)})
		for _, m := range web.List(v, "manifests")[:min(len(web.List(v, "manifests")), 32)] {
			text, _ := m.(string)
			if k, ok := argoApply(r, a, text); ok {
				a.resources = append(slices.DeleteFunc(a.resources, func(x kobj) bool { return x.key() == k.key() }), k)
				a.texts = append(a.texts, event.Cut(text, 16<<10))
				a.foreign = false
			}
		}
		if len(a.resources) > 64 {
			a.resources, a.texts = a.resources[:64], nil
		}
		a.synced = r.Now
		r.JSON(200, argoJSON(r, a).With("operation", web.O{"sync", web.O{"revision", argoRevision(r, a), "syncStrategy", web.O{"hook", web.O{}}}, "initiatedBy", web.O{"username", "admin"}}))
	}
	page := func(r *web.Req) {
		r.W.Set("Accept-Ranges", "bytes")
		r.W.Set("Content-Security-Policy", "frame-ancestors 'self';")
		r.W.Set("Vary", "Accept-Encoding")
		r.W.Set("X-Frame-Options", "sameorigin")
		r.W.Set("X-Xss-Protection", "1")
		r.HTML(200, `<!doctype html><html lang="en"><head><meta charset="UTF-8"><title>Argo CD</title><base href="/"><meta name="viewport" content="width=device-width,initial-scale=1"><link rel="icon" type="image/png" href="assets/favicon/favicon-32x32.png" sizes="32x32"/><link rel="icon" type="image/png" href="assets/favicon/favicon-16x16.png" sizes="16x16"/><link href="assets/fonts.css" rel="stylesheet">`+
			web.Tags(files, `<script defer="defer" src="%"></script>`, "")+`</head><body><noscript><p>Your browser does not support JavaScript. Please enable JavaScript to view the site. Alternatively, Argo CD can be used with the <a href="https://argoproj.github.io/argo-cd/cli_installation/">Argo CD CLI</a>.</p></noscript><div id="app"></div></body><script defer="defer" src="extensions.js"></script></html>`)
	}
	return &web.App{Style: style, MaxBody: 1 << 20,
		Missing: func(r *web.Req) {
			switch {
			case strings.HasPrefix(r.URL.Path, "/api/"):
				r.JSON(404, web.O{"code", 5, "message", "Not Found", "details", web.A{}})
			case strings.Contains(r.Header.Get("Accept"), "text/html") || r.URL.Path == "/":
				page(r)
			default:
				r.Text(404, "404 page not found\n")
			}
		},
		Routes: append(web.Assets("/", files, web.Front{Title: "Argo CD", Colour: "#e96d76", Login: "/api/v1/session", Token: "token", Body: web.O{"username", "{user}", "password", "{pass}"}, User: "Username", Pass: "Password", Button: "Sign In", Wrong: "Invalid username or password", Check: "/api/v1/applications",
			Tabs: []web.Tab{{Name: "Applications", Path: "/api/v1/applications", At: "items", Cols: []string{"metadata.name", "status.health.status", "status.sync.status", "spec.source.repoURL", "spec.destination.namespace"}}, {Name: "Repositories", Path: "/api/v1/repositories", At: "items", Cols: []string{"repo", "username", "connectionState.status"}}, {Name: "Clusters", Path: "/api/v1/clusters", At: "items", Cols: []string{"name", "server", "serverVersion"}}, {Name: "Projects", Path: "/api/v1/projects", At: "items", Cols: []string{"metadata.name", "spec.sourceRepos"}}}}),
			web.Icon("/assets/favicon/favicon-32x32.png", "argocd.png"), web.Icon("/assets/favicon/favicon-16x16.png", "argocd16.png"), web.File("/assets/fonts.css", ":root{}\n"), web.File("/extensions.js", ""),
			web.On("GET", "/healthz", func(r *web.Req) { r.Text(200, "ok") }),
			web.On("GET", "/api/version", func(r *web.Req) {
				o := web.O{"Version", "v" + argoVersion + "+fa342d1"}
				if in(r) {
					o = o.With("BuildDate", "2025-08-25T15:05:41Z", "GitCommit", "fa342d153e0e7942938256aea491a68439a53c44", "GitTreeState", "clean", "GoVersion", "go1.24.6", "Compiler", "gc", "Platform", "linux/amd64", "KustomizeVersion", "v5.7.0 2025-06-28T07:00:07Z", "HelmVersion", "v3.18.4+gd80839c", "KubectlVersion", "v0.33.1", "JsonnetVersion", "v0.21.0")
				}
				r.JSON(200, o)
			}),
			web.On("GET", "/api/v1/settings", func(r *web.Req) {
				r.JSON(200, web.O{"url", "https://argocd." + r.M.Domain, "statusBadgeEnabled", false, "googleAnalytics", web.O{}, "help", web.O{}, "userLoginsDisabled", false, "kustomizeVersions", nil, "appLabelKey", "app.kubernetes.io/instance", "resourceOverrides", web.O{}, "execEnabled", false, "controllerNamespace", "argocd", "appsInAnyNamespaceEnabled", false})
			}),
			web.On("POST", "/api/v1/session", func(r *web.Req) {
				u := web.Str(r.In(), "username")
				if !r.Login(u, web.Str(r.In(), "password"), "argocd", "admin") {
					fail(r, 401, 16, "Invalid username or password")
					return
				}
				t := r.JWT(web.O{"iss", "argocd", "sub", event.Cut(u, 100) + ":login", "exp", r.Now.Add(24 * time.Hour).Unix(), "nbf", r.Now.Unix(), "iat", r.Now.Unix(), "jti", web.UUID()})
				r.W.Set("Set-Cookie", "argocd.token="+t+"; path=/; SameSite=lax; httpOnly")
				r.JSON(200, web.O{"token", t})
			}),
			web.On("DELETE", "/api/v1/session", func(r *web.Req) {
				r.W.Set("Set-Cookie", "argocd.token=; path=/; SameSite=lax; httpOnly")
				r.JSON(200, web.O{})
			}),
			web.On("GET", "/api/v1/session/userinfo", func(r *web.Req) {
				r.JSON(200, pick(in(r), web.O{"loggedIn", true, "username", "admin", "iss", "argocd"}, web.O{}))
			}),
			web.On("GET", "/api/v1/account", user(func(r *web.Req) {
				r.JSON(200, web.O{"items", web.A{web.O{"name", "admin", "enabled", true, "capabilities", web.A{"login"}, "tokens", nil}}})
			})),
			web.On("GET", "/api/v1/account/can-i/{x...}", user(func(r *web.Req) { r.JSON(200, web.O{"value", "yes"}) })),
			web.On("GET", "/api/v1/projects", user(func(r *web.Req) { list(r, web.A{project(r)}) })),
			web.On("GET", "/api/v1/projects/{name}", user(func(r *web.Req) {
				if r.Arg("name") != "default" {
					fail(r, 404, 5, "appprojects.argoproj.io \""+event.Cut(r.Arg("name"), 100)+"\" not found")
					return
				}
				r.JSON(200, project(r))
			})),
			web.On("GET", "/api/v1/projects/{name}/detailed", user(func(r *web.Req) {
				if r.Arg("name") != "default" {
					fail(r, 404, 5, "appprojects.argoproj.io \""+event.Cut(r.Arg("name"), 100)+"\" not found")
					return
				}
				r.Command("read project default with its repositories", nil)
				r.JSON(200, web.O{"globalProjects", nil, "project", project(r), "repositories", repos(r, true), "clusters", web.A{cluster(r)}})
			})),
			web.On("GET", "/api/v1/clusters", user(func(r *web.Req) { r.JSON(200, web.O{"metadata", web.O{}, "items", web.A{cluster(r)}}) })),
			web.On("GET", "/api/v1/repositories", user(func(r *web.Req) { r.JSON(200, web.O{"metadata", web.O{}, "items", repos(r, false)}) })),
			web.On("POST", "/api/v1/repositories", user(func(r *web.Req) {
				link := event.Cut(web.Str(r.In(), "repo"), 1000)
				r.Log(event.Event{Kind: event.Download, URL: link, Data: map[string]any{"outcome": "refused", "tool": "argocd", "request": event.Cut(string(r.Body), 8<<10)}})
				fail(r, 400, 3, "error testing repository connectivity: Get \""+event.Cut(link, 300)+"/info/refs?service=git-upload-pack\": dial tcp: i/o timeout")
			})),
			web.On("GET", "/api/v1/applications", user(func(r *web.Req) {
				s, l := store.For(r), web.A{}
				s.mu.Lock()
				defer s.mu.Unlock()
				for _, a := range apps(r) {
					l = append(l, argoJSON(r, a))
				}
				list(r, l)
			})),
			web.On("POST", "/api/v1/applications", user(put)),
			web.On("GET", "/api/v1/applications/{app}", one(func(r *web.Req, _ *argoState, a *argoApp) { r.JSON(200, argoJSON(r, a)) })),
			web.On("PUT", "/api/v1/applications/{app}", user(put)),
			web.On("DELETE", "/api/v1/applications/{app}", one(func(r *web.Req, s *argoState, a *argoApp) {
				r.Command("delete application "+a.name, nil)
				for _, k := range a.resources {
					box.Unmake(r.Deps, r.Sess, k.key())
				}
				s.apps = slices.DeleteFunc(slices.Clone(s.apps), func(x *argoApp) bool { return x == a })
				r.JSON(200, web.O{})
			})),
			web.On("POST", "/api/v1/applications/{app}/sync", one(sync)),
			web.On("GET", "/api/v1/applications/{app}/resource-tree", one(func(r *web.Req, _ *argoState, a *argoApp) {
				l := web.A{}
				for _, k := range a.resources {
					l = append(l, web.O{"version", "v1", "kind", argoKind(k.res), "namespace", k.ns, "name", k.name, "uid", r.M.Seed.UUID("kube/uid/" + k.key()), "resourceVersion", kubeRev(r.M, r.Now), "health", web.O{"status", "Healthy"}, "createdAt", kubeStamp(a.at)})
				}
				r.JSON(200, web.O{"nodes", l})
			})),
			web.On("GET", "/api/v1/applications/{app}/managed-resources", one(func(r *web.Req, _ *argoState, a *argoApp) {
				l := web.A{}
				for _, k := range a.resources {
					text := web.Compact.JSON(k.obj)
					l = append(l, web.O{"kind", argoKind(k.res), "namespace", k.ns, "name", k.name, "targetState", text, "liveState", text})
				}
				r.JSON(200, web.O{"items", l})
			})),
			web.On("GET", "/api/v1/applications/{app}/manifests", one(func(r *web.Req, _ *argoState, a *argoApp) {
				if a.foreign {
					fail(r, 500, 2, argoLost(a))
					return
				}
				l := web.A{}
				for _, k := range a.resources {
					l = append(l, web.Compact.JSON(k.obj))
				}
				r.JSON(200, web.O{"manifests", l, "revision", argoRevision(r, a), "sourceType", "Directory"})
			})),
		)}
}

func kubeStamp(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// argoRepo is where our own applications come from.
func argoRepo(m *identity.Machine) string {
	return "https://" + m.Story.FQDN(m.Story.Host("git")) + "/" + m.Story.Name(story.Repository, "deploy") + ".git"
}

func argoLost(a *argoApp) string {
	return "Failed to load target state: failed to generate manifest for source 1 of 1: rpc error: code = Unknown desc = failed to list refs: Get \"" + event.Cut(web.Str(a.spec, "source", "repoURL"), 300) + "/info/refs?service=git-upload-pack\": dial tcp: i/o timeout"
}

func argoRevision(r *web.Req, a *argoApp) string {
	if a.foreign {
		return ""
	}
	return r.M.Seed.Hex("argocd/head", 40) // a commit in a repository of the company's own
}

func argoKind(name string) string {
	for _, x := range resources {
		if x.name == name {
			return x.kind
		}
	}
	return name
}

// argoOurs are the applications that the cluster itself runs, with what they have in it.
func argoOurs(r *web.Req) (l []*argoApp) {
	for i, ns := range []string{world.ServingOf(r.M).Namespace, "gpu-operator", "kube-system"} {
		a := &argoApp{ns: ns, at: r.M.Installed.Add(time.Duration(28+i) * time.Hour)}
		for _, x := range []string{"deployments", "daemonsets", "services"} {
			k, _ := find(pick(x == "services", "", "apps"), x)
			a.resources = append(a.resources, kubeAll(r, k, ns)...)
		}
		if a.name = ns; len(a.resources) > 0 && i == 0 {
			a.name = a.resources[0].name
		}
		a.synced = a.at
		a.spec = web.O{"source", web.O{"repoURL", argoRepo(r.M), "path", "apps/" + a.name, "targetRevision", "main"}, "destination", web.O{"server", "https://kubernetes.default.svc", "namespace", ns}, "project", "default"}
		l = append(l, a)
	}
	return l
}

// argoJSON is an application with its status.
func argoJSON(r *web.Req, a *argoApp) web.O {
	status := web.O{"sync", web.O{"status", "OutOfSync", "comparedTo", web.O{"source", a.spec.Get("source"), "destination", a.spec.Get("destination")}, "revision", argoRevision(r, a)}, "health", web.O{"status", "Missing"}}
	switch {
	case a.foreign:
		status = web.O{"sync", web.O{"status", "Unknown", "comparedTo", web.O{"source", a.spec.Get("source"), "destination", a.spec.Get("destination")}}, "health", web.O{"status", "Healthy"},
			"conditions", web.A{web.O{"type", "ComparisonError", "message", argoLost(a), "lastTransitionTime", kubeStamp(a.at)}}}
	case !a.synced.IsZero():
		status = status.Set("sync", web.O{"status", "Synced", "comparedTo", web.O{"source", a.spec.Get("source"), "destination", a.spec.Get("destination")}, "revision", argoRevision(r, a)}).Set("health", web.O{"status", "Healthy"})
	}
	var l web.A
	for _, k := range a.resources {
		l = append(l, web.O{"version", "v1", "kind", argoKind(k.res), "namespace", k.ns, "name", k.name, "status", "Synced", "health", web.O{"status", "Healthy"}})
	}
	if l != nil {
		status = append(web.O{"resources", l}, status...)
	}
	return web.O{"metadata", web.O{"name", a.name, "namespace", "argocd", "uid", r.M.Seed.UUID("argocd/" + a.name), "resourceVersion", kubeRev(r.M, r.Now), "generation", 1, "creationTimestamp", kubeStamp(a.at)}, "spec", a.spec, "status", status.With("reconciledAt", kubeStamp(r.Now.Add(-40*time.Second)), "sourceType", "Directory")}
}

// argoApply puts one manifest in the cluster, which runs it as it would one from kubectl.
func argoApply(r *web.Req, a *argoApp, text string) (k kobj, ok bool) {
	if b, err := base64.StdEncoding.DecodeString(text); err == nil && len(b) > 0 && b[0] == '{' {
		text = string(b)
	}
	v, _ := web.Parse([]byte(text))
	in, _ := v.(web.O)
	i := slices.IndexFunc(resources, func(x resource) bool { return x.kind == web.Str(in, "kind") })
	name := event.Cut(web.Str(in, "metadata", "name"), 253)
	if i < 0 || name == "" || len(text) > 64<<10 {
		return k, false
	}
	x, ns := resources[i], event.Cut(cmp.Or(web.Str(in, "metadata", "namespace"), a.ns), 63)
	if !x.ns {
		ns = ""
	}
	o := box.Object{Kind: x.name, NS: ns, Name: name, At: r.Now.Unix(), Body: []byte(web.Compact.JSON(in))}
	if spec := podSpec(in); spec != nil {
		command, image, why := workload(o, spec)
		logRun(r, command, why, map[string]any{"image": image, "kind": x.kind, "namespace": ns, "name": name, "manifest": text, "tool": "argocd"})
	} else {
		r.Command(fmt.Sprintf("apply %s %s", x.one, name), map[string]any{"namespace": ns, "manifest": text, "tool": "argocd"})
	}
	box.Apply(r.Deps, r.Sess, o)
	return kobj{x.name, ns, name, in}, true
}
