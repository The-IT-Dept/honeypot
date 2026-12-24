package cloud

import (
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/svc"
)

func init() {
	web.Register("argocd", argocd)       // 8080 or 80
	web.Register("portainer", portainer) // 9000 or 9443
}

func argocd(svc.Deps) *web.App {
	style := web.GoHTTP
	style.JSON = web.Go
	const version = "v3.1.8+becb020"
	in := func(r *web.Req) bool {
		c, err := r.Cookie("argocd.token")
		return r.Key() != "" || err == nil && c.Value != ""
	}
	user := func(do web.Handler) web.Handler {
		return func(r *web.Req) {
			if !in(r) {
				r.JSON(401, web.O{"error", "no session information", "code", 16, "message", "no session information"})
				return
			}
			do(r)
		}
	}
	apps := func(r *web.Req) web.A {
		l := web.A{}
		for _, a := range [][2]string{{"embed", "inference"}, {"gpu-operator", "gpu-operator"}, {"monitoring", "monitoring"}} {
			l = append(l, web.O{"metadata", web.O{"name", a[0], "namespace", "argocd", "uid", r.M.Seed.UUID("argocd/" + a[0]), "creationTimestamp", r.M.Installed.Add(28 * time.Hour).UTC().Format(time.RFC3339)}, "spec", web.O{"source", web.O{"repoURL", "https://git." + r.M.Domain + "/platform/deploy.git", "path", "apps/" + a[0], "targetRevision", "main"}, "destination", web.O{"server", "https://kubernetes.default.svc", "namespace", a[1]}, "project", "default"}, "status", web.O{"sync", web.O{"status", "Synced", "revision", r.M.Seed.Hex("argocd/revision", 40)}, "health", web.O{"status", "Healthy"}}})
		}
		return l
	}
	ui := func(r *web.Req) {
		r.W.Set("Content-Security-Policy", "frame-ancestors 'self';")
		r.W.Set("X-Frame-Options", "sameorigin")
		r.W.Set("X-Xss-Protection", "1")
		r.HTML(200, `<!doctype html><html lang="en"><head><meta charset="UTF-8"><title>Argo CD</title><base href="/"><meta name="viewport" content="width=device-width,initial-scale=1"><link rel="icon" type="image/png" href="assets/favicon/favicon-32x32.png" sizes="32x32"/><link href="assets/fonts.css" rel="stylesheet"><script defer="defer" src="main.`+r.M.Seed.Hex("argocd/js", 20)+`.js"></script></head><body><noscript><p>Your browser does not support JavaScript. Please enable JavaScript to view the site.</p></noscript><div id="app"></div></body></html>`)
	}
	return &web.App{Style: style, MaxBody: 1 << 20,
		Missing: func(r *web.Req) {
			if strings.HasPrefix(r.URL.Path, "/api/") {
				r.JSON(404, web.O{"code", 5, "message", "Not Found", "details", web.A{}})
				return
			}
			ui(r)
		},
		Routes: []web.Route{
			web.On("GET", "/healthz", func(r *web.Req) { r.Text(200, "ok") }),
			web.On("GET", "/api/version", func(r *web.Req) {
				o := web.O{"Version", version}
				if in(r) {
					o = o.With("BuildDate", "2025-09-30T15:33:46Z", "GitCommit", "becb020064fe9be5381bf6e5818ff8587ca8f377", "GitTreeState", "clean", "GoVersion", "go1.24.6", "Compiler", "gc", "Platform", "linux/amd64", "HelmVersion", "v3.18.4+gd80839c", "KubectlVersion", "v0.33.1")
				}
				r.JSON(200, o)
			}),
			web.On("GET", "/api/v1/settings", func(r *web.Req) {
				r.JSON(200, web.O{"appLabelKey", "app.kubernetes.io/instance", "resourceOverrides", web.O{}, "url", "https://argocd." + r.M.Domain, "statusBadgeEnabled", false, "googleAnalytics", web.O{}, "help", web.O{}, "userLoginsDisabled", false, "kustomizeVersions", nil, "execEnabled", true, "controllerNamespace", "argocd"})
			}),
			web.On("POST", "/api/v1/session", func(r *web.Req) {
				u, p := web.Str(r.In(), "username"), web.Str(r.In(), "password")
				r.Login(u, p, "argocd")
				t := r.JWT(web.O{"iss", "argocd", "sub", event.Cut(u, 100) + ":login", "exp", r.Now.Add(24 * time.Hour).Unix(), "nbf", r.Now.Unix(), "iat", r.Now.Unix(), "jti", web.UUID()})
				r.W.Set("Set-Cookie", "argocd.token="+t+"; path=/; SameSite=lax; httpOnly")
				r.JSON(200, web.O{"token", t})
			}),
			web.On("GET", "/api/v1/session/userinfo", func(r *web.Req) {
				r.JSON(200, pick(in(r), web.O{"loggedIn", true, "username", "admin", "iss", "argocd"}, web.O{}))
			}),
			web.On("GET", "/api/v1/applications", user(func(r *web.Req) {
				r.JSON(200, web.O{"metadata", web.O{"resourceVersion", kubeRev(r.M, r.Now)}, "items", apps(r)})
			})),
			web.On("GET", "/api/v1/clusters", user(func(r *web.Req) {
				r.JSON(200, web.O{"metadata", web.O{}, "items", web.A{web.O{"server", "https://kubernetes.default.svc", "name", "in-cluster", "config", web.O{"tlsClientConfig", web.O{"insecure", false}}, "serverVersion", "1.34"}}})
			})),
			web.On("GET", "/api/v1/repositories", user(func(r *web.Req) {
				r.JSON(200, web.O{"metadata", web.O{}, "items", web.A{web.O{"repo", "https://git." + r.M.Domain + "/platform/deploy.git", "username", "deploy", "connectionState", web.O{"status", "Successful", "message", ""}, "type", "git"}}})
			})),
			web.On("POST", "/api/v1/applications", user(func(r *web.Req) {
				r.Log(event.Event{Kind: containerRun, Command: "create application " + event.Cut(web.Str(r.In(), "metadata", "name"), 200), Data: map[string]any{"manifest": string(r.Body), "tool": "argocd", "escape": false}})
				r.Raw(200, string(r.Body))
			})),
		}}
}

func portainer(d svc.Deps) *web.App {
	engine := docker(d)
	engine.Headers = nil
	style := web.GoHTTP
	const version = "2.33.3"
	user := func(do web.Handler) web.Handler {
		return func(r *web.Req) {
			c, err := r.Cookie("portainer_api_key")
			if r.Key() == "" && (err != nil || c.Value == "") {
				r.JSON(401, web.O{"message", "A valid authorization token is missing", "details", "A valid authorization token is missing"})
				return
			}
			do(r)
		}
	}
	endpoint := func(r *web.Req) web.O {
		return web.O{"Id", 1, "Name", "local", "Type", 1, "URL", "unix:///var/run/docker.sock", "GroupId", 1, "PublicURL", "", "TLSConfig", web.O{"TLS", false, "TLSSkipVerify", false}, "Status", 1, "Snapshots", web.A{web.O{"Time", r.Now.Add(-3 * time.Minute).Unix(), "DockerVersion", r.M.Versions.Docker, "Swarm", false, "TotalCPU", r.M.CPUs, "RunningContainerCount", 2, "StoppedContainerCount", 1, "ImageCount", 4}}}
	}
	ui := func(r *web.Req) {
		r.HTML(200, `<!doctype html><html lang="en" ng-app="portainer" ng-strict-di data-edition="CE"><head><meta charset="utf-8"/><title>Portainer</title><meta name="description" content=""/><meta name="author" content="Portainer.io"/><base id="base"/><script defer="defer" src="main.`+r.M.Seed.Hex("portainer/js", 20)+`.js"></script></head><body ng-controller="MainController"><div id="page-wrapper"></div></body></html>`)
	}
	return &web.App{Style: style, MaxBody: 2 << 20,
		Headers: [][2]string{{"X-Content-Type-Options", "nosniff"}, {"X-Xss-Protection", "1; mode=block"}},
		Missing: func(r *web.Req) {
			if strings.HasPrefix(r.URL.Path, "/api/") {
				r.Text(404, "404 page not found\n")
				return
			}
			ui(r)
		},
		Routes: []web.Route{
			web.On("GET", "/api/status", func(r *web.Req) {
				r.JSON(200, web.O{"Version", version, "InstanceID", r.M.Seed.UUID("portainer")})
			}),
			web.On("GET", "/api/system/status", func(r *web.Req) {
				r.JSON(200, web.O{"Version", version, "InstanceID", r.M.Seed.UUID("portainer")})
			}),
			web.On("GET", "/api/settings/public", func(r *web.Req) {
				r.JSON(200, web.O{"LogoURL", "", "OAuthLoginURI", "", "OAuthLogoutURI", "", "AuthenticationMethod", 1, "RequiredPasswordLength", 12, "EnableTelemetry", false, "TeamSync", false})
			}),
			web.On("GET", "/api/users/admin/check", func(r *web.Req) { r.W.WriteHeader(204) }),
			web.On("POST", "/api/users/admin/init", func(r *web.Req) {
				r.Login(web.Str(r.In(), "username")+web.Str(r.In(), "Username"), web.Str(r.In(), "password")+web.Str(r.In(), "Password"), "portainer init")
				r.JSON(409, web.O{"message", "Unable to create administrator user", "details", "An administrator user already exists"})
			}),
			web.On("POST", "/api/auth", func(r *web.Req) {
				u := web.Str(r.In(), "username") + web.Str(r.In(), "Username")
				r.Login(u, web.Str(r.In(), "password")+web.Str(r.In(), "Password"), "portainer")
				t := r.JWT(web.O{"id", 1, "username", event.Cut(u, 100), "role", 1, "scope", "default", "forceChangePassword", false, "exp", r.Now.Add(8 * time.Hour).Unix(), "iat", r.Now.Unix(), "jti", web.UUID()})
				r.JSON(200, web.O{"jwt", t})
			}),
			web.On("GET", "/api/users", user(func(r *web.Req) {
				r.JSON(200, web.A{web.O{"Id", 1, "Username", "admin", "Role", 1, "EndpointAuthorizations", nil, "UseCache", true}})
			})),
			web.On("GET", "/api/endpoints", user(func(r *web.Req) { r.JSON(200, web.A{endpoint(r)}) })),
			web.On("GET", "/api/endpoints/{id}", user(func(r *web.Req) { r.JSON(200, endpoint(r)) })),
			web.On("", "/api/endpoints/{id}/docker/{path...}", user(func(r *web.Req) { engine.Handle(r, "/"+strings.TrimPrefix(r.Arg("path"), "/")) })),
			web.On("POST", "/api/stacks/{x...}", user(func(r *web.Req) {
				r.Log(event.Event{Kind: containerRun, Command: "deploy stack", Data: map[string]any{"manifest": string(r.Body), "tool": "portainer", "escape": strings.Contains(string(r.Body), "privileged: true")}})
				r.JSON(200, web.O{"Id", 1, "Name", event.Cut(web.Str(r.In(), "name")+web.Str(r.In(), "Name"), 100), "Type", 2, "EndpointId", 1, "Status", 1})
			})),
		}}
}
