package cloud

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"go.yaml.in/yaml/v3"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

func init() { web.Register("portainer", portainer) } // 9000 or 9443

const portainerVersion = "2.33.3"

// stack is a compose file that a source deployed.
type stack struct {
	id         int
	name, text string
	stopped    bool
	at, change time.Time
	names      []string // of its containers
}

// portainerState is what a source made in Portainer, apart from what is in Docker.
type portainerState struct {
	mu     sync.Mutex
	stacks []*stack
	users  []string
	keys   web.A
	last   int
}

// The texts are those of a real 2.33.3, asked on an empty installation. What a stack looks like in it is from memory.
func portainer(d svc.Deps) *web.App {
	api := docker(d)
	api.Headers = nil
	store := &web.PerSource[portainerState]{Max: 128}
	files := web.Bundle("portainer", portainerVersion)
	fail := func(r *web.Req, code int, msg, details string) {
		r.JSON(code, web.O{"message", msg, "details", details})
	}
	send := func(r *web.Req, v any) {
		r.W.Set("X-Csrf-Token", "")
		r.JSON(200, v)
	}
	nothing := func(r *web.Req) {
		r.W.Set("X-Csrf-Token", "")
		r.W.WriteHeader(204)
	}
	lost := func(r *web.Req, what, bucket, key string) {
		fail(r, 404, "Unable to find "+what+" with the specified identifier inside the database", "Object not found inside the database (bucket="+bucket+", key="+event.Cut(key, 20)+")")
	}
	user := func(do web.Handler) web.Handler {
		return func(r *web.Req) {
			t := r.Bearer("portainer_api_key")
			switch {
			case t == "":
				fail(r, 401, "A valid authorization token is missing", "Unauthorized")
			case !r.Token(t):
				fail(r, 401, "Invalid JWT token", "Unauthorized")
			default:
				do(r)
			}
		}
	}
	// on is user for a path with an environment in it, of which there is one.
	on := func(id func(*web.Req) string, do web.Handler) web.Handler {
		return user(func(r *web.Req) {
			if s := id(r); s != "1" {
				lost(r, "an environment", "endpoints", s)
				return
			}
			do(r)
		})
	}
	inPath := func(r *web.Req) string { return r.Arg("id") }
	inQuery := func(r *web.Req) string { return r.Q("endpointId") }
	list := func(v ...any) web.Handler { return user(func(r *web.Req) { send(r, v) }) }
	endpoint := func(r *web.Req) web.O {
		e := engines.For(r)
		s := store.For(r)
		s.mu.Lock()
		stacks := len(s.stacks)
		s.mu.Unlock()
		up, all := 0, e.list(r)
		for _, c := range all {
			if c.Finished.IsZero() {
				up++
			}
		}
		snap := web.O{"Time", r.Now.Add(-3 * time.Minute).Unix(), "DockerVersion", r.M.Versions.Docker, "Swarm", false, "TotalCPU", r.M.CPUs, "TotalMemory", telemetry.MemoryAt(r.M, r.Now).Total << 10, "ContainerCount", len(all), "RunningContainerCount", up, "HealthyContainerCount", 0, "UnhealthyContainerCount", 0, "StoppedContainerCount", len(all) - up, "VolumeCount", len(box.OpenDocker(r.FS().Overlay()).Volumes), "ImageCount", len(e.images(r)), "ServiceCount", 0, "StackCount", stacks, "NodeCount", 1}
		return web.O{"Id", 1, "Name", "local", "Type", 1, "ContainerEngine", "docker", "URL", "unix:///var/run/docker.sock", "GroupId", 1, "PublicURL", "", "Gpus", web.A{}, "TLSConfig", web.O{"TLS", false, "TLSSkipVerify", false}, "AzureCredentials", web.O{"ApplicationID", "", "TenantID", "", "AuthenticationKey", ""}, "TagIds", web.A{}, "Status", 1, "Snapshots", web.A{snap}, "UserAccessPolicies", web.O{}, "TeamAccessPolicies", web.O{},
			"EdgeCheckinInterval", 5, "ComposeSyntaxMaxVersion", "3.9", "SecuritySettings", web.O{"allowBindMountsForRegularUsers", true, "allowPrivilegedModeForRegularUsers", true, "allowVolumeBrowserForRegularUsers", false, "allowHostNamespaceForRegularUsers", true, "allowDeviceMappingForRegularUsers", true, "allowStackManagementForRegularUsers", true, "allowSysctlSettingForRegularUsers", true, "allowContainerCapabilitiesForRegularUsers", true, "enableHostManagementFeatures", false}}
	}
	account := func(id int, name string) web.O {
		return web.O{"Id", id, "Username", name, "Role", 1, "TokenIssueAt", 0, "ThemeSettings", web.O{"color", ""}, "UseCache", false, "PortainerAuthorizations", nil, "EndpointAuthorizations", nil}
	}
	stackJSON := func(s *stack) web.O {
		id := strconv.Itoa(s.id)
		return web.O{"Id", s.id, "Name", s.name, "Type", 2, "EndpointId", 1, "SwarmId", "", "EntryPoint", "docker-compose.yml", "Env", web.A{}, "ResourceControl", web.O{"Id", s.id, "ResourceId", "1_" + s.name, "SubResourceIds", web.A{}, "Type", 6, "UserAccesses", web.A{}, "TeamAccesses", web.A{}, "Public", false, "AdministratorsOnly", true, "System", false}, "Status", pick(s.stopped, 2, 1), "ProjectPath", "/data/compose/" + id, "CreationDate", s.at.Unix(), "CreatedBy", "admin", "UpdateDate", pick(s.change.IsZero(), 0, s.change.Unix()), "UpdatedBy", pick(s.change.IsZero(), "", "admin"), "AdditionalFiles", nil, "AutoUpdate", nil, "Option", nil, "GitConfig", nil, "FromAppTemplate", false, "Namespace", ""}
	}
	// one is a route to one of the source's stacks.
	one := func(do func(*web.Req, *portainerState, *stack)) web.Handler {
		return user(func(r *web.Req) {
			s := store.For(r)
			s.mu.Lock()
			defer s.mu.Unlock()
			for _, x := range s.stacks {
				if strconv.Itoa(x.id) == r.Arg("id") {
					do(r, s, x)
					return
				}
			}
			lost(r, "a stack", "stacks", r.Arg("id"))
		})
	}
	create := on(inQuery, func(r *web.Req) {
		name, text := upload(r)
		s := store.For(r)
		s.mu.Lock()
		defer s.mu.Unlock()
		switch {
		case name == "":
			fail(r, 400, "Invalid request payload", "Invalid stack name")
			return
		case strings.HasSuffix(r.URL.Path, "/repository") || r.Q("method") == "repository":
			link := event.Cut(web.Str(r.In(), "repositoryURL")+web.Str(r.In(), "RepositoryURL"), 2000)
			r.Log(event.Event{Kind: event.Download, URL: link, Data: map[string]any{"outcome": "refused", "tool": "portainer git"}})
			fail(r, 500, "Unable to clone git repository", "failed to clone git repository: Get \""+event.Cut(link, 300)+"/info/refs?service=git-upload-pack\": dial tcp: i/o timeout")
			return
		case strings.TrimSpace(text) == "":
			fail(r, 400, "Invalid request payload", "Invalid stack file content")
			return
		case slices.ContainsFunc(s.stacks, func(x *stack) bool { return x.name == name }):
			fail(r, 409, "A stack with the normalized name '"+name+"' already exists", "A stack with the normalized name '"+name+"' already exists")
			return
		}
		names, err := engines.For(r).deploy(r, name, text, "portainer")
		if err != nil {
			fail(r, 500, "failed to deploy a stack: "+err.Error(), "failed to deploy a stack: "+err.Error())
			return
		}
		s.last++
		x := &stack{id: s.last, name: name, text: text, at: r.Now, names: names}
		if s.stacks = append(s.stacks, x); len(s.stacks) > 16 {
			s.stacks = s.stacks[1:]
		}
		send(r, stackJSON(x))
	})
	// each does something with every container of a stack.
	each := func(r *web.Req, x *stack, do func(e *engine, id string)) {
		e := engines.For(r)
		for _, n := range x.names {
			do(e, n)
		}
	}
	down := func(r *web.Req, x *stack, drop bool) {
		each(r, x, func(e *engine, n string) {
			c, ok := e.find(r, n)
			if ok && c.Finished.IsZero() {
				e.stop(r, c, false)
			}
			if ok && drop {
				e.drop(r, c)
			}
		})
	}
	page := func(r *web.Req) {
		r.W.Set("Accept-Ranges", "bytes")
		r.HTML(200, `<!doctype html><html lang="en" ng-app="portainer" ng-strict-di data-edition="CE"><head><meta charset="utf-8"/><title>Portainer</title><meta name="description" content=""/><meta name="author" content="Portainer.io"/><meta http-equiv="cache-control" content="no-cache"/><meta http-equiv="expires" content="0"/><meta http-equiv="pragma" content="no-cache"/><meta name="robots" content="noindex"/><base id="base"/><link rel="apple-touch-icon" sizes="180x180" href="b1f2baef7b5736909c25.png"/><link rel="icon" type="image/png" sizes="32x32" href="dd5d4c0b208895c5a7de.png"/><link rel="icon" type="image/png" sizes="16x16" href="6f89b016cde56303f1f0.png"/>`+
			web.Tags(files, "", `<link href="%" rel="stylesheet">`)+web.Tags(files, `<script defer="defer" src="%"></script>`, "")+`</head><body ng-controller="MainController"><div id="page-wrapper"></div></body></html>`)
	}
	tab := func(name, path string, cols ...string) web.Tab { return web.Tab{Name: name, Path: path, Cols: cols} }

	return &web.App{Style: web.GoHTTP, MaxBody: 2 << 20, Headers: [][2]string{{"Vary", "Accept-Encoding"}, {"X-Content-Type-Options", "nosniff"}, {"Content-Security-Policy", "script-src 'self' cdn.matomo.cloud js.hsforms.net https://www.google.com/recaptcha/, https://www.gstatic.com/recaptcha/; object-src 'none'; frame-ancestors 'none'; frame-src https://www.google.com/recaptcha/ https://www.gstatic.com/recaptcha/"}},
		Before: func(r *web.Req) bool {
			if !strings.HasPrefix(r.URL.Path, "/api/") {
				r.W.Set("Cache-Control", pick(strings.Contains(r.Header.Get("Accept"), "text/html"), "no-cache, no-store, must-revalidate", "max-age=31536000"))
				if r.URL.Path == "/" || strings.HasSuffix(r.URL.Path, ".html") {
					r.W.Set("Permissions-Policy", portainerPolicy)
				}
			}
			return true
		},
		Missing: func(r *web.Req) {
			r.W.Del("Cache-Control")
			r.Text(404, "404 page not found\n")
		},
		WrongMethod: func(r *web.Req) { r.W.WriteHeader(405) },
		Routes: append(web.Assets("/", files, web.Front{Title: "Portainer", Heading: "Log in to your account", Colour: "#0086c9", Login: "/api/auth", Token: "jwt", Body: web.O{"username", "{user}", "password", "{pass}"}, User: "Username", Pass: "Password", Button: "Login", Wrong: "Invalid credentials", Check: "/api/users/me",
			Tabs: []web.Tab{tab("Containers", "/api/endpoints/1/docker/containers/json?all=1", "Names", "State", "Image", "Command", "Status"), tab("Images", "/api/endpoints/1/docker/images/json", "RepoTags", "Id", "Size"), tab("Stacks", "/api/stacks", "Id", "Name", "Status"), tab("Environments", "/api/endpoints", "Name", "URL", "Status"), tab("Users", "/api/users", "Id", "Username", "Role")}}),
			web.Icon("/b1f2baef7b5736909c25.png", "portainer180.png"), web.Icon("/dd5d4c0b208895c5a7de.png", "portainer32.png"), web.Icon("/6f89b016cde56303f1f0.png", "portainer16.png"),
			web.On("GET", "/", page), web.On("GET", "/index.html", func(r *web.Req) { r.Redirect(301, "./") }),
			web.On("GET", "/api/status", func(r *web.Req) {
				send(r, web.O{"Version", portainerVersion, "InstanceID", r.M.Seed.UUID("portainer")})
			}),
			web.On("GET", "/api/system/status", func(r *web.Req) {
				send(r, web.O{"Version", portainerVersion, "InstanceID", r.M.Seed.UUID("portainer")})
			}),
			web.On("GET", "/api/settings/public", func(r *web.Req) {
				send(r, web.O{"LogoURL", "", "AuthenticationMethod", 1, "RequiredPasswordLength", 12, "GlobalDeploymentOptions", web.O{"hideStacksFunctionality", false}, "EnableEdgeComputeFeatures", false, "Features", web.O{"hsts", false, "csp", false}, "OAuthLoginURI", "", "OAuthLogoutURI", "", "EnableTelemetry", false, "KubeconfigExpiry", "0", "TeamSync", false, "IsAMTEnabled", false, "Edge", web.O{"PingInterval", 0, "SnapshotInterval", 0, "CommandInterval", 0, "CheckinInterval", 5}, "IsDockerDesktopExtension", false})
			}),
			web.On("GET", "/api/users/admin/check", nothing),
			web.On("POST", "/api/users/admin/init", func(r *web.Req) {
				r.Command("create administrator "+event.Cut(folded(r.In(), "username"), 200), map[string]any{"password": event.Cut(folded(r.In(), "password"), 200)})
				if len(folded(r.In(), "password")) < 12 {
					fail(r, 400, "Password does not meet the requirements", "Password does not meet the requirements")
					return
				}
				fail(r, 409, "Unable to create administrator user", "An administrator user already exists")
			}),
			web.On("POST", "/api/auth", func(r *web.Req) {
				u, p := folded(r.In(), "username"), folded(r.In(), "password")
				switch {
				case u == "" || p == "":
					fail(r, 400, "Invalid request payload", pick(u == "", "Invalid username", "Invalid password"))
					return
				case !r.Login(u, p, "portainer", "admin"):
					fail(r, 422, "Invalid credentials", "Unauthorized")
					return
				}
				end := r.Now.Add(8 * time.Hour)
				t := r.JWT(web.O{"id", 1, "username", event.Cut(u, 100), "role", 1, "scope", "default", "forceChangePassword", false, "exp", end.Unix(), "iat", r.Now.Unix(), "jti", web.UUID()})
				r.W.Set("Set-Cookie", "portainer_api_key="+t+"; Path=/; Expires="+end.Format(http.TimeFormat)+"; HttpOnly; SameSite=Strict")
				send(r, web.O{"jwt", t})
			}),
			web.On("POST", "/api/auth/logout", user(func(r *web.Req) {
				r.W.Set("Set-Cookie", "portainer_api_key=; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0; HttpOnly; SameSite=Strict")
				nothing(r)
			})),
			web.On("GET", "/api/users/me", user(func(r *web.Req) { send(r, account(1, "admin").With("forceChangePassword", false)) })),
			web.On("GET", "/api/users", user(func(r *web.Req) {
				l, s := web.A{}, store.For(r)
				s.mu.Lock()
				defer s.mu.Unlock()
				for i, n := range append([]string{"admin"}, s.users...) {
					l = append(l, web.O{"Id", i + 1, "Username", n, "Role", 1})
				}
				send(r, l)
			})),
			web.On("POST", "/api/users", user(func(r *web.Req) {
				u, p := event.Cut(folded(r.In(), "username"), 100), folded(r.In(), "password")
				r.Command("create user "+u, map[string]any{"password": event.Cut(p, 200), "role": web.Int(r.In(), 0, 0, 9, "role")})
				s := store.For(r)
				s.mu.Lock()
				defer s.mu.Unlock()
				switch {
				case u == "":
					fail(r, 400, "Invalid request payload", "Invalid username. Must not contain any whitespace")
				case u == "admin" || slices.Contains(s.users, u):
					fail(r, 409, "User already exists", "Another user with the same username already exists")
				case len(p) < 12:
					fail(r, 400, "Password does not meet the requirements", "Password does not meet the requirements")
				default:
					if len(s.users) < 32 {
						s.users = append(s.users, u)
						r.Deps.Access.Set(r.Sess.Src.Addr(), u, p)
					}
					send(r, account(len(s.users)+1, u))
				}
			})),
			web.On("GET", "/api/users/{id}/tokens", user(func(r *web.Req) {
				s := store.For(r)
				s.mu.Lock()
				defer s.mu.Unlock()
				send(r, append(web.A{}, s.keys...))
			})),
			web.On("POST", "/api/users/{id}/tokens", user(func(r *web.Req) {
				s := store.For(r)
				s.mu.Lock()
				defer s.mu.Unlock()
				raw := "ptr_" + web.RandomToken(43) + "="
				key := web.O{"id", len(s.keys) + 1, "userId", 1, "description", event.Cut(folded(r.In(), "description"), 200), "prefix", raw[:7], "dateCreated", r.Now.Unix(), "lastUsed", 0, "digest", web.RandomToken(43) + "="}
				if len(s.keys) < 16 {
					s.keys = append(s.keys, key)
				}
				r.Command("create access token", map[string]any{"description": key.Get("description")})
				r.Deps.Access.Set(r.Sess.Src.Addr(), r.Sess.Service+" token", raw) // a web token goes on being right for its signature
				send(r, web.O{"rawAPIKey", raw, "apiKey", key})
			})),
			web.On("GET", "/api/motd", user(func(r *web.Req) {
				send(r, web.O{"Title", "", "Message", "", "ContentLayout", nil, "Style", "", "Hash", nil})
			})),
			web.On("GET", "/api/settings", user(func(r *web.Req) {
				off := web.O{"TLS", false, "TLSSkipVerify", false}
				send(r, web.O{"LogoURL", "", "BlackListedLabels", web.A{}, "AuthenticationMethod", 1, "InternalAuthSettings", web.O{"RequiredPasswordLength", 12}, "LDAPSettings", web.O{"AnonymousMode", true, "ReaderDN", "", "URL", "", "TLSConfig", off, "StartTLS", false, "SearchSettings", web.A{web.O{"BaseDN", "", "Filter", "", "UserNameAttribute", ""}}, "GroupSearchSettings", web.A{web.O{"GroupBaseDN", "", "GroupFilter", "", "GroupAttribute", ""}}, "AutoCreateUsers", true},
					"OAuthSettings", web.O{"ClientID", "", "AccessTokenURI", "", "AuthorizationURI", "", "ResourceURI", "", "RedirectURI", "", "UserIdentifier", "", "Scopes", "", "OAuthAutoCreateUsers", false, "DefaultTeamID", 0, "SSO", true, "LogoutURI", "", "KubeSecretKey", nil, "AuthStyle", 0}, "openAMTConfiguration", web.O{"enabled", false, "mpsServer", "", "mpsUser", "", "mpsPassword", "", "mpsToken", "", "certFileName", "", "certFileContent", "", "certFilePassword", "", "domainName", ""},
					"FeatureFlagSettings", nil, "SnapshotInterval", "5m", "TemplatesURL", "", "GlobalDeploymentOptions", web.O{"hideStacksFunctionality", false}, "EdgeAgentCheckinInterval", 5, "EnableEdgeComputeFeatures", false, "UserSessionTimeout", "8h", "KubeconfigExpiry", "0", "EnableTelemetry", false, "HelmRepositoryURL", "https://charts.bitnami.com/bitnami", "KubectlShellImage", "portainer/kubectl-shell:" + portainerVersion, "TrustOnFirstConnect", false, "EnforceEdgeID", false, "AgentSecret", "", "EdgePortainerUrl", "", "Edge", web.O{"CommandInterval", 0, "PingInterval", 0, "SnapshotInterval", 0}})
			})),
			web.On("GET", "/api/system/info", user(func(r *web.Req) { send(r, web.O{"platform", "", "edgeAgents", 0, "agents", 0}) })),
			web.On("GET", "/api/system/nodes", user(func(r *web.Req) { send(r, web.O{"nodes", 1}) })),
			web.On("GET", "/api/system/version", user(func(r *web.Req) {
				send(r, web.O{"UpdateAvailable", false, "LatestVersion", "", "ServerVersion", portainerVersion, "VersionSupport", "LTS", "ServerEdition", "CE", "DatabaseVersion", portainerVersion, "Build", web.O{"BuildNumber", "236", "ImageTag", portainerVersion + "-linux-amd64", "NodejsVersion", "18.20.8", "YarnVersion", "1.22.22", "WebpackVersion", "5.88.2", "GoVersion", "1.24.9", "GitCommit", "430f84e"},
					"Dependencies", web.O{"DockerVersion", "v28.3.0", "HelmVersion", "v3.18.5", "KubectlVersion", "v1.33.3", "ComposeVersion", "v2.40.2"}, "Runtime", web.O{"Env", web.A{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "HOSTNAME=" + r.M.Seed.Hex("portainer/container", 12), "HOME=/"}}})
			})),
			web.On("GET", "/api/endpoint_groups", list(web.O{"Id", 1, "Name", "Unassigned", "Description", "Unassigned environments", "UserAccessPolicies", web.O{}, "TeamAccessPolicies", web.O{}, "TagIds", web.A{}, "Labels", web.A{}, "AuthorizedUsers", nil, "AuthorizedTeams", nil})),
			web.On("GET", "/api/teams", list()), web.On("GET", "/api/registries", list()), web.On("GET", "/api/roles", list()), web.On("GET", "/api/tags", list()), web.On("GET", "/api/custom_templates", list()), web.On("GET", "/api/webhooks", list()),
			web.On("GET", "/api/endpoints", user(func(r *web.Req) {
				r.W.Set("X-Total-Available", "1")
				r.W.Set("X-Total-Count", "1")
				send(r, web.A{endpoint(r)})
			})),
			web.On("GET", "/api/endpoints/{id}", on(inPath, func(r *web.Req) { send(r, endpoint(r)) })),
			web.On("", "/api/endpoints/{id}/docker/{path...}", on(inPath, func(r *web.Req) { api.Handle(r, "/"+strings.TrimPrefix(r.Arg("path"), "/")) })),
			web.On("GET", "/api/websocket/exec", on(inQuery, func(r *web.Req) { portainerConsole(r, r.Q("id")) })),
			web.On("GET", "/api/stacks", user(func(r *web.Req) {
				l, s := web.A{}, store.For(r)
				s.mu.Lock()
				defer s.mu.Unlock()
				for _, x := range s.stacks {
					l = append(l, stackJSON(x))
				}
				send(r, l)
			})),
			web.On("POST", "/api/stacks", create), web.On("POST", "/api/stacks/create/{kind}/{how}", create),
			web.On("GET", "/api/stacks/{id}", one(func(r *web.Req, _ *portainerState, x *stack) { send(r, stackJSON(x)) })),
			web.On("GET", "/api/stacks/{id}/file", one(func(r *web.Req, _ *portainerState, x *stack) { send(r, web.O{"StackFileContent", x.text}) })),
			web.On("PUT", "/api/stacks/{id}", one(func(r *web.Req, _ *portainerState, x *stack) {
				_, text := upload(r)
				down(r, x, true)
				names, err := engines.For(r).deploy(r, x.name, text, "portainer")
				if err != nil {
					fail(r, 500, "failed to deploy a stack: "+err.Error(), "failed to deploy a stack: "+err.Error())
					return
				}
				x.text, x.names, x.change, x.stopped = text, names, r.Now, false
				send(r, stackJSON(x))
			})),
			web.On("DELETE", "/api/stacks/{id}", one(func(r *web.Req, s *portainerState, x *stack) {
				r.Command("remove stack "+x.name, nil)
				down(r, x, true)
				s.stacks = slices.DeleteFunc(s.stacks, func(y *stack) bool { return y == x })
				nothing(r)
			})),
			web.On("POST", "/api/stacks/{id}/stop", one(func(r *web.Req, _ *portainerState, x *stack) {
				down(r, x, false)
				x.stopped = true
				send(r, stackJSON(x))
			})),
			web.On("POST", "/api/stacks/{id}/start", one(func(r *web.Req, _ *portainerState, x *stack) {
				each(r, x, func(e *engine, n string) {
					if c, ok := e.find(r, n); ok && !c.Finished.IsZero() {
						_ = e.start(r, c)
					}
				})
				x.stopped = false
				send(r, stackJSON(x))
			})),
		)}
}

const portainerPolicy = "accelerometer=(),ambient-light-sensor=(),attribution-reporting=(),autoplay=(),battery=(),browsing-topics=(),camera=(),captured-surface-control=(),ch-device-memory=(),ch-downlink=(),ch-dpr=(),ch-etc=(),ch-prefers-color-scheme=(),ch-prefers-reduced-motion=(),ch-prefers-reduced-transparency=(),ch-rtt=(),ch-save-data=(),ch-ua=(),ch-ua-arch=(),ch-ua-bitness=(),ch-ua-form-factors=(),ch-ua-full-version=(),ch-ua-full-version-list=(),ch-ua-mobile=(),ch-ua-model=(),ch-ua-platform=(),ch-ua-platform-version=(),ch-ua-wow64=(),ch-viewport-height=(),ch-viewport-width=(),ch-width=(),compute-pressure=(),conversion-measurement=(),cross-origin-isolated=(),deferred-fetch=(),deferred-fetch-minimal=(),display-capture=(),document-domain=(),encrypted-media=(),execution-while-not-rendered=(),execution-while-out-of-viewport=(),focus-without-user-activation=(),fullscreen=(),gamepad=(),geolocation=(),gyroscope=(),hid=(),identity-credentials-get=(),idle-detection=(),interest-cohort=(),join-ad-interest-group=(),keyboard-map=(),language-detector=(),local-fonts=(),magnetometer=(),microphone=(),midi=(),navigation-override=(),otp-credentials=(),payment=(),picture-in-picture=(),private-aggregation=(),private-state-token-issuance=(),private-state-token-redemption=(),publickey-credentials-create=(),publickey-credentials-get=(),rewriter=(),run-ad-auction=(),screen-wake-lock=(),serial=(),shared-storage=(),shared-storage-select-url=(),speaker-selection=(),storage-access=(),summarizer=(),sync-script=(),sync-xhr=(),translator=(),trust-token-redemption=(),unload=(),usb=(),vertical-scroll=(),web-share=(),window-management=(),window-placement=(),writer=(),xr-spatial-tracking=()"

// folded finds a key whether it was written in Go's way or in JavaScript's: the server reads both.
func folded(v any, key string) string {
	if s := web.Str(v, key); s != "" {
		return s
	}
	return web.Str(v, strings.ToUpper(key[:1])+key[1:])
}

// upload is the name and the text of a stack, from JSON or from a form.
func upload(r *web.Req) (name, text string) {
	name, text = folded(r.In(), "name"), folded(r.In(), "stackFileContent")
	if r.In() == nil {
		fields, files := web.Multipart(r)
		name = fields["Name"] + fields["name"]
		for _, f := range files {
			text = string(f.Data)
		}
	}
	keep := func(c rune) rune {
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_' {
			return c
		}
		return -1
	}
	return event.Cut(strings.Map(keep, strings.ToLower(name)), 60), event.Cut(text, 64<<10)
}

// portainerConsole joins a browser to an exec.
func portainerConsole(r *web.Req, id string) {
	e := engines.For(r)
	e.mu.Lock()
	b := e.execs[id]
	e.mu.Unlock()
	if b == nil {
		dockerError(r, 500, "No such exec instance: "+event.Cut(id, 100))
		return
	}
	c, ok := e.find(r, b.owner)
	if !ok || !b.start(r, open(r, c), false, "portainer console", func(int) {}) {
		dockerError(r, 409, "exec session "+event.Cut(id, 100)+" has already run")
		return
	}
	r.Idle(taskLife)
	ws := r.Upgrade()
	if ws == nil {
		b.kill()
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), taskLife)
	defer cancel()
	r.Sess.Go(func() {
		defer cancel()
		for {
			_, p, err := ws.Read(ctx)
			if err != nil {
				_ = b.typed.Close()
				return
			}
			if _, err := b.typed.Write(p); err != nil {
				return
			}
		}
	})
	b.follow(ctx, func(s string) bool { return ws.Write(ctx, websocket.MessageBinary, []byte(s)) == nil }, true, "12")
	b.kill()
	_ = ws.Close(websocket.StatusNormalClosure, "")
}

// composeService is what matters here of a service in a compose file.
type composeService struct {
	Image         string
	ContainerName string `yaml:"container_name"`
	Hostname      string
	Command       any
	Entrypoint    any
	Privileged    bool
	PID           string `yaml:"pid"`
	NetworkMode   string `yaml:"network_mode"`
	WorkingDir    string `yaml:"working_dir"`
	User          string
	Restart       string
	Volumes       []any
	Ports         []any
	Environment   any
	Labels        any
	CapAdd        []string `yaml:"cap_add"`
}

// deploy does what "docker compose up" does with a file, and returns the names of the containers.
func (e *engine) deploy(r *web.Req, project, text, tool string) (names []string, err error) {
	var y struct{ Services map[string]composeService }
	if err := yaml.Unmarshal([]byte(text), &y); err != nil {
		logRun(r, "", nil, map[string]any{"image": "", "manifest": text, "tool": tool})
		return nil, fmt.Errorf("failed to load the compose file : %s", event.Cut(err.Error(), 300))
	}
	if len(y.Services) == 0 {
		return nil, fmt.Errorf("failed to load the compose file : empty compose file")
	}
	r.Log(event.Event{Kind: containerRun, Command: "deploy " + project, Data: map[string]any{"manifest": text, "tool": tool, "escape": false}})
	net := project + "_default"
	for i, s := range slices.Sorted(maps.Keys(y.Services)) {
		if i == 16 {
			break
		}
		x := y.Services[s]
		if x.Image == "" {
			return names, fmt.Errorf("compose build operation failed: failed to solve: failed to read dockerfile: open Dockerfile: no such file or directory")
		}
		name := pick(x.ContainerName != "", event.Cut(x.ContainerName, 100), project+"-"+s+"-1")
		if _, have := e.image(r, x.Image); !have {
			repo, tag := box.SplitImage(event.Cut(x.Image, 300))
			r.Log(event.Event{Kind: event.Download, URL: "docker://" + repo + ":" + tag, Data: map[string]any{"outcome": "pretended", "tool": tool}})
			e.change(r, func(l *box.Docker) { l.AddImage(box.NewImage(x.Image)) })
		}
		if _, have := e.network(r, net); !have && x.NetworkMode == "" {
			e.addNetwork(r, box.Network{Name: net, ID: web.RandomHex(32), Created: r.Now, Driver: "bridge", Labels: map[string]string{"com.docker.compose.network": "default", "com.docker.compose.project": project, "com.docker.compose.version": "2.40.2"}})
		}
		c, bad := e.create(r, name, x.request(s, project, net), tool)
		if bad != nil {
			return names, bad
		}
		names = append(names, c.Name)
		if bad := e.start(r, c); bad != nil {
			return names, bad
		}
	}
	return names, nil
}

// argv splits a command as Compose does, which knows quotes but starts no shell. $$ is a dollar there.
func argv(s string) (l []string) {
	var b strings.Builder
	quote, some, esc := rune(0), false, false
	for _, c := range strings.ReplaceAll(s, "$$", "$") {
		switch {
		case esc:
			b.WriteRune(c)
			esc = false
		case c == '\\' && quote != '\'':
			esc, some = true, true
		case quote != 0 && c == quote:
			quote = 0
		case quote == 0 && (c == '"' || c == '\''):
			quote, some = c, true
		case quote == 0 && strings.ContainsRune(" \t\r\n", c):
			if some {
				l = append(l, b.String())
			}
			b.Reset()
			some = false
		default:
			b.WriteRune(c)
			some = true
		}
	}
	if some {
		l = append(l, b.String())
	}
	return l
}

// request is the service as the body with which the engine is asked to create its container.
func (x composeService) request(service, project, net string) web.O {
	words := func(v any) (l web.A) {
		switch v := v.(type) {
		case string:
			for _, x := range argv(v) {
				l = append(l, x)
			}
		case []any:
			for _, x := range v {
				l = append(l, fmt.Sprint(x))
			}
		}
		return l
	}
	pairs := func(v any) (l web.A) {
		if m, ok := v.(map[string]any); ok {
			for _, k := range slices.Sorted(maps.Keys(m)) {
				l = append(l, k+"="+pick(m[k] == nil, "", fmt.Sprint(m[k])))
			}
			return l
		}
		return words(v)
	}
	labels := web.O{"com.docker.compose.project", project, "com.docker.compose.service", service, "com.docker.compose.container-number", "1", "com.docker.compose.oneoff", "False", "com.docker.compose.version", "2.40.2"}
	for _, p := range pairs(x.Labels) {
		k, v, _ := strings.Cut(p.(string), "=")
		labels = append(labels, k, v)
	}
	var binds, caps web.A
	for _, v := range x.Volumes {
		if m, ok := v.(map[string]any); ok {
			v = fmt.Sprint(m["source"], ":", m["target"])
		}
		binds = append(binds, fmt.Sprint(v))
	}
	for _, c := range x.CapAdd {
		caps = append(caps, c)
	}
	ports := web.O{}
	for _, v := range x.Ports {
		out, in, two := strings.Cut(fmt.Sprint(v), ":")
		if m, ok := v.(map[string]any); ok {
			out, in, two = fmt.Sprint(m["published"]), fmt.Sprint(m["target"]), true
		}
		if !two {
			out, in = "", out
		}
		if i := strings.LastIndexByte(in, ':'); i >= 0 { // an address came first
			out, in = in[:i], in[i+1:]
		}
		ports = append(ports, strings.TrimSuffix(in, "/tcp")+"/tcp", web.A{web.O{"HostIp", "", "HostPort", out}})
	}
	return web.O{"Image", x.Image, "Cmd", words(x.Command), "Entrypoint", words(x.Entrypoint), "Env", pairs(x.Environment), "Hostname", x.Hostname, "WorkingDir", x.WorkingDir, "User", x.User, "Labels", labels,
		"HostConfig", web.O{"Binds", binds, "Privileged", x.Privileged, "PidMode", x.PID, "NetworkMode", pick(x.NetworkMode == "", net, x.NetworkMode), "CapAdd", caps, "PortBindings", ports, "RestartPolicy", web.O{"Name", x.Restart, "MaximumRetryCount", 0}}}
}
