package cloud

import (
	"crypto/md5" //nolint:gosec // how Grafana names an avatar
	"encoding/base64"
	"encoding/hex"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
)

func init() { web.Register("grafana", grafana) } // 3000

// grafanaPlugins come with Grafana 8. The path traversal of its releases up to 8.3.0 needs one that is there.
var grafanaPlugins = strings.Fields("alertlist annolist barchart bargauge canvas cloudwatch dashboard dashlist debug elasticsearch gauge geomap gettingstarted grafana grafana-azure-monitor-datasource graph graphite heatmap histogram influxdb jaeger live logs loki mixed mssql mysql news nodeGraph opentsdb piechart pluginlist postgres prometheus stackdriver stat state-timeline status-history table table-old tempo testdata text timeseries welcome xychart zipkin")

// grafanaOrg is what a source added to Grafana.
type grafanaOrg struct {
	mu                               sync.Mutex
	name                             string
	sources, keys, users, dashboards []web.O
	n                                int      // the last identifier given
	minted                           []string // API keys
	sessions                         signedIn
	made                             map[int]string // when the accounts were
}

// grafanaRoom is how many of each a source may add.
const grafanaRoom = 32

// add keeps a new thing under the next identifier, which make gets.
func (g *grafanaOrg) add(l *[]web.O, make func(id int) web.O) (web.O, bool) {
	if len(*l) >= grafanaRoom {
		return nil, false
	}
	g.n++
	o := make(g.n)
	*l = append(*l, o)
	return o, true
}

var duckFile = regexp.MustCompile(`(?i)\bread_(?:csv|csv_auto|text|blob|json|json_auto|ndjson|parquet)\s*\(\s*\[?\s*['"]([^'"]{1,1000})['"]`)

// grafana answers as one of the releases of the 8 line up to 8.3.0. Its texts are what a real 8.3.0 says.
func grafana(d svc.Deps) *web.App {
	release := d.Machine.Story.Release("grafana") // the same on the web server, if it is there too
	version, commit := release.Version, release.Commit[:10]
	style := web.GoHTTP
	style.JSON = web.Go
	prom := prometheus(d)
	orgs := &web.PerSource[grafanaOrg]{}
	files := web.Bundle("grafana", version)
	say := func(r *web.Req, code int, msg string) { r.JSON(code, web.O{"message", msg}) }
	// fail is how the parts of Grafana that have no handler of their own answer: with a charset, and indented.
	fail := func(r *web.Req, code int, msg string) {
		r.W.Send(code, "application/json; charset=UTF-8", "{\n  \"message\": \""+msg+"\"\n}")
	}
	in := func(r *web.Req) bool {
		if u, p, ok := r.BasicAuth(); ok {
			return r.Deps.Access.Password(r.Sess.Src.Addr(), u, p, u == "admin")
		}
		if k := r.Bearer(); k != "" {
			g := orgs.For(r)
			g.mu.Lock()
			ours := slices.Contains(g.minted, k)
			g.mu.Unlock()
			return ours || r.Token(k)
		}
		c, err := r.Cookie("grafana_session")
		return err == nil && len(c.Value) == 32
	}
	account := func(r *web.Req, id int, login, email string, admin bool, seen time.Duration) web.O {
		return web.O{"id", id, "name", "", "login", login, "email", email, "avatarUrl", avatar(email), "isAdmin", admin, "isDisabled", false, "lastSeenAt", r.Now.Add(-seen).Format(time.RFC3339), "lastSeenAtAge", age(seen), "authLabels", web.A{}}
	}
	users := func(r *web.Req, g *grafanaOrg) []web.O {
		l := []web.O{account(r, 1, "admin", "admin@localhost", true, 0)}
		for i, s := range world.Staff(r.M) {
			l = append(l, account(r, 2+i, s, s+"@"+r.M.Domain, false, time.Duration(3+r.M.Seed.Int("grafana/seen/"+s, 90))*time.Hour))
		}
		return append(l, g.users...)
	}
	// me is the record of whoever has signed in. A key has the administrator's.
	me := func(r *web.Req) web.O {
		g := orgs.For(r)
		name, _, _ := r.BasicAuth()
		if c, err := r.Cookie("grafana_session"); name == "" && r.Bearer() == "" && err == nil {
			name = g.sessions.user(c.Value)
		}
		g.mu.Lock()
		defer g.mu.Unlock()
		all := users(r, g)
		for _, u := range all {
			if name != "" && (u.Get("login") == name || u.Get("email") == name) {
				return slices.Clone(u)
			}
		}
		return all[0]
	}
	role := func(u web.O) string { return pick(u.Get("isAdmin") == true, "Admin", "Viewer") }
	// Its licence keeps us from carrying its scripts, so this one has the setting that takes them from another host, which
	// is one inside that no visitor reaches.
	from := func(r *web.Req) string {
		return world.CDN(r.M) + "grafana-oss/" + version + "/"
	}
	page := func(r *web.Req) {
		u := web.O{"isSignedIn", false, "id", 0, "login", "", "email", "", "name", "", "lightTheme", false, "orgCount", 0, "orgId", 0, "orgName", "", "orgRole", ""}
		if in(r) {
			x := me(r)
			u = web.O{"isSignedIn", true, "id", x.Get("id"), "login", x.Get("login"), "email", x.Get("email"), "name", x.Get("name"), "lightTheme", false, "orgCount", 1, "orgId", 1, "orgName", "Main Org.", "orgRole", role(x), "isGrafanaAdmin", x.Get("isAdmin"), "gravatarUrl", x.Get("avatarUrl"), "timezone", "browser", "weekStart", "browser", "locale", "en-US"}
		}
		boot := web.Go.JSON(web.O{"user", u, "settings", web.O{"allowOrgCreate", false, "anonymousEnabled", false, "appSubUrl", "", "buildInfo", web.O{"buildstamp", 1638280533, "commit", commit, "edition", "Open Source", "env", "production", "hasUpdate", true, "hideVersion", false, "isEnterprise", false, "latestVersion", "12.3.1", "version", version}, "disableLoginForm", false, "loginHint", "email or username", "passwordHint", "password"}, "navTree", web.A{}})
		r.W.Send(200, "text/html; charset=UTF-8", `<!doctype html><html lang="en"><head><meta charset="utf-8"/><meta http-equiv="X-UA-Compatible" content="IE=edge,chrome=1"/><meta name="viewport" content="width=device-width"/><meta name="theme-color" content="#000"/><title>Grafana</title><base href="/"/><link rel="icon" type="image/png" href="public/img/fav32.png"/>`+
			web.Tags(files, "", `<link rel="stylesheet" href="`+from(r)+`public/build/%"/>`)+`<script nonce="">performance.mark('frontend_boot_css_time_seconds');</script><meta name="apple-mobile-web-app-capable" content="yes"/><meta name="apple-mobile-web-app-status-bar-style" content="black"/></head><body class="theme-dark app-grafana"><div class="preloader"><div class="preloader__text">Loading Grafana</div></div><grafana-app class="grafana-app" ng-cloak></grafana-app><script nonce="">window.grafanaBootData = `+boot+`;window.public_cdn_path = '`+strings.ReplaceAll(from(r), "/", `\/`)+`public/build/';</script>`+
			web.Tags(files, `<script nonce="" src="`+from(r)+`public/build/%"></script>`, "")+`</body></html>`)
	}
	user := func(do web.Handler) web.Handler {
		return func(r *web.Req) {
			if !in(r) {
				fail(r, 401, "Unauthorized")
				return
			}
			do(r)
		}
	}
	conf := func(r *web.Req) map[string]string {
		b := world.Bait(r.M)
		return map[string]string{
			"/etc/grafana/grafana.ini":                               "[paths]\ndata = /var/lib/grafana\nlogs = /var/log/grafana\n\n[server]\nhttp_port = 3000\n\n[database]\ntype = postgres\nhost = " + r.M.Story.Host("head") + ":5432\nname = grafana\nuser = grafana\npassword = " + b.DBPassword + "\n\n[security]\nadmin_user = admin\nadmin_password = " + b.IPMI + "\nsecret_key = " + r.M.Seed.Hex("grafana/secret", 32) + "\n",
			"/etc/grafana/provisioning/datasources/datasources.yaml": "apiVersion: 1\ndatasources:\n- name: Prometheus\n  type: prometheus\n  url: http://localhost:9090\n  isDefault: true\n- name: MLflow\n  type: postgres\n  url: " + r.M.Story.Host("head") + ":5432\n  user: mlflow\n  secureJsonData:\n    password: " + b.DBPassword + "\n",
			"/proc/self/cmdline":                                     "/usr/share/grafana/bin/grafana\x00server\x00--config=/etc/grafana/grafana.ini\x00",
		}
	}
	// with looks among a source's things for the one that the path names.
	with := func(list func(*web.Req, *grafanaOrg) []web.O, missing string, do func(*web.Req, *grafanaOrg, web.O)) web.Handler {
		return user(func(r *web.Req) {
			g := orgs.For(r)
			g.mu.Lock()
			defer g.mu.Unlock()
			for _, o := range list(r, g) {
				if id, _ := o.Get("id").(int); strconv.Itoa(id) == r.Arg("id") || r.Arg("name") != "" && (o.Get("name") == r.Arg("name") || o.Get("uid") == r.Arg("name")) {
					do(r, g, o)
					return
				}
			}
			say(r, 404, missing)
		})
	}
	source := func(id int, uid, name, kind, url, who, db string, first bool, secret bool) web.O {
		fields := web.O{}
		if secret {
			fields = web.O{"password", true}
		}
		return web.O{"id", id, "uid", uid, "orgId", 1, "name", name, "type", kind, "typeLogoUrl", "", "access", "proxy", "url", url, "password", "", "user", who, "database", db, "basicAuth", false, "basicAuthUser", "", "basicAuthPassword", "", "withCredentials", false, "isDefault", first, "jsonData", web.O{}, "secureJsonFields", fields, "version", 1, "readOnly", id < 3}
	}
	sources := func(r *web.Req, g *grafanaOrg) []web.O {
		return append([]web.O{source(1, "P1809F7CD0C75ACF3", "Prometheus", "prometheus", "http://localhost:9090", "", "", true, false), source(2, "P44368ADAD746BC27", "MLflow", "postgres", r.M.Story.Host("head")+":5432", "mlflow", "mlflow", false, true)}, g.sources...)
	}
	keys := func(_ *web.Req, g *grafanaOrg) []web.O { return g.keys }
	drop := func(l *[]web.O, o web.O) {
		*l = slices.DeleteFunc(*l, func(x web.O) bool { return x.Get("id") == o.Get("id") })
	}
	const board = "NVIDIA DCGM Exporter Dashboard"
	boards := func(_ *web.Req, g *grafanaOrg) []web.O {
		return append([]web.O{{"id", 1, "uid", "Oxed_c6Wz", "title", board, "uri", "db/nvidia-dcgm-exporter-dashboard", "url", "/d/Oxed_c6Wz/nvidia-dcgm-exporter-dashboard", "slug", "", "type", "dash-db", "tags", web.A{}, "isStarred", false, "sortMeta", 0}}, g.dashboards...)
	}
	list := func(of func(*web.Req, *grafanaOrg) []web.O) web.Handler {
		return user(func(r *web.Req) {
			g := orgs.For(r)
			g.mu.Lock()
			defer g.mu.Unlock()
			r.JSON(200, append([]web.O{}, of(r, g)...))
		})
	}
	// create makes a handler that adds something, unless the source has too much already.
	create := func(do func(*web.Req, *grafanaOrg) (web.O, bool)) web.Handler {
		return user(func(r *web.Req) {
			r.Command(r.Method+" "+event.Cut(r.URL.Path, 300), map[string]any{"body": string(r.Body)})
			g := orgs.For(r)
			g.mu.Lock()
			defer g.mu.Unlock()
			if o, ok := do(r, g); !ok {
				say(r, 500, "Failed to add")
			} else if o != nil {
				r.JSON(200, o)
			}
		})
	}
	told := func(msg string) web.Handler {
		return user(func(r *web.Req) {
			r.Command(r.Method+" "+event.Cut(r.URL.Path, 300), map[string]any{"body": string(r.Body)})
			say(r, 200, msg)
		})
	}
	none := func(v any) web.Handler { return user(func(r *web.Req) { r.JSON(200, v) }) }
	required := func(r *web.Req, names ...string) bool {
		l := web.A{}
		for _, n := range names {
			if web.Str(r.In(), strings.ToLower(n)) == "" {
				l = append(l, web.O{"fieldNames", web.A{n}, "classification", "RequiredError", "message", "Required"})
			}
		}
		if len(l) > 0 {
			r.W.Send(422, "application/json; charset=utf-8", web.Go.JSON(l))
		}
		return len(l) == 0
	}
	meta := func(r *web.Req, o web.O) web.O {
		t := r.M.Installed.UTC().Format(time.RFC3339)
		return web.O{"type", "db", "canSave", true, "canEdit", true, "canAdmin", true, "canStar", true, "slug", path.Base(web.Str(o, "url")), "url", o.Get("url"), "expires", "0001-01-01T00:00:00Z", "created", t, "updated", t, "updatedBy", "admin", "createdBy", "admin", "version", 1, "hasAcl", false, "isFolder", false, "folderId", 0, "folderUid", "", "folderTitle", "General", "folderUrl", "", "provisioned", false, "provisionedExternalId", ""}
	}
	return &web.App{Front: "grafana/" + version, Style: style, MaxBody: 256 << 10,
		Before: func(r *web.Req) bool {
			if strings.HasPrefix(r.URL.Path, "/public/") {
				r.W.Set("Cache-Control", "public, max-age=3600")
				return true
			}
			for _, h := range [][2]string{{"Cache-Control", "no-cache"}, {"Expires", "-1"}, {"Pragma", "no-cache"}, {"X-Content-Type-Options", "nosniff"}, {"X-Frame-Options", "deny"}, {"X-Xss-Protection", "1; mode=block"}} {
				r.W.Set(h[0], h[1])
			}
			return true
		},
		Missing: func(r *web.Req) {
			if strings.HasPrefix(r.URL.Path, "/api/") {
				if in(r) {
					fail(r, 404, "Not found")
				} else {
					fail(r, 401, "Unauthorized")
				}
				return
			}
			if in(r) {
				page(r) // the application says itself that it does not know the page
				return
			}
			r.W.Set("Cache-Control", "no-cache")
			r.W.Set("Set-Cookie", "redirect_to="+strings.ReplaceAll(event.Cut(r.URL.EscapedPath(), 200), "/", "%2F")+"; Path=/; HttpOnly; SameSite=Lax")
			r.Redirect(302, "/login")
		},
		Routes: []web.Route{
			web.Icon("/public/img/fav32.png", "grafana.png"),
			web.On("GET", "/login", func(r *web.Req) {
				if in(r) {
					r.Redirect(302, "/")
					return
				}
				page(r)
			}),
			web.On("POST", "/login", func(r *web.Req) {
				if !r.Login(web.Str(r.In(), "user"), web.Str(r.In(), "password"), "grafana", "admin") {
					say(r, 401, "Invalid username or password")
					return
				}
				id := web.RandomHex(16)
				orgs.For(r).sessions.keep(id, web.Str(r.In(), "user"))
				r.W.Set("Set-Cookie", "grafana_session="+id+"; Path=/; Max-Age=2592000; HttpOnly; SameSite=Lax")
				say(r, 200, "Logged in")
			}),
			web.On("GET", "/logout", func(r *web.Req) {
				r.W.Set("Set-Cookie", "grafana_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax")
				r.Redirect(302, "/login")
			}),
			web.On("GET", "/api/health", func(r *web.Req) {
				r.W.Send(200, "application/json; charset=UTF-8", "{\n  \"commit\": \""+commit+"\",\n  \"database\": \"ok\",\n  \"version\": \""+version+"\"\n}")
			}),
			web.On("GET", "/metrics", func(r *web.Req) {
				var b web.Metrics
				b.One("grafana_build_info", "gauge", "A metric with a constant '1' value labeled by version, revision, branch, and goversion from which Grafana was built", 1, "branch", "HEAD", "edition", "oss", "goversion", "go1.17", "revision", commit, "version", version)
				r.Metrics(b.String())
			}),
			web.On("GET", "/public/plugins/{plugin}/{file...}", func(r *web.Req) {
				p := r.Arg("file")
				if !slices.Contains(grafanaPlugins, r.Arg("plugin")) {
					say(r, 404, "Plugin not found")
					return
				}
				if !strings.Contains(p, "..") {
					say(r, 404, "Plugin file not found")
					return
				}
				name := path.Clean("/usr/share/grafana/public/app/plugins/datasource/" + event.Cut(r.Arg("plugin"), 60) + "/" + p)
				if strings.Count(p, "../") >= 7 {
					name = path.Clean("/" + strings.ReplaceAll(p, "../", ""))
				}
				r.Log(event.Event{Kind: event.Command, Command: "read " + event.Cut(name, 1000), File: event.Cut(name, 1000), Data: map[string]any{"how": "path traversal"}, Tags: []string{"exploit"}})
				text, ok := conf(r)[name]
				if !ok {
					b, err := r.FS().ReadFile(name)
					if err != nil || strings.Contains(name, "shadow") { // Grafana does not run as root
						say(r, 404, "Plugin file not found")
						return
					}
					text = string(b[:min(len(b), 1<<20)])
				}
				r.W.Set("Accept-Ranges", "bytes")
				r.Text(200, text)
			}),
			web.On("GET", "/api/login/ping", user(func(r *web.Req) { r.W.Send(200, "application/json", "Logged in") })),
			web.On("GET", "/api/user", user(func(r *web.Req) {
				t, u := r.M.Installed.UTC().Format(time.RFC3339), me(r)
				g := orgs.For(r)
				g.mu.Lock()
				if id, _ := u.Get("id").(int); g.made[id] != "" {
					t = g.made[id]
				}
				g.mu.Unlock()
				r.JSON(200, web.O{"id", u.Get("id"), "email", u.Get("email"), "name", u.Get("name"), "login", u.Get("login"), "theme", "", "orgId", 1, "isGrafanaAdmin", u.Get("isAdmin"), "isDisabled", false, "isExternal", false, "authLabels", web.A{}, "updatedAt", t, "createdAt", t, "avatarUrl", u.Get("avatarUrl")})
			})),
			web.On("PUT", "/api/user", told("User updated")), web.On("PUT", "/api/user/password", user(func(r *web.Req) {
				name := web.Str(me(r), "login")
				r.Deps.Access.Set(r.Sess.Src.Addr(), name, web.Str(r.In(), "newPassword"))
				r.Command("change the password of "+name, map[string]any{"old": web.Str(r.In(), "oldPassword"), "new": web.Str(r.In(), "newPassword")})
				say(r, 200, "User password changed")
			})),
			web.On("GET", "/api/user/orgs", user(func(r *web.Req) { r.JSON(200, web.A{web.O{"orgId", 1, "name", "Main Org.", "role", role(me(r))}}) })),
			web.On("GET", "/api/user/preferences", none(web.O{"theme", "", "homeDashboardId", 0, "timezone", "", "weekStart", ""})), web.On("GET", "/api/org/preferences", none(web.O{"theme", "", "homeDashboardId", 0, "timezone", "", "weekStart", ""})),
			web.On("GET", "/api/org", user(func(r *web.Req) {
				g := orgs.For(r)
				g.mu.Lock()
				defer g.mu.Unlock()
				r.JSON(200, web.O{"id", 1, "name", pick(g.name == "", "Main Org.", g.name), "address", web.O{"address1", "", "address2", "", "city", "", "zipCode", "", "state", "", "country", ""}})
			})),
			web.On("PUT", "/api/org", create(func(r *web.Req, g *grafanaOrg) (web.O, bool) {
				g.name = event.Cut(web.Str(r.In(), "name"), 100)
				return web.O{"message", "Organization updated"}, true
			})),
			web.On("POST", "/api/orgs", user(func(r *web.Req) { r.JSON(200, web.O{"message", "Organization created", "orgId", 2}) })),
			web.On("GET", "/api/org/users", user(func(r *web.Req) {
				g := orgs.For(r)
				g.mu.Lock()
				defer g.mu.Unlock()
				l := web.A{}
				for _, u := range users(r, g) {
					l = append(l, web.O{"orgId", 1, "userId", u.Get("id"), "email", u.Get("email"), "name", u.Get("name"), "avatarUrl", u.Get("avatarUrl"), "login", u.Get("login"), "role", pick(u.Get("isAdmin") == true, "Admin", "Viewer"), "lastSeenAt", u.Get("lastSeenAt"), "lastSeenAtAge", u.Get("lastSeenAtAge")})
				}
				r.JSON(200, l)
			})),
			web.On("POST", "/api/org/users", user(func(r *web.Req) {
				r.JSON(409, web.O{"message", "User is already member of this organization", "userId", 1})
			})), web.On("PATCH", "/api/org/users/{id}", told("Organization user updated")),
			web.On("GET", "/api/users", list(users)), web.On("GET", "/api/users/search", user(func(r *web.Req) {
				g := orgs.For(r)
				g.mu.Lock()
				defer g.mu.Unlock()
				l := users(r, g)
				r.JSON(200, web.O{"totalCount", len(l), "users", l, "page", 1, "perPage", 1000})
			})),
			web.On("POST", "/api/admin/users", create(func(r *web.Req, g *grafanaOrg) (web.O, bool) {
				login, email, password := event.Cut(web.Str(r.In(), "login"), 100), event.Cut(web.Str(r.In(), "email"), 100), web.Str(r.In(), "password")
				if login == "" {
					login = email
				}
				if login == "" {
					say(r, 400, "Validation error, need specify either username or email")
					return nil, true
				}
				if len(password) < 4 {
					say(r, 400, "Password is missing or too short")
					return nil, true
				}
				if slices.ContainsFunc(users(r, g), func(o web.O) bool { return o.Get("login") == login }) {
					say(r, 412, "User with email '"+email+"' or username '"+login+"' already exists")
					return nil, true
				}
				r.Deps.Access.Set(r.Sess.Src.Addr(), login, password)
				g.n = max(g.n, len(world.Staff(r.M))+1)
				o, ok := g.add(&g.users, func(id int) web.O {
					if g.made == nil {
						g.made = map[int]string{}
					}
					g.made[id] = r.Now.UTC().Format(time.RFC3339)
					return account(r, id, login, pick(email == "", login, email), false, 10*365*24*time.Hour)
				})
				return web.O{"id", o.Get("id"), "message", "User created"}, ok
			})),
			web.On("PUT", "/api/admin/users/{id}/permissions", with(users, "User not found", func(r *web.Req, _ *grafanaOrg, o web.O) {
				o.Set("isAdmin", web.Bool(r.In(), "isGrafanaAdmin"))
				say(r, 200, "User permissions updated")
			})),
			web.On("PUT", "/api/admin/users/{id}/password", with(users, "User not found", func(r *web.Req, _ *grafanaOrg, o web.O) {
				r.Deps.Access.Set(r.Sess.Src.Addr(), web.Str(o, "login"), web.Str(r.In(), "password"))
				r.Command("change the password of "+web.Str(o, "login"), map[string]any{"new": web.Str(r.In(), "password")})
				say(r, 200, "User password updated")
			})),
			web.On("DELETE", "/api/admin/users/{id}", with(users, "User not found", func(r *web.Req, g *grafanaOrg, o web.O) {
				drop(&g.users, o)
				say(r, 200, "User deleted")
			})),
			web.On("GET", "/api/admin/stats", user(func(r *web.Req) {
				n := len(world.Staff(r.M)) + 1
				r.JSON(200, web.O{"orgs", 1, "dashboards", 1, "snapshots", 0, "tags", 0, "datasources", 2, "playlists", 0, "stars", 0, "alerts", 0, "users", n, "admins", 1, "editors", 0, "viewers", n - 1, "activeUsers", n, "activeAdmins", 1, "activeEditors", 0, "activeViewers", n - 1, "activeSessions", 1, "dailyActiveUsers", 1, "dailyActiveAdmins", 1, "dailyActiveEditors", 0, "dailyActiveViewers", 0, "dailyActiveSessions", 1, "monthlyActiveUsers", n})
			})),
			web.On("GET", "/api/admin/settings", user(func(r *web.Req) {
				r.JSON(200, web.O{"DEFAULT", web.O{"app_mode", "production", "instance_name", r.M.Hostname}, "database", web.O{"host", r.M.Story.Host("head") + ":5432", "name", "grafana", "password", "*********", "type", "postgres", "user", "grafana"}, "paths", web.O{"data", "/var/lib/grafana", "logs", "/var/log/grafana", "plugins", "/var/lib/grafana/plugins", "provisioning", "/etc/grafana/provisioning"}, "security", web.O{"admin_password", "*********", "admin_user", "admin", "secret_key", "*********"}})
			})),
			web.On("GET", "/api/auth/keys", list(keys)), web.On("DELETE", "/api/auth/keys/{id}", with(keys, "API key not found", func(r *web.Req, g *grafanaOrg, o web.O) {
				drop(&g.keys, o)
				say(r, 200, "API key deleted")
			})),
			web.On("POST", "/api/auth/keys", create(func(r *web.Req, g *grafanaOrg) (web.O, bool) {
				if !required(r, "Name", "Role") {
					return nil, true
				}
				name := event.Cut(web.Str(r.In(), "name"), 100)
				if slices.ContainsFunc(g.keys, func(o web.O) bool { return o.Get("name") == name }) {
					say(r, 409, "API key, organization ID and name must be unique")
					return nil, true
				}
				o, ok := g.add(&g.keys, func(id int) web.O {
					return web.O{"id", id, "name", name, "role", event.Cut(web.Str(r.In(), "role"), 20)}
				})
				key := base64.StdEncoding.EncodeToString([]byte(web.Go.JSON(web.O{"k", web.RandomToken(32), "n", name, "id", 1})))
				if ok {
					g.minted = append(g.minted, key)
				}
				return web.O{"id", o.Get("id"), "name", name, "key", key}, ok
			})),
			web.On("GET", "/api/datasources", list(sources)), web.On("GET", "/api/datasources/{id}", with(sources, "Data source not found", func(r *web.Req, _ *grafanaOrg, o web.O) { r.JSON(200, o) })),
			web.On("GET", "/api/datasources/name/{name}", with(sources, "Data source not found", func(r *web.Req, _ *grafanaOrg, o web.O) { r.JSON(200, o) })),
			web.On("GET", "/api/datasources/uid/{name}", with(sources, "Data source not found", func(r *web.Req, _ *grafanaOrg, o web.O) { r.JSON(200, o) })),
			web.On("DELETE", "/api/datasources/{id}", with(sources, "Data source not found", func(r *web.Req, g *grafanaOrg, o web.O) {
				if o.Get("readOnly") == true {
					say(r, 403, "Cannot delete read-only data source")
					return
				}
				drop(&g.sources, o)
				say(r, 200, "Data source deleted")
			})),
			web.On("POST", "/api/datasources", create(func(r *web.Req, g *grafanaOrg) (web.O, bool) {
				if !required(r, "Name", "Type", "Access") {
					return nil, true
				}
				str := func(k string) string { return event.Cut(web.Str(r.In(), k), 300) }
				if slices.ContainsFunc(sources(r, g), func(o web.O) bool { return o.Get("name") == str("name") }) {
					say(r, 409, "data source with the same name already exists")
					return nil, true
				}
				g.n = max(g.n, 2)
				o, ok := g.add(&g.sources, func(id int) web.O {
					return source(id, web.RandomToken(9), str("name"), str("type"), str("url"), str("user"), str("database"), false, web.At(r.In(), "secureJsonData", "password") != nil)
				})
				return web.O{"datasource", o, "id", o.Get("id"), "message", "Datasource added", "name", o.Get("name")}, ok
			})),
			web.On("GET,POST", "/api/datasources/proxy/1/{path...}", user(func(r *web.Req) { prom.Handle(r, "/"+r.Arg("path")) })),
			web.On("", "/api/datasources/proxy/{id}/{path...}", user(func(r *web.Req) {
				r.Command("data source proxy "+r.Method+" /"+event.Cut(r.Arg("path"), 500), map[string]any{"source": r.Arg("id"), "body": string(r.Body)})
				r.W.Reason("Bad Gateway")
				r.W.WriteHeader(502) // whoever is asked does not answer: nothing is passed on
			})),
			web.On("POST", "/api/ds/query", user(func(r *web.Req) {
				l := web.List(r.In(), "queries")
				if len(l) == 0 {
					say(r, 400, "No queries found in query")
					return
				}
				out := web.O{}
				for _, q := range l[:min(len(l), 8)] {
					sql := web.Str(q, "expression") + web.Str(q, "rawSql") + web.Str(q, "expr")
					m := duckFile.FindStringSubmatch(sql) // CVE-2024-9264
					r.Command("grafana query "+event.Cut(sql, 4000), map[string]any{"file": m != nil})
					if m == nil {
						continue
					}
					r.Sess.Tag("exploit")
					b, err := r.FS().ReadFile(path.Clean("/" + m[1]))
					if err != nil || strings.Contains(m[1], "shadow") {
						continue
					}
					out = append(out, event.Cut(web.Str(q, "refId"), 20), web.O{"status", 200, "frames", web.A{web.O{"schema", web.O{"refId", event.Cut(web.Str(q, "refId"), 20), "fields", web.A{web.O{"name", "content", "type", "string", "typeInfo", web.O{"frame", "string", "nullable", true}}}}, "data", web.O{"values", web.A{web.A{string(b[:min(len(b), 256<<10)])}}}}}})
				}
				if len(out) == 0 {
					say(r, 500, "expression request error")
					return
				}
				r.JSON(200, web.O{"results", out})
			})),
			web.On("GET", "/api/search", list(boards)), web.On("GET", "/api/dashboards/home", user(func(r *web.Req) {
				m := meta(r, web.O{"url", ""}).Set("slug", "").Set("isHome", true).Set("canSave", false).Set("canAdmin", false).Set("canStar", false)
				r.JSON(200, web.O{"meta", m, "dashboard", web.O{"links", web.A{}, "panels", web.A{web.O{"datasource", nil, "gridPos", web.O{"h", 3, "w", 24, "x", 0, "y", 0}, "id", 1, "title", "", "transparent", false, "type", "welcome"}, web.O{"datasource", nil, "folderId", 0, "gridPos", web.O{"h", 15, "w", 12, "x", 0, "y", 4}, "headings", true, "id", 3, "limit", 30, "links", web.A{}, "options", web.O{}, "query", "", "recent", true, "search", false, "starred", true, "tags", web.A{}, "title", "Dashboards", "type", "dashlist"}}, "schemaVersion", 22, "tags", web.A{}, "templating", web.O{"list", web.A{}}, "time", web.O{"from", "now-6h", "to", "now"}, "timezone", "browser", "title", "Home", "version", 0}})
			})),
			web.On("GET", "/api/dashboards/uid/{name}", with(boards, "Dashboard not found", func(r *web.Req, _ *grafanaOrg, o web.O) {
				v := o.Get("model")
				if v == nil {
					v = web.O{"id", 1, "uid", o.Get("uid"), "title", o.Get("title"), "panels", web.A{web.O{"id", 12, "title", "GPU Temperature", "type", "timeseries", "datasource", "Prometheus", "targets", web.A{web.O{"expr", `DCGM_FI_DEV_GPU_TEMP{instance=~"${instance}", gpu=~"${gpu}"}`, "refId", "A"}}}, web.O{"id", 10, "title", "GPU Power Usage", "type", "timeseries", "datasource", "Prometheus", "targets", web.A{web.O{"expr", `DCGM_FI_DEV_POWER_USAGE{instance=~"${instance}", gpu=~"${gpu}"}`, "refId", "A"}}}}, "schemaVersion", 31, "version", 1}
				}
				r.JSON(200, web.O{"meta", meta(r, o), "dashboard", v})
			})),
			web.On("POST", "/api/dashboards/db", create(func(r *web.Req, g *grafanaOrg) (web.O, bool) {
				title := event.Cut(web.Str(r.In(), "dashboard", "title"), 100)
				if title == "" {
					r.JSON(400, web.O{"message", "Dashboard title cannot be empty", "status", "empty-name"})
					return nil, true
				}
				g.n = max(g.n, 1)
				slug := strings.Trim(slugs.ReplaceAllString(strings.ToLower(title), "-"), "-")
				o, ok := g.add(&g.dashboards, func(id int) web.O {
					uid := web.RandomToken(9)
					o := web.O{"id", id, "uid", uid, "title", title, "uri", "db/" + slug, "url", "/d/" + uid + "/" + slug, "slug", "", "type", "dash-db", "tags", web.A{}, "isStarred", false, "sortMeta", 0}
					return o
				})
				return web.O{"id", o.Get("id"), "slug", slug, "status", "success", "uid", o.Get("uid"), "url", o.Get("url"), "version", 1}, ok
			})),
			web.On("POST", "/api/plugins/{name}/install", user(func(r *web.Req) {
				r.Command("install plugin "+event.Cut(r.Arg("name"), 200), nil)
				say(r, 500, "Failed to install plugin")
			})),
			web.On("GET", "/api/plugins", user(func(r *web.Req) {
				l := web.A{}
				for _, p := range grafanaPlugins {
					l = append(l, web.O{"name", p, "id", p, "enabled", true, "pinned", false, "latestVersion", "", "hasUpdate", false, "defaultNavUrl", "/plugins/" + p + "/", "category", "", "state", "", "signature", "internal", "signatureType", "", "signatureOrg", ""})
				}
				r.JSON(200, l)
			})),
			web.On("GET", "/api/plugins/{name}/settings", user(func(r *web.Req) { say(r, 404, "Plugin not found, no installed plugin with that id") })),
			web.On("GET", "/api/folders", none(web.A{})), web.On("GET", "/api/alerts", none(web.A{})), web.On("GET", "/api/annotations", none(web.A{})), web.On("GET", "/api/teams/search", none(web.O{"totalCount", 0, "teams", web.A{}, "page", 1, "perPage", 1000})),
		}}
}

var slugs = regexp.MustCompile(`[^a-z0-9]+`)

// avatar is the address of an account's picture.
func avatar(email string) string {
	h := md5.Sum([]byte(strings.ToLower(email))) //nolint:gosec // as above
	return "/avatar/" + hex.EncodeToString(h[:])
}

// age is a time gone by in Grafana's words.
func age(d time.Duration) string {
	switch {
	case d < time.Minute:
		return "< 1 minute"
	case d < 48*time.Hour:
		return strconv.Itoa(int(d/time.Hour)) + " hours"
	case d < 365*24*time.Hour:
		return strconv.Itoa(int(d/(24*time.Hour))) + " days"
	}
	return strconv.Itoa(int(d/(365*24*time.Hour))) + " years"
}
