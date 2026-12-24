package web

import (
	"encoding/base64"
	"fmt"
	"html/template"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/httpx"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

// own is what the site's own pages are called here, and where they are.
type own struct {
	Title, Version, Files          string // Files is the directory that uploads go to: "/uploads"
	Dash, Ping, Upload, Fetch      []string
	Read                           []string // hands out a file named in the field Field
	Field, Docs                    string
	Name, Pass, Enter, Help, Class string
	Side                           int // which way the sign-in page is laid out
	Style                          template.CSS
}

func (s *site) ownPages() own {
	seed, st := s.m.Seed, s.m.Story
	one := func(label string, l ...string) []string { return s.choose(label, 1, l...) }
	pick := func(label string, l ...string) string { return seed.Pick("web/"+label, l...) }
	o := own{Title: st.Title("portal"), Version: fmt.Sprintf("%d.%d.%d", 1+seed.Int("web/version/1", 5), seed.Int("web/version/2", 12), seed.Int("web/version/3", 9)),
		Files: one("files", "/uploads", "/files", "/media", "/shared", "/data", "/storage")[0],
		Dash:  one("dash", "/dashboard", "/overview", "/nodes", "/home", "/cluster", "/console/home", "/ui"),
		Ping:  one("ping", "/diagnostics", "/tools/ping", "/netcheck", "/admin/ping", "/tools/network", "/reachability", "/nodes/ping"), Upload: one("upload", "/upload", "/datasets/upload", "/import", "/files/new", "/submit", "/scripts/upload"),
		Fetch: one("fetch", "/fetch", "/proxy", "/api/fetch", "/import/url", "/preview", "/webhook/test"), Read: one("read", "/download", "/view", "/file", "/docs/get", "/export", "/logs/read", "/report"),
		Field: one("field", "file", "path", "name", "doc", "f", "filename", "document")[0], Docs: one("docs", "/swagger.json", "/openapi.json", "/v3/api-docs", "/api/swagger.json", "/api-docs.json", "/docs/openapi.json")[0],
		Name: pick("word/name", "User name", "Username", "Login", "Account", "User", "Email or user name"), Pass: pick("word/pass", "Password", "Passphrase", "Your password"), Enter: pick("word/enter", "Sign in", "Log in", "Continue", "Enter", "Login"),
		Help: pick("word/help", "Use your LDAP account.", "Accounts are the same as for SSH.", "Ask the "+st.Team+" team for an account.", "Access is for "+st.Organisation+" staff.", "No account? Write to "+st.People[0].First+".", "Sessions end after 8 hours.", ""),
		Side: seed.Int("web/side", 4)}
	o.Class = string(rune('a'+seed.Int("web/class", 26))) + seed.Hex("web/class", 1+seed.Int("web/class/n", 4))
	o.Style = stylesheet(seed, o.Class)
	return o
}

// stylesheet is written anew for each install: colours, sizes, the names of the classes and the order of the rules.
func stylesheet(seed identity.Seed, c string) template.CSS {
	r := seed.Rand("web/style")
	n := func(lo, hi int) int { return lo + r.IntN(hi-lo+1) }
	hue, back := r.IntN(360), r.IntN(360)
	font := seed.Pick("web/font", `"Segoe UI",Roboto,sans-serif`, "system-ui,sans-serif", `Inter,"Helvetica Neue",Arial,sans-serif`, "Verdana,Geneva,sans-serif", `"Open Sans",Arial,sans-serif`, "ui-sans-serif,system-ui,sans-serif", `"Trebuchet MS",sans-serif`)
	rules := []string{
		"*{box-sizing:border-box}",
		fmt.Sprintf("body{margin:0;background:hsl(%d,%d%%,%d%%);color:#%02x%02x%02x;font:%dpx/1.%d %s}", back, n(4, 20), n(94, 98), n(16, 40), n(16, 44), n(20, 52), n(14, 16), n(4, 6), font),
		fmt.Sprintf("header{background:hsl(%d,%d%%,%d%%);color:#fff;padding:%dpx %dpx;display:flex;align-items:center;gap:%dpx}", hue, n(20, 60), n(12, 24), n(9, 16), n(18, 32), n(14, 30)),
		"header a{color:inherit;text-decoration:none;opacity:.8}", "header a:hover{opacity:1}", "header span{margin-left:auto;font-family:monospace}",
		fmt.Sprintf("main{max-width:%dpx;margin:%dpx auto;padding:0 %dpx}", n(48, 60)*20, n(20, 36), n(16, 28)),
		fmt.Sprintf("h1{font-size:%dpx;font-weight:%d}", n(20, 28), n(4, 7)*100), fmt.Sprintf("h2{font-size:%dpx;margin:%dpx 0 8px}", n(15, 19), n(20, 34)),
		"table{width:100%;border-collapse:collapse;background:#fff}", fmt.Sprintf("td,th{padding:%dpx %dpx;text-align:left;border-bottom:1px solid hsl(%d,10%%,%d%%)}", n(5, 10), n(8, 14), back, n(82, 90)),
		"." + c + "-n{text-align:right}",
		fmt.Sprintf("label{display:block;margin:%dpx 0 %dpx}", n(10, 18), n(3, 6)),
		fmt.Sprintf("input[type=text],input[type=password]{width:100%%;height:%dpx;padding:0 %dpx;border:1px solid hsl(%d,10%%,%d%%);border-radius:%dpx;font:inherit}", n(34, 44), n(8, 12), back, n(62, 76), n(0, 8)),
		fmt.Sprintf("button{height:%dpx;padding:0 %dpx;border:0;border-radius:%dpx;background:hsl(%d,%d%%,%d%%);color:#fff;font:inherit;cursor:pointer}", n(34, 44), n(14, 24), n(0, 8), hue, n(45, 85), n(28, 42)),
		"." + c + "-err{padding:8px 12px;" + fmt.Sprintf("background:hsl(%d,80%%,94%%);border-left:%dpx solid hsl(%d,60%%,40%%)}", n(0, 20), n(2, 5), n(0, 20)),
		fmt.Sprintf("pre{background:hsl(%d,20%%,%d%%);color:#eee;padding:%dpx;overflow:auto}", hue, n(8, 16), n(10, 16)),
		fmt.Sprintf(".%s-box{width:min(%dpx,100%%);padding:%dvh %dpx %dpx}", c, n(36, 46)*10, n(8, 16), n(24, 48), n(24, 40)),
		fmt.Sprintf(".%s-side{flex:1;background:hsl(%d,%d%%,%d%%);color:#ccc;padding:%dvh %dpx}", c, hue, n(20, 50), n(10, 20), n(8, 16), n(28, 60)),
		"dl{display:grid;grid-template-columns:auto 1fr;gap:" + fmt.Sprintf("%dpx %dpx}", n(4, 10), n(14, 28)), "dd{margin:0}",
	}
	r.Shuffle(len(rules), func(i, j int) { rules[i], rules[j] = rules[j], rules[i] })
	return template.CSS(strings.Join(rules, seed.Pick("web/style/sep", "\n", "", " ", "\n  "))) //nolint:gosec // made here
}

// portal is the site itself. It gives way to a program that has the front page of a port.
func (s *site) portal() product {
	o := s.own
	exact := map[string]func(*req){
		"/": (*req).home, "/index.html": (*req).home, "/index.php": func(q *req) {
			if q.s.m.Story.HasOn("nextjs", q.port) && !q.s.m.Story.AllBait() { // that site is not in PHP
				q.fail(http.StatusNotFound)
				return
			}
			q.home()
		},
		"/login": (*req).signIn, "/api/v1/login": (*req).signIn, "/admin/": func(q *req) { q.redirect("/login") }, o.Files + "/": func(q *req) { q.fail(http.StatusForbidden) },
		"/logout": func(q *req) {
			q.redirect("/login", "Set-Cookie", "session=; path=/; expires=Thu, 01 Jan 1970 00:00:00 GMT; HttpOnly")
		},
		o.Docs: (*req).swagger, "/sitemap.xml": (*req).sitemap,
	}
	for _, x := range []struct {
		paths []string
		page  func(*req)
	}{{o.Dash, (*req).dashboard}, {o.Ping, (*req).ping}, {o.Upload, (*req).upload}, {o.Fetch, (*req).fetch}} {
		for _, p := range x.paths {
			exact[p] = func(q *req) {
				if !q.signedIn("session") {
					q.redirect("/login")
					return
				}
				x.page(q)
			}
		}
	}
	for _, p := range o.Read {
		exact[p] = (*req).readFile
	}
	return product{name: "portal", front: (*req).home, exact: exact, under: map[string]func(*req){"/api/": (*req).api},
		on: func(port uint16) bool {
			if port == 80 || port == 443 || s.m.Story.AllBait() {
				return s.m.Story.AllBait() || !s.m.Story.HasOn("wordpress", port)
			}
			for i := range s.products {
				if p := &s.products[i]; p.name != "portal" && p.front != nil && s.has(p, port) {
					return false
				}
			}
			return true
		},
		first: func(q *req) bool {
			switch q.r.Method {
			case http.MethodPut, http.MethodDelete, http.MethodPatch:
				if strings.HasPrefix(q.path, "/api/") {
					q.dynamic(http.StatusMethodNotAllowed, "application/json", `{"error":"method not allowed"}`)
					return true
				}
			}
			return false
		}}
}

func (q *req) home() {
	switch {
	case q.r.Method == http.MethodPost && q.get("username", "user", "email", "login") == "":
		q.fail(http.StatusMethodNotAllowed)
	case q.r.Method == http.MethodPost:
		q.signIn()
	case q.signedIn("session"):
		q.redirect(q.s.own.Dash[0])
	default:
		q.page("login.html", nil)
	}
}

// signIn takes credentials from a form or from JSON.
func (q *req) signIn() {
	api := strings.HasPrefix(q.path, "/api/") || strings.Contains(q.r.Header.Get("Content-Type"), "json")
	if q.r.Method != http.MethodPost {
		if api {
			q.dynamic(http.StatusMethodNotAllowed, "application/json", `{"error":"method not allowed"}`, "Allow", "POST")
			return
		}
		q.page("login.html", nil)
		return
	}
	user, given, ok := q.login("admin")
	switch {
	case api && !given:
		q.dynamic(http.StatusBadRequest, "application/json", `{"error":"username and password are required"}`)
	case api && !ok:
		q.dynamic(http.StatusUnauthorized, "application/json", `{"error":"invalid credentials"}`)
	case api:
		t := q.s.seal("token", 64)
		q.json(toJSON(map[string]any{"token": t, "expires_in": 86400, "user": map[string]any{"id": 1, "username": user, "role": "admin"}}), "Set-Cookie", q.session("session", 48))
	case !ok:
		q.page("login.html", map[string]any{"Error": "The user name or the password is wrong."})
	default:
		q.redirect(q.s.own.Dash[0], "Set-Cookie", q.session("session", 48))
	}
}

func (q *req) dashboard() { q.page("dashboard.html", q.overview(time.Now())) }

// ping has the flaw that such pages have: what is typed goes to a shell.
func (q *req) ping() {
	data := map[string]any{}
	if h := q.get("host"); h != "" {
		data["Host"], data["Output"] = h, q.run("ping -c 2 -W 1 "+h+" 2>&1")
	}
	q.page("diagnostics.html", data)
}

func (q *req) upload() {
	if q.r.Method != http.MethodPost {
		q.page("upload.html", nil)
		return
	}
	names := q.store(q.s.uploads())
	if len(names) == 0 {
		q.pageAs(http.StatusBadRequest, "upload.html", map[string]any{"Error": "Choose a file to upload."})
		return
	}
	q.page("upload.html", map[string]any{"Files": names})
}

func (s *site) uploads() string { return root + s.own.Files }

func (q *req) sitemap() {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n" + `<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">` + "\n")
	for _, p := range []string{"/", "/login", q.s.own.Docs} {
		b.WriteString("  <url><loc>" + template.HTMLEscapeString(q.origin()+p) + "</loc><lastmod>" + deployed(q.s.m).Format("2006-01-02") + "</lastmod></url>\n")
	}
	q.dynamic(http.StatusOK, "text/xml", b.String()+"</urlset>\n")
}

// readFile is a page that hands out the file named in a parameter, and does not look where that leads.
func (q *req) readFile() {
	o := q.s.own
	name := q.get(o.Field)
	if name == "" {
		q.dynamic(http.StatusBadRequest, "application/json", `{"error":"`+o.Field+` is required"}`)
		return
	}
	filter, filtered := strings.CutPrefix(name, "php://filter/")
	if filtered {
		_, name, _ = strings.Cut(filter, "resource=")
	}
	b, ok := q.disk(strings.TrimPrefix(name, "file://"))
	switch {
	case !ok:
		q.dynamic(http.StatusNotFound, "application/json", `{"error":"no such file"}`)
	case filtered && strings.Contains(filter, "base64-encode"):
		q.html(base64.StdEncoding.EncodeToString(b))
	default:
		q.dynamic(http.StatusOK, "application/octet-stream", string(b))
	}
}

// disk reads a file of the pretend machine as this source sees it, with the web server's rights.
func (q *req) disk(name string) ([]byte, bool) {
	name, _, _ = strings.Cut(name, "\x00")
	if !strings.HasPrefix(name, "/") {
		name = q.s.uploads() + "/" + name
	}
	q.webroot()
	b, err := q.fs(33).ReadFile(name)
	return b, err == nil && len(b) <= 4<<20
}

// fetch is a page that fetches a URL for its user. It fetches nothing: it knows the cloud metadata services, which is
// what it is used to reach, and to everything else there is no route.
func (q *req) fetch() {
	target := q.get("url", "uri", "path", "dest", "u", "target", "link", "src")
	if target == "" {
		q.dynamic(http.StatusBadRequest, "application/json", `{"error":"url is required"}`)
		return
	}
	httpx.Log(q.r, event.Event{Kind: event.Download, URL: target, UserAgent: q.r.UserAgent(), Data: map[string]any{"outcome": "answered here", "tool": "web"}})
	body, ok := metadata(q.s.m, target)
	if !ok {
		q.fail(http.StatusBadGateway)
		return
	}
	q.dynamic(http.StatusOK, "text/plain", body)
}

// job is a line of the portal's queue.
type job struct {
	ID       int    `json:"id"`
	Name     string `json:"name"`
	User     string `json:"user"`
	Node     string `json:"node"`
	GPUs     int    `json:"gpus"`
	State    string `json:"state"`
	Started  string `json:"started,omitempty"`
	Duration string `json:"elapsed,omitempty"`
}

// jobs is the scheduler's queue, as squeue on the machine has it.
func jobs(m *identity.Machine, now time.Time) (l []job) {
	for _, q := range slices.Backward(world.Jobs(m, now)) {
		if !q.End.IsZero() {
			continue
		}
		x := job{ID: q.ID, Name: q.Name, User: q.User, Node: "(Resources)", GPUs: q.Want * len(m.GPUs), State: q.State}
		if q.State == "RUNNING" {
			x.Node, x.Started, x.Duration = strings.Join(q.Nodes, ","), q.Start.UTC().Format("2006-01-02T15:04:05"), q.Elapsed(now)
		}
		l = append(l, x)
	}
	return l
}

// overview is the machine as the source has left it: a model server that it stopped no longer fills the GPUs.
func (q *req) overview(now time.Time) map[string]any {
	m := q.s.m
	j := box.JobOf(q.s.d, httpx.Conn(q.r).Sess.Src.Addr(), now)
	mem, load := telemetry.MemoryAt(m, now), j.Load(m, now)
	return map[string]any{"GPUs": j.GPUs(m, now), "Jobs": jobs(m, now), "Memory": fmt.Sprintf("%d / %d GiB", mem.Used()>>20, mem.Total>>20), "Load": fmt.Sprintf("%.2f, %.2f, %.2f", load[0], load[1], load[2]),
		"Uptime": int(m.Uptime(now).Hours() / 24), "Model": world.Served(m), "Peers": world.Peers(m)[:5]}
}

// allowed reports whether a request to the API may see what is not for everybody.
func (q *req) allowed() bool {
	if u, p, ok := q.r.BasicAuth(); ok {
		return q.enter(u, p, "admin")
	}
	key, _ := strings.CutPrefix(q.r.Header.Get("Authorization"), "Bearer ")
	if key += q.r.Header.Get("X-Api-Key"); key != "" {
		ok := key == q.s.k.gateway || q.s.sealed("token", key)
		q.offered("", key, ok)
		return ok
	}
	return q.signedIn("session")
}

// api is the portal's own, as its description says.
func (q *req) api() {
	m, o, now := q.s.m, q.s.own, time.Now()
	p := strings.TrimSuffix(q.path, "/")
	switch p {
	case "/api", "/api/v1":
		q.json(toJSON(map[string]any{"name": o.Title, "version": o.Version, "docs": o.Docs}))
		return
	case "/api/v1/health":
		q.json(`{"status":"ok"}`)
		return
	case "/api/v1/version":
		q.json(toJSON(map[string]any{"version": o.Version, "model": m.Model, "driver": m.Versions.Driver, "cuda": m.Versions.CUDA}))
		return
	}
	pages := map[string]func() any{
		"/api/v1/nodes": func() any {
			l := []any{map[string]any{"name": m.Hostname, "ip": m.PrivateIP.String(), "model": m.Model, "gpus": len(m.GPUs), "state": "allocated"}}
			for i, p := range world.Peers(m)[:5] {
				l = append(l, map[string]any{"name": p.Name, "ip": p.IP.String(), "model": m.Model, "gpus": len(m.GPUs), "state": m.Seed.Pick(fmt.Sprint("web/peer/", i), "allocated", "allocated", "idle", "mixed", "drained")})
			}
			return l
		},
		"/api/v1/gpus": func() any {
			var l []any
			for _, g := range box.JobOf(q.s.d, httpx.Conn(q.r).Sess.Src.Addr(), now).GPUs(m, now) {
				l = append(l, map[string]any{"index": g.Index, "uuid": g.UUID, "name": m.GPUName, "memory_total_mib": m.GPUMemMiB, "memory_used_mib": g.MemUsedMiB, "utilization": g.UtilPct, "temperature": g.TempC, "power_w": int(g.PowerW)})
			}
			return l
		},
		"/api/v1/jobs": func() any { return jobs(m, now) },
		"/api/v1/users": func() any {
			s := world.Staff(m)
			return []any{map[string]any{"id": 1, "username": s[0], "role": "admin"}, map[string]any{"id": 2, "username": s[1], "role": "user"}, map[string]any{"id": 3, "username": s[2], "role": "service"}}
		},
		"/api/v1/keys": func() any {
			return []any{map[string]any{"id": 1, "name": "gateway", "key": q.s.k.gateway, "scopes": []string{"inference"}, "last_used": now.UTC().Add(-m.Story.Ago("web/key", 40*time.Second, now)).Format(time.RFC3339)}}
		},
	}
	page := pages[p]
	switch {
	case page == nil:
		q.dynamic(http.StatusNotFound, "application/json", `{"error":"not found"}`)
	case !q.allowed():
		q.dynamic(http.StatusUnauthorized, "application/json", `{"error":"unauthorized"}`, "WWW-Authenticate", "Bearer")
	case q.r.Method != http.MethodPost:
		q.json(toJSON(page()))
	case p != "/api/v1/jobs":
		q.dynamic(http.StatusMethodNotAllowed, "application/json", `{"error":"method not allowed"}`)
	default: // a job's command is a command
		c := q.get("command", "script", "entrypoint", "cmd")
		if c == "" {
			q.dynamic(http.StatusBadRequest, "application/json", `{"error":"command is required"}`)
			return
		}
		out, status := q.runAs("www-data", c)
		q.json(toJSON(map[string]any{"id": world.Jobs(m, time.Now())[0].ID + 1, "state": "COMPLETED", "exit_code": status, "output": out}))
	}
}

func (q *req) swagger() {
	op := func(text string, public bool) map[string]any {
		o := map[string]any{"summary": text, "responses": map[string]any{"200": map[string]string{"description": "OK"}}}
		if !public {
			o["security"] = []any{map[string]any{"bearer": []string{}}}
		}
		return o
	}
	get := func(text string) map[string]any { return map[string]any{"get": op(text, false)} }
	q.json(toJSON(map[string]any{"openapi": "3.0.3", "info": map[string]string{"title": q.s.own.Title + " API", "version": q.s.own.Version}, "servers": []any{map[string]string{"url": q.origin()}},
		"components": map[string]any{"securitySchemes": map[string]any{"bearer": map[string]string{"type": "http", "scheme": "bearer"}}},
		"paths": map[string]any{"/api/v1/health": map[string]any{"get": op("Health", true)}, "/api/v1/login": map[string]any{"post": op("Get a token for a user name and password", true)}, "/api/v1/nodes": get("List nodes"), "/api/v1/gpus": get("GPU readings"),
			"/api/v1/jobs": map[string]any{"get": op("List jobs", false), "post": op("Run a command on a node", false)}, "/api/v1/users": get("List users"), "/api/v1/keys": get("List API keys")}}))
}
