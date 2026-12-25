package web

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/httpx"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/story"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

// own is what the site's own pages are called here, and where they are.
type own struct {
	Title, Version, Files          string // Files is the directory that uploads go to: "/uploads"
	Dash, Ping, Upload, Fetch      []string
	Read                           []string // hands out a file named in the field Field
	Field, Docs, Cookie            string
	API                            string // what the paths of the API begin with: "/api/v1/"
	Nodes, GPUs, Jobs, Users, Keys string // and end with
	User                           string // the name of the first field of the sign-in form
}

func (s *site) ownPages() own {
	seed := s.m.Seed
	one := func(label string, l ...string) []string { return s.choose(label, 1, l...) }
	return own{Title: s.m.Story.Title("portal"), Version: fmt.Sprintf("%d.%d.%d", 1+seed.Int("web/version/1", 5), seed.Int("web/version/2", 12), seed.Int("web/version/3", 9)),
		Files: one("files", "/uploads", "/files", "/media", "/shared", "/data", "/storage")[0],
		Dash:  one("dash", "/dashboard", "/overview", "/nodes", "/home", "/cluster", "/console/home", "/ui"),
		Ping:  one("ping", "/diagnostics", "/tools/ping", "/netcheck", "/admin/ping", "/tools/network", "/reachability", "/nodes/ping"), Upload: one("upload", "/upload", "/datasets/upload", "/import", "/files/new", "/submit", "/scripts/upload"),
		Fetch: one("fetch", "/fetch", "/proxy", "/api/fetch", "/import/url", "/preview", "/webhook/test"), Read: one("read", "/download", "/view", "/file", "/docs/get", "/export", "/logs/read", "/report"),
		Field: one("field", "file", "path", "name", "doc", "f", "filename", "document")[0], Docs: one("docs", "/swagger.json", "/openapi.json", "/v3/api-docs", "/api/swagger.json", "/api-docs.json", "/docs/openapi.json")[0],
		Cookie: one("cookie", "session", "sid", "token", "auth_session", "SESSIONID", "sess")[0], User: one("user", "username", "user", "login", "email", "account")[0],
		API: one("api", "/api/v1/", "/api/", "/api/v2/", "/api/v1/", "/api/internal/", "/api/v3/")[0], Nodes: one("nodes", "nodes", "hosts", "machines", "servers", "cluster/nodes")[0],
		GPUs: one("gpus", "gpus", "devices", "accelerators", "gpu", "metrics/gpus")[0], Jobs: one("jobs", "jobs", "tasks", "runs", "queue", "submissions")[0],
		Users: one("users", "users", "accounts", "members", "people")[0], Keys: one("keys", "keys", "tokens", "api-keys", "credentials")[0]}
}

// portal is the site itself. The front page is not its: whoever puts a page for the staff on a server seldom does it
// there, and what a search engine keeps of every server should be what millions of servers say.
func (s *site) portal() product {
	o := s.own
	exact := map[string]func(*req){
		"/login": (*req).signIn, o.API + "login": (*req).signIn, "/admin/": func(q *req) { q.redirect("/login") }, o.Files + "/": func(q *req) {
			q.by = "" // the files are not the program's
			q.fail(http.StatusForbidden)
		},
		"/logout": func(q *req) {
			q.redirect("/login", "Set-Cookie", o.Cookie+"=; path=/; expires=Thu, 01 Jan 1970 00:00:00 GMT; HttpOnly")
		},
		o.Docs: (*req).swagger, "/sitemap.xml": (*req).sitemap,
	}
	if s.m.Story.AllBait() {
		exact["/index.html"], exact["/index.php"] = (*req).home, (*req).home
	}
	for _, x := range []struct {
		paths []string
		page  func(*req)
	}{{o.Dash, (*req).dashboard}, {o.Ping, (*req).ping}, {o.Upload, (*req).upload}, {o.Fetch, (*req).fetch}} {
		for _, p := range x.paths {
			exact[p] = func(q *req) {
				if !q.signedIn(o.Cookie) && !q.middle() {
					q.away()
					return
				}
				x.page(q)
			}
		}
	}
	for _, p := range o.Read {
		exact[p] = (*req).readFile
	}
	under := map[string]func(*req){"/api/": (*req).api}
	s.asks(exact, under)
	return product{name: "portal", front: (*req).front, exact: exact, under: under,
		on: func(port uint16) bool {
			if s.alone() {
				return false
			}
			if port == 80 || port == 443 || s.m.Story.AllBait() {
				return s.m.Story.AllBait() || !slices.ContainsFunc(s.m.Story.Products(port), story.OwnsSite)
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
					q.no(http.StatusMethodNotAllowed, notAllowed)
					return true
				}
			}
			return false
		}}
}

// front is what the bare address of the server says.
func (q *req) front() {
	if q.s.appFront(q.port) { // a page of theirs is what they are known by
		q.home()
		return
	}
	switch world.WebFront(q.s.m) {
	case http.StatusOK:
		if q.r.Method == http.MethodPost {
			q.fail(http.StatusMethodNotAllowed)
			return
		}
		page := world.NginxWelcome
		if q.s.caddy {
			page = world.CaddyWelcome
		}
		q.static(&file{body: []byte(page), mtime: q.s.m.Installed, ctype: "text/html"})
	case http.StatusFound:
		q.redirect("/login")
	default:
		q.by = "" // there is no page, and no program that says so
		q.fail(world.WebFront(q.s.m))
	}
}

// What the API has to say when it does not do as it is asked, each in the words of one install or another.
const (
	notAllowed   = "method not allowed|Method Not Allowed|Method not allowed|unsupported method"
	noFields     = "username and password are required|missing credentials|Missing username or password|username or password is empty|bad request"
	wrong        = "invalid credentials|Invalid username or password|bad credentials|Login failed|incorrect password|authentication failed"
	notFound     = "not found|Not Found|no such endpoint|Resource not found|unknown path"
	noKey        = "unauthorized|Unauthorized|authentication required|Not authenticated|missing or invalid token|login required"
	noCommand    = "command is required|missing command|Field required: command|command must not be empty"
	noSuchFile   = "no such file|file not found|File not found|not found|does not exist"
	wrongOnPage  = "The user name or the password is wrong.|Invalid username or password.|Login failed.|Wrong user name or password|Incorrect login, try again.|Sorry, that did not work."
	aboutTheForm = "Use your LDAP account.|Accounts are the same as for SSH.|Lost your password? Ask an administrator.|Internal use only.|Sessions end after 8 hours.|Authorised users only.| | "
)

func (q *req) no(code int, text string, more ...string) {
	q.dynamic(code, "application/json", q.s.skin.no(code, text), more...)
}

func (q *req) answer(v any, more ...string) { q.json(q.s.skin.json(v), more...) }

// own writes a page of the site.
func (q *req) own(code int, title string, body ...any) {
	k, more := *q.s.skin, []string(nil)
	var head []el
	if st := q.s.m.Story; st.HasOn("nextjs", q.port) {
		k.indent = "" // React has it all on one line
		for _, c := range q.s.chunks() {
			head = append(head, e("script").with("src", c, "async", ""))
		}
		more = []string{"X-Powered-By", "Next.js"}
	} else if st.HasOn("vite", q.port) {
		head = append(head, e("script").with("type", "module", "src", "/@vite/client"))
	}
	q.dynamic(code, "text/html; charset=UTF-8", k.render(title, head, body...), more...)
}

func (q *req) home() {
	switch {
	case q.r.Method == http.MethodPost && q.get("username", "user", "email", "login", "account") == "":
		q.fail(http.StatusMethodNotAllowed)
	case q.r.Method == http.MethodPost:
		q.signIn()
	case q.signedIn(q.s.own.Cookie):
		q.redirect(q.s.own.Dash[0])
	default:
		q.signInPage("")
	}
}

func (q *req) signInPage(message string) {
	k, o, m := q.s.skin, q.s.own, q.s.m
	fields := []any{k.field(k.say("User name|Username|Login|Account|User|Your account"), "text", o.User, "", "autocomplete", "username"), k.field(k.say("Password|Passphrase|Your password"), "password", "password", "", "autocomplete", "current-password")}
	box := []any{e("title", k.titled(o.Title, "Sign in|Log in|Login|%|%|% login"))}
	if message != "" {
		box = append(box, e("bad", message))
	}
	box = append(box, k.form("post", "/login", k.say("Sign in|Log in|Continue|Enter|Login|Submit|Go"), nil, fields...))
	about := []any{}
	for _, l := range []string{k.say(aboutTheForm), k.titled(o.Title, " | |"+m.Hostname+"|% "+o.Version+"|v"+o.Version+"|"+m.Story.Organisation+"|"+m.Story.Team+", "+m.Story.Organisation)} {
		if l != " " {
			about = append(about, e("div", l))
		}
	}
	if len(about) > 0 {
		box = append(box, e("about", about...))
	}
	q.own(http.StatusOK, k.titled(o.Title, "%|%|Sign in - %|% - Login|Login|% :: Log in"), e("box", box...))
}

// signIn takes credentials from a form or from JSON.
func (q *req) signIn() {
	o := q.s.own
	api := strings.HasPrefix(q.path, "/api/") || strings.Contains(q.r.Header.Get("Content-Type"), "json")
	if q.r.Method != http.MethodPost {
		if api {
			q.no(http.StatusMethodNotAllowed, notAllowed, "Allow", "POST")
			return
		}
		q.signInPage("")
		return
	}
	user, given, ok := q.login("admin")
	switch {
	case api && !given:
		q.no(http.StatusBadRequest, noFields)
	case api && !ok:
		q.no(http.StatusUnauthorized, wrong)
	case api:
		q.answer(obj{"token", q.s.seal("token", 64), "expires_in", 3600 * (1 + q.s.m.Seed.Int("web/expires", 24)), "user", obj{"id", 1, "username", user, "role", "admin"}}, "Set-Cookie", q.session(o.Cookie, 48))
	case !ok:
		q.signInPage(q.s.skin.say(wrongOnPage))
	default:
		q.redirect(o.Dash[0], "Set-Cookie", q.session(o.Cookie, 48))
	}
}

// inside writes a page for who has signed in, with the site's menu over it.
func (q *req) inside(code int, title string, body ...any) {
	k, o := q.s.skin, q.s.own
	bar := append([]any{e("brand", o.Title)}, k.links(k.say("Nodes|Cluster|Overview|Home"), o.Dash[0], k.say("Ping|Network|Diagnostics|Reachability"), o.Ping[0], k.say("Upload|Files|Import|Submit"), o.Upload[0], k.say("API|API docs|Docs|Reference"), o.Docs, k.say("Sign out|Log out|Logout|Exit"), "/logout")...)
	q.own(code, k.titled(o.Title, title+" - %|"+title+"|%|% :: "+title), e("bar", append(bar, e("who", q.s.m.Hostname))...), e("page", append([]any{e("title", title)}, body...)...))
}

func (q *req) dashboard() {
	m, k, now := q.s.m, q.s.skin, time.Now()
	j := box.JobOf(q.s.d, httpx.Conn(q.r).Sess.Src.Addr(), now)
	mem, load, gpus, queue, peers := telemetry.MemoryAt(m, now), j.Load(m, now), j.GPUs(m, now), jobs(m, now), world.Peers(m)[:3+m.Seed.Int("web/peers", 4)]
	of := func(n int) string { return strconv.Itoa(n) }
	some := func(name, v string) string { // not every page has every fact
		if m.Seed.Int("web/fact/"+name, 3) == 0 {
			return ""
		}
		return v
	}
	q.inside(http.StatusOK, m.Hostname,
		k.list(k.say("System|Model|Machine|Hardware"), "NVIDIA "+m.Model, k.say("Address|IP|IP address|Internal IP"), m.PrivateIP.String(), k.say("Memory|RAM|Memory used"), some("memory", fmt.Sprintf("%d / %d GiB", mem.Used()>>20, mem.Total>>20)),
			k.say("Load|Load average"), some("load", fmt.Sprintf("%.2f, %.2f, %.2f", load[0], load[1], load[2])), k.say("Up|Uptime|Days up"), some("up", of(int(m.Uptime(now).Hours()/24))+k.say(" days| d|d")), k.say("Serving|Model served|LLM|Inference"), some("model", world.Served(m))),
		e("sub", k.say("GPUs|Accelerators|GPU status|Devices")),
		k.table("gpus", len(gpus), col{"#|GPU|Index|ID", false, func(i int) string { return of(gpus[i].Index) }}, col{"?Name|Type|Model", false, func(int) string { return m.GPUName }}, col{"UUID|Serial|GPU UUID", false, func(i int) string { return gpus[i].UUID }},
			col{"Use|Utilisation|Util %|Busy", true, func(i int) string { return of(gpus[i].UtilPct) + "%" }}, col{"Memory (MiB)|Memory|VRAM|Mem used", true, func(i int) string { return fmt.Sprintf("%d / %d", gpus[i].MemUsedMiB, m.GPUMemMiB) }},
			col{"?Temp|Temperature|C", true, func(i int) string { return of(gpus[i].TempC) + k.say(" C|\u00b0C|") }}, col{"?Power|Watts|Draw", true, func(i int) string { return fmt.Sprintf("%.0f W", gpus[i].PowerW) }}),
		e("sub", k.say("Jobs|Queue|Running jobs|Workloads")),
		k.table("jobs", len(queue), col{"Job|ID|Job ID|#", false, func(i int) string { return of(queue[i].id) }}, col{"Name|Job name|Title", false, func(i int) string { return queue[i].name }}, col{"User|Owner|Submitted by", false, func(i int) string { return queue[i].user }},
			col{"?Node|Nodes|Where", false, func(i int) string { return queue[i].node }}, col{"?GPUs|GPU count", true, func(i int) string { return of(queue[i].gpus) }}, col{"State|Status", false, func(i int) string { return queue[i].state }}, col{"?Elapsed|Time|Runtime", true, func(i int) string { return queue[i].elapsed }}),
		e("sub", k.say("Other nodes|Nodes|Cluster|Machines")),
		k.table("nodes", len(peers), col{"Name|Host|Node", false, func(i int) string { return peers[i].Name }}, col{"Address|IP", false, func(i int) string { return peers[i].IP.String() }}, col{"?System|Model", false, func(int) string { return m.Model }}))
}

// ping has the flaw that such pages have: what is typed goes to a shell.
func (q *req) ping() {
	k, h := q.s.skin, q.get("host", "address", "target", "ip")
	field := k.seed.Pick("web/ping/field", "host", "address", "target", "ip")
	body := []any{k.form("get", q.s.own.Ping[0], k.say("Ping|Run|Test|Check|Go"), nil, k.field(k.say("Host name or address|Host|Address|Target|IP or host name"), "text", field, h))}
	if h != "" {
		body = append(body, e("out", q.run("ping -c 2 -W 1 "+h+" 2>&1")))
	}
	q.inside(http.StatusOK, k.say("Ping a node|Network check|Ping|Reachability|Diagnostics"), body...)
}

func (q *req) upload() {
	k, o, code := q.s.skin, q.s.own, http.StatusOK
	var body []any
	if q.r.Method == http.MethodPost {
		names := q.store(q.s.uploads())
		for _, n := range names {
			body = append(body, e("p", k.say("Uploaded: |Saved as |Stored: |OK: "), e("a", o.Files+"/"+n).with("href", o.Files+"/"+n)))
		}
		if len(names) == 0 {
			code, body = http.StatusBadRequest, []any{e("bad", k.say("Choose a file to upload.|No file was sent.|Please select a file|Nothing to upload"))}
		}
	}
	q.inside(code, k.say("Upload a dataset or a script|Upload|Upload a file|Files|Submit a script"), append(body, k.form("post", o.Upload[0], k.say("Upload|Send|Submit|Upload file"), []string{"enctype", "multipart/form-data"}, k.field(k.say("File|Choose a file|Dataset or script"), "file", "file", "")))...)
}

func (s *site) uploads() string { return root + s.own.Files }

func (q *req) sitemap() {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n" + `<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">` + "\n")
	for _, p := range []string{"/", "/login", q.s.own.Docs} {
		b.WriteString("  <url><loc>" + escape(q.origin()+p) + "</loc><lastmod>" + deployed(q.s.m).Format("2006-01-02") + "</lastmod></url>\n")
	}
	q.dynamic(http.StatusOK, "text/xml", b.String()+"</urlset>\n")
}

// readFile is a page that hands out the file named in a parameter, and does not look where that leads.
func (q *req) readFile() {
	o := q.s.own
	name := q.get(o.Field)
	if name == "" {
		q.no(http.StatusBadRequest, o.Field+" is required|missing parameter: "+o.Field+"|"+o.Field+" missing")
		return
	}
	filter, filtered := strings.CutPrefix(name, "php://filter/")
	if filtered {
		_, name, _ = strings.Cut(filter, "resource=")
	}
	b, ok := q.disk(strings.TrimPrefix(name, "file://"))
	switch {
	case !ok:
		q.no(http.StatusNotFound, noSuchFile)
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
		q.no(http.StatusBadRequest, "url is required|missing url|no url given|url: field required")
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
	id, gpus                                  int
	name, user, node, state, started, elapsed string
}

// jobs is the scheduler's queue, as squeue on the machine has it.
func jobs(m *identity.Machine, now time.Time) (l []job) {
	for _, q := range slices.Backward(world.Jobs(m, now)) {
		if !q.End.IsZero() {
			continue
		}
		x := job{id: q.ID, name: q.Name, user: q.User, node: "(Resources)", gpus: q.Want * len(m.GPUs), state: q.State}
		if q.State == "RUNNING" {
			x.node, x.started, x.elapsed = strings.Join(q.Nodes, ","), q.Start.UTC().Format("2006-01-02T15:04:05"), q.Elapsed(now)
		}
		l = append(l, x)
	}
	return l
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
	return q.signedIn(q.s.own.Cookie)
}

// api is the portal's own, as its description says.
func (q *req) api() {
	m, o, k, now := q.s.m, q.s.own, q.s.skin, time.Now()
	p, ours := strings.CutPrefix(q.path, o.API)
	if q.path+"/" == o.API {
		p, ours = "", true
	}
	if !ours {
		q.no(http.StatusNotFound, notFound)
		return
	}
	some := func(name string, v any) any { // not every API has every field
		if m.Seed.Int("web/has/"+name, 3) == 0 {
			return nil
		}
		return v
	}
	switch p = strings.TrimSuffix(p, "/"); p {
	case "":
		q.answer(obj{"name", o.Title, "version", o.Version, "docs", o.Docs})
		return
	case k.say("health|healthz|status|ping"):
		q.answer([]obj{{"status", "ok"}, {"ok", true}, {"status", "healthy"}, {"status", "UP"}, {"healthy", true, "version", o.Version}}[m.Seed.Int("web/health", 5)])
		return
	case "version":
		q.answer(obj{"version", o.Version, "model", some("version/model", m.Model), "driver", some("version/driver", m.Versions.Driver), "cuda", some("version/cuda", m.Versions.CUDA)})
		return
	}
	pages := map[string]func() any{
		o.Nodes: func() any {
			l := []obj{{"name", m.Hostname, "ip", m.PrivateIP.String(), "model", some("node/model", m.Model), "gpus", some("node/gpus", len(m.GPUs)), "state", "allocated"}}
			for i, p := range world.Peers(m)[:3+m.Seed.Int("web/peers", 4)] {
				l = append(l, obj{"name", p.Name, "ip", p.IP.String(), "model", some("node/model", m.Model), "gpus", some("node/gpus", len(m.GPUs)), "state", m.Pick(fmt.Sprint("web/peer/", i), "allocated", "allocated", "idle", "mixed", "drained")})
			}
			return l
		},
		o.GPUs: func() any {
			var l []obj
			for _, g := range box.JobOf(q.s.d, httpx.Conn(q.r).Sess.Src.Addr(), now).GPUs(m, now) {
				l = append(l, obj{"index", g.Index, "uuid", g.UUID, "name", some("gpu/name", m.GPUName), k.say("memory_total_mib|mem_total|memory_total|total_memory"), some("gpu/total", m.GPUMemMiB), k.say("memory_used_mib|mem_used|memory_used|used_memory"), g.MemUsedMiB, "utilization", g.UtilPct, k.say("temperature|temp|temp_c"), some("gpu/temp", g.TempC), k.say("power_w|power|power_draw"), some("gpu/power", int(g.PowerW))})
			}
			return l
		},
		o.Jobs: func() any {
			l := []obj{}
			for _, j := range jobs(m, now) {
				x := obj{"id", j.id, "name", j.name, "user", j.user, "node", j.node, "gpus", some("job/gpus", j.gpus), "state", j.state}
				if j.started != "" {
					x = append(x, "started", some("job/started", j.started), "elapsed", some("job/elapsed", j.elapsed))
				}
				l = append(l, x)
			}
			return l
		},
		o.Users: func() any {
			s := world.Staff(m)
			return []obj{{"id", 1, "username", s[0], "role", "admin"}, {"id", 2, "username", s[1], "role", k.say("user|member|viewer")}, {"id", 3, "username", s[2], "role", k.say("service|bot|automation")}}
		},
		o.Keys: func() any {
			return []obj{{"id", 1 + m.Seed.Int("web/key/id", 40), "name", k.say("gateway|default|inference|vllm|prod"), "key", q.s.k.gateway, "scopes", some("key/scopes", []string{k.say("inference|all|*|chat")}), "last_used", now.UTC().Add(-m.Story.Ago("web/key", 40*time.Second, now)).Format(time.RFC3339)}}
		},
	}
	page := pages[p]
	switch {
	case page == nil:
		q.no(http.StatusNotFound, notFound)
	case !q.allowed():
		q.no(http.StatusUnauthorized, noKey, "WWW-Authenticate", "Bearer")
	case q.r.Method != http.MethodPost:
		q.answer(page())
	case p != o.Jobs:
		q.no(http.StatusMethodNotAllowed, notAllowed)
	default: // a job's command is a command
		c := q.get("command", "script", "entrypoint", "cmd")
		if c == "" {
			q.no(http.StatusBadRequest, noCommand)
			return
		}
		out, status := q.runAs("www-data", c)
		q.answer(obj{"id", world.Jobs(m, time.Now())[0].ID + 1, "state", "COMPLETED", "exit_code", status, "output", out})
	}
}

// swagger describes the API, in the words of whoever wrote it.
func (q *req) swagger() {
	k, o := q.s.skin, q.s.own
	op := func(text string, public bool) obj {
		x := obj{"summary", k.say(text), "responses", obj{"200", obj{"description", k.say("OK|Success|Successful Response|ok")}}}
		if !public {
			x = append(x, "security", []obj{{k.say("bearer|bearerAuth|token|BearerAuth"), []string{}}})
		}
		return x
	}
	paths := obj{o.API + k.say("health|healthz|status|ping"), obj{"get", op("Health|Health check|Liveness|Is it up", true)}, o.API + "login", obj{"post", op("Get a token for a user name and password|Log in|Sign in|Create a token", true)},
		o.API + o.Nodes, obj{"get", op("List nodes|Nodes of the cluster|All nodes|Nodes", false)}, o.API + o.GPUs, obj{"get", op("GPU readings|List GPUs|GPU status|State of the GPUs", false)},
		o.API + o.Jobs, obj{"get", op("List jobs|Queue|All jobs|Jobs", false), "post", op("Run a command on a node|Submit a job|Start a job|New job", false)}, o.API + o.Users, obj{"get", op("List users|Users|All accounts", false)}, o.API + o.Keys, obj{"get", op("List API keys|API keys|Keys", false)}}
	one := *k
	one.camel = false
	q.json(one.json(obj{"openapi", k.say("3.0.3|3.0.0|3.0.1|3.1.0|3.0.2"), "info", obj{"title", k.titled(o.Title, "% API|%|% service|% backend"), "version", o.Version}, "servers", []obj{{"url", q.origin()}},
		"components", obj{"securitySchemes", obj{k.say("bearer|bearerAuth|token|BearerAuth"), obj{"type", "http", "scheme", "bearer"}}}, "paths", paths}))
}
