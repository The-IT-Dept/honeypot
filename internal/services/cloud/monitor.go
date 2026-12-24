package cloud

import (
	"fmt"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/world"
)

func init() {
	web.Register("prometheus", prometheus) // 9090
	web.Register("grafana", grafana)       // 3000
}

const promVersion = "3.7.3"

// sample is one series of a scrape.
type sample struct {
	labels web.O // with __name__ first
	value  string
}

// scrape is what Prometheus holds now: the exporters' pages for this machine.
func scrape(r *web.Req) (l []sample) {
	m := r.M
	node := m.PrivateIP.String() + ":9100"
	add := func(job, instance, name string, v float64, kv ...any) {
		l = append(l, sample{append(web.O{"__name__", name}, append(kv, "instance", instance, "job", job)...), web.Number(v)})
	}
	for line := range strings.Lines(ai.DCGMMetrics(r)) {
		if s, ok := readSample(strings.TrimSpace(line)); ok {
			s.labels = s.labels.With("instance", m.PrivateIP.String()+":9400", "job", "dcgm")
			l = append(l, s)
		}
	}
	x := telemetry.MemoryAt(m, r.Now)
	for _, v := range []struct {
		name string
		kib  int64
	}{{"node_memory_MemTotal_bytes", x.Total}, {"node_memory_MemAvailable_bytes", x.Available}, {"node_memory_Cached_bytes", x.Cached}} {
		add("node", node, v.name, float64(v.kib<<10))
	}
	for i, n := range []string{"node_load1", "node_load5", "node_load15"} {
		add("node", node, n, telemetry.LoadAt(m, r.Now)[i])
	}
	for c := range min(m.CPUs, 512) {
		us, sy, id := telemetry.CPUTicks(m, c, r.Now)
		for _, v := range []struct {
			mode string
			n    int64
		}{{"user", us}, {"system", sy}, {"idle", id}} {
			add("node", node, "node_cpu_seconds_total", float64(v.n)/100, "cpu", strconv.Itoa(c), "mode", v.mode)
		}
	}
	add("node", node, "node_boot_time_seconds", float64(m.Boot.Unix()))
	add("node", node, "node_time_seconds", float64(r.Now.UnixMilli())/1000)
	add("node", node, "node_uname_info", 1, "domainname", "(none)", "machine", "x86_64", "nodename", m.Hostname, "release", m.Versions.Kernel, "sysname", "Linux")
	add("node", node, "node_filesystem_avail_bytes", float64(30004846592<<10-world.RaidUsed(m)), "device", "/dev/md1", "fstype", "ext4", "mountpoint", "/raid")
	for _, t := range promTargets(r) {
		add(t[0], t[1], "up", 1)
	}
	add("prometheus", "localhost:9090", "prometheus_build_info", 1, "branch", "HEAD", "goversion", "go1.25.3", "version", promVersion)
	return l
}

func promTargets(r *web.Req) [][2]string {
	ip := r.M.PrivateIP.String()
	return [][2]string{{"dcgm", ip + ":9400"}, {"node", ip + ":9100"}, {"prometheus", "localhost:9090"}, {"vllm", ip + ":8000"}}
}

// readSample reads one line of the Prometheus text format, such as we write ourselves.
func readSample(s string) (sample, bool) {
	if s == "" || s[0] == '#' {
		return sample{}, false
	}
	i := strings.LastIndexByte(s, ' ')
	if i < 0 {
		return sample{}, false
	}
	name, rest, _ := strings.Cut(s[:i], "{")
	o := web.O{"__name__", name}
	for rest != "" && rest != "}" {
		k, v, ok := strings.Cut(rest, "=")
		q, err := strconv.QuotedPrefix(v)
		if !ok || err != nil {
			return sample{}, false
		}
		val, _ := strconv.Unquote(q)
		o = append(o, k, val)
		rest = strings.TrimPrefix(v[len(q):], ",")
	}
	return sample{o, s[i+1:]}, true
}

var selector = regexp.MustCompile(`^\s*(?:([a-zA-Z_:][a-zA-Z0-9_:]*))?\s*(?:\{([^{}]*)\})?\s*$`)
var matcher = regexp.MustCompile(`([a-zA-Z_][a-zA-Z0-9_]*)\s*(=~|!~|!=|=)\s*("(?:[^"\\]|\\.)*"|'[^']*')`)

// selectSeries answers a query that is a plain selector, name{label="value"}. Others are not understood.
func selectSeries(l []sample, q string) ([]sample, bool) {
	m := selector.FindStringSubmatch(q)
	if m == nil || m[1] == "" && m[2] == "" {
		return nil, false
	}
	conds := matcher.FindAllStringSubmatch(m[2], 16)
	if m[1] != "" {
		conds = append(conds, []string{"", "__name__", "=", `"` + m[1] + `"`})
	}
	if len(conds) == 0 {
		return nil, false
	}
	type cond struct {
		label, op, want string
		re              *regexp.Regexp
	}
	var cs []cond
	for _, c := range conds {
		x := cond{c[1], c[2], strings.Trim(c[3], `"'`), nil}
		if strings.HasSuffix(x.op, "~") {
			re, err := regexp.Compile("^(?:" + event.Cut(x.want, 200) + ")$")
			if err != nil {
				return nil, false
			}
			x.re = re
		}
		cs = append(cs, x)
	}
	var out []sample
	for _, s := range l {
		if !slices.ContainsFunc(cs, func(c cond) bool {
			v := web.Str(s.labels, c.label)
			hit := v == c.want
			if c.re != nil {
				hit = c.re.MatchString(v)
			}
			return hit == strings.HasPrefix(c.op, "!")
		}) {
			out = append(out, s)
		}
	}
	return out, true
}

func prometheus(svc.Deps) *web.App {
	style := web.GoHTTP
	style.JSON = web.Go
	ok := func(r *web.Req, data any) { r.JSON(200, web.O{"status", "success", "data", data}) }
	bad := func(r *web.Req, msg string) {
		r.JSON(400, web.O{"status", "error", "errorType", "bad_data", "error", msg})
	}
	at := func(r *web.Req) web.Raw {
		return web.Raw(strconv.FormatFloat(float64(r.Now.UnixMilli())/1000, 'f', 3, 64))
	}
	query := func(r *web.Req) {
		q := r.Form().Get("query")
		r.Command("query "+event.Cut(q, 2048), nil)
		if n, err := strconv.ParseFloat(strings.TrimSpace(q), 64); err == nil {
			ok(r, web.O{"resultType", "scalar", "result", web.A{at(r), web.Number(n)}})
			return
		}
		l, known := selectSeries(scrape(r), q)
		if !known && strings.TrimSpace(q) == "" {
			bad(r, "invalid parameter \"query\": 1:1: parse error: no expression found in input")
			return
		}
		out := web.A{}
		if strings.HasSuffix(r.URL.Path, "_range") {
			f := r.Form()
			from, err1 := strconv.ParseFloat(f.Get("start"), 64)
			to, err2 := strconv.ParseFloat(f.Get("end"), 64)
			step, err3 := strconv.ParseFloat(strings.TrimSuffix(f.Get("step"), "s"), 64)
			if err1 != nil || err2 != nil || err3 != nil || !(step > 0) || !(to >= from) {
				bad(r, "invalid parameter \"start\": cannot parse \""+event.Cut(f.Get("start"), 100)+"\" to a valid timestamp")
				return
			}
			if (to-from)/step > 11000 {
				bad(r, "exceeded maximum resolution of 11,000 points per timeseries. Try decreasing the query resolution (?step=XX)")
				return
			}
			step = max(step, (to-from)/60)
			for _, s := range l[:min(len(l), 32)] {
				pts := web.A{}
				for t := from; t <= to && len(pts) < 64; t += step {
					pts = append(pts, web.A{web.Raw(strconv.FormatFloat(t, 'f', -1, 64)), s.value})
				}
				out = append(out, web.O{"metric", s.labels, "values", pts})
			}
			ok(r, web.O{"resultType", "matrix", "result", out})
			return
		}
		for _, s := range l {
			out = append(out, web.O{"metric", s.labels, "value", web.A{at(r), s.value}})
		}
		ok(r, web.O{"resultType", "vector", "result", out})
	}
	values := func(r *web.Req) {
		seen, out := map[string]bool{}, []string{}
		for _, s := range scrape(r) {
			if r.Arg("name") == "" {
				for i := 0; i < len(s.labels); i += 2 {
					if k, _ := s.labels[i].(string); !seen[k] {
						seen[k] = true
						out = append(out, k)
					}
				}
			} else if v := web.Str(s.labels, r.Arg("name")); v != "" && !seen[v] {
				seen[v] = true
				out = append(out, v)
			}
		}
		slices.Sort(out)
		ok(r, out)
	}
	config := func(r *web.Req) string {
		s := "global:\n  scrape_interval: 15s\n  scrape_timeout: 10s\n  evaluation_interval: 15s\n  external_labels:\n    cluster: gpu\nremote_write:\n- url: http://mon01:9009/api/v1/push\n  basic_auth:\n    username: prometheus\n    password: <secret>\nscrape_configs:\n"
		for _, t := range promTargets(r) {
			s += "- job_name: " + t[0] + "\n  metrics_path: /metrics\n  scheme: http\n  static_configs:\n  - targets:\n    - " + t[1] + "\n"
		}
		return s
	}
	ui := func(r *web.Req) {
		r.HTML(200, "<!doctype html>\n<html lang=\"en\">\n  <head>\n    <meta charset=\"utf-8\" />\n    <link rel=\"icon\" type=\"image/svg+xml\" href=\"./favicon.svg\" />\n    <meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\" />\n    <script>\n      const GLOBAL_CONSOLES_LINK='';\n      const GLOBAL_AGENT_MODE='false';\n      const GLOBAL_READY='true';\n      const GLOBAL_LOOKBACKDELTA='5m';\n    </script>\n    <title>Prometheus Time Series Collection and Processing Server</title>\n    <script type=\"module\" crossorigin src=\"./assets/index.js\"></script>\n  </head>\n  <body>\n    <div id=\"root\"></div>\n  </body>\n</html>\n")
	}
	return &web.App{Style: style, MaxBody: 256 << 10, Missing: func(r *web.Req) { r.Text(404, "404 page not found\n") }, WrongMethod: func(r *web.Req) { r.Text(405, "Method Not Allowed\n") },
		Routes: []web.Route{
			web.On("GET", "/", func(r *web.Req) {
				r.W.Set("Location", "/query")
				r.HTML(302, "<a href=\"/query\">Found</a>.\n\n")
			}),
			web.On("GET", "/query", ui), web.On("GET", "/graph", ui), web.On("GET", "/targets", ui), web.On("GET", "/config", ui), web.On("GET", "/status", ui), web.On("GET", "/flags", ui),
			web.On("GET", "/-/healthy", func(r *web.Req) { r.Text(200, "Prometheus Server is Healthy.\n") }), web.On("GET", "/-/ready", func(r *web.Req) { r.Text(200, "Prometheus Server is Ready.\n") }),
			web.On("PUT,POST", "/-/{verb}", func(r *web.Req) { r.Text(403, "Lifecycle API is not enabled.") }),
			web.On("GET,POST", "/api/v1/query", query), web.On("GET,POST", "/api/v1/query_range", query),
			web.On("GET,POST", "/api/v1/labels", values), web.On("GET", "/api/v1/label/{name}/values", values),
			web.On("GET,POST", "/api/v1/series", func(r *web.Req) {
				l, _ := selectSeries(scrape(r), r.Form().Get("match[]"))
				out := web.A{}
				for _, s := range l {
					out = append(out, s.labels)
				}
				ok(r, out)
			}),
			web.On("GET", "/api/v1/targets", func(r *web.Req) {
				l := web.A{}
				for i, t := range promTargets(r) {
					u := "http://" + t[1] + "/metrics"
					l = append(l, web.O{"discoveredLabels", web.O{"__address__", t[1], "__metrics_path__", "/metrics", "__scheme__", "http", "job", t[0]}, "labels", web.O{"instance", t[1], "job", t[0]}, "scrapePool", t[0], "scrapeUrl", u, "globalUrl", strings.Replace(u, "localhost", r.M.Hostname, 1), "lastError", "", "lastScrape", r.Now.Add(-time.Duration(2+3*i) * time.Second).Format(time.RFC3339Nano), "lastScrapeDuration", 0.0041 + float64(i)/1000, "health", "up", "scrapeInterval", "15s", "scrapeTimeout", "10s"})
				}
				ok(r, web.O{"activeTargets", l, "droppedTargets", web.A{}, "droppedTargetCounts", web.O{}})
			}),
			web.On("GET", "/api/v1/status/config", func(r *web.Req) { ok(r, web.O{"yaml", config(r)}) }),
			web.On("GET", "/api/v1/status/flags", func(r *web.Req) {
				ok(r, web.O{"config.file", "/etc/prometheus/prometheus.yml", "storage.tsdb.path", "/var/lib/prometheus", "storage.tsdb.retention.time", "30d", "web.enable-admin-api", "false", "web.enable-lifecycle", "false", "web.listen-address", "0.0.0.0:9090"})
			}),
			web.On("GET", "/api/v1/status/buildinfo", func(r *web.Req) {
				ok(r, web.O{"version", promVersion, "revision", "0a41f0000705c69ab8e0f9a723fc73e39ed62b07", "branch", "HEAD", "buildUser", "root@08c890a84441", "buildDate", "20251030-07:26:10", "goVersion", "go1.25.3"})
			}),
			web.On("GET", "/api/v1/status/runtimeinfo", func(r *web.Req) {
				ok(r, web.O{"startTime", r.M.Boot.Add(22 * time.Second).UTC().Format(time.RFC3339Nano), "CWD", "/", "hostname", r.M.Hostname, "serverTime", r.Now.Format(time.RFC3339Nano), "reloadConfigSuccess", true, "corruptionCount", 0, "goroutineCount", 61, "GOMAXPROCS", r.M.CPUs, "storageRetention", "30d"})
			}),
			web.On("GET", "/api/v1/rules", func(r *web.Req) { ok(r, web.O{"groups", web.A{}}) }), web.On("GET", "/api/v1/alerts", func(r *web.Req) { ok(r, web.O{"alerts", web.A{}}) }),
			web.On("GET", "/api/v1/metadata", func(r *web.Req) { ok(r, web.O{}) }),
			web.On("GET", "/metrics", func(r *web.Req) {
				var b web.Metrics
				b.One("prometheus_build_info", "gauge", "A metric with a constant '1' value labeled by version, revision, branch, goversion from which prometheus was built, and the goos and goarch for the build.", 1, "branch", "HEAD", "goarch", "amd64", "goos", "linux", "goversion", "go1.25.3", "revision", "0a41f0000705c69ab8e0f9a723fc73e39ed62b07", "tags", "netgo,builtinassets", "version", promVersion)
				b.One("prometheus_ready", "gauge", "Whether Prometheus startup was fully completed and the server is ready for normal operation.", 1)
				b.One("prometheus_tsdb_head_samples_appended_total", "counter", "Total number of appended samples.", float64(telemetry.Counter(r.M, "prom/samples", 121, r.Now)), "type", "float")
				b.One("prometheus_tsdb_head_series", "gauge", "Total number of series in the head block.", float64(len(scrape(r))+812))
				b.One("process_start_time_seconds", "gauge", "Start time of the process since unix epoch in seconds.", float64(r.M.Boot.Unix()+22))
				r.W.Send(200, web.MetricsType, b.String())
			}),
			web.On("GET", "/federate", func(r *web.Req) {
				var b web.Metrics
				l, _ := selectSeries(scrape(r), r.Q("match[]"))
				for _, s := range l {
					var kv []string
					for i := 2; i+1 < len(s.labels); i += 2 {
						kv = append(kv, fmt.Sprint(s.labels[i]), fmt.Sprint(s.labels[i+1]))
					}
					v, _ := strconv.ParseFloat(s.value, 64)
					b.Add(web.Str(s.labels, "__name__"), v, kv...)
				}
				r.W.Send(200, web.MetricsType, b.String())
			}),
		}}
}

const grafanaVersion = "8.3.0" // the last with the plug-in path traversal

func grafana(svc.Deps) *web.App {
	style := web.GoHTTP
	style.JSON = web.Go
	style.JSONType = "application/json; charset=UTF-8"
	style.Old = true
	boot := func(r *web.Req) string {
		return web.Compact.JSON(web.O{"user", web.O{"isSignedIn", false, "id", 0, "login", "", "email", "", "name", "", "lightTheme", false, "orgCount", 0, "orgId", 0, "orgName", "", "orgRole", ""}, "settings", web.O{"allowOrgCreate", false, "anonymousEnabled", false, "appSubUrl", "", "buildInfo", web.O{"buildstamp", 1638894481, "commit", "30bb7a93ca", "edition", "Open Source", "env", "production", "hasUpdate", true, "latestVersion", "12.3.1", "version", grafanaVersion}, "disableLoginForm", false, "loginHint", "email or username", "passwordHint", "password"}, "navTree", web.A{}})
	}
	login := func(r *web.Req) {
		r.HTML(200, `<!DOCTYPE html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta http-equiv="X-UA-Compatible" content="IE=edge,chrome=1" />
    <meta name="viewport" content="width=device-width" />
    <meta name="theme-color" content="#000" />
    <title>Grafana</title>
    <base href="/" />
    <link rel="icon" type="image/png" href="public/img/fav32.png" />
    <link rel="stylesheet" href="public/build/grafana.dark.`+r.M.Seed.Hex("grafana/css", 20)+`.css" />
  </head>
  <body class="theme-dark app-grafana">
    <div class="preloader"><div class="preloader__text">Loading Grafana</div></div>
    <grafana-app class="grafana-app" ng-cloak></grafana-app>
    <script>
      window.grafanaBootData = `+boot(r)+`;
    </script>
    <script src="public/build/app.`+r.M.Seed.Hex("grafana/js", 20)+`.js"></script>
  </body>
</html>
`)
	}
	in := func(r *web.Req) bool {
		c, err := r.Cookie("grafana_session")
		return err == nil && len(c.Value) == 32 || r.Header.Get("Authorization") != ""
	}
	user := func(do web.Handler) web.Handler {
		return func(r *web.Req) {
			if !in(r) {
				r.JSON(401, web.O{"message", "Unauthorized"})
				return
			}
			do(r)
		}
	}
	files := func(r *web.Req) map[string]string {
		b := world.Bait(r.M)
		return map[string]string{
			"/etc/grafana/grafana.ini":                               "[paths]\ndata = /var/lib/grafana\nlogs = /var/log/grafana\n\n[server]\nhttp_port = 3000\n\n[database]\ntype = postgres\nhost = head01:5432\nname = grafana\nuser = grafana\npassword = " + b.DBPassword + "\n\n[security]\nadmin_user = admin\nadmin_password = " + b.IPMI + "\nsecret_key = " + r.M.Seed.Hex("grafana/secret", 32) + "\n",
			"/etc/grafana/provisioning/datasources/datasources.yaml": "apiVersion: 1\ndatasources:\n- name: Prometheus\n  type: prometheus\n  url: http://localhost:9090\n  isDefault: true\n- name: MLflow\n  type: postgres\n  url: head01:5432\n  user: mlflow\n  secureJsonData:\n    password: " + b.DBPassword + "\n",
			"/proc/self/cmdline":                                     "/usr/share/grafana/bin/grafana\x00server\x00--config=/etc/grafana/grafana.ini\x00",
		}
	}
	return &web.App{Style: style, MaxBody: 256 << 10,
		Before: func(r *web.Req) bool {
			for _, h := range [][2]string{{"Cache-Control", "no-cache"}, {"Expires", "-1"}, {"Pragma", "no-cache"}, {"X-Content-Type-Options", "nosniff"}, {"X-Frame-Options", "deny"}, {"X-Xss-Protection", "1; mode=block"}} {
				r.W.Set(h[0], h[1])
			}
			return true
		},
		Missing: func(r *web.Req) {
			if strings.HasPrefix(r.URL.Path, "/api/") {
				r.JSON(404, web.O{"message", "Not found"})
				return
			}
			r.W.Set("Set-Cookie", "redirect_to="+strings.ReplaceAll(event.Cut(r.URL.EscapedPath(), 200), "/", "%2F")+"; Path=/; HttpOnly; SameSite=Lax")
			r.W.Set("Location", "/login")
			r.HTML(302, "<a href=\"/login\">Found</a>.\n\n")
		},
		Routes: []web.Route{
			web.On("GET", "/login", login),
			web.On("POST", "/login", func(r *web.Req) {
				r.Login(web.Str(r.In(), "user"), web.Str(r.In(), "password"), "grafana")
				r.W.Set("Set-Cookie", "grafana_session="+web.RandomHex(16)+"; Path=/; Max-Age=2592000; HttpOnly; SameSite=Lax")
				r.JSON(200, web.O{"message", "Logged in"})
			}),
			web.On("GET", "/api/health", func(r *web.Req) {
				r.Raw(200, "{\n  \"commit\": \"30bb7a93ca\",\n  \"database\": \"ok\",\n  \"version\": \""+grafanaVersion+"\"\n}")
			}),
			web.On("GET", "/metrics", func(r *web.Req) {
				var b web.Metrics
				b.One("grafana_build_info", "gauge", "A metric with a constant '1' value labeled by version, revision, branch, and goversion from which Grafana was built", 1, "branch", "HEAD", "edition", "oss", "goversion", "go1.17", "revision", "30bb7a93ca", "version", grafanaVersion)
				r.W.Send(200, web.MetricsType, b.String())
			}),
			web.On("GET", "/public/plugins/{plugin}/{file...}", func(r *web.Req) {
				p := r.Arg("file")
				if !strings.Contains(p, "..") {
					r.JSON(404, web.O{"message", "Plugin file not found"})
					return
				}
				name := path.Clean("/usr/share/grafana/public/app/plugins/datasource/" + event.Cut(r.Arg("plugin"), 60) + "/" + p)
				if strings.Count(p, "../") >= 7 {
					name = path.Clean("/" + strings.ReplaceAll(p, "../", ""))
				}
				r.Log(event.Event{Kind: event.Command, Command: "read " + event.Cut(name, 1000), File: event.Cut(name, 1000), Data: map[string]any{"how": "path traversal"}, Tags: []string{"exploit"}})
				text, ok := files(r)[name]
				if !ok {
					b, err := r.FS().ReadFile(name)
					if err != nil || strings.Contains(name, "shadow") { // Grafana does not run as root
						r.JSON(404, web.O{"message", "Plugin file not found"})
						return
					}
					text = string(b[:min(len(b), 1<<20)])
				}
				r.W.Set("Accept-Ranges", "bytes")
				r.Text(200, text)
			}),
			web.On("GET", "/api/user", user(func(r *web.Req) {
				r.JSON(200, web.O{"id", 1, "email", "admin@localhost", "name", "", "login", "admin", "theme", "", "orgId", 1, "isGrafanaAdmin", true, "isDisabled", false, "isExternal", false, "authLabels", web.A{}, "createdAt", r.M.Installed.UTC().Format(time.RFC3339), "avatarUrl", "/avatar/46d229b033af06a191ff2267bca9ae56"})
			})),
			web.On("GET", "/api/org", user(func(r *web.Req) { r.JSON(200, web.O{"id", 1, "name", "Main Org."}) })),
			web.On("GET", "/api/users", user(func(r *web.Req) {
				l := web.A{web.O{"id", 1, "name", "", "login", "admin", "email", "admin@localhost", "isAdmin", true}}
				for i, s := range world.Staff(r.M) {
					l = append(l, web.O{"id", 2 + i, "name", s, "login", s, "email", s + "@" + r.M.Domain, "isAdmin", false})
				}
				r.JSON(200, l)
			})),
			web.On("GET", "/api/datasources", user(func(r *web.Req) {
				r.JSON(200, web.A{web.O{"id", 1, "uid", "P1809F7CD0C75ACF3", "orgId", 1, "name", "Prometheus", "type", "prometheus", "typeName", "Prometheus", "access", "proxy", "url", "http://localhost:9090", "user", "", "database", "", "basicAuth", false, "isDefault", true, "jsonData", web.O{}, "readOnly", true}, web.O{"id", 2, "uid", "P44368ADAD746BC27", "orgId", 1, "name", "MLflow", "type", "postgres", "typeName", "PostgreSQL", "access", "proxy", "url", "head01:5432", "user", "mlflow", "database", "mlflow", "basicAuth", false, "isDefault", false, "jsonData", web.O{}, "readOnly", true}})
			})),
			web.On("GET", "/api/search", user(func(r *web.Req) {
				r.JSON(200, web.A{web.O{"id", 1, "uid", "Oxed_c6Wz", "title", "NVIDIA DCGM Exporter Dashboard", "uri", "db/nvidia-dcgm-exporter-dashboard", "url", "/d/Oxed_c6Wz/nvidia-dcgm-exporter-dashboard", "type", "dash-db", "tags", web.A{}, "isStarred", false}})
			})),
			web.On("GET", "/api/admin/settings", user(func(r *web.Req) {
				r.JSON(200, web.O{"DEFAULT", web.O{"app_mode", "production"}, "database", web.O{"host", "head01:5432", "name", "grafana", "password", "*********", "type", "postgres", "user", "grafana"}, "security", web.O{"admin_password", "*********", "admin_user", "admin", "secret_key", "*********"}})
			})),
			web.On("POST", "/api/{x...}", user(func(r *web.Req) {
				r.Command("POST /api/"+event.Cut(r.Arg("x"), 300), map[string]any{"body": string(r.Body)})
				r.JSON(200, web.O{"message", "Created", "id", 3})
			})),
		}}
}
