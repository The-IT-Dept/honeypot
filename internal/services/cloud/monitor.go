package cloud

import (
	"fmt"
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
	"github.com/the-it-dept/honeypot/internal/world/box"
)

func init() {
	web.Register("prometheus", prometheus) // 9090
}

// sample is one series of a scrape.
type sample struct {
	labels web.O // with __name__ first
	value  string
}

// scrape is what Prometheus holds now: the exporters' pages for this machine.
func scrape(r *web.Req) (l []sample) {
	m, jobs := r.M, world.Scraped(r.M)
	node := m.PrivateIP.String() + ":9100"
	add := func(job, instance, name string, v float64, kv ...any) {
		l = append(l, sample{append(web.O{"__name__", name}, append(kv, "instance", instance, "job", job)...), web.Number(v)})
	}
	src := r.Sess.Src.Addr()
	job := box.JobOf(r.Deps, src, r.Now)
	for line := range strings.Lines(pick(box.Answers(r.Deps, src, 9400, r.Now), ai.DCGMMetrics(r), "")) {
		if s, ok := readSample(strings.TrimSpace(line)); ok {
			s.labels = s.labels.With("instance", m.PrivateIP.String()+":9400", "job", jobs[0][0])
			l = append(l, s)
		}
	}
	x := telemetry.MemoryAt(m, r.Now)
	for _, v := range []struct {
		name string
		kib  int64
	}{{"node_memory_MemTotal_bytes", x.Total}, {"node_memory_MemAvailable_bytes", x.Available}, {"node_memory_Cached_bytes", x.Cached}} {
		add(jobs[1][0], node, v.name, float64(v.kib<<10))
	}
	for i, n := range []string{"node_load1", "node_load5", "node_load15"} {
		add(jobs[1][0], node, n, job.Load(m, r.Now)[i])
	}
	for c := range min(m.CPUs, 512) {
		us, sy, id := telemetry.CPUTicks(m, c, r.Now)
		for _, v := range []struct {
			mode string
			n    int64
		}{{"user", us}, {"system", sy}, {"idle", id}} {
			add(jobs[1][0], node, "node_cpu_seconds_total", float64(v.n)/100, "cpu", strconv.Itoa(c), "mode", v.mode)
		}
	}
	add(jobs[1][0], node, "node_boot_time_seconds", float64(m.Boot.Unix()))
	add(jobs[1][0], node, "node_time_seconds", float64(r.Now.UnixMilli())/1000)
	add(jobs[1][0], node, "node_uname_info", 1, "domainname", "(none)", "machine", "x86_64", "nodename", m.Hostname, "release", m.Versions.Kernel, "sysname", "Linux")
	add(jobs[1][0], node, "node_filesystem_avail_bytes", float64(30004846592<<10-world.RaidUsed(m)), "device", "/dev/md1", "fstype", "ext4", "mountpoint", "/raid")
	for _, t := range promTargets(r) {
		add(t[0], t[1], "up", pick(targetUp(r, t[1]), 1.0, 0))
	}
	add("prometheus", "localhost:9090", "prometheus_build_info", 1, "branch", "HEAD", "goversion", built["prometheus"][promVersion(r.M)][2], "version", promVersion(r.M))
	return l
}

// targetUp reports whether a scrape of the target gets an answer: two of them are containers that somebody may stop.
func targetUp(r *web.Req, instance string) bool {
	port, _ := strconv.ParseUint(instance[strings.LastIndexByte(instance, ':')+1:], 10, 16)
	return box.Answers(r.Deps, r.Sess.Src.Addr(), uint16(port), r.Now)
}

func promTargets(r *web.Req) [][2]string {
	l := world.Scraped(r.M)
	return l[:]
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

func prometheus(d svc.Deps) *web.App {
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
		s := "global:\n  scrape_interval: 15s\n  scrape_timeout: 10s\n  evaluation_interval: 15s\n  external_labels:\n    cluster: gpu\nremote_write:\n- url: http://" + r.M.Story.Host("monitor") + ":9009/api/v1/push\n  basic_auth:\n    username: prometheus\n    password: <secret>\nscrape_configs:\n"
		for _, t := range promTargets(r) {
			s += "- job_name: " + t[0] + "\n  metrics_path: /metrics\n  scheme: http\n  static_configs:\n  - targets:\n    - " + t[1] + "\n"
		}
		return s
	}
	version, commit := promVersion(d.Machine), d.Machine.Story.Release("prometheus").Commit
	made := built["prometheus"][version]
	files := web.Bundle("prometheus", version)
	tags := web.Tags(files, "<script type=\"module\" crossorigin src=\"./assets/%\"></script>\n", "    <link rel=\"stylesheet\" crossorigin href=\"./assets/%\">\n")
	ui := func(r *web.Req) {
		r.HTML(200, "<!doctype html>\n<html lang=\"en\">\n  <head>\n    <meta charset=\"utf-8\" />\n    <link rel=\"icon\" type=\"image/svg+xml\" href=\"./favicon.svg\" />\n    <meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\" />\n    <script>\n      const GLOBAL_CONSOLES_LINK='';\n      const GLOBAL_AGENT_MODE='false';\n      const GLOBAL_READY='true';\n      const GLOBAL_LOOKBACKDELTA='5m';\n    </script>\n    <title>Prometheus Time Series Collection and Processing Server</title>\n    "+tags+"  </head>\n  <body>\n    <div id=\"root\"></div>\n  </body>\n</html>\n")
	}
	return &web.App{Style: style, MaxBody: 256 << 10, Missing: func(r *web.Req) { r.Text(404, "404 page not found\n") }, WrongMethod: func(r *web.Req) { r.Text(405, "Method Not Allowed\n") },
		Routes: []web.Route{
			web.On("GET", "/", func(r *web.Req) {
				r.W.Set("Location", "/query")
				r.HTML(302, "<a href=\"/query\">Found</a>.\n\n")
			}),
			web.Icon("/favicon.svg", "prometheus.svg"), web.File("/assets/"+files[1], ":root{}\n"),
			web.Assets("/assets/", files[:1], web.Front{Title: "Prometheus", Colour: "#e6522c", Tabs: []web.Tab{{Name: "Targets", Path: "/api/v1/targets", At: "data.activeTargets", Cols: []string{"scrapePool", "scrapeUrl", "health", "lastScrape"}},
				{Name: "Metrics", Path: "/api/v1/label/__name__/values", At: "data"}, {Name: "Configuration", Path: "/api/v1/status/config", At: "data"}, {Name: "Flags", Path: "/api/v1/status/flags", At: "data"}}})[0],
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
				for _, t := range promTargets(r) {
					u := "http://" + t[1] + "/metrics"
					l = append(l, web.O{"discoveredLabels", web.O{"__address__", t[1], "__metrics_path__", "/metrics", "__scheme__", "http", "job", t[0]}, "labels", web.O{"instance", t[1], "job", t[0]}, "scrapePool", t[0], "scrapeUrl", u, "globalUrl", strings.Replace(u, "localhost", r.M.Hostname, 1), "lastError", pick(targetUp(r, t[1]), "", "Get \""+u+"\": dial tcp "+t[1]+": connect: connection refused"), "lastScrape", r.Now.Add(-r.M.Story.Ago("scrape/"+t[1], 15*time.Second, r.Now)).Format(time.RFC3339Nano), "lastScrapeDuration", r.M.Story.Gauge("scrape/"+t[1], 0.002, 0.02, r.Now.Add(-r.M.Story.Ago("scrape/"+t[1], 15*time.Second, r.Now)).Truncate(time.Second)), "health", pick(targetUp(r, t[1]), "up", "down"), "scrapeInterval", "15s", "scrapeTimeout", "10s"})
				}
				ok(r, web.O{"activeTargets", l, "droppedTargets", web.A{}, "droppedTargetCounts", web.O{}})
			}),
			web.On("GET", "/api/v1/status/config", func(r *web.Req) { ok(r, web.O{"yaml", config(r)}) }),
			web.On("GET", "/api/v1/status/flags", func(r *web.Req) {
				ok(r, web.O{"config.file", "/etc/prometheus/prometheus.yml", "storage.tsdb.path", "/var/lib/prometheus", "storage.tsdb.retention.time", "30d", "web.enable-admin-api", "false", "web.enable-lifecycle", "false", "web.listen-address", "0.0.0.0:9090"})
			}),
			web.On("GET", "/api/v1/status/buildinfo", func(r *web.Req) {
				ok(r, web.O{"version", version, "revision", commit, "branch", "HEAD", "buildUser", made[0], "buildDate", made[1], "goVersion", made[2]})
			}),
			web.On("GET", "/api/v1/status/runtimeinfo", func(r *web.Req) {
				ok(r, web.O{"startTime", r.M.Boot.Add(22 * time.Second).UTC().Format(time.RFC3339Nano), "CWD", "/", "hostname", r.M.Hostname, "serverTime", r.Now.Format(time.RFC3339Nano), "reloadConfigSuccess", true, "corruptionCount", 0, "goroutineCount", 61, "GOMAXPROCS", r.M.CPUs, "storageRetention", "30d"})
			}),
			web.On("GET", "/api/v1/rules", func(r *web.Req) { ok(r, web.O{"groups", web.A{}}) }), web.On("GET", "/api/v1/alerts", func(r *web.Req) { ok(r, web.O{"alerts", web.A{}}) }),
			web.On("GET", "/api/v1/metadata", func(r *web.Req) { ok(r, web.O{}) }),
			web.On("GET", "/metrics", func(r *web.Req) {
				var b web.Metrics
				b.One("prometheus_build_info", "gauge", "A metric with a constant '1' value labeled by version, revision, branch, goversion from which prometheus was built, and the goos and goarch for the build.", 1, "branch", "HEAD", "goarch", "amd64", "goos", "linux", "goversion", made[2], "revision", commit, "tags", "netgo,builtinassets", "version", version)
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
