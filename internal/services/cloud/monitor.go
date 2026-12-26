package cloud

import (
	"compress/gzip"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"math"
	"math/rand/v2"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/services/cloud/promql"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
)

func init() {
	web.Register("prometheus", prometheus) // 9090
}

//go:embed pages/prometheus-flags.json
var promFlags string // of 3.6 to 3.8, started with a configuration and a directory

// promTimeout is how long a query may take here.
var promTimeout = 5 * time.Second

// promError answers as the API does when something was wrong.
func promError(r *web.Req, code int, kind, text string) {
	r.JSON(code, web.O{"status", "error", "errorType", kind, "error", text})
}

func promParam(r *web.Req, name, text string) {
	promError(r, 400, "bad_data", "invalid parameter \""+name+"\": "+text)
}

// promFailed is the answer to a query that was understood and not worked out.
func promFailed(r *web.Req, err error) {
	switch {
	case promql.Unknown(err): // what we cannot do takes a real one too long
		promError(r, 503, "timeout", "query timed out in expression evaluation")
	default:
		promError(r, 422, "execution", err.Error())
	}
}

// promTime reads a time as the API takes it: seconds since 1970, or RFC 3339.
func promTime(s string) (float64, string) {
	v, err := strconv.ParseFloat(s, 64)
	if err == nil && !math.IsNaN(v) && math.Abs(v) < 1e14 {
		return math.Round(v*1000) / 1000, ""
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return float64(t.UnixNano()) / 1e9, ""
	}
	return 0, "cannot parse " + strconv.Quote(event.Cut(s, 500)) + " to a valid timestamp"
}

func promDuration(s string) (float64, string) {
	if v, err := strconv.ParseFloat(s, 64); err == nil && math.Abs(v) < 9.2e9 {
		return v, ""
	}
	if v, ok := promql.Duration(s); ok {
		return v, ""
	}
	return 0, "cannot parse " + strconv.Quote(event.Cut(s, 500)) + " to a valid duration"
}

func promRange(r *web.Req) (from, to float64, ok bool) {
	from, to = 0, 1e14
	for _, x := range []struct {
		name string
		v    *float64
	}{{"start", &from}, {"end", &to}} {
		if s := r.Form().Get(x.name); s != "" {
			v, wrong := promTime(s)
			if wrong != "" {
				promParam(r, x.name, "invalid time value for '"+x.name+"': "+wrong)
				return 0, 0, false
			}
			*x.v = v
		}
	}
	return from, to, true
}

// promMatches reads the match[] parameters, each a selector.
func promMatches(r *web.Req) (l [][]promql.Matcher, wrong string) {
	for _, s := range r.Form()["match[]"] {
		q, err := promql.Parse(s)
		if err != nil {
			return nil, err.Error()
		}
		m, ok := q.Matchers()
		if !ok {
			return nil, "expected type vector selector, got " + q.Type()
		}
		if l = append(l, m); len(l) == 16 {
			break
		}
	}
	return l, ""
}

// promFamily is what a target said of one metric.
type promFamily struct {
	job              int
	name, kind, help string
}

func promFamilies(s *scrapes) (l []promFamily) {
	for j := range s.jobs {
		if !s.up(j, s.r.Now) {
			continue
		}
		help := ""
		for line := range strings.Lines(s.page(j, s.r.Now, nil)) {
			switch f := strings.SplitN(strings.TrimSuffix(line, "\n"), " ", 4); {
			case len(f) == 4 && f[1] == "HELP":
				help = f[3]
			case len(f) == 4 && f[1] == "TYPE":
				l = append(l, promFamily{j, f[2], f[3], help})
			}
		}
	}
	rand.Shuffle(len(l), func(i, j int) { l[i], l[j] = l[j], l[i] }) //nolint:gosec // they are in a Go map
	return l
}

// promLimit is the limit parameter: 0 for none.
func promLimit(r *web.Req) (int, bool) {
	s := r.Form().Get("limit")
	if s == "" {
		return 0, true
	}
	n, err := strconv.Atoi(s)
	switch {
	case err != nil:
		promParam(r, "limit", strings.TrimPrefix(err.Error(), "strconv.Atoi: "))
	case n < 0:
		promParam(r, "limit", "limit must be non-negative")
	default:
		return n, true
	}
	return 0, false
}

func prometheus(d svc.Deps) *web.App {
	version := promVersion(d.Machine)
	made, commit := built["prometheus"][version], d.Machine.Story.Release("prometheus").Commit
	build := web.O{"version", version, "revision", commit, "branch", "HEAD", "buildUser", made[0], "buildDate", made[1], "goVersion", made[2]}
	own := promTemplate(d.Machine)
	files := web.Bundle("prometheus", version)
	page := strings.NewReplacer("{JS}", files[0], "{CSS}", files[1]).Replace(promPage)
	style := web.GoHTTP.Waits(5*time.Minute, 5*time.Minute)
	style.JSON = web.Go

	ok := func(r *web.Req, data any) { r.JSON(200, web.O{"status", "success", "data", data}) }
	listed := func(r *web.Req, l web.A) {
		n, fine := promLimit(r)
		switch {
		case !fine:
		case n > 0 && len(l) > n:
			r.JSON(200, web.O{"status", "success", "data", l[:n], "warnings", web.A{"results truncated due to limit"}})
		default:
			ok(r, l)
		}
	}
	answer := func(r *web.Req, res promql.Result, err error, t float64) {
		if err != nil {
			promFailed(r, err)
			return
		}
		n, fine := promLimit(r)
		if !fine {
			return
		}
		more := ""
		if n > 0 && len(res.Series) > n {
			res.Series, more = res.Series[:n], `,"warnings":["results truncated due to limit"]`
		}
		r.Raw(200, `{"status":"success","data":`+res.JSON(t)+more+"}")
	}
	parsed := func(r *web.Req) *promql.Query {
		q, err := promql.Parse(r.Form().Get("query"))
		if err != nil {
			promParam(r, "query", err.Error())
			return nil
		}
		return q
	}
	written := func(r *web.Req) *promql.Query { // for the two that make much of a little
		if q := r.Form().Get("query"); !promql.Reads(q) {
			promParam(r, "query", "unknown position: parse error: query is too long")
			return nil
		}
		return parsed(r)
	}
	query := func(r *web.Req) {
		f := r.Form()
		r.Command("query "+event.Cut(f.Get("query"), 2048), nil)
		t := float64(r.Now.UnixMilli()) / 1000
		if s := f.Get("time"); s != "" {
			v, wrong := promTime(s)
			if wrong != "" {
				promParam(r, "time", "invalid time value for 'time': "+wrong)
				return
			}
			t = v
		}
		if s := f.Get("timeout"); s != "" {
			if _, wrong := promDuration(s); wrong != "" {
				promParam(r, "timeout", wrong)
				return
			}
		}
		if q := parsed(r); q != nil {
			var res promql.Result
			var err error
			s := newScrapes(r, own)
			budget.Work(r.Context(), promTimeout, func(ctx context.Context) { res, err = q.Instant(ctx, s, t) })
			answer(r, res, err, t)
		}
	}
	queryRange := func(r *web.Req) {
		f := r.Form()
		r.Command("query "+event.Cut(f.Get("query"), 2048), nil)
		from, wrong := promTime(f.Get("start"))
		if wrong != "" {
			promParam(r, "start", wrong)
			return
		}
		to, wrong := promTime(f.Get("end"))
		if wrong != "" {
			promParam(r, "end", wrong)
			return
		}
		if to < from {
			promParam(r, "end", "end timestamp must not be before start time")
			return
		}
		step, wrong := promDuration(f.Get("step"))
		switch {
		case wrong != "":
			promParam(r, "step", wrong)
			return
		case step <= 0:
			promParam(r, "step", "zero or negative query resolution step widths are not accepted. Try a positive integer")
			return
		case (to-from)/step > 11000:
			promError(r, 400, "bad_data", "exceeded maximum resolution of 11,000 points per timeseries. Try decreasing the query resolution (?step=XX)")
			return
		}
		q := parsed(r)
		if q == nil {
			return
		}
		if t := q.Type(); t != "scalar" && t != "instant vector" {
			promParam(r, "query", "invalid expression type "+strconv.Quote(t)+" for range query, must be Scalar or instant Vector")
			return
		}
		var res promql.Result
		var err error
		s := newScrapes(r, own)
		budget.Work(r.Context(), promTimeout, func(ctx context.Context) {
			res, err = q.Range(ctx, s, from, to, max(step, 0.001))
		})
		answer(r, res, err, 0)
	}
	// found are the series that the request's selectors have in its time, or all.
	found := func(r *web.Req, needs bool) (l []promql.Labels, fine bool) {
		from, to, fine := promRange(r)
		if !fine {
			return nil, false
		}
		m, wrong := promMatches(r)
		switch {
		case wrong != "":
			promParam(r, "match[]", wrong)
			return nil, false
		case len(m) == 0 && needs:
			promError(r, 400, "bad_data", "no match[] parameter provided")
			return nil, false
		case len(m) == 0:
			m = append(m, nil)
		}
		s, seen := newScrapes(r, own), map[string]bool{}
		for _, x := range m {
			got, err := s.Select(x, from, to, true)
			if err != nil {
				promFailed(r, err)
				return nil, false
			}
			for _, x := range got {
				if k := x.Labels.String(); !seen[k] {
					seen[k] = true
					l = append(l, x.Labels)
				}
			}
		}
		slices.SortFunc(l, promql.Labels.Compare)
		return l, true
	}
	labels := func(r *web.Req) {
		l, fine := found(r, false)
		if !fine {
			return
		}
		seen, out := map[string]bool{}, []string{}
		for _, s := range l {
			for _, x := range s {
				v := x[0]
				if r.Arg("name") != "" {
					if v = x[1]; x[0] != r.Arg("name") {
						continue
					}
				}
				if !seen[v] {
					seen[v] = true
					out = append(out, v)
				}
			}
		}
		slices.Sort(out)
		all := make(web.A, len(out))
		for i, x := range out {
			all[i] = x
		}
		listed(r, all)
	}
	object := func(l promql.Labels) web.O {
		o := web.O{}
		for _, x := range l {
			o = append(o, x[0], x[1])
		}
		return o
	}
	ui := func(r *web.Req) { r.Bare(200, page) }
	plain := func(s string) web.Handler {
		return func(r *web.Req) { r.Bare(200, s) }
	}
	status := func(code int, s string) web.Handler {
		return func(r *web.Req) { r.Bare(code, s) }
	}
	disabled := func(r *web.Req) { promError(r, 500, "unavailable", "admin APIs disabled") }
	fault := func(code int, s string) web.Handler { // as http.Error does it
		return func(r *web.Req) {
			r.W.Set("X-Content-Type-Options", "nosniff")
			r.Text(code, s+"\n")
		}
	}
	missing := fault(404, "404 page not found")
	get := func(path string, do web.Handler) web.Route { return web.On("GET", path, do) }

	routes := []web.Route{
		get("/", func(r *web.Req) { r.Redirect(302, "/query") }),
		get("/graph", func(r *web.Req) { r.Redirect(302, "/query?"+r.URL.RawQuery) }),
		get("/version", plain(web.GoLine.JSON(build))),
		get("/-/healthy", plain("Prometheus Server is Healthy.\n")), get("/-/ready", plain("Prometheus Server is Ready.\n")),
		web.On("PUT,POST", "/-/reload", status(403, "Lifecycle API is not enabled.")), web.On("PUT,POST", "/-/quit", status(403, "Lifecycle API is not enabled.")),
		get("/-/reload", status(405, "Only POST or PUT requests allowed")), get("/-/quit", status(405, "Only POST or PUT requests allowed")),
		get("/metrics", func(r *web.Req) {
			s := newScrapes(r, own)
			r.Metrics(s.page(s.self(), r.Now, nil))
		}),
		get("/federate", promFederate(own)),
		get("/consoles/{name...}", func(r *web.Req) {
			fault(404, "open consoles/"+event.Cut(r.Arg("name"), 1000)+": no such file or directory")(r)
		}),
		get("/debug/pprof/", func(r *web.Req) {
			x := promAt(r.M, r.Now, 1)
			n := func(v float64) string { return strconv.Itoa(int(v)) }
			r.W.Set("X-Content-Type-Options", "nosniff")
			r.HTML(200, strings.NewReplacer("{allocs}", n(x.near("pprof", 210)), "{heap}", n(x.near("pprof", 210)), "{goroutine}", n(x.value("go_goroutines", "", 0)), "{threadcreate}", n(x.value("go_threads", "", 0))).Replace(pprofPage))
		}),
		get("/debug/pprof/cmdline", func(r *web.Req) {
			r.W.Set("X-Content-Type-Options", "nosniff")
			r.Text(200, "/usr/local/bin/prometheus\x00--config.file=/etc/prometheus/prometheus.yml\x00--storage.tsdb.path=/var/lib/prometheus")
		}),
		get("/api/v1", func(r *web.Req) { r.Redirect(301, "/api/v1/") }),
		web.On("GET,POST", "/api/v1/query", query), web.On("GET,POST", "/api/v1/query_range", queryRange),
		web.On("GET,POST", "/api/v1/format_query", func(r *web.Req) {
			if q := written(r); q != nil {
				ok(r, q.Format())
			}
		}),
		web.On("GET,POST", "/api/v1/parse_query", func(r *web.Req) {
			if q := written(r); q != nil {
				ok(r, q.Tree())
			}
		}),
		web.On("GET,POST", "/api/v1/query_exemplars", func(r *web.Req) {
			if _, _, fine := promRange(r); fine && parsed(r) != nil {
				ok(r, web.A{})
			}
		}),
		web.On("GET,POST", "/api/v1/labels", labels), get("/api/v1/label/{name}/values", labels),
		web.On("GET,POST", "/api/v1/series", func(r *web.Req) {
			if l, fine := found(r, true); fine {
				out := web.A{}
				for _, x := range l {
					out = append(out, object(x))
				}
				listed(r, out)
			}
		}),
		web.On("DELETE", "/api/v1/series", func(r *web.Req) { promError(r, 500, "internal", "not implemented") }),
		get("/api/v1/scrape_pools", func(r *web.Req) {
			l := []string{}
			for _, x := range world.Scraped(r.M) {
				l = append(l, x.Name)
			}
			slices.Sort(l)
			ok(r, web.O{"scrapePools", l})
		}),
		get("/api/v1/targets", promTargets(own)),
		get("/api/v1/targets/metadata", func(r *web.Req) {
			s, l := newScrapes(r, own), web.A{}
			for _, x := range promFamilies(s) {
				if m := r.Q("metric"); m == "" || m == x.name {
					o := web.O{"target", web.O{"instance", s.jobs[x.job].addr, "job", s.jobs[x.job].job}, "metric", x.name, "type", x.kind, "help", x.help, "unit", ""}
					if m != "" {
						o = web.O{"target", o[1], "type", x.kind, "help", x.help, "unit", ""}
					}
					l = append(l, o)
				}
			}
			if n, fine := promLimit(r); fine {
				ok(r, l[:min(len(l), map[bool]int{true: len(l), false: n}[n == 0])])
			}
		}),
		get("/api/v1/metadata", func(r *web.Req) {
			n, fine := promLimit(r)
			if !fine {
				return
			}
			out := map[string]any{}
			for _, x := range promFamilies(newScrapes(r, own)) {
				if m := r.Q("metric"); m != "" && m != x.name || n > 0 && len(out) == n && out[x.name] == nil {
					continue
				}
				o := web.O{"type", x.kind, "unit", "", "help", x.help}
				l, _ := out[x.name].(web.A)
				if !slices.ContainsFunc(l, func(y any) bool { return web.Str(y, "help") == x.help }) {
					out[x.name] = append(l, o)
				}
			}
			ok(r, out)
		}),
		get("/api/v1/status/config", func(r *web.Req) { ok(r, web.O{"yaml", promConfig(r.M)}) }),
		get("/api/v1/status/flags", func(r *web.Req) { ok(r, json.RawMessage(promFlags)) }),
		get("/api/v1/status/buildinfo", func(r *web.Req) { ok(r, build) }),
		get("/api/v1/status/runtimeinfo", func(r *web.Req) {
			start, x := promStart(r.M), promAt(r.M, r.Now, 1)
			ok(r, web.O{"startTime", start.UTC().Format(time.RFC3339Nano), "CWD", "/", "hostname", r.M.Hostname, "serverTime", r.Now.Format(time.RFC3339Nano), "reloadConfigSuccess", true, "lastConfigTime", start.Add(90 * time.Millisecond).UTC().Format(time.RFC3339),
				"corruptionCount", 0, "goroutineCount", int(x.value("go_goroutines", "", 0)), "GOMAXPROCS", r.M.CPUs, "GOMEMLIMIT", int64(goMemoryLimit(r.M, r.Now)), "GOGC", "75", "GODEBUG", "", "storageRetention", "15d"})
		}),
		get("/api/v1/status/tsdb", promDatabase(own)),
		get("/api/v1/status/tsdb/blocks", func(r *web.Req) { ok(r, web.O{"blocks", promAt(r.M, r.Now, newScrapes(r, own).series()).files()}) }),
		get("/api/v1/status/walreplay", func(r *web.Req) { ok(r, web.O{"min", 0, "max", 0, "current", 0}) }),
		get("/api/v1/rules", func(r *web.Req) { ok(r, web.O{"groups", web.A{}}) }), get("/api/v1/alerts", func(r *web.Req) { ok(r, web.O{"alerts", web.A{}}) }),
		get("/api/v1/alertmanagers", func(r *web.Req) {
			at := web.A{}
			if r.M.Role == "monitor" {
				at = web.A{web.O{"url", "http://localhost:9093/api/v2/alerts"}}
			}
			ok(r, web.O{"activeAlertmanagers", at, "droppedAlertmanagers", web.A{}})
		}),
		get("/api/v1/notifications", func(r *web.Req) { ok(r, web.A{}) }),
		get("/api/v1/notifications/live", func(r *web.Req) { // the page shows a red mark when it cannot listen here
			r.W.Set("Cache-Control", "no-cache")
			r.W.Set("Connection", "keep-alive")
			if r.Stream("text/event-stream", "") {
				<-r.Watch().Done()
			}
		}),
		web.On("PUT,POST", "/api/v1/admin/tsdb/{what}", disabled),
		web.On("POST", "/api/v1/write", fault(404, "remote write receiver needs to be enabled with --web.enable-remote-write-receiver")),
		web.On("POST", "/api/v1/otlp/v1/metrics", fault(404, "otlp write receiver needs to be enabled with --web.enable-otlp-receiver")),
		web.On("POST", "/api/v1/read", fault(400, "snappy: corrupt input")),
	}
	for _, p := range []string{"query", "alerts", "targets", "rules", "status", "tsdb-status", "flags", "config", "alertmanager-discovery", "service-discovery", "agent"} {
		routes = append(routes, get("/"+p, ui))
	}
	return &web.App{Front: "prometheus/" + version, Style: style, MaxBody: 256 << 10, Routes: routes, Missing: func(r *web.Req) {
		if r.Method == http.MethodOptions && strings.HasPrefix(r.URL.Path, "/api/v1/") {
			r.W.WriteHeader(204)
			return
		}
		missing(r)
	}, Before: func(r *web.Req) bool {
		if strings.HasPrefix(r.URL.Path, "/api/v1/") {
			r.W.Set("Vary", "Origin")
			if o := r.Header.Get("Origin"); o != "" {
				r.W.Set("Access-Control-Allow-Headers", "Accept, Authorization, Content-Type, Origin")
				r.W.Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
				r.W.Set("Access-Control-Allow-Origin", o)
				r.W.Set("Access-Control-Expose-Headers", "Date")
			}
		}
		return true
	}, After: func(r *web.Req) {
		if r.URL.Path == "/metrics" || strings.HasPrefix(r.URL.Path, "/api/v1/") && !strings.HasSuffix(r.URL.Path, "/live") {
			gzipped(r)
		}
	}, WrongMethod: func(r *web.Req) {
		allow := map[string]bool{"OPTIONS": true}
		for m := range strings.SplitSeq(r.Allowed(), ",") {
			allow[m] = true
		}
		l := []string{}
		for m := range allow {
			l = append(l, m)
		}
		slices.Sort(l)
		switch {
		case r.Method != http.MethodOptions:
			r.W.Del("Vary")
			r.W.Set("Allow", strings.Join(l, ", "))
			fault(405, "Method Not Allowed")(r)
		case strings.HasPrefix(r.URL.Path, "/api/v1/"):
			r.W.WriteHeader(204)
		default:
			r.W.Set("Allow", strings.Join(l, ", "))
			r.W.WriteHeader(200)
		}
	}}
}

// gzipped packs an answer for a client that takes it, as the handlers of Prometheus do whatever its length.
func gzipped(r *web.Req) {
	code, body, ok := r.W.Whole()
	if !ok || code == http.StatusNoContent || r.Method == http.MethodHead || !strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
		return
	}
	var b strings.Builder
	z := gzip.NewWriter(&b)
	_, _ = z.Write(body)
	_ = z.Close()
	r.W.Set("Content-Encoding", "gzip")
	r.W.Replace([]byte(b.String()))
}

// promConfig is the file on the disk as the server read it, with everything it takes for granted.
func promConfig(m *identity.Machine) string {
	version := promVersion(m)
	protocols := func(in string) string {
		return in + "scrape_protocols:\n" + in + "- OpenMetricsText1.0.0\n" + in + "- OpenMetricsText0.0.1\n" + in + "- PrometheusText1.0.0\n" + in + "- PrometheusText0.0.4\n"
	}
	late := strings.HasPrefix(version, "3.8.")
	s := "global:\n  scrape_interval: 15s\n  scrape_timeout: 10s\n"
	native, end := "", "otlp:\n  translation_strategy: UnderscoreEscapingWithSuffixes\n"
	if late {
		native = "  scrape_native_histograms: false\n"
		end += "  label_name_underscore_sanitization: true\n  label_name_preserve_multiple_underscores: true\n"
	} else {
		s += protocols("  ")
	}
	s += "  evaluation_interval: 15s\n"
	if !strings.HasPrefix(version, "3.6.") {
		s += "  metric_name_validation_scheme: utf8\n"
	}
	s += native + "runtime:\n  gogc: 75\n"
	if m.Role == "monitor" {
		s += "alerting:\n  alertmanagers:\n  - follow_redirects: true\n    enable_http2: true\n    scheme: http\n    timeout: 10s\n    api_version: v2\n    static_configs:\n    - targets:\n      - localhost:9093\n"
	}
	s += "rule_files:\n- /etc/prometheus/rules/*.yml\nscrape_configs:\n"
	for _, j := range world.Scraped(m) {
		s += "- job_name: " + j.Name + "\n  honor_timestamps: true\n  track_timestamps_staleness: false\n  scrape_interval: 15s\n  scrape_timeout: 10s\n" + protocols("  ") + native +
			"  always_scrape_classic_histograms: false\n  convert_classic_histograms_to_nhcb: false\n  metrics_path: /metrics\n  scheme: http\n  enable_compression: true\n  metric_name_validation_scheme: utf8\n  metric_name_escaping_scheme: allow-utf-8\n  follow_redirects: true\n  enable_http2: true\n  static_configs:\n  - targets:\n    - " + strings.Join(j.Targets, "\n    - ") + "\n"
	}
	return s + end
}

func promTargets(own *web.Scrape) web.Handler {
	return func(r *web.Req) {
		s, l, dropped := newScrapes(r, own), web.A{}, map[string]any{}
		order := make([]int, len(s.jobs))
		for i := range order {
			order[i] = i
		}
		slices.SortStableFunc(order, func(a, b int) int { return strings.Compare(s.jobs[a].job, s.jobs[b].job) })
		state := r.Q("state")
		for _, j := range order {
			x := s.jobs[j]
			dropped[x.job] = 0
			if p := r.Q("scrapePool"); p != "" && p != x.job || state == "dropped" {
				continue
			}
			u, k := "http://"+x.addr+"/metrics", s.last(j, float64(r.Now.UnixMilli())/1000)
			at := clock(s.when(j, k))
			up := s.up(j, at)
			took := s.took(j, at, up)
			at = at.Add(time.Duration((k*7919 + int64(j)*271828) % 999983))
			l = append(l, web.O{"discoveredLabels", web.O{"__address__", x.addr, "__metrics_path__", "/metrics", "__scheme__", "http", "__scrape_interval__", "15s", "__scrape_timeout__", "10s", "job", x.job}, "labels", web.O{"instance", x.addr, "job", x.job}, "scrapePool", x.job, "scrapeUrl", u, "globalUrl", strings.Replace(u, "localhost", r.M.Hostname, 1),
				"lastError", pick(up, "", "Get \""+u+"\": dial tcp "+x.addr+": connect: "+pick(s.off(j, at), "no route to host", "connection refused")), "lastScrape", at.Format(time.RFC3339Nano), "lastScrapeDuration", took, "health", pick(up, "up", "down"), "scrapeInterval", "15s", "scrapeTimeout", "10s"})
		}
		o := web.O{"activeTargets", l, "droppedTargets", web.A{}, "droppedTargetCounts", dropped}
		if state == "active" {
			o[5] = nil
		}
		r.JSON(200, web.O{"status", "success", "data", o})
	}
}

// promFederate is the samples in the text format, with the time of each.
func promFederate(own *web.Scrape) web.Handler {
	return func(r *web.Req) {
		m, wrong := promMatches(r)
		if wrong != "" {
			r.W.Set("X-Content-Type-Options", "nosniff")
			r.Text(400, wrong+"\n")
			return
		}
		s, t := newScrapes(r, own), float64(r.Now.UnixMilli())/1000
		var all []promql.Series
		seen := map[string]bool{}
		for _, x := range m {
			l, err := s.Select(x, t-promql.Lookback, t, true)
			if errors.Is(err, promql.ErrTooMany) {
				break
			}
			for _, x := range l {
				if k := x.Labels.String(); !seen[k] {
					seen[k] = true
					all = append(all, x)
				}
			}
		}
		slices.SortStableFunc(all, func(a, b promql.Series) int {
			return strings.Compare(a.Labels.Get("__name__"), b.Labels.Get("__name__"))
		})
		var b strings.Builder
		last := ""
		for _, x := range all {
			name, sep := x.Labels.Get("__name__"), "{"
			if name != last {
				b.WriteString("# TYPE " + name + " untyped\n")
				last = name
			}
			b.WriteString(name)
			for _, l := range x.Labels {
				if l[0] != "__name__" {
					b.WriteString(sep + l[0] + "=" + strconv.Quote(l[1]))
					sep = ","
				}
			}
			p := x.Points[len(x.Points)-1]
			b.WriteString("} " + web.Number(p.V) + " " + strconv.FormatInt(int64(math.Round(p.T*1000)), 10) + "\n")
		}
		r.Metrics(b.String())
	}
}

// promDatabase counts what is in the head, as its own statistics do: the ten largest of each kind.
func promDatabase(own *web.Scrape) web.Handler {
	return func(r *web.Req) {
		n := 10
		if s := r.Q("limit"); s != "" {
			v, err := strconv.Atoi(s)
			if err != nil || v < 1 {
				promError(r, 400, "bad_data", "limit must be a positive number")
				return
			}
			n = v
		}
		s := newScrapes(r, own)
		all, err := s.Select(nil, 0, float64(r.Now.UnixMilli())/1000, true)
		if err != nil {
			promFailed(r, err)
			return
		}
		names, pairs, values, memory := map[string]int{}, map[string]int{}, map[string]int{}, map[string]int{}
		for _, x := range all {
			for _, l := range x.Labels {
				k := l[0] + "=" + l[1]
				if pairs[k]++; pairs[k] == 1 {
					values[l[0]]++
				}
				memory[l[0]] += len(l[0]) + len(l[1]) + 2
				if l[0] == "__name__" {
					names[l[1]]++
				}
			}
		}
		most := func(m map[string]int) web.A {
			l := make([]web.O, 0, len(m))
			for k, v := range m { // in no order, and so are the equal ones in the answer
				l = append(l, web.O{"name", k, "value", v})
			}
			slices.SortStableFunc(l, func(a, b web.O) int { return b[3].(int) - a[3].(int) })
			out := web.A{}
			for _, x := range l[:min(len(l), n)] {
				out = append(out, x)
			}
			return out
		}
		x := promAt(r.M, r.Now, len(all))
		r.JSON(200, web.O{"status", "success", "data", web.O{"headStats", web.O{"numSeries", len(all), "numLabelPairs", len(pairs), "chunkCount", int(x.value("prometheus_tsdb_head_chunks", "", 0)), "minTime", int64(x.value("prometheus_tsdb_head_min_time", "", 0)), "maxTime", int64(x.value("prometheus_tsdb_head_max_time", "", 0))},
			"seriesCountByMetricName", most(names), "labelValueCountByLabelName", most(values), "memoryInBytesByLabelName", most(memory), "seriesCountByLabelValuePair", most(pairs)}})
	}
}
