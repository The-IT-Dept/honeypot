package cloud

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/services/ai/web/webtest"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit/raced"
	"github.com/the-it-dept/honeypot/internal/world"
)

// One whose clock is half a minute ahead.
func init() {
	web.Register("prometheus/later", func(d svc.Deps) *web.App {
		a := prometheus(d)
		a.Before = func(r *web.Req) bool { r.Now = r.Now.Add(30 * time.Second); return true }
		return a
	})
}

func asked(w *webtest.Client, q string, more ...string) (code int, body string) {
	v := url.Values{"query": {q}}
	for i := 0; i+1 < len(more); i += 2 {
		v.Set(more[i], more[i+1])
	}
	path := "/api/v1/query"
	if v.Has("step") {
		path += "_range"
	}
	res, b := w.Do("GET", path+"?"+v.Encode(), "")
	return res.StatusCode, b
}

// Only plain selectors were understood once, and everything else was an empty success.
func TestPrometheusQueries(t *testing.T) {
	w := webtest.New(t, "prometheus")
	one := func(q string) float64 {
		t.Helper()
		_, b := asked(w, q)
		m := regexp.MustCompile(`,"([^"]*)"\]\}\]\}\}$`).FindStringSubmatch(b)
		if m == nil {
			t.Fatalf("%s: %.300s", q, b)
		}
		v, _ := strconv.ParseFloat(m[1], 64)
		return v
	}
	cpus := float64(w.Deps.Machine.CPUs)
	if v := one(`count(node_cpu_seconds_total{mode="idle"})`); v != cpus {
		t.Errorf("%v processors", v)
	}
	if v := one(`sum(rate(node_cpu_seconds_total[5m]))`); v < 0.9*cpus || v > 1.1*cpus {
		t.Errorf("the processors ran for %v seconds a second, of %v", v, cpus)
	}
	if v := one("sum(up)"); v != 4 {
		t.Errorf("%v targets are up", v)
	}
	if v := one("time() - node_boot_time_seconds"); v < 86400 {
		t.Errorf("up for %v s", v)
	}
	if a, b := one("scrape_samples_scraped{job=\"prometheus\"}"), one(`count({job="prometheus"})-5`); a != b {
		t.Errorf("the scrape had %v samples and the database has %v", a, b)
	}
	if a, b := one("prometheus_tsdb_head_series"), one(`count({__name__=~".+"})`); a != b {
		t.Errorf("%v series in the head and %v in the database", a, b)
	}
	if v := one("sum(rate(prometheus_tsdb_head_samples_appended_total[10m])) * 15 / scalar(prometheus_tsdb_head_series)"); v < 0.98 || v > 1.02 {
		t.Errorf("%v of the head is appended in a round", v)
	}
	for q, want := range map[string]string{"sum(": "parse error", "nosuch(up)": "unknown function", "up{": "parse error"} {
		if code, b := asked(w, q); code != 400 || !strings.Contains(b, want) {
			t.Errorf("%s: %d %s", q, code, b)
		}
	}
}

func init() { promTimeout = raced.Limit(promTimeout) }

// Every step has its own time, and there is nothing from before the server was there.
func TestPrometheusRange(t *testing.T) {
	w := webtest.New(t, "prometheus")
	now := time.Now().Unix()
	at := func(from, to, step int64, q string) web.A {
		t.Helper()
		f := func(n int64) string { return strconv.FormatInt(n, 10) }
		began := time.Now()
		code, b := asked(w, q, "start", f(from), "end", f(to), "step", f(step))
		if d := time.Since(began); d > raced.Limit(3*time.Second) {
			t.Errorf("%s took %v", q, d)
		}
		if code != 200 {
			t.Fatalf("%s: %d %.300s", q, code, b)
		}
		return web.List(decoded(t, b), "data", "result")
	}
	l := at(now-86400, now, 60, `DCGM_FI_DEV_POWER_USAGE{gpu="0"}`)
	if len(l) != 1 {
		t.Fatalf("%d series", len(l))
	}
	seen := map[string]bool{}
	for _, p := range web.List(l[0], "values") {
		seen[web.Str(p, "1")] = true
	}
	if len(seen) < 700 {
		t.Errorf("a day of power has %d different values", len(seen))
	}
	if l := at(0, 1000, 1, "up"); len(l) != 0 {
		t.Errorf("series in 1970: %v", l)
	}
	if l := at(now-40*86400, now, 3600, "up"); len(l) != 4 || len(web.List(l[0], "values")) > 15*24+1 {
		t.Errorf("more than is kept: %d series of %d", len(l), len(web.List(l[0], "values")))
	}
	at(now-3600, now, 15, "sum by (mode) (rate(node_cpu_seconds_total[5m]))")
	at(now-3600, now, 15, `histogram_quantile(0.99, sum by (le) (rate(vllm:e2e_request_latency_seconds_bucket[5m])))`)
	at(now-7*86400, now, 3600, `{__name__=~"node_.*"}`)
}

func TestPrometheusPages(t *testing.T) {
	w := webtest.New(t, "prometheus")
	m := w.Deps.Machine
	for path, want := range map[string]string{
		"/api/v1/query_range?query=up&start=1&end=0&step=1":  `{"status":"error","errorType":"bad_data","error":"invalid parameter \"end\": end timestamp must not be before start time"}`,
		"/api/v1/query_range?query=up&start=0&end=10&step=x": `{"status":"error","errorType":"bad_data","error":"invalid parameter \"step\": cannot parse \"x\" to a valid duration"}`,
		"/api/v1/query?query=1&time=x":                       `{"status":"error","errorType":"bad_data","error":"invalid parameter \"time\": invalid time value for 'time': cannot parse \"x\" to a valid timestamp"}`,
		"/api/v1/query":                                      `{"status":"error","errorType":"bad_data","error":"invalid parameter \"query\": unknown position: parse error: no expression found in input"}`,
		"/api/v1/series":                                     `{"status":"error","errorType":"bad_data","error":"no match[] parameter provided"}`,
		"/api/v1/series?match[]=x{":                          `{"status":"error","errorType":"bad_data","error":"invalid parameter \"match[]\": 1:3: parse error: unexpected end of input inside braces"}`,
		"/api/v1/format_query?query=sum(up)by(job)%3E1":      `{"status":"success","data":"sum by (job) (up) \u003e 1"}`,
		"/api/v1/parse_query?query=up":                       `{"status":"success","data":{"matchers":[{"name":"__name__","type":"=","value":"up"}],"name":"up","offset":0,"startOrEnd":null,"timestamp":null,"type":"vectorSelector"}}`,
		"/api/v1/parse_query":                                `{"status":"error","errorType":"bad_data","error":"invalid parameter \"query\": unknown position: parse error: no expression found in input"}`,
		"/api/v1/label/nosuch/values":                        `{"status":"success","data":[]}`,
		"/graph?a=b":                                         "<a href=\"/query?a=b\">Found</a>.\n\n",
		"/consoles/x":                                        "open consoles/x: no such file or directory\n",
		"/-/reload":                                          "Only POST or PUT requests allowed",
	} {
		if _, b := w.Do("GET", path, ""); b != want {
			t.Errorf("%s: %q", path, b)
		}
	}
	_, text := w.Do("GET", "/metrics", "")
	want := regexp.MustCompile(`(?m)^(prometheus_tsdb_head_series|process_open_fds) .*$`)
	has(t, "metrics", text, "\nprometheus_build_info{branch=\"HEAD\",goarch=\"amd64\"", `scrape_job="`+world.Scraped(m)[3].Name+`"`, `scrape_job="prometheus"`)
	if len(want.FindAllString(text, -1)) != 2 {
		t.Error("the page lacks families")
	}
	if n := samples(text); n < 750 || n > 965 {
		t.Errorf("%d samples", n)
	}
	_, fed := w.Do("GET", "/federate?match[]=up", "")
	if !regexp.MustCompile(`^# TYPE up untyped\n(up\{instance="[^"]+",job="[^"]+"\} 1 [0-9]{13}\n){4}$`).MatchString(fed) {
		t.Errorf("%s", fed)
	}
	res, _ := w.Do("DELETE", "/", "")
	if res.StatusCode != http.StatusMethodNotAllowed || res.Header.Get("Allow") != "GET, OPTIONS" || res.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("%d %v", res.StatusCode, res.Header)
	}
	res, conf := w.Do("GET", "/api/v1/status/config", "")
	has(t, "config", conf, "scrape_protocols", "job_name: "+world.Scraped(m)[0].Name)
	if len(res.TransferEncoding) != 1 { // Go does not wait for the end of a long answer
		t.Errorf("%v", res.Header)
	}
	_, meta := w.Do("GET", "/api/v1/metadata?metric=DCGM_FI_DEV_GPU_TEMP", "")
	if meta != `{"status":"success","data":{"DCGM_FI_DEV_GPU_TEMP":[{"type":"gauge","unit":"","help":"GPU temperature (in C)."}]}}` {
		t.Errorf("%s", meta)
	}
}

func decoded(t *testing.T, b string) (v any) {
	t.Helper()
	if err := json.Unmarshal([]byte(b), &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// The page listens for news from the moment it opens, and warns if it cannot.
func TestPrometheusNews(t *testing.T) {
	c := webtest.New(t, "prometheus")
	conn, done := c.Dial()
	defer done()
	_, _ = io.WriteString(conn, "GET /api/v1/notifications/live HTTP/1.1\r\nHost: a\r\n\r\n")
	b := make([]byte, 4096)
	n, _ := conn.Read(b)
	if got := string(b[:n]); !strings.HasPrefix(got, "HTTP/1.1 200 OK\r\n") || !strings.Contains(got, "Content-Type: text/event-stream\r\n") {
		t.Errorf("%q", got)
	}
}
