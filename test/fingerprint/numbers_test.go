package fingerprint

import (
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/svc"
)

// pages are where a service counts things.
var pages = map[string]string{"prometheus": "/metrics", "vllm": "/metrics", "dcgm-exporter": "/metrics", "triton": "/metrics", "jupyter": "/metrics", "redis": "INFO all\r\n"}

// related are the numbers that belong together in the real product as well.
var related = []*regexp.Regexp{
	regexp.MustCompile(`^redis uptime_in_days uptime_in_seconds$`),
	regexp.MustCompile(`^prometheus go_gc_\S+ go_(gc|sched)_pauses_\S*seconds_count$`), // the world stops twice in each
	regexp.MustCompile(`size_bytes_sum\{handler="(none|/favicon.svg|/query|/)"\}`),     // of a file, or an error, that has one length
	// What the database does every fifteen seconds, every minute and every two hours, and with nine blocks of those.
	regexp.MustCompile(`^prometheus (\S*(handler="/metrics"|_interval_length_seconds|isolation_\w+_watermark|triggered_total|handler_requests_total)\S* ?){2}$`),
	regexp.MustCompile(`^prometheus (prometheus_tsdb_(checkpoint|compaction|head_gc|head_truncations|wal_\w+|reloads)\w*(total|count|current) ?){2}$`),
	// The two kinds have one ratio as well, to within a part in a hundred thousand, near the end of two hours.
	regexp.MustCompile(`^prometheus ((prometheus_tsdb_((checkpoint_|head_truncations|head_gc_|wal_truncate_)\w*(total|count)|isolation_\w+_watermark)|promhttp_metric_handler_requests_total\S*) ?){2}$`),
	regexp.MustCompile(`quantile="0.5"\} prometheus_target_sync_length_seconds_sum`), // fifteen, and next to nothing
}

// TestNumbersShareNoFormula reads what twenty installs count. Two counters whose ratio, sum or difference is the same on
// all of them were made by one formula, and whoever has read the source, or looked at two of them, looks for that.
func TestNumbersShareNoFormula(t *testing.T) {
	all := crowdOf(t)
	for name, q := range pages {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			seen := make([]map[string]float64, crowd)
			for i, d := range all {
				if seen[i] = numbers(answer(t, name, d, q)); len(seen[i]) < 8 {
					t.Fatalf("only %d numbers", len(seen[i]))
				}
			}
			var names []string
			for n := range seen[0] {
				differ := map[float64]bool{}
				for _, s := range seen {
					if v, ok := s[n]; ok && !math.IsNaN(v) {
						differ[v] = true
					}
				}
				if len(differ) > crowd/2 { // the others are settings, or nearly nothing
					names = append(names, n)
				}
			}
			slices.Sort(names)
			found := 0
			for i, a := range names {
				for _, b := range names[i+1:] {
					how := formula(seen, a, b)
					if how == "" || slices.ContainsFunc(related, func(r *regexp.Regexp) bool { return r.MatchString(name + " " + a + " " + b) }) {
						continue
					}
					if found++; found < 40 {
						t.Errorf("%s and %s have the same %s everywhere", a, b, how)
					}
				}
			}
			t.Logf("%d numbers of %d", len(names), len(seen[0]))
		})
	}
}

// formula tells what ties two numbers together in every install, if anything does. That both are the same number is no
// secret of ours.
func formula(seen []map[string]float64, a, b string) string {
	var xs, ys []float64
	big := 0
	for _, s := range seen {
		x, ok1 := s[a]
		y, ok2 := s[b]
		if !ok1 || !ok2 || x == y || math.IsNaN(x) || math.IsNaN(y) || y == 0 || x == 0 {
			continue
		}
		if xs, ys = append(xs, x), append(ys, y); math.Abs(x) >= 50 && math.Abs(y) >= 50 || x != math.Floor(x) || y != math.Floor(y) {
			big++ // small counts are the multiples of one another by chance
		}
	}
	if big < crowd/2 {
		return ""
	}
	tied := func(f func(x, y float64) float64) bool { // to within what rounding does
		for i := range xs {
			unit := 1.0
			if xs[i] != math.Floor(xs[i]) {
				unit = 0
			}
			if math.Abs(xs[i]-f(xs[i], ys[i])) > max(unit, 1e-5*math.Abs(xs[i])) {
				return false
			}
		}
		return true
	}
	top := 0
	for i := range ys {
		if math.Abs(ys[i]) > math.Abs(ys[top]) {
			top = i
		}
	}
	ratio, sum, gap := xs[top]/ys[top], xs[top]+ys[top], xs[top]-ys[top]
	switch {
	case math.Abs(ratio-1) < 1e-3: // the same thing counted twice, and once a little later
		return ""
	case tied(func(_, y float64) float64 { return ratio * y }):
		return fmt.Sprintf("ratio %.6g", ratio)
	case tied(func(_, y float64) float64 { return sum - y }):
		return fmt.Sprintf("sum %.6g", sum)
	case tied(func(_, y float64) float64 { return y + gap }):
		return fmt.Sprintf("difference %.6g", gap)
	}
	return ""
}

// moment reports whether a number is a time of these years, in seconds or in thousandths or millionths of one.
func moment(v float64) bool {
	for _, unit := range []float64{1, 1e3, 1e6} {
		if v > 1.6e9*unit && v < 2.1e9*unit {
			return true
		}
	}
	return false
}

// numbers are the lines of a page that have one at the end, by what is before it, and without the buckets of histograms.
func numbers(page string) map[string]float64 {
	out := map[string]float64{}
	for l := range strings.Lines(page) {
		l = strings.TrimSpace(l)
		i := strings.LastIndexAny(l, " :")
		if i < 0 || l[0] == '#' || strings.Contains(l, "_bucket{") {
			continue
		}
		name := l[:i]
		if v, err := strconv.ParseFloat(l[i+1:], 64); err == nil && !moment(v) {
			out[who.ReplaceAllString(name, "")] = v
		}
	}
	return out
}

// who takes out the labels that say whose the number is, for they differ from one install to the next.
var who = regexp.MustCompile(`(UUID|Hostname|model_name|modelName|pci_bus_id|version|goversion|revision|commit)="[^"]*",?`)

// answer is the body of one answer.
func answer(t *testing.T, name string, d svc.Deps, q string) string {
	t.Helper()
	addr := serve(t, name, d)
	if !strings.HasPrefix(q, "/") {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_, _ = io.WriteString(c, q)
		return string(listen(c, 300*time.Millisecond))
	}
	r, err := http.Get("http://" + addr + q)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	b, err := io.ReadAll(r.Body)
	if err != nil || r.StatusCode != http.StatusOK {
		t.Fatalf("%s%s: %d, %v", name, q, r.StatusCode, err)
	}
	return string(b)
}
