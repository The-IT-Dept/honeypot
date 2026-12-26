package cloud

import (
	"math"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/ai"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/services/cloud/promql"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

// scrapes are the samples of the Prometheus here. None is stored: every target's page can be worked out for any moment,
// so a sample is what the page said at the moment of the scrape, which is the same whoever asks and whenever.
type scrapes struct {
	r     *web.Req
	jobs  []target // of all of world.Scraped
	own   *web.Scrape
	from  float64 // when the oldest sample was taken
	size  int     // of the head, in series
	work  int     // done so far, in lines
	seen  map[string]*column
	boots map[string][2]int64 // of the machines that the visitor turned off or restarted
}

// target is a page that is read again and again.
type target struct {
	kind      int // of world.Scraped
	job, addr string
	phase     float64  // when in every fifteen seconds it has its turn
	slow      float64  // how long that takes here
	deps      svc.Deps // of the machine
}

// column is what a selector found in one target's pages.
type column struct {
	at     map[int64][]reading
	labels []promql.Labels
	index  map[string]int
}

type reading struct {
	series int
	v      float64
}

const (
	mostLines  = 800_000 // of all pages for one query, about a second's work
	mostPoints = 40      // of a series in one range: the first, the last and some between
)

func newScrapes(r *web.Req, own *web.Scrape) *scrapes {
	s := &scrapes{r: r, own: own, seen: map[string]*column{}}
	if h := box.Home(r.Deps).Homes; h != nil {
		s.boots = box.OpenCluster(h.For(shell.HomeKey(r.Sess.Src.Addr()))).Boots
	}
	usual := [4]float64{0.006, 0.021, 0.0055, 0.0048}
	for kind, x := range world.Scraped(r.M) {
		for _, addr := range x.Targets {
			j := len(s.jobs)
			s.jobs = append(s.jobs, target{kind: kind, job: x.Name, addr: addr, phase: promPhase(r.M, j), slow: usual[kind] * (0.6 + r.M.Seed.Rand("prometheus/took/"+strconv.Itoa(j)).Float64())})
		}
	}
	for i := range s.jobs {
		s.jobs[i].deps = s.watched(s.jobs[i].addr)
	}
	s.from = max(float64(promStart(r.M).Unix())+5, float64(r.Now.Unix()-promRetain))
	return s
}

// when is the moment of a job's scrape number k: a time of its own in every fifteen seconds, and a few milliseconds
// late.
func (s *scrapes) when(job int, k int64) float64 {
	late := float64(uint64(k)*2654435761%4093) / 4093 //nolint:gosec // a hash
	return math.Floor((float64(k)+0.02+0.9*s.jobs[job].phase)*promEvery*1000+2.2*late) / 1000
}

// last is the number of a job's last scrape up to t.
func (s *scrapes) last(job int, t float64) int64 {
	k := int64(math.Floor(t / promEvery))
	for s.when(job, k) > t {
		k--
	}
	return k
}

// self is the target that this server is.
func (s *scrapes) self() int {
	return slices.IndexFunc(s.jobs, func(t target) bool { return t.kind == 2 })
}

// watched is the machine of a target: the server of the monitoring machine reads all, the others their own.
func (s *scrapes) watched(addr string) svc.Deps {
	if a, err := netip.ParseAddrPort(addr); err == nil && s.r.M.Role == "monitor" && a.Addr() != s.r.M.PrivateIP {
		if p := box.Peer(s.r.Deps, a.Addr()); p != nil {
			return p.Seen(s.r.Sess.Src.Addr())
		}
	}
	return s.r.Deps
}

func (s *scrapes) port(job int) uint16 {
	_, p, _ := strings.Cut(s.jobs[job].addr, ":")
	n, _ := strconv.ParseUint(p, 10, 16)
	return uint16(n)
}

// off reports whether the visitor had the machine of a target turned off then.
func (s *scrapes) off(job int, t time.Time) bool {
	was, ok := s.boots[s.jobs[job].deps.Machine.Hostname]
	return ok && t.Unix() >= was[0] && t.Before(time.Unix(was[1], 0).Add(box.ServesAfter))
}

// up reports whether a scrape got an answer: two of the targets are containers that somebody may stop.
func (s *scrapes) up(job int, t time.Time) bool {
	return !s.off(job, t) && box.Answers(s.jobs[job].deps, s.r.Sess.Src.Addr(), s.port(job), t)
}

func clock(t float64) time.Time { return time.UnixMilli(int64(math.Round(t * 1000))).UTC() }

// page is a target's page at a moment, or the families of it that are wanted.
func (s *scrapes) page(job int, t time.Time, only func(string) bool) string {
	r := *s.r
	r.Now, r.Deps = t, s.jobs[job].deps
	r.M = r.Deps.Machine
	switch s.jobs[job].kind {
	case 0:
		return ai.DCGMMetrics(&r, only)
	case 1:
		return box.NodeMetrics(r.M, box.JobOf(r.Deps, r.Sess.Src.Addr(), t).Load(r.M, t), telemetry.MemoryAt(r.M, t), t, only)
	case 2:
		return promAt(r.M, t, s.series()).page(s.own, only)
	}
	return ai.VLLMMetrics(&r, only)
}

// series is how many there are in the head.
func (s *scrapes) series() int {
	if s.size == 0 {
		s.size = 1 // for the page of this server itself, which has as many lines whatever it says
		n := 0
		for j := range s.jobs {
			n += 5
			if s.up(j, s.r.Now) {
				n += samples(s.page(j, s.r.Now, nil))
			}
		}
		s.size = n
	}
	return s.size
}

func samples(page string) (n int) {
	for l := range strings.Lines(page) {
		if l[0] != '#' {
			n++
		}
	}
	return n
}

// families say whose a name is.
var families = [4][]string{{"DCGM_"}, {"node_"}, {"go_", "process_", "prometheus_", "net_conntrack_"}, {"vllm:", "http_", "python_", "process_"}}

// ofTarget are the series that Prometheus adds for every target.
var ofTarget = []string{"scrape_duration_seconds", "scrape_samples_post_metric_relabeling", "scrape_samples_scraped", "scrape_series_added", "up"}

// Select implements promql.Source.
func (s *scrapes) Select(match []promql.Matcher, from, to float64, last bool) (out []promql.Series, err error) {
	name, key := "", ""
	for _, m := range match {
		if m.Name == "__name__" && m.Op == "=" {
			name = m.Value
		}
		key += m.Name + "\xff" + m.Op + "\xff" + m.Value + "\xff"
	}
	hit := func(v string) bool {
		return !slices.ContainsFunc(match, func(m promql.Matcher) bool { return m.Name == "__name__" && !m.Hits(v) })
	}
	from, to = max(from, math.Nextafter(s.from, 0)), min(to, float64(s.r.Now.UnixMilli())/1000)
	for j, x := range s.jobs {
		if slices.ContainsFunc(match, func(m promql.Matcher) bool {
			return m.Name == "job" && !m.Hits(x.job) || m.Name == "instance" && !m.Hits(x.addr)
		}) || name != "" && !slices.Contains(ofTarget, name) && !slices.ContainsFunc(families[x.kind], func(p string) bool { return strings.HasPrefix(name, p) }) {
			continue
		}
		k := key + strconv.Itoa(j)
		c := s.seen[k]
		if c == nil {
			c = &column{at: map[int64][]reading{}, index: map[string]int{}}
			s.seen[k] = c
		}
		hi, lo := s.last(j, to), s.last(j, from)+1
		if last {
			lo = max(lo, hi)
		}
		if hi < lo {
			continue
		}
		n, first := int(hi-lo+1), len(out)
		at := map[int]int{}
		for i := range min(n, mostPoints) {
			g := lo + int64(i)
			if n > mostPoints {
				g = lo + int64(math.Round(float64(i)*float64(n-1)/(mostPoints-1)))
			}
			l, ok := c.at[g]
			if !ok {
				if s.work > mostLines {
					return nil, promql.ErrTooMany
				}
				l = s.read(c, j, clock(s.when(j, g)), match, hit)
				c.at[g] = l
			}
			for _, x := range l {
				e, ok := at[x.series]
				if !ok {
					e = len(out)
					at[x.series] = e
					out = append(out, promql.Series{Labels: c.labels[x.series]})
				}
				out[e].Points = append(out[e].Points, promql.Point{T: s.when(j, g), V: x.v})
			}
		}
		for i := range out[first:] {
			o := &out[first+i]
			o.N = max(len(o.Points), len(o.Points)*n/min(n, mostPoints))
		}
	}
	slices.SortFunc(out, func(a, b promql.Series) int { return a.Labels.Compare(b.Labels) })
	return out, nil
}

// read is one scrape of a target, as far as match wants it.
func (s *scrapes) read(c *column, job int, t time.Time, match []promql.Matcher, hit func(string) bool) (out []reading) {
	up := s.up(job, t)
	add := func(text string, v float64) {
		i, ok := c.index[text]
		if !ok {
			l := seriesOf(text, s.jobs[job])
			if i = -1; l != nil && !slices.ContainsFunc(match, func(m promql.Matcher) bool { return !m.Hits(l.Get(m.Name)) }) {
				i = len(c.labels)
				c.labels = append(c.labels, l)
			}
			c.index[text] = i
		}
		if i >= 0 {
			out = append(out, reading{i, v})
		}
	}
	s.work += 200
	if up {
		for l := range strings.Lines(s.page(job, t, hit)) {
			s.work++
			l = strings.TrimSuffix(l, "\n")
			i := strings.LastIndexByte(l, ' ')
			if l == "" || l[0] == '#' || i < 0 {
				continue
			}
			v, err := strconv.ParseFloat(l[i+1:], 64)
			if err == nil {
				add(l[:i], v)
			}
		}
	}
	for _, n := range ofTarget {
		if !hit(n) {
			continue
		}
		v := 0.0
		switch n {
		case "up":
			v = pick(up, 1.0, 0)
		case "scrape_duration_seconds":
			v = s.took(job, t, up)
		case "scrape_samples_post_metric_relabeling", "scrape_samples_scraped":
			if up {
				v = float64(samples(s.page(job, t, nil)))
			}
		}
		add(n, v)
	}
	return out
}

// took is how long a scrape lasted, in seconds. One that is refused is over at once.
func (s *scrapes) took(job int, t time.Time, up bool) float64 {
	usual := s.jobs[job].slow
	switch {
	case s.off(job, t):
		usual = 3.06 // nobody says where the address is
	case !up:
		usual = 0.0004
	}
	h := uint64(t.UnixMilli()) * 0x9e3779b97f4a7c15 //nolint:gosec // a hash
	x := float64(h>>40) / (1 << 24)
	return math.Round(usual*(0.8+0.3*x+1.6*math.Pow(x, 14))*1e9) / 1e9
}

// seriesOf reads a line of a page without its value, and adds the target's labels.
func seriesOf(text string, at target) promql.Labels {
	name, rest, _ := strings.Cut(text, "{")
	l := promql.Labels{{"__name__", name}, {"instance", at.addr}, {"job", at.job}}
	for rest != "" && rest != "}" {
		k, v, ok := strings.Cut(rest, "=")
		q, err := strconv.QuotedPrefix(v)
		if !ok || err != nil {
			return nil
		}
		x, _ := strconv.Unquote(q)
		if x != "" {
			l = append(l, [2]string{k, x})
		}
		rest = strings.TrimPrefix(v[len(q):], ",")
	}
	slices.SortFunc(l, func(a, b [2]string) int { return strings.Compare(a[0], b[0]) })
	return l
}

// goMemoryLimit is what the server lets Go use of the machine's memory.
func goMemoryLimit(m *identity.Machine, now time.Time) float64 {
	return math.Floor(promMemory * float64(telemetry.MemoryAt(m, now).Total<<10))
}
