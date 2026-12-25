package web

import (
	"math"
	"strconv"
	"strings"
)

// Scrape is the metrics page of a real server as it was recorded once: every family in its order, with its help and its
// labels. Only the numbers are of this machine.
type Scrape struct{ lines []sample }

type sample struct {
	text   string // of a line that has no number
	name   string
	labels string // without the braces and without le
	le     string
	family string // of a histogram's bucket, sum or count
	was    float64
}

// Reading fills a Scrape in.
type Reading struct {
	Value     func(name, labels string, was float64) float64 // was is what the recording has
	Histogram func(name, labels string) Shape
	Number    func(float64) string // Number or PyNumber
	Labels    *strings.Replacer    // puts this machine's names in the place of the recorded ones
	Only      func(string) bool    // if set, the names of the families that are wanted, without their help
}

// Shape is what a histogram counted. Sum is worked out from the buckets if it is 0.
type Shape struct {
	N            int64
	Mean, Spread float64
	Sum          float64
	Whole        bool   // it counts things, so that the sum has no fraction
	Like         string // another family that is spread in the same way, because it counts the same
}

// ParseScrape reads a page in the Prometheus text format.
func ParseScrape(page string) *Scrape {
	s, family := &Scrape{}, ""
	for line := range strings.Lines(page) {
		line = strings.TrimSuffix(line, "\n")
		at := strings.LastIndexByte(line, ' ')
		if strings.HasPrefix(line, "#") || at < 1 {
			if f := strings.Fields(line); len(f) == 4 && f[1] == "TYPE" {
				if family = ""; f[3] == "histogram" {
					family = f[2]
				}
			}
			s.lines = append(s.lines, sample{text: line})
			continue
		}
		x := sample{name: line[:at]}
		x.was, _ = strconv.ParseFloat(line[at+1:], 64)
		if a := strings.IndexByte(x.name, '{'); a > 0 {
			x.name, x.labels = x.name[:a], strings.TrimSuffix(x.name[a+1:], "}")
		}
		if family != "" {
			x.family = family
			if a := strings.Index(x.labels, `le="`); a >= 0 && strings.HasSuffix(x.name, "_bucket") {
				v, rest, _ := strings.Cut(x.labels[a+4:], `"`)
				x.le, x.labels = v, x.labels[:a]+"\x00"+rest // where le stood
			}
		}
		s.lines = append(s.lines, x)
	}
	return s
}

// Page is the recorded page with this machine's numbers.
func (s *Scrape) Page(st Teller, r Reading) string {
	var b strings.Builder
	names := func(l string) string {
		if r.Labels != nil {
			l = r.Labels.Replace(l)
		}
		return l
	}
	write := func(name, labels string, v float64) {
		b.WriteString(name)
		if labels != "" {
			b.WriteString("{" + names(labels) + "}")
		}
		b.WriteString(" " + r.Number(v) + "\n")
	}
	for i := 0; i < len(s.lines); i++ {
		l := s.lines[i]
		if r.Only != nil && (l.name == "" || !r.Only(l.name) && (l.family == "" || !r.Only(l.family))) {
			continue
		}
		switch {
		case l.name == "":
			b.WriteString(l.text + "\n")
		case l.family == "":
			write(l.name, l.labels, r.Value(l.name, l.labels, l.was))
		default:
			i = s.histogram(i, st, r, write) - 1
		}
	}
	return b.String()
}

// Teller spreads observations over buckets: the machine's story.
type Teller interface {
	Histogram(label string, bounds []float64, mean, spread float64, n int64) ([]int64, float64)
}

// buckets are the bounds of the histogram at line i, without the last, and the line after them.
func (s *Scrape) buckets(i int) (bounds []float64, end int) {
	first := s.lines[i]
	for ; i < len(s.lines) && s.lines[i].le != "" && s.lines[i].family == first.family && unbucket(s.lines[i].labels) == unbucket(first.labels); i++ {
		if le, err := strconv.ParseFloat(s.lines[i].le, 64); err == nil && !math.IsInf(le, 0) {
			bounds = append(bounds, le)
		}
	}
	return bounds, i
}

// Sum is what the first histogram of a family will add up to with a shape, for the numbers that depend on it.
func (s *Scrape) Sum(st Teller, family string, h Shape) float64 {
	for i, l := range s.lines {
		if l.family == family {
			bounds, _ := s.buckets(i)
			_, sum := h.spread(st, family, bounds)
			return sum
		}
	}
	return 0
}

func (h Shape) spread(st Teller, label string, bounds []float64) (below []int64, sum float64) {
	if h.Like != "" {
		label = h.Like
	}
	below, sum = st.Histogram(label, bounds, h.Mean, h.Spread, h.N)
	if h.Sum > 0 {
		sum = h.Sum
	}
	if h.Whole {
		sum = math.Floor(sum)
	}
	return below, sum
}

// histogram writes the buckets, the sum and the count that begin at line i, and says where they end.
func (s *Scrape) histogram(i int, st Teller, r Reading, write func(string, string, float64)) int {
	first := s.lines[i]
	plain := unbucket(first.labels)
	h := r.Histogram(first.family, plain)
	bounds, end := s.buckets(i)
	below, sum := h.spread(st, first.family+plain, bounds)
	for k, l := range s.lines[i:end] {
		n := h.N
		if k < len(below) {
			n = below[k]
		}
		write(l.name, strings.Replace(l.labels, "\x00", `le="`+l.le+`"`, 1), float64(n))
	}
	rest := s.lines[end:min(end+2, len(s.lines))] // sum and count, in the order of the client library
	for _, l := range rest {
		v := float64(h.N)
		if strings.HasSuffix(l.name, "_sum") {
			v = sum
		}
		write(l.name, l.labels, v)
	}
	return end + len(rest)
}

// unbucket is a bucket's labels without the place of le.
func unbucket(l string) string {
	l = strings.Replace(l, ",\x00", "", 1)
	return strings.TrimPrefix(strings.Replace(l, "\x00", "", 1), ",")
}

// PyNumber writes v as Python's Prometheus client does.
func PyNumber(v float64) string {
	switch {
	case math.IsInf(v, 1):
		return "+Inf"
	case math.IsInf(v, -1):
		return "-Inf"
	case v >= 1e6 || v <= -1e16 || v != 0 && math.Abs(v) < 1e-4:
		return strconv.FormatFloat(v, 'e', -1, 64)
	case v == math.Trunc(v):
		return strconv.FormatFloat(v, 'f', 1, 64)
	}
	return strconv.FormatFloat(v, 'f', -1, 64)
}
