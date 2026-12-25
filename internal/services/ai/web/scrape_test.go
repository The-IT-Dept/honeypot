package web

import (
	"math"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/story"
)

// The numbers are what floatToGoString of prometheus_client 0.27.0 for Python gave for them.
func TestPyNumber(t *testing.T) {
	for want, v := range map[string]float64{"0.0": 0, "3e+07": 3e7, "999999.0": 999999, "1e+06": 1e6, "1.5e-05": 1.5e-5, "0.0001": 0.0001, "1.23456725e+06": 1234567.25, "1e+10": 1e10,
		"1.234567890125e+11": 123456789012.5, "1.5e+15": 1.5e15, "1e+16": 1e16, "-30000000.0": -3e7, "+Inf": math.Inf(1), "-Inf": math.Inf(-1), "NaN": math.NaN(), "0.1": 0.1, "1.766600000123e+09": 1766600000.123} {
		if got := PyNumber(v); got != want {
			t.Errorf("%v is %s, not %s", v, got, want)
		}
	}
}

const recorded = "# HELP a A thing.\n# TYPE a gauge\na{x=\"y z\"} 3\na{x=\"b\"} 4.5\n\n# HELP h Times.\n# TYPE h histogram\nh_bucket{p=\"q\",le=\"0.1\"} 2\nh_bucket{p=\"q\",le=\"5\"} 7\nh_bucket{p=\"q\",le=\"+Inf\"} 9\nh_sum{p=\"q\"} 31\nh_count{p=\"q\"} 9\n# TYPE c counter\nc 1\n"

func reading() Reading {
	return Reading{Number: Number, Value: func(_, _ string, was float64) float64 { return was }, Histogram: func(string, string) Shape { return Shape{N: 100, Mean: 0.2, Spread: 1} }}
}

// Everything but the numbers stays, and those of a histogram fit together.
func TestScrape(t *testing.T) {
	st := story.New(identity.Seed("scrape"), story.Options{})
	got := ParseScrape(recorded).Page(st, reading())
	lines, want := strings.Split(got, "\n"), strings.Split(recorded, "\n")
	if len(lines) != len(want) {
		t.Fatalf("%d lines of %d:\n%s", len(lines), len(want), got)
	}
	for i, l := range want {
		at := strings.LastIndexByte(l, ' ')
		if strings.HasPrefix(l, "h_") && strings.HasPrefix(lines[i], l[:at+1]) {
			continue
		}
		if lines[i] != l {
			t.Errorf("line %d is %q, not %q", i, lines[i], l)
		}
	}
	for _, l := range []string{`h_bucket{p="q",le="+Inf"} 100`, `h_count{p="q"} 100`} {
		if !strings.Contains(got, l+"\n") {
			t.Errorf("no %s in\n%s", l, got)
		}
	}
	r := reading()
	r.Only, r.Labels = func(n string) bool { return n == "a" }, strings.NewReplacer("y z", "this")
	if got := ParseScrape(recorded).Page(st, r); got != "a{x=\"this\"} 3\na{x=\"b\"} 4.5\n" {
		t.Errorf("%q", got)
	}
}

func FuzzParseScrape(f *testing.F) {
	f.Add(recorded)
	f.Add("# TYPE h histogram\nh_bucket{le=\"")
	f.Add("x")
	st := story.New(identity.Seed("scrape"), story.Options{})
	f.Fuzz(func(t *testing.T, page string) {
		if got := ParseScrape(page).Page(st, reading()); len(got) > 64*len(page)+64 {
			t.Errorf("%d bytes became %d", len(page), len(got))
		}
	})
}
