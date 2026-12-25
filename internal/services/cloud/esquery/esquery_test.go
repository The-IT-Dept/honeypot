package esquery

import (
	"context"
	"errors"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/testkit/bomb"
)

var now = time.Date(2026, 5, 6, 7, 8, 9, 0, time.UTC)

func docs(l ...string) (out []*Doc) {
	for i, s := range l {
		v, err := web.Parse([]byte(s))
		if err != nil {
			panic(err)
		}
		out = append(out, &Doc{Index: "i", ID: string(rune('a' + i)), Source: v.(web.O)}) //nolint:forcetypeassert // the documents below
	}
	return out
}

func library() []*Doc {
	return docs(`{"s":"The quick brown fox","n":1,"at":"2026-05-06T01:00:00Z","in":{"k":"x"}}`, `{"s":"the lazy dog","n":2.5,"tags":["red","blue"],"ok":true}`, `{"s":"quick quick dog","n":30,"at":"2026-01-01"}`)
}

func ids(l []*Doc) (s string) {
	for _, d := range l {
		s += d.ID
	}
	return s
}

func TestQueries(t *testing.T) {
	for in, want := range map[string]string{
		`{"match_all":{}}`: "abc", `{"match_none":{}}`: "", `{"match":{"s":"quick dog"}}`: "abc", `{"match":{"s":{"query":"quick dog","operator":"and"}}}`: "c",
		`{"match_phrase":{"s":"quick brown"}}`: "a", `{"match_phrase":{"s":"brown quick"}}`: "", `{"term":{"s":"The"}}`: "", `{"term":{"s.keyword":"the lazy dog"}}`: "b", `{"term":{"n":{"value":2.5}}}`: "b",
		`{"terms":{"tags.keyword":["blue"]}}`: "b", `{"range":{"n":{"gt":1,"lte":30}}}`: "bc", `{"range":{"at":{"gte":"now-1d/d"}}}`: "a", `{"range":{"at":{"lt":"2026-02-01"}}}`: "c", `{"exists":{"field":"in.k"}}`: "a",
		`{"prefix":{"s":"laz"}}`: "b", `{"wildcard":{"s":{"value":"q*k"}}}`: "ac", `{"regexp":{"s":"do.|fox"}}`: "abc", `{"ids":{"values":["b"]}}`: "b", `{"term":{"ok":true}}`: "b", `{"multi_match":{"query":"x","fields":["s","in.*"]}}`: "a",
		`{"bool":{"must":[{"match":{"s":"quick"}}],"must_not":{"range":{"n":{"gt":5}}}}}`: "a", `{"bool":{"should":[{"term":{"n":1}},{"term":{"n":30}}]}}`: "ac", `{"bool":{"filter":{"exists":{"field":"at"}},"should":{"term":{"n":30}}}}`: "ac",
		`{"query_string":{"query":"quick AND NOT fox"}}`: "c", `{"query_string":{"query":"(lazy OR fox) -brown"}}`: "b", `{"query_string":{"query":"n:>=2 +s:dog"}}`: "bc", `{"query_string":{"query":"\"lazy dog\""}}`: "b", `{"query_string":{"query":"n:[2 TO 3]"}}`: "b", `{"query_string":{"query":"_exists_:tags"}}`: "b", `{"query_string":{"query":"laz*"}}`: "b",
	} {
		v, _ := web.Parse([]byte(in))
		q := New(now)
		fits, err := q.Compile(v)
		if err != nil {
			t.Errorf("%s: %v", in, err)
			continue
		}
		if got := ids(q.Run(slices.Values(library()), fits)); got != want {
			t.Errorf("%s finds %q, not %q", in, got, want)
		}
	}
	for _, in := range []string{`{"nope":{}}`, `{}`, `[]`, `{"query_string":{"query":"(a"}}`, `{"query_string":{"query":"\"a"}}`, `{"regexp":{"s":"("}}`, `{"match":{"s":"` + strings.Repeat("a ", 300) + `"}}`} {
		v, _ := web.Parse([]byte(in))
		if _, err := New(now).Compile(v); err == nil {
			t.Errorf("%.60s was taken", in)
		}
	}
}

// The best comes first, unless something else was asked for.
func TestOrder(t *testing.T) {
	q := New(now)
	fits, _ := q.Text("quick", "s", false)
	l := q.Run(slices.Values(library()), fits)
	if err := q.Order(l, nil); err != nil || ids(l) != "ca" || !(l[0].Score > l[1].Score && l[1].Score > 0) {
		t.Errorf("%s %v", ids(l), err)
	}
	for in, want := range map[string]string{`["n"]`: "abc", `[{"n":"desc"}]`: "cba", `{"at":{"order":"desc"}}`: "acb"} {
		v, _ := web.Parse([]byte(in))
		l := library()
		if err := New(now).Order(l, v); err != nil || ids(l) != want {
			t.Errorf("%s: %s %v", in, ids(l), err)
		}
	}
	if err := New(now).Order(library(), "s"); err == nil {
		t.Error("a text was sorted by")
	}
}

func TestAggregate(t *testing.T) {
	v, _ := web.Parse([]byte(`{"a":{"stats":{"field":"n"}},"b":{"terms":{"field":"tags.keyword"},"aggs":{"m":{"max":{"field":"n"}}}},"c":{"date_histogram":{"field":"at","calendar_interval":"month"}},"d":{"cardinality":{"field":"n"}},"e":{"filter":{"term":{"n":1}}}}`))
	o, err := New(now).Aggregate(v, library())
	if err != nil {
		t.Fatal(err)
	}
	want := `{"a":{"count":3,"min":1.0,"max":30.0,"avg":11.166666666666666,"sum":33.5},"b":{"doc_count_error_upper_bound":0,"sum_other_doc_count":0,"buckets":[{"key":"blue","doc_count":1,"m":{"value":2.5}},{"key":"red","doc_count":1,"m":{"value":2.5}}]},` +
		`"c":{"buckets":[{"key_as_string":"2026-01-01T00:00:00.000Z","key":1767225600000,"doc_count":1},{"key_as_string":"2026-05-01T00:00:00.000Z","key":1777593600000,"doc_count":1}]},"d":{"value":3},"e":{"doc_count":1}}`
	if got := web.Compact.JSON(o); got != want {
		t.Errorf("%s", got)
	}
}

func TestFloat(t *testing.T) {
	for f, want := range map[float64]string{5: "5.0", 0.5: "0.5", 12345678: "1.2345678E7", 1e10: "1.0E10", 0.0001: "1.0E-4", 0: "0.0"} {
		if got := string(Float(f, 64)); got != want {
			t.Errorf("%v is written %s", f, got)
		}
	}
}

// Whatever is asked, it ends soon, and nothing falls over.
func FuzzQuery(f *testing.F) {
	for _, s := range []string{`{"query_string":{"query":"a:(b OR \"c d\") AND n:{1 TO *] -x* \\:"}}`, `{"bool":{"must":[{"wildcard":{"s":"*"}}],"should":{"terms":{"n":[1]}}}}`, `{"range":{"at":{"gte":"now-3M/d"}}}`} {
		f.Add(s, `{"x":{"terms":{"field":"s.keyword"},"aggs":{"y":{"histogram":{"field":"n","interval":0.1}}}}}`, `[{"n":{"order":"desc"}},"_score"]`)
	}
	f.Fuzz(func(t *testing.T, in, aggs, sort string) {
		v, err := web.Parse([]byte(in))
		if err != nil {
			t.Skip()
		}
		q := New(now)
		fits, err := q.Compile(v)
		if err != nil {
			return
		}
		began := time.Now()
		l := q.Run(slices.Values(library()), fits)
		if v, err := web.Parse([]byte(aggs)); err == nil {
			o, _ := q.Aggregate(v, l)
			_ = web.Compact.JSON(o)
		}
		if v, err := web.Parse([]byte(sort)); err == nil {
			_ = q.Order(l, v)
		}
		if d := time.Since(began); d > 5*time.Second {
			t.Errorf("it took %v", d)
		}
	})
}

// Aggregations inside one another multiply: one document and one search of a few hundred bytes took all of the memory.
func TestAggregationsAreBounded(t *testing.T) {
	many := web.A{}
	for i := range 1000 {
		many = append(many, i)
	}
	one := []*Doc{{ID: "1", Source: web.O{"n", many}}}
	in := func(kind web.O, depth int) any {
		var v any
		for range depth {
			def := slices.Clone(kind)
			if v != nil {
				def = append(def, "aggs", v)
			}
			v = web.O{"a", def}
		}
		return v
	}
	for name, kind := range map[string]web.O{"terms": {"terms", web.O{"field", "n", "size", 1000}}, "histogram": {"histogram", web.O{"field", "n", "interval", 1}}} {
		q, taken := New(time.Now()), 0
		q.Room = func(n int) bool { taken += n; return taken < 40<<20 }
		_, err := q.Aggregate(in(kind, 3), one)
		if f := (*Fault)(nil); !errors.As(err, &f) || f.Kind != "circuit_breaking_exception" && f.Kind != "too_many_buckets_exception" {
			t.Errorf("%s: %v", name, err)
		}
		bomb.Run(t, name, func(ctx context.Context) {
			var m budget.Meter
			q := New(time.Now())
			q.Room = func(n int) bool { return budget.Rest(ctx) == nil && m.Take(ctx, n) }
			o, _ := q.Aggregate(in(kind, 3), one)
			runtime.KeepAlive(o)
		})
	}
	if _, err := New(time.Now()).Aggregate(in(web.O{"terms", web.O{"field", "n", "size", 1000}}, 3), one); err == nil || !strings.Contains(err.Error(), "65536") {
		t.Errorf("%v", err)
	}
}
