package promql

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/testkit/bomb"
)

const now = 1798112000

// one has a single series, as the server had that the answers were recorded from.
type one struct{}

func (one) Select(match []Matcher, from, to float64, last bool) ([]Series, error) {
	l := Labels{{"__name__", "up"}, {"app", "prometheus"}, {"instance", "localhost:9090"}, {"job", "prometheus"}}
	for _, m := range match {
		if !m.Hits(l.Get(m.Name)) {
			return nil, nil
		}
	}
	s := Series{Labels: l}
	for t := now - 40000.295; t <= to; t += 15 {
		if t > from {
			s.Points = append(s.Points, Point{t, 1})
		}
	}
	if s.N = len(s.Points); s.N == 0 {
		return nil, nil
	}
	if last {
		s.Points = s.Points[s.N-1:]
	}
	return []Series{s}, nil
}

func ask(q string) string {
	x, err := Parse(q)
	if err != nil {
		b, _ := json.Marshal(`invalid parameter "query": ` + err.Error())
		return `400 {"status":"error","errorType":"bad_data","error":` + string(b) + "}"
	}
	r, err := x.Instant(context.Background(), one{}, now)
	if err != nil {
		return err.Error()
	}
	return `200 {"status":"success","data":` + r.JSON(now) + "}"
}

// The answers of Prometheus 3.8.1 to the same queries, as they were recorded: a list of what people type by mistake
// finds a server that takes everything for a name.
func TestAnswersAreTheRealOnes(t *testing.T) {
	b, err := os.ReadFile("testdata/queries.txt")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for l := range strings.Lines(string(b)) {
		q, want, ok := strings.Cut(strings.TrimSuffix(l, "\n"), " \t ")
		if !ok {
			t.Fatal(l)
		}
		if strings.Contains(want, `"matrix"`) || strings.Contains(want, `"warnings"`) || strings.HasPrefix(q, `{job="p`) {
			continue // the times, and what else that server had
		}
		n++
		if got := ask(q); !strings.HasPrefix(got, want) {
			t.Errorf("%s\n got %s\nwant %s", q, got, want)
		}
	}
	if n < 170 {
		t.Error(n)
	}
}

func TestDeepAndLong(t *testing.T) {
	for _, q := range []string{strings.Repeat("(", 1e5), strings.Repeat("-", 1e5) + "1", strings.Repeat("abs(", 5000) + "up" + strings.Repeat(")", 5000)} {
		if _, err := Parse(q); err == nil {
			t.Error("taken")
		}
	}
}

func FuzzQuery(f *testing.F) {
	b, _ := os.ReadFile("testdata/queries.txt")
	for l := range strings.Lines(string(b)) {
		q, _, _ := strings.Cut(l, " \t ")
		f.Add(q)
	}
	f.Fuzz(func(_ *testing.T, q string) { _ = ask(q[:min(len(q), 300)]) })
}

// Subqueries in subqueries are the cheap way to ask for years of work.
func TestWorkIsLimited(t *testing.T) {
	q, err := Parse("sum_over_time(sum_over_time(sum_over_time(up[1h:1s])[1h:2s])[1h:2s])")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := q.Instant(t.Context(), one{}, 1e9); !errors.Is(err, ErrTooMany) {
		t.Errorf("answered with %v", err)
	}
}

// What a query makes of a label can be used by the next, and each of them is held against a pattern.
func TestLabelsAreBounded(t *testing.T) {
	long := `label_replace(up,"x","` + strings.Repeat("a", 1000) + `","job","(.*)")`
	for _, q := range []string{
		`label_replace(` + long + `,"y","` + strings.Repeat("$0", 400_000) + `","x","(.*)")`,
		`sum_over_time(label_replace(` + long + `,"y","$1","x","((a|b|ab)*a){400}(x?){400}")[10h:1s])`,
		strings.Repeat(`label_replace(`, 50) + long + strings.Repeat(`,"x","$1$1","x","(.*)")`, 50),
	} {
		bomb.Run(t, q, func(ctx context.Context) {
			x, err := Parse(q)
			if err != nil {
				t.Error(err)
				return
			}
			for ctx.Err() == nil {
				_, _ = x.Instant(ctx, one{}, now)
				_, _ = x.Range(ctx, one{}, now-40000, now, 4)
			}
		})
	}
}
