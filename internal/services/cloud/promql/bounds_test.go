package promql

import (
	"context"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/testkit/bomb"
)

// Every function and operator over a long time, again and again, for one who keeps the answers.
func TestEveryFunctionKeepsLittle(t *testing.T) {
	l := bomb.Lang{
		Call: func(f string, a []string) string { return f + "(" + strings.Join(a, ",") + ")" },
		Run: func(ctx context.Context, q string) {
			var kept []Result
			for ctx.Err() == nil && len(kept) < 1500 {
				x, err := Parse(q)
				if err != nil {
					return
				}
				r, _ := x.Instant(ctx, one{}, now)
				many, _ := x.Range(ctx, one{}, now-40000, now, 4)
				if kept = append(kept, r); len(r.JSON(now)) > 1<<20 || len(many.JSON(now)) > 16<<20 {
					t.Errorf("a large answer to %.100q", q)
				}
			}
		},
	}
	for f := range maps.Keys(functions) {
		if !functions[f].experimental {
			l.Funcs = append(l.Funcs, f)
		}
	}
	slices.Sort(l.Funcs)
	whole := func(e string) string { return e }
	l.Keep(t, whole, []string{"up"}, []string{"up[10h]"}, []string{"0.5", "up[10h:1s]"}, []string{"up[10h:1s]", "1"}, []string{"up", "1"}, []string{"0.5", "up"}, []string{"up", "1", "2"}, []string{"up", "'x'", "'" + strings.Repeat("$1", 5000) + "'", "'job'", "'(.*)'"}, []string{"up", "'x'", "'" + strings.Repeat("a", 5000) + "'", "'job'", "'app'"})
	l.Call = func(f string, _ []string) string { return f }
	l.Funcs = []string{"up*up", "up or up", "up and up", "up unless up", "up*on(job)group_left(app)up", "count_values('x',up)", "topk(5,up)", "quantile(0.5,up)", "sum by(job)(up)", "up[10h:1s]", "-up", "up^up", "sum_over_time((up*up)[10h:1s])", strings.Repeat("(", 5000), strings.Repeat("-", 5000) + "1", strings.Repeat("up+", 1500) + "up", strings.Repeat("sum(", 1000) + "up" + strings.Repeat(")", 1000), "'" + strings.Repeat("a", 9000) + "'", `up{a=~"((a|b|ab)*a){400}(x?){400}"}`}
	l.Keep(t, whole, nil)
}
