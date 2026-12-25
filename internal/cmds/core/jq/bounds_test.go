package jq

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/testkit/bomb"
	"github.com/the-it-dept/honeypot/internal/testkit/raced"
)

func quiet() *Env {
	return &Env{Now: time.Now, Zone: time.UTC, Get: func() []string { return nil }, Debug: func(string) {}, Unsure: func(string) {},
		Input: func() (any, bool, string) { return nil, false, "" }, Place: func() (any, int) { return nil, 0 }}
}

// One program may hold what fits a limit of its own. Forty at once have to ask before they take it.
func TestManyAtOnce(t *testing.T) {
	if raced.On {
		t.Skip("it measures memory")
	}
	for _, src := range []string{
		`[limit(100000000; repeat("aaaaaaaaaa"))]`,
		`[range(100000000)]`,
		`"a" * 20000000`,
		`[range(200000)] | map(tostring) | join("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")`,
		`"a" * 1200000 | explode`,
		`"a," * 500000 | split(",")`,
		`"a" * 200000 | [match("a"; "g")]`,
		`[range(1000) | [range(1000)]] | transpose`,
		`[[range(300000)] | recurse(if length > 10 then [.[]] else empty end)] | flatten`,
		`null | .[2900000] = 1`,
		`"a" * 9000000 | "\(.)b"`,
		`reduce range(300000) as $i ({}; .["k\($i)"] = $i)`,
		`"a" * 6000000 | @base64 | @base64d | ascii_upcase | tojson`,
	} {
		p, bad := Compile(src, nil)
		if bad != "" {
			t.Fatal(src, bad)
		}
		bomb.Run(t, src, func(ctx context.Context) {
			var all sync.WaitGroup
			for range 40 {
				all.Go(func() { p.Run(ctx, quiet(), nil, func(any) error { return nil }) })
			}
			all.Wait()
		})
	}
}
