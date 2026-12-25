package mind

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/testkit/raced"
)

// A client writes the patterns, so they may be anything that compiles.
func TestPatternsOfAClientEnd(t *testing.T) {
	long := strings.Repeat("a b ", 50_000)
	for name, re := range map[string]string{
		"open quote":      `\Qabc`,
		"writes nothing":  strings.Repeat("(", 24) + "Q?" + strings.Repeat(")*", 24),
		"repeats":         strings.Repeat("(", 12) + "Q?R?" + strings.Repeat("){1,2}", 12),
		"large":           `(?:[^z]{1,30}){32}z`,
		"tables":          strings.Repeat(`\pL`, 160),
		"a lot of a lot":  `(?:(?:a{10}){10}){10}`,
		"an order number": `^[A-Z]{3}-\d{4}$`,
	} {
		t.Run(name, func(t *testing.T) {
			q := newQuestion(ask(1, 2, "", "x"))
			began := time.Now()
			if got := q.matching(re, long); len(got) > len(long) {
				t.Errorf("%d bytes", len(got))
			}
			if took := time.Since(began); took > raced.Limit(2*time.Second) {
				t.Errorf("took %v", took)
			}
		})
	}
}

// One long text that a schema refers to hundreds of times is not in the answer hundreds of times: 3 MB made 1.6 GB.
func TestReferencesDoNotMultiply(t *testing.T) {
	long := strings.Repeat("x", 3_000_000)
	for name, leaf := range map[string]web.O{"const": {"const", long}, "enum": {"enum", web.A{long, long}}, "default": {"type", "string", "default", long}, "a deep const": {"const", web.O{"a", web.A{long}}}} {
		t.Run(name, func(t *testing.T) {
			many := func(ref string, n int) web.O {
				p := web.O{}
				for i := range n {
					p = append(p, "p"+strconv.Itoa(i), web.O{"$ref", ref})
				}
				return web.O{"type", "object", "properties", p}
			}
			s := append(many("#/$defs/o", 8), "$defs", web.O{"c", leaf, "o", many("#/$defs/c", 60)})
			a := ask(1, 2, "", "list it")
			a.Schema = s
			began := time.Now()
			if got := Reply(a).Text; len(got) > 1<<20 || len(got) < 1000 {
				t.Errorf("%d bytes: %.200s", len(got), got)
			}
			a.Schema, a.Must, a.Tools = nil, "f", []Tool{{Name: "f", Schema: s}}
			for _, c := range Reply(a).Calls {
				if n := extent(c.Args, 2<<20); n > 1<<20 {
					t.Errorf("a call of %d bytes", n)
				}
			}
			if took := time.Since(began); took > raced.Limit(2*time.Second) {
				t.Errorf("took %v", took)
			}
		})
	}
}
