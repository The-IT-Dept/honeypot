package rsync

import (
	"strings"
	"testing"
	"time"
)

func TestRules(t *testing.T) {
	for _, c := range []struct {
		rules, name string
		out         bool
	}{
		{"- *.json", "run/config.json", true}, {"- *.json", "run/config.jsonl", false}, {"- run", "a/run", true},
		{"- /run", "a/run", false}, {"- /run", "run", true}, {"- cache/", "a/cache/", true}, {"- cache/", "a/cache", false},
		{"+ *.pt|- *", "a/model.pt", false}, {"+ *.pt|- *", "a/model.bin", true}, {"+ */|+ *.pt|- *", "a/", false},
		{"- a/*.txt", "x/a/b.txt", true}, {"- a/*.txt", "x/a/c/b.txt", false}, {"- a/**.txt", "x/a/c/b.txt", true},
		{"- /a/b/***", "a/b/", true}, {"- /a/b/***", "a/b/c/d", true}, {"- /a/b/***", "a/bc", false},
		{"- step-[0-9]*", "run/step-100/", true}, {"- step-[!0-9]*", "run/step-100/", false}, {"- ?.pt", "a/b.pt", true}, {"- ?.pt", "a/bb.pt", false},
		{`- \*.pt`, "a/b.pt", false}, {`- \*.pt`, "a/*.pt", true}, {"-r *", "x", false}, {": .rsync-filter", "x", false}, {"- [", "[", true},
	} {
		var l []rule
		for _, s := range strings.Split(c.rules, "|") {
			if r, ok := ruleOf(s); ok {
				l = append(l, r)
			}
		}
		name := strings.TrimSuffix(c.name, "/")
		if got := leaves(l, name, name != c.name); got != c.out {
			t.Errorf("%s with %q: left out is %v", c.name, c.rules, got)
		}
	}
	start := time.Now()
	wild(strings.Repeat("*a", 200)+"b", strings.Repeat("a", 4000))
	wild(strings.Repeat("**a", 150)+"b", strings.Repeat("a", 4000))
	if d := time.Since(start); d > time.Second {
		t.Errorf("a bad pattern takes %v", d)
	}
}
