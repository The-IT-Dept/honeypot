package core

import (
	_ "embed"
	"strings"
	"testing"
)

// jqSays is what jq 1.7.1 of Ubuntu 24.04 answered to over a thousand programs and command lines.
//
//go:embed testdata/jq.txt
var jqSays string

func TestJQAgrees(t *testing.T) {
	b := newBox(t)
	defer b.stop()
	b.as("root", `cd /tmp; printf '{"a":1,"b":[1,2]}\n{"a":2}\n' > x; printf 'l1\nl2' > l; printf '.a+1 # c\n' > p.jq; echo '[3,1' > bad; printf '1 2 3' > n; echo '{"a":"é\u0001","b":"x"}' > u
echo '[{"name":"b","n":2,"tags":["x","y"],"o":{"k":null}},{"name":"a","n":10.5,"tags":[],"o":{"k":true}},{"name":"c","n":-1e3,"tags":["z"],"o":{}}]' > d`)
	for _, part := range strings.Split(jqSays, "=== ")[1:] {
		kind, all, _ := strings.Cut(part, "\n")
		cases := strings.Split(all, "--- ")[1:]
		for len(cases) > 0 {
			var src strings.Builder
			some := cases[:min(100, len(cases))]
			cases = cases[len(some):]
			src.WriteString("cd /tmp\n")
			for _, c := range some {
				line, _, _ := strings.Cut(c, "\n")
				switch kind {
				case "data":
					line = "jq -c " + quoteWord(line) + " < d"
				case "null":
					line = "jq -nc " + quoteWord(line) + " < /dev/null"
				}
				src.WriteString(line + " 2>&1; echo \"=$?\"; echo '---'\n")
			}
			out, _ := b.as("root", src.String())
			got := strings.Split(out, "---\n")
			for i, c := range some {
				line, want, _ := strings.Cut(c, "\n")
				if i >= len(got) || got[i] != want {
					t.Errorf("%s: %s\n got %q\nwant %q", kind, line, got[min(i, len(got)-1)], want)
				}
			}
		}
	}
}

func quoteWord(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

func TestJQ(t *testing.T) {
	b := newBox(t)
	defer b.stop()
	// what the testers found missing: filters that need more than paths, and -n, which reads nothing
	b.want(`echo '{"b":[{"n":"x","v":2},{"n":"y","v":1}]}' | jq -r '.b | sort_by(.v)[] | [.n, .v] | @csv'`, "\"y\",1\n\"x\",2\n")
	b.want(`echo no JSON | jq -n '{a: 1}'`, "{\n  \"a\": 1\n}\n")
	b.want(`echo '{"a":{"x":1,"y":2}}' | jq -c '.a | to_entries | map(select(.value > 1)) | from_entries'`, "{\"y\":2}\n")
	// a pattern that nothing here can match is told to the operator
	b.as("root", `jq -n '"a" | test("\\G(?~x)")'`)
	seen := false
	for _, e := range b.events(ScriptRun) {
		seen = seen || strings.Contains(asText(e.Data["unsupported"]), "pattern")
	}
	if !seen {
		t.Error("a pattern that is not known was not logged")
	}
}

func asText(v any) string { s, _ := v.(string); return s }
