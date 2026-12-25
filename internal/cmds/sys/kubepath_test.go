package sys

import (
	"encoding/json"
	"runtime"
	"strings"
	"testing"
)

func TestJSONPath(t *testing.T) {
	var v any
	if err := json.Unmarshal([]byte(`{"kind":"List","items":[{"metadata":{"name":"a","labels":{"x.io/y":"1"}},"n":3,"type":"T"},{"metadata":{"name":"b"},"n":12,"type":"U","in":{"name":"c"}}]}`), &v); err != nil {
		t.Fatal(err)
	}
	for f, want := range map[string]string{
		"{.kind}":                   "List",
		".kind":                     "List",
		"{.items[*].metadata.name}": "a b",
		`{range .items[*]}{.metadata.name}{"\t"}{.n}{"\n"}{end}done`: "a\t3\nb\t12\ndone",
		`{.items[?(@.type=="U")].metadata.name}`:                     "b",
		`{.items[?(@.n>3)].metadata.name}`:                           "b",
		`{.items[?(@.in)].in.name}`:                                  "c",
		"{.items[0]['metadata']['name']}":                            "a",
		`{.items[0].metadata.labels.x\.io/y}`:                        "1",
		"{.items[-1:].n} {.items[0:1].n}":                            "12 3",
		"{..name}":                                                   "a c b",
		"{.items[0].metadata.labels}":                                `{"x.io/y":"1"}`,
		"name={.items[1].metadata.name}, {.nothing}.":                "name=b, .",
		`{range .items[*]}{range .metadata.labels.*}[{@}]{end}{end}`: "[1]",
	} {
		if got, bad := jsonPath(v, f); got != want || bad != "" {
			t.Errorf("%s: %q %s, want %q", f, got, bad, want)
		}
	}
	if _, bad := jsonPath(v, "{.kind"); bad == "" {
		t.Error("an open brace is no mistake")
	}
	deep := strings.Repeat("{range ..}", 8) + "{..}" + strings.Repeat("{end}", 8)
	if s, _ := jsonPath(v, deep); len(s) > pathOut+1<<20 {
		t.Errorf("%d bytes", len(s))
	}
}

// What a path finds is bounded as well: sixteen of a list, of each of those sixteen again, and so on, are soon more than
// there is memory for, and a question may write out everything there is for each of many.
func TestJSONPathGrows(t *testing.T) {
	var v any = "1"
	for range 24 {
		v = []any{v}
	}
	long := make([]any, 20_000)
	for i := range long {
		long[i] = []any{"abcdefgh"}
	}
	v = map[string]any{"x": v, "l": long}
	many := "[0" + strings.Repeat(",0", 15) + "]"
	for _, f := range []string{"{.x" + strings.Repeat(many, 12) + "}", "{.x" + strings.Repeat("["+strings.Repeat("0:1,", 15)+"0:1]", 12) + "}", `{..[?($==$)]}`, strings.Repeat("{range $}", 8) + "{..[?($==$)]}"} {
		tpl := &pathTemplate{left: pathWork}
		parts, _ := pathParts(f)
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		_, _ = tpl.run(parts, v, 0)
		if runtime.ReadMemStats(&after); after.TotalAlloc-before.TotalAlloc > 256<<20 {
			t.Errorf("%.60s: %d MB", f, (after.TotalAlloc-before.TotalAlloc)>>20)
		}
	}
}
