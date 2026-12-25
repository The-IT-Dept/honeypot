package promql

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// written.txt is what Prometheus 3.7.3 answered at format_query and parse_query.
func TestWrittenAsPrometheusDoes(t *testing.T) {
	b, err := os.ReadFile("testdata/written.txt")
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		f := strings.SplitN(l, "\t", 3)
		q, err := Parse(f[1])
		if err != nil {
			t.Errorf("%s: %v", f[1], err)
			continue
		}
		v := any(q.Format())
		if f[0] == "parse" {
			v = q.Tree()
		}
		got, _ := json.Marshal(map[string]any{"status": "success", "data": v})
		var x, y any
		if json.Unmarshal(got, &x) != nil || json.Unmarshal([]byte(f[2]), &y) != nil {
			t.Fatal(l)
		}
		a, _ := json.Marshal(x)
		b, _ := json.Marshal(y)
		if string(a) != string(b) {
			t.Errorf("%s %s:\n%s\nwant\n%s", f[0], f[1], a, b)
		}
	}
}
