package jmes

import (
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/services/ai/web"
)

func TestQuery(t *testing.T) {
	i := func(id, state string, n int) web.O {
		return web.O{"Id", id, "State", web.O{"Name", state}, "N", n, "Tags", web.A{web.O{"Key", "Name", "Value", "x" + id}}}
	}
	v := web.O{"R", web.A{web.O{"I", web.A{i("a", "running", 3), i("b", "stopped", 1)}}, web.O{"I", web.A{i("c", "running", 2)}}}, "Name", "top", "None", nil}
	// The answers are those of the jmespath of Python.
	for q, want := range map[string]string{
		"Name": `"top"`, "Nothing": `null`, "Nothing.at.all": `null`, "R[].I[].Id": `["a","b","c"]`, "R[*].I[*].Id": `[["a","b"],["c"]]`, "R[0].I[1].Id": `"b"`, "R[-1].I[0].Id": `"c"`,
		"R[].I[].[Id,State.Name]": `[["a","running"],["b","stopped"],["c","running"]]`, "R[].I[].{A:Id,B:N}": `[{"A":"a","B":3},{"A":"b","B":1},{"A":"c","B":2}]`, "R[].I[?State.Name=='running'].Id": `[["a"],["c"]]`,
		"R[].I[?State.Name=='running'].Id[]": `["a","c"]`, "R[].I[].Tags[?Key=='Name'].Value | []": `["xa","xb","xc"]`, "R[].I[].Tags[?Key=='Name'].Value|[0]": `["xa"]`, "length(R[].I[])": `3`,
		"sort_by(R[].I[], &N)[].Id": `["b","c","a"]`, "sort_by(R[].I[], &N)[-1].Id": `"a"`, "R[].I[?N > `1`].Id | [0]": `["a"]`, "Nothing || Name": `"top"`, "R[0].I[0:1].Id": `["a"]`,
		"R[].I[?contains(Id, 'b')].N | [0][0]": `1`, "[Name, None]": `["top",null]`, "R[0].I[0].State.*": `["running"]`, "join(',', R[].I[].Id)": `"a,b,c"`, "R[].I[?State.Name!='running' && N==`1`][].Id": `["b"]`, "R[].I[?!Nothing][].Id": `["a","b","c"]`,
	} {
		x, err := Query(q, v)
		if got := web.Compact.JSON(x); err != nil || got != want {
			t.Errorf("%s gives %s (%v), want %s", q, got, err, want)
		}
	}
	for _, q := range []string{"", "a[", "a.", "a[?b", "f(", "nofunc(a)", "a b", "'x", "((((((((((((((((((((((((((((((((((((((((((((((((a", strings.Repeat("!", 100) + "a"} {
		if x, err := Query(q, v); err == nil {
			t.Errorf("%q is taken, and gives %v", q, x)
		}
	}
}

func TestQueryIsBounded(t *testing.T) {
	for _, q := range []string{strings.Repeat("[@,@]|", 600) + "@", strings.Repeat("[@,@][]|", 500) + "@", strings.Repeat("[@,@]|", 40) + "@==@", "join('" + strings.Repeat("x", 900) + "', " + strings.Repeat("[@,@][]|", 300) + "@)"} {
		if _, err := Query(q, web.A{"x"}); err == nil {
			t.Errorf("%.20s… has an answer", q)
		}
	}
}

func FuzzQuery(f *testing.F) {
	f.Add("R[].I[?State.Name=='running'].{A:Id}|[0]")
	f.Add("sort_by(a,&b)[::-1]")
	v := web.O{"a", web.A{web.O{"b", 1}, web.O{"b", "x"}, "y", nil}}
	f.Fuzz(func(_ *testing.T, q string) { _, _ = Query(q, v) })
}
