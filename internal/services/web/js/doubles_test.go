package js

import (
	"context"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/testkit/bomb"
)

// TestDoubles has values that are made of themselves, again and again: whatever is not counted once is not counted sixty
// times, and is twice as large each time.
func TestDoubles(t *testing.T) {
	for _, e := range []string{"JSON.stringify([x,x])", "JSON.stringify(x)", "JSON.stringify({a:x,b:x})", "x+x", "`${x}${x}`", "[x,x]", "[...x,...x]", "String([x,x])", "[x,x].join()", "[x,x].concat([x,x])", "x.concat(x)", "String(x).split('').join('aa')", "encodeURIComponent(x+'%')", "btoa(x)+btoa(x)", "String(x).repeat(2)", "x.map?x.map(y=>x):[x,x]", "Object.assign({},{a:x,b:[x,x]})", "new Error(x+x)", "({...x,[JSON.stringify(x)]:x})", "eval('['+JSON.stringify(x)+','+JSON.stringify(x)+']')"} {
		for _, first := range []string{`'"'`, "[[]]"} {
			src := "var x=" + first + "; " + strings.Repeat("x="+e+"; ", 60) + "throw {digest:'len'+String(x).length}" // for is not among what it knows
			if _, th, why := bombed(t.Context(), strings.Replace(src, strings.Repeat("x="+e+"; ", 57), "", 1)); th == nil || !strings.HasPrefix(th.Digest, "len") {
				t.Errorf("%s: %+v %s", e, th, why)
			}
			bomb.Run(t, src, func(ctx context.Context) { bombed(ctx, src) })
		}
	}
}
