package lua

import (
	"context"
	"testing"

	"github.com/the-it-dept/honeypot/internal/testkit/bomb"
)

// TestDoubles has values that are made of themselves, again and again: whatever is not counted once is not counted sixty
// times, and is twice as large each time.
func TestDoubles(t *testing.T) {
	for _, e := range []string{"cjson.encode({x,x})", "cjson.encode(x)", "cjson.encode({a=x,b=x})", "cmsgpack.pack({x,x})", "cjson.decode(cjson.encode({x,x}))", "x..x", "table.concat({x,x})", "table.concat({x,x},x)", "string.format('%q',x)", "string.format('%s%s',x,x)", "x:rep(2)", "x:gsub('.','%0%0')", "(x:gsub('^.*$','%0%0'))", "{x,x}", "x:upper()..x", "{unpack({x,x})}"} {
		for _, first := range []string{`'"'`, "{{}}"} {
			src := "local x=" + first + " for i=1,90 do local ok,y=pcall(function() return " + e + " end) if ok then x=y end end return cjson.encode(x)"
			s, err := Compile(src)
			if err != nil {
				t.Fatal(src, err)
			}
			bomb.Run(t, src, func(ctx context.Context) {
				vm := New(2_000_000, 16<<20)
				vm.Ctx = ctx
				_, _ = vm.Run(s)
			})
		}
	}
}
