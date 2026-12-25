package lua

import (
	"context"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/testkit/bomb"
)

const prelude = `local s=('a'):rep(3000000) local q=("%0"):rep(100000) local n=('\0'):rep(1000000) local l={} for i=1,3000 do l[i]=s:sub(1,1000) end l[1]=s l[2]=s
local d={} for i=1,90 do d={d,d} end local o={} for i=1,60 do o[i]=o end local big={} big[s]=1 local f=function(...) return s,... end `

func TestEveryFunctionIsBounded(t *testing.T) {
	names := strings.Fields("tostring tonumber type error assert pcall next unpack select rawget rawset rawequal loadstring pairs ipairs table.concat table.insert table.remove table.sort cjson.encode cjson.decode bit.tohex math.max f")
	for _, n := range strings.Fields("len upper lower reverse sub rep byte char format find match gmatch gsub") {
		names = append(names, "string."+n)
	}
	l := bomb.Lang{
		Values: []string{"s", "s", "q", "n", "l", "d", "o", "big", "f", "''", "'%%1'", "'%99s'", "'(.-)b'", "('a*'):rep(20)..'b'", "'%q%q%q%q'", "1", "0", "-1", "1e9", "nil", "true", "string.rep", "unpack(l)", "function() return s end", "s==s:upper()", "s..n"},
		Funcs:  names,
		Call:   func(f string, a []string) string { return f + "(" + strings.Join(a, ",") + ")" },
		Whole: func(e string) string {
			return prelude + "for i=1,1e9 do local ok,x=pcall(function() return " + e + " end) end"
		},
		Run: func(ctx context.Context, src string) {
			if s, err := Compile(src); err == nil {
				vm := New(2_000_000, 16<<20)
				vm.Ctx = ctx
				_, _ = vm.Run(s)
			}
		},
	}
	l.Sweep(t, 3)
	whole := func(e string) string {
		return "local s=('a'):rep(8000000) local q=('\"'):rep(100000) local l={} for i=1,20000 do l[i]='abcdefgh' end local d={} for i=1,90 do d={d} end local f=function(...) return s,... end local r={} for i=1,1500 do local ok,x=pcall(function() return " + e + " end) r[i]=x end return #r"
	}
	l.Keep(t, whole, []string{"s"}, []string{"s", "s"}, []string{"s", "1", "7999990"}, []string{"s", "'a'", "'%0%0'"}, []string{"q", "'\"'", "'%0%0'"}, []string{"s", "'.*'", "'%0%0'"}, []string{"l"}, []string{"l", "','"}, []string{"l", "s"}, []string{"l", "f"}, []string{"d"}, []string{"'%s%s'", "s", "s"}, []string{"'%q'", "q"}, []string{"s", "2"}, []string{"f", "s"}, []string{"i", "i"})
	l.Call = func(f string, _ []string) string { return f }
	l.Funcs = []string{"s..s", "s..i", "{s,s}", "{unpack(l,1,7000)}", "{f(s)}", "function() return s end", "s..s==s", "{[s]=1}", "{[i]=i}", "-i", "tostring(i)", "loadstring(('('):rep(3000000))", "loadstring('return '..('{'):rep(1000000))", "loadstring('return '..('-'):rep(3000000)..'1')", "loadstring('return '..('a..'):rep(1000000)..'1')", "loadstring(('do '):rep(1000000))", "loadstring('return '..('function() return '):rep(200000))", "loadstring('return {'..('1,'):rep(2000000)..'}')", "loadstring('return \"'..s..'\"')"}
	l.Keep(t, whole, nil)
}

func TestLongWork(t *testing.T) {
	for _, body := range []string{"if s==s2 then x=1 end", "if s<s2 then x=1 end", "big[s]=1", "x=big[s2]", "x=s:find('b',1,true)", "x=s:upper()", "x=s+1", "f(unpack(l))", "x=#{unpack(l)}", "x=s:match('%b()')", "x=s:byte(1,7000)", "x=tonumber(s)", "x=rawget(big,s)", "x=rawequal(s,s2)", "x=s:gsub('b','')"} {
		src := "local x local s=('a'):rep(3000000) local s2=('a'):rep(3000000) local big={} local l={} for i=1,6999 do l[i]=i end local f=function(...) return ... end while true do " + strings.Repeat(body+" ", 1000) + " end"
		s, err := Compile(src)
		if err != nil {
			t.Fatal(err)
		}
		bomb.Run(t, body, func(ctx context.Context) {
			vm := New(1<<50, 1<<50) // only the end of its visitor ends it
			vm.Ctx = ctx
			_, _ = vm.Run(s)
		})
	}
	bomb.Run(t, "a long script", func(context.Context) { _, _ = Compile("return {" + strings.Repeat("1,", 8<<20) + "1}") })
	bomb.Run(t, "a long expression", func(context.Context) { _, _ = Compile("return " + strings.Repeat("a.b+", 4<<20) + "1") })
	one, err := Compile("return #(('a'):rep(1000000):gsub('.*',('%0'):rep(20000)))")
	if err != nil {
		t.Fatal(err)
	}
	bomb.Run(t, "one match many times", func(ctx context.Context) {
		vm := New(2_000_000, 16<<20)
		vm.Ctx = ctx
		_, _ = vm.Run(one)
	})
}
