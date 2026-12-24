package lua

import (
	"strings"
	"testing"
)

func run(src string) (any, error) {
	s, err := Compile(src)
	if err != nil {
		return nil, err
	}
	return New(200_000, 1<<20).Run(s)
}

// What a script gives is tested against a real server's answers in the redis package. These are the parts that go
// wrong in an interpreter.
func TestRun(t *testing.T) {
	for src, want := range map[string]string{
		"return 2^3^2":                       "512",
		"return -2^2":                        "-4",
		"return not 1 == 2":                  "false",
		"return 'a'..1+2":                    "a3",
		"return 1 .. 2":                      "12",
		"return 0.1":                         "0.1",
		"return 1e15":                        "1e+15",
		"return 1/0":                         "inf",
		"local t={1,2,3} t[2]=nil return #t": "1",
		"local t={} t[3]=1 t[2]=1 t[1]=1 return #t":                                             "3",
		"local function f(...) return select('#',...) end return f(nil,nil)":                    "2",
		"local a={} for w in ('one two'):gmatch('%a+') do a[#a+1]=w end return a[2]":            "two",
		"return (('x=1, y=2'):gsub('(%w+)=(%w+)','%2=%1'))":                                     "1=x, 2=y",
		"return ('  x '):match('^%s*(.-)%s*$')..'|'":                                            "x|",
		"return ('f(a(b)c)d'):match('%b()')":                                                    "(a(b)c)",
		"return ('a.b'):find('.',1,true)":                                                       "2",
		"local n=0 for i=3,1 do n=n+1 end return n":                                             "0",
		"local f={} for i=1,3 do f[i]=function() return i end end return f[1]()..f[3]()":        "13",
		"local ok,e=pcall(error,{code=7}) return e.code":                                        "7",
		"return cjson.decode('{\"a\":[1,{\"b\":\"c\"}]}').a[2].b":                               "c",
		"return cjson.encode({1,'a/b',{x=true}})":                                               `[1,"a\/b",{"x":true}]`,
		"local s='' for i=1,3 do if i==2 then break end s=s..i end return s":                    "1",
		"local t={5,3,9} table.sort(t,function(a,b) return a>b end) return table.concat(t,' ')": "9 5 3",
	} {
		v, err := run(src)
		if err != nil || text(v) != want {
			t.Errorf("%s = %v (%v), not %s", src, v, err, want)
		}
	}
}

func TestBudget(t *testing.T) {
	for _, src := range []string{"while true do end", "local s='x' while true do s=s..s end", "return ('x'):rep(1e9)", "local t={} while true do t[#t+1]=1 end", "local function f() return pcall(f) end while true do f() end",
		"return ('a'):rep(9000):find(('a-'):rep(60)..'b')", "return pcall(function() while true do end end)"} {
		if _, err := run(src); err == nil {
			t.Errorf("%s came to an end", src)
		}
	}
	if _, err := run("local function f() return f() + 1 end return f()"); err == nil || !strings.Contains(err.Error(), "stack overflow") {
		t.Errorf("%v", err)
	}
	if _, err := run(strings.Repeat("(", 1000)); err == nil {
		t.Error("nested without end")
	}
}

func FuzzRun(f *testing.F) {
	for _, s := range []string{"local t={a=1,[2]=3,'x'} for k,v in pairs(t) do t[k]=nil end return #t", "return string.format('%5.2f %q %x',1,'a\\n',3)", "local a,b='x','y' if a<b then return a else return {b,a} end", "return ('abc'):gsub('%w','%0%0')",
		"repeat local x=1 until x==1 return 1", "function redis.x() end", "return cjson.encode(cjson.decode('[1,2]'))", "return table.remove({1,2,3},1)", "--[==[ x ]==] return [[y]]", "t={print} t[print]=1 return next({},print)", "return tonumber('z',36)"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, src string) {
		s, err := Compile(src)
		if err == nil {
			_, _ = New(20_000, 1<<18).Run(s)
		}
	})
}
