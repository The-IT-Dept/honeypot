package js

import (
	"context"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/testkit/bomb"
)

func bombed(ctx context.Context, src string) (string, *Thrown, string) {
	var ran []string
	return Run(ctx, env(&ran), src)
}

const prelude = `var s='a'.repeat(1000000), q="'".repeat(1000000), w=s.slice(0,10000).split(''), l=[];
w.forEach(x=>l.push(w)); var e=[s,s,s,s], g=[l,l,l,l], o={message:l}, d=[1]; [1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30].map(x=>{return x});
o.o=o; var f=x=>s+s; `

func TestEveryFunctionIsBounded(t *testing.T) {
	names := []string{"String", "Number", "Error", "atob", "btoa", "encodeURIComponent", "decodeURIComponent", "parseInt", "eval", "Object.assign", "Object.keys", "JSON.stringify", "Buffer.from", "Promise.resolve", "String.fromCharCode",
		"require('child_process').execSync", "require('child_process').spawnSync", "require('fs').readFileSync", "require('fs').writeFileSync", "require", "f", "f.apply", "f.bind",
		"Array.from", "Object.entries", "Object.fromEntries", "Buffer.concat", "Buffer.alloc", "JSON.parse", "new Set", "new Map", "RegExp", "Function", "Promise.all", "require('zlib').deflateSync", "require('zlib').inflateSync", "require('path').join", "require('os').cpus", "require('util').inspect", "fetch", "require('http').get"}
	for _, on := range []string{"s", "q", "l", "e", "g", "w"} {
		for _, n := range strings.Fields("join reverse map filter forEach concat push toString slice substring split replace replaceAll includes indexOf charCodeAt repeat padStart padEnd match matchAll search splice unshift sort flat flatMap reduce some entries fill trim toLowerCase toUpperCase") {
			names = append(names, on+"."+n)
		}
	}
	l := bomb.Lang{
		Values: []string{"s", "q", "l", "e", "g", "w", "o", "f", "'a'", "''", "','", "1", "0", "-1", "1e9", "1e300", "'base64'", "'hex'", "x=>g", "x=>s", "null"},
		Funcs:  names,
		Call:   func(f string, a []string) string { return f + "(" + strings.Join(a, ",") + ")" },
		Whole:  func(e string) string { return prelude + "var z=String(" + e + "); throw {digest:'len'+z.length}" },
		Run:    func(ctx context.Context, src string) { bombed(ctx, src) },
	}
	l.Sweep(t, 6)
	l.Keep(t, func(e string) string {
		return prelude + "var r=[]; w.slice(0,1500).forEach(i=>r.push(" + e + ")); return r.length"
	},
		[]string{"s"}, []string{"s", "s"}, []string{"'a'", "s"}, []string{"/a/g", "'$&$&'"}, []string{"l"}, []string{"x=>s"}, []string{"x=>w"}, []string{"0", "999999"}, []string{"o", "o"}, []string{"'a'", "w"})
	l.Call = func(f string, _ []string) string { return f }
	l.Funcs = []string{"s+s", "`${s}${s}`", "[s,s]", "{a:s}", "[...w]", "{...o}", "s+i", "i+'a'", "x=>x", "s==s+i", "-s", "s[i]", "new Error(s)", "eval('['.repeat(50)+']'.repeat(50))", "eval('('.repeat(300000))", "eval('-'.repeat(90000)+'1')", "eval('x=>'.repeat(90000)+'1')", "eval('1+'.repeat(90000)+'1')", "eval('`'+'${'.repeat(300000)+'`')"}
	l.Keep(t, func(e string) string {
		return prelude + "var r=[]; w.slice(0,1500).forEach(i=>r.push(" + e + ")); return r.length"
	}, nil)
}

func TestLargeResults(t *testing.T) {
	many := strings.Repeat(",'a'", 999)
	thrice := "var a=['a'" + many + "];var b=[a" + strings.Repeat(",a", 999) + "];var c=[b" + strings.Repeat(",b", 999) + "];"
	for name, src := range map[string]string{
		"nested":  thrice + "var z=String(c); throw Object.assign(new Error('x'),{digest:'len'+z.length})",
		"whole":   "throw {digest:'a'.repeat(1e6).replace(/^.*$/,'$&'.repeat(20000))}",
		"thrown":  thrice + "throw {digest:c}",
		"message": thrice + "throw {message:c}",
		"result":  thrice + "return c",
		"number":  thrice + "+c",
		"compare": thrice + "c==c",
		"key":     thrice + "({[c]:1})",
		"json":    thrice + "JSON.stringify(c)",
		"concat":  "var a=[1];" + strings.Repeat("a=a.concat(a);", 60),
		"words":   thrice + "require('child_process').spawnSync('a',b)",
		"skipped": "var f=x=>{if(0){" + strings.Repeat("a;", 40_000) + "}};" + thrice + "b.map(x=>a.map(f))",
		"rest":    "var w='a'.repeat(9000).split(''),r=[],f=(...x)=>x;for(;;)r.push(f.apply(null,w))",
		"parts":   "var w='a'.repeat(9000).split(''),r=[];for(;;)r.push((()=>{var [...x]=w;return x})())",
		"array":   "var w='a'.repeat(9000).split(''),r=[];for(;;)r.push(Array.apply(null,w),Array.of.apply(null,w))",
		"set":     "var s=new Set('a'.repeat(9000).split('').map((x,i)=>i)),r=[];for(;;)r.push(s.keys(),s.entries())",
		"evals":   "var s='" + strings.Repeat("a ", 400_000) + "';" + thrice + "a.map(x=>{try{eval(s)}catch(e){}})",
	} {
		t.Run(name, func(t *testing.T) { bomb.Run(t, name, func(ctx context.Context) { bombed(ctx, src) }) })
	}
	_, th, why := bombed(t.Context(), thrice+"var z='';try{z=String(c)}catch(e){z=e.message} throw {digest:z}")
	if th == nil || th.Digest != "Invalid string length" {
		t.Errorf("%+v, %s", th, why)
	}
	if _, th, _ := bombed(t.Context(), "var a=[[1,[2,3]],null,4];throw {digest:a+''}"); th == nil || th.Digest != "1,2,3,,4" {
		t.Errorf("%+v", th)
	}
}
