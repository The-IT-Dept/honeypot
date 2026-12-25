package php

import (
	"context"
	"maps"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/testkit/bomb"
)

func bombed(ctx context.Context, src string) {
	e, _, _ := world()
	e.Hold = budget.From(ctx)
	Run(ctx, e, src)
}

// The values are made before each program, so that what one does is about the functions.
const prelude = `<?php $s=str_repeat("a",1000000); $q=str_repeat("'",1000000); $m=str_repeat('$0',500000); $f=str_repeat('%s',4000); $w=str_repeat('%99999d',4000);
$n=str_repeat("\n",300000); $l=array_fill(0,1000,$s); $d=array_fill(0,1000,array_fill(0,1000,"ab")); $x=array("a"=>$s,"b"=>$q,"c"=>array("a"=>$s)); $e=[1]; $g=[1]; for($i=0;$i<40;$i++){$e=[$e,$e];$g=[$g,$g];}
$c=function($a=0,$b=0){return $GLOBALS['s'].$GLOBALS['s'];}; `

func TestEveryFunctionIsBounded(t *testing.T) {
	language().Sweep(t, 6)
}

func language() bomb.Lang {
	return bomb.Lang{
		Values: []string{"$s", "$q", "$m", "$f", "$w", "$n", "$l", "$d", "$x", "$e", "$g", "$c", `"a"`, `"/a/"`, `"/(a*)*b/"`, `","`, "1", "0", "-1", "3000", "2147483647", "PHP_INT_MAX", `"%08d"`, `"aes-128-cbc"`, `"/tmp/a"`, "null", "128"},
		Funcs:  slices.Sorted(maps.Keys(functions)),
		Call:   func(f string, a []string) string { return "@" + f + "(" + strings.Join(a, ",") + ")" },
		Whole:  func(e string) string { return prelude + "echo strlen(json_encode(" + e + "));" },
		Run:    bombed,
	}
}

// Every function 1500 times on values of 8 MB, and what it gives is kept.
func TestEveryFunctionKeepsLittle(t *testing.T) {
	whole := func(e string) string {
		return `<?php $s=str_repeat("a",8000000); $m=str_repeat("a,b'",250000); $l=array_fill(0,20000,"abcdefgh"); $d=[1]; for($i=0;$i<90;$i++)$d=[$d]; $f=function($a=0,$b=0){return $a;};
$r=[]; for($i=0;$i<1500;$i++) $r[]=` + e + `; echo count($r);`
	}
	l := language()
	l.Keep(t, whole, []string{"$s"}, []string{"$s", "$s"}, []string{"$s", "1", "7999990"}, []string{"','", "$m"}, []string{"$m", "','"}, []string{"'/a/'", "'bb'", "$m"}, []string{"'a'", "'bb'", "$s"}, []string{"$m", "'a'", "'bb'"},
		[]string{"$l"}, []string{"$l", "$l"}, []string{"$f", "$l"}, []string{"$l", "$f"}, []string{"','", "$l"}, []string{"$d", "true"}, []string{"0", "20000", "$s"}, []string{"'%s%s'", "$s", "$s"}, []string{"'/tmp/a'", "$s"}, []string{"'sha256'", "$s"})
	l.Call = func(f string, _ []string) string { return f }
	l.Funcs = []string{"$s.$s", `"$s$s"`, "$s.$i", "[$s,$s]", "[$l]", "(array)$s", "(object)$l", "clone (object)$l", "$s[$i]", "$l+$l", "[...$l]", "-$i", "$s==$s.'a'", "$s++", "$i.'a'", "[$i=>$i]", "function(){}", "new Exception($s)", "$l[$i]=$s.$i", "$s[$i]='b'", "strlen($s.$s)",
		"eval('return $s.$s;')", "eval('return '.str_repeat('[',60).str_repeat(']',60).';')", "eval('return ['.str_repeat('1,',100000).'];')", "eval(str_repeat('$i;',100000))", "eval('return '.str_repeat('$i+',90000).'1;')", "eval('return \"'.$m.'\";')", "eval(str_repeat('function(){',20000))", "eval(str_repeat('if(1)',90000).';')", "eval(str_repeat('(',500000))", "eval(str_repeat('-',900000).'1;')"}
	l.Keep(t, whole, nil)
}

// What the attackers of the lab sent, and what is like it.
func TestLargeResults(t *testing.T) {
	for name, src := range map[string]string{
		"strtr":     `echo strlen(strtr($s,array("a"=>$s)));`,
		"join":      `$a="$s$s$s$s$s$s$s$s$s$s$s$s$s$s$s";`,
		"implode":   `echo strlen(implode($s,$l));`,
		"replace":   `echo strlen(preg_replace("/a/",$m,$s));`,
		"whole":     `echo strlen(preg_replace("/^.*$/s",$m,$s));`,
		"number":    `echo strlen(number_format(1e300,2,".",$s));`,
		"format":    `echo strlen(vsprintf($f,array_fill(0,4000,$s)));`,
		"widths":    `echo strlen(vsprintf($w,array_fill(0,4000,1)));`,
		"nested":    `echo strlen(json_encode($e)),strlen(serialize($e)),strlen(print_r($e,true)),strlen(var_export($e,true));`,
		"compared":  `echo $e==$g; echo $e<$g; echo $e===$g;`,
		"trimmed":   `echo strlen(trim($s,str_repeat("bcdefghijk",100000)."a")); while(1){trim($s,$q);}`,
		"counting":  `$t=str_repeat("ab",200000); while(1){ substr_count($t,"bb"); substr_count($t,"bb"); }`,
		"searching": `while(1){ strpos($s,"b"); stripos($s,"b"); $s==$q; similar_text($s,$q); }`,
		"built":     `$t=""; while(1){$t.=$s;}`,
		"in array":  `$a=range(1,20000); array_diff($a,array_reverse($a)); array_unique($l);`,
		"sorted":    `sort($l); usort($l,function($a,$b){return strcmp($a,$b);});`,
	} {
		t.Run(name, func(t *testing.T) { bomb.Run(t, name, func(ctx context.Context) { bombed(ctx, prelude+src) }) })
	}
	e, _, _ := world()
	if r := Run(t.Context(), e, prelude+`echo strlen(strtr($s,array("a"=>$s)));`); !strings.HasPrefix(r.Fault, "Allowed memory size") {
		t.Errorf("%q", r.Fault)
	}
	if r := Run(t.Context(), e, `<?php echo strlen(strtr(str_repeat("a",1000),array("a"=>str_repeat("b",1000))));`); r.Out != strconv.Itoa(1_000_000) {
		t.Errorf("%q, %q", r.Out, r.Fault)
	}
}
