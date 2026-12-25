package core_test

import (
	"bytes"
	"context"
	"io"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/testkit/bomb"
)

// keep is sweep for what a program holds on to.
func keep(t *testing.T, l bomb.Lang, command func(src string) string, whole func(expr string) string, args ...[]string) {
	t.Helper()
	d, _, stop := testkit.Deps()
	defer stop()
	l.Run = func(ctx context.Context, src string) {
		s := svc.NewSession(d.Bus, "ssh", netip.MustParseAddrPort("198.51.100.7:4000"), 22)
		shell.New(shell.Options{Deps: d, Sess: s, User: "root", Stdin: strings.NewReader(""), Stdout: io.Discard, Stderr: io.Discard}).Run(ctx, command(src))
	}
	l.Keep(t, whole, args...)
}

func TestPerlKeepsLittle(t *testing.T) {
	binary := map[string]bool{}
	for _, o := range strings.Fields(". x + - * / % ** & | ^ << >> eq cmp < <=> && || //") {
		binary[o] = true
	}
	forms := map[string]string{
		"interpolated": `"$s$s"`, "list_in_text": `"@l"`, "subst": `do{my $t=$s; $t=~s/a/bb/; $t}`, "subst_g": `do{my $t=$s; $t=~s/b/cc/g; $t}`, "subst_r": `($s=~s/a/b/r)`, "tr": `do{my $t=$s; $t=~tr/a-c/d-f/; $t}`, "tr_r": `($s=~tr/a-c/d-f/r)`,
		"match_list": `[$s=~/(.*)(.*)/]`, "match_all": `[substr($s,0,60000)=~/((((a))))/g]`, "captures": `do{$s=~/(.)(.*)/; "$2"}`, "slice": `[@l[0..99999]]`, "hslice": `[@h{@l}]`, "anon": `[@l]`, "anon_hash": `{map{($_,1)}1..20000}`, "hash_copy": `{%h}`, "copy": `do{my @x=@l; \@x}`,
		"hash_assign": `do{my %x=%h; \%x}`, "map_": `[map{$_+1}@l]`, "map_twice": `[map{($_,$_)}@l]`, "grep_": `[grep{1}@l]`, "sort_": `[sort{$b<=>$a}@l[0..9999]]`, "range": `[1..100000]`, "range_text": `["aaaa".."azzz"]`, "times_list": `[(1)x1000000]`, "keys_": `[keys %h]`, "values_": `[values %h]`,
		"reverse_list": `[reverse @l]`, "splice_": `[splice(@{[@l]},0,99999)]`, "push_": `do{my @x; push @x,@l; \@x}`, "unshift_": `do{my @x; unshift @x,@l; \@x}`, "split_": `[split(/,/,$c)]`, "split_groups": `[split(/((((,))))/,$c)]`, "split_none": `[split(//,substr($s,0,100000))]`, "unpack_c": `[unpack("C*",$s)]`,
		"unpack_a": `[unpack("a1000000"x7,$s)]`, "unpack_h": `[unpack("H*",$s)]`, "unpack_b": `[unpack("B*",$s)]`, "pack_a": `pack("a7000000",$s)`, "pack_h": `pack("H*",$s)`, "pack_x": `pack("x1000000")`, "pack_n": `pack("N*",@l)`, "pack_w": `pack("U*",@l)`, "join_": `join(",",@l)`, "join_long": `join($s,1,2)`,
		"substr_4": `do{my $t=$s; substr($t,1,1,"b"); $t}`, "substr_l": `do{my $t=$s; substr($t,1,1)="b"; $t}`, "substr_": `substr($s,1)`, "chop_": `do{my $t=$s; chop $t; $t}`, "chomp_all": `do{my @x=($s,$s); chomp @x; \@x}`, "dumper": `Dumper([$s])`, "dumper_deep": `Dumper(\@l)`, "local_": `do{local $_=$s; uc}`, "eval_text": `eval("'a'x1000")`,
		"closure": `sub{$s}`, "each_": `do{my($k,$v)=each %h; "$k$v"}`, "inc_text": `do{my $t=substr($s,0,7000000); $t++; $t}`, "ref_": `\"$s"`, "neg_text": `-("b".$s)`, "sprintf_s": `sprintf("%s",$s)`, "sprintf_w": `sprintf("%7000000d",1)`, "sprintf_many": `sprintf("%s"x1000,@l)`, "sprintf_b": `sprintf("%07000000b",1)`, "hash_key": `do{my %x; $x{$s.$i}=1; \%x}`,
		"heredoc": "<<E\n$s\nE\n", "qr": `qr/$i$c/`, "caps_dup": `do{$s=~/((((((((((.*))))))))))/; [$1,$2,$3,$4]}`, "method": `do{my $o=bless{a=>$s}; {%$o}}`, "gmtime_": `[gmtime($i)]`, "glob_": `[glob("/usr/bin/*")]`, "wide": `do{my @x; $x[1000000]=1; \@x}`, "last_index": `do{my @x; $#x=1000000; \@x}`, "backtick": "`echo $i`",
	}
	names := strings.Fields("uc lc fc ucfirst lcfirst reverse quotemeta sprintf length ord chr hex oct int abs index rindex join split pack unpack ref scalar defined encode_base64 decode_base64 md5_hex sha1_hex sha256_hex sum max min uniq basename dirname Dumper floor inet_aton crypt")
	for o := range binary {
		names = append(names, o)
	}
	call := func(f string, a []string) string {
		if forms[f] != "" {
			return forms[f]
		}
		if binary[f] {
			return "(" + a[0] + " " + f + " " + a[len(a)-1] + ")"
		}
		return calls(f, a)
	}
	command := quoted("perl -MList::Util=sum,max,min,uniq -MMIME::Base64 -MDigest::MD5=md5_hex -MDigest::SHA=sha1_hex,sha256_hex -MData::Dumper -MPOSIX -MFile::Basename -MSocket -e")
	large := func(e string) string {
		return `$s="a" x 4000000; $u=".b" x 1000000; $c="a," x 50000; @l=(1..50000); %h=map{($_,$_)}1..10000; for $i (1..1500) { push @a, scalar(` + e + `) } print 1`
	}
	keep(t, bomb.Lang{Funcs: names, Call: call}, command, large, []string{"$s"}, []string{"$s", "$s"}, []string{"$s", "1"}, []string{"'%s'", "$s"}, []string{"','", "@l"}, []string{"@l"}, []string{"$u"})
	keep(t, bomb.Lang{Funcs: slices.Sorted(maps.Keys(forms)), Call: call}, command, large, nil)
	keep(t, bomb.Lang{Funcs: []string{`"$i"`, `[$i]`, `[$i,$i,$i,$i]`, `{a=>$i}`, `{$i=>1,"b$i"=>2}`, `\$i`, `\"x$i"`, `sub{$i}`, `do{my $x=$i; sub{$x}}`, `qr/$i/`, `$i+0.5`, `$a[-1]`, `[$a[-1]]`, `bless({},"A")`, `do{$h2{$i}=1}`, `do{$h2{"key $i"}=[$i]}`, `do{$h2[$i%9]{$i}=1}`, `do{$i=~/(.)/; $1}`, `do{$x=$i; $x=~/./g; \$x}`,
		`eval("$i")`, `eval("sub f$i { $i }")`, `do{open($f,"<","/etc/passwd"); $f}`, `do{local $_=$i; $_}`, `[split(//,$i)]`, `do{push @{$b[$i%7]},$i}`, `do{$c="$c$i"; substr($c,-100)}`, `do{$ENV{"v$i"}=$i}`, `do{print STDOUT $i}`, `do{open(G,">>/tmp/g$i"); print G $i}`},
		Call: func(f string, _ []string) string { return f }}, command, func(e string) string { return `for ($i=0;$i<1e8;$i++) { push @a, ` + e + ` }` }, nil)
	// a pattern takes sixty times what its text does, and there are those that a program keeps and those that perl does
	keep(t, bomb.Lang{Stays: true, Funcs: []string{`qr/$i$r/`, `"a"=~/$i$r/`, `eval("/$i$r/")`, `eval("sub f$i { /$i$r/ }")`},
		Call: func(f string, _ []string) string { return f }}, command, func(e string) string { return `$r="[ab]"x6000; for ($i=0;$i<1e8;$i++) { push @a, ` + e + ` }` }, nil)
}

func TestAwkKeepsLittle(t *testing.T) {
	forms := map[string]string{
		"cat": `s s2`, "cat_num": `s i`, "part": `substr(b(),1,1)`, "part_of_split": `part()`, "field_part": `fpart()`, "deep": `deep(900)`, "deep_ret": `deepret(900)`, "deep_arg": `deeparg(900,s)`, "deep_field": `deepfield(900)`, "fields": `allfields()`, "ofs": `ofs()`, "subsep": `sep()`, "sub_": `(sub(/a/,"b" i,s) s)`,
		"gsub_": `dogsub()`, "upper_": `toupper(s)`, "lower_": `tolower(toupper(s))`, "sprintf_": `sprintf("%s%s",s,i)`, "sprintf_w": `sprintf("%65000d%65000d%65000d%65000d",1,1,1,1)`, "getline_": `gl()`, "print_file": `pf()`, "print_many": `pm()`, "text_num": `(d+i)`, "field_num": `($0=d)`, "compare": `(s==s2)`, "nf": `nf()`,
		"key": `key()`, "multi": `(q[s,i]=1)`, "arrays": `arrs()`, "drop": `dropped()`, "uninit": `(u[i])`, "strftime_": `strftime(s)`, "split_all": `split(c,z,",")`, "split_chars": `split(c,z,"")`, "split_re": `split(c,z,/(((,))))/)`, "match_": `match(s,/b/)`, "index_": `index(s,"b")`, "vars": `(ORS=s i) (OFS=s i) (FS=s i)`,
	}
	const funcs = `function b(){return s i} function part(){split(s i ",b",z,","); return z[2]} function fpart(){$0=s i " b"; return $2} function deep(n){ if(n) return (s n) deep(n-1); return ""} function deepret(n){ if(n) return b() deepret(n-1); return ""} function deeparg(n,x){ if(n) return deeparg(n-1,x n); return ""}
function deepfield(n){ if(n) return (($0=s n) "") deepfield(n-1); return ""} function allfields(  k){ for(k=1;k<32000;k++) $k=s k; return 1} function ofs(){$0="a a a a a a a a"; $1="b"; OFS=s; return length($0)} function sep(){SUBSEP=s; q[1,1,1]=1; return 1} function dogsub(t){t=s; gsub(/a/,"b",t); return t}
function gl(  l){ ("cat /tmp/w; :" i) | getline l; return l } function pf(){print s > ("/tmp/o" i); return 1} function pm(){print s,s,s,s,s,s,s,s,s,s,s,s,s,s,s,s > "/dev/null"; return 1} function nf(){$0=c; NF=32000; $5="x"; return $0} function key(){q[s i]=1; return s i} function arrs(l){l[1]=s i; return l[1]} function dropped(l){l[1]=s i; delete l[1]; return 1} `
	keep(t, bomb.Lang{Funcs: slices.Sorted(maps.Keys(forms)), Call: func(f string, _ []string) string { return forms[f] }}, func(src string) string { return "yes a | tr -d '\n' | head -c 1000000 >/tmp/w; " + quoted("awk")(src) }, func(e string) string {
		return funcs + `BEGIN{s="a"; for(j=0;j<19;j++) s=s s; s=substr(s s,1,1000000); s2=s; d=s; gsub(/a/,"1",d); for(j=0;j<15000;j++) c=c "a,"; for(i=1;i<=1500;i++) keep[i]=` + e + `; print 1}`
	}, nil)
	keep(t, bomb.Lang{Funcs: []string{"i", `i "x"`, `(a[i,i]=i)`, `(a["k" i]="v")`, `(b=b "x")`, `f(i)`, `split(i,c,"")`, `($i=1)`, `(i ~ i)`, `("echo " i | getline x)`, `(getline x < ("/etc/passwd" substr("                    ",1,i%20)))`},
		Call: func(f string, _ []string) string { return f }}, quoted("awk"), func(e string) string {
		return `function f(n,  l){l[n]=n; return n} BEGIN{for(i=0;i<1e8;i++) keep[i]=` + e + `}`
	}, nil)
}

func TestJqKeepsLittle(t *testing.T) {
	const defs = `def b: ("a"*8000000)+tostring; def deep(f): if .>300 then "" else (.+1|deep(f)) as $r | (b)+"" | .[0:0]+$r end; def nest: if .<=0 then "x" else . as $n | f1((.-1|nest); $n|b) end; def f1($x; $y): $x+$y[0:1]; def args: if .<=0 then "x" else . as $n | [(.-1|args), ($n|b)][0] end;
def acc($s): if .<=0 then "" else .-1|acc($s+"a") end; def lit: if .<=0 then "" else "\(.-1|lit)\(.|b)"[0:9] end; `
	forms := []string{`$i|b`, `$i|b|.[0:1]`, `$i|b|.[7999990:]`, `$i|b|ltrimstr("a"*7999999)`, `$i|b|rtrimstr($i|tostring)`, `$i|b|split("0")`, `$i|b|split("0";null)|.[-1]`, `$i|b|[match("[1-9]";"g").string]`, `$i|b|capture("(?<x>[1-9])")`, `$i|b|sub("a";"b")`, `$i|b|explode[0:1]`, `$i|b|tojson`, `$i|b|@html`, `"<"*4000000|@html`, `"\u0001"*2000000|tojson`, `"\u0001"*2000000|@uri`,
		`$i|b|@base64`, `$i|b|@base64|@base64d`, `[$i|b]|@csv`, `[$i|b]|@tsv`, `[$i|b]|@sh`, `$i|b|ascii_upcase`, `$i|b|ascii_downcase`, `$i|b|test("b")`, `$i|b|gsub("a";"bb")`, `[range(100000)]`, `[range(100000)]|.[0:1]`, `[range(100000)]|.[50000:]`, `[range(100000)]|map(.+1)`, `[range(100000)]|add`, `[range(100000)]|tojson`, `[range(20000)]|sort_by(-.)`, `[range(20000)]|group_by(.%7)`, `[range(50000)|tostring]|join(",")`,
		`[range(3000)]|map({key:tostring,value:.})|from_entries`, `{a:($i|b)}`, `{a:($i|b)}|.a`, `{a:($i|b)}|del(.a)`, `[$i|b]|.[0]|="x"`, `$i|try error(b) catch .`, `$i|try (1|.[$i|b]) catch .`, `$i|try (b|tonumber) catch .`, `$i|try (b|fromjson) catch .`, `"[" + ("1,"*2000000) + "1]"|fromjson`, `"[" + ("[],"*2000000) + "1]"|fromjson`, `"[" + ("{\"a\":1},"*500000) + "1]"|fromjson`, `"\"" + ("a"*8000000) + "\""|fromjson`,
		`"1"*8000000|tonumber`, `[limit(3;repeat($i|b))]|length`, `$ENV`, `env|length`, `300|nest`, `300|args`, `0|deep(.)`, `300|acc("a"*8000000)|length`, `100|lit`, `[splits("a";"b")]?`, `$i|b|indices("a")|length`, `$i|b|index("b")`, `[range(20000)]|indices([1])`, `[range(20000)|0]|indices([range(9000)|0])`, `$i|b|ascii`, `$i|b|length`, `$i|b|utf8bytelength`, `$i|b|inside($i|b)`, `[$i|b]|contains([$i|b])`, `$i|b|startswith("b")`,
		`[paths]`, `{a:[range(5000)]}|[paths]`, `{a:[range(5000)]}|[tostream]`, `{a:[range(5000)]}|to_entries`, `[range(300)|[range(300)]]|transpose`, `[range(300)|[range(300)]]|flatten`, `reduce range(20000) as $x ({}; .["k\($x)"]=$x)|length`, `reduce range(20000) as $x ([]; .+[$x])|length`, `reduce range(20000) as $x (0; [.])|[recurse(.[])]|length`, `[limit(20000; repeat(1))]|unique`, `[range(20000)]|min_by(-.)`, `(now|strftime("%c"*2000))`, `[range(20000)]|walk(.)|length`, `($i|b) as $x|[$x,$x]|unique`, `($i|b)==($i|b)`, `($i|b)<($i|b)`, `[$i|b]-[$i|b]`, `($i|b)/"a"|length`, `{} * {a:($i|b)}`, `[$i|b,$i|b]|sort`, `[$i|b]|join("a")`, `getpath(["a"])?`, `[]|setpath([$i];"a")`, `null|.[1000000]=1`, `$i|b|@json`, `$i|b|@text`, `input_filename`, `$__loc__`, `[$i|b]|tostream`, `$i|b|ltrimstr("a")`, `$i|b|trim?`, `[$i|b]|implode?`, `[range(65,90)]|implode`, `limit(1;$i|b)`, `first($i|b)`, `[.[]?]`, `$i|b|test("(a|b)*a{900}")`}
	command := quoted("jq -n")
	call := func(f string, _ []string) string { return f }
	keep(t, bomb.Lang{Funcs: forms, Call: call}, command, func(e string) string {
		return defs + `reduce range(1500) as $i ([]; . + [first(` + e + `)])|length`
	}, nil)
	keep(t, bomb.Lang{Funcs: []string{`$i`, `[$i]`, `{a:$i}`, `"\($i)"`, `[[$i]]`, `{"k\($i)":[$i]}`, `$i|tostring`, `[$i,$i,$i,$i]`, `$i|[.]|first`}, Call: call}, command, func(e string) string { return defs + `[range(1e9) as $i|` + e + `]|length` }, nil)
	keep(t, bomb.Lang{Funcs: []string{`yes 1 | head -c 8000000 > /tmp/f; for i in $(seq 300); do jq -s length /tmp/f & done; wait`, `yes 1 | head -c 20000000 | jq -s length`, `yes "[]" | jq -s length`, `yes "[]" | tr '\n' , | (echo [; cat) | jq length`, `yes '{"a":1}' | jq -c . >/dev/null`, `yes a | tr -d '\n' | jq -R length`, `yes a | jq -Rs length`, `yes a | jq -R . >/dev/null`, `yes "[[1,2],[3]]" | tr '\n' , | (echo [; cat) | jq --stream -c . >/dev/null`, `(echo '['; yes '[1,2,3],' | head -c 3000000; echo 1]) | jq --stream -c . >/dev/null`, `(printf '"'; yes aa | tr -d '\n') | jq .`, `yes '"a"' | tr '\n' ' ' | jq -c . >/dev/null`},
		Call: call}, func(s string) string { return s }, func(e string) string { return e }, nil)
}

// A jq that may not read on has not come to the end of its input.
func TestJqDoesNotCountHalf(t *testing.T) {
	d, _, stop := testkit.Deps()
	defer stop()
	_, other := d.Budget.Open(t.Context(), netip.MustParseAddr("198.51.100.7"))
	defer other.Close()
	for other.Charge(16<<10) == nil { // all that the address may have
	}
	other.Release(21 << 20) // a shell starts nothing with less
	for range 60 {
		other.Release(60 << 10)
		for _, flags := range []string{"-s", "-Rs", "-n", "-Rn"} {
			filter := map[bool]string{true: "[inputs]|length", false: "length"}[strings.HasSuffix(flags, "n")]
			s := svc.NewSession(d.Bus, "ssh", netip.MustParseAddrPort("198.51.100.7:4000"), 22)
			var out bytes.Buffer
			shell.New(shell.Options{Deps: d, Sess: s, User: "root", Stdin: strings.NewReader(""), Stdout: &out, Stderr: io.Discard}).Run(t.Context(), "yes 1 | head -c 1000000 | jq "+flags+" '"+filter+"'")
			if strings.TrimSpace(out.String()) != "" {
				t.Fatalf("jq %s: %q", flags, out.String())
			}
		}
	}
}

// The shell's own expansions, on the longest values there may be: a and b are 1 MB each, l has as many words as fit.
func TestShellKeepsLittle(t *testing.T) {
	l := bomb.Lang{Call: func(f string, _ []string) string { return f }, Funcs: []string{
		`: "$a$a$a$a"`, `: "$a$a$a$a"{1..1000}`, `: $a$a$a{1..1000}`, `: "$a$a$a"{1..1000}`, `eval ": $a{1..1000}"`, `eval ": {1..100000}${a:0:400000}"`, `eval ": $(printf '/*/..%.0s' {1..20000})"`, `set -- "$a$a$a"{1..1000}`, `set -- "$@" "$a"`, `set -x; : "$a$a$a"{1..5}`, `x=("$a$a$a"{1..1000})`, `for x in "$a$a$a"{1..1000}; do :; done`, `set -- "$a$a$a$a"{1..1000}`, `eval set -- $(printf '"$a" %.0s' {1..5000}); x="$*"`, `eval set -- $(printf '"$a" %.0s' {1..5000}); : "$@$@$@"`, `eval set -- $(printf '"$a" %.0s' {1..5000}); : "${*/a/b}"`,
		`eval set -- $(printf '"$a" %.0s' {1..5000}); : "${@@Q}"`, `eval set -- $(printf '"$a" %.0s' {1..5000}); : "${@^^}"`, `eval set -- $(printf '"$a" %.0s' {1..5000}); : ${*%a}`, `eval set -- $(printf '"$a" %.0s' {1..5000}); : "${*:1:4000}"`, `eval set -- $(printf '"$a" %.0s' {1..5000}); echo "$@" >/dev/null`,
		`eval set -- $(printf '"$a" %.0s' {1..5000}); f() { shift; "$FUNCNAME" "$@" "$@"; }; f "$@"`, `eval set -- $(printf '"$a" %.0s' {1..5000}); x=("$@")`, `eval set -- $(printf '"$a" %.0s' {1..5000}); printf %s "$@" | wc -c`, `eval set -- $(printf '"$a" %.0s' {1..5000}); case "$*" in x) ;; esac`,
		`eval set -- $(printf '"$a" %.0s' {1..5000}); [[ "$*" == x ]]`, `eval set -- $(printf '"$a" %.0s' {1..5000}); cat <<<"$*" >/dev/null`, `eval set -- $(printf '"$a" %.0s' {1..5000}); ls "$@"`, `eval set -- $(printf '"$a" %.0s' {1..5000}); eval "$@"`, `eval set -- $(printf '"$a" %.0s' {1..5000}); test "$@"`, `eval set -- $(printf '"$a" %.0s' {1..5000}); x=$(echo "$@")`,
		`for i in "$a$a$a$a"{1..1000}; do :; done`, `for i in {1..100000}; do :; done`, `x=("$a"{1..100})`, `x=$a$a$a`, `x+=$a`, `x="${a//a/bb}"`, `x="${a//?/&&&&}"`, `x="${a/*/&&&&&&&&}"`, `x="${a//a/$a}"`, `x="${a^^}${a,,}${a~~}"`, `x="${a@Q}"`, `x="${b@Q}"`, `x="${b@E}"`, `x="${b@P}"`,
		`w=$(printf '\\w%.0s' {1..100000}); d=$(printf 'd%.0s' {1..250}); mkdir -p /tmp/$d/$d/$d/$d/$d/$d/$d; cd /tmp/$d/$d/$d/$d/$d/$d/$d; : "${w@P}"; : "${w@P}"`, `w=$(printf '\\w%.0s' {1..100000}); d=$(printf 'd%.0s' {1..250}); mkdir -p /tmp/$d/$d/$d/$d/$d/$d/$d; cd /tmp/$d/$d/$d/$d/$d/$d/$d; PS4=$w; set -x; :`,
		`x="${a#*a}"`, `x="${a##*b}"`, `x="${a%%b*}"`, `x="${a:1:999990}"`, `x="${a:0:1}"`, `x=(${l[@]})`, `x=("${l[@]}")`, `x=("${l[@]/a/$l}")`, `x=("${l[@]:5}")`, `x="${l[*]}"`, `x=("${!l[@]}")`, `x="${l[@]@A}"`, `x="${l[@]@K}"`, `x="${l[@]@Q}"`, `declare -p l >/dev/null`, `set >/dev/null`, `export -p >/dev/null`, `declare -A m; m[$a]=1`, `declare -A m; m[$i]=$i`,
		`mapfile x < <(yes)`, `mapfile -t x <<<"$b"`, `read x < <(yes | tr -d '\n')`, `read -a x < <(yes | tr '\n' ' ')`, `read -N 90000000 x < <(yes)`, `read -r x y z <<<"$a $b"`, `printf -v x '%s%s' "$a" "$a"`, `printf '%s' "$a$a$a" >/dev/null`, `printf '%900000000d' 1 >/dev/null`, `printf -v x '%900000000s' 1`, `printf -v x '%.900000000d' 1`, `printf -v x '%q' "$b"`, `printf -v x '%b' "$b"`, `printf "$b" "${l[@]}" >/dev/null`, `printf '%s\n' {1..100000} >/dev/null`,
		`: {1..99999999}`, `: {1..100000}{1..100000}`, `: {a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}`, `eval ": $(printf '{a,%.0s' {1..5000})"`, `eval ": $(printf '{a,%.0s' {1..5000})$(printf '}%.0s' {1..5000})"`, `eval ": \"$a$a$a$a\"{1..1000}"`,
		`((x=$(printf '(%.0s' {1..200000})1))`, `((x=$(printf -- '-%.0s' {1..200000})1))`, `((x=$(printf '1+%.0s' {1..200000})1))`, `x=x; ((x))`, `x=y+y y=z+z z=w+w w=v+v v=u+u u=1; ((x))`, `x='x+x'; ((x))`, `((x[$i]=1))`, `x[99999999999]=1`, `x[$i]=$a`, `let "$a"`, `let "$(printf '1,%.0s' {1..300000})1"`, `echo $((2**i))`,
		`: /usr/*/*/*/*`, `: /**/**/**/*`, `shopt -s globstar; : /**/**`, `: /*/../*/../*/../*/../*/../*/../*`, `[[ $a == *a*a*a*a*a*b ]]`, `[[ $a =~ (a*)*b ]]`, `[[ $a =~ ((((((.*)))))) ]]`, `[[ $a =~ $a ]]`, `shopt -s extglob; [[ $a == +(a|aa|aaa)b ]]`, `case $a in *a*a*a*b) ;; esac`,
		`x=$(yes)`, `x=$(yes | tr -d '\n')`, `x=$(cat /dev/zero)`, `x=$(</dev/zero)`, `x=$(<<<"$a$a$a")`, `cat <<<"$a$a$a$a" >/dev/null`, "cat <<E >/dev/null\n$a$a$a$a$a\nE\n", `eval "x=$a"`, `eval "$a"`, `eval "f() { $(printf 'a=1;%.0s' {1..100000}) }"`, `eval "f$i() { $(printf 'a=1;%.0s' {1..20000}) }"`, `alias "x$i=$a"`, `trap "$a" $((i%30+1))`, `eval "$(printf '$(%.0s' {1..50000})"`, `eval "$(printf '((%.0s' {1..50000})"`, `eval "$(printf '\140%.0s' {1..50000})"`, `eval "$(printf 'if :;then %.0s' {1..50000})"`, `eval "$(printf '\"${x:-%.0s' {1..50000})"`, `eval "$(printf ':|%.0s' {1..50000}):"`, `eval "$(printf ':;%.0s' {1..500000}):"`, `eval "$(printf ': <<E;%.0s' {1..50000}):"`,
		`(: "$a$a$a$a") & (: "$a$a$a$a") & (: "$a$a$a$a") & x=$(: "$a$a$a$a") & wait`, `f() { local x="$a"; f; }; f`, `f() { local x="${a:1}"; g=$(f); }; f`, `f() { set -- "$a$a$a$a"; f; }; f`, `f() { f "$@$a"; }; f`, `f() { f "$@" "$a"; }; f`, `history -s "$a"`, `pushd /usr`, `hash -p "$a" x$i`, `ulimit -a >/dev/null`, `complete -W "$a" x$i`, `compgen -W "$b" >/dev/null`, `compgen -c >/dev/null`, `getopts "$a" x -a`, `exec {x}</dev/null`, `export x$i="$a"`, `env "x=$a$a" true`, `bash -c "$a$a$a"`, `bash -c ': "$a$a$a$a"{1..1000}'`, `PS4="$a$a"; set -x; : "$a$a"`,
	}}
	for _, sh := range []string{"bash", "sh"} {
		t.Run(sh, func(t *testing.T) {
			keep(t, l, func(s string) string { return s }, func(e string) string {
				if sh == "sh" { // which has none of the rest
					return "a=$(head -c 1000000 /dev/zero | tr '\\0' a); sh -c 'i=0; while [ $i -lt 1500 ]; do i=$((i+1)); : \"$a$a$a$a\"; " + strings.ReplaceAll(e, "'", `'\''`) + "\ndone'"
				}
				return "a=$(head -c 1000000 /dev/zero | tr '\\0' a); b=$(yes 'a \"\\w' | head -c 1000000); l=($(yes abcdefgh | head -c 200000)); i=0; while ((i++<1500)); do " + e + "\ndone"
			}, nil)
		})
	}
}

// The tools that read text, each on eight megabytes of short lines, on one line as long, and with a long argument.
func TestToolsKeepLittle(t *testing.T) {
	files := []struct{ name, made string }{ // each on those before it
		{"l", `yes 'ab, 1' | head -c 8000000 > l`}, {"w", `yes 'ab, 1' | head -c 8000000 | tr -d '\n' > w`}, {"n", `seq 1 200000 > n`}, {"m", `seq 200000 -1 1 > m`},
		{"z", `head -c 8000000 /dev/zero > z`}, {"t", `yes 'a	' | head -c 400000 | tr -d '\n' > t`}, {"y", `yes | head -c 4000000 > y`}, {"e", `yes '' | head -c 8000000 > e`},
		{"a.tgz", `yes 'ab, 1' | head -c 8000000 > l; tar czf a.tgz l`}, {"a.zip", `yes 'ab, 1' | head -c 8000000 > l; zip -q a.zip l`},
		{"l.gz", `yes 'ab, 1' | head -c 8000000 | gzip -c > l.gz`}, {"l.xz", `yes 'ab, 1' | head -c 8000000 | xz -c > l.xz`}, {"n.bz2", `seq 1 200000 | bzip2 -c > n.bz2`},
		{"w64", `yes 'ab, 1' | head -c 8000000 | base64 -w0 > w64`}, {"d", `seq 1 200000 > n; seq 200000 -1 1 > m; diff n m > d`},
	}
	word := regexp.MustCompile(`[\w.]+`)
	// Only what a command names, or its visitor has left before it starts.
	made := func(e string) string {
		s, words := `cd /tmp; a=$(head -c 400000 /dev/zero | tr '\0' a); `, word.FindAllString(e, -1)
		for _, f := range files {
			if slices.Contains(words, f.name) {
				s += f.made + "; "
			}
		}
		return s
	}
	whole := func(e string) string { return made(e) + `i=0; while ((i++<1500)); do ` + e + "\ndone" }
	run := func(s string) string { return s }
	// In one pipeline: what a shell leaves in the background goes on when its visitor has left.
	many := func(e string) string { return made(e) + e + strings.Repeat(" |\n"+e, 99) }
	names := strings.Fields(`sort uniq tr cut paste join fold fmt pr nl expand unexpand column rev tac head tail wc od xxd hexdump strings base64 base32 md5sum sha256sum split csplit comm diff cmp patch sed grep egrep xargs seq printf echo tee cat dd shuf factor bc dc expr awk find stat ls tar gzip gunzip zcat bzip2 xz zip unzip cpio ar look tsort numfmt date env test ed vi iconv file du df touch cp basename dirname realpath readlink watch script cksum sum uuencode dos2unix nano less more ptx openssl busybox git crontab at id ps last who mail logger wget curl ssh-keygen gpg base58 jq identify readelf objdump nm size strip dig host getent locale column tput`)
	keep(t, bomb.Lang{Funcs: names, Call: func(f string, a []string) string { return f + " " + strings.Join(a, " ") + " >/dev/null 2>&1" }}, run, whole,
		[]string{"<l"}, []string{"<w"}, []string{"l"}, []string{"w"}, []string{"w", "l"}, []string{"-n", "w"}, []string{"-w", "w"}, []string{`"$a"`}, []string{`"$a"`, "l"}, []string{"-e", `"$a"`, "w"}, []string{"-c", "99999999", "w"}, []string{"-f", "w", "l"}, []string{`"$a"`, `"$a"`, "<w"}, []string{"-s", "w", "w"}, []string{"$(cat m)", "<n"}, []string{"<e"}, []string{"e"}, []string{"-n", "e", "n"}, []string{"-d", `"$a"`, "l"}, []string{"<z"}, []string{"-r", "z"}, []string{`"--$a"`}, []string{"-t", `"$a"`, "n", "m"})
	l := bomb.Lang{Call: func(f string, _ []string) string { return "{ " + f + "\n} >/dev/null 2>&1" }, Funcs: []string{
		`stat -c %.999999999X l`, `stat -c %999999999.999999999X l`, `find l -printf '%.999999999T@'`, `find l -printf '%999999999.999999999s'`, `pr -e99999999 t`, `pr -i99999999 t`, `pr -l 99999999 n`, `pr -o 99999999 n`, `pr -W 99999999 -5 n`, `pr -n,99999999 n`, `pr -h "$a$a" n`, `col <t`, `colrm 5 <w`, `colrm 5 99999999 <w`, `column -c 99999999 n`, `ls -w 99999999 /etc`, `ls -T 99999999 -C /etc`, `split -a 99999999 n`, `split -n 99999999 n`, `csplit -n 99999999 n 5`, `csplit -b %099999999d n 5`, `csplit -f "$a" n 5`, `mktemp $(printf 'X%.0s' {1..100000})`, `mktemp /tmp/$(printf 'X%.0s' {1..250})`, `namei -l $(printf '/etc/..%.0s' {1..500})`, `shred -s 1T z`, `shred -n 9999999 n`, `od -S 99999999 w`, `od -j 99999999999 w`, `xxd -c 256 -g 99999999 w`, `xxd -s -99999999 w`, `xxd -l 99999999999 z`, `seq -f %.999999999f 9`, `seq 1.000000000000000000000000000001 9`, `head -c 99999999999 z`, `tail -c 99999999999 z`, `cut -c 99999999- w`, `tabs 99999999`, `watch -n0 -t "$a"`, `yes "$a" | head -c 9999999`, `truncate -s 1T h; sort h; wc h; rev h; tac h; od h; xxd h; base64 h; strings h; grep a h; sed p h`, `truncate -s 1T h; git init -q g; cd g; mv ../h .; git add h; git hash-object h`,
		`sort e`, `sort -k1 -n e`, `uniq -D e`, `nl -ba e`, `diff e n`, `diff y e`, `diff -y y e`, `comm e y`, `join e e`, `paste e e e`, `column e`, `column -t e`, `pr -3 e`, `tac e`, `rev e`, `fmt e`, `cat -A e`, `sed G e`, `sed -n 'H;${x;p}' e`, `sed '$!N;s/\n/&&/;P;D' e`, `awk '{a[NR]=$0}' e`, `grep -n '' e`, `grep -c '' e`, `xargs -d '\n' echo <e`, `shuf e`, `od -c e`, `strings -n0 e`, `patch n e`, `ed -s e <<<',n'`, `ex -s e <<<'%s/^/a/'`, `vi -es e <<<'%s/$/a/'`, `split -l1 e`, `csplit e '/a/'`, `tail -n +2 e`, `head -n -1 e`, `fold e`, `expand e`, `tsort e`, `look a e`, `ptx e`, `less e`, `sort -u n m e`, `printf '%s\n' "$(cat e)"`, `mapfile x <e`, `perl -ne 'push @a, $_' e`, `perl -e '@a=<>' e`, `jq -R . e`, `base64 -d e`, `xxd -r e`, `xxd -r -p e`, `uuencode e e`, `tr '\n' a <e`, `cut -c1 e`, `cut -f1 -d$'\n' e`,
		`sort l w y`, `sort -u y`, `sort -k2,2 -t, l`, `sort -rn n m`, `sort -z z`, `sort -R n`, `sort -V n`, `sort -h n`, `sort -c l`, `sort -m n n n n n n`, `uniq -c l`, `uniq -D y`, `uniq -f1 l`, `tr a-z A-Z <w`, `tr -d a <w`, `tr -s a <w`, `tr -c a b <w`, `cut -d, -f1 w`, `cut -d, -f2- --output-delimiter="$a" w`, `cut -c2- w`, `cut -c1-5,7-9 l`, `paste l l l`, `paste -s l`, `paste -d "$a" n n`, `paste - - - <n`, `join n n`, `join -t , l l`, `join -a1 -a2 -e "$a" -o 1.2,2.2 n n`, `fold -w 3 w`, `fold -s w`, `fmt w`, `fmt l`, `pr l`, `pr -5 l`, `pr -m l l l`, `nl w`, `nl -ba -w 9999 n`, `expand -t 9999 t`, `unexpand -a w`, `column -t l`, `column n`, `column -t -s, w`, `rev w`, `tac l`, `tac -s, w`, `tac -b -s , w`,
		`tail -n 999999 l`, `tail -c 7000000 w`, `head -c -5 w`, `head -n -5 l`, `od -c w`, `od -An -tx1 -v w`, `od -w9999999 -v w`, `xxd w`, `xxd -p w`, `xxd -p w | xxd -r -p`, `xxd -i w`, `xxd -b w`, `hexdump -C w`, `hexdump -v -e '"%s"' w`, `strings l`, `strings w`, `base64 -w0 w`, `base64 -d w64`, `base32 w`, `base32 w | base32 -d`, `md5sum l w n`, `md5sum -c l`, `cksum l`, `split -l 90 n q$i`, `split -b 9000 l q`, `csplit n 5 '{*}'`, `comm n m`, `diff n m`, `diff -u n m`, `diff -y n m`, `diff l y`, `diff w l`, `cmp -l l y`, `patch -o /dev/null n d`, `patch n <d; patch -R n <d`, `sdiff n m`,
		`sed 's/a/bb/g' w`, `sed 's/./&&/g' w`, `sed ':a;N;$!ba;s/\n/,/g' l`, `sed 'H;$!d;x' l`, `sed 'G;h' n`, `sed 'G;h' l`, `sed 'y/ab/ba/' w`, `sed -n l w`, `sed -n '$=' l`, `sed 's/a/b/w o' w`, `sed "s/a/$a/g" w`, `sed "s/^/$a/" l`, `sed "a $a" l`, `sed "i\\$a" l`, `sed "c $a" l`, `sed 'r w' n`, `sed 'R w' n`, `sed -i s/a/b/ l`, `sed -s '$p' l w`, `sed "$(printf 'p;%.0s' {1..50000})" n`, `sed "$(printf '{%.0s' {1..50000})" n`, `sed "$(printf 's/a/b/;%.0s' {1..50000})" n`, `sed 's/\(.*\)/\U\1\1/' w`, `sed '$!N;P;D' l`, `sed -E 's/(a|b)*/x/g' w`, `sed 's/a/b/e' n`,
		`grep a w`, `grep -o a w`, `grep -n a l`, `grep -c a l`, `grep -A 99999999 a l`, `grep -B 99999999 zz l`, `grep -B 100000 9 n`, `grep -f n m`, `grep -F -f n m`, `grep -v zz w`, `grep -b -o . w`, `grep -r a /tmp`, `grep -z a w`, `grep -P '(a+)+$' w`, `grep -E '(a|b)*c' w`, `grep -w ab w`, `grep -x -F "$a" l`, `grep -i AB w`, `grep "$a" w`, `grep --color=always a w`, `grep -m 1 a l`, `zgrep a l.gz`,
		`xargs echo <l`, `xargs -n1 true <n`, `xargs -I{} echo {}{}{} <n`, `xargs -d, echo <w`, `xargs -0 echo <z`, `xargs -L 5 echo <l`, `xargs echo <w`, `xargs -P 9 -n 5 echo <n`, `xargs -a l echo`, `seq 1 0.001 1e9`, `seq -w 1 1e9`, `seq -s "$a" 1 99999`, `seq -f "$a%g" 1 9999`, `printf '%s\n' $(cat n)`, `printf '%d\n' $(cat n)`, `printf "$a$a$a$a%s" 1 2 3 4 5 6 7 8 9`, `printf '%9999999s'`, `printf '%b' "$a$a"`, `printf '%q' "$a$a"`, `env printf '%99999999d' 1`, `env printf '%s\n' $(cat n)`, `echo -e "$a\\n$a"`, `env echo -e "$a\\n$a"`, `tee o o2 <w`, `cat -A w`, `cat -n l`, `cat -v z`, `cat l w n m z y`, `dd if=w bs=9M`, `dd if=w bs=1 count=99999`, `dd if=w conv=ucase bs=8M`, `dd if=w conv=block cbs=9999999`, `dd if=l conv=unblock cbs=3`, `dd if=/dev/zero bs=99M count=9`,
		`shuf n`, `shuf -e $(cat n)`, `shuf -i 1-99999999 -n 5`, `shuf -i 1-99999999`, `shuf -r -n 99999999 n`, `factor $(cat n)`, `factor 99999999999999999999999999999999999989`, `bc <<<'2^400000'`, `bc <<<'x=2;for(i=0;i<99;i++)x*=x;x'`, `bc <<<'scale=20000;1/3'`, `bc <<<"$(printf '(%.0s' {1..50000})1"`, `bc <<<"$(printf '1+%.0s' {1..100000})1"`, `bc <<<'define f(x){return f(x+1)};f(1)'`, `bc <<<'for(i=0;i<9999999;i++)a[i]=2^9999'`, `bc -l <<<'scale=3000;a(1)*4'`, `bc -l <<<'scale=3000;e(9)'`, `bc <<<'scale=9999;sqrt(2)'`, `bc <<<"$(tr -dc 0-9 <n)*$(tr -dc 0-9 <n)"`, `bc <<<'obase=2;2^200000'`, `bc <<<"\"$a\""`, `dc -e '2 400000^p'`, `dc -e '[1lax]salax'`, `dc -e '[d2^lax]sa3lax'`, `dc -e '9999k2vp'`, `dc -e "$(tr '\n' ' ' <n)f"`, `dc -e '[lax]salax'`, `dc -e '[2 9999^1+li1+silax]salax'`, `expr "$a" : '\(.*\)'`, `expr length "$a"`, `expr substr "$a" 1 399999`, `expr $(cat n)`, `expr $(printf '1 + %.0s' {1..50000}) 1`, `expr $(printf '( %.0s' {1..50000}) 1`, `expr index "$a" b`,
		`find / -name "$a"`, `find / -printf '%p%p%p%p\n'`, `find / -printf '%99999999p'`, `find / -exec echo {}{}{}{} \;`, `find / -exec echo {} +`, `find / -regex '.*\(a\|b\)*c'`, `find $(printf '/ %.0s' {1..999}) -maxdepth 0`, `find / $(printf '( %.0s' {1..50000})`, `find / $(printf -- '-o -name a %.0s' {1..50000})`, `find / $(printf -- '! %.0s' {1..50000}) -name a`, `find / -name '*a*b*c*d*e*' -ls`, `ls -lR /`, `ls $(cat n)`, `ls -d $(printf '/etc %.0s' {1..50000})`, `ls --time-style="+$a" -l /etc`, `stat -c "$a%n" l w n`, `stat $(printf '/etc %.0s' {1..9999})`, `stat --printf '%9999999n' l`, `du -a /`, `file l w n m z y a.tgz a.zip`, `test $(printf '! %.0s' {1..50000}) a`, `[ $(printf '( %.0s' {1..50000}) a ]`, `test $(printf 'a -a %.0s' {1..50000}) a`,
		`tar cf - l w n`, `tar czf - l w n`, `tar cJf - n`, `tar xzOf a.tgz`, `tar tzf a.tgz`, `tar xzf a.tgz --transform 's/^/x/'`, `tar cf - --transform "s/^/$a/" l`, `tar tf l`, `tar cf - $(printf '/etc/passwd %.0s' {1..9999})`, `tar czf - -C / etc`, `gzip -c w`, `gzip -9 -c z`, `gzip -c z | gzip -c | gunzip | gunzip`, `zcat l.gz l.gz l.gz`, `xzcat l.xz`, `xz -c l`, `bzip2 -c l`, `bzcat n.bz2`, `zip - l w n`, `zip -r - /etc`, `unzip -p a.zip`, `unzip -o a.zip -d x`, `unzip -l a.zip`, `ls | cpio -o`, `ls | cpio -o | cpio -i -d`, `zstd -c l`, `ar r q.a l w; ar p q.a`, `ar t q.a`, `7z l a.zip`,
		`look a l`, `tsort l`, `tsort n`, `numfmt --to=iec <n`, `numfmt --padding=9999999 1 2 3`, `numfmt --suffix="$a" $(seq 999)`, `date "+$a"`, `date "+$(printf '%%c%.0s' {1..99999})"`, `date +%9999999Y`, `date -d "$a"`, `date -f l`, `date -f n`, `env "x=$a"`, `env -i $(printf 'a=1 %.0s' {1..9999})`, `ed -s l <<<',s/a/&&/g'`, `ed -s l <<<',p'`, `ed -s l <<<'g/a/s//bb/'`, `ed -s n <<<',m0'`, `ed -s n <<<'g/1/t.'`, `vi -es l <<<'%s/a/&&/g'`, `vi -es -c '%s/a/&&/g' -c wq n`, `ex -s l <<<'g/a/d'`, `iconv -t UTF-16 w`, `iconv -t UTF-32 l`, `iconv -f latin1 -t utf8 z`, `cp l q$i`, `basename -a $(cat n)`, `dirname $(cat n)`, `realpath $(printf 'a/%.0s' {1..99999})`, `realpath $(cat n)`, `touch $(cat n)`, `mkdir -p $(printf 'a/%.0s' {1..999})`, `rm -f $(cat n)`, `script -c 'cat l' /dev/null`, `ptx l`, `uuencode l l`, `dos2unix <w`, `less l`, `more w`,
		`openssl enc -aes-256-cbc -k x -in w`, `openssl enc -aes-256-cbc -k x -a -in w`, `openssl enc -aes-256-cbc -k x -in w | openssl enc -d -aes-256-cbc -k x`, `openssl enc -aes-256-cbc -pbkdf2 -iter 99999999 -k x -in n`, `openssl base64 -in w`, `openssl base64 -A -in w`, `openssl base64 -d -in w64`, `openssl dgst -sha256 w l n`, `openssl rand 99999999`, `openssl rand -hex 9999999`, `openssl passwd -6 "$a"`, `openssl passwd -1 -stdin <n`, `openssl x509 -in w -text`, `openssl rsa -in l`, `openssl genrsa 9999999`, `openssl prime 99999999999999999999999999999999999989`, `openssl asn1parse -in w64`, `openssl asn1parse -inform DER -in z`, `openssl req -new -subj "/CN=$a" -key w`,
		`readelf -a /bin/ls`, `objdump -d /bin/ls`, `objdump -s w`, `nm w`, `crontab w`, `crontab l; crontab -l`, `logger -f l`, `logger "$a"`, `mail -s "$a" root <w`, `wall <w`, `write root <w`, `chpasswd <l`, `useradd "$a"`, `getent passwd $(cat n)`, `id $(cat n)`, `ps -o "$a"`, `ps -o "$(printf 'args,%.0s' {1..9999})pid"`, `kill $(cat n)`, `awk '{print $1}' l`, `git init -q g; cd g; cp ../w ../l .; git add .; git commit -qm "$a"; git log -p; git diff HEAD; cd ..`, `git init -q g; cd g; cp ../n .; git add .; git commit -qm a; cp ../m n; git diff; git diff --stat; git commit -qam b; git show; git log --graph; cd ..`, `git init -q g; cd g; git config "a.b" "$a"; git config -l; cd ..`, `git hash-object w`, `git log --format="$a%H"`,
		`busybox sort l`, `busybox sed 's/a/bb/g' w`, `busybox awk '{print}' l`, `busybox vi l`, `busybox tr a b <w`, `busybox grep a w`, `busybox printf '%9999999d' 1`, `busybox xxd w`, `busybox hexdump -C w`, `busybox find /`, `busybox tar c l w`, `cat l | cat | cat | cat`, `yes "$a$a"`, `yes $(cat n)`, `watch -n0 -t cat l`, `timeout 1 cat z`, `nohup cat l`, `sudo cat l`, `su -c 'cat l'`, `chroot / cat l`, `nice cat l`, `stdbuf -oL cat l`, `setsid cat w`, `unshare cat w`, `strace cat w`, `time cat l`, `perl -ne 'print' l`, `perl -pe 's/a/bb/g' w`, `perl -0777 -ne 'print length' l`,
	}}
	loops, lines := l, l
	if _, told := bomb.Whole(); !told { // half of them each way, for the time it takes
		loops.Funcs, lines.Funcs = nil, nil
		for i, f := range l.Funcs {
			if i%2 == 0 {
				loops.Funcs = append(loops.Funcs, f)
			} else {
				lines.Funcs = append(lines.Funcs, f)
			}
		}
	}
	keep(t, loops, run, whole, nil)
	// What each takes and does not say, a hundred times at once.
	keep(t, lines, run, many, nil)
	if _, told := bomb.Whole(); !told { // it held all of a paragraph, 899 MB in two seconds
		l.Funcs, l.Stays = []string{"fmt l"}, true
		l.Call = func(f string, _ []string) string { return f + " >/dev/null" }
		keep(t, l, run, many, nil)
	}
}
