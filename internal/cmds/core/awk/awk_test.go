package awk

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/testkit/raced"
)

func run(t testing.TB, prog, in string, set func(*Config)) (string, int, error) {
	t.Helper()
	var out bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), raced.Limit(5*time.Second))
	defer cancel()
	cfg := Config{Stdin: strings.NewReader(in), Stdout: &out, Environ: []string{"HOME=/root"},
		Now: func() time.Time { return time.Unix(1700000000, 0).UTC() }}
	if set != nil {
		set(&cfg)
	}
	st, err := Run(ctx, prog, cfg)
	return out.String(), st, err
}

func TestPrograms(t *testing.T) {
	const free = "               total        used        free      shared  buff/cache   available\nMem:         2063882      141220     1801022        1204      121640     1912345\nSwap:              0           0           0\n"
	fs := func(s string) func(*Config) { return func(c *Config) { c.Vars = append(c.Vars, [2]string{"FS", s}) } }
	for _, c := range []struct {
		prog, in, want string
		set            func(*Config)
	}{
		{`{printf $1}`, "x86_64\n", "x86_64", nil},
		{`{print $2 ,$3, $4, $5, $6, $7}`, strings.Split(free, "\n")[1], "2063882 141220 1801022 1204 121640 1912345\n", nil},
		{`{print $4,$5,$6,$7,$8,$9;}`, "model name\t: Intel(R) Xeon(R) 6776P\n", "Intel(R) Xeon(R) 6776P   \n", nil},
		{`FNR == 2 {print $2;}`, "a b\nc d\ne f\n", "d\n", nil},
		{`NF{print; exit}`, "\n\n  hi there\nno\n", "  hi there\n", nil},
		{`/Model name/ {gsub(/^ +| +$/,"",$2); print $2; exit}`, "CPU(s): 4\nModel name:   Intel X  \n", "Intel X\n", fs(":")},
		{`NR==2{print $2}`, free, "2063882\n", nil},
		{`/Mem/{printf "%.1fG\n", $2/1024}`, free, "2015.5G\n", nil},
		{`{s+=$1} END {print s, NR, s/NR}`, "1\n2\n4\n", "7 3 2.33333\n", nil},
		{`{a[$1]++} END {for (k in a) print k, a[k]}`, "b\na\nb\n", "a 1\nb 2\n", nil},
		{`BEGIN {OFS="-"} {$1=$1; print}`, "a b  c\n", "a-b-c\n", nil},
		{`{$5="x"; print; print NF}`, "a b\n", "a b   x\n5\n", nil},
		{`{NF=1; print}`, "a b\n", "a\n", nil},
		{`{print $NF, $(NF-1)}`, "a b c\n", "c b\n", nil},
		{`BEGIN{print length("abc"), length, substr("hello",2,3), index("hello","l"), toupper("ab"), tolower("AB")}`, "", "3 0 ell 3 AB ab\n", nil},
		{`BEGIN{n=split("a:b:c",x,":"); print n, x[1], x[3]}`, "", "3 a c\n", nil},
		{`BEGIN{s="foo bar"; sub(/o+/,"[&]",s); print s; gsub(/[a-z]/,"\\&",s); print s}`, "", "f[oo] bar\n&[&&] &&&\n", nil},
		{`BEGIN{if (match("xxabc",/ab/)) print RSTART, RLENGTH}`, "", "3 2\n", nil},
		{`function f(n){return n<2?1:n*f(n-1)} BEGIN{print f(5)}`, "", "120\n", nil},
		{`function fill(a){a["x"]=1} BEGIN{fill(z); print z["x"], length(z)}`, "", "1 1\n", nil},
		{`function e(){exit 3} BEGIN{e(); print "no"} END{print "end"}`, "", "end\n", nil},
		{`BEGIN{while(i<3){i++; if(i==2)continue; print i}}`, "", "1\n3\n", nil},
		{`BEGIN{do {print i++} while(i<2)}`, "", "0\n1\n", nil},
		{`BEGIN{for(i=0;i<3;i++) printf "%d ", i; print ""}`, "", "0 1 2 \n", nil},
		{`BEGIN{print 1e6, 0.1+0.2, 2^10, 7%3, -3, 1/3, 2147483648}`, "", "1000000 0.3 1024 1 -3 0.333333 2147483648\n", nil},
		{`BEGIN{print 1==1.0, "a"<"b", "10"<"9", 10<9}`, "", "1 1 1 0\n", nil},
		{`$1>9{print}`, "10\n9\n", "10\n", nil},
		{`BEGIN{print "a" "b" 1+2 "c"}`, "", "ab3c\n", nil},
		{`BEGIN{print (1,2)(3)}`, "", "1\x1c23\n", nil},
		{`BEGIN{print(1,2)}`, "", "1 2\n", nil},
		{`BEGIN{a["x"]=1; if ("x" in a) print "yes"; delete a["x"]; if (!("x" in a)) print "no"}`, "", "yes\nno\n", nil},
		{`BEGIN{a[1,2]=3; for(k in a){split(k,p,SUBSEP); print p[1],p[2]}}`, "", "1 2\n", nil},
		{`/b/,/d/`, "a\nb\nc\nd\ne\n", "b\nc\nd\n", nil},
		{`!/b/`, "a\nb\n", "a\n", nil},
		{`!seen[$0]++`, "a\nb\na\n", "a\nb\n", nil},
		{`$2 ~ /^[0-9]+$/ && $1 != "x" {print $1}`, "a 12\nx 1\nb z\n", "a\n", nil},
		{`BEGIN{while((getline l < "f") > 0) n++; print n, l}`, "", "2 two\n", func(c *Config) {
			c.Open = func(string) (io.Reader, error) { return strings.NewReader("one\ntwo\n"), nil }
		}},
		{`BEGIN{"date" | getline d; print d}`, "", "ran date\n", func(c *Config) {
			c.Shell = func(_ context.Context, cmd string, _ io.Reader, w io.Writer) int {
				_, _ = io.WriteString(w, "ran "+cmd+"\n")
				return 0
			}
		}},
		{`{print | "sort"} END{close("sort"); print "z"}`, "b\na\n", "[sort:b\na\n]z\n", func(c *Config) {
			c.Shell = func(_ context.Context, cmd string, r io.Reader, w io.Writer) int {
				b, _ := io.ReadAll(r)
				_, _ = io.WriteString(w, "["+cmd+":"+string(b)+"]")
				return 0
			}
		}},
		{`BEGIN{getline; print "got " $0; getline x; print x}`, "a\nb\n", "got a\nb\n", nil},
		{`BEGIN{RS=""}{print $1 "|" $NF}`, "\na b\nc\n\n\nd e\n", "a|c\nd|e\n", nil},
		{`BEGIN{RS="[,;]"}{print}`, "a,b;c", "a\nb\nc\n", nil},
		{`{print $2}`, "a,b c;d\n", "b c\n", fs("[,;]")},
		{`{print $2}`, "a|b\n", "b\n", fs("|")},
		{`BEGIN{print x+0, ENVIRON["HOME"], ARGC, ARGV[1]}`, "", "5 /root 2 q\n", func(c *Config) { c.Vars = [][2]string{{"x", "5"}}; c.Args = []string{"q"} }},
		{`BEGIN{printf "%5.2f|%-5s|%05d|%x|%c|%%|%s\n", 3.14159, "ab", 42, 255, 65, 1e3}`, "", " 3.14|ab   |00042|ff|A|%|1000\n", nil},
		{`BEGIN { x = 1; x += 2; x *= 3; print x, x++, ++x, x-- }`, "", "9 9 11 11\n", nil},
		{"BEGIN {\n  if (1)\n    print \"a\"\n  else\n    print \"b\"\n}\n# end\n", "", "a\n", nil},
		{`BEGIN { print 1; if (0) print 2; else print 3 }`, "", "1\n3\n", nil},
		{`BEGIN{print -2^2, 2^3^2, !0, 1-1 " " 2}`, "", "-4 512 1 0 2\n", nil},
		{`BEGIN{print 1/0, -1/0}`, "", "inf -inf\n", nil},
		{`BEGIN{print 5 " " -1}`, "", "5-1\n", nil},
		{`BEGIN{print strftime("%Y-%m-%d", 0), systime()}`, "", "1970-01-01 1700000000\n", nil},
		{`{ print > "/dev/stdout" }`, "a\n", "a\n", nil},
		{`END{print $0, NR}`, "a\nb\n", "b 2\n", nil},
		{`$1=="a"{next} {print}`, "a\nb\n", "b\n", nil},
		{`{print substr($1,0,2) substr($1,-1) substr($1,2)}`, "abc\n", "ababcbc\n", nil},
		{`BEGIN{$3="c"; print; print NF}`, "", "  c\n3\n", nil},
		{`{ $2 = ""; print }`, "a b c\n", "a  c\n", nil},
	} {
		got, _, err := run(t, c.prog, c.in, c.set)
		if err != nil || got != c.want {
			t.Errorf("%s\n got %q %v\nwant %q", c.prog, got, err, c.want)
		}
	}
}

func TestErrors(t *testing.T) {
	for prog, want := range map[string]string{
		`{print`:                      "line 2: missing } near end of file",
		`BEGIN{gensub(1,2,3)}`:        "line 2: function gensub never defined",
		`BEGIN{$100000="x"}`:          "maximum number of fields",
		`BEGIN{print "a}`:             "runaway string constant",
		`BEGIN{x = }`:                 "line 1: syntax error at or near }",
		`BEGIN{s="aa";while(1)s=s s}`: "string size",
		`BEGIN{while(1)a[i++]="xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"}`: "out of memory",
		`function f(){f()} BEGIN{f()}`:                                           "nesting too deep",
	} {
		_, st, err := run(t, prog, "", nil)
		var e *Error
		if !errors.As(err, &e) || st != 2 || !strings.Contains(e.Msg, want) {
			t.Errorf("%s: %v (%d), want %q", prog, err, st, want)
		}
	}
}

func TestExitStatusAndEndlessLoops(t *testing.T) {
	if _, st, _ := run(t, `BEGIN{exit 7}`, "", nil); st != 7 {
		t.Errorf("exit 7 gave %d", st)
	}
	start := time.Now()
	for _, p := range []string{`BEGIN{while(1);}`, `BEGIN{for(;;)x=x+1}`, `BEGIN{for(;;)print "x" > "/dev/null"}`} {
		if _, st, _ := run(t, p, "", nil); st == 0 {
			t.Errorf("%s ended well", p)
		}
	}
	if d := time.Since(start); d > raced.Limit(20*time.Second) {
		t.Errorf("endless programs took %v", d)
	}
	for _, p := range []string{strings.Repeat("(", 1e5), "BEGIN{x=" + strings.Repeat("-", 1e5) + "1}", "BEGIN{" + strings.Repeat("{", 1e5), "BEGIN{print " + strings.Repeat("a ", 1e5) + "}", "BEGIN{x=" + strings.Repeat("$", 1e5) + "1}", "BEGIN{" + strings.Repeat("if(1)", 5e4) + "}"} {
		if _, _, err := run(t, p, "", nil); err == nil {
			t.Errorf("%.20s… was accepted", p)
		}
	}
}

// A log of a few megabytes is what awk is for. Its short lines once cost as much as the buffer they stood in, each.
func TestManyShortLines(t *testing.T) {
	in := strings.Repeat("1234 5\n", 600_000)
	for prog, want := range map[string]string{`END{print NR}`: "600000\n", `{s+=$1}END{print s}`: "740400000\n", `BEGIN{RS="[ \n]"}END{print NR}`: "1200000\n", `BEGIN{RS=""}END{print NR}`: "500000\n"} {
		text := in
		if strings.Contains(prog, `RS=""`) {
			text = strings.Repeat("ab\n\n", 500_000)
		}
		if out, st, err := run(t, prog, text, nil); out != want || st != 0 || err != nil {
			t.Errorf("%s: %q, %d, %v", prog, out, st, err)
		}
	}
}

func FuzzAwk(f *testing.F) {
	for _, s := range []string{`{print $1,$2}`, `/a/,/b/{gsub(/x/,"y");print}`, `BEGIN{while((getline x)>0)n++;print n}`, `function f(a,b){a[b]=1}BEGIN{f(z,"q");for(k in z)print k}`,
		`BEGIN{printf "%*.*f %s\n",9,2,3.5,"x"}`, `{$NF="";NF++;print NF}`, `BEGIN{RS="[a-c]+"}{print length}`, `BEGIN{x["a"]=1;delete x;print length(x)}`} {
		f.Add(s, "a b c\nx y z\n")
	}
	f.Fuzz(func(t *testing.T, prog, in string) {
		if len(prog) > 300 || len(in) > 1000 {
			return
		}
		var out capped
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_, _ = Run(ctx, prog, Config{Stdin: strings.NewReader(in), Stdout: &out, Now: time.Now})
	})
}
