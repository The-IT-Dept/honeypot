package groovy

import (
	"context"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/testkit/bomb"
)

// methods are the names that the source has a case for.
func methods(t *testing.T) (l []string) {
	t.Helper()
	b, err := os.ReadFile("calls.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range regexp.MustCompile(`(?m)^\t+case (".*"):`).FindAllStringSubmatch(string(b), -1) {
		for _, n := range regexp.MustCompile(`"([a-z][A-Za-z0-9]+)"`).FindAllStringSubmatch(c[1], -1) {
			l = append(l, n[1])
		}
	}
	slices.Sort(l)
	return slices.DeleteFunc(slices.Compact(l), func(s string) bool { return s == "sleep" })
}

func TestBombs(t *testing.T) {
	l := bomb.Lang{
		Values: []string{"s", "s", "l", "d", "m", "b", "w", "'a'", "''", "','", "1", "0", "-1", "2000000000", "null", "0..2000000000", "'%999s%999d'*1000", "'$1$1$1$1'*1000", "'(.*)'", "'(a|b)*a{900}'", "''", "{it}", "{s}", "{a,x->s}", "{a,x->-1}", "2G**4000", "[s,s]", "s.bytes", "[(s):s]"},
		Funcs:  append(methods(t), "+", "*", "-", "==", "=~", "==~", "in", "<=>"),
		Call: func(f string, a []string) string {
			if len(f) < 4 && !regexp.MustCompile(`[a-z]{2}`).MatchString(f) || f == "in" {
				return "(" + a[0] + " " + f + " " + a[len(a)-1] + ")"
			}
			return "(" + a[0] + ")." + f + "(" + strings.Join(a[1:], ",") + ")"
		},
		Whole: func(e string) string {
			return "def s='ab,'*2000000; def l=(1..40000).toList(); def w=[s]*1000; def m=[a:s]; def b=new StringBuilder(s); def d=[]; for(i in 1..35) d=[d,d]; for(int i=0;i<2000000000;i++) { try { def x=" + e + "; def y=x.toString() } catch(Throwable t) {} }"
		},
		Run: func(ctx context.Context, src string) { Run(host(ctx, &strings.Builder{}), src) },
	}
	l.Sweep(t, 4)
	whole := func(e string) string {
		return "def s='a'*8000000; def q=\"a,b'\"*200000; def l=(1..20000).toList(); def m=[a:s,b:l]; def b=new StringBuilder(q); def d=[]; for(i in 1..90) d=[d]; def r=[]; for(int i=0;i<1500;i++) { try { r << (" + e + ") } catch(Exception t) {} }"
	}
	l.Keep(t, whole, []string{"s"}, []string{"s", "s"}, []string{"s", "1"}, []string{"s", "1", "7999990"}, []string{"q", "','"}, []string{"q", "'a'", "'$0$0'"}, []string{"l"}, []string{"l", "l"}, []string{"l", "{it}"}, []string{"l", "{s}"}, []string{"l", "','"}, []string{"m"}, []string{"m", "'a'"}, []string{"m", "{a,x->x}"}, []string{"b"}, []string{"b", "q"}, []string{"d"}, []string{"d", "d"}, []string{"2G**20000"}, []string{"i", "i"})
	l.Call = func(f string, _ []string) string { return f }
	l.Funcs = []string{"\"$s$s\"", "[s,s]", "[a:s]", "[(s):1]", "[*l]", "{s}", "new String(s)", "s+i", "i+'a'", "-i", "s[i]", "s[0..100]", "l[0..19999]", "0..i", "2G**i", "2G**(i*i)", "s as List", "s.toList()", "s.bytes", "new ArrayList(l)", "s-'b'", "l as List", "new StringReader(s)", "new BufferedReader(s).readLine()", "new Scanner(q).next()", "(m =~ /a/).toList()", "s.execute()", "'a '.multiply(3000000).execute()", "evaluate(s)", "new HashMap(m)", "new StringBuilder(s)", "l*2", "l+l", "new Exception(s)", "s=~'a'", "evaluate('['*100000)", "evaluate('('*100000)", "evaluate('-'*100000+'1')", "evaluate('{'*60000+'}'*60000)", "evaluate('1+'*50000+'1')", "s==s+i", "l==l", "i as String", "(s+s).length()"}
	l.Keep(t, whole, nil)
}

// TestListsOfThemselves has lists that are twice as long each time, without a word that makes one: the first is the
// program that ended the honeypot.
func TestListsOfThemselves(t *testing.T) {
	for _, e := range []string{"x.foo", "x.getFoo()", "x*.foo", "x*.size()", "[*x,*x]", "x[0..<x.size()]", "x.collect{x}", "x.collectMany{x}", "x.findAll{true}", "x.each{x}", "[a:x,b:x].values()", "[a:x].collect{k,v->v}", "x.toList()", "x.flatten()", "groovy.json.JsonOutput.toJson(x)", "new groovy.json.JsonBuilder(x)", "x.toString()", "x.join(',')", "x+x", "x.reverse()"} {
		src := "x=[[]]; for(i in 1..60){ x << " + e + " }; println x.size()"
		bomb.Run(t, src, func(ctx context.Context) { Run(host(ctx, &strings.Builder{}), src) })
		src = "x=(1..30000).toList(); y=[]; for(i in 1..2000){ y << " + e + " }; println y.size()"
		bomb.Run(t, src, func(ctx context.Context) { Run(host(ctx, &strings.Builder{}), src) })
	}
}

// A reference is two bytes, and what it stands for may be megabytes.
func TestOneMatchManyTimes(t *testing.T) {
	src := "('a'*1000000).replaceAll('(.+)','$1'*20000)"
	bomb.Run(t, src, func(ctx context.Context) { Run(host(ctx, &strings.Builder{}), src) })
}

// A method may be called with fewer arguments than it has, on anything.
func TestNothingToWorkWith(t *testing.T) {
	names := append(methods(t), "getAt", "join")
	for _, on := range []string{"'a\\nb'", "''", "[1]", "[]", "[:]", "[a:1]", "1", "null", "{it}", "new StringBuilder('a')", "new File('/etc/passwd')", "'id'.execute()", "'a'.bytes", "new Date()", "System", "System.out", "String", "Integer", "Math", "Arrays", "Files", "Runtime", "Runtime.getRuntime()", "Base64", "Thread", "InetAddress", "JsonOutput", "UUID", "('a' =~ /a/)"} {
		for _, f := range names {
			for _, args := range []string{"", "null", "''", "[]", "-1", "{}"} {
				src := "(" + on + ")." + f + "(" + args + ")"
				func() {
					defer func() {
						if p := recover(); p != nil {
							t.Errorf("%s: %v", src, p)
						}
					}()
					Run(host(t.Context(), &strings.Builder{}), src)
				}()
			}
		}
	}
}
