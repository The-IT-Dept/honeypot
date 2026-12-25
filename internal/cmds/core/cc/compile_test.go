package cc

import (
	"context"
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/testkit/bomb"
)

// alike is n lines that differ in a number.
func alike(n int, line string) string {
	var b strings.Builder
	for i := range n {
		b.WriteString(strings.ReplaceAll(line, "@", fmt.Sprint(i)))
	}
	return b.String()
}

func nest(n int, before, in, after string) string {
	return strings.Repeat(before, n) + in + strings.Repeat(after, n)
}

// sources are those that a few kilobytes make large, or slow, in the compiler.
func sources() map[string]string {
	const end = ";int main(){return 0;}\n"
	long := strings.Repeat("a", 60_000)
	text := `"` + strings.Repeat("a", 1_000_000) + `"`
	return map[string]string{
		"nested calls":       "#define f(x) x\nint main(){return " + nest(5000, "f(", "0", ")") + ";}\n",
		"nested calls twice": "#define f(x) x x\nchar *p = " + nest(30, "f(", `"a"`, ")") + end,
		"nested texts":       "#define f(x) #x\n#define g(x) f(x)\nchar *p = " + nest(3000, "g(", `"\\"`, ")") + end,
		"deep texts":         "#define f(x) #x\n#define g(x) f(x)\n#define h(x) g(g(g(g(x))))\nchar *p = " + nest(8, "h(", `"\\\""`, ")") + end,
		"a text many times":  "#define s(x) " + strings.Repeat("#x ", 3000) + "\nchar *p=s(" + strings.Repeat("a", 1_500_000) + ")" + end,
		"many texts":         "#define s(x) " + strings.Repeat("#x ", 3000) + "\nchar *p=s(" + strings.Repeat("a ", 500_000) + ")" + end,
		"pasted":             "#define c(a,b) a##b\n#define d(x) c(x,x)\nint " + nest(31, "d(", "abcdefgh", ")") + end,
		"long text":          "#define S " + text + "\n" + strings.Repeat("S ", 100_000) + "\n",
		"long texts":         "#define S " + text + "\nchar *p[] = {" + strings.Repeat("S,", 100_000) + "}" + end,
		"joined":             "#define S " + text + "\nchar *p = " + strings.Repeat("S ", 100_000) + end,
		"wide text":          "#define S " + text + "\nint p[] = L" + strings.Repeat("S ", 100) + end,
		"said":               "#define S " + text + "\n" + strings.Repeat("_Static_assert(0, S);\n", 5000),
		"error":              "#define S " + text + "\n" + strings.Repeat("#error "+long+"\n", 60),
		"assembly":           "#define S " + text + "\nint main() {" + strings.Repeat("__asm__(S);", 5000) + "}",
		"arguments":          "#define f(" + strings.TrimSuffix(alike(50_000, "a@,"), ",") + ") a0\n" + strings.Repeat("f(1,2)\n", 1000),
		"more arguments":     "#define f(...) __VA_ARGS__ __VA_ARGS__ __VA_ARGS__ __VA_ARGS__\n" + nest(12, "f(", strings.Repeat("1,", 5000), ")") + "\n",
		"optional":           "#define f(x,...) __VA_OPT__(x x x x) f\n" + nest(12, "f(1,", strings.Repeat("1,", 5000), ")") + "\n",
		"macros":             alike(200_000, "#define a@ 1\n"),
		"chain": "#define a0 0\n" + func() string {
			var b strings.Builder
			for i := range 100_000 {
				fmt.Fprintf(&b, "#define a%d a%d\n", i+1, i)
			}
			return b.String()
		}() + strings.Repeat("a100000\n", 100),
		"conditions":  "#define a (1+1)\n#if " + strings.Repeat("a+", 200_000) + "1\n#endif\n" + strings.Repeat("#if "+nest(200, "(", "1", ")")+"\n#endif\n", 5000),
		"itself":      "#include \"x.c\"\n#include \"x.c\"\n" + strings.Repeat("//"+long+"\n", 30),
		"files":       "#line 1 \"" + strings.Repeat("b", 1_000_000) + "\"\n" + strings.Repeat("__FILE__ ", 200_000),
		"pushes":      strings.Repeat("#pragma push_macro(\"a\")\n#define a "+strings.Repeat("1 ", 1000)+"\n", 2000),
		"names":       alike(9000, "int global_"+strings.Repeat("x", 55)+"@;\n") + "int main(){" + alike(9000, "globbl_"+strings.Repeat("x", 55)+"@;\n") + "}",
		"short names": alike(60_000, "int g@;\n") + "int main(){" + alike(60_000, "h@;\n") + "}",
		"members":     "struct s {" + alike(20_000, "int member@;") + "}; int main(){struct s a;" + alike(20_000, "a.membre@;") + "}",
		"long names":  alike(60, "int "+long+"@;\n") + "int main(){" + alike(60, "b"+long+"@;") + "}",
		"calls":       "int f(int a);int main(){" + strings.Repeat("f(\"a\",1);", 100_000) + "}",
		"types": "typedef int t0;" + func() string {
			var b strings.Builder
			for i := range 20_000 {
				fmt.Fprintf(&b, "typedef t%d (*t%d)(t%d);", i, i+1, i)
			}
			return b.String()
		}() + "int x = (t20000)0;" + end,
		"doubled types": "typedef int t0;" + func() string {
			var b strings.Builder
			for i := range 200 {
				fmt.Fprintf(&b, "typedef t%d (*t%d)(t%d,t%d);", i, i+1, i, i)
			}
			return b.String()
		}() + "extern t200 x; extern int *x;" + end,
		"parameters": "int f(" + nest(3000, "int (*)(", "int", ")") + ")" + end,
		"records":    nest(20_000, "struct { ", "int a;", "};"),
		"doubled records": "struct a0{int x;};" + func() string {
			var b strings.Builder
			for i := range 62 {
				fmt.Fprintf(&b, "struct a%d{struct a%d x,y;};", i+1, i)
			}
			return b.String()
		}() + "struct a62 z={1}" + end,
		"unnamed members": func() string {
			s := "struct{int x;}"
			for range 200 {
				s = "struct{" + s + ";}"
			}
			return s + " z; int main(){" + strings.Repeat("z.nothing;", 20_000) + "}"
		}(),
		"arrays":           "int a" + strings.Repeat("[2]", 60) + "={1}" + end,
		"huge array":       "char a[1L<<40]={1}" + end,
		"spread":           "char a[]={[1000000000]=1}" + end,
		"filled":           "char a[]={" + strings.Repeat("[0 ... 30000000]=1,", 1000) + "}" + end,
		"tables":           alike(4000, "int a@[1000000]={[999999]=1};\n") + "int main(){return 0;}",
		"read only tables": alike(4000, "const int a@[1000000]={0};\n") + "int main(){return 0;}",
		"many values":      "int a[]={" + strings.Repeat("1,", 1_000_000) + "}" + end,
		"many texts here":  "char *a[]={" + strings.Repeat(`"abc",`, 500_000) + "}" + end,
		"cases to the end": "int main(){switch(1L){case 9223372036854775800 ... 9223372036854775807: return 1;}}",
		"cases":            "int main(){switch(1){" + alike(200_000, "case @:;") + "}}",
		"many ranges":      "int main(){switch(1){" + alike(20_000, "case @000 ... @999:;") + "}}",
		"halves":           "int main(){double x=1;return " + nest(200, "__builtin_isunordered(x,", "x", ")") + ";}",
		"defaults":         "int main(){int x=1;return " + strings.Repeat("x?:", 3000) + "1;}",
		"nested defaults":  "int main(){int x=1;return " + nest(200, "(x+", "1", "?:x)") + ";}",
		"nested sizes":     "int main(){int x=1;return " + nest(5000, "sizeof(", "x", ")") + ";}",
		"types of types":   "int main(){int x=1;" + nest(200, "typeof(", "x", ")") + " y;}",
		"blocks":           "int main(){return " + nest(200, "({int a=", "1", ";a;})") + ";}",
		"variables":        "int main(){" + alike(100_000, "int a@=@;") + "}",
		"labels":           "int main(){" + alike(100_000, "l@:goto l@;") + "}",
		"unknown labels":   "int main(){" + alike(50_000, "l@:;goto k@;") + "}",
		"functions":        alike(50_000, "int f@(){return @;}\n") + end[1:],
		"pointers": "int*p0;" + func() string {
			var b strings.Builder
			for i := range 100_000 {
				fmt.Fprintf(&b, "extern void*q%d;void*q%d=&q%d;", i+1, i, i+1)
			}
			return b.String()
		}() + "void*q100000" + end,
		"enumeration": "enum{" + alike(300_000, "e@,") + "}" + end,
		"characters":  "int main(){" + strings.Repeat("'"+strings.Repeat("a", 30_000)+"';", 100) + "}",
		"numbers":     "int main(){" + strings.Repeat(strings.Repeat("1", 60_000)+";", 60) + "}",
		"comments":    strings.Repeat("/*", 2_000_000),
		"continued":   strings.Repeat("a\\\n", 1_000_000),
		"formats":     "#include <stdio.h>\nint main(){printf(\"" + strings.Repeat("%s", 100_000) + "\");}",
		"long format": "#include <stdio.h>\n#define S " + text + "\nint main(){" + strings.Repeat("printf(S \"%s\",1);", 1000) + "}",
		"twice":       alike(50_000, "int f@(){return 1;}int f@(){return 2;}\n"),
		"warnings":    "int main(){" + alike(30_000, "int a@;if(a@=1);") + "}",
	}
}

// compiles does all that gcc does with a source, and what -E does.
func compiles(ctx context.Context, src string) {
	open := func(name string) (string, bool) { return src, name == "x.c" }
	c := &Compile{Open: open, UTF8: true, All: true, Extra: true, Pedantic: true, Ctx: ctx}
	u := c.Read(Source{Name: "x.c", Text: src})
	if !u.Bad {
		_, _, _, _ = Link(ctx, []Unit{u, u}, nil, false) // all is there twice
		if v := Again(ctx, u.Text); !v.Bad {             // the time may end in it
			_, _, _, _ = Link(ctx, []Unit{v}, nil, false)
			_ = v.Names()
		}
	}
	c = &Compile{Open: open, UTF8: true, Ctx: ctx}
	_, _, _, _ = c.Tokens(Source{Name: "x.c", Text: src})
}

// kept compiles each source for somebody who stays two seconds.
func kept(t *testing.T, l map[string]string) {
	t.Helper()
	bomb.Lang{Funcs: slices.Sorted(maps.Keys(l)), Call: func(f string, _ []string) string { return f }, Run: compiles}.Keep(t, func(e string) string { return l[e] }, nil)
}

func TestTheCompilerIsBounded(t *testing.T) { kept(t, sources()) }

// TestSourcesInsideOneAnother makes sources out of parts that a grammar puts inside one another, large ones among them.
func TestSourcesInsideOneAnother(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 3)) //nolint:gosec // the same each time
	parts := map[byte][]string{
		'E': {"1", "x", "s", "a", `"t"`, "S", "L", "(E+E)", "(E,E)", "(E?E:E)", "(E?:E)", "F(E)", "Q(E)", "P(x,E)", "V(E,E)", "f(E,E)", "E[E]", "*(int*)E", "(T)E", "sizeof(E)", "({B E;})", "s.m", "(struct s){E,E}", "__builtin_isunordered(E,E)", "__builtin_choose_expr(E,E,E)", "_Generic(E,int:E,default:E)", "(E&&E)", "-E", "&a[E]", "__builtin_offsetof(struct s,b[E])", "sizeof(T)"},
		'T': {"int", "char*", "struct s", "T*", "typeof(E)", "struct{T q;D}", "union{T q;}", "enum{n=E}", "T(*)(T,T)", "T[E]", "double", "__int128"},
		'D': {"T w;", "T w[E];", "int v:E;", "D D", ""},
		'B': {"E;", "{B B}", "if(E)B else B", "for(;E;)B", "switch(E){case E:B case 1 ... 9:B}", "T w;", "T w=E;", "T w[]={E,E,[E]=E};", "l:B", "goto l;", "return E;", "__asm__(\"E\");", "B B B", "while(E)B"},
	}
	var grow func(b *strings.Builder, s string, left int)
	grow = func(b *strings.Builder, s string, left int) {
		for i := range len(s) {
			l := parts[s[i]]
			switch {
			case l == nil || b.Len() > 200_000:
				b.WriteByte(s[i])
			case left == 0:
				b.WriteString(l[0])
			default:
				grow(b, l[r.IntN(len(l))], left-1)
			}
		}
	}
	const head = "#define F(x) x\n#define Q(x) #x\n#define P(x,y) x##y\n#define V(...) __VA_ARGS__,__VA_ARGS__\n"
	l := map[string]string{}
	for i := range 150 {
		var b strings.Builder
		b.WriteString(head + "#define SS \"" + strings.Repeat("s", 100_000) + "\"\n#define LL " + strings.Repeat("x+", 20_000) + "x\nint x;struct s{int m;char b[1000000];}s;int a[100000];int f();\nint main(){")
		for range 3 {
			grow(&b, "B", 3+r.IntN(12))
		}
		src := strings.NewReplacer("S", "SS", "L", "LL").Replace(b.String()[len(head)+100_020:])
		l[fmt.Sprintf("source %d", i)] = b.String()[:len(head)+100_020] + src + "}"
	}
	kept(t, l)
}
