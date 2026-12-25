package cc

import (
	"context"
	"fmt"
	"io"
	"net/netip"
	"os"
	"runtime/debug"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/cmds/core/unix"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/testkit/bomb"
	"github.com/the-it-dept/honeypot/internal/testkit/raced"
)

func init() {
	shell.Register("/usr/bin/c", func(ctx context.Context, p *shell.Proc) int {
		defer func() {
			if e := recover(); e != nil { // which the shell would take for a crash of the program
				fmt.Fprintf(os.Stderr, "%v\n%s", e, debug.Stack())
				os.Exit(2)
			}
		}()
		src, _ := io.ReadAll(p.Stdin)
		c := &Compile{Quiet: true, Ctx: ctx}
		u := c.Read(Source{Name: "x.c", Text: string(src)})
		if u.Bad {
			_, _ = io.WriteString(p.Stdout, u.Says)
			return 1
		}
		x, missing, _, err := Link(ctx, []Unit{u}, []string{"m", "pthread", "crypt"}, false)
		if err != nil {
			return 137
		}
		if x == nil {
			_, _ = io.WriteString(p.Stdout, "no "+missing[0].Name)
			return 1
		}
		return x.Run(unix.New(ctx, p), Options{Argv: []string{"./a.out"}, Env: p.Environ(), Unknown: func(string) {}})
	})
}

// shells gives what compiles a program and runs it, as somebody who came by.
func shells(t testing.TB) func(ctx context.Context, src string) string {
	t.Helper()
	d, _, stop := testkit.Deps()
	t.Cleanup(stop)
	return shellsOf(d)
}

func shellsOf(d svc.Deps) func(ctx context.Context, src string) string {
	var n atomic.Int32
	return func(ctx context.Context, src string) string {
		n := n.Add(1) // each is somebody else: what an earlier program left running holds memory still
		s := svc.NewSession(d.Bus, "ssh", netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 18, byte(n >> 8), byte(n)}), 4000), 22)
		defer s.End()
		s.Log(event.Event{Kind: event.Login, Data: map[string]any{"accepted": true}}) // a guest has half as much room
		var out strings.Builder
		shell.New(shell.Options{Deps: d, Sess: s, User: "root", Stdin: strings.NewReader(src), Stdout: head{&out}, Stderr: head{&out}}).Run(ctx, "c")
		return out.String()
	}
}

// head keeps the beginning.
type head struct{ b *strings.Builder }

func (h head) Write(b []byte) (int, error) {
	h.b.Write(b[:min(len(b), max(0, 4000-h.b.Len()))])
	return len(b), nil
}

func TestEveryFunctionIsBounded(t *testing.T) {
	run := shells(t)
	var names []string
	_, whole := bomb.Whole()
	for i, n := range natives { // all of them take minutes
		if (whole || i%8 == 0) && !strings.HasPrefix(n.name, "_") && n.name != "fork" && n.name != "vfork" && n.name != "exit" && n.name != "abort" {
			names = append(names, n.name)
		}
	}
	bomb.Lang{
		Values: []string{"s", "s", "p", "f", "w", `"a"`, `"/bin/ls"`, `"r"`, "0", "1", "-1", "3", "300000", "1L<<40", "1L<<62", "&i", "&d", "out", "s+299990", "main"},
		Funcs:  names,
		Call: func(f string, a []string) string {
			for i := range a {
				a[i] = "(long)(" + a[i] + ")"
			}
			return "((long (*)())" + f + ")(" + strings.Join(a, ",") + ")"
		},
		Whole: func(e string) string {
			var decl strings.Builder
			for _, n := range names {
				if strings.Contains(e, n) {
					decl.WriteString("void " + n + "_(); extern void " + n + "();\n")
				}
			}
			return decl.String() + `#undef stdout
void *malloc(unsigned long); void *memset(void *, int, unsigned long); char *strcpy(char *, const char *); void *stdout;
int main(){ long i=0; void *out=stdout; char *s=malloc(300000); memset(s,65,299999); s[299999]=0; char *f=malloc(8001); for(i=0;i<4000;i++){f[2*i]='%';f[2*i+1]='s';} f[8000]=0; char *w=malloc(24010); for(i=0;i<24000;i+=6) strcpy(w+i,"%4096d"); double d=1e300;
char **p=malloc(8*1000); for(i=0;i<999;i++)p[i]=s; p[999]=0; while(1) ` + e + `; }`
		},
		Run: func(ctx context.Context, src string) { run(ctx, src) },
	}.Sweep(t, 1)
}

func TestProgramsAreBounded(t *testing.T) {
	run := shells(t)
	const io = "#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n#include <unistd.h>\n#include <pthread.h>\n#include <sys/mman.h>\n#include <signal.h>\n#include <setjmp.h>\n"
	const s = `char *s=malloc(700000); memset(s,65,699999); s[699999]=0; `
	many := strings.Repeat("s,", 3999) + "s"
	for name, src := range map[string]string{
		"loop":      "int main() { for (;;) ; }",
		"calls":     "int f(int n) { return n < 2 ? n : f(n-1) + f(n-2); } int main() { return f(90); }",
		"malloc":    "int main() { while (1) memset(malloc(1000000), 1, 1000000); }",
		"calloc":    "int main() { while (1) { char *p = calloc(1, 1L<<30); for (long i = 0; i < 1L<<30; i += 4096) p[i] = 1; } }",
		"map":       "int main() { while (1) { char *p = mmap(0, 1L<<40, 3, 34, -1, 0); for (long i = 0; i < 1L<<30; i += 4096) p[i] = 1; } }",
		"maps":      "int main() { while (1) mmap(0, 4096, 3, 34, -1, 0); }",
		"forks":     "int main() { while (1) fork(); }",
		"twins":     "int main() { char *p = malloc(100<<20); memset(p, 1, 100<<20); while (1) { if (!fork()) memset(p, 2, 100<<20); } }",
		"threads":   "void *f(void *x) { pthread_t t; while (1) pthread_create(&t, 0, f, 0); } int main() { f(0); }",
		"stack":     "int f(int n) { int a[1000]; a[n%1000] = n; return f(n+1) + a[3]; } int main() { return f(0); }",
		"alloca":    "int main() { while (1) memset(__builtin_alloca(1<<20), 1, 1<<20); }",
		"printf":    "int main() {" + s + `printf("` + strings.Repeat("%s", 4000) + `",` + many + ");}",
		"sprintf":   "int main() { char *o = malloc(100 << 20); " + s + `while (1) sprintf(o, "` + strings.Repeat("%s", 140) + `",` + many[:279] + ");}",
		"width":     `int main() { while (1) printf("%*d", 2000000000, 1); }`,
		"strlen":    "int main() {" + s + "while(1) { " + strings.Repeat("strlen(s);", 3000) + "}}",
		"memcpy":    "int main() { char *p = malloc(200 << 20); while (1) memcpy(p, p + (100 << 20), 100 << 20); }",
		"exec":      "int main() { int i; " + s + "char **p = malloc(8000); for (i = 0; i < 999; i++) p[i] = s; p[999] = 0; execv(\"/bin/ls\", p); }",
		"files":     `int main() { int i; for (i = 0; ; i++) fopen("/etc/passwd", "r"); }`,
		"writes":    `int main() { char n[40]; ` + s + ` for (int i = 0; ; i++) { sprintf(n, "/tmp/%d", i); FILE *f = fopen(n, "w"); fputs(s, f); fclose(f); } }`,
		"signals":   "void h(int s) { raise(s); } int main() { signal(SIGUSR1, h); raise(SIGUSR1); }",
		"jumps":     "int main() { jmp_buf b; setjmp(b); longjmp(b, 1); }",
		"system":    `int main() { while (1) system("ls -R /"); }`,
		"environ":   `int main() { char n[40]; ` + s + ` for (int i = 0; ; i++) { sprintf(n, "A%d", i); setenv(n, s, 1); } }`,
		"qsort":     "int c(const void *a, const void *b) { return rand() - rand(); } int main() { int *p = malloc(40 << 20); while (1) qsort(p, 10 << 20, 4, c); }",
		"pipes":     "int main() { int p[2]; pipe(p); " + s + " while (1) write(p[1], s, 700000); }",
		"globals":   strings.Repeat("int a[200000];", 4000) + "int main() { return 0; }",
		"globals 2": "char a[1L<<33]; int main() { for (long i = 0; i < 1L<<33; i += 4096) a[i] = 1; }",
		"tables":    "int a[100000000] = { [99999999] = 1 }; int main() { return a[5]; }",
		"range":     "int a[100000000] = { [0 ... 99999999] = 1 }; int main() { return a[5]; }",
		"macro":     `#define S "` + strings.Repeat("a", 100_000) + "\"\nint main() {" + strings.Repeat("puts(S);", 10_000) + "}",
		"laughs":    "#define a b b b b b b b b b b\n#define b c c c c c c c c c c\n#define c d d d d d d d d d d\n#define d e e e e e e e e e e\n#define e f f f f f f f f f f\n#define f g g g g g g g g g g\n#define g h h h h h h h h h h\n#define h x x x x x x x x x x\nint main() { a; }",
		"paste":     "#define C(a,b) a##b\n#define D(a,b) C(a,b)\n#define x0 xxxxxxxxxx\n#define x1 D(D(x0,x0),D(x0,x0))\n#define x2 D(D(x1,x1),D(x1,x1))\n#define x3 D(D(x2,x2),D(x2,x2))\n#define x4 D(D(x3,x3),D(x3,x3))\n#define x5 D(D(x4,x4),D(x4,x4))\n#define x6 D(D(x5,x5),D(x5,x5))\n#define x7 D(D(x6,x6),D(x6,x6))\n#define x8 D(D(x7,x7),D(x7,x7))\n#define x9 D(D(x8,x8),D(x8,x8))\nint x9;",
		"braces":    "int main() {" + strings.Repeat("{", 100_000),
		"parens":    "int main() { return " + strings.Repeat("(", 100_000) + "1",
		"minus":     "int main() { return " + strings.Repeat("- ", 100_000) + "1; }",
		"plus":      "int main() { return 1" + strings.Repeat("+1", 200_000) + "; }",
		"stars":     "int " + strings.Repeat("*", 200_000) + "p; int main() { return 0; }",
		"brackets":  "int a" + strings.Repeat("[1]", 100_000) + "; int main() { return 0; }",
		"structs":   strings.Repeat("struct { ", 50_000) + "int a;",
		"ifs":       strings.Repeat("#if 1\n", 100_000),
		"names":     "int main() { " + strings.Repeat("undeclared + ", 50_000) + "1; }",
		"errors":    strings.Repeat("int x = \"a\"+;\n", 50_000),
		"switch":    "int main() { switch (1) { case 0 ... 2000000000: return 1; } }",
		"text":      `int main() { puts("` + strings.Repeat(`\n`, 500_000) + `"); }`,
	} {
		if !strings.HasPrefix(src, "#") {
			src = io + src
		}
		t.Run(name, func(t *testing.T) {
			bomb.Run(t, name, func(ctx context.Context) {
				if out := run(ctx, src); out != "" {
					t.Logf("%.100q", out)
				}
			})
		})
	}
}

func FuzzProgram(f *testing.F) {
	for _, s := range []string{
		`int main(){puts("x");}`,
		"#define N 5\n#define F(a,...) a##_ #a __VA_ARGS__\nint a[N]={1};int main(int c,char**v){for(int i=0;i<N;i++)a[i]+=i%3?*v[0]:-1;printf(\"%*d%s\",3,a[1],v[0]);return a[2]<<3;}",
		`struct s{int a:3;union{char b[4];float f;};struct s*n;}x={1,{.f=2}};typedef int(*p)(struct s,...);enum{A=4,B};int f(struct s y,...){return y.a+x.b[1];}int main(){p q=f;static char c[]="ab" "c";switch(q(x)){case A:do{c[0]--;}while(c[0]>0);default:goto l;}l:return sizeof(c)/sizeof c[0];}`,
		"#include <stdio.h>\n#if defined(X)||__GNUC__>4\nint main(){char b[9];double d=0x1p3+1e-2f;long long z=7LLU%3;b[0]=d?z:'\\x41';__int128 w=z;w*=w;sprintf(b,\"%5.2f\",d);_Static_assert(1,\"\");return ({int k=b[1];k;})+(int)w;}\n#endif",
		`int main(){void*p=&&a;int v[3][2]={{1},[2]={[1]=5}},n=3,w[n];a:w[1]=*(*(v+2)+1);__asm__("nop");goto*p;}`,
		`int v[3][2]={{1},[2]={[1][1]=4}};struct s{int a:3;union{case A:do{c[0]--;}while(c[0]>0);default:goto l;}l:return sizeof(c)/sizeof c[0];{`,
	} {
		f.Add(s)
	}
	run := shells(f)
	f.Fuzz(func(t *testing.T, src string) {
		start := time.Now()
		ctx, stop := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer stop()
		run(ctx, src)
		if d := time.Since(start); d > raced.Limit(3*time.Second) {
			t.Errorf("it took %v", d)
		}
	})
}
