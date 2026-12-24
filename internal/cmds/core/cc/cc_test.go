package cc

import (
	"context"
	"io/fs"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/testkit/raced"
)

func host(out *strings.Builder, files map[string]string) Host {
	add := func(s string) error { out.WriteString(s); return nil }
	return Host{Out: add, Err: add, In: func() (string, error) { return "typed\n", nil }, Sleep: func(time.Duration) bool { return true }, Now: func() time.Time { return time.Unix(1_800_000_000, 0) },
		Getenv: func(n string) string { return map[string]string{"HOME": "/root"}[n] }, System: func(c string) int { add("<" + c + ">"); return 3 },
		Read: func(n string) (string, error) {
			if s, ok := files[n]; ok {
				return s, nil
			}
			return "", fs.ErrNotExist
		},
		Write: func(n, s string, end bool) error {
			if !end {
				files[n] = ""
			}
			files[n] += s
			return nil
		}, Name: "gpu1", UID: 1000, GID: 1000, PID: 4242, PPID: 4000, CPUs: 8, Args: []string{"./a", "x"}}
}

func run(t testing.TB, src string) (string, int) {
	t.Helper()
	p, err := Parse(src)
	if err != nil {
		return "refused", -1
	}
	var out strings.Builder
	ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
	defer stop()
	st, said := p.Run(ctx, host(&out, map[string]string{"/etc/x": "one\ntwo\n"}))
	return out.String() + said, st
}

// What gcc 13 on Ubuntu 24.04 and the program it made did with each.
func TestPrograms(t *testing.T) {
	const io = "#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n#include <unistd.h>\n"
	for _, c := range []struct {
		src, want string
		status    int
	}{
		{`int main(){puts("x");}`, "x\n", 0},
		{io + `int main(void) { printf("hello %d\n", 6*7); return 0; }`, "hello 42\n", 0},
		{io + `int main(int argc, char **argv) { printf("%d %s %s\n", argc, argv[0], argv[1]); return argc; }`, "2 ./a x\n", 2},
		{io + `int fib(int n) { return n < 2 ? n : fib(n-1) + fib(n-2); } int main() { for (int i = 0; i < 10; i++) printf("%d ", fib(i)); puts(""); }`, "0 1 1 2 3 5 8 13 21 34 \n", 0},
		{io + "#define N 5\nint a[N] = {3, 1, 2};\nint main() { int s = 0, *p = a; while (p < a + N) s += *p++; printf(\"%d %lu %lu\\n\", s, sizeof(a), sizeof(int*)); }", "6 20 8\n", 0},
		{io + `int main() { char b[64]; snprintf(b, sizeof(b), "%s-%05.2f|%-6s|%6x", "pi", 3.14159, "ab", 255); puts(b); strcat(b, "!"); printf("%zu %c\n", strlen(b), b[1]); }`, "pi-03.14|ab    |    ff\n23 i\n", 0},
		{io + `int main() { unsigned u = 0; int i = 2147483647; u--; i++; printf("%u %d %ld\n", u, i, 1L << 40); long x = 7; x /= 2; printf("%ld %f\n", x, 7 / 2.0); }`, "4294967295 -2147483648 1099511627776\n3 3.500000\n", 0},
		{io + `int main() { if (setuid(0) != 0) { perror("setuid"); } printf("%d %d\n", getuid(), getpid()); system("id"); execl("/bin/sh", "sh", "-c", "id; w", NULL); }`, "setuid: Operation not permitted\n1000 4242\n<id><exec '/bin/sh' '-c' 'id; w'>", 3},
		{io + `int main() { FILE *f = fopen("/etc/x", "r"); char l[80]; if (!f) return 1; while (fgets(l, sizeof l, f)) printf("[%s]", l); }`, "[one\n][two\n]", 0},
		{io + `int main() { FILE *f = fopen("/etc/x", "r"); char l[80]; if (!f) return 1; while (fgets(l, sizeof(l), f) != NULL) printf("> %s", l); fclose(f); f = fopen("/etc/no", "r"); if (f == NULL) { perror("fopen"); exit(4); } }`, "> one\n> two\nfopen: No such file or directory\n", 4},
		{io + `int main() { int *p = NULL; printf("before\n"); *p = 1; }`, "before\nSegmentation fault (core dumped)", 139},
		{io + `int main() { int z = 0; return 1 / z; }`, "Floating point exception (core dumped)", 136},
		{io + `int f(int n) { return f(n + 1); } int main() { return f(0); }`, "Segmentation fault (core dumped)", 139},
		{io + `int main() { double *d = malloc(4 * sizeof(double)); d[1] = 0.5; d[1] *= 3; printf("%.1f\n", d[1]); free(d); switch (2) { case 1: puts("a"); case 2: puts("b"); case 3: puts("c"); break; default: puts("d"); } do puts("once"); while (0); }`, "1.5\nb\nc\nonce\n", 0},
		{`struct a { int b; }; int main() { return 0; }`, "refused", -1},
		{"int main() { __asm__(\"nop\"); }", "refused", -1},
	} {
		if got, st := run(t, c.src); got != c.want || st != c.status {
			t.Errorf("%s\ngives %q and %d, want %q and %d", strings.TrimPrefix(c.src, io), got, st, c.want, c.status)
		}
	}
}

// A program that never ends goes on until its process is killed, and one that nests for ever is refused.
func TestBounds(t *testing.T) {
	for _, src := range []string{"int main() { for (;;) ; }", "int main() { while (1) malloc(100000); }", "int main() {" + strings.Repeat("{", 5000), "int main() { return " + strings.Repeat("(", 5000) + "1", "int main() { return " + strings.Repeat("-", 50000) + "1; }",
		"int main() { char b[199999]; int i; for (i = 0; i < 199998; i++) b[i] = 65; b[i] = 0; while (1) printf(\"%s\", b); }"} {
		p, err := Parse(src)
		if err != nil {
			continue
		}
		ctx, stop := context.WithTimeout(t.Context(), 300*time.Millisecond)
		h := host(&strings.Builder{}, nil)
		h.Out = func(string) error { return nil }
		start := time.Now()
		p.Run(ctx, h)
		if stop(); time.Since(start) > raced.Limit(3*time.Second) {
			t.Errorf("%.40s took %v", src, time.Since(start))
		}
	}
}

func FuzzParse(f *testing.F) {
	for _, s := range []string{`int main(){puts("x");}`, "#define N 5\nint a[N]={1};int main(int c,char**v){for(int i=0;i<N;i++)a[i]+=i%3?*v[0]:-1;printf(\"%*d%s\",3,a[1],v[0]);return a[2]<<3;}", `int main(){char b[9];switch(1){case 1:strcpy(b,"a");default:sprintf(b,"%5.2f",1e3);}do{b[0]--;}while(b[0]>0);return sizeof(b)/sizeof(b[0]);}`} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, src string) {
		p, err := Parse(src)
		if err != nil {
			return
		}
		ctx, stop := context.WithTimeout(t.Context(), 50*time.Millisecond)
		defer stop()
		h := host(&strings.Builder{}, map[string]string{})
		h.Out = func(string) error { return nil }
		h.Err, h.System = h.Out, func(string) int { return 0 }
		p.Run(ctx, h)
	})
}
