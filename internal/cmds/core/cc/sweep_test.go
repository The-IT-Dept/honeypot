package cc

import (
	"context"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/testkit/bomb"
)

// declared is every function that a header has, with its type and the header.
func declared(t *testing.T) (l map[string]*typ, from map[string]string) {
	t.Helper()
	l, from = map[string]*typ{}, map[string]string{}
	for n := range headers() {
		d := newDiag(t.Context())
		p := &parser{prep: &prep{diag: d, once: map[string]bool{}}, unit: &unit{texts: map[string]*sym{}}}
		p.predefine(nil)
		p.enter("x.c", "#define _GNU_SOURCE\n#include <"+n+">\n", false, place{})
		p.scopes = []*scope{outermost()}
		p.advance()
		for p.tok.kind != eof {
			p.external()
		}
		if d.errors > 0 {
			t.Errorf("%s: %s", n, d.out.String())
		}
		for f, s := range p.scopes[0].names {
			if s.t != nil && s.t.kind == kFunc && s.fn == nil && (from[f] == "" || n < from[f]) {
				l[f], from[f] = s.t, n
			}
		}
	}
	return l, from
}

// Kinds of arguments: large texts, sizes far beyond the memory, paths and small numbers, formats, and many small things.
const (
	large8 = iota
	untouched
	small
	patterns
	many
)

func argument(p *typ, name string, i, how int) string {
	switch {
	case p.floating():
		return []string{"1e300", "-1e300", "0.5", "1.0/0", "3"}[how]
	case p.whole():
		if how != small && strings.Contains(name, "fd") || name == "fildes" {
			return "fd"
		}
		return []string{"8000000", "1L<<40", "1", "-1", "i"}[how]
	case p.kind != kPtr:
		return "*(" + p.bare() + "*)z"
	}
	switch p.of.kind {
	case kFunc:
		return "(void*)order"
	case kPtr:
		return []string{"(void*)few", "(void*)z", "(void*)few", "(void*)few", "(void*)lots"}[how]
	case kStruct:
		switch p.of.rec.tag {
		case "_IO_FILE", "__FILE":
			return []string{"in", "tmp", "tmp", "tmp", "in"}[how]
		case "__dirstream", "__DIR":
			return "dir"
		}
		if strings.Contains(p.bare(), "FILE") {
			return []string{"in", "tmp", "tmp", "tmp", "in"}[how]
		}
		return "(void*)z"
	}
	if p.of.con || i > 0 {
		return []string{"(void*)s", "(void*)u", `(void*)"/usr/bin"`, `(void*)"%8000000d%s%8000000d"`, "(void*)w"}[how]
	}
	return []string{"(void*)o", "(void*)u", "(void*)z", "(void*)o", "(void*)o"}[how]
}

// TestEveryLibraryCallIsBounded calls all that the headers declare 1500 times over, with values that are large in every way
// that the types allow, and keeps what comes back. That takes half an hour, so without BOMB each run has a part of it.
func TestEveryLibraryCallIsBounded(t *testing.T) {
	run := shells(t)
	l, from := declared(t)
	var names []string
	for n := range l {
		if !slices.Contains(strings.Fields("exit _exit _Exit abort quick_exit err errx verr verrx longjmp siglongjmp _longjmp pthread_exit __assert_fail execv execve execvp execvpe execl execlp execle fexecve pause sigsuspend sigwait sleep raise kill killpg fork vfork alarm ualarm setitimer thrd_exit"), n) {
			names = append(names, n)
		}
	}
	slices.Sort(names)
	if _, whole := bomb.Whole(); !whole {
		var some []string
		for i, n := range names {
			if i%25 == 7 {
				some = append(some, n)
			}
		}
		names = some
	}
	call := func(f string, a []string) string {
		how := int(a[0][0] - '0')
		var args []string
		for i, p := range l[f].params {
			args = append(args, argument(p.t, p.name, i, how))
		}
		if l[f].dots {
			args = append(args, "s", "s", "8000000L", "s")
		}
		e := f + "(" + strings.Join(args, ", ") + ")"
		if r := l[f].of; r.whole() || r.kind == kPtr {
			e = "kept[i] = (long)" + e
		}
		return "/*" + f + "*/" + e
	}
	bomb.Lang{Funcs: names, Call: call, Run: func(ctx context.Context, src string) {
		if out := run(ctx, src); strings.Contains(out, "error: ") || strings.HasPrefix(out, "no ") {
			t.Errorf("%s: %s", src, out)
		}
	}}.Keep(t, func(e string) string {
		f, _, _ := strings.Cut(strings.TrimPrefix(e, "/*"), "*/")
		return "#define _GNU_SOURCE\n#include <" + from[f] + `>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <dirent.h>
static int order(const void *a, const void *b) { return a < b; }
long kept[1500];
int main() {
	char *s = malloc(8000001), *o = malloc(40000000), *u = malloc(1L<<41), z[8192] = {0};
	memset(s, 'a', 8000000); s[8000000] = 0;
	char *w = malloc(3000001); for (int i = 0; i < 3000000; i += 2) w[i] = '%', w[i+1] = 's'; w[3000000] = 0;
	char **few = calloc(101, 8), **lots = calloc(100001, 8);
	for (int i = 0; i < 100; i++) few[i] = s;
	for (int i = 0; i < 100000; i++) lots[i] = "small";
	FILE *in = fmemopen(s, 8000000, "r"), *tmp = tmpfile(); fputs("a line\n1 2 3\n", tmp); rewind(tmp);
	int fd = open("/tmp/sweep", O_RDWR|O_CREAT|O_TRUNC, 0600); DIR *dir = opendir("/usr/bin");
	for (long i = 0; i < 1500; i++) { ` + e + `; }
	return 0;
}`
	}, []string{"0"}, []string{"1"}, []string{"2"}, []string{"3"}, []string{"4"})
}

// TestStatementsKeepLittle does each of these 1500 times and keeps what comes of it: copies of 8 MB, small things without
// end, processes and threads that share memory. Without BOMB it is a quarter of them.
func TestStatementsKeepLittle(t *testing.T) {
	run := shells(t)
	forms := map[string]string{
		"struct_copy":      "struct big *x = malloc(sizeof *x); *x = *y; kept[i] = (long)x;",
		"struct_argument":  "kept[i] = by(*z);",
		"struct_result":    "struct half *x = malloc(sizeof *x); *x = back(); kept[i] = (long)x;",
		"struct_literal":   "struct big *x = malloc(sizeof *x); *x = (struct big){{1, [7999999] = 2}}; kept[i] = (long)x;",
		"struct_untouched": "struct endless *x = malloc(sizeof *x), *v = malloc(sizeof *x); *x = *v; kept[i] = (long)x;",
		"vla":              "{ char v[4000000]; memset(v, i, sizeof v); int n = 4000000; char w[n]; memset(w, i, n); kept[i] = v[i] + w[i]; }",
		"alloca":           "{ char *v = __builtin_alloca(7000000); memset(v, i, 7000000); kept[i] = v[3]; }",
		"alloca_kept":      "kept[i] = (long)memset(__builtin_alloca(100000), i, 100000);",
		"recursion":        "kept[i] = deep(100000);",
		"memset":           "kept[i] = (long)memset(malloc(8000000), i, 8000000);",
		"memset_and_one":   "{ char *v = memset(malloc(8000000), i, 8000000); for (long k = 0; k < 8000000; k += 4096) v[k]++; kept[i] = (long)v; }",
		"memcpy":           "kept[i] = (long)memcpy(malloc(8000000), y, 8000000);",
		"memmove":          "memmove((char *)y + 1, y, 7999999);",
		"calloc":           "kept[i] = (long)calloc(1000000, 8); *(char *)(kept[i] + 5000000) = 1;",
		"calloc_small":     "for (int k = 0; k < 1000; k++) *(long *)calloc(1, 8) = k;",
		"realloc":          "s = realloc(s, 9000000 + i * 100000); s[8999999 + i * 100000] = 1;",
		"free":             "for (int k = 0; k < 1000; k++) { char *v = malloc(k * 300); v[k * 299] = 1; free(v); }",
		"strdup":           "kept[i] = (long)strdup(s);",
		"asprintf":         "{ char *v; asprintf(&v, \"%s%s\", s, s); kept[i] = (long)v; }",
		"asprintf_width":   "{ char *v; asprintf(&v, \"%0*d%-*d%.*f\", 5000000, 1, 5000000, 2, 5000000, 3.0); kept[i] = (long)v; }",
		"snprintf":         "kept[i] = snprintf(0, 0, \"%s%15000000s\", s, \"\");",
		"wide_print":       "{ static int w[2000001]; if (!i) for (int k = 0; k < 2000000; k++) w[k] = 0x20ac; kept[i] = snprintf(0, 0, \"%ls\", w); }",
		"printf_many":      "printf(w, 1, 2, 3, 4, 5, 6, 7, 8);",
		"scanf":            "{ char *v; kept[i] = sscanf(s, \"%ms\", &v); kept[i] = (long)v; }",
		"scanf_number":     "{ static char d[5000001]; if (!i) memset(d, '0', 5000000); long v; kept[i] = sscanf(d, \"%ld\", &v); double f; sscanf(d, \"%lf\", &f); }",
		"open_memstream":   "{ char *v; size_t n; FILE *f = open_memstream(&v, &n); fputs(s, f); fflush(f); kept[i] = (long)f; }",
		"memstream_small":  "{ static char *v[1500]; static size_t n; for (int k = 0; k < 100; k++) kept[i] = (long)open_memstream(&v[i], &n); }",
		"fmemopen_write":   "{ FILE *f = fmemopen(0, 8000000, \"w+\"); fputs(s, f); kept[i] = (long)f; }",
		"fmemopen_read":    "{ FILE *f = fmemopen(s, 8000000, \"r\"); kept[i] = getc(f); ungetc('b', f); }",
		"fmemopen_huge":    "{ FILE *f = fmemopen(malloc(3L<<36), 3L<<36, \"r\"); kept[i] = getc(f); }",
		"getline":          "{ FILE *f = fmemopen(s, 8000000, \"r\"); char *v = 0; size_t n = 0; getline(&v, &n, f); kept[i] = (long)v; }",
		"setvbuf":          "{ FILE *f = tmpfile(); setvbuf(f, 0, _IOFBF, 1<<20); fwrite(s, 1, 1000000, f); kept[i] = (long)f; }",
		"tmpfile":          "{ FILE *f = tmpfile(); fputs(s, f); fflush(f); kept[i] = (long)f; }",
		"fwrite_huge":      "kept[i] = fwrite(malloc(1L<<40), 1, 1L<<40, stdout);",
		"write":            "kept[i] = write(1, s, 8000000);",
		"writev":           "{ struct iovec v[1000]; for (int k = 0; k < 1000; k++) v[k] = (struct iovec){s, 8000000}; kept[i] = writev(1, v, 1000); }",
		"sendmsg":          "{ int p[2]; socketpair(AF_UNIX, SOCK_STREAM, 0, p); fcntl(p[0], F_SETFL, O_NONBLOCK); struct iovec v[1000]; for (int k = 0; k < 1000; k++) v[k] = (struct iovec){s, 8000000}; struct msghdr h = {0}; h.msg_iov = v; h.msg_iovlen = 1000; kept[i] = sendmsg(p[0], &h, 0); }",
		"pipe":             "{ int p[2]; pipe(p); fcntl(p[1], F_SETFL, O_NONBLOCK); kept[i] = write(p[1], s, 8000000); }",
		"pairs":            "{ int p[2]; if (!socketpair(AF_UNIX, SOCK_STREAM, 0, p)) { fcntl(p[0], F_SETFL, O_NONBLOCK); fcntl(p[1], F_SETFL, O_NONBLOCK); write(p[0], s, 200000); kept[i] = write(p[1], s, 200000); } else if (!fork()) pause(); else for (int k = 3; k < 1024; k++) close(k); }",
		"datagrams":        "{ struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(2000 + i), .sin_addr = {htonl(0x7f000001)}}; int f = socket(AF_INET, SOCK_DGRAM, 0); if (f < 0) { if (!fork()) pause(); for (int k = 3; k < 1024; k++) close(k); } bind(f, (void *)&a, sizeof a); for (int k = 0; k < 64; k++) kept[i] = sendto(f, s, 65507, 0, (void *)&a, sizeof a); }",
		"setenv":           "{ char n[20]; sprintf(n, \"A%ld\", i); setenv(n, s, 1); localtime(&kept[0]); kept[i] = system(\"true\"); }",
		"setenv_small":     "for (int k = 0; k < 100; k++) { char n[20]; sprintf(n, \"A%ld_%d\", i, k); setenv(n, \"a\", 1); }",
		"system":           "kept[i] = system(s);",
		"popen":            "kept[i] = (long)popen(\"sleep 100\", \"r\");",
		"popen_long":       "kept[i] = (long)popen(s, \"r\");",
		"exec":             "{ char **v = calloc(10000, 8); for (int k = 0; k < 9999; k++) v[k] = s; kept[i] = execv(\"/bin/echo\", v); }",
		"spawn":            "{ char *v[] = {\"sleep\", \"100\", s, 0}; pid_t p; kept[i] = posix_spawn(&p, \"/usr/bin/sleep\", 0, 0, v, v); }",
		"spawn_args":       "{ static char *v[1900], a[100001]; if (!v[0]) { memset(a, 'a', 100000); v[0] = \"sh\", v[1] = \"-c\", v[2] = \"sleep 100\"; for (int k = 3; k < 20; k++) v[k] = a; } pid_t p; kept[i] = posix_spawn(&p, \"/bin/sh\", 0, 0, v, v + 19); }",
		"spawn_many_args":  "{ static char *v[200002]; if (!v[0]) { v[0] = \"sh\", v[1] = \"-c\", v[2] = \"sleep 100\"; for (int k = 3; k < 200000; k++) v[k] = \"\"; } pid_t p; kept[i] = posix_spawn(&p, \"/bin/sh\", 0, 0, v, v + 200001); }",
		"map":              "{ char *v = mmap(0, 8000000, 3, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0); memset(v, 1, 8000000); v[1] = 2; kept[i] = (long)v; }",
		"map_shared":       "{ char *v = mmap(0, 8000000, 3, MAP_SHARED|MAP_ANONYMOUS, -1, 0); memset(v, 1, 8000000); kept[i] = (long)v; }",
		"map_and_unmap":    "{ char *v = mmap(0, 8000000, 3, MAP_SHARED|MAP_ANONYMOUS, -1, 0); memset(v, 1, 8000000); munmap(v, 8000000); }",
		"map_file":         "{ int f = open(\"/usr/bin/python3.12\", 0); kept[i] = (long)mmap(0, 1L<<30, 3, MAP_PRIVATE, f, 0); close(f); }",
		"map_small":        "for (int k = 0; k < 100; k++) mmap(0, 4096, 3, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);",
		"protect":          "{ static char *v; if (!v) v = mmap(0, 1L<<40, 3, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0); for (int k = 0; k < 100; k++) mprotect(v + (i * 200 + 2 * k) * 4096, 4096, 1); }",
		"brk":              "{ char *v = sbrk(8000000); memset(v, 1, 8000000); }",
		"fork":             "if (!fork()) { memset(s, i, 8000000); s[0]++; pause(); }",
		"fork_shared":      "{ static char *v; if (!v) v = mmap(0, 1<<30, 3, MAP_SHARED|MAP_ANONYMOUS, -1, 0); if (!fork()) { for (long k = 0; k < 100; k++) v[(i * 100 + k) * 4096] = 1; pause(); } }",
		"fork_heirs":       "if (fork()) _exit(0); memset(malloc(8000000), i, 8000000);",
		"thread":           "{ pthread_t p; kept[i] = pthread_create(&p, 0, runs, (void *)7000000); }",
		"thread_ends":      "{ pthread_t p; kept[i] = pthread_create(&p, 0, ends, (void *)7000000); pthread_detach(p); usleep(500); }",
		"thread_joined":    "{ pthread_t p; if (!(kept[i] = pthread_create(&p, 0, ends, (void *)7000000))) pthread_join(p, 0); }",
		"thread_reads":     "{ pthread_t p; kept[i] = pthread_create(&p, 0, reads, 0); }",
		"opendir":          "kept[i] = (long)opendir(\"/usr/bin\");",
		"scandir":          "{ struct dirent **v; kept[i] = scandir(\"/usr/bin\", &v, 0, alphasort); }",
		"glob":             "{ static glob_t g; kept[i] = glob(\"/usr/*/*\", GLOB_APPEND, 0, &g); }",
		"wordexp":          "{ wordexp_t e; kept[i] = wordexp(\"/usr/bin/* /etc/*\", &e, 0); }",
		"regcomp":          "{ regex_t *r = malloc(sizeof *r); kept[i] = regcomp(r, \"((a?){25}){60}\", REG_EXTENDED); regexec(r, s, 0, 0, 0); }",
		"regcomp_long":     "{ regex_t *r = malloc(sizeof *r); kept[i] = regcomp(r, s, REG_EXTENDED); }",
		"mbstowcs":         "{ wchar_t *v = malloc(32000004); kept[i] = mbstowcs(v, s, 8000001); }",
		"qsort":            "qsort(y, 2000000, 4, order);",
		"strtok":           "for (char *v = strtok(strdup(w), \"s\"); v; v = strtok(0, \"s\")) kept[i]++;",
		"strftime":         "{ time_t n = 0; char *v = malloc(16000000); kept[i] = strftime(v, 16000000, w, gmtime(&n)); }",
		"specific":         "{ pthread_key_t k; for (int n = 0; n < 100; n++) { pthread_key_create(&k, 0); pthread_setspecific(k, s); } }",
		"title":            "prctl(PR_SET_NAME, s, 0, 0, 0); syslog(1, \"%s%s\", s, s);",
		"message":          "warnx(\"%s\", s); errno = 2; perror(s); psignal(9, s);",
		"asserted":         "if (!fork()) __assert_fail(s, s, 1, s); wait(0);",
		"crypt":            "kept[i] = (long)crypt(s, \"$6$rounds=5000$abc$\");",
		"sockets":          "kept[i] = socket(AF_INET, SOCK_STREAM, 0); dup(kept[i]);",
		"hosts":            "{ struct addrinfo *v; kept[i] = getaddrinfo(s, s, 0, &v); kept[i] = (long)gethostbyname(s); }",
		"wide_int":         "{ static __int128 v = 3; v = v * v / 7 + 1; kept[i] = v; }",
		"atomics":          "for (int k = 0; k < 10000; k++) __atomic_add_fetch(&kept[i], 1, 5);",
		"signals":          "signal(SIGUSR1, handler); raise(SIGUSR1);",
	}
	names := slices.Sorted(maps.Keys(forms))
	if _, whole := bomb.Whole(); !whole {
		var some []string
		for i, n := range names {
			if i%4 == 1 {
				some = append(some, n)
			}
		}
		names = some
	}
	bomb.Lang{Funcs: names, Call: func(f string, _ []string) string { return f }, Run: func(ctx context.Context, src string) {
		if out := run(ctx, src); strings.Contains(out, "error: ") || strings.HasPrefix(out, "no ") {
			t.Errorf("%s: %.300s", src[len(src)-300:], out)
		} else if _, told := bomb.Whole(); told {
			t.Logf("%.60q", out)
		}
	}}.Keep(t, func(f string) string {
		return `#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <dirent.h>
#include <errno.h>
#include <err.h>
#include <glob.h>
#include <netdb.h>
#include <pthread.h>
#include <regex.h>
#include <signal.h>
#include <spawn.h>
#include <syslog.h>
#include <time.h>
#include <wchar.h>
#include <wordexp.h>
#include <crypt.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/wait.h>
struct big { char c[8000000]; }; struct half { char c[3000000]; }; struct endless { char c[1L<<38]; };
struct big *y; struct half *z; long kept[1500]; char *s, *w;
int by(struct half h) { h.c[1]++; return h.c[2]; }
struct half back(void) { struct half h; h.c[5] = 1; return h; }
int deep(int n) { return n ? deep(n - 1) + 1 : 0; }
int order(const void *a, const void *b) { return *(int *)a - *(int *)b; }
void handler(int n) { kept[n]++; }
void *runs(void *n) { char v[(long)n]; memset(v, 1, (long)n); pause(); return 0; }
void *ends(void *n) { char v[(long)n]; memset(v, 1, (long)n); return 0; }
void *reads(void *n) { static int p[2]; if (!p[0]) pipe(p); char *v = malloc(1<<20); read(p[0], v, 1<<20); return 0; }
int main() {
	s = memset(malloc(8000001), 'a', 8000000); s[8000000] = 0;
	w = malloc(3000001); for (int i = 0; i < 3000000; i += 2) w[i] = '%', w[i+1] = 's'; w[3000000] = 0;
	if (` + pick(strings.Contains(f, "printf_many"), "1", "0") + `) w[16] = 0;
	y = calloc(1, sizeof *y); z = calloc(1, sizeof *z);
	for (long i = 0; i < 1500; i++) { ` + forms[f] + ` }
	printf("all %d\n", kept[3] != 0);
	return 0;
}`
	}, nil)
}
