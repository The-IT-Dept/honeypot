/* What of the C library calls back into a program, or is shorter in its own language. */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <getopt.h>
#include <dirent.h>
#include <pwd.h>
#include <grp.h>
#include <shadow.h>
#include <mntent.h>
#include <fcntl.h>
#include <time.h>
#include <signal.h>
#include <glob.h>
#include <wordexp.h>
#include <fnmatch.h>
#include <ftw.h>
#include <netdb.h>
#include <arpa/inet.h>
#include <netinet/ether.h>
#include <net/if.h>
#include <pthread.h>
#include <termios.h>
#include <spawn.h>
#include <sys/sysmacros.h>
#include <sys/mman.h>
#include <sys/ioctl.h>
#include <ctype.h>
#include <wctype.h>
#include <sched.h>
#include <libgen.h>
#include <locale.h>
#include <search.h>
#include <wchar.h>
#undef stdin
#undef stdout
#undef stderr
#undef basename

FILE *stdin, *stdout, *stderr;
char **environ;
char **__environ_first;
char *program_invocation_name, *program_invocation_short_name;
unsigned int error_message_count;
const struct in6_addr in6addr_any, in6addr_loopback = IN6ADDR_LOOPBACK_INIT;
FILE *__std(int);
void __std_at(int, void *);
void __flush(void);
int main(int, char **, char **);

void __start(int argc, char **argv, char **envp) {
	environ = __environ_first = envp;
	__std_at(0, &stdin); __std_at(1, &stdout); __std_at(2, &stderr); __std_at(3, &environ);
	stdin = __std(0); stdout = __std(1); stderr = __std(2);
	program_invocation_name = argc > 0 ? argv[0] : "";
	program_invocation_short_name = __gnu_basename(program_invocation_name);
	exit(main(argc, argv, envp));
}

static struct { void (*plain)(void); void (*with)(int, void *); void *arg; } __ends[1024];
static int __nends;
int atexit(void (*f)(void)) { if (__nends >= 1024) return -1; __ends[__nends++].plain = f; return 0; }
int on_exit(void (*f)(int, void *), void *arg) { if (__nends >= 1024) return -1; __ends[__nends].arg = arg; __ends[__nends++].with = f; return 0; }
void exit(int status) {
	while (__nends > 0) {
		__nends--;
		if (__ends[__nends].plain) __ends[__nends].plain(); else __ends[__nends].with(status, __ends[__nends].arg);
	}
	__flush();
	_exit(status);
}
void quick_exit(int status) { _exit(status); }

static int __by2(const void *a, const void *b, void *f) { return ((__compar_fn_t)f)(a, b); }
static void __merge(char *b, size_t n, size_t s, int (*f)(const void *, const void *, void *), void *arg, char *tmp) {
	if (n <= 1) return;
	size_t n1 = n / 2, n2 = n - n1;
	char *b1 = b, *b2 = b + n1 * s, *t = tmp;
	__merge(b1, n1, s, f, arg, tmp);
	__merge(b2, n2, s, f, arg, tmp);
	while (n1 > 0 && n2 > 0) {
		if (f(b1, b2, arg) <= 0) { memcpy(t, b1, s); b1 += s; n1--; } else { memcpy(t, b2, s); b2 += s; n2--; }
		t += s;
	}
	if (n1 > 0) memcpy(t, b1, n1 * s);
	memcpy(b, tmp, (n - n2) * s);
}
void qsort_r(void *b, size_t n, size_t s, int (*f)(const void *, const void *, void *), void *arg) {
	if (n < 2 || s == 0) return;
	char *tmp = malloc(n * s);
	__merge(b, n, s, f, arg, tmp);
	free(tmp);
}
void qsort(void *b, size_t n, size_t s, __compar_fn_t f) { qsort_r(b, n, s, __by2, (void *)f); }
void *bsearch(const void *key, const void *base, size_t n, size_t s, __compar_fn_t f) {
	size_t l = 0, u = n;
	while (l < u) {
		size_t i = (l + u) / 2;
		const void *p = (const char *)base + i * s;
		int c = f(key, p);
		if (c < 0) u = i; else if (c > 0) l = i + 1; else return (void *)p;
	}
	return 0;
}

char *strtok_r(char *s, const char *d, char **save) {
	if (!s) s = *save;
	if (!s) return 0;
	s += strspn(s, d);
	if (!*s) { *save = s; return 0; }
	char *e = s + strcspn(s, d);
	if (*e) *e++ = 0;
	*save = e;
	return s;
}
static char *__tok;
char *strtok(char *s, const char *d) { return strtok_r(s, d, &__tok); }
char *strsep(char **p, const char *d) {
	char *s = *p;
	if (!s) return 0;
	char *e = s + strcspn(s, d);
	if (*e) { *e = 0; *p = e + 1; } else *p = 0;
	return s;
}
char *__gnu_basename(const char *p) { char *s = strrchr(p, '/'); return s ? s + 1 : (char *)p; }
char *__xpg_basename(char *p) {
	if (!p || !*p) return ".";
	char *e = p + strlen(p) - 1;
	while (e > p && *e == '/') *e-- = 0;
	if (e == p && *e == '/') return p;
	return __gnu_basename(p);
}
char *dirname(char *p) {
	if (!p) return ".";
	char *e = strrchr(p, '/');
	while (e && e != p && !e[1]) { while (e > p && *e == '/') *e-- = 0; e = strrchr(p, '/'); }
	if (!e) return ".";
	while (e > p && e[-1] == '/') e--;
	if (e == p) { p[1] = 0; return p; }
	*e = 0;
	return p;
}
void *memccpy(void *d, const void *s, int c, size_t n) {
	char *t = d; const char *f = s;
	while (n--) if ((*t++ = *f++) == (char)c) return t;
	return 0;
}
size_t strxfrm(char *d, const char *s, size_t n) { return strlcpy(d, s, n); }
int strverscmp(const char *a, const char *b) {
	while (*a && *b) {
		if (*a >= '0' && *a <= '9' && *b >= '0' && *b <= '9') {
			char *x, *y; unsigned long p = strtoul(a, &x, 10), q = strtoul(b, &y, 10);
			if (p != q) return p < q ? -1 : 1;
			a = x; b = y;
		} else { if (*a != *b) return *a - *b; a++; b++; }
	}
	return *a - *b;
}
void swab(const void *a, void *b, ssize_t n) { const char *f = a; char *t = b; for (; n > 1; n -= 2, f += 2, t += 2) { char c = f[0]; t[0] = f[1]; t[1] = c; } }
int toascii(int c) { return c & 127; }
void arc4random_buf(void *p, size_t n) { while (n > 0) { size_t k = n > 256 ? 256 : n; getentropy(p, k); p = (char *)p + k; n -= k; } }

div_t div(int a, int b) { div_t r = { a / b, a % b }; return r; }
ldiv_t ldiv(long a, long b) { ldiv_t r = { a / b, a % b }; return r; }
lldiv_t lldiv(long long a, long long b) { lldiv_t r = { a / b, a % b }; return r; }
static unsigned long __x48 = 0x1234abcd330e;
static unsigned long __next48(void) { return __x48 = (__x48 * 0x5deece66d + 0xb) & 0xffffffffffff; }
void srand48(long s) { __x48 = (unsigned long)(unsigned int)s << 16 | 0x330e; }
double drand48(void) { return __next48() / 281474976710656.0; }
long lrand48(void) { return __next48() >> 17; }
long mrand48(void) { return (int)(__next48() >> 16); }

static size_t __envn(const char *name) { size_t n = strcspn(name, "="); return name[n] || !n ? 0 : n; }
char *getenv(const char *name) {
	size_t n = strlen(name);
	if (environ && n) for (char **e = environ; *e; e++) if (!strncmp(*e, name, n) && (*e)[n] == '=') return *e + n + 1;
	return 0;
}
char *secure_getenv(const char *name) { return getenv(name); }
int unsetenv(const char *name) {
	size_t n = name ? __envn(name) : 0;
	if (!n) { errno = EINVAL; return -1; }
	if (environ) for (char **e = environ; *e;) if (!strncmp(*e, name, n) && (*e)[n] == '=') { char **f = e; do f[0] = f[1]; while (*f++); } else e++;
	return 0;
}
int putenv(char *s) {
	size_t n = strcspn(s, "=");
	if (!s[n]) return unsetenv(s);
	size_t k = 0;
	if (environ) for (; environ[k]; k++) if (!strncmp(environ[k], s, n + 1)) { environ[k] = s; return 0; }
	char **e = malloc((k + 2) * sizeof *e);
	if (k) memcpy(e, environ, k * sizeof *e);
	e[k] = s; e[k + 1] = 0;
	if (environ != __environ_first) free(environ);
	environ = e;
	return 0;
}
int setenv(const char *name, const char *v, int over) {
	size_t n = name ? __envn(name) : 0;
	if (!n) { errno = EINVAL; return -1; }
	if (!over && getenv(name)) return 0;
	char *s = malloc(n + strlen(v) + 2);
	sprintf(s, "%s=%s", name, v);
	return putenv(s);
}
int clearenv(void) { environ = 0; return 0; }

char *optarg;
int optind = 1, opterr = 1, optopt = '?';
static int __optat;
static int __long(int argc, char **argv, const char *s, const struct option *l, int *ix, char *arg, const char *dash) {
	size_t n = strcspn(arg, "=");
	int hit = -1, many = 0;
	for (int i = 0; l[i].name; i++) if (!strncmp(l[i].name, arg, n)) {
		if (strlen(l[i].name) == n) { hit = i; many = 0; break; }
		if (hit < 0) hit = i; else if (l[hit].has_arg != l[i].has_arg || l[hit].flag != l[i].flag || l[hit].val != l[i].val) many = 1;
	}
	int quiet = !opterr || *s == ':';
	if (many) {
		if (!quiet) {
			fprintf(stderr, "%s: option '%s%s' is ambiguous; possibilities:", argv[0], dash, arg);
			for (int i = 0; l[i].name; i++) if (!strncmp(l[i].name, arg, n)) fprintf(stderr, " '%s%s'", dash, l[i].name);
			fprintf(stderr, "\n");
		}
		optind++; optopt = 0;
		return '?';
	}
	if (hit < 0) {
		if (!quiet) fprintf(stderr, "%s: unrecognized option '%s%s'\n", argv[0], dash, arg);
		optind++; optopt = 0;
		return '?';
	}
	optind++;
	if (ix) *ix = hit;
	if (arg[n]) {
		if (!l[hit].has_arg) { if (!quiet) fprintf(stderr, "%s: option '%s%s' doesn't allow an argument\n", argv[0], dash, l[hit].name); optopt = l[hit].val; return '?'; }
		optarg = arg + n + 1;
	} else if (l[hit].has_arg == 1) {
		if (optind >= argc) { if (!quiet) fprintf(stderr, "%s: option '%s%s' requires an argument\n", argv[0], dash, l[hit].name); optopt = l[hit].val; return *s == ':' ? ':' : '?'; }
		optarg = argv[optind++];
	}
	if (l[hit].flag) { *l[hit].flag = l[hit].val; return 0; }
	return l[hit].val;
}
static int __getopt(int argc, char *const *cargv, const char *s, const struct option *l, int *ix, int only) {
	char **argv = (char **)cargv;
	static int first, last; /* the arguments that are no options, which go to the end */
	optarg = 0;
	if (argc < 1) return -1;
	if (optind == 0 || !__optat && first == 0) { if (!optind) optind = 1; first = last = optind; __optat = 0; }
	int order = *s == '+' || getenv("POSIXLY_CORRECT") ? 1 : *s == '-' ? 2 : 0;
	if (*s == '+' || *s == '-') s++;
	int quiet = !opterr || *s == ':';
	if (!__optat) {
		if (last > optind) last = optind;
		if (first > optind) first = optind;
		if (order == 0) {
			if (first != last && last != optind) {
				int a = last - first, b = optind - last;
				char **t = malloc((a + b) * sizeof *t);
				memcpy(t, argv + last, b * sizeof *t); memcpy(t + b, argv + first, a * sizeof *t); memcpy(argv + first, t, (a + b) * sizeof *t);
				free(t);
				first += b; last = optind;
			} else if (last != optind) first = optind;
			while (optind < argc && (argv[optind][0] != '-' || !argv[optind][1])) optind++;
			last = optind;
		}
		if (optind < argc && !strcmp(argv[optind], "--")) {
			optind++;
			if (first != last && last != optind) {
				char *d = argv[optind - 1];
				for (int i = optind - 1; i > first; i--) argv[i] = argv[i - 1];
				argv[first++] = d; last = optind;
			} else if (first == last) first = optind;
			last = argc; optind = argc;
		}
		if (optind >= argc) { if (first != last) optind = first; first = 0; return -1; }
		if (argv[optind][0] != '-' || !argv[optind][1]) {
			if (order == 1) { first = 0; return -1; }
			optarg = argv[optind++];
			return 1;
		}
		if (l && argv[optind][1] == '-') return __long(argc, argv, s, l, ix, argv[optind] + 2, "--");
		if (l && only && (argv[optind][2] || !strchr(s, argv[optind][1]))) return __long(argc, argv, s, l, ix, argv[optind] + 1, "-");
		__optat = 1;
	}
	int c = argv[optind][__optat++];
	int end = !argv[optind][__optat];
	const char *o = strchr(s, c);
	if (!o || c == ':' || c == ';') {
		if (!quiet) fprintf(stderr, "%s: invalid option -- '%c'\n", argv[0], c);
		if (end) { optind++; __optat = 0; }
		optopt = c;
		return '?';
	}
	if (o[1] == ':') {
		if (!end) { optarg = argv[optind] + __optat; optind++; }
		else if (o[2] == ':') optind++;
		else if (++optind >= argc) {
			if (!quiet) fprintf(stderr, "%s: option requires an argument -- '%c'\n", argv[0], c);
			__optat = 0; optopt = c;
			return *s == ':' ? ':' : '?';
		} else optarg = argv[optind++];
		__optat = 0;
	} else if (end) { optind++; __optat = 0; }
	return c;
}
int getopt(int argc, char *const *argv, const char *s) { return __getopt(argc, argv, s, 0, 0, 0); }
int getopt_long(int argc, char *const *argv, const char *s, const struct option *l, int *ix) { return __getopt(argc, argv, s, l, ix, 0); }
int getopt_long_only(int argc, char *const *argv, const char *s, const struct option *l, int *ix) { return __getopt(argc, argv, s, l, ix, 1); }

/* the files of /etc, line after line */
static int __fields(FILE *f, char *b, int n, char **p, int k) {
	while (fgets(b, n, f)) {
		b[strcspn(b, "\n")] = 0;
		if (!*b || *b == '#') continue;
		char *s = b;
		for (int i = 0; i < k; i++) p[i] = s ? strsep(&s, ":") : "";
		return 1;
	}
	return 0;
}
static FILE *__pwf, *__grf, *__spf;
static char __pwb[1024], __grb[4096], __spb[1024];
struct passwd *getpwent(void) {
	static struct passwd r;
	char *p[7];
	if (!__pwf && !(__pwf = fopen("/etc/passwd", "r"))) return 0;
	if (!__fields(__pwf, __pwb, sizeof __pwb, p, 7)) return 0;
	r.pw_name = p[0]; r.pw_passwd = p[1]; r.pw_uid = atoi(p[2]); r.pw_gid = atoi(p[3]); r.pw_gecos = p[4]; r.pw_dir = p[5]; r.pw_shell = p[6];
	return &r;
}
void endpwent(void) { if (__pwf) fclose(__pwf); __pwf = 0; }
void setpwent(void) { endpwent(); }
struct passwd *getpwuid(uid_t u) { struct passwd *r; setpwent(); while ((r = getpwent()) && r->pw_uid != u); endpwent(); if (!r) errno = 0; return r; }
struct passwd *getpwnam(const char *n) { struct passwd *r; setpwent(); while ((r = getpwent()) && strcmp(r->pw_name, n)); endpwent(); if (!r) errno = 0; return r; }
static int __pwcopy(struct passwd *r, struct passwd *to, char *b, size_t n, struct passwd **out) {
	*out = 0;
	if (!r) return 0;
	if (n < sizeof __pwb) return ERANGE;
	memcpy(b, __pwb, sizeof __pwb);
	*to = *r;
	to->pw_name = b + (r->pw_name - __pwb); to->pw_passwd = b + (r->pw_passwd - __pwb); to->pw_gecos = b + (r->pw_gecos - __pwb); to->pw_dir = b + (r->pw_dir - __pwb); to->pw_shell = b + (r->pw_shell - __pwb);
	*out = to;
	return 0;
}
int getpwnam_r(const char *n, struct passwd *to, char *b, size_t k, struct passwd **out) { return __pwcopy(getpwnam(n), to, b, k, out); }
int getpwuid_r(uid_t u, struct passwd *to, char *b, size_t k, struct passwd **out) { return __pwcopy(getpwuid(u), to, b, k, out); }
struct group *getgrent(void) {
	static struct group r;
	static char *mem[128];
	char *p[4], *s;
	int n = 0;
	if (!__grf && !(__grf = fopen("/etc/group", "r"))) return 0;
	if (!__fields(__grf, __grb, sizeof __grb, p, 4)) return 0;
	r.gr_name = p[0]; r.gr_passwd = p[1]; r.gr_gid = atoi(p[2]); r.gr_mem = mem;
	for (s = p[3]; s && *s && n < 127;) mem[n++] = strsep(&s, ",");
	mem[n] = 0;
	return &r;
}
void endgrent(void) { if (__grf) fclose(__grf); __grf = 0; }
void setgrent(void) { endgrent(); }
struct group *getgrgid(gid_t g) { struct group *r; setgrent(); while ((r = getgrent()) && r->gr_gid != g); endgrent(); return r; }
struct group *getgrnam(const char *n) { struct group *r; setgrent(); while ((r = getgrent()) && strcmp(r->gr_name, n)); endgrent(); return r; }
int getgrouplist(const char *u, gid_t g, gid_t *l, int *n) {
	int k = 0; struct group *r;
	if (k++ < *n) l[0] = g;
	setgrent();
	while ((r = getgrent())) for (char **m = r->gr_mem; *m; m++) if (!strcmp(*m, u) && r->gr_gid != g) { if (k < *n) l[k] = r->gr_gid; k++; }
	endgrent();
	int ok = k <= *n;
	*n = k;
	return ok ? k : -1;
}
int group_member(gid_t g) { gid_t l[64]; int n = getgroups(64, l); while (n-- > 0) if (l[n] == g) return 1; return getegid() == g; }
struct spwd *getspent(void) {
	static struct spwd r;
	char *p[9];
	if (!__spf && !(__spf = fopen("/etc/shadow", "r"))) return 0;
	if (!__fields(__spf, __spb, sizeof __spb, p, 9)) return 0;
	r.sp_namp = p[0]; r.sp_pwdp = p[1];
	long *v = &r.sp_lstchg;
	for (int i = 0; i < 6; i++) v[i] = p[i + 2][0] ? atol(p[i + 2]) : -1;
	return &r;
}
void endspent(void) { if (__spf) fclose(__spf); __spf = 0; }
void setspent(void) { endspent(); }
struct spwd *getspnam(const char *n) { struct spwd *r; setspent(); while ((r = getspent()) && strcmp(r->sp_namp, n)); endspent(); return r; }
int getlogin_r(char *b, size_t n) { char *s = getlogin(); if (!s) return errno; if (strlen(s) >= n) return ERANGE; strcpy(b, s); return 0; }
FILE *setmntent(const char *f, const char *m) { return fopen(f, m); }
int endmntent(FILE *f) { if (f) fclose(f); return 1; }
struct mntent *getmntent(FILE *f) {
	static struct mntent r;
	static char b[4096];
	char *s;
	do if (!fgets(b, sizeof b, f)) return 0; while (*b == '#' || *b == '\n');
	r.mnt_fsname = strtok_r(b, " \t\n", &s); r.mnt_dir = strtok_r(0, " \t\n", &s); r.mnt_type = strtok_r(0, " \t\n", &s); r.mnt_opts = strtok_r(0, " \t\n", &s);
	return &r;
}

int fnmatch(const char *p, const char *s, int flags) {
	int fold = flags & FNM_CASEFOLD;
#define __low(c) (fold && (c) >= 'A' && (c) <= 'Z' ? (c) + 32 : (c))
	const char *start = s;
	for (; *p; p++, s++) {
		int lead = *s == '.' && flags & FNM_PERIOD && (s == start || flags & FNM_PATHNAME && s[-1] == '/');
		switch (*p) {
		case '?':
			if (!*s || lead || flags & FNM_PATHNAME && *s == '/') return FNM_NOMATCH;
			break;
		case '*':
			if (lead) return FNM_NOMATCH;
			while (*p == '*') p++;
			if (!*p) return flags & FNM_PATHNAME && strchr(s, '/') ? FNM_NOMATCH : 0;
			for (;; s++) {
				if (!fnmatch(p, s, flags & ~FNM_PERIOD)) return 0;
				if (!*s || flags & FNM_PATHNAME && *s == '/') return FNM_NOMATCH;
			}
		case '[': {
			if (!*s || lead) return FNM_NOMATCH;
			const char *q = p + 1;
			int not = *q == '!' || *q == '^', hit = 0;
			if (not) q++;
			for (int first = 1; *q && (first || *q != ']'); q++, first = 0) {
				if (*q == '\\' && q[1]) q++;
				if (q[1] == '-' && q[2] && q[2] != ']') { if (__low(*s) >= __low(*q) && __low(*s) <= __low(q[2])) hit = 1; q += 2; }
				else if (__low(*q) == __low(*s)) hit = 1;
			}
			if (!*q) { if (*s != '[') return FNM_NOMATCH; break; }
			if (hit == not) return FNM_NOMATCH;
			p = q;
			break;
		}
		case '\\':
			if (p[1] && !(flags & FNM_NOESCAPE)) p++;
		default:
			if (__low(*p) != __low(*s)) return FNM_NOMATCH;
		}
	}
	return *s ? FNM_NOMATCH : 0;
}
static int __strs(const void *a, const void *b) { return strcmp(*(char **)a, *(char **)b); }
static void __found(glob_t *g, const char *s) {
	size_t n = g->gl_offs + g->gl_pathc;
	g->gl_pathv = realloc(g->gl_pathv, (n + 2) * sizeof(char *));
	g->gl_pathv[n] = strdup(s); g->gl_pathv[n + 1] = 0; g->gl_pathc++;
}
static void __glob(const char *dir, const char *pat, int flags, glob_t *g) {
	char part[256], path[4096];
	size_t n = strcspn(pat, "/");
	const char *rest = pat + n;
	if (n >= sizeof part) return;
	memcpy(part, pat, n); part[n] = 0;
	while (*rest == '/') rest++;
	int more = pat[n] == '/';
	if (!strpbrk(part, "*?[")) {
		struct stat st;
		snprintf(path, sizeof path, "%s%s%s", dir, part, more ? "/" : "");
		if (more && *rest) __glob(path, rest, flags, g); else if (!lstat(path, &st)) __found(g, path);
		return;
	}
	DIR *d = opendir(*dir ? dir : ".");
	struct dirent *e;
	if (!d) return;
	while ((e = readdir(d))) if (!fnmatch(part, e->d_name, FNM_PERIOD)) {
		struct stat st;
		snprintf(path, sizeof path, "%s%s%s", dir, e->d_name, more ? "/" : "");
		if (more && *rest) __glob(path, rest, flags, g);
		else if (!stat(path, &st)) { if (flags & GLOB_MARK && S_ISDIR(st.st_mode) && !more) strcat(path, "/"); __found(g, path); }
	}
	closedir(d);
}
int glob(const char *p, int flags, int (*err)(const char *, int), glob_t *g) {
	if (!(flags & GLOB_APPEND)) { g->gl_pathc = 0; g->gl_pathv = 0; if (!(flags & GLOB_DOOFFS)) g->gl_offs = 0; }
	size_t was = g->gl_pathc;
	char path[4096] = "";
	if (*p == '/') { strcpy(path, "/"); while (*p == '/') p++; }
	else if (*p == '~' && flags & GLOB_TILDE) { char *h = getenv("HOME"); snprintf(path, sizeof path, "%s/", h ? h : ""); p += p[1] == '/' ? 2 : 1; }
	__glob(path, p, flags, g);
	if (g->gl_pathc == was) {
		if (flags & GLOB_NOCHECK) { __found(g, p); return 0; }
		return GLOB_NOMATCH;
	}
	if (!(flags & GLOB_NOSORT)) qsort(g->gl_pathv + g->gl_offs + was, g->gl_pathc - was, sizeof(char *), __strs);
	return 0;
}
void globfree(glob_t *g) { for (size_t i = 0; i < g->gl_pathc; i++) free(g->gl_pathv[g->gl_offs + i]); free(g->gl_pathv); g->gl_pathc = 0; g->gl_pathv = 0; }
int wordexp(const char *s, wordexp_t *w, int flags) {
	glob_t g = { 0 };
	char *c = strdup(s), *p, *save;
	for (p = strtok_r(c, " \t\n", &save); p; p = strtok_r(0, " \t\n", &save)) glob(p, GLOB_NOCHECK | GLOB_TILDE | GLOB_APPEND, 0, &g);
	free(c);
	w->we_wordc = g.gl_pathc; w->we_wordv = g.gl_pathv; w->we_offs = 0;
	return 0;
}
void wordfree(wordexp_t *w) { for (size_t i = 0; i < w->we_wordc; i++) free(w->we_wordv[i]); free(w->we_wordv); }
int alphasort(const struct dirent **a, const struct dirent **b) { return strcmp((*a)->d_name, (*b)->d_name); }
int scandir(const char *dir, struct dirent ***out, int (*want)(const struct dirent *), int (*cmp)(const struct dirent **, const struct dirent **)) {
	DIR *d = opendir(dir);
	struct dirent *e, **l = 0;
	int n = 0;
	if (!d) return -1;
	while ((e = readdir(d))) if (!want || want(e)) {
		l = realloc(l, (n + 1) * sizeof *l);
		l[n] = malloc(e->d_reclen + 8);
		memcpy(l[n++], e, e->d_reclen);
	}
	closedir(d);
	if (cmp && n) qsort(l, n, sizeof *l, (__compar_fn_t)cmp);
	*out = l;
	return n;
}
static int __walk(char *path, size_t n, int level, int base, __nftw_func_t f, __ftw_func_t old, int flags) {
	struct stat st;
	struct FTW w = { base, level };
	int r, t;
	if ((flags & FTW_PHYS ? lstat : stat)(path, &st) < 0) t = !(flags & FTW_PHYS) && !lstat(path, &st) ? FTW_SLN : FTW_NS;
	else t = S_ISDIR(st.st_mode) ? (flags & FTW_DEPTH ? FTW_DP : FTW_D) : S_ISLNK(st.st_mode) ? FTW_SL : FTW_F;
	DIR *d = t == FTW_D || t == FTW_DP ? opendir(path) : 0;
	if ((t == FTW_D || t == FTW_DP) && !d) t = FTW_DNR;
	if (t != FTW_DP && (r = old ? old(path, &st, t) : f(path, &st, t, &w))) { if (d) closedir(d); return r; }
	if (!d) return 0;
	struct dirent *e;
	while ((e = readdir(d))) {
		if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
		size_t k = n;
		if (n + strlen(e->d_name) + 2 > 4096) continue;
		if (path[n - 1] != '/') path[k++] = '/';
		strcpy(path + k, e->d_name);
		if ((r = __walk(path, k + strlen(e->d_name), level + 1, k, f, old, flags))) { closedir(d); return r; }
		path[n] = 0;
	}
	closedir(d);
	return t == FTW_DP ? f(path, &st, t, &w) : 0;
}
int nftw(const char *dir, __nftw_func_t f, int fds, int flags) {
	char path[4097];
	strlcpy(path, dir, sizeof path);
	size_t n = strlen(path);
	while (n > 1 && path[n - 1] == '/') path[--n] = 0;
	return __walk(path, n, 0, __gnu_basename(path) - path, f, 0, flags);
}
int ftw(const char *dir, __ftw_func_t f, int fds) {
	char path[4097];
	strlcpy(path, dir, sizeof path);
	return __walk(path, strlen(path), 0, 0, 0, f, 0);
}

int sigemptyset(sigset_t *s) { memset(s, 0, sizeof *s); return 0; }
int sigfillset(sigset_t *s) { memset(s, 0xff, sizeof *s); return 0; }
int sigaddset(sigset_t *s, int n) { if (n < 1 || n > 64) { errno = EINVAL; return -1; } s->__val[0] |= 1UL << (n - 1); return 0; }
int sigdelset(sigset_t *s, int n) { if (n < 1 || n > 64) { errno = EINVAL; return -1; } s->__val[0] &= ~(1UL << (n - 1)); return 0; }
int sigismember(const sigset_t *s, int n) { return n > 0 && n < 65 && s->__val[0] >> (n - 1) & 1; }
void psignal(int n, const char *s) { fprintf(stderr, "%s%s%s\n", s ? s : "", s && *s ? ": " : "", strsignal(n)); }
void cfmakeraw(struct termios *t) {
	t->c_iflag &= ~(IGNBRK | BRKINT | PARMRK | ISTRIP | INLCR | IGNCR | ICRNL | IXON); t->c_oflag &= ~OPOST;
	t->c_lflag &= ~(ECHO | ECHONL | ICANON | ISIG | IEXTEN); t->c_cflag = (t->c_cflag & ~(CSIZE | PARENB)) | CS8; t->c_cc[VMIN] = 1; t->c_cc[VTIME] = 0;
}
int cfsetispeed(struct termios *t, speed_t s) { t->c_ispeed = s; return 0; }
int cfsetospeed(struct termios *t, speed_t s) { t->c_ospeed = s; return 0; }
speed_t cfgetispeed(const struct termios *t) { return t->c_ispeed; }
speed_t cfgetospeed(const struct termios *t) { return t->c_ospeed; }
int daemon(int here, int loud) {
	pid_t p = fork();
	if (p < 0) return -1;
	if (p) _exit(0);
	setsid();
	if (!here) (void)!chdir("/");
	if (!loud) { int f = open("/dev/null", O_RDWR); if (f >= 0) { dup2(f, 0); dup2(f, 1); dup2(f, 2); if (f > 2) close(f); } }
	return 0;
}
int pthread_once(pthread_once_t *o, void (*f)(void)) { if (!*o) { *o = 1; f(); } return 0; }
int __cpu_count(const cpu_set_t *s) { int n = 0; for (int i = 0; i < 16; i++) n += __builtin_popcountl(s->__bits[i]); return n; }
int sched_get_priority_max(int p) { return p == SCHED_FIFO || p == SCHED_RR ? 99 : 0; }
int sched_get_priority_min(int p) { return p == SCHED_FIFO || p == SCHED_RR ? 1 : 0; }
char *canonicalize_file_name(const char *p) { return realpath(p, 0); }
int getdtablesize(void) { return sysconf(_SC_OPEN_MAX); }
long pathconf(const char *p, int n) { return n == _PC_NAME_MAX ? 255 : n == _PC_PATH_MAX ? 4096 : n == _PC_PIPE_BUF ? 4096 : 127; }
char *ctermid(char *s) { static char b[16]; if (!s) s = b; return strcpy(s, "/dev/tty"); }
int mincore(void *p, size_t n, unsigned char *v) { memset(v, 1, (n + 4095) / 4096); return 0; }
int msync(void *p, size_t n, int f) { return 0; }

void herror(const char *s) { fprintf(stderr, "%s%s%s\n", s ? s : "", s && *s ? ": " : "", hstrerror(h_errno)); }
const char *hstrerror(int e) { return e == 0 ? "Resolver Error 0 (no error)" : e == 1 ? "Unknown host" : e == 2 ? "Host name lookup failure" : e == 3 ? "Unknown server error" : e == 4 ? "No address associated with name" : "Unknown resolver error"; }
struct hostent *gethostbyname2(const char *n, int af) { return gethostbyname(n); }
struct hostent *gethostbyaddr(const void *a, socklen_t n, int af) {
	static struct hostent h; static char name[256]; static struct in_addr at; static char *l[2], *none[1];
	struct sockaddr_in s = { AF_INET };
	if (af != AF_INET || n != 4) return 0;
	memcpy(&s.sin_addr, a, 4);
	at = s.sin_addr;
	if (getnameinfo((struct sockaddr *)&s, sizeof s, name, sizeof name, 0, 0, NI_NAMEREQD)) { h_errno = HOST_NOT_FOUND; return 0; }
	h.h_name = name; h.h_aliases = none; h.h_addrtype = af; h.h_length = 4; h.h_addr_list = l; l[0] = (char *)&at;
	return &h;
}
static struct servent *__service(const char *name, int port, const char *proto) {
	static struct servent r; static char b[256]; static char *none[1];
	FILE *f = fopen("/etc/services", "r");
	if (!f) return 0;
	while (fgets(b, sizeof b, f)) {
		char *s, *n = strtok_r(b, " \t\n", &s), *p = strtok_r(0, " \t\n", &s);
		if (!n || *n == '#' || !p) continue;
		char *q = strchr(p, '/');
		if (!q) continue;
		*q++ = 0;
		if ((name ? strcmp(n, name) : atoi(p) != port) || (proto && strcmp(q, proto))) continue;
		fclose(f);
		r.s_name = n; r.s_aliases = none; r.s_port = htons(atoi(p)); r.s_proto = q;
		return &r;
	}
	fclose(f);
	return 0;
}
struct servent *getservbyname(const char *n, const char *p) { return __service(n, 0, p); }
struct servent *getservbyport(int n, const char *p) { return __service(0, ntohs(n), p); }
static struct protoent *__proto(const char *name, int number) {
	static struct protoent l[] = { { "ip", 0, 0 }, { "icmp", 0, 1 }, { "igmp", 0, 2 }, { "tcp", 0, 6 }, { "udp", 0, 17 }, { "ipv6", 0, 41 }, { "gre", 0, 47 }, { "esp", 0, 50 }, { "ipv6-icmp", 0, 58 }, { "sctp", 0, 132 } };
	static char *none[1];
	for (int i = 0; i < 10; i++) if (name ? !strcmp(l[i].p_name, name) : l[i].p_proto == number) { l[i].p_aliases = none; return &l[i]; }
	return 0;
}
struct protoent *getprotobyname(const char *n) { return __proto(n, 0); }
struct protoent *getprotobynumber(int n) { return __proto(0, n); }
in_addr_t inet_network(const char *s) { return ntohl(inet_addr(s)); }
char *if_indextoname(unsigned int n, char *b) {
	int s = socket(AF_INET, SOCK_DGRAM, 0);
	struct ifreq r = { 0 };
	r.ifr_ifindex = n;
	int e = ioctl(s, SIOCGIFNAME, &r);
	close(s);
	return e < 0 ? 0 : strcpy(b, r.ifr_name);
}
char *ether_ntoa(const struct ether_addr *a) { static char b[18]; const uint8_t *o = a->ether_addr_octet; sprintf(b, "%x:%x:%x:%x:%x:%x", o[0], o[1], o[2], o[3], o[4], o[5]); return b; }

double difftime(time_t a, time_t b) { return (double)(a - b); }
struct tm *gmtime(const time_t *t) { static struct tm r; return gmtime_r(t, &r); }
struct tm *localtime(const time_t *t) { static struct tm r; return localtime_r(t, &r); }
time_t timelocal(struct tm *t) { return mktime(t); }
char *asctime_r(const struct tm *t, char *b) {
	static const char days[] = "SunMonTueWedThuFriSat", months[] = "JanFebMarAprMayJunJulAugSepOctNovDec";
	sprintf(b, "%.3s %.3s%3d %.2d:%.2d:%.2d %d\n", t->tm_wday < 0 || t->tm_wday > 6 ? "???" : days + 3 * t->tm_wday, t->tm_mon < 0 || t->tm_mon > 11 ? "???" : months + 3 * t->tm_mon, t->tm_mday, t->tm_hour, t->tm_min, t->tm_sec, 1900 + t->tm_year);
	return b;
}
char *asctime(const struct tm *t) { static char b[64]; return asctime_r(t, b); }
char *ctime_r(const time_t *t, char *b) { struct tm r; return asctime_r(localtime_r(t, &r), b); }
char *ctime(const time_t *t) { return asctime(localtime(t)); }
int timespec_get(struct timespec *t, int base) { return clock_gettime(CLOCK_REALTIME, t) ? 0 : base; }

struct lconv *localeconv(void) { static struct lconv l = { ".", "", "", "" }; return &l; }
wchar_t *wcscpy(wchar_t *d, const wchar_t *s) { wchar_t *r = d; while ((*d++ = *s++)); return r; }
wchar_t *wcscat(wchar_t *d, const wchar_t *s) { wcscpy(d + wcslen(d), s); return d; }
int wcscmp(const wchar_t *a, const wchar_t *b) { while (*a && *a == *b) a++, b++; return *a < *b ? -1 : *a > *b; }
wchar_t *wcschr(const wchar_t *s, wchar_t c) { for (; *s != c; s++) if (!*s) return 0; return (wchar_t *)s; }
wchar_t *wmemset(wchar_t *s, wchar_t c, size_t n) { for (size_t i = 0; i < n; i++) s[i] = c; return s; }
int iswalpha(wint_t c) { return c < 128 && isalpha(c); }
int iswdigit(wint_t c) { return c < 128 && isdigit(c); }
int iswspace(wint_t c) { return c < 128 && isspace(c); }
wint_t towupper(wint_t c) { return c < 128 ? toupper(c) : c; }
wint_t towlower(wint_t c) { return c < 128 ? tolower(c) : c; }
int mbtowc(wchar_t *w, const char *s, size_t n) { if (!s) return 0; if (w) *w = (unsigned char)*s; return *s != 0; }
size_t wcstombs(char *d, const wchar_t *s, size_t n) {
	size_t k = 0;
	for (; *s; s++) {
		char b[4]; int m = 1; unsigned int c = *s;
		if (c < 0x80) b[0] = c;
		else if (c < 0x800) { b[0] = 0xc0 | c >> 6; b[1] = 0x80 | c & 63; m = 2; }
		else if (c < 0x10000) { b[0] = 0xe0 | c >> 12; b[1] = 0x80 | c >> 6 & 63; b[2] = 0x80 | c & 63; m = 3; }
		else { b[0] = 0xf0 | c >> 18; b[1] = 0x80 | c >> 12 & 63; b[2] = 0x80 | c >> 6 & 63; b[3] = 0x80 | c & 63; m = 4; }
		if (d) { if (k + m > n) return k; memcpy(d + k, b, m); }
		k += m;
	}
	if (d && k < n) d[k] = 0;
	return k;
}

static ENTRY *__table; static size_t __slots, __full;
int hcreate(size_t n) { if (__table) return 0; __slots = n | 7; __full = 0; return (__table = calloc(__slots, sizeof(ENTRY))) != 0; }
void hdestroy(void) { free(__table); __table = 0; }
ENTRY *hsearch(ENTRY e, ACTION a) {
	size_t h = 0;
	for (const char *s = e.key; *s; s++) h = h * 31 + (unsigned char)*s;
	for (size_t i = 0; __table && i < __slots; i++) {
		ENTRY *t = &__table[(h + i) % __slots];
		if (t->key && !strcmp(t->key, e.key)) return t;
		if (!t->key && a == ENTER) { *t = e; return t; }
		if (!t->key) break;
	}
	errno = a == ENTER ? ENOMEM : ESRCH;
	return 0;
}
struct __knot { const void *key; struct __knot *l, *r; };
static struct __knot **__knotOf(const void *k, struct __knot **p, __compar_fn_t f) {
	for (int c; p && *p && (c = f(k, (*p)->key)); ) p = c < 0 ? &(*p)->l : &(*p)->r;
	return p;
}
void *tfind(const void *k, void *const *root, __compar_fn_t f) { struct __knot **p = __knotOf(k, (struct __knot **)root, f); return p ? *p : 0; }
void *tsearch(const void *k, void **root, __compar_fn_t f) {
	struct __knot **p = __knotOf(k, (struct __knot **)root, f);
	if (p && !*p && (*p = calloc(1, sizeof **p))) (*p)->key = k;
	return p ? *p : 0;
}
void *tdelete(const void *k, void **root, __compar_fn_t f) {
	struct __knot **p = __knotOf(k, (struct __knot **)root, f), *n, **q;
	if (!p || !*p) return 0;
	n = *p;
	if (n->l && n->r) {
		for (q = &n->r; (*q)->l; q = &(*q)->l) ;
		n->key = (*q)->key;
		p = q; n = *q;
	}
	*p = n->l ? n->l : n->r;
	free(n);
	return *root ? *root : (void *)root;
}
static void __visit(const struct __knot *n, __action_fn_t f, int d) {
	if (!n->l && !n->r) { f(n, leaf, d); return; }
	f(n, preorder, d);
	if (n->l) __visit(n->l, f, d + 1);
	f(n, postorder, d);
	if (n->r) __visit(n->r, f, d + 1);
	f(n, endorder, d);
}
void twalk(const void *root, __action_fn_t f) { if (root && f) __visit(root, f, 0); }
void tdestroy(void *root, __free_fn_t f) {
	struct __knot *n = root;
	if (!n) return;
	tdestroy(n->l, f); tdestroy(n->r, f);
	f((void *)n->key); free(n);
}
void *lfind(const void *k, const void *base, size_t *n, size_t w, __compar_fn_t f) {
	for (size_t i = 0; i < *n; i++) if (!f(k, (const char *)base + i * w)) return (char *)base + i * w;
	return 0;
}
void *lsearch(const void *k, void *base, size_t *n, size_t w, __compar_fn_t f) {
	void *p = lfind(k, base, n, w, f);
	return p ? p : memcpy((char *)base + (*n)++ * w, k, w);
}
