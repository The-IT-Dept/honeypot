package cc

import (
	"context"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/testkit/bomb"
)

const libs = `#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/wait.h>
`

// TestUntouchedMemory has four programs at once read more than any machine has. It is all zeros and costs nothing until
// somebody copies it.
func TestUntouchedMemory(t *testing.T) {
	run := shells(t)
	bomb.Lang{Stays: true, Funcs: []string{
		`long n = 3L<<36; char *p = malloc(n); FILE *f = fmemopen(p, n, "r"); printf("%d", f != 0);`,
		`long n = 1L<<41; char *p = malloc(n); printf("%d", memrchr(p, 65, n) == 0);`,
		`long n = 1L<<41; char *p = malloc(n); printf("%d", memmem(p, n, "needle", 6) == 0);`,
		`long n = 1L<<41; char *p = malloc(n), *q = malloc(n); printf("%d", memmem(p, n, q, n) == p);`,
		`long n = 1L<<41; char *p = malloc(n); fwrite(p, 1, n, stderr);`,
		`long n = 1L<<38; char *p = malloc(n); qsort(p, n / 8, 8, (void *)strcmp);`,
	}, Call: func(f string, _ []string) string { return f }, Run: func(ctx context.Context, src string) {
		var all sync.WaitGroup
		for range 4 {
			all.Go(func() {
				if out := run(ctx, src); strings.Contains(out, "error: ") || strings.HasPrefix(out, "0") {
					t.Errorf("%s: %s", src, out)
				}
			})
		}
		all.Wait()
	}}.Keep(t, func(f string) string { return libs + "int main() { " + f + " return 0; }" }, nil)
}

// TestLongValues is what the library says of values that it takes in parts: those at the edge of a page, or longer than one.
func TestLongValues(t *testing.T) {
	run := shells(t)
	for body, want := range map[string]string{
		// texts over the end of a page
		`memset(s, 'a', 20000); memcpy(s + 4090, "needle", 6); printf("%ld %ld", strstr(s, "needle") - s, (char *)memmem(s, 20000, "needle", 6) - s);`: "4090 4090",
		`memset(s, 'a', 20000); memcpy(s + 8189, "needle", 6); printf("%ld", strcasestr(s, "NEEDLE") - s);`:                                            "8189",
		`memset(s, 'a', 20000); s[4095] = s[4096] = 'b'; printf("%ld %ld", (char *)memrchr(s, 'b', 20000) - s, strrchr(s, 'b') - s);`:                  "4096 4096",
		`memset(s, 'a', 20000); s[12288] = 'c'; printf("%zu %zu %zu", strlen(s), strcspn(s, "c"), strspn(s, "a"));`:                                    "20000 12288 12288",
		`memset(s, 'a', 9000); char *d = strdup(s); d[8999]++; printf("%d %d %d", strcmp(s, d) < 0, strncmp(s, d, 8999), memcmp(s, d, 9001) < 0);`:     "1 0 1",
		`memset(s, 'a', 70000); s[70000] = 0; char *d = malloc(70001); strcpy(d, s); strcat(d + 5, ""); printf("%zu %d", strlen(d), strcmp(d, s));`:    "70000 0",
		`memmove(s + 3, strcpy(s, "abcdefgh"), 9); printf("%s", s);`:                                                                                   "abcabcdefgh",

		// numbers wider than any buffer
		`int n = snprintf(s, 100000, "%05000d|%-5000d|%.3000f|%+.2000e", 42, 7, 0.5, 1.0); printf("%d %c%c%c %c%c %c", n, s[4997], s[4998], s[4999], s[5001], s[5002], s[n - 1]);`: "15012 042 7  0",
		`printf("%d %d %d", snprintf(0, 0, "%1200s", "x"), snprintf(0, 0, "%.1200d", 3), snprintf(0, 0, "%#.1500a", 1.0));`:                                                        "1200 1200 1507",
		`int n = snprintf(s, 10, "%s", "a longer text"); printf("%d %s", n, s);`:                                                                                                   "13 a longer ",
		`printf("%*d|%-*d|%.*s", 5, 1, 5, 2, 2, "abc");`:                                                                                                                           "    1|2    |ab",

		// streams in memory
		`strcpy(s, "one two\nthree"); FILE *f = fmemopen(s, 13, "r+"); int c = getc(f); ungetc('X', f); char w[20]; fscanf(f, "%s", w); fseek(f, 8, SEEK_SET); fputs("T", f); fflush(f); printf("%c %s %ld %c", c, w, ftell(f), s[8]);`: "o Xne 9 T",
		`char *b; size_t n; FILE *f = open_memstream(&b, &n); for (int i = 0; i < 30000; i++) fputc('a' + i % 26, f); fclose(f); printf("%zu %c %zu", n, b[29999], strlen(b));`:                                                         "30000 v 30000",
		`FILE *f = tmpfile(); memset(s, 'z', 99999); s[70000] = '\n'; fputs(s, f); rewind(f); char *l = 0; size_t n = 0; long a = getline(&l, &n, f), b = getline(&l, &n, f); printf("%ld %ld %ld", a, b, (long)getline(&l, &n, f));`:   "70001 29998 -1",

		// reading numbers
		`int a; long b; double d; char w[9]; int n = sscanf("12 -34 5.5e1x yz", "%d %ld %lf%*c %8s", &a, &b, &d, w); printf("%d %d %ld %g %s", n, a, b, d, w);`: "4 12 -34 55 yz",
		`memset(s, '0', 9000); strcpy(s + 9000, "17"); int a = 0; sscanf(s, "%d", &a); printf("%d %ld", a, strtol(s, 0, 10));`:                                  "17 17",
		`struct tm m = {0}; char *e = strptime("2024-02-29 13:14:15 rest", "%F %T", &m); printf("%d %d %d%s", m.tm_mon, m.tm_hour, m.tm_sec, e);`:               "1 13 15 rest",
		`struct tm m = {.tm_year = 124, .tm_mday = 3, .tm_hour = 9}; char b[40]; printf("%zu %s", strftime(b, 40, "%Y-%m-%d %T", &m), b);`:                      "19 2024-01-03 09:00:00",

		// memory that programs share, or do not
		`int *v = mmap(0, 8192, 3, MAP_SHARED|MAP_ANONYMOUS, -1, 0); s[0] = 'a'; if (!fork()) { v[1500] = 7; s[0] = 'b'; _exit(0); } wait(0); printf("%d %c", v[1500], s[0]);`: "7 a",
	} {
		if out := run(t.Context(), libs+"char s[100001]; int main() { "+body+" return 0; }"); out != want {
			t.Errorf("%s\n got %q\nwant %q", body, out, want)
		}
	}
}

// TestNothingStaysBehind looks at what is still charged when programs have ended that left something unread, unwaited for or
// open: a source whose memory never comes back can run nothing any more.
func TestNothingStaysBehind(t *testing.T) {
	d, _, stop := testkit.Deps()
	defer stop()
	run := shellsOf(d)
	for _, body := range []string{
		`struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(2000), .sin_addr = {htonl(0x7f000001)}}; int f = socket(AF_INET, SOCK_DGRAM, 0); bind(f, (void *)&a, sizeof a); puts(sendto(f, s, 60000, 0, (void *)&a, sizeof a) == 60000 ? "sent" : "not");`,
		`int p[2]; socketpair(AF_UNIX, SOCK_STREAM, 0, p); if (write(p[0], s, 100000) == 100000) puts("sent");`,
		`int p[2]; pipe(p); if (write(p[1], s, 60000) == 60000) puts("sent"); close(p[1]);`,
		`int p[2]; pipe(p); if (!fork()) { write(p[1], s, 60000); _exit(0); } wait(0); if (read(p[0], s, 100) == 100) puts("sent");`,
		`int p[2]; pipe(p); write(p[1], s, 60000); puts("sent"); fflush(0); raise(9);`,
		`FILE *f = tmpfile(); fputs(memset(s, 'a', 100000), f); opendir("/tmp"); popen("cat", "w"); puts("sent");`,
	} {
		if out := run(t.Context(), libs+"#include <arpa/inet.h>\n#include <dirent.h>\n#include <netinet/in.h>\n#include <signal.h>\n#include <sys/socket.h>\nchar s[100001]; int main() { "+body+" return 0; }"); !strings.HasPrefix(out, "sent") {
			t.Errorf("%s: %s", body, out)
		}
		left := int64(1)
		for range 100 {
			if _, left = d.Budget.Used(netip.Addr{}); left == 0 {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if left != 0 {
			t.Errorf("%d bytes are still charged after %s", left, body)
		}
	}
}
