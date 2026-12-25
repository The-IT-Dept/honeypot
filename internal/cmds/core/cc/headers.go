package cc

import (
	_ "embed"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"
)

//go:embed lib/include.txt
var includeText string

// builtInMacros are those that gcc 13 defines on x86-64 before it reads anything.
//
//go:embed lib/predefined.txt
var builtInMacros string

//go:embed lib/library.c
var libraryText string

//go:embed lib/options.txt
var optionText string

var options = sync.OnceValue(func() map[string]bool {
	m := map[string]bool{}
	for _, o := range strings.Fields(optionText) {
		m[o] = true
	}
	return m
})

// Flag reports whether gcc has an option that begins with -f, -W or -m.
func Flag(a string) bool {
	n, _, eq := strings.Cut(a, "=")
	if eq && options()[n+"="] || !eq && options()[n] {
		return true
	}
	if rest, ok := strings.CutPrefix(n[2:], "no-"); ok {
		return options()[n[:2]+rest] || options()[n[:2]+rest+"="]
	}
	return options()[n[:2]+"no-"+n[2:]] || options()[n] || options()[n+"="]
}

// Nearest is the word of a list that is most like s, as gcc proposes it.
func Nearest(s string, l []string) string { return nearest(s, l, func(int) bool { return true }) }

const libName = "libc.a"

// headers are those of /usr/include that programs ask for.
var headers = sync.OnceValue(func() map[string]string {
	m := map[string]string{}
	for _, s := range strings.Split("\n"+includeText, "\n=== ")[1:] {
		n, text, _ := strings.Cut(s, "\n")
		m[n] = "#pragma once\n" + text + "\n"
	}
	m["assert.h"] = m["assert.h"][len("#pragma once\n"):]
	return m
})

// header is a file of the system's by its name between < and >.
func header(name string) (string, bool) { s, ok := headers()[name]; return s, ok }

// narrow is what gcc -m32 finds of a header. The C library for 32 bits is not installed, and each header asks for a part of it sooner or later.
func narrow(name string) (string, bool) {
	at := func(line int, file string) (string, bool) {
		return strings.Repeat("\n", line-1) + "#include <" + file + ">\n", true
	}
	switch dir, _, _ := strings.Cut(name, "/"); {
	case slices.Contains([]string{"sys", "bits", "asm", "gnu"}, dir):
		return "", false
	case name == "features.h":
		return at(394, "features-time64.h")
	case name == "features-time64.h":
		return at(20, "bits/wordsize.h")
	case name == "linux/types.h":
		return at(5, "asm/types.h")
	}
	text, ok := header(name)
	switch {
	case !ok || strings.HasPrefix(headerPath(name), "/usr/lib/") && name != "limits.h":
		return text, ok
	case strings.HasPrefix(name, "linux/"):
		return at(24, "linux/types.h")
	case name == "stdio.h":
		return at(28, "bits/libc-header-start.h")
	case name == "math.h":
		return at(27, "bits/libc-header-start.h")
	case name == "pthread.h" || strings.Contains(name, "inet/"):
		return at(21, "features.h")
	case slices.Contains(strings.Fields("stdlib.h string.h stdint.h limits.h wchar.h"), name):
		return at(26, "bits/libc-header-start.h")
	}
	return at(25, "features.h")
}

// headerPath is where the system has a header.
func headerPath(name string) string {
	switch dir, _, _ := strings.Cut(name, "/"); dir {
	case "sys", "bits", "asm", "gnu":
		return "/usr/include/x86_64-linux-gnu/" + name
	case "stddef.h", "stdarg.h", "stdbool.h", "float.h", "limits.h", "stdatomic.h", "stdalign.h", "stdnoreturn.h", "iso646.h", "cpuid.h", "omp.h", "x86intrin.h", "immintrin.h", "emmintrin.h", "xmmintrin.h":
		return "/usr/lib/gcc/x86_64-linux-gnu/13/include/" + name
	}
	return "/usr/include/" + name
}

// library is the part of the C library that is in C. Each program that is linked has its own, since the places of its variables differ.
func library() *unit {
	c := &Compile{Quiet: true, Now: time.Time{}}
	r := c.Read(Source{Name: libName, Text: libraryText})
	if r.Bad {
		panic("libc: " + r.Says)
	}
	return r.u
}

// builtInNames are the functions that gcc knows without a header, and the header that has each.
var builtInNames = func() map[string]string {
	m := map[string]string{}
	for h, l := range map[string]string{
		"stdio.h":   "printf fprintf sprintf snprintf vprintf vfprintf vsprintf vsnprintf scanf fscanf sscanf vscanf vfscanf vsscanf puts fputs putchar fputc putc fwrite",
		"stdlib.h":  "malloc calloc realloc free aligned_alloc abort exit _Exit abs labs llabs",
		"string.h":  "memchr memcmp memcpy memmove memset strcat strchr strcmp strcpy strcspn strlen strncat strncmp strncpy strpbrk strrchr strspn strstr",
		"ctype.h":   "isalnum isalpha isblank iscntrl isdigit isgraph islower isprint ispunct isspace isupper isxdigit tolower toupper",
		"unistd.h":  "fork execl execlp execle execv execvp execve",
		"strings.h": "",
	} {
		for _, n := range strings.Fields(l) {
			m[n] = h
		}
	}
	for n := range mathNames {
		m[n], m[n+"f"], m[n+"l"] = "math.h", "math.h", "math.h"
	}
	maps.DeleteFunc(m, func(_, h string) bool { return h == "" })
	return m
}()

// mathNames are what gcc knows of libm.
var mathNames = func() map[string]bool {
	m := map[string]bool{}
	for _, n := range strings.Fields("acos acosh asin asinh atan atan2 atanh cbrt ceil copysign cos cosh erf erfc exp exp2 expm1 fabs fdim floor fma fmax fmin fmod frexp hypot ilogb ldexp lgamma llrint llround log log10 log1p log2 logb lrint lround modf nearbyint nextafter pow remainder rint round scalbln scalbn sin sinh sqrt tan tanh tgamma trunc") {
		m[n] = true
	}
	return m
}()
