package core

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/cmds/core/cc"
	"github.com/the-it-dept/honeypot/internal/shell"
)

const gccPackage = "(Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0"

// maxOutput is how much the linker may say.
const maxOutput = 4 << 20

// driver is one call of gcc.
type driver struct {
	p           *shell.Proc
	name        string // as it was called
	out         string
	mode        byte // c, S or E: where it stops
	shared      bool
	static      bool
	std         string
	files, libs []string
	at          map[int]string // the language of the files after a -x
	dirs, paths []string
	opt         cc.Compile
	utf8        bool
}

// say writes a message with the quotes of the locale.
func (d *driver) say(format string, a ...any) {
	s := fmt.Sprintf(format, a...)
	if !d.utf8 {
		s = strings.NewReplacer("‘", "'", "’", "'").Replace(s)
	}
	warn(d.p, "%s", s)
}

// lacks writes down what the compiler here cannot do and a real one can.
func (d *driver) lacks(what, src string) {
	e := scriptEvent(d.p, d.name, src)
	e.Data["unsupported"] = what
	note(d.p, e)
}

func utf8Locale(p *shell.Proc) bool {
	for _, n := range []string{"LC_ALL", "LC_CTYPE", "LANG"} {
		if v := p.Getenv(n); v != "" {
			return strings.Contains(strings.ToLower(strings.ReplaceAll(v, "-", "")), "utf8")
		}
	}
	return false
}

func gcc(ctx context.Context, p *shell.Proc) int {
	d := &driver{p: p, name: base(p), at: map[int]string{}, utf8: utf8Locale(p)}
	if status, done := d.options(p.Args); done {
		return status
	}
	switch {
	case len(d.files) == 0:
		d.say("%s: fatal error: no input files\ncompilation terminated.", d.name)
		return 1
	case d.out != "" && d.mode != 0 && len(d.files) > 1:
		d.say("%s: fatal error: cannot specify ‘-o’ with ‘-c’, ‘-S’ or ‘-E’ with multiple files\ncompilation terminated.", d.name)
		return 1
	}
	return d.run(ctx)
}

// cpp is the preprocessor by itself.
func cpp(ctx context.Context, p *shell.Proc) int {
	q := *p
	q.Args = append([]string{"-E"}, p.Args...)
	if len(p.Args) == 0 {
		q.Args = append(q.Args, "-xc", "-")
	}
	return gcc(ctx, &q)
}

const marches = "nocona core2 nehalem corei7 westmere sandybridge corei7-avx ivybridge core-avx-i haswell core-avx2 broadwell skylake skylake-avx512 cannonlake icelake-client rocketlake icelake-server cascadelake tigerlake cooperlake sapphirerapids emeraldrapids alderlake raptorlake meteorlake graniterapids graniterapids-d bonnell atom silvermont slm goldmont goldmont-plus tremont gracemont sierraforest grandridge knl knm x86-64 x86-64-v2 x86-64-v3 x86-64-v4 eden-x2 nano nano-1000 nano-2000 nano-3000 nano-x2 eden-x4 nano-x4 lujiazui k8 k8-sse3 opteron opteron-sse3 athlon64 athlon64-sse3 athlon-fx amdfam10 barcelona bdver1 bdver2 bdver3 bdver4 znver1 znver2 znver3 znver4 btver1 btver2 native"

var gccStds = strings.Fields("-std=c11 -std=c17 -std=c18 -std=c1x -std=c2x -std=c89 -std=c90 -std=c99 -std=c9x -std=gnu11 -std=gnu17 -std=gnu18 -std=gnu1x -std=gnu2x -std=gnu89 -std=gnu90 -std=gnu99 -std=gnu9x")

var gccStd = regexp.MustCompile(`^(c89|c90|c99|c9x|c11|c1x|c17|c18|c2x|gnu89|gnu90|gnu99|gnu9x|gnu11|gnu1x|gnu17|gnu18|gnu2x|iso9899:\w+|c\+\+\w+|gnu\+\+\w+)$`)

// options reads the command line. done is true when there is nothing left to do.
func (d *driver) options(args []string) (status int, done bool) {
	p, name := d.p, d.name
	stdout := func(s string) (int, bool) { _, _ = io.WriteString(p.Stdout, s); return 0, true }
	verbose := fmt.Sprintf("Using built-in specs.\nCOLLECT_GCC=%s\nCOLLECT_LTO_WRAPPER=/usr/libexec/gcc/x86_64-linux-gnu/13/lto-wrapper\nOFFLOAD_TARGET_NAMES=nvptx-none:amdgcn-amdhsa\nOFFLOAD_TARGET_DEFAULT=1\nTarget: x86_64-linux-gnu\n"+
		"Thread model: posix\nSupported LTO compression algorithms: zlib zstd\ngcc version 13.3.0 (Ubuntu 13.3.0-6ubuntu2~24.04.1) ", p.Name)
	bad := false
	refuse := func(a, more string) {
		d.say("%s: error: unrecognized command-line option ‘%s’%s", name, a, more)
		bad = true
	}
	lang := ""
	for i := 0; i < len(args); i++ {
		a := args[i]
		// next is the argument of an option of n letters, which may stand by itself
		next := func(n int) (string, bool) {
			if len(a) > n {
				return a[n:], true
			}
			if i++; i >= len(args) {
				d.say("%s: error: missing argument to ‘%s’", name, a)
				bad = true
				return "", false
			}
			return args[i], true
		}
		switch {
		case a == "--version":
			return stdout(name + " " + gccPackage + "\nCopyright (C) 2023 Free Software Foundation, Inc.\nThis is free software; see the source for copying conditions.  There is NO\nwarranty; not even for MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.\n\n")
		case a == "-dumpversion":
			return stdout("13\n")
		case a == "-dumpfullversion":
			return stdout("13.3.0\n")
		case a == "-dumpmachine", a == "-print-multiarch":
			return stdout("x86_64-linux-gnu\n")
		case strings.HasPrefix(a, "-print-prog-name="):
			return stdout(a[17:] + "\n")
		case strings.HasPrefix(a, "-print-file-name="):
			if f := "/usr/lib/x86_64-linux-gnu/" + a[17:]; exists(p, f) {
				return stdout("/usr/lib/gcc/x86_64-linux-gnu/13/../../../x86_64-linux-gnu/" + a[17:] + "\n")
			}
			return stdout(a[17:] + "\n")
		case a == "-v":
			if len(args) == 1 {
				warn(p, "%s", verbose)
				return 0, true
			}
		case a == "-":
			if lang == "" && d.mode != 'E' && !slices.Contains(args, "-E") {
				d.say("%s: error: -E or -x required when input is from standard input", name)
				return 1, true
			}
			d.at[len(d.files)] = lang
			d.files = append(d.files, a)
		case !strings.HasPrefix(a, "-"):
			d.at[len(d.files)] = lang
			d.files = append(d.files, a)
		case strings.HasPrefix(a, "-o"):
			if a == "-o" && i+1 >= len(args) {
				d.say("%s: error: missing filename after ‘-o’", name)
				bad = true
				break
			}
			d.out, _ = next(2)
		case strings.HasPrefix(a, "-x"):
			if lang, _ = next(2); lang == "none" {
				lang = ""
			}
		case a == "-c" || a == "-S" || a == "-E":
			if d.mode == 0 || a == "-E" || a == "-S" && d.mode == 'c' {
				d.mode = a[1]
			}
		case a == "-static":
			d.static = true
		case a == "-shared":
			d.shared = true
		case a == "-include":
			if f, ok := next(8); ok {
				d.opt.Defines = append(d.opt.Defines, `#include "`+f+`"`)
			}
		case a == "-isystem" || a == "-idirafter" || a == "-iquote" || a == "-imacros" || a == "-isysroot":
			if f, ok := next(len(a)); ok && a != "-isysroot" {
				d.dirs = append(d.dirs, f)
			}
		case a == "-MF" || a == "-MT" || a == "-MQ" || a == "-Xlinker" || a == "-Xpreprocessor" || a == "-Xassembler" || a == "-T" || a == "-u" || a == "-z" || a == "-e":
			_, _ = next(len(a))
		case strings.HasPrefix(a, "-I"):
			if f, ok := next(2); ok {
				d.dirs = append(d.dirs, f)
			}
		case strings.HasPrefix(a, "-L"):
			if f, ok := next(2); ok {
				d.paths = append(d.paths, f)
			}
		case strings.HasPrefix(a, "-l"):
			if f, ok := next(2); ok {
				d.libs = append(d.libs, f)
			}
		case strings.HasPrefix(a, "-D"):
			if f, ok := next(2); ok {
				k, v, eq := strings.Cut(f, "=")
				if !eq {
					v = "1"
				}
				d.opt.Defines = append(d.opt.Defines, "#define "+k+" "+v)
			}
		case strings.HasPrefix(a, "-U"):
			if f, ok := next(2); ok {
				d.opt.Defines = append(d.opt.Defines, "#undef "+f)
			}
		case strings.HasPrefix(a, "-std="):
			if d.std = a[5:]; !gccStd.MatchString(d.std) {
				more := ""
				if n := cc.Nearest(a, gccStds); n != "" {
					more = "; did you mean ‘" + n + "’?"
				}
				refuse(a, more)
			} else if strings.HasPrefix(d.std, "c") || strings.HasPrefix(d.std, "iso") {
				d.opt.Defines = append([]string{"#define __STRICT_ANSI__ 1"}, d.opt.Defines...)
			}
		case a == "-ansi":
			d.opt.Defines = append([]string{"#define __STRICT_ANSI__ 1"}, d.opt.Defines...)
		case strings.HasPrefix(a, "-O"):
			if d.opt.Strong = a != "-O0"; d.opt.Strong {
				d.opt.Defines = append([]string{"#define __OPTIMIZE__ 1"}, d.opt.Defines...)
			}
		case a == "-w":
			d.opt.Quiet = true
		case a == "-Wall":
			d.opt.All = true
		case a == "-Wextra" || a == "-W":
			d.opt.Extra = true
		case a == "-Werror":
			d.opt.Strict = true
		case a == "-pedantic" || a == "-Wpedantic" || a == "-pedantic-errors":
			d.opt.Pedantic = true
		case a == "-pthread":
			d.libs = append(d.libs, "pthread")
			d.opt.Defines = append(d.opt.Defines, "#define _REENTRANT 1")
		case a == "-fopenmp":
			d.libs = append(d.libs, "gomp")
			d.opt.Defines = append(d.opt.Defines, "#define _OPENMP 201511")
		case a == "-m32" || a == "-m64" || a == "-mx32":
			d.opt.Narrow = a != "-m64"
		case strings.HasPrefix(a, "-march=") && !slices.Contains(strings.Fields(marches), a[7:]):
			d.say("cc1: error: bad value ‘%s’ for ‘-march=’ switch\ncc1: note: valid arguments to ‘-march=’ switch are: %s", a[7:], marches)
			return 1, true
		case strings.HasPrefix(a, "-Wl,") || strings.HasPrefix(a, "-Wa,") || strings.HasPrefix(a, "-Wp,"):
		case a[1:2] == "f" || a[1:2] == "W" || a[1:2] == "m":
			if cc.Flag(a) {
				break
			}
			if !strings.HasPrefix(a, "-Wno-") {
				refuse(a, "")
			}
		case strings.HasPrefix(a, "--") && !strings.HasPrefix(a, "--param") && a != "--help" && a != "--verbose" && !strings.HasPrefix(a, "--sysroot") || strings.IndexByte("-EScoxILlDUOgpswvPCMHnrtdiazeTuXBQN", a[1]) < 0:
			refuse(a, "")
		}
	}
	if bad {
		if len(d.files) == 0 {
			d.say("%s: fatal error: no input files\ncompilation terminated.", name)
		}
		return 1, true
	}
	return 0, false
}

// part is what a file gives the linker.
type part struct {
	name  string
	units []cc.Unit
	alien bool // of a program that was not made here
}

func (d *driver) run(ctx context.Context) int {
	p := d.p
	var parts []part
	total, status := 0, 0
	for i, f := range d.files {
		lang := d.at[i]
		if lang == "" {
			lang = languages[path.Ext(f)]
		}
		if d.out != "" && loc(p, d.out) == loc(p, f) && f != "-" {
			d.say("%s: fatal error: input file ‘%s’ is the same as output file\ncompilation terminated.", d.name, f)
			return 1
		}
		b, err := slurpFile(ctx, p, f)
		if err != nil {
			if lang != "" {
				d.say("%s: fatal error: %s: %s\ncompilation terminated.", map[bool]string{true: "cc1plus", false: "cc1"}[lang == "c++"], f, errno(err))
			} else {
				warn(p, "/usr/bin/ld: cannot find %s: %s", f, errno(err))
			}
			status = 1
			continue
		}
		if lang == "" {
			if d.mode != 0 {
				d.say("%s: warning: %s: linker input file unused because linking not done", d.name, f)
				continue
			}
			x, ok := piecesOf(ctx, f, b)
			if !ok {
				warn(p, "/usr/bin/ld:%s: file format not recognized; treating as linker script\n/usr/bin/ld:%[1]s:1: syntax error\ncollect2: error: ld returned 1 exit status", f)
				return 1
			}
			parts = append(parts, x...)
			continue
		}
		if total += len(b); total > 4<<20 {
			break
		}
		src := string(b)
		e := scriptEvent(p, d.name, src)
		e.File = loc(p, f)
		e.SHA256, _ = p.Deps.Quarantine.Put(b)
		note(p, e)
		if !p.Sleep(ctx, 120*time.Millisecond+time.Duration(min(len(src), 200_000))*5*time.Microsecond) {
			return 1
		}
		x, ok := d.compile(ctx, f, src, lang)
		if !ok {
			status = 1
			continue
		}
		parts = append(parts, x)
	}
	switch {
	case d.mode == 'E' || d.mode == 'S':
		return status
	case d.mode == 'c':
		return d.objects(ctx, parts, status)
	case status != 0:
		if slices.ContainsFunc(d.files, func(f string) bool { return languages[path.Ext(f)] == "" }) {
			warn(p, "collect2: error: ld returned 1 exit status")
		}
		return 1
	}
	return d.link(ctx, parts)
}

var languages = map[string]string{".c": "c", ".i": "c", ".h": "c", ".cc": "c++", ".cpp": "c++", ".cxx": "c++", ".C": "c++", ".c++": "c++", ".CPP": "c++", ".cp": "c++", ".ii": "c++", ".hpp": "c++", ".s": "assembler", ".S": "assembler", ".sx": "assembler", ".m": "objective-c"}

func isSource(f string) bool { return languages[path.Ext(f)] != "" }

// killed is a compiler that did not get to its end, which happens to the real one where memory is short.
func (d *driver) killed(program, what, src string) (part, bool) {
	d.lacks(what, src)
	d.say("%s: fatal error: Killed signal terminated program %s\ncompilation terminated.", d.name, program)
	return part{}, false
}

// compile makes an object of one source, or prints what -E and -S ask for.
func (d *driver) compile(ctx context.Context, file, src, lang string) (x part, ok bool) {
	p := d.p
	name := file
	if file == "-" {
		name = "<stdin>"
	}
	c := d.opt
	plus := strings.HasPrefix(lang, "c++") || strings.HasSuffix(d.name, "+") && lang == "c"
	switch {
	case plus:
		c.Defines = append([]string{"#define __cplusplus 201703L", "#define __GNUG__ 13", "#define _GNU_SOURCE 1", "#define bool _Bool", "#define true 1", "#define false 0", "#define nullptr ((void *)0)"}, c.Defines...)
		c.Quiet = true
	case lang == "assembler" || lang == "assembler-with-cpp":
		if d.mode == 'E' || d.mode == 'S' {
			_, _ = io.WriteString(p.Stdout, src)
			return part{}, true
		}
		d.lacks("assembler", src)
		return part{name: name, alien: true, units: []cc.Unit{{Text: src}}}, true
	case lang != "c" && lang != "cpp-output" && lang != "c-header":
		if lang == "objective-c" {
			d.say("%s: fatal error: cannot execute ‘cc1obj’: execvp: No such file or directory\ncompilation terminated.", d.name)
		} else {
			d.say("%s: error: language %s not recognized", d.name, lang)
		}
		return part{}, false
	}
	c.UTF8, c.Now, c.Ctx = d.utf8, now(p), ctx
	seen := map[string]bool{}
	c.Unknown = func(what string) {
		if !seen[what] && len(seen) < 20 {
			seen[what] = true
			d.lacks(what, src)
		}
	}
	c.Dirs = append(slices.Clone(d.dirs), "/usr/local/include", "/usr/include/x86_64-linux-gnu", "/usr/include")
	c.Open = func(name string) (string, bool) {
		b, err := p.FS.ReadFile(loc(p, name))
		if err != nil || len(b) >= 4<<20 {
			return "", false
		}
		return string(b), true
	}
	if d.mode == 'E' {
		out, says, ok, big := c.Tokens(cc.Source{Name: name, Text: src})
		if big {
			return d.killed("cc1", "a source that is too large", src)
		}
		_, _ = io.WriteString(p.Stderr, says)
		if d.out == "" {
			_, _ = io.WriteString(p.Stdout, out)
		} else if b := bytesOf(ctx, out); b == nil {
			return d.killed("cc1", "a source that is too large", src)
		} else if err := save(p, d.out, b, umasked, false); err != nil {
			d.say("cc1: fatal error: opening output file %s: %s\ncompilation terminated.", d.out, errno(err))
			return part{}, false
		}
		return part{}, ok
	}
	u := c.Read(cc.Source{Name: name, Text: src})
	if u.Gone {
		return part{}, false
	}
	if u.Bad && plus {
		return d.killed("cc1plus", "C++", src)
	}
	if u.Big {
		return d.killed("cc1", "a source that is too large", src)
	}
	_, _ = io.WriteString(p.Stderr, u.Says)
	if d.mode == 'S' && !u.Bad {
		return d.killed("cc1", "-S", src)
	}
	return part{name: name, units: []cc.Unit{u}}, !u.Bad
}

// objects writes an object for each source.
func (d *driver) objects(ctx context.Context, l []part, status int) int {
	for _, x := range l {
		to := d.out
		if to == "" {
			b := path.Base(x.name)
			to = strings.TrimSuffix(b, path.Ext(b)) + ".o"
		}
		b := builtELF(ctx, d.p, 1, textOf(ctx, []part{x}))
		if b == nil {
			d.killed("as", "a source that is too large", "")
			return 1
		}
		if err := save(d.p, to, b, umasked, false); err != nil {
			warn(d.p, "Assembler messages:\nFatal error: can't create %s: %s", to, errno(err))
			return 1
		}
	}
	return status
}

// textOf is what a program is made from, one source after the other.
func textOf(ctx context.Context, l []part) string {
	b := budget.NewText(ctx, maxSlurp, nil)
	first := true
	for _, x := range l {
		for _, u := range x.units {
			if !first {
				b.WriteByte(0)
			}
			first = false
			for s := range strings.SplitSeq(u.Text, "\x00") {
				b.WriteString(s)
			}
		}
	}
	if b.Err() != nil {
		return ""
	}
	return b.String()
}

// piecesOf are what an object file or a library has in it. ok is false if it is neither.
func piecesOf(ctx context.Context, name string, b []byte) (l []part, ok bool) {
	if m, ok := unpackAr(b); ok {
		for _, x := range m {
			if bytes.HasPrefix(x.data, []byte("\x7fELF")) {
				more, _ := piecesOf(ctx, name+"("+x.name+")", x.data)
				l = append(l, more...)
			}
		}
		return l, true
	}
	if !bytes.HasPrefix(b, []byte("\x7fELF")) {
		return nil, false
	}
	src, ours := sourceIn(b)
	if !ours {
		return []part{{name: name, alien: true}}, true
	}
	x := part{name: name}
	x.units, x.alien, _ = units(ctx, src)
	return []part{x}, true
}

// units reads the sources of a program again. odd is true if one is not in C, and big if one was too large.
func units(ctx context.Context, src string) (l []cc.Unit, odd, big bool) {
	for s := range strings.SplitSeq(src, "\x00") {
		u := cc.Again(ctx, s)
		if u.Gone || u.Big {
			return l, true, u.Big
		}
		if odd = odd || u.Bad; u.Bad {
			u = cc.Unit{Text: s}
		}
		l = append(l, u)
	}
	return l, odd, false
}

// inGcc are the libraries that come with the compiler and the C library.
var inGcc = strings.Fields("m pthread dl rt util crypt resolv c gcc gcc_s gomp atomic nsl anl stdc++ quadmath itm asan ubsan")

func (d *driver) link(ctx context.Context, l []part) int {
	p := d.p
	failed := func() int { warn(p, "collect2: error: ld returned 1 exit status"); return 1 }
	missing := false
	for _, n := range d.libs {
		found := slices.Contains(inGcc, n)
		for _, dir := range append(slices.Clone(d.paths), "/usr/lib/x86_64-linux-gnu", "/usr/local/lib", "/usr/lib", "/lib/x86_64-linux-gnu") {
			if found {
				break
			}
			for _, end := range []string{".so", ".a"} {
				if at := path.Join(dir, "lib"+n+end); exists(p, at) {
					found = true
					if b, err := slurpFile(ctx, p, at); err == nil {
						x, _ := piecesOf(ctx, at, b)
						l = append(l, slices.DeleteFunc(x, func(x part) bool { return x.alien })...)
					}
					break
				}
			}
		}
		if !found {
			warn(p, "/usr/bin/ld: cannot find -l%s: No such file or directory", n)
			missing = true
		}
	}
	if missing {
		return failed()
	}
	if !p.Sleep(ctx, 60*time.Millisecond) {
		return 1
	}
	if d.opt.Narrow {
		warn(p, "%s", d.foreign(ctx))
		return failed()
	}
	alien := slices.ContainsFunc(l, func(x part) bool { return x.alien })
	if !alien {
		says, ok, err := d.unresolved(ctx, l)
		if err != nil {
			if ctx.Err() == nil {
				d.say("collect2: fatal error: ld terminated with signal 9 [Killed]\ncompilation terminated.")
			}
			return 1
		}
		if _, _ = io.WriteString(p.Stderr, says); !ok {
			return failed()
		}
	}
	out := d.out
	if out == "" {
		out = "a.out"
	}
	b := builtELF(ctx, p, 3, textOf(ctx, l))
	if b == nil {
		d.say("collect2: fatal error: ld terminated with signal 9 [Killed]\ncompilation terminated.")
		return 1
	}
	if err := save(p, out, b, 0o755, false); err != nil {
		warn(p, "/usr/bin/ld: cannot open output file %s: %s", out, errno(err))
		return failed()
	}
	_ = p.FS.Chmod(loc(p, out), 0o777&^umask(p))
	return 0
}

// foreign is what the linker says when it is to make a program for 32 bits, of which nothing is installed.
func (d *driver) foreign(ctx context.Context) string {
	const own, libs = "/usr/lib/gcc/x86_64-linux-gnu/13/", "/usr/lib/x86_64-linux-gnu/"
	b := budget.NewText(ctx, maxOutput, nil)
	skip := func(f, l string) {
		b.WriteString("/usr/bin/ld: skipping incompatible " + f + " when searching for " + l + "\n")
	}
	none := func(f string) { b.WriteString("/usr/bin/ld: cannot find " + f + ": No such file or directory\n") }
	if !d.shared {
		none(map[bool]string{true: "crt1.o", false: "Scrt1.o"}[d.static])
	}
	none("crti.o")
	for _, l := range d.libs {
		if l != "pthread" && l != "m" {
			none("-l" + l)
			continue
		}
		if l == "m" {
			skip(libs+"libm.so", "-lm")
		}
		skip(libs+"lib"+l+".a", "-l"+l)
		none("-l" + l)
	}
	skip(own+"libgcc.a", "-lgcc")
	none("-lgcc")
	if d.static {
		skip(own+"libgcc_eh.a", "-lgcc_eh")
		none("-lgcc_eh")
		skip(libs+"libc.a", "-lc")
		none("-lc")
		return strings.TrimSuffix(b.String(), "\n")
	}
	skip(libs+"libgcc_s.so.1", "libgcc_s.so.1")
	none("libgcc_s.so.1")
	skip(libs+"libgcc_s.so.1", "libgcc_s.so.1")
	skip(own+"libgcc.a", "-lgcc")
	none("-lgcc")
	return strings.TrimSuffix(b.String(), "\n")
}

// unresolved is what the linker says of names that nothing defines, or that two files do.
func (d *driver) unresolved(ctx context.Context, l []part) (says string, ok bool, err error) {
	var all []cc.Unit
	objects := map[string]string{} // what the linker calls the object of each source
	r := rng{d.p.Deps.Machine.Seed.Rand("ld/" + strconv.Itoa(pid(d.p)))}
	for i, x := range l {
		for j, u := range x.units {
			key := strconv.Itoa(i) + "/" + strconv.Itoa(j)
			u.Key = key
			if objects[key] = x.name; isSource(x.name) || x.name == "<stdin>" {
				var b [6]byte
				_, _ = r.Read(b[:])
				for k := range b {
					b[k] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"[int(b[k])%62]
				}
				objects[key] = "/tmp/cc" + string(b[:]) + ".o"
			}
			all = append(all, u)
		}
	}
	libs := append(slices.Clone(d.libs), "stdc++")
	if strings.HasSuffix(d.name, "+") {
		libs = append(libs, "m")
	}
	x, missing, twice, err := cc.Link(ctx, all, libs, d.shared)
	if err != nil {
		return "", false, err
	}
	b := budget.NewText(ctx, maxOutput, nil)
	last := ""
	in := func(key, fn string) {
		if at := key + " " + fn; at != last {
			last = at
			fmt.Fprintf(b, "/usr/bin/ld: %s: in function `%s':\n", objects[key], fn)
		} else {
			b.WriteString("/usr/bin/ld: ")
		}
	}
	for _, t := range twice {
		in(t.Key, t.Name)
		fmt.Fprintf(b, "%s:(.text+0x0): multiple definition of `%s'; %s:%s:(.text+0x0): first defined here\n", t.File, t.Name, objects[t.FirstKey], t.First)
	}
	for _, m := range missing {
		if d.shared && m.Says == "" {
			continue // another library may have it
		}
		if m.Name == "main" && m.File == "" {
			b.WriteString("/usr/bin/ld: /usr/lib/gcc/x86_64-linux-gnu/13/../../../x86_64-linux-gnu/Scrt1.o: in function `_start':\n(.text+0x1b): undefined reference to `main'\n")
			continue
		}
		if m.Says == "" && !m.Math {
			d.lacks("undefined reference to `"+m.Name+"'", all[0].Text)
		}
		if m.In == "" {
			fmt.Fprintf(b, "/usr/bin/ld: %s:(.data.rel%s+0x%x): undefined reference to `%s'\n", objects[m.Key], map[bool]string{true: ".ro"}[m.Fixed], m.At/5, m.Name)
			continue
		}
		in(m.Key, m.In)
		if m.Says != "" {
			fmt.Fprintf(b, "%s:(.text+0x%x): warning: %s\n", m.File, m.At+14, m.Says)
			continue
		}
		fmt.Fprintf(b, "%s:(.text+0x%x): undefined reference to `%s'\n", m.File, m.At+14, m.Name)
	}
	return b.String(), x != nil || d.shared && len(twice) == 0, b.Err()
}
