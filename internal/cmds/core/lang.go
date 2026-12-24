package core

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/shell"
)

func init() {
	bin(perl, "perl")
	bin(node, "node", "nodejs")
	bin(php, "php")
	bin(ruby, "ruby")
	bin(zsh, "zsh")
	bin(gcc, "gcc", "cc", "gcc-13", "x86_64-linux-gnu-gcc", "g++", "c++")
	bin(makeCmd, "make", "gmake")
}

// zsh runs scripts with the shell there is.
func zsh(ctx context.Context, p *shell.Proc) int {
	if len(p.Args) > 0 && p.Args[0] == "--version" {
		_, _ = io.WriteString(p.Stdout, "zsh 5.9 (x86_64-ubuntu-linux-gnu)\n")
		return 0
	}
	return p.Exec(ctx, "bash", p.Args...)
}

// interp is what perl, node, php and ruby have in common: take the source from an option, a file or standard input,
// record it, and act on the simplest of it.
type interp struct {
	name  string
	eval  string // options that take code, such as "eE"
	skip  string // options that take some other argument
	noun  string // the complaint about a missing script
	say   *regexp.Regexp
	run   *regexp.Regexp
	lines bool // print adds a newline
}

func (l interp) main(ctx context.Context, p *shell.Proc) int {
	src, file, given := "", "", false
	for i := 0; i < len(p.Args) && file == ""; i++ {
		a := p.Args[i]
		switch {
		case a == "--":
		case len(a) > 1 && a[0] == '-':
			long := strings.HasPrefix(a, "--")
			if k := strings.TrimLeft(a, "-"); long && k != "eval" && k != "print" {
				continue
			}
			at := strings.IndexAny(a[1:], l.eval)
			if at < 0 && !long {
				if strings.IndexByte(l.skip, a[1]) >= 0 && len(a) == 2 {
					i++
				}
				continue
			}
			code := ""
			if !long && at+2 < len(a) && l.name == "perl" {
				code = a[at+2:]
			} else if i++; i < len(p.Args) {
				code = p.Args[i]
			} else {
				return errf(p, "No code specified for %s.", a)
			}
			src, given = src+code+"\n", true
		default:
			if given {
				i = len(p.Args)
				continue
			}
			file = a
		}
	}
	if !given {
		name := file
		if name == "" {
			if p.IsTTY(0) {
				if l.name == "node" {
					_, _ = io.WriteString(p.Stdout, "Welcome to Node.js "+nodeVersion+".\nType \".help\" for more information.\n> ")
				}
			}
			name = "-"
		}
		b, err := slurpFile(ctx, p, name)
		if err != nil {
			warn(p, l.noun, name, errno(err))
			return map[string]int{"perl": 2}[l.name] | 1
		}
		src = string(b[:min(len(b), maxSource)])
	}
	note(p, scriptEvent(p, l.name, src))
	// Only a script made of nothing but simple prints and commands does anything.
	o := stdout(p)
	defer o.flush()
	status := 0
	for n, s := range strings.FieldsFunc(src, func(r rune) bool { return r == ';' || r == '\n' }) {
		if n > 1000 || ctx.Err() != nil {
			break
		}
		s = strings.TrimSpace(s)
		if m := l.say.FindStringSubmatch(s); m != nil {
			t, _, ok := pyString(m[1], m[1][0] == '\'')
			if !ok {
				break
			}
			if len(m) > 2 && m[2] != "" {
				n, _ := strconv.Atoi(m[2])
				if n*len(t) > maxSource {
					break
				}
				t = strings.Repeat(t, n)
			}
			if o.s(t); l.lines || len(m) > 3 && m[3] != "" {
				o.s("\n")
			}
		} else if m := l.run.FindStringSubmatch(s); m != nil {
			t, _, ok := pyString(m[1], m[1][0] == '\'')
			if !ok {
				break
			}
			o.flush()
			status = p.Script(ctx, t)
			if strings.HasPrefix(s, "exec") {
				return status
			}
			status = 0
		} else if s != "" && !strings.HasPrefix(s, "#") && !strings.HasPrefix(s, "use ") && !strings.HasPrefix(s, "<?") {
			break
		}
	}
	return status
}

const (
	quoted      = `("(?:[^"\\$@]|\\.)*"|'(?:[^'\\]|\\.)*')`
	nodeVersion = "v18.19.1"
)

var (
	perlLang = interp{name: "perl", eval: "eE", skip: "", noun: `Can't open perl script "%s": %s`,
		say: regexp.MustCompile(`^print\s*\(?\s*` + quoted + `(?:\s*x\s*([0-9]{1,7}))?(\s*[,.]\s*"\\n")?\s*\)?$`), run: regexp.MustCompile(`^(?:system|exec)\s*\(?\s*` + quoted + `\s*\)?$`)}
	nodeLang = interp{name: "node", eval: "ep", skip: "r", lines: true, noun: "node:internal/modules/cjs/loader:1137\n  throw err;\n  ^\n\nError: Cannot find module '%s' (%s)",
		say: regexp.MustCompile(`^console\.log\(\s*` + quoted + `\s*\)$`), run: regexp.MustCompile(`^require\(['"]child_process['"]\)\.exec(?:Sync)?\(\s*` + quoted + `.*\)$`)}
	phpLang = interp{name: "php", eval: "r", skip: "dc", noun: "Could not open input file: %s%.0s",
		say: regexp.MustCompile(`^(?:echo|print)\s*\(?\s*` + quoted + `\s*\)?$`), run: regexp.MustCompile(`^(?:system|passthru|exec|shell_exec)\(\s*` + quoted + `\s*\)$`)}
	rubyLang = interp{name: "ruby", eval: "e", skip: "rI", lines: true, noun: "ruby: No such file or directory -- %s (LoadError)%.0s",
		say: regexp.MustCompile(`^puts\s*\(?\s*` + quoted + `\s*\)?$`), run: regexp.MustCompile(`^(?:system|exec)\s*\(?\s*` + quoted + `\s*\)?$`)}
)

// first reports whether an option is there before any script.
func first(p *shell.Proc, opts ...string) bool {
	if len(p.Args) > 0 {
		for _, o := range opts {
			if p.Args[0] == o {
				return true
			}
		}
	}
	return false
}

func perl(ctx context.Context, p *shell.Proc) int {
	switch {
	case first(p, "-v", "--version"):
		_, _ = io.WriteString(p.Stdout, "\nThis is perl 5, version 38, subversion 2 (v5.38.2) built for x86_64-linux-gnu-thread-multi\n(with 51 registered patches, see perl -V for more detail)\n\n"+
			"Copyright 1987-2023, Larry Wall\n\nPerl may be copied only under the terms of either the Artistic License or the\nGNU General Public License, which may be found in the Perl 5 source kit.\n\n"+
			"Complete documentation for Perl, including FAQ lists, should be found on\nthis system using \"man perl\" or \"perldoc perl\".  If you have access to the\nInternet, point your browser at https://www.perl.org/, the Perl Home Page.\n\n")
		return 0
	case len(p.Args) > 1 && strings.HasPrefix(p.Args[0], "-") && strings.Contains(p.Args[0], "p") && slices.ContainsFunc(p.Args[1:], perlEdit.MatchString):
		// perl -pi -e 's/a/b/g' file is sed by another name.
		return perlSed(ctx, p)
	}
	return perlLang.main(ctx, p)
}

var perlEdit = regexp.MustCompile(`^\s*(?:s|y|tr)[^\w\s]`)

func perlSed(ctx context.Context, p *shell.Proc) int {
	args := []string{"-E"}
	files := []string{}
	for i := 0; i < len(p.Args); i++ {
		a := p.Args[i]
		switch {
		case perlEdit.MatchString(a):
			note(p, scriptEvent(p, "perl", a))
			args = append(args, "-e", strings.ReplaceAll(strings.TrimSuffix(strings.TrimSpace(a), ";"), `\d`, "[0-9]"))
		case strings.HasPrefix(a, "-"):
			if n := strings.IndexByte(a, 'i'); n > 0 {
				args = append(args, "-i"+strings.Trim(a[n+1:], "pe"))
			}
		default:
			files = append(files, a)
		}
	}
	return p.Exec(ctx, "sed", append(args, files...)...)
}

func node(ctx context.Context, p *shell.Proc) int {
	if first(p, "-v", "--version") {
		_, _ = io.WriteString(p.Stdout, nodeVersion+"\n")
		return 0
	}
	return nodeLang.main(ctx, p)
}

func php(ctx context.Context, p *shell.Proc) int {
	switch {
	case first(p, "-v", "--version"):
		_, _ = io.WriteString(p.Stdout, "PHP 8.3.6 (cli) (built: Jan  7 2026 08:40:32) (NTS)\nCopyright (c) The PHP Group\nZend Engine v4.3.6, Copyright (c) Zend Technologies\n    with Zend OPcache v8.3.6, Copyright (c), by Zend Technologies\n")
		return 0
	case first(p, "-m"):
		_, _ = io.WriteString(p.Stdout, "[PHP Modules]\ncalendar\nCore\nctype\ndate\nexif\nFFI\nfileinfo\nfilter\nftp\ngettext\nhash\niconv\njson\nlibxml\nopenssl\npcntl\npcre\nPDO\nPhar\nposix\nrandom\nreadline\nReflection\nsession\nshmop\nsockets\nsodium\nSPL\nstandard\nsysvmsg\nsysvsem\nsysvshm\ntokenizer\nZend OPcache\nzlib\n\n[Zend Modules]\nZend OPcache\n\n")
		return 0
	}
	return phpLang.main(ctx, p)
}

func ruby(ctx context.Context, p *shell.Proc) int {
	if first(p, "-v", "--version") {
		_, _ = io.WriteString(p.Stdout, "ruby 3.2.3 (2024-01-18 revision 52bb2ac0a6) [x86_64-linux-gnu]\n")
		return 0
	}
	return rubyLang.main(ctx, p)
}

const gccPackage = "(Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0"

var mainFunc = regexp.MustCompile(`\bmain\s*\(`)

func gcc(ctx context.Context, p *shell.Proc) int {
	name := base(p)
	cc1 := "cc1"
	if strings.HasSuffix(name, "+") {
		cc1 = "cc1plus"
	}
	outFile, lang := "", ""
	compile, shared := false, false
	var files []string
	for i := 0; i < len(p.Args); i++ {
		switch a := p.Args[i]; {
		case a == "--version":
			_, _ = io.WriteString(p.Stdout, name+" "+gccPackage+"\nCopyright (C) 2023 Free Software Foundation, Inc.\nThis is free software; see the source for copying conditions.  There is NO\nwarranty; not even for MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.\n\n")
			return 0
		case a == "-dumpversion":
			_, _ = io.WriteString(p.Stdout, "13\n")
			return 0
		case a == "-dumpfullversion":
			_, _ = io.WriteString(p.Stdout, "13.3.0\n")
			return 0
		case a == "-dumpmachine":
			_, _ = io.WriteString(p.Stdout, "x86_64-linux-gnu\n")
			return 0
		case a == "-v" && len(p.Args) == 1:
			warn(p, "Using built-in specs.\nCOLLECT_GCC=%s\nCOLLECT_LTO_WRAPPER=/usr/libexec/gcc/x86_64-linux-gnu/13/lto-wrapper\nOFFLOAD_TARGET_NAMES=nvptx-none:amdgcn-amdhsa\nOFFLOAD_TARGET_DEFAULT=1\nTarget: x86_64-linux-gnu\n"+
				"Thread model: posix\nSupported LTO compression algorithms: zlib zstd\ngcc version 13.3.0 (Ubuntu 13.3.0-6ubuntu2~24.04.1) ", p.Name)
			return 0
		case a == "-o":
			if i++; i >= len(p.Args) {
				warn(p, "%s: error: missing filename after '-o'\n%s: fatal error: no input files\ncompilation terminated.", name, name)
				return 1
			}
			outFile = p.Args[i]
		case strings.HasPrefix(a, "-o"):
			outFile = a[2:]
		case a == "-x":
			if i++; i < len(p.Args) {
				lang = p.Args[i]
			}
		case strings.HasPrefix(a, "-x"):
			lang = a[2:]
		case a == "-c":
			compile = true
		case a == "-shared":
			shared = true
		case a == "-I" || a == "-L" || a == "-D" || a == "-include" || a == "-isystem" || a == "-l":
			i++
		case a == "-" || a[:min(1, len(a))] != "-":
			files = append(files, a)
		}
	}
	if len(files) == 0 {
		warn(p, "%s: fatal error: no input files\ncompilation terminated.", name)
		return 1
	}
	var all strings.Builder
	started := false
	for _, f := range files {
		if f == "-" && lang == "" {
			warn(p, "%s: error: '-E' or '-x' required when input is from standard input", name)
			return 1
		}
		b, err := slurpFile(ctx, p, f)
		if err != nil {
			if isSource(f) {
				warn(p, "%s: fatal error: %s: %s\ncompilation terminated.", cc1, f, errno(err))
			} else {
				warn(p, "/usr/bin/ld: cannot find %s: %s\ncollect2: error: ld returned 1 exit status", f, errno(err))
			}
			return 1
		}
		if !isSource(f) && f != "-" {
			started = true // an object or a library
			continue
		}
		if all.Len()+len(b) > 4<<20 {
			break
		}
		all.Write(b)
		all.WriteByte('\n')
	}
	src := all.String()
	if src != "" {
		e := scriptEvent(p, name, src)
		e.File = p.Path(files[0])
		e.SHA256, _ = p.Deps.Quarantine.Put([]byte(src))
		note(p, e)
	}
	if !p.Sleep(ctx, 300*time.Millisecond+time.Duration(min(len(src), 200_000))*5*time.Microsecond) {
		return 1
	}
	if !compile && !shared && !started && !mainFunc.MatchString(src) {
		warn(p, "/usr/bin/ld: /usr/lib/gcc/x86_64-linux-gnu/13/../../../x86_64-linux-gnu/Scrt1.o: in function `_start':\n(.text+0x1b): undefined reference to `main'\ncollect2: error: ld returned 1 exit status")
		return 1
	}
	targets := []string{outFile}
	if outFile == "" {
		targets = []string{"a.out"}
		if compile {
			targets = nil
			for _, f := range files {
				targets = append(targets, strings.TrimSuffix(path.Base(f), path.Ext(f))+".o")
			}
		}
	}
	for _, t := range targets {
		kind := uint16(3)
		if compile {
			kind = 1
		}
		if err := save(p, t, builtELF(p, kind, src), 0o755, false); err != nil {
			warn(p, "/usr/bin/ld: cannot open output file %s: %s\ncollect2: error: ld returned 1 exit status", t, errno(err))
			return 1
		}
		if !compile {
			_ = p.FS.Chmod(p.Path(t), 0o755)
		} else {
			_ = p.FS.Chmod(p.Path(t), 0o644)
		}
	}
	return 0
}

func isSource(f string) bool {
	return hasAny(f, ".c", ".cc", ".cpp", ".cxx", ".C", ".s", ".S", ".i", ".m")
}

// builtELF looks like what a compiler makes: an x86-64 header, then nothing that means anything. It cannot run.
func builtELF(p *shell.Proc, kind uint16, src string) []byte {
	b := make([]byte, 15_800+len(src)/2&^7)
	le := binary.LittleEndian
	copy(b, "\x7fELF\x02\x01\x01")
	le.PutUint16(b[16:], kind)
	le.PutUint16(b[18:], 0x3e)
	le.PutUint32(b[20:], 1)
	le.PutUint64(b[24:], 0x1060)
	le.PutUint64(b[32:], 64)
	le.PutUint64(b[40:], uint64(len(b)-31*64))
	for i, v := range []uint16{64, 56, 13, 64, 31, 30} {
		le.PutUint16(b[52+2*i:], v)
	}
	_, _ = rng{p.Deps.Machine.Seed.Rand("cc/" + src[:min(len(src), 4096)])}.Read(b[0x1000:0x1400])
	copy(b[0x318:], "/lib64/ld-linux-x86-64.so.2\x00")
	copy(b[0x480:], "\x00__cxa_finalize\x00__libc_start_main\x00puts\x00libc.so.6\x00GLIBC_2.2.5\x00GLIBC_2.34\x00")
	copy(b[0x3010:], "GCC: "+gccPackage+"\x00")
	return b
}

// makeCmd reads the everyday part of a makefile: variables, rules and their recipes.
func makeCmd(ctx context.Context, p *shell.Proc) int {
	m := &maker{p: p, ctx: ctx, vars: map[string]string{"CC": "cc", "CXX": "g++", "MAKE": "make", "RM": "rm -f", "SHELL": "/bin/sh"}, rules: map[string]*rule{}, done: map[string]bool{}}
	file := ""
	var goals []string
	fixed := map[string]bool{}
	for i := 0; i < len(p.Args); i++ {
		a := p.Args[i]
		k, v, eq := strings.Cut(a, "=")
		switch {
		case a == "-v" || a == "--version":
			_, _ = io.WriteString(p.Stdout, "GNU Make 4.3\nBuilt for x86_64-pc-linux-gnu\nCopyright (C) 1988-2020 Free Software Foundation, Inc.\nLicense GPLv3+: GNU GPL version 3 or later <http://gnu.org/licenses/gpl.html>\nThis is free software: you are free to change and redistribute it.\nThere is NO WARRANTY, to the extent permitted by law.\n")
			return 0
		case a == "-f" || a == "-C":
			if i++; i >= len(p.Args) {
				warn(p, "make: option requires an argument -- '%s'", a[1:])
				return 2
			}
			if a == "-f" {
				file = p.Args[i]
				continue
			}
			if !isDir(p, p.Args[i]) {
				warn(p, "make: *** %s: No such file or directory.  Stop.", p.Args[i])
				return 2
			}
			q := *p
			q.Dir = p.Path(p.Args[i])
			p, m.p, m.dir = &q, &q, q.Dir
		case a == "-n" || a == "--dry-run":
			m.dry = true
		case a == "-s" || a == "--silent" || a == "--quiet":
			m.quiet = true
		case a == "-B":
			m.all = true
		case a == "-k" || a == "-i":
			m.goOn = true
		case strings.HasPrefix(a, "-"):
			if a == "-j" && i+1 < len(p.Args) && strings.Trim(p.Args[i+1], "0123456789") == "" {
				i++
			}
		case eq && !strings.ContainsAny(k, " /"):
			m.vars[k], fixed[k] = v, true
		default:
			goals = append(goals, a)
		}
	}
	for _, n := range []string{"GNUmakefile", "makefile", "Makefile"} {
		if file == "" && exists(p, n) {
			file = n
		}
	}
	if file == "" {
		if len(goals) > 0 {
			warn(p, "make: *** No rule to make target '%s'.  Stop.", goals[0])
		} else {
			warn(p, "make: *** No targets specified and no makefile found.  Stop.")
		}
		return 2
	}
	b, err := slurpFile(ctx, p, file)
	if err != nil {
		warn(p, "make: %s: %s\nmake: *** No rule to make target '%s'.  Stop.", file, errno(err), file)
		return 2
	}
	note(p, scriptEvent(p, "make", string(b)))
	if n, bad := m.read(string(b[:min(len(b), maxSource)]), fixed); bad != "" {
		warn(p, "%s:%d: *** %s.  Stop.", file, n, bad)
		return 2
	}
	if len(goals) == 0 {
		if m.first == "" {
			warn(p, "make: *** No targets.  Stop.")
			return 2
		}
		goals = []string{m.first}
	}
	if m.dir != "" {
		_, _ = fmt.Fprintf(p.Stdout, "make: Entering directory '%s'\n", m.dir)
		defer func() { _, _ = fmt.Fprintf(p.Stdout, "make: Leaving directory '%s'\n", m.dir) }()
	}
	for _, g := range goals {
		m.ran = 0
		if st := m.make(g, "", 0); st != 0 {
			return st
		}
		if r := m.rules[g]; m.ran == 0 && !m.quiet {
			if r != nil && len(r.recipe) > 0 {
				_, _ = fmt.Fprintf(p.Stdout, "make: '%s' is up to date.\n", g)
			} else {
				_, _ = fmt.Fprintf(p.Stdout, "make: Nothing to be done for '%s'.\n", g)
			}
		}
	}
	return 0
}

type rule struct{ deps, recipe []string }

type maker struct {
	p                     *shell.Proc
	ctx                   context.Context
	dir, first            string
	vars                  map[string]string
	rules                 map[string]*rule
	done                  map[string]bool
	ran, size             int
	dry, quiet, all, goOn bool
}

func (m *maker) read(src string, fixed map[string]bool) (int, string) {
	src = strings.ReplaceAll(src, "\\\n", " ")
	var at []*rule
	for i, l := range strings.Split(src, "\n") {
		if strings.HasPrefix(l, "\t") {
			for _, r := range at {
				r.recipe = append(r.recipe, l[1:])
			}
			continue
		}
		l, _, _ = strings.Cut(l, "#")
		if strings.TrimSpace(l) == "" {
			continue
		}
		eq, colon := strings.IndexByte(l, '='), strings.IndexByte(l, ':')
		switch {
		case eq > 0 && (colon < 0 || colon > eq || colon == eq-1):
			k, v := strings.TrimRight(strings.TrimSpace(l[:eq]), " \t"), strings.TrimSpace(l[eq+1:])
			op := k[max(0, len(k)-1):]
			k = strings.TrimSpace(strings.TrimRight(k, ":+?"))
			if fixed[k] || op == "?" && m.vars[k] != "" {
				continue
			}
			switch op {
			case "+":
				v = m.vars[k] + " " + v
			case ":":
				v = m.expand(v, nil, 0)
			}
			if m.size += len(v); m.size > maxSource || len(m.vars) > 5000 {
				return i + 1, "virtual memory exhausted"
			}
			m.vars[k] = v
			at = nil
		case colon > 0:
			at = nil
			deps, inline, _ := strings.Cut(l[colon+1:], ";")
			for _, t := range strings.Fields(m.expand(l[:colon], nil, 0)) {
				r := m.rules[t]
				if r == nil {
					r = &rule{}
					m.rules[t] = r
				}
				r.deps = append(r.deps, strings.Fields(m.expand(deps, nil, 0))...)
				if inline != "" {
					r.recipe = append(r.recipe, inline)
				}
				if at = append(at, r); m.first == "" && t[0] != '.' && !strings.Contains(t, "%") {
					m.first = t
				}
				if len(m.rules) > 5000 {
					return i + 1, "virtual memory exhausted"
				}
			}
		case hasPrefixAny(l, "ifeq", "ifneq", "ifdef", "ifndef", "else", "endif", "include", "-include", "export", "define", "endef", "vpath", "unexport"):
			at = nil
		default:
			return i + 1, "missing separator"
		}
	}
	return 0, ""
}

func hasPrefixAny(s string, prefixes ...string) bool {
	for _, x := range prefixes {
		if strings.HasPrefix(s, x) {
			return true
		}
	}
	return false
}

// expand replaces $(NAME), ${NAME} and the automatic variables. Functions come out empty.
func (m *maker) expand(s string, auto map[byte]string, depth int) string {
	if depth > 20 || !strings.Contains(s, "$") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s) && b.Len() < 64<<10; i++ {
		if s[i] != '$' || i+1 >= len(s) {
			b.WriteByte(s[i])
			continue
		}
		i++
		switch c := s[i]; c {
		case '$':
			b.WriteByte('$')
		case '(', '{':
			e := strings.IndexByte(s[i:], map[byte]byte{'(': ')', '{': '}'}[c])
			if e < 0 {
				return b.String()
			}
			v := m.vars[s[i+1:i+e]]
			if v == "" && !strings.Contains(s[i+1:i+e], " ") {
				v = m.p.Getenv(s[i+1 : i+e])
			}
			b.WriteString(m.expand(v, auto, depth+1))
			i += e
		default:
			if v, ok := auto[c]; ok {
				b.WriteString(v)
			} else {
				b.WriteString(m.expand(m.vars[string(rune(c))], auto, depth+1))
			}
		}
	}
	return b.String()
}

func (m *maker) make(t, by string, depth int) int {
	if m.done[t] {
		return 0
	}
	if depth > 100 || len(m.done) > 5000 || m.ctx.Err() != nil {
		return 2
	}
	m.done[t] = true
	r := m.rules[t]
	stem := ""
	if r == nil || len(r.recipe) == 0 {
		for pat, x := range m.rules { // %.o: %.c
			if a, z, ok := strings.Cut(pat, "%"); ok && len(t) >= len(a)+len(z) && strings.HasPrefix(t, a) && strings.HasSuffix(t, z) {
				stem = t[len(a) : len(t)-len(z)]
				q := &rule{recipe: x.recipe}
				if r != nil {
					q.deps = r.deps
				}
				for _, d := range x.deps {
					q.deps = append(q.deps, strings.ReplaceAll(d, "%", stem))
				}
				r = q
				break
			}
		}
	}
	if src := strings.TrimSuffix(t, ".o") + ".c"; r == nil && strings.HasSuffix(t, ".o") && exists(m.p, src) {
		r = &rule{deps: []string{src}, recipe: []string{"$(CC) $(CFLAGS) $(CPPFLAGS) -c -o $@ $<"}}
	} else if r == nil && exists(m.p, t+".c") && !exists(m.p, t) {
		r = &rule{deps: []string{t + ".c"}, recipe: []string{"$(CC) $(CFLAGS) $(LDFLAGS) $< $(LDLIBS) -o $@"}}
	}
	i, err := m.p.FS.Stat(m.p.Path(t))
	if r == nil {
		if err == nil {
			return 0
		}
		if by != "" {
			by = ", needed by '" + by + "'"
		}
		warn(m.p, "make: *** No rule to make target '%s'%s.  Stop.", t, by)
		return 2
	}
	stale := err != nil || m.all
	for _, d := range r.deps {
		ran := m.ran
		if st := m.make(d, t, depth+1); st != 0 {
			return st
		}
		j, err := m.p.FS.Stat(m.p.Path(d))
		stale = stale || m.ran > ran || err == nil && i.Node != nil && j.MTime.After(i.MTime)
	}
	if !stale {
		return 0
	}
	auto := map[byte]string{'@': t, '^': strings.Join(r.deps, " "), '*': stem, '<': "", '?': strings.Join(r.deps, " ")}
	if len(r.deps) > 0 {
		auto['<'] = r.deps[0]
	}
	for _, c := range r.recipe {
		c = strings.TrimSpace(m.expand(c, auto, 0))
		mute, ignore := m.quiet, m.goOn
		for c != "" && strings.IndexByte("@-+ ", c[0]) >= 0 {
			mute, ignore = mute || c[0] == '@', ignore || c[0] == '-'
			c = c[1:]
		}
		if c == "" {
			continue
		}
		m.ran++
		if !mute || m.dry {
			if _, err := io.WriteString(m.p.Stdout, c+"\n"); err != nil {
				return 2
			}
		}
		if m.dry {
			continue
		}
		if st := m.p.Script(m.ctx, c); st != 0 {
			if ignore {
				warn(m.p, "make: [Makefile: %s] Error %d (ignored)", t, st)
				continue
			}
			warn(m.p, "make: *** [Makefile: %s] Error %d", t, st)
			return 2
		}
	}
	return 0
}

// download records something an attacker asked for that this package will not fetch.
func download(p *shell.Proc, method, url, outcome string) {
	note(p, event.Event{Kind: event.Download, User: p.User.Name, URL: url, Method: method, Data: map[string]any{"outcome": outcome}})
}
