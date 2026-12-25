package core

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"iter"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/cmds/core/unix"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/world"
)

func init() {
	bin(perl, "perl")
	bin(node, "node", "nodejs")
	bin(php, "php")
	bin(ruby, "ruby")
	bin(zsh, "zsh")
	bin(gcc, "gcc", "cc", "gcc-13", "x86_64-linux-gnu-gcc", "g++", "c++", "g++-13", "x86_64-linux-gnu-g++", "x86_64-linux-gnu-gcc-13", "x86_64-linux-gnu-g++-13", "c99", "c89")
	bin(cpp, "cpp", "cpp-13")
	bin(makeCmd, "make", "gmake")
}

// zsh runs scripts with the shell there is.
func zsh(ctx context.Context, p *shell.Proc) int {
	if len(p.Args) > 0 && p.Args[0] == "--version" {
		_, _ = io.WriteString(p.Stdout, "zsh 5.9 (x86_64-ubuntu-linux-gnu)\n")
		return 0
	}
	return child(p).Exec(ctx, "bash", p.Args...)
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
	lines bool   // print adds a newline
	fails string // what it says when it cannot go on, for all that it was not made to do
	code  int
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
					_, _ = io.WriteString(p.Stdout, "Welcome to Node.js "+nodeVersion()+".\nType \".help\" for more information.\n> ")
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
				return l.stuck(p, o, s)
			}
			if len(m) > 2 && m[2] != "" {
				n, _ := strconv.Atoi(m[2])
				if n*len(t) > maxSource {
					return l.stuck(p, o, s)
				}
				t = strings.Repeat(t, n)
			}
			if o.s(t); l.lines || len(m) > 3 && m[3] != "" {
				o.s("\n")
			}
		} else if m := l.run.FindStringSubmatch(s); m != nil {
			t, _, ok := pyString(m[1], m[1][0] == '\'')
			if !ok {
				return l.stuck(p, o, s)
			}
			o.flush()
			status = child(p).Script(ctx, t)
			if strings.HasPrefix(s, "exec") {
				return status
			}
			status = 0
		} else if s != "" && !strings.HasPrefix(s, "#") && !strings.HasPrefix(s, "use ") && !strings.HasPrefix(s, "<?") {
			return l.stuck(p, o, s)
		}
	}
	return status
}

// stuck ends a program that does more than this package knows, with an error that does not say so.
func (l interp) stuck(p *shell.Proc, o *out, line string) int {
	o.flush()
	e := scriptEvent(p, l.name, line)
	e.Data["unsupported"] = "line"
	note(p, e)
	_, _ = io.WriteString(p.Stderr, l.fails)
	return l.code
}

const quoted = `("(?:[^"\\$@]|\\.)*"|'(?:[^'\\]|\\.)*')`

var (
	nodeLang = interp{name: "node", eval: "ep", skip: "r", lines: true, noun: "node:internal/modules/cjs/loader:1137\n  throw err;\n  ^\n\nError: Cannot find module '%s' (%s)",
		say: regexp.MustCompile(`^console\.log\(\s*` + quoted + `\s*\)$`), run: regexp.MustCompile(`^require\(['"]child_process['"]\)\.exec(?:Sync)?\(\s*` + quoted + `.*\)$`),
		fails: "\n\n#\n# Fatal process out of memory: Failed to reserve virtual memory for CodeRange\n#\n", code: 133}
	phpLang = interp{name: "php", eval: "r", skip: "dc", noun: "Could not open input file: %s%.0s",
		say: regexp.MustCompile(`^(?:echo|print)\s*\(?\s*` + quoted + `\s*\)?$`), run: regexp.MustCompile(`^(?:system|passthru|exec|shell_exec)\(\s*` + quoted + `\s*\)$`),
		fails: "PHP Fatal error:  Allowed memory size of 134217728 bytes exhausted (tried to allocate 134217736 bytes) in Command line code on line 1\n", code: 255}
	rubyLang = interp{name: "ruby", eval: "e", skip: "rI", lines: true, noun: "ruby: No such file or directory -- %s (LoadError)%.0s",
		say: regexp.MustCompile(`^puts\s*\(?\s*` + quoted + `\s*\)?$`), run: regexp.MustCompile(`^(?:system|exec)\s*\(?\s*` + quoted + `\s*\)?$`),
		fails: "[FATAL] failed to allocate memory\n", code: 1}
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

func nodeVersion() string { v, _ := world.NodeVersion(); return v }

func node(ctx context.Context, p *shell.Proc) int {
	if first(p, "-v", "--version") {
		_, _ = io.WriteString(p.Stdout, nodeVersion()+"\n")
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
	if len(p.Args) > 0 && strings.HasPrefix(p.Args[0], "-") && slices.ContainsFunc(p.Args, func(a string) bool { return strings.HasPrefix(a, "-S") }) && unix.ServePHP != nil {
		return unix.ServePHP(ctx, p)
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

var literal = regexp.MustCompile(`"(?:[^"\\\n]|\\.)*"`)

// builtELF looks like what a compiler makes: an x86-64 header, code, and the texts the source has. It is nil if there is
// no memory for it.
func builtELF(ctx context.Context, p *shell.Proc, kind uint16, src string) []byte {
	code, texts := codeOf(ctx, src), literals(ctx, src)
	data := (codeAt + len(code) + 0xfff) &^ 0xfff
	if code == nil || budget.From(ctx).Charge(int64(data+len(texts))) != nil {
		return nil
	}
	b := make([]byte, max(15_800, data+len(texts)+0x1dd0)&^7)
	le := binary.LittleEndian
	copy(b, "\x7fELF\x02\x01\x01")
	le.PutUint16(b[16:], kind)
	le.PutUint16(b[18:], 0x3e)
	le.PutUint32(b[20:], 1)
	le.PutUint64(b[24:], codeAt)
	le.PutUint64(b[32:], 64)
	le.PutUint64(b[40:], uint64(len(b)-31*64))
	shape := []uint16{64, 56, 13, 64, 31, 30}
	if kind == 1 { // an object has no segments
		shape = []uint16{64, 0, 0, 64, 14, 13}
		le.PutUint64(b[24:], 0)
		le.PutUint64(b[32:], 0)
		le.PutUint64(b[40:], uint64(len(b)-14*64))
	} else {
		at := uint64(data + (len(texts)+0xdb8)&^7)                                                                                                                                      //nolint:gosec // not negative
		world.Segments(b, world.Layout{Text: uint64(len(code)) + codeAt + 0x4d - 0x1000, ReadOnly: uint64(data), ReadOnlyLen: uint64(len(texts)+0x114) &^ 7, Data: at, DataLen: 0x25c}) //nolint:gosec // the same
	}
	for i, v := range shape {
		le.PutUint16(b[52+2*i:], v)
	}
	_, _ = rng{p.Deps.Machine.Seed.Rand("cc/" + src[:min(len(src), 4096)])}.Read(b[0x1000:codeAt])
	copy(b[0x318:], "/lib64/ld-linux-x86-64.so.2\x00")
	copy(b[0x480:], "\x00__cxa_finalize\x00__libc_start_main\x00puts\x00libc.so.6\x00GLIBC_2.2.5\x00GLIBC_2.34\x00")
	copy(b[codeAt:], code)
	copy(b[data+4:], texts)
	copy(b[data+len(texts)+0x1010:], "GCC: "+gccPackage+"\x00")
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
			q := *child(p)
			q.Dir = loc(p, p.Args[i])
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
			if r != nil && len(r.lines()) > 0 {
				_, _ = fmt.Fprintf(p.Stdout, "make: '%s' is up to date.\n", g)
			} else {
				_, _ = fmt.Fprintf(p.Stdout, "make: Nothing to be done for '%s'.\n", g)
			}
		}
	}
	return 0
}

// rule is what a target needs. The targets of one line have the same lists, each of them held once.
type rule struct {
	deps   [][]string
	recipe []*[]string
}

func (r *rule) needs() iter.Seq[string] {
	return func(yield func(string) bool) {
		for _, l := range r.deps {
			for _, d := range l {
				if !yield(d) {
					return
				}
			}
		}
	}
}

func (r *rule) lines() (l []string) {
	if len(r.recipe) == 1 {
		return *r.recipe[0]
	}
	for _, b := range r.recipe {
		l = append(l, *b...)
	}
	return l
}

type maker struct {
	p                     *shell.Proc
	ctx                   context.Context
	dir, first            string
	vars                  map[string]string
	rules                 map[string]*rule
	done                  map[string]bool
	ran, size, work       int
	dry, quiet, all, goOn bool
}

// maxMade is how much a makefile may make of itself: a line of it may name thousands of targets by one variable, and
// each of those costs something.
const maxMade = 16 << 20

// grow counts n bytes that are about to be kept, and reports whether there is room for them.
func (m *maker) grow(n int) bool {
	m.size += n
	return m.size <= maxMade && shell.Charge(m.ctx, int64(n))
}

// may counts n steps of work, and reports whether to go on.
func (m *maker) may(n int) bool {
	if m.work += n; m.work < 64<<10 {
		return true
	}
	if budget.Rest(m.ctx) != nil {
		return false
	}
	m.work = 0
	return true
}

func (m *maker) read(src string, fixed map[string]bool) (int, string) {
	const exhausted = "virtual memory exhausted"
	src = strings.ReplaceAll(src, "\\\n", " ")
	var at *[]string // the recipe that lines go to
	for i, l := range strings.Split(src, "\n") {
		if !m.may(64 + len(l)) {
			return i + 1, exhausted
		}
		if strings.HasPrefix(l, "\t") {
			if at != nil {
				*at = append(*at, l[1:])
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
			if !m.grow(len(v)) || len(m.vars) > 5000 {
				return i + 1, exhausted
			}
			m.vars[k] = v
			at = nil
		case colon > 0:
			at = new([]string)
			text, inline, _ := strings.Cut(l[colon+1:], ";")
			if inline != "" {
				*at = append(*at, inline)
			}
			deps := strings.Fields(m.expand(text, nil, 0))
			if !m.grow(32 * len(deps)) {
				return i + 1, exhausted
			}
			for _, t := range strings.Fields(m.expand(l[:colon], nil, 0)) {
				if !m.may(64) || !m.grow(64) {
					return i + 1, exhausted
				}
				r := m.rules[t]
				if r == nil {
					r = &rule{}
					m.rules[t] = r
				}
				if len(deps) > 0 {
					r.deps = append(r.deps, deps)
				}
				r.recipe = append(r.recipe, at)
				if m.first == "" && t[0] != '.' && !strings.Contains(t, "%") {
					m.first = t
				}
				if len(m.rules) > 5000 {
					return i + 1, exhausted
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
	if !m.may(64 + len(s)) { // forty variables in each of twenty would go on for ever
		return ""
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
	if depth > 100 || len(m.done) > 5000 || !m.may(256) {
		return 2
	}
	m.done[t] = true
	r := m.rules[t]
	stem := ""
	if r == nil || len(r.lines()) == 0 {
		for pat, x := range m.rules { // %.o: %.c
			if a, z, ok := strings.Cut(pat, "%"); ok && len(t) >= len(a)+len(z) && strings.HasPrefix(t, a) && strings.HasSuffix(t, z) {
				stem = t[len(a) : len(t)-len(z)]
				q := &rule{recipe: x.recipe}
				if r != nil {
					q.deps = r.deps
				}
				var l []string
				for d := range x.needs() {
					if !m.may(64) || !m.grow(16+len(d)+len(stem)) {
						return 2
					}
					l = append(l, strings.ReplaceAll(d, "%", stem))
				}
				if len(l) > 0 {
					q.deps = append(slices.Clip(q.deps), l)
				}
				r = q
				break
			}
		}
	}
	if src := strings.TrimSuffix(t, ".o") + ".c"; r == nil && strings.HasSuffix(t, ".o") && exists(m.p, src) {
		r = &rule{deps: [][]string{{src}}, recipe: []*[]string{{"$(CC) $(CFLAGS) $(CPPFLAGS) -c -o $@ $<"}}}
	} else if r == nil && exists(m.p, t+".c") && !exists(m.p, t) {
		r = &rule{deps: [][]string{{t + ".c"}}, recipe: []*[]string{{"$(CC) $(CFLAGS) $(LDFLAGS) $< $(LDLIBS) -o $@"}}}
	}
	i, err := m.p.FS.Stat(loc(m.p, t))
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
	for d := range r.needs() {
		if !m.may(256) {
			return 2
		}
		ran := m.ran
		if st := m.make(d, t, depth+1); st != 0 {
			return st
		}
		j, err := m.p.FS.Stat(loc(m.p, d))
		stale = stale || m.ran > ran || err == nil && i.Node != nil && j.MTime.After(i.MTime)
	}
	if !stale {
		return 0
	}
	recipe := r.lines()
	if len(recipe) == 0 {
		return 0
	}
	auto := map[byte]string{'@': t, '^': "", '*': stem, '<': "", '?': ""}
	if len(r.deps) > 0 {
		all := strings.Join(slices.Concat(r.deps...), " ")
		auto['^'], auto['?'], auto['<'] = all, all, r.deps[0][0]
	}
	for _, c := range recipe {
		if !m.may(256) {
			return 2
		}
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
		if st := child(m.p).Script(m.ctx, c); st != 0 {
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

// pyString reads a literal and returns how long it was.
func pyString(l string, raw bool) (string, int, bool) {
	q := l[:1]
	if strings.HasPrefix(l, q+q+q) {
		q = l[:3]
	}
	var b strings.Builder
	for i := len(q); i < len(l); i++ {
		if strings.HasPrefix(l[i:], q) {
			return b.String(), i + len(q), true
		}
		if l[i] != '\\' || i+1 >= len(l) {
			b.WriteByte(l[i])
			continue
		}
		if raw {
			b.WriteString(l[i : i+2])
			i++
			continue
		}
		i++
		if k := strings.IndexByte("ntrab0", l[i]); k >= 0 {
			b.WriteByte("\n\t\r\a\b\x00"[k])
		} else if l[i] == 'x' && i+2 < len(l) {
			h, err := hex.DecodeString(l[i+1 : i+3])
			if err != nil {
				return "", 0, false
			}
			b.Write(h)
			i += 2
		} else {
			if strings.IndexByte(`\'"`, l[i]) < 0 {
				b.WriteByte('\\')
			}
			b.WriteByte(l[i])
		}
	}
	return "", 0, false
}
