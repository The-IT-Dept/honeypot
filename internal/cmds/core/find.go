package core

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"path"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/cmds/core/cfmt"
	"github.com/the-it-dept/honeypot/internal/cmds/core/rx"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

func init() { bin(find, "find") }

// finder evaluates an expression for each file.
type finder struct {
	ctx            context.Context
	p              *shell.Proc
	o              *out
	args           []string
	i              int
	terms          []term
	depth          int
	mindep, maxdep int
	post           bool // -depth
	explicit       bool // -depth was asked for, not implied by -delete
	pruned         bool // -prune is in the expression
	acted          bool
	follow         byte // H, L or P
	oneFS          bool
	warn           bool
	syntax         string // of -regex
	start          time.Time
	origin         time.Time // what -mtime counts from
	status         int
	quit, prune    bool
	ids            *ids
	batches        []*batch
	files          map[string]*out
	saves          []func()      // write what files holds
	answers        *bufio.Reader // to -ok
	roots          []string
}

type found struct {
	vfs.Info
	show  string
	depth int
	root  string
}

type test func(f *found) bool

// term is a word of the expression.
type term struct {
	kind byte // 't' a test or action, '!', '(' or ')', '&' '|' or ',' between two
	text string
	test test
	ours bool // a bracket put round the expression to add -print
}

// batch is the arguments of a -exec … + being gathered.
type batch struct {
	argv  []string
	files []string
	dir   string
	size  int
}

type findError string

func (f *finder) fail(format string, a ...any) { panic(findError(fmt.Sprintf(format, a...))) }

func (f *finder) warning(format string, a ...any) {
	f.o.flush()
	errf(f.p, "warning: "+format, a...)
}

// next is the argument of what.
func (f *finder) next(what string) string {
	if f.i >= len(f.args) {
		f.fail("missing argument to `%s'", what)
	}
	f.i++
	return f.args[f.i-1]
}

// expression reports whether an argument belongs to the expression rather than being a path.
func expression(a string, leading bool) bool {
	switch {
	case len(a) > 1 && a[0] == '-', a == "(" || a == "!":
		return true
	}
	return !leading && (a == ")" || a == ",")
}

// read turns the arguments into terms.
func (f *finder) read() {
	last := ""
	for f.i < len(f.args) {
		a := f.args[f.i]
		if !expression(a, false) {
			msg := fmt.Sprintf("paths must precede expression: `%s'", a)
			if _, err := f.p.FS.Stat(loc(f.p, a)); err == nil && last != "" {
				msg += fmt.Sprintf("\n%s: possible unquoted pattern after predicate `%s'?", f.p.Name, last)
			}
			f.fail("%s", msg)
		}
		f.i++
		if len(f.terms) > 4096 {
			f.fail("expression too long")
		}
		t := term{text: a}
		switch a {
		case "(", ")", ",":
			t.kind = a[0]
		case "!", "-not":
			t.kind = '!'
		case "-a", "-and":
			t.kind = '&'
		case "-o", "-or":
			t.kind = '|'
		default:
			t.kind = 't'
			if t.test = f.primary(a); t.test == nil {
				continue // an option, which is not part of the logic
			}
		}
		last = a
		f.add(t)
	}
}

func (f *finder) add(t term) {
	if n := len(f.terms); n > 0 && strings.IndexByte("t(!", t.kind) >= 0 && strings.IndexByte("t)", f.terms[n-1].kind) >= 0 {
		f.terms = append(f.terms, term{kind: '&', text: "-a"})
	}
	f.terms = append(f.terms, t)
}

// build makes one test of the terms.
func (f *finder) build() test {
	f.i = 0
	if len(f.terms) == 0 {
		return always
	}
	x := f.tree(0, nil)
	if f.i < len(f.terms) {
		if t := f.terms[f.i]; t.kind != ')' {
			f.fail("unexpected extra predicate '%s'", t.text)
		}
		f.fail("you have too many ')'")
	}
	return x
}

// tree reads an expression up to an operator that binds no tighter than prec; before is the term to its left.
func (f *finder) tree(prec int, before *term) test {
	if f.depth++; f.depth > 200 {
		f.fail("expression too deep")
	}
	defer func() { f.depth-- }()
	if f.i >= len(f.terms) {
		f.fail("invalid expression")
	}
	t := &f.terms[f.i]
	var x test
	switch t.kind {
	case '&', '|', ',':
		f.fail("invalid expression; you have used a binary operator '%s' with nothing before it.", t.text)
	case ')':
		switch {
		case before != nil && before.kind != '(' && !t.ours:
			f.fail("expected an expression between '%s' and ')'", before.text)
		case t.ours && before != nil && before.kind != '(':
			f.fail("expected an expression after '%s'", before.text)
		}
		f.fail("invalid expression; you have too many ')'")
	case '!':
		f.i++
		y := f.tree(4, t)
		x = func(i *found) bool { return !y(i) }
	case '(':
		f.i++
		if f.i >= len(f.terms) || f.terms[f.i].ours && f.terms[f.i].kind == ')' {
			f.fail("invalid expression; expected to find a ')' but didn't see one. Perhaps you need an extra predicate after '('")
		}
		if f.terms[f.i].kind == ')' {
			f.fail("invalid expression; empty parentheses are not allowed.")
		}
		if x = f.tree(0, t); f.i >= len(f.terms) || f.terms[f.i].kind != ')' {
			f.fail("invalid expression; I was expecting to find a ')' somewhere but did not see one.")
		}
		f.i++
	default:
		x = t.test
		f.i++
	}
	for f.i < len(f.terms) {
		op := &f.terms[f.i]
		binds := map[byte]int{',': 1, '|': 2, '&': 3}[op.kind]
		if binds == 0 || binds <= prec {
			break
		}
		f.i++
		a, b := x, f.tree(binds, op)
		switch op.kind {
		case '&':
			x = func(i *found) bool { return a(i) && b(i) }
		case '|':
			x = func(i *found) bool { return a(i) || b(i) }
		default:
			x = func(i *found) bool { a(i); return b(i) }
		}
	}
	return x
}

// amount reads +N, -N or N. A count of time may have a fraction.
func (f *finder) amount(what, all string) (sign byte, v float64) {
	s := all
	if s != "" && (s[0] == '+' || s[0] == '-') {
		sign, s = s[0], s[1:]
	}
	v, err := strconv.ParseFloat(s, 64)
	timed := strings.HasSuffix(what, "time") || strings.HasSuffix(what, "min")
	if err != nil || s[0] < '0' && s[0] != '.' || s[0] > '9' || v > 1<<62 || !timed && strings.Trim(s, "0123456789") != "" {
		f.fail("invalid argument `%s' to `%s'", all, what)
	}
	return sign, v
}

func (f *finder) count(what, s string) func(n int64) bool {
	sign, x := f.amount(what, s)
	v := int64(x)
	return func(n int64) bool {
		switch sign {
		case '+':
			return n > v
		case '-':
			return n < v
		}
		return n == v
	}
}

// age compares times: days are counted from nought, minutes from one.
func (f *finder) age(what, s string) func(t time.Time) bool {
	sign, v := f.amount(what, s)
	days := strings.HasSuffix(what, "time")
	return func(t time.Time) bool {
		if !days {
			n := f.origin.Sub(t).Minutes()
			return sign == '+' && n > v || sign == '-' && n < v || sign == 0 && n >= v-1 && n < v
		}
		n := f.origin.Sub(t).Hours() / 24
		return sign == '+' && n >= v+1 || sign == '-' && n < v || sign == 0 && n >= v && n < v+1
	}
}

func always(*found) bool { return true }

var regexTypes = []string{"findutils-default", "ed", "emacs", "gnu-awk", "grep", "posix-awk", "awk", "posix-basic", "posix-egrep", "egrep", "posix-extended", "posix-minimal-basic", "sed"}

// fromEmacs puts a regular expression of Emacs, find's own kind, the way grep has it.
func fromEmacs(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\\' && i+1 < len(s):
			if i++; strings.IndexByte("+?{}", s[i]) < 0 {
				b.WriteByte(c)
			}
			b.WriteByte(s[i])
		case (c == '+' || c == '?') && i > 0:
			b.WriteByte('\\')
			b.WriteByte(c)
		case c == '[':
			end := strings.IndexByte(s[min(i+2, len(s)):], ']')
			if end < 0 {
				b.WriteString(s[i:])
				return b.String()
			}
			set := s[i+1 : i+2+end]
			if strings.Contains(set, "[:") { // it has no classes
				set = strings.ReplaceAll(set, "[", "") + "["
			}
			b.WriteString("[" + set + "]")
			i += end + 2
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

func (f *finder) regex(arg, v string) test {
	syntax := rx.Basic
	pat := v
	switch f.syntax {
	case "", "findutils-default", "emacs":
		pat = fromEmacs(v)
	case "gnu-awk", "posix-awk", "awk", "posix-egrep", "egrep", "posix-extended":
		syntax = rx.Extended
	}
	re, err := rx.Compile(pat, syntax, rx.Options{Fold: arg == "-iregex", Line: true})
	if err != nil {
		text := err.Error()
		if strings.HasPrefix(text, "Unmatched [") {
			text = "Invalid regular expression"
		}
		f.fail("failed to compile regular expression '%s': %s", v, text)
	}
	return func(i *found) bool { return re.MatchString(i.show) }
}

// global notes an option that counts for the whole command, wherever it stands.
func (f *finder) global(arg string) {
	if n := len(f.terms); f.warn && n > 0 {
		before := f.terms[n-1].text
		for _, t := range f.terms { // the first is the one named
			if t.kind != '&' {
				before = t.text
				break
			}
		}
		f.warning("you have specified the global option %s after the argument %s, but global options are not positional, i.e., %s affects tests specified before it as well as those specified after it.  Please specify global options before other arguments.", arg, before, arg)
	}
}

// stat is the file a test names: the file itself, or with -L what a link leads to.
func (f *finder) stat(name string) vfs.Info {
	get := f.p.FS.Stat
	if f.follow == 'P' {
		get = f.p.FS.Lstat
	}
	i, err := get(loc(f.p, name))
	if err != nil || name == "" {
		if err == nil {
			err = syscall.ENOENT
		}
		f.fail("%s: %s", curly(name), errno(err))
	}
	return i
}

// newer is -newerXY: is time X of the file later than time Y of another, or than a date?
func (f *finder) newer(arg, xy string) test {
	if strings.IndexByte("aBcm", xy[0]) < 0 || strings.IndexByte("aBcmt", xy[1]) < 0 {
		f.fail("invalid predicate `%s'", arg)
	}
	if f.i >= len(f.args) {
		f.fail("The %s test needs an argument", curly(arg))
	}
	if strings.Contains(xy, "B") {
		f.o.flush()
		errf(f.p, "This system does not provide a way to find the birth time of a file.")
		f.fail("invalid predicate `%s'", arg)
	}
	v := f.next(arg)
	var at time.Time
	if xy[1] == 't' {
		t, ok := parseDate(v, now(f.p))
		if !ok {
			f.fail("I cannot figure out how to interpret %s as a date or time", curly(v))
		}
		at = t
	} else {
		at = stamp(f.stat(v), xy[1])
	}
	return func(i *found) bool { return stamp(i.Info, xy[0]).After(at) }
}

// stamp is one of a file's times: accessed, changed or modified.
func stamp(i vfs.Info, which byte) time.Time {
	switch which {
	case 'a', 'A':
		return i.Accessed()
	case 'c', 'C':
		return i.Changed()
	}
	return i.MTime
}

func letter(m fs.FileMode) string {
	if t := modeString(m)[:1]; t != "-" {
		return t
	}
	return "f"
}

// owner is the number of a user or group given by name or number.
func (f *finder) owner(arg, v string) int {
	names, what := f.ids.users, "the name of a known user"
	if arg == "-group" {
		names, what = f.ids.groups, "the name of an existing group"
	}
	if v == "" {
		f.fail("The argument to %s should not be empty", arg)
	}
	for k, n := range names {
		if n == v {
			return k
		}
	}
	id, err := strconv.Atoi(v)
	if err != nil || id < 0 {
		f.fail("%s is not %s", curly(v), what)
	}
	return id
}

// file is where -fprint and its like write.
func (f *finder) file(name string) *out {
	switch name {
	case "/dev/stdout":
		return f.o
	case "/dev/stderr":
		if f.files[name] == nil {
			f.files[name] = &out{b: bufio.NewWriter(f.p.Stderr), ok: true}
		}
	}
	if f.files[name] == nil {
		if err := save(f.p, name, nil, umasked, false); err != nil {
			f.fail("%s: %s", curly(name), errno(err))
		}
		var b bytes.Buffer
		o := &out{b: newBounded(f.ctx, &b), ok: true}
		f.files[name] = o
		f.saves = append(f.saves, func() { o.flush(); _ = save(f.p, name, b.Bytes(), umasked, true) })
	}
	return f.files[name]
}

// primary reads the arguments of a test, an action or an option. An option gives nil.
func (f *finder) primary(arg string) test {
	if xy, ok := strings.CutPrefix(arg, "-newer"); ok && len(xy) == 2 {
		return f.newer(arg, xy)
	}
	switch arg {
	case "-help", "--help":
		f.o.flush()
		f.status = help(f.p)
		panic(findError(""))
	case "-version", "--version":
		f.o.flush()
		f.status = version(f.p)
		panic(findError(""))
	case "-name", "-iname":
		v := f.next(arg)
		if f.warn && strings.Contains(v, "/") && v != "/" {
			f.warning("%s matches against basenames only, but the given pattern contains a directory separator (‘/’), thus the expression will evaluate to false all the time.  Did you mean %s?", curly(arg), curly(strings.Replace(arg, "name", "wholename", 1)))
		}
		return func(i *found) bool { return fnmatch(v, path.Base(i.show), arg == "-iname") }
	case "-path", "-ipath", "-wholename", "-iwholename":
		v := f.next(arg)
		if f.warn && len(v) > 1 && strings.HasSuffix(v, "/") {
			f.warning("%s %s will not match anything because it ends with /.", arg, v)
		}
		return func(i *found) bool { return fnmatch(v, i.show, arg[1] == 'i') }
	case "-regex", "-iregex":
		return f.regex(arg, f.next(arg))
	case "-regextype":
		v := f.next(arg)
		if f.syntax = v; !strings.Contains(" "+strings.Join(regexTypes, " ")+" ", " "+v+" ") {
			f.fail("Unknown regular expression type %s; valid types are ‘%s’.", curly(v), strings.Join(regexTypes, "’, ‘"))
		}
		return nil
	case "-lname", "-ilname":
		v := f.next(arg)
		return func(i *found) bool { return i.Mode&fs.ModeSymlink != 0 && fnmatch(v, i.Target, arg == "-ilname") }
	case "-type", "-xtype":
		return f.kinds(arg, f.next(arg))
	case "-size":
		return f.size(f.next(arg))
	case "-empty":
		return func(i *found) bool {
			if i.Mode.IsDir() {
				l, err := listDir(f.p.FS, i.Path)
				return err == nil && len(l) == 0
			}
			return i.Mode.IsRegular() && i.Len() == 0
		}
	case "-mtime", "-atime", "-ctime", "-mmin", "-amin", "-cmin":
		n := f.age(arg, f.next(arg))
		return func(i *found) bool { return n(stamp(i.Info, arg[1])) }
	case "-used":
		n := f.age("-usedtime", f.next(arg))
		return func(i *found) bool {
			d := i.Accessed().Sub(i.Changed())
			return d >= 0 && n(f.origin.Add(-d))
		}
	case "-newer", "-anewer", "-cnewer":
		at := f.stat(f.next(arg)).MTime
		return func(i *found) bool {
			return stamp(i.Info, map[bool]byte{true: 'm', false: arg[1]}[arg == "-newer"]).After(at)
		}
	case "-daystart":
		y, m, d := f.start.Date()
		f.origin = time.Date(y, m, d+1, 0, 0, 0, 0, f.start.Location())
		return nil
	case "-perm":
		return f.perm(f.next(arg))
	case "-user", "-group":
		id := f.owner(arg, f.next(arg))
		return func(i *found) bool { return arg == "-user" && i.UID == id || arg == "-group" && i.GID == id }
	case "-uid", "-gid", "-links", "-inum":
		n := f.count(arg, f.next(arg))
		return func(i *found) bool {
			return n(map[string]func() int64{"-uid": func() int64 { return int64(i.UID) }, "-gid": func() int64 { return int64(i.GID) },
				"-links": func() int64 { return int64(f.p.FS.Links(i.Info)) }, "-inum": func() int64 { return int64(i.Ino) }}[arg]()) //nolint:gosec // our own numbers
		}
	case "-samefile":
		like := f.stat(f.next(arg))
		return func(i *found) bool { return i.Ino == like.Ino && vfs.Mount(i.Path) == vfs.Mount(like.Path) }
	case "-nouser":
		return func(i *found) bool { return f.ids.users[i.UID] == "" }
	case "-nogroup":
		return func(i *found) bool { return f.ids.groups[i.GID] == "" }
	case "-readable", "-writable", "-executable":
		return func(i *found) bool {
			t := *i
			if i.Mode&fs.ModeSymlink != 0 {
				to, err := f.p.FS.Stat(i.Path)
				if err != nil {
					return false
				}
				t.Info = to
			}
			switch arg {
			case "-executable":
				return t.Mode.IsDir() && may(f.p, t.Info, 1) || !t.Mode.IsDir() && f.p.FS.CanExec(t.Path)
			case "-readable":
				return may(f.p, t.Info, 4)
			}
			return may(f.p, t.Info, 2)
		}
	case "-fstype":
		v := f.next(arg)
		return func(i *found) bool { return fsType(i.Path) == v }
	case "-context":
		f.next(arg)
		f.fail("invalid predicate -context: SELinux is not enabled.")
	case "-true":
		return always
	case "-false":
		return func(*found) bool { return false }
	case "-maxdepth", "-mindepth":
		f.global(arg)
		v := f.next(arg)
		n, err := strconv.Atoi(v)
		if err != nil || strings.Trim(v, "0123456789") != "" {
			f.fail("Expected a positive decimal integer argument to %s, but got %s", arg, curly(v))
		}
		if arg == "-maxdepth" {
			f.maxdep = n
		} else {
			f.mindep = n
		}
		return nil
	case "-depth", "-d":
		if f.global(arg); arg == "-d" && f.warn {
			f.warning("the -d option is deprecated; please use -depth instead, because the latter is a POSIX-compliant feature.")
		}
		f.post, f.explicit = true, true
		return nil
	case "-xdev", "-mount", "-noleaf", "-ignore_readdir_race", "-noignore_readdir_race":
		f.global(arg)
		f.oneFS = f.oneFS || arg == "-xdev" || arg == "-mount"
		return nil
	case "-files0-from":
		f.global(arg)
		f.from(f.next(arg))
		return nil
	case "-follow":
		f.follow = 'L'
		return nil
	case "-nowarn", "-warn":
		f.warn = arg == "-warn"
		return nil
	case "-prune":
		f.pruned = true
		return func(*found) bool { f.prune = true; return true }
	}
	return f.action(arg)
}

// from takes the starting points from a file, each ending in a nul.
func (f *finder) from(name string) {
	if len(f.roots) > 0 {
		errf(f.p, "extra operand %s", curly(f.roots[0]))
		f.fail("file operands cannot be combined with -files0-from")
	}
	b, err := slurpFile(f.ctx, f.p, name)
	if err != nil {
		f.fail("cannot open %s for reading: %s", curly(name), errno(err))
	}
	f.roots = []string{}
	if name == "-" {
		name = "(standard input)"
	}
	for n, r := range strings.Split(strings.TrimSuffix(string(b), "\x00"), "\x00") {
		if r == "" && len(b) > 0 {
			f.status = errf(f.p, "%s:%d: invalid zero-length file name", curly(name), n+1)
		} else if r != "" && len(f.roots) < maxWalk {
			f.roots = append(f.roots, r)
		}
	}
}

func (f *finder) kinds(arg, v string) test {
	if v == "" {
		f.fail("Arguments to %s should contain at least one letter", arg)
	}
	for i := 0; i < len(v); i++ {
		switch {
		case strings.IndexByte("bcdpfls", v[i]) < 0:
			f.fail("Unknown argument to %s: %c", arg, v[i])
		case i+1 == len(v):
		case v[i+1] != ',':
			f.fail("Must separate multiple arguments to %s using: ','", arg)
		case i+2 == len(v):
			f.fail("Last file type in list argument to %s is missing, i.e., list is ending on: ','", arg)
		default:
			i++
		}
	}
	return func(i *found) bool {
		m := i.Mode
		if arg == "-xtype" && m&fs.ModeSymlink != 0 {
			if t, err := f.p.FS.Stat(i.Path); err == nil {
				m = t.Mode
			}
		} else if arg == "-xtype" && f.follow == 'L' {
			if t, err := f.p.FS.Lstat(loc(f.p, i.show)); err == nil {
				m = t.Mode
			}
		}
		return strings.Contains(v, letter(m))
	}
}

func (f *finder) size(v string) test {
	if v == "" {
		f.fail("invalid null argument to -size")
	}
	unit, n := int64(512), v
	switch c := v[len(v)-1]; c {
	case 'c', 'w', 'b', 'k', 'M', 'G':
		unit = map[byte]int64{'c': 1, 'w': 2, 'b': 512, 'k': 1 << 10, 'M': 1 << 20, 'G': 1 << 30}[c]
		n = v[:len(v)-1]
	default:
		if c < '0' || c > '9' {
			f.fail("invalid -size type `%c'", c)
		}
	}
	if d := strings.TrimLeft(n, "+-"); d == "" || strings.Trim(d, "0123456789") != "" || len(n)-len(d) > 1 || len(d) > 18 {
		f.fail("Invalid argument `%s' to -size", v)
	}
	is := f.count("-size", n)
	return func(i *found) bool { return is((i.Len() + unit - 1) / unit) }
}

func (f *finder) perm(v string) test {
	kind := byte(0)
	s := v
	if s != "" && (s[0] == '-' || s[0] == '/') {
		kind, s = s[0], s[1:]
	}
	m, ok := parseMode(s, 0, false)
	if !ok || v != "" && v[0] == '+' && len(v) > 1 && v[1] >= '0' && v[1] <= '7' {
		f.fail("invalid mode %s", curly(v))
	}
	if m == 0 && kind == '/' && f.warn {
		f.warning("you have specified a mode pattern %s (which is equivalent to /000). The meaning of -perm /000 has now been changed to be consistent with -perm -000; that is, while it used to match no files, it now matches all files.", v)
	}
	return func(i *found) bool {
		h := octal(i.Mode)
		switch kind {
		case '-':
			return h&m == m
		case '/':
			return m == 0 || h&m != 0
		}
		return h == m
	}
}

// line shows a path on the terminal without what would upset it.
func (f *finder) line(o *out, s string) bool {
	if o == f.o && f.p.IsTTY(1) && strings.ContainsFunc(s, func(r rune) bool { return r < ' ' || r == 0x7f }) {
		s = strings.Map(func(r rune) rune {
			if r < ' ' || r == 0x7f {
				return '?'
			}
			return r
		}, s)
	}
	return o.s(s)
}

func (f *finder) action(arg string) test {
	acted := f.acted
	f.acted = true
	switch arg {
	case "-print", "-fprint":
		o := f.o
		if arg[1] == 'f' {
			o = f.file(f.next(arg))
		}
		return func(i *found) bool { return f.line(o, i.show) && o.s("\n") || true }
	case "-print0", "-fprint0":
		o := f.o
		if arg[1] == 'f' {
			o = f.file(f.next(arg))
		}
		return func(i *found) bool { return o.s(i.show, "\x00") || true }
	case "-printf", "-fprintf":
		o := f.o
		if arg[1] == 'f' {
			o = f.file(f.next(arg))
		}
		parts := f.format(f.next(arg))
		return func(i *found) bool {
			for _, x := range parts {
				if x.stop {
					o.flush()
				} else if x.of == nil {
					o.s(x.text)
				} else if s := x.spec.Str(x.of(i)); x.name {
					f.line(o, s)
				} else {
					o.s(s)
				}
			}
			return true
		}
	case "-ls", "-fls":
		o := f.o
		if arg[1] == 'f' {
			o = f.file(f.next(arg))
		}
		l := newLister(f.p, &flags{})
		return func(i *found) bool {
			size := fmt.Sprintf("%8d", i.Len())
			if i.Mode&fs.ModeDevice != 0 {
				a, b := device(i.Info)
				size = fmt.Sprintf("%3d, %3d", a, b)
			}
			n := escapeName(i.show)
			if i.Mode&fs.ModeSymlink != 0 {
				n += " -> " + escapeName(i.Target)
			}
			return o.f("%9d %6d %s %3d %-8s %-8s %s %s %s\n", i.Ino, (i.Blocks()+1)/2, modeString(i.Mode), f.p.FS.Links(i.Info),
				f.ids.user(i.UID), f.ids.group(i.GID), size, l.time(i.MTime), n) || true
		}
	case "-quit":
		f.acted = acted
		return func(*found) bool { f.quit = true; return false } // nothing after it is done either
	case "-delete":
		f.post = true
		return func(i *found) bool {
			if i.show == "." {
				return true
			}
			if err := f.p.FS.Remove(loc(f.p, i.show)); err != nil {
				f.o.flush()
				f.status = errf(f.p, "cannot delete %s: %s", curly(i.show), errno(err))
				return false
			}
			return true
		}
	case "-exec", "-execdir", "-ok", "-okdir":
		return f.exec(arg)
	}
	f.fail("unknown predicate `%s'", arg)
	return nil
}

// escapeName writes a name as C would, with a backslash before spaces too, as find -ls does.
func escapeName(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case strings.IndexByte(" \\\"", c) >= 0:
			b.WriteByte('\\')
			b.WriteByte(c)
		case c >= 7 && c <= 13:
			b.WriteByte('\\')
			b.WriteByte("abtnvfr"[c-7])
		case c < ' ' || c >= 0x7f:
			fmt.Fprintf(&b, `\%03o`, c)
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

func (f *finder) exec(arg string) test {
	inDir, asks := strings.HasSuffix(arg, "dir"), strings.HasPrefix(arg, "-ok")
	var argv []string
	uses := 0
	for {
		if f.i >= len(f.args) {
			f.fail("missing argument to `%s'", arg)
		}
		a := f.next(arg)
		if a == ";" {
			break
		}
		if a == "+" && !asks && len(argv) > 0 && argv[len(argv)-1] == "{}" {
			if uses > 1 {
				f.fail("Only one instance of {} is supported with %s ... +", arg)
			}
			f.path(arg, inDir)
			b := &batch{argv: argv[:len(argv)-1], dir: f.p.Dir}
			f.batches = append(f.batches, b)
			in := ""
			return func(i *found) bool {
				name := i.show
				if inDir {
					n, dir, key := below(f.p, i)
					if key != in {
						f.run(b)
					}
					name, b.dir, in = n, dir, key
				}
				b.files = append(b.files, name)
				if b.size += len(name); b.size > 120<<10 {
					f.run(b)
				}
				return true
			}
		}
		if strings.Contains(a, "{}") {
			uses++
		}
		argv = append(argv, a)
	}
	if len(argv) == 0 {
		f.fail("invalid argument `;' to `%s'", arg)
	}
	f.path(arg, inDir)
	return func(i *found) bool {
		name, dir := i.show, f.p.Dir
		if asks && !f.ask(argv[0], name) {
			return false
		}
		if inDir {
			name, dir, _ = below(f.p, i)
		}
		args := make([]string, len(argv))
		for n, a := range argv {
			if budget.Replaced(a, "{}", name, -1) >= argRoom {
				f.o.flush()
				f.fail("command too long")
			}
			args[n] = strings.ReplaceAll(a, "{}", name)
		}
		return f.spawn(args, dir) == 0
	}
}

// below is a file as its own directory sees it, that directory, and a key for the batch it goes in.
func below(p *shell.Proc, i *found) (name, dir, key string) {
	s := strings.TrimRight(i.show, "/")
	if s == "" {
		return "/", "/", "root"
	}
	name, key = "./"+path.Base(s)+i.show[len(s):], path.Dir(s)
	if i.depth == 0 {
		key = "root of " + key
	}
	if dir = loc(p, path.Dir(s)); s == "." {
		dir = p.Dir
	}
	return name, dir, key
}

// path refuses -execdir when the search path has the directory it is in.
func (f *finder) path(arg string, inDir bool) {
	if !inDir {
		return
	}
	for _, d := range strings.Split(f.p.Getenv("PATH"), ":") {
		switch {
		case d == "" || d == ".":
			f.fail("The current directory is included in the PATH environment variable, which is insecure in combination with the %s action of find.  Please remove the current directory from your $PATH (that is, remove \".\", doubled colons, or leading or trailing colons)", arg)
		case d[0] != '/':
			f.fail("The relative path %s is included in the PATH environment variable, which is insecure in combination with the %s action of find.  Please remove that entry from $PATH", curly(d), arg)
		}
	}
}

func (f *finder) ask(prog, name string) bool {
	f.o.flush()
	_, _ = fmt.Fprintf(f.p.Stderr, "< %s ... %s > ? ", prog, name)
	if f.answers == nil {
		f.answers = bufio.NewReaderSize(f.p.Stdin, 4096)
	}
	l, _ := f.answers.ReadSlice('\n')
	return len(l) > 0 && (l[0] == 'y' || l[0] == 'Y')
}

func (f *finder) spawn(args []string, dir string) int {
	f.o.flush()
	m, st := lookPath(f.p, args[0])
	if args[0] == "." || args[0] == ".." {
		m, st = "Permission denied", 126
	}
	if st != 0 {
		errf(f.p, "%s: %s", curly(args[0]), m)
		return st
	}
	q := with(f.p, nil, nil, nil)
	q.Dir = dir
	return q.Exec(f.ctx, args[0], args[1:]...)
}

func (f *finder) run(b *batch) {
	if len(b.files) > 0 && f.spawn(append(append([]string(nil), b.argv...), b.files...), b.dir) != 0 {
		f.status = 1
	}
	b.files, b.size = nil, 0
}

// piece is a part of a -printf format: plain text, or something about the file.
type piece struct {
	text string
	spec cfmt.Spec
	of   func(i *found) string
	name bool // a path, which the terminal gets cleaned
	stop bool // \c
}

// format reads the format of -printf.
func (f *finder) format(s string) []piece {
	var l []piece
	var b strings.Builder
	add := func(p piece) {
		if b.Len() > 0 {
			l = append(l, piece{text: b.String()})
			b.Reset()
		}
		l = append(l, p)
	}
	for n := 0; n < len(s); n++ {
		if s[n] == '\\' {
			if n++; n == len(s) {
				f.warning("escape `\\' followed by nothing at all")
				b.WriteByte('\\')
				break
			}
			switch c := s[n]; {
			case c == 'c':
				add(piece{stop: true})
				return l
			case c >= '0' && c <= '7':
				v, k := 0, n
				for ; k < len(s) && k < n+3 && s[k] >= '0' && s[k] <= '7'; k++ {
					v = v<<3 | int(s[k]-'0')
				}
				n = k - 1
				b.WriteByte(byte(v))
			case strings.IndexByte(`abfnrtv\`, c) >= 0:
				b.WriteByte("\a\b\f\n\r\t\v\\"[strings.IndexByte(`abfnrtv\`, c)])
			default:
				f.warning("unrecognized escape `\\%c'", c)
				b.WriteString(s[n-1 : n+1])
			}
			continue
		}
		if s[n] != '%' {
			b.WriteByte(s[n])
			continue
		}
		k := n + 1
		for k < len(s) && strings.IndexByte("-+ #0123456789.", s[k]) >= 0 {
			k++
		}
		if k == len(s) {
			f.fail("error: %% at end of format string")
		}
		spec, _ := cfmt.Parse(s[n+1:k] + "s")
		c := s[k]
		x := piece{spec: spec, name: strings.IndexByte("pPfhHl", c) >= 0}
		switch {
		case c == '%':
			b.WriteByte('%')
		case strings.IndexByte("{[(", c) >= 0:
			f.fail("error: the format directive `%%%c' is reserved for future use", c)
		case strings.IndexByte("ABCT", c) >= 0:
			if k+1 == len(s) {
				f.warning("format directive `%%%c' should be followed by another character", c)
				b.WriteString(s[n:])
				return append(l, piece{text: b.String()})
			}
			k++
			as := s[k]
			x.of = func(i *found) string { return f.when(as, stamp(i.Info, c), c == 'B') }
			add(x)
		case strings.IndexByte("abcdDfFgGhHiklmMnpPsStuUyYZ", c) >= 0:
			alt := strings.Contains(s[n:k], "#")
			x.of = func(i *found) string { return f.about(c, i, alt) }
			add(x)
		default:
			f.warning("unrecognized format directive `%%%c'", c)
			b.WriteString(s[n : k+1])
		}
		n = k
	}
	if b.Len() > 0 {
		l = append(l, piece{text: b.String()})
	}
	return l
}

// when is a time by one letter of date's formats, where the seconds have a fraction.
func (f *finder) when(as byte, t time.Time, unknown bool) string {
	t = t.In(f.start.Location())
	if unknown {
		return "" // the birth time, which find does not know
	}
	frac := fmt.Sprintf(".%09d0", t.Nanosecond())
	switch as {
	case '@':
		return strconv.FormatInt(t.Unix(), 10) + frac
	case '+':
		return t.Format("2006-01-02+15:04:05") + frac
	case 'S':
		return t.Format("05") + frac
	case 'T', 'X':
		return t.Format("15:04:05") + frac
	}
	return cfmt.Time("%"+string(rune(as)), t)
}

// about is what a letter of -printf stands for.
func (f *finder) about(c byte, i *found, alt bool) string {
	switch c {
	case 'p':
		return i.show
	case 'P':
		return strings.TrimLeft(strings.TrimPrefix(i.show, i.root), "/")
	case 'H':
		return i.root
	case 'f':
		s := strings.TrimRight(i.show, "/")
		if s == "" {
			return "/"
		}
		if n := path.Base(s); s == i.show {
			return n
		}
		return path.Base(s) + "/"
	case 'h':
		s := strings.TrimRight(i.show, "/")
		if n := strings.LastIndexByte(s, '/'); n >= 0 {
			return s[:n]
		}
		if n := strings.LastIndexByte(i.show, '/'); n >= 0 {
			return i.show[:n]
		}
		return "."
	case 'd':
		return strconv.Itoa(i.depth)
	case 's':
		return strconv.FormatInt(i.Len(), 10)
	case 'S':
		if i.Len() == 0 {
			return "1"
		}
		return strconv.FormatFloat(float64(i.Blocks()*512)/float64(i.Len()), 'g', 6, 64)
	case 'k':
		return strconv.FormatInt((i.Blocks()+1)/2, 10)
	case 'b':
		return strconv.FormatInt(i.Blocks(), 10)
	case 'm':
		s := strconv.FormatUint(uint64(octal(i.Mode)), 8)
		if alt && s != "0" {
			s = "0" + s
		}
		return s
	case 'M':
		return modeString(i.Mode)
	case 'u':
		return f.ids.user(i.UID)
	case 'g':
		return f.ids.group(i.GID)
	case 'U':
		return strconv.Itoa(i.UID)
	case 'G':
		return strconv.Itoa(i.GID)
	case 'i':
		return strconv.FormatUint(i.Ino, 10)
	case 'n':
		return strconv.Itoa(f.p.FS.Links(i.Info))
	case 'l':
		if i.Mode&fs.ModeSymlink != 0 {
			return i.Target
		}
	case 'y':
		return letter(i.Mode)
	case 'Y':
		if i.Mode&fs.ModeSymlink == 0 {
			return letter(i.Mode)
		}
		t, err := f.p.FS.Stat(i.Path)
		switch {
		case err == nil:
			return letter(t.Mode)
		case errors.Is(err, syscall.ELOOP):
			return "L"
		}
		return "N"
	case 'D':
		a, b, _ := strings.Cut(statDev(i.Info), ",")
		x, _ := strconv.Atoi(a)
		y, _ := strconv.Atoi(b)
		return strconv.Itoa(x<<8 | y)
	case 'F':
		return fsType(i.Path)
	case 't', 'a', 'c':
		t := stamp(i.Info, c).In(f.start.Location())
		return t.Format("Mon Jan _2 15:04:05.") + fmt.Sprintf("%09d0", t.Nanosecond()) + t.Format(" 2006")
	}
	return ""
}

// fsType is the type of the file system a path is on.
func fsType(name string) string {
	switch m := vfs.Mount(name); {
	case m == "/proc":
		return "proc"
	case name == "/sys/fs/cgroup", strings.HasPrefix(name, "/sys/fs/cgroup/"):
		return "cgroup2"
	case m == "/sys":
		return "sysfs"
	case m == "/dev":
		return "devtmpfs"
	case strings.HasPrefix(m, "/dev/pts"):
		return "devpts"
	case strings.HasPrefix(m, "/dev"), strings.HasPrefix(m, "/run"):
		return "tmpfs"
	}
	return "ext4"
}

// may applies the permission bits.
func may(p *shell.Proc, i vfs.Info, bit fs.FileMode) bool {
	if p.FS.UID == 0 {
		return true
	}
	m := i.Mode.Perm()
	switch {
	case i.UID == p.FS.UID:
		m >>= 6
	case i.GID == p.FS.GID:
		m >>= 3
	}
	return m&bit != 0
}

func find(ctx context.Context, p *shell.Proc) (status int) {
	f := &finder{ctx: ctx, p: p, o: stdout(p), maxdep: math.MaxInt, follow: 'P', ids: loadIDs(p), start: now(p), warn: p.IsTTY(0), files: map[string]*out{}}
	f.origin = f.start
	defer f.o.flush()
	defer func() {
		if r := recover(); r != nil {
			e, ok := r.(findError)
			if !ok {
				panic(r)
			}
			f.o.flush()
			if status = f.status; e != "" {
				status = errf(p, "%s", string(e))
			}
		}
	}()
	args, st, ok := f.leading(p.Args)
	if !ok {
		return st
	}
	for len(args) > 0 && !expression(args[0], true) {
		f.roots = append(f.roots, args[0])
		args = args[1:]
	}
	f.args = args
	f.read()
	if f.roots == nil {
		f.roots = []string{"."}
	}
	if f.post && f.pruned && !f.explicit {
		f.fail("The -delete action automatically turns on -depth, but -prune does nothing when -depth is in effect.  If you want to carry on anyway, just explicitly use the -depth option.")
	}
	if !f.acted {
		show := term{kind: 't', text: "-print", test: f.action("-print")}
		if len(f.terms) > 0 {
			f.terms = append(append([]term{{kind: '(', text: "(", ours: true}}, f.terms...), term{kind: ')', text: ")", ours: true})
		}
		f.add(show)
	}
	match := f.build()
	f.walk(match)
	for _, b := range f.batches {
		f.run(b)
	}
	if o := f.files["/dev/stderr"]; o != nil {
		o.flush()
	}
	for _, s := range f.saves {
		s()
	}
	return f.status
}

// leading reads the options that come before the paths.
func (f *finder) leading(args []string) (rest []string, status int, ok bool) {
	for ; len(args) > 0; args = args[1:] {
		switch a := args[0]; {
		case a == "--":
			return args[1:], 0, true
		case a == "-H" || a == "-L" || a == "-P":
			f.follow = a[1]
		case a == "-D":
			if len(args) < 2 {
				errf(f.p, "Missing argument after the -D option.")
				warn(f.p, "Try '%s --help' for more information.", f.p.Name)
				return nil, 1, false
			}
			args = args[1:]
			for _, d := range strings.Split(args[0], ",") {
				if d == "help" {
					_, _ = io.WriteString(f.p.Stdout, "Valid arguments for -D:\nexec, opt, rates, search, stat, time, tree, all, help\n")
					return nil, 0, false
				}
				if !strings.Contains(" exec opt rates search stat time tree all help ", " "+d+" ") {
					errf(f.p, "Ignoring unrecognised debug flag %s", curly(d))
				}
			}
		case strings.HasPrefix(a, "-O"):
			if n := a[2:]; n == "" || strings.Trim(n, "0123456789") != "" {
				return nil, errf(f.p, "Please specify a decimal number immediately after -O"), false
			}
		default:
			return args, 0, true
		}
	}
	return nil, 0, true
}

// walk visits every file below the starting points.
func (f *finder) walk(match test) {
	left := maxWalk
	complain := func(name string, err error) {
		f.o.flush()
		f.status = errf(f.p, "%s: %s", curly(name), errno(err))
	}
	above := map[uint64]string{} // the directories we are in, to see a link that leads back
	var visit func(i found, mount string)
	visit = func(i found, mount string) {
		if left--; left < 0 || f.quit || f.ctx.Err() != nil || !f.o.ok || i.depth > 256 {
			return
		}
		if i.Mode&fs.ModeSymlink != 0 && (f.follow == 'L' || f.follow == 'H' && i.depth == 0) {
			if t, err := f.p.FS.Stat(i.Path); err == nil {
				i.Info = t
			} else if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) {
				complain(i.show, err)
				return
			}
		}
		if f.follow == 'L' && i.Mode.IsDir() {
			if at, ok := above[i.Ino]; ok {
				f.o.flush()
				f.status = errf(f.p, "File system loop detected; %s is part of the same file system loop as %s.", curly(i.show), curly(at))
				return
			}
			above[i.Ino] = i.show
			defer delete(above, i.Ino)
		}
		f.prune = false
		if !f.post && i.depth >= f.mindep {
			match(&i)
		}
		at := vfs.Mount(i.Path)
		if i.Mode.IsDir() && i.depth < f.maxdep && (!f.prune || f.post) && !f.quit && (!f.oneFS || at == mount) {
			l, err := listDir(f.p.FS, i.Path)
			if err != nil {
				complain(i.show, err)
			}
			for _, k := range l {
				visit(found{k, strings.TrimSuffix(i.show, "/") + "/" + k.Name, i.depth + 1, i.root}, mount)
			}
		}
		if f.post && i.depth >= f.mindep && !f.quit {
			match(&i)
		}
	}
	for _, r := range f.roots {
		i, err := f.p.FS.Lstat(loc(f.p, r))
		if err == nil && r == "" {
			err = syscall.ENOENT
		}
		if err == nil && strings.HasSuffix(r, "/") {
			i, err = f.p.FS.Stat(loc(f.p, r))
			if err == nil && !i.Mode.IsDir() {
				err = syscall.ENOTDIR
			}
		}
		if err != nil {
			complain(r, err)
			continue
		}
		visit(found{i, r, 0, r}, vfs.Mount(i.Path))
	}
}
