package core

import (
	"context"
	"fmt"
	"io/fs"
	"path"
	"strconv"
	"strings"
	"time"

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
	depth          int
	mindep, maxdep int
	post           bool // -depth
	acted          bool
	status         int
	quit, prune    bool
	ids            *ids
	batches        []*batch
}

type found struct {
	vfs.Info
	show  string
	depth int
}

type test func(f *found) bool

// batch is the arguments of a -exec … + being gathered.
type batch struct {
	argv  []string
	files []string
	dir   string
	size  int
}

type findError string

func (f *finder) fail(format string, a ...any) { panic(findError(fmt.Sprintf(format, a...))) }

func (f *finder) next(what string) string {
	if f.i >= len(f.args) {
		f.fail("missing argument to `%s'", what)
	}
	f.i++
	return f.args[f.i-1]
}

func (f *finder) peek() string {
	if f.i < len(f.args) {
		return f.args[f.i]
	}
	return ""
}

func (f *finder) or() test {
	if f.depth++; f.depth > 100 {
		f.fail("expression too deep")
	}
	defer func() { f.depth-- }()
	x := f.and()
	for f.peek() == "-o" || f.peek() == "-or" {
		op := f.next("")
		if f.i >= len(f.args) {
			f.fail("invalid expression; you have used a binary operator '%s' with nothing after it.", op)
		}
		a, b := x, f.and()
		x = func(i *found) bool { return a(i) || b(i) }
	}
	return x
}

func (f *finder) and() test {
	x := f.not()
	for f.i < len(f.args) {
		switch f.peek() {
		case "-o", "-or", ")", ",":
			return x
		case "-a", "-and":
			op := f.next("")
			if f.i >= len(f.args) {
				f.fail("invalid expression; you have used a binary operator '%s' with nothing after it.", op)
			}
		}
		a, b := x, f.not()
		x = func(i *found) bool { return a(i) && b(i) }
	}
	return x
}

func (f *finder) not() test {
	neg := false
	for f.peek() == "!" || f.peek() == "-not" {
		f.i++
		neg = !neg
	}
	x := f.primary()
	if neg {
		return func(i *found) bool { return !x(i) }
	}
	return x
}

// amount reads +N, -N or N.
func (f *finder) amount(what, s string) func(n int64) bool {
	sign := byte(0)
	if s != "" && (s[0] == '+' || s[0] == '-') {
		sign, s = s[0], s[1:]
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		f.fail("invalid argument `%s' to `%s'", s, what)
	}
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

func always(*found) bool { return true }

// glob matches as fnmatch does, where * also matches a slash.
func (f *finder) glob(pat string, fold bool) func(string) bool {
	var b strings.Builder
	for i := 0; i < len(pat); i++ {
		switch c := pat[i]; c {
		case '*':
			b.WriteString(".*")
		case '?':
			b.WriteByte('.')
		case '[':
			if j := strings.IndexByte(pat[min(i+2, len(pat)):], ']'); j >= 0 {
				set := pat[i+1 : i+2+j]
				if set[0] == '!' {
					set = "^" + set[1:]
				}
				b.WriteString("[" + set + "]")
				i += j + 2
			} else {
				b.WriteString(`\[`)
			}
		case '\\':
			if i+1 < len(pat) {
				i++
				b.WriteString(`\` + string(pat[i]))
			}
		case '.', '+', '(', ')', '{', '}', '|', '^', '$':
			b.WriteString(`\` + string(c))
		default:
			b.WriteByte(c)
		}
	}
	re, err := rx.Compile(b.String(), rx.Extended, rx.Options{Fold: fold, Line: true})
	if err != nil {
		return func(s string) bool { return s == pat }
	}
	return re.MatchString
}

func (f *finder) primary() test {
	arg := f.next("find")
	switch arg {
	case "(":
		x := f.or()
		if f.peek() != ")" {
			f.fail("invalid expression; expected to find a ')' but didn't see one. Perhaps you need an extra predicate after '('")
		}
		f.i++
		return x
	case ")":
		f.fail("invalid expression; you have too many ')'")
	case "-name", "-iname":
		g := f.glob(f.next(arg), arg == "-iname")
		return func(i *found) bool {
			n := path.Base(i.show)
			return g(n)
		}
	case "-path", "-ipath", "-wholename", "-iwholename":
		g := f.glob(f.next(arg), arg[1] == 'i')
		return func(i *found) bool { return g(i.show) }
	case "-regex", "-iregex":
		re, err := rx.Compile(f.next(arg), rx.Basic, rx.Options{Fold: arg == "-iregex", Line: true})
		if err != nil {
			f.fail("%s", err)
		}
		return func(i *found) bool { return re.MatchString(i.show) }
	case "-lname":
		g := f.glob(f.next(arg), false)
		return func(i *found) bool { return i.Mode&fs.ModeSymlink != 0 && g(i.Target) }
	case "-type", "-xtype":
		v := f.next(arg)
		for _, c := range strings.Split(v, ",") {
			if len(c) != 1 || !strings.Contains("bcdpfls", c) {
				f.fail("Unknown argument to %s: %s", arg, c)
			}
		}
		return func(i *found) bool {
			m := i.Mode
			if arg == "-xtype" {
				if t, err := f.p.FS.Stat(i.Path); err == nil {
					m = t.Mode
				}
			}
			t := modeString(m)[:1]
			if t == "-" {
				t = "f"
			}
			return strings.Contains(v, t)
		}
	case "-size":
		v := f.next(arg)
		unit := int64(512)
		if v != "" {
			switch c := v[len(v)-1]; c {
			case 'c', 'w', 'b', 'k', 'M', 'G':
				unit = map[byte]int64{'c': 1, 'w': 2, 'b': 512, 'k': 1 << 10, 'M': 1 << 20, 'G': 1 << 30}[c]
				v = v[:len(v)-1]
			}
		}
		n := f.amount(arg, v)
		return func(i *found) bool { return n((i.Len() + unit - 1) / unit) }
	case "-empty":
		return func(i *found) bool {
			if i.Mode.IsDir() {
				l, err := f.p.FS.ReadDir(i.Path)
				return err == nil && len(l) == 0
			}
			return i.Mode.IsRegular() && i.Len() == 0
		}
	case "-mtime", "-atime", "-ctime", "-mmin", "-amin", "-cmin":
		unit := 24 * time.Hour
		if strings.HasSuffix(arg, "min") {
			unit = time.Minute
		}
		n := f.amount(arg, f.next(arg))
		return func(i *found) bool { return n(int64(f.p.Now().Sub(i.MTime) / unit)) }
	case "-newer", "-anewer", "-cnewer", "-newermt":
		v := f.next(arg)
		var at time.Time
		if arg == "-newermt" {
			t, ok := parseDate(v, now(f.p))
			if !ok {
				f.fail("I cannot figure out how to interpret %s as a date or time", curly(v))
			}
			at = t
		} else {
			i, err := f.p.FS.Stat(f.p.Path(v))
			if err != nil {
				f.fail("%s: %s", curly(v), errno(err))
			}
			at = i.MTime
		}
		return func(i *found) bool { return i.MTime.After(at) }
	case "-perm":
		v := f.next(arg)
		kind := byte(0)
		s := v
		if s != "" && (s[0] == '-' || s[0] == '/' || s[0] == '+') {
			kind, s = s[0], s[1:]
		}
		m, ok := parseMode(s, 0, false)
		if !ok {
			f.fail("invalid mode %s", curly(v))
		}
		return func(i *found) bool {
			h := octal(i.Mode)
			switch kind {
			case '-':
				return h&m == m
			case '/', '+':
				return m == 0 || h&m != 0
			}
			return h == m
		}
	case "-user", "-group", "-uid", "-gid":
		v := f.next(arg)
		names := f.ids.users
		if arg == "-group" || arg == "-gid" {
			names = f.ids.groups
		}
		id, err := strconv.Atoi(v)
		if err != nil {
			id = -1
			for k, n := range names {
				if n == v {
					id = k
				}
			}
			if id < 0 {
				f.fail("%s is not the name of a known user", curly(v))
			}
		}
		return func(i *found) bool {
			if arg == "-group" || arg == "-gid" {
				return i.GID == id
			}
			return i.UID == id
		}
	case "-nouser":
		return func(i *found) bool { return f.ids.users[i.UID] == "" }
	case "-nogroup":
		return func(i *found) bool { return f.ids.groups[i.GID] == "" }
	case "-readable", "-writable", "-executable":
		return func(i *found) bool {
			switch arg {
			case "-executable":
				return i.Mode.IsDir() || f.p.FS.CanExec(i.Path)
			case "-readable":
				return may(f.p, i.Info, 4)
			}
			return may(f.p, i.Info, 2)
		}
	case "-true":
		return always
	case "-false":
		return func(*found) bool { return false }
	case "-maxdepth", "-mindepth":
		v := f.next(arg)
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			f.fail("Expected a positive decimal integer argument to %s, but got %s", arg, curly(v))
		}
		if arg == "-maxdepth" {
			f.maxdep = n
		} else {
			f.mindep = n
		}
		return always
	case "-depth", "-d":
		f.post = true
		return always
	case "-xdev", "-mount", "-noleaf", "-daystart", "-follow", "-ignore_readdir_race", "-nowarn", "-warn":
		return always
	case "-regextype", "-fstype":
		f.next(arg)
		return always
	case "-samefile", "-inum":
		f.next(arg)
		return func(*found) bool { return false }
	case "-print":
		f.acted = true
		return func(i *found) bool { return f.o.s(i.show, "\n") }
	case "-print0":
		f.acted = true
		return func(i *found) bool { return f.o.s(i.show, "\x00") }
	case "-printf":
		f.acted = true
		v := f.next(arg)
		return func(i *found) bool { return f.o.s(f.format(v, i)) }
	case "-ls":
		f.acted = true
		return func(i *found) bool {
			l := &lister{p: f.p, f: &flags{}, ids: f.ids}
			s := strconv.FormatInt(i.Len(), 10)
			n := i.show
			if i.Mode&fs.ModeSymlink != 0 {
				n += " -> " + i.Target
			}
			return f.o.f("%9d %6d %s %3d %-8s %-8s %8s %s %s\n", inode(i.Info), blocks(i.Info), modeString(i.Mode), links(f.p, i.Info),
				f.ids.user(i.UID), f.ids.group(i.GID), s, l.time(i.MTime), n)
		}
	case "-quit":
		f.acted = true
		return func(*found) bool { f.quit = true; return true }
	case "-prune":
		return func(*found) bool { f.prune = true; return true }
	case "-delete":
		f.acted, f.post = true, true
		return func(i *found) bool {
			if i.show == "." {
				return true
			}
			err := mayUnlink(f.p, i.Path)
			if err == nil {
				err = f.p.FS.Remove(i.Path)
			}
			if err != nil {
				f.o.flush()
				f.status = errf(f.p, "cannot delete %s: %s", curly(i.show), errno(err))
				return false
			}
			return true
		}
	case "-exec", "-execdir", "-ok", "-okdir":
		return f.exec(arg)
	default:
		if strings.HasPrefix(arg, "-") {
			f.fail("unknown predicate `%s'", arg)
		}
		f.fail("paths must precede expression: `%s'", arg)
	}
	return nil
}

func (f *finder) exec(arg string) test {
	f.acted = true
	var argv []string
	for {
		if f.i >= len(f.args) {
			f.fail("missing argument to `%s'", arg)
		}
		a := f.next(arg)
		if a == ";" {
			break
		}
		if a == "+" && len(argv) > 0 && argv[len(argv)-1] == "{}" {
			b := &batch{argv: argv[:len(argv)-1], dir: f.p.Dir}
			f.batches = append(f.batches, b)
			return func(i *found) bool {
				b.files = append(b.files, i.show)
				if b.size += len(i.show); b.size > 120<<10 {
					f.run(b)
				}
				return true
			}
		}
		argv = append(argv, a)
	}
	if len(argv) == 0 {
		f.fail("invalid argument `;' to `%s'", arg)
	}
	return func(i *found) bool {
		name, dir := i.show, f.p.Dir
		if strings.HasSuffix(arg, "dir") {
			name, dir = "./"+path.Base(i.show), path.Dir(i.Path)
		}
		args := make([]string, len(argv))
		for n, a := range argv {
			if args[n] = strings.ReplaceAll(a, "{}", name); len(args[n]) > maxLine {
				return false
			}
		}
		return f.spawn(args, dir) == 0
	}
}

func (f *finder) spawn(args []string, dir string) int {
	f.o.flush()
	if m, st := lookPath(f.p, args[0]); st != 0 {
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

func (f *finder) format(s string, i *found) string {
	var b strings.Builder
	for n := 0; n < len(s); n++ {
		if s[n] == '\\' && n+1 < len(s) {
			c, k := trChar(s[n:])
			b.WriteByte(c)
			n += k - 1
			continue
		}
		if s[n] != '%' || n+1 >= len(s) {
			b.WriteByte(s[n])
			continue
		}
		spec, k := cfmt.Parse(s[n+1:])
		if k == 0 {
			b.WriteByte('%')
			continue
		}
		n += k
		v := ""
		switch spec.Verb {
		case '%':
			v = "%"
		case 'p':
			v = i.show
		case 'f':
			v = path.Base(i.show)
		case 'h':
			v = path.Dir(i.show)
		case 'P':
			v = relative(i.show, i.depth)
		case 'd':
			v = strconv.Itoa(i.depth)
		case 's':
			v = strconv.FormatInt(i.Len(), 10)
		case 'k':
			v = strconv.FormatInt(blocks(i.Info), 10)
		case 'b':
			v = strconv.FormatInt(blocks(i.Info)*2, 10)
		case 'm':
			v = strconv.FormatUint(uint64(octal(i.Mode)), 8)
		case 'M':
			v = modeString(i.Mode)
		case 'u':
			v = f.ids.user(i.UID)
		case 'g':
			v = f.ids.group(i.GID)
		case 'U':
			v = strconv.Itoa(i.UID)
		case 'G':
			v = strconv.Itoa(i.GID)
		case 'i':
			v = strconv.FormatUint(inode(i.Info), 10)
		case 'n':
			v = strconv.Itoa(links(f.p, i.Info))
		case 'l':
			v = i.Target
		case 'y':
			if v = modeString(i.Mode)[:1]; v == "-" {
				v = "f"
			}
		case 't', 'a', 'c':
			v = i.MTime.Format("Mon Jan _2 15:04:05.0000000000 2006")
		case 'T', 'A', 'C':
			if n+1 < len(s) {
				n++
				if v = cfmt.Time("%"+s[n:n+1], i.MTime); s[n] == '@' {
					v = strconv.FormatInt(i.MTime.Unix(), 10) + ".0000000000"
				} else if s[n] == '+' {
					v = i.MTime.Format("2006-01-02+15:04:05.0000000000")
				}
			}
		}
		b.WriteString(spec.Str(v))
	}
	return b.String()
}

// relative is the last depth components of a path: what is below the starting point.
func relative(s string, depth int) string {
	l := strings.Split(s, "/")
	return strings.Join(l[max(0, len(l)-depth):], "/")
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
	f := &finder{ctx: ctx, p: p, o: stdout(p), maxdep: 1 << 30, ids: loadIDs(p)}
	defer f.o.flush()
	args := p.Args
	follow := false
	for len(args) > 0 && (args[0] == "-H" || args[0] == "-L" || args[0] == "-P" || strings.HasPrefix(args[0], "-O")) {
		follow = args[0] == "-L"
		args = args[1:]
	}
	if len(args) > 0 && (args[0] == "--help" || args[0] == "-help") {
		help(p)
		return 0
	}
	if len(args) > 0 && (args[0] == "--version" || args[0] == "-version") {
		version(p)
		return 0
	}
	var roots []string
	for len(args) > 0 && !strings.HasPrefix(args[0], "-") && args[0] != "(" && args[0] != "!" && args[0] != ")" {
		roots = append(roots, args[0])
		args = args[1:]
	}
	if len(roots) == 0 {
		roots = []string{"."}
	}
	defer func() {
		if r := recover(); r != nil {
			e, ok := r.(findError)
			if !ok {
				panic(r)
			}
			errf(p, "%s", string(e))
			status = 1
		}
	}()
	f.args = args
	match := test(always)
	if len(args) > 0 {
		match = f.or()
		if f.i < len(f.args) {
			f.i++
			f.fail("invalid expression; you have too many ')'")
		}
	}
	if !f.acted {
		m := match
		match = func(i *found) bool { return m(i) && f.o.s(i.show, "\n") }
	}
	left := maxWalk
	var visit func(i found)
	visit = func(i found) {
		if left--; left < 0 || f.quit || ctx.Err() != nil || !f.o.ok || i.depth > 256 {
			return
		}
		if follow && i.Mode&fs.ModeSymlink != 0 {
			if t, err := p.FS.Stat(i.Path); err == nil {
				i.Node = t.Node
				i.Path = t.Path
			}
		}
		f.prune = false
		if !f.post && i.depth >= f.mindep {
			match(&i)
		}
		if i.Mode.IsDir() && i.depth < f.maxdep && !f.prune && !f.quit {
			l, err := p.FS.ReadDir(i.Path)
			if err != nil {
				f.o.flush()
				f.status = errf(p, "%s: %s", curly(i.show), errno(err))
			}
			for _, k := range l {
				visit(found{k, strings.TrimSuffix(i.show, "/") + "/" + k.Name, i.depth + 1})
			}
		}
		if f.post && i.depth >= f.mindep && !f.quit {
			match(&i)
		}
	}
	for _, r := range roots {
		i, err := p.FS.Lstat(p.Path(r))
		if err != nil {
			f.o.flush()
			f.status = errf(p, "%s: %s", curly(r), errno(err))
			continue
		}
		visit(found{i, r, 0})
	}
	for _, b := range f.batches {
		f.run(b)
	}
	return f.status
}
