package core

import (
	"context"
	"fmt"
	"io/fs"
	"math"
	"path"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/the-it-dept/honeypot/internal/cmds/core/cfmt"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

func init() {
	bin(ls, "ls")
	each(ls, "dir", "vdir")
}

// ids names users and groups from the machine's own files.
type ids struct{ users, groups map[int]string }

func loadIDs(p *shell.Proc) *ids {
	n := &ids{map[int]string{}, map[int]string{}}
	for _, l := range colonFile(p, "/etc/passwd") {
		if id, err := strconv.Atoi(field(l, 2)); err == nil && n.users[id] == "" {
			n.users[id] = l[0]
		}
	}
	for _, l := range colonFile(p, "/etc/group") {
		if id, err := strconv.Atoi(field(l, 2)); err == nil && n.groups[id] == "" {
			n.groups[id] = l[0]
		}
	}
	if n.users[0] == "" {
		n.users[0] = "root"
	}
	if n.groups[0] == "" {
		n.groups[0] = "root"
	}
	return n
}

func (n *ids) user(id int) string  { return named(n.users, id) }
func (n *ids) group(id int) string { return named(n.groups, id) }

func named(m map[int]string, id int) string {
	if s := m[id]; s != "" {
		return s
	}
	return strconv.Itoa(id)
}

// colonFile reads a file like /etc/passwd whatever its mode.
func colonFile(p *shell.Proc, name string) [][]string {
	b, err := asRoot(p).ReadFile(name)
	if err != nil {
		return nil
	}
	var out [][]string
	for _, l := range strings.Split(string(b[:min(len(b), 1<<20)]), "\n") {
		if l != "" && l[0] != '#' {
			out = append(out, strings.Split(l, ":"))
		}
	}
	return out
}

func field(l []string, i int) string {
	if i < len(l) {
		return l[i]
	}
	return ""
}

// asRoot is the same files without permission checks, for setuid programs.
func asRoot(p *shell.Proc) *vfs.FS {
	f := *p.FS
	f.UID, f.GID, f.By, f.OnWrite = 0, 0, nil, nil
	return &f
}

// modeString is the first column of ls -l.
func modeString(m fs.FileMode) string {
	b := []byte("-rwxrwxrwx")
	switch {
	case m.IsDir():
		b[0] = 'd'
	case m&fs.ModeSymlink != 0:
		b[0] = 'l'
	case m&fs.ModeCharDevice != 0:
		b[0] = 'c'
	case m&fs.ModeDevice != 0:
		b[0] = 'b'
	case m&fs.ModeNamedPipe != 0:
		b[0] = 'p'
	case m&fs.ModeSocket != 0:
		b[0] = 's'
	}
	for i := range 9 {
		if m&(1<<(8-i)) == 0 {
			b[i+1] = '-'
		}
	}
	for _, s := range []struct {
		bit fs.FileMode
		at  int
		c   byte
	}{{fs.ModeSetuid, 3, 's'}, {fs.ModeSetgid, 6, 's'}, {fs.ModeSticky, 9, 't'}} {
		if m&s.bit != 0 {
			if b[s.at] == '-' {
				b[s.at] = s.c - 0x20
			} else {
				b[s.at] = s.c
			}
		}
	}
	return string(b)
}

// octal is the mode as chmod and stat number it.
func octal(m fs.FileMode) uint32 {
	o := uint32(m.Perm())
	if m&fs.ModeSetuid != 0 {
		o |= 0o4000
	}
	if m&fs.ModeSetgid != 0 {
		o |= 0o2000
	}
	if m&fs.ModeSticky != 0 {
		o |= 0o1000
	}
	return o
}

func fromOctal(o uint32) fs.FileMode {
	m := fs.FileMode(o & 0o777)
	if o&0o4000 != 0 {
		m |= fs.ModeSetuid
	}
	if o&0o2000 != 0 {
		m |= fs.ModeSetgid
	}
	if o&0o1000 != 0 {
		m |= fs.ModeSticky
	}
	return m
}

var devices = map[string][2]int{"null": {1, 3}, "zero": {1, 5}, "full": {1, 7}, "random": {1, 8}, "urandom": {1, 9}, "kmsg": {1, 11},
	"mem": {1, 1}, "tty": {5, 0}, "console": {5, 1}, "ptmx": {5, 2}, "fuse": {10, 229}, "kvm": {10, 232}, "tun": {10, 200},
	"nvidiactl": {195, 255}, "nvidia-modeset": {195, 254}, "nvidia-uvm": {504, 0}, "nvidia-uvm-tools": {504, 1}}

// device is a device's major and minor numbers: from its Target if the world put "major,minor" there, else by name.
func device(i vfs.Info) (major, minor int) {
	if a, b, ok := i.Device(); ok {
		return a, b
	}
	n := path.Base(i.Path)
	if d, ok := devices[n]; ok {
		return d[0], d[1]
	}
	word := strings.TrimRight(n, "0123456789")
	num, _ := strconv.Atoi(n[len(word):])
	switch {
	case word == "nvidia":
		return 195, num
	case word == "loop":
		return 7, num
	case word == "ttyS":
		return 4, 64 + num
	case word == "tty":
		return 4, num
	case strings.Contains(i.Path, "/pts/"):
		return 136, num
	case strings.HasPrefix(n, "nvme"):
		return 259, num
	case strings.HasPrefix(n, "sd") && len(n) > 2:
		return 8, int(n[2]-'a')*16 + num
	}
	return 10, 50 + num
}

func pseudo(p string) bool { return strings.HasPrefix(p, "/proc") || strings.HasPrefix(p, "/sys") }

// collate compares names in the caller's locale: C, or glibc's order for everything else.
func collate(p *shell.Proc) func(a, b string) int {
	loc := ""
	for _, k := range []string{"LC_ALL", "LC_COLLATE", "LANG"} {
		if loc = p.Getenv(k); loc != "" {
			break
		}
	}
	if loc == "" || loc == "C" || loc == "POSIX" || strings.HasPrefix(loc, "C.") {
		return strings.Compare
	}
	return glibcCompare
}

const punctuation = "_-,;:!?/.`^~'\"()[]{}@$*\\&#%+<=>|"

func weight(r rune) int {
	switch {
	case r >= '0' && r <= '9':
		return 1000 + int(r)
	case unicode.IsLetter(r):
		return 2000 + int(unicode.ToLower(r))
	}
	if i := strings.IndexRune(punctuation, r); i >= 0 {
		return 100 + i
	}
	return int(min(r, 99))
}

func glibcCompare(a, b string) int {
	x, y := a, b
	for x != "" && y != "" {
		r, n := utf8.DecodeRuneInString(x)
		s, m := utf8.DecodeRuneInString(y)
		if d := weight(r) - weight(s); d != 0 {
			return d
		}
		x, y = x[n:], y[m:]
	}
	if len(x) != len(y) {
		return len(x) - len(y)
	}
	return -strings.Compare(a, b) // small letters first
}

type lsEntry struct {
	vfs.Info
	show string
}

// lister is ls with its options worked out.
type lister struct {
	busy     bool // in busybox's columns
	p        *shell.Proc
	f        *flags
	o        *out
	ids      *ids
	form     string // long, commas, across, columns or lines
	by       string // the sort key
	stamp    byte   // which time: m, a, c or b
	style    string // of the time, for -l
	quoting  string
	mark     string // the indicator style
	sizes    unit   // of sizes in -l
	blocks   unit   // of the blocks of -s and the total
	tty      bool
	utf8     bool
	pad      bool // names that need no quotes stand in line with those that do
	colours  map[string]string
	endings  [][2]string
	host     string // for --hyperlink
	width    int
	tab      int
	started  bool // a reset has been written before the first colour
	cmp      func(a, b string) int
	problems int // the worst exit status so far
}

// unit is how sizes are shown: in units of n bytes with a suffix, or scaled to be readable.
type unit struct {
	n      int64
	suffix string
	human  int64 // 1024 or 1000 to scale
}

func (u unit) show(n int64) string {
	switch {
	case u.human == 1000:
		return human1000(n)
	case u.human != 0:
		return human(n)
	}
	v := n / u.n
	if n%u.n > 0 {
		v++
	}
	return strconv.FormatInt(v, 10) + u.suffix
}

// blockUnit reads what --block-size takes.
func blockUnit(s string) (unit, bool) {
	switch s {
	case "human-readable":
		return unit{human: 1024}, true
	case "si":
		return unit{human: 1000}, true
	}
	s = strings.TrimPrefix(s, "'") // digits in groups, which these locales do not have
	n, ok := size(s)
	if !ok || n < 1 {
		return unit{}, false
	}
	u := unit{n: n}
	if s[0] > '9' {
		if u.suffix = s; strings.HasSuffix(s, "B") && !strings.HasSuffix(s, "iB") {
			u.suffix = strings.Replace(s, "K", "k", 1)
		}
	}
	return u, true
}

// human1000 is a size in powers of a thousand.
func human1000(n int64) string {
	if n < 1000 {
		return strconv.FormatInt(n, 10)
	}
	f, u := float64(n), -1
	for f >= 1000 && u < 5 {
		f /= 1000
		u++
	}
	if t := int64(math.Ceil(f*10 - 1e-9)); t < 100 {
		return fmt.Sprintf("%d.%d%c", t/10, t%10, "kMGTPE"[u])
	}
	c := int64(math.Ceil(f - 1e-9))
	if c >= 1000 && u < 5 {
		return "1.0" + "kMGTPE"[u+1:u+2]
	}
	return strconv.FormatInt(c, 10) + "kMGTPE"[u:u+1]
}

var (
	lsColours  = [][]string{{"always", "yes", "force"}, {"never", "no", "none"}, {"auto", "tty", "if-tty"}}
	lsSorts    = [][]string{{"none"}, {"time"}, {"size"}, {"extension"}, {"version"}, {"width"}}
	lsTimes    = [][]string{{"atime", "access", "use"}, {"ctime", "status"}, {"mtime", "modification"}, {"birth", "creation"}}
	lsForms    = [][]string{{"verbose", "long"}, {"commas"}, {"horizontal", "across"}, {"vertical"}, {"single-column"}}
	lsMarks    = [][]string{{"none"}, {"slash"}, {"file-type"}, {"classify"}}
	lsQuotings = [][]string{{"literal"}, {"shell"}, {"shell-always"}, {"shell-escape"}, {"shell-escape-always"}, {"c"}, {"c-maybe"}, {"escape"}, {"locale"}, {"clocale"}}
)

func newLister(p *shell.Proc, f *flags) *lister {
	return &lister{p: p, f: f, o: stdout(p), tty: p.IsTTY(1), utf8: unicodeLocale(p), cmp: collate(p), form: "lines", stamp: 'm', sizes: unit{n: 1}, blocks: unit{n: 1024}, tab: 8, quoting: "literal"}
}

// options works out what the options come to, the later ones over the earlier. It returns an exit status when it fails.
func (l *lister) options() int {
	p, f := l.p, l.f
	bad := false
	pick := func(what, val string, from [][]string) string {
		v, ok := argMatch(p, what, val, from)
		bad = bad || !ok
		return v
	}
	when := func(what, val string) bool {
		v := "always"
		if val != "" {
			v = pick(what, val, lsColours)
		}
		return v == "always" || v == "auto" && l.tty
	}
	switch base(p) {
	case "dir":
		l.form, l.quoting = "columns", "escape"
	case "vdir":
		l.form, l.quoting = "long", "escape"
	default:
		if l.tty {
			l.form, l.quoting = "columns", "shell-escape"
		}
	}
	colour, link := false, false
	if v := p.Getenv("QUOTING_STYLE"); v != "" {
		l.quoting = v
	}
	env := or(p.Getenv("LS_BLOCK_SIZE"), p.Getenv("BLOCK_SIZE"))
	if u, ok := blockUnit(env); ok && env != "" {
		l.blocks = u
		if p.Getenv("LS_BLOCK_SIZE") != "" || p.Getenv("BLOCK_SIZE") != "" {
			l.sizes = u
		}
	}
	l.style = p.Getenv("TIME_STYLE")
	width := ""
	for _, o := range f.seq {
		switch k, v := o.key, o.val; k {
		case "l", "g", "o", "n", "full-time":
			if l.form = "long"; k == "full-time" {
				l.style = "full-iso"
			}
		case "1":
			if l.form != "long" {
				l.form = "lines"
			}
		case "C":
			l.form = "columns"
		case "x":
			l.form = "across"
		case "m":
			l.form = "commas"
		case "format":
			l.form = map[string]string{"verbose": "long", "commas": "commas", "horizontal": "across", "vertical": "columns", "single-column": "lines"}[pick("--format", v, lsForms)]
		case "zero":
			if l.form != "long" {
				l.form = "lines"
			}
			l.quoting, colour = "literal", false
		case "S":
			l.by = "size"
		case "t":
			l.by = "time"
		case "U":
			l.by = "none"
		case "f":
			if l.by = "none"; l.form == "long" {
				l.form = map[bool]string{true: "columns", false: "lines"}[l.tty]
			}
			colour = false
		case "v":
			l.by = "version"
		case "X":
			l.by = "extension"
		case "sort":
			l.by = pick("--sort", v, lsSorts)
		case "u":
			l.stamp = 'a'
		case "c":
			l.stamp = 'c'
		case "time":
			l.stamp = or(pick("--time", v, lsTimes), "m")[0]
		case "time-style":
			l.style = v
		case "Q":
			l.quoting = "c"
		case "N":
			l.quoting = "literal"
		case "b":
			l.quoting = "escape"
		case "quoting-style":
			l.quoting = pick("--quoting-style", v, lsQuotings)
		case "p":
			l.mark = "slash"
		case "F":
			if v == "" || when("--classify", v) {
				l.mark = "classify"
			}
		case "file-type":
			l.mark = "file-type"
		case "indicator-style":
			l.mark = pick("--indicator-style", v, lsMarks)
		case "color":
			colour = when("--color", v)
		case "hyperlink":
			link = when("--hyperlink", v)
		case "h":
			l.blocks = unit{human: 1024}
			l.sizes = l.blocks
		case "si":
			l.blocks = unit{human: 1000}
			l.sizes = l.blocks
		case "k":
			l.blocks = unit{n: 1024}
		case "block-size":
			u, ok := blockUnit(v)
			if !ok {
				errf(p, "invalid --block-size argument %s", quote(v))
				return 2
			}
			l.blocks, l.sizes = u, u
		case "w":
			n, ok := size(v)
			if width = v; !ok || strings.Trim(v, "0123456789") != "" {
				errf(p, "invalid line width: %s", curly(v))
				return 2
			}
			l.width = int(min(n, 1<<20))
		case "T":
			n, ok := size(v)
			if !ok || strings.Trim(v, "0123456789") != "" {
				errf(p, "invalid tab size: %s", curly(v))
				return 2
			}
			l.tab = int(min(n, 1<<20))
		}
		if bad {
			return 1
		}
	}
	if (l.stamp == 'a' || l.stamp == 'c') && l.by == "" && l.form != "long" {
		l.by = "time"
	}
	if s := strings.TrimPrefix(l.style, "posix-"); l.form == "long" && s != "" && s[0] != '+' && s != "full-iso" && s != "long-iso" && s != "iso" && s != "locale" {
		errf(p, "invalid argument %s for %s", curly(l.style), curly("time style"))
		warn(p, "Valid arguments are:\n  - [posix-]full-iso\n  - [posix-]long-iso\n  - [posix-]iso\n  - [posix-]locale\n  - +FORMAT (e.g., +%%H:%%M) for a 'date'-style format\nTry '%s --help' for more information.", p.Name)
		return 2
	}
	l.style = strings.TrimPrefix(l.style, "posix-")
	if width == "" {
		if l.width = 80; l.tty {
			l.width, _ = p.Size()
		} else if v := p.Getenv("COLUMNS"); v != "" && l.form != "lines" && l.form != "long" {
			if n, ok := size(v); ok && strings.Trim(v, "0123456789") == "" {
				l.width = int(min(n, 1<<20))
			} else {
				errf(p, "ignoring invalid width in environment variable COLUMNS: %s", curly(v))
			}
		}
	}
	if colour {
		l.palette()
	}
	if link {
		l.host = "file://" + p.Deps.Machine.Hostname
	}
	l.pad = (l.form == "long" || (l.form == "columns" || l.form == "across") && l.width > 0) && hasWord("shell shell-escape c-maybe", l.quoting)
	if l.form == "long" {
		l.ids = loadIDs(p)
	}
	return 0
}

func hasWord(list, s string) bool { return s != "" && strings.Contains(" "+list+" ", " "+s+" ") }

const lsSpec = "a,all A,almost-all b,escape B,ignore-backups c C d,directory D,dired f F,classify? g G,no-group h,human-readable H,dereference-command-line i,inode I:,ignore k,kibibytes l L,dereference m n,numeric-uid-gid N,literal o p q,hide-control-chars Q,quote-name r,reverse R,recursive s,size S t T:,tabsize u U v w:,width x X Z,context 1 ,author ,block-size: ,color? ,file-type ,format: ,full-time ,group-directories-first ,si ,hide: ,hyperlink? ,indicator-style: ,quoting-style: ,show-control-chars ,sort: ,time: ,time-style: ,zero ,dereference-command-line-symlink-to-dir"

func ls(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, lsSpec, 2)
	if f == nil {
		return st
	}
	l := newLister(p, f)
	l.busy = isBusybox(ctx)
	defer l.o.flush()
	if st := l.options(); st != 0 {
		return st
	}
	names := f.args
	if len(names) == 0 {
		names = []string{"."}
	}
	var files, dirs []lsEntry
	for _, n := range names {
		full := loc(p, n)
		i, err := p.FS.Lstat(full)
		if n == "" {
			err = &fs.PathError{Op: "stat", Path: n, Err: syscall.ENOENT}
		}
		if err == nil && i.Mode&fs.ModeSymlink != 0 {
			t, e := p.FS.Stat(full)
			switch follow := f.has("L", "H"); {
			case e != nil && follow:
				err = e
			case e == nil && (follow || t.Mode.IsDir() && (f.has("dereference-command-line-symlink-to-dir") || l.form != "long" && !f.has("d") && l.mark != "classify")):
				i = t
			}
		}
		if err != nil {
			l.fail(2, "cannot access %s: %s", quote(n), errno(err))
			continue
		}
		if e := (lsEntry{i, n}); i.Mode.IsDir() && !f.has("d") {
			dirs = append(dirs, e)
		} else {
			files = append(files, e)
		}
	}
	l.sort(files)
	l.sort(dirs)
	l.print(files, false)
	l.dirs(ctx, dirs, len(names) > 1 || f.has("R"), len(files) == 0)
	return l.problems
}

// fail prints a complaint after what has been listed so far.
func (l *lister) fail(status int, format string, a ...any) {
	l.o.flush()
	errf(l.p, format, a...)
	l.problems = max(l.problems, status)
}

// dirs lists directories and, with -R, those below them.
func (l *lister) dirs(ctx context.Context, dirs []lsEntry, titles, first bool) {
	p, f := l.p, l.f
	left := maxWalk
	var visit func(d lsEntry, depth int)
	visit = func(d lsEntry, depth int) {
		if ctx.Err() != nil || !l.o.ok || left <= 0 || depth > 128 {
			return
		}
		all, err := listDir(p.FS, d.Path)
		if err != nil {
			l.fail(2-min(depth, 1), "cannot open directory %s: %s", quote(d.show), errno(err))
			return
		}
		if titles {
			if !first {
				l.o.s("\n")
			}
			n := d.show
			if hasWord("shell-escape shell", l.quoting) {
				n = quoteName(n)
			} else {
				n = l.quoted(n)
			}
			if l.host != "" {
				n = "\x1b]8;;" + l.host + d.Path + "\a" + n + "\x1b]8;;\a"
			}
			l.o.s(n, ":\n")
		}
		first = false
		var list []lsEntry
		if f.has("a", "f") {
			list = append(list, lsEntry{d.Info, "."})
			if up, err := p.FS.Stat(path.Dir(d.Path)); err == nil {
				list = append(list, lsEntry{up, ".."})
			}
		}
		for _, i := range all {
			if strings.HasPrefix(i.Name, ".") && !f.has("a", "A", "f") || f.has("B") && strings.HasSuffix(i.Name, "~") || anyMatch(f.all("I"), i.Name) ||
				anyMatch(f.all("hide"), i.Name) && !f.has("a", "A") {
				continue
			}
			if f.has("L") && i.Mode&fs.ModeSymlink != 0 {
				if t, err := p.FS.Stat(i.Path); err == nil {
					i.Node = t.Node
				} else {
					l.fail(1, "cannot access %s: %s", quote(strings.TrimSuffix(d.show, "/")+"/"+i.Name), errno(err))
				}
			}
			list = append(list, lsEntry{i, i.Name})
		}
		left -= len(list)
		l.sort(list)
		l.print(list, true)
		if f.has("R") {
			for _, e := range list {
				if e.Mode.IsDir() && e.show != "." && e.show != ".." {
					visit(lsEntry{e.Info, strings.TrimSuffix(d.show, "/") + "/" + e.Name}, depth+1)
				}
			}
		}
	}
	for _, d := range dirs {
		visit(d, 0)
	}
}

func (l *lister) at(i vfs.Info) time.Time {
	if l.stamp == 'b' {
		return i.Born()
	}
	return stamp(i, l.stamp)
}

func (l *lister) sort(e []lsEntry) {
	first := l.f.has("group-directories-first")
	dir := func(e lsEntry) bool {
		if e.Mode&fs.ModeSymlink != 0 {
			t, err := l.p.FS.Stat(e.Path)
			return err == nil && t.Mode.IsDir()
		}
		return e.Mode.IsDir()
	}
	if l.by == "none" {
		if first {
			sort.SliceStable(e, func(i, j int) bool { return dir(e[i]) && !dir(e[j]) })
		}
		return
	}
	wide := map[string]int{}
	if l.by == "width" {
		for _, x := range e {
			wide[x.show] = textWidth(l.quoted(x.show))
		}
	}
	sort.SliceStable(e, func(i, j int) bool {
		a, b := e[i], e[j]
		if first {
			if x, y := dir(a), dir(b); x != y {
				return x
			}
		}
		c := 0
		switch l.by {
		case "size":
			c = compareInt(b.Len(), a.Len())
		case "time":
			c = l.at(b.Info).Compare(l.at(a.Info))
		case "version":
			c = versionCompare(a.show, b.show)
		case "extension":
			c = l.cmp(path.Ext(a.show), path.Ext(b.show))
		case "width":
			c = compareInt(int64(wide[a.show]), int64(wide[b.show]))
		}
		if c == 0 {
			c = l.cmp(a.show, b.show)
		}
		if l.f.has("r") {
			c = -c
		}
		return c < 0
	})
}

func compareInt(a, b int64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

func (l *lister) time(t time.Time) string {
	now := now(l.p)
	t = t.In(now.Location())
	recent := !t.After(now) && now.Sub(t) < 31556952/2*time.Second
	switch {
	case l.style == "full-iso":
		return t.Format("2006-01-02 15:04:05.000000000 -0700")
	case l.style == "long-iso":
		return t.Format("2006-01-02 15:04")
	case strings.HasPrefix(l.style, "+"):
		old, fresh, two := strings.Cut(l.style[1:], "\n")
		if two && recent {
			old = fresh
		}
		return cfmt.Time(old, t)
	case l.style == "iso" && recent:
		return t.Format("01-02 15:04")
	case l.style == "iso":
		return t.Format("2006-01-02 ")
	case recent:
		return t.Format("Jan _2 15:04")
	}
	return t.Format("Jan _2  2006")
}

// dirColours is the LS_COLORS that dircolors makes, which a login shell on Ubuntu has from its .bashrc.
var dirColours = func() string {
	s := "rs=0:di=01;34:ln=01;36:mh=00:pi=40;33:so=01;35:do=01;35:bd=40;33;01:cd=40;33;01:or=40;31;01:mi=00:su=37;41:sg=30;43:ca=00:tw=30;42:ow=34;42:st=37;44:ex=01;32:"
	for _, g := range [][2]string{
		{"01;31", ".tar .tgz .arc .arj .taz .lha .lz4 .lzh .lzma .tlz .txz .tzo .t7z .zip .z .dz .gz .lrz .lz .lzo .xz .zst .tzst .bz2 .bz .tbz .tbz2 .tz .deb .rpm .jar .war .ear .sar .rar .alz .ace .zoo .cpio .7z .rz .cab .wim .swm .dwm .esd"},
		{"01;35", ".avif .jpg .jpeg .mjpg .mjpeg .gif .bmp .pbm .pgm .ppm .tga .xbm .xpm .tif .tiff .png .svg .svgz .mng .pcx .mov .mpg .mpeg .m2v .mkv .webm .webp .ogm .mp4 .m4v .mp4v .vob .qt .nuv .wmv .asf .rm .rmvb .flc .avi .fli .flv .gl .dl .xcf .xwd .yuv .cgm .emf .ogv .ogx"},
		{"00;36", ".aac .au .flac .m4a .mid .midi .mka .mp3 .mpc .ogg .ra .wav .oga .opus .spx .xspf"},
		{"00;90", "~ # .bak .crdownload .dpkg-dist .dpkg-new .dpkg-old .dpkg-tmp .old .orig .part .rej .rpmnew .rpmorig .rpmsave .swp .tmp .ucf-dist .ucf-new .ucf-old"},
	} {
		for _, e := range strings.Fields(g[1]) {
			s += "*" + e + "=" + g[0] + ":"
		}
	}
	return s
}()

// colourTerm reports whether dircolors and ls know the terminal to have colours.
func colourTerm(p *shell.Proc) bool {
	if p.Getenv("COLORTERM") != "" {
		return true
	}
	for _, t := range strings.Fields("Eterm ansi *color* con[0-9]*x[0-9]* cons25 console cygwin *direct* dtterm gnome hurd jfbterm konsole kterm linux linux-c mlterm putty rxvt* screen* st terminator tmux* vt100 xterm*") {
		if fnmatch(t, p.Getenv("TERM"), false) {
			return true
		}
	}
	return false
}

// palette reads LS_COLORS. Without one ls has colours of its own, but only for a terminal it knows.
func (l *lister) palette() {
	m := map[string]string{"di": "01;34", "ln": "01;36", "pi": "33", "so": "01;35", "bd": "01;33", "cd": "01;33", "ex": "01;32", "do": "01;35", "su": "37;41", "sg": "30;43", "st": "37;44", "ow": "34;42", "tw": "30;42"}
	set := l.p.Getenv("LS_COLORS")
	if set == "" {
		if !colourTerm(l.p) {
			return
		}
		if l.tty {
			set = dirColours
		}
	}
	for _, x := range strings.Split(set[:min(len(set), 64<<10)], ":") {
		if x == "" {
			continue
		}
		k, v, ok := strings.Cut(x, "=")
		switch {
		case ok && strings.HasPrefix(k, "*"):
			l.endings = append(l.endings, [2]string{strings.ToLower(k[1:]), v})
		case ok && hasWord("lc rc ec rs no fi di ln pi so bd cd mi or ex do su sg st ow tw ca mh cl", k):
			m[k] = v
		default:
			errf(l.p, "unparsable value for LS_COLORS environment variable")
			l.endings = nil
			return
		}
	}
	l.colours = m
}

// paint colours a name.
func (l *lister) paint(i vfs.Info, s string) string {
	if l.colours == nil {
		return s
	}
	k := ""
	switch m := i.Mode; {
	case m.IsDir() && m&fs.ModeSticky != 0 && m&0o002 != 0:
		k = "tw"
	case m.IsDir() && m&0o002 != 0:
		k = "ow"
	case m.IsDir() && m&fs.ModeSticky != 0:
		k = "st"
	case m.IsDir():
		k = "di"
	case m&fs.ModeSymlink != 0:
		k = "ln"
		t, err := l.p.FS.Stat(i.Path)
		if err != nil && l.colours["or"] != "" {
			k = "or"
		} else if err == nil && l.colours["ln"] == "target" {
			return l.paint(t, s)
		}
	case m&fs.ModeCharDevice != 0:
		k = "cd"
	case m&fs.ModeDevice != 0:
		k = "bd"
	case m&fs.ModeSocket != 0:
		k = "so"
	case m&fs.ModeNamedPipe != 0:
		k = "pi"
	case m&fs.ModeSetuid != 0:
		k = "su"
	case m&fs.ModeSetgid != 0:
		k = "sg"
	case m&0o111 != 0:
		k = "ex"
	}
	c := l.colours[k]
	if k == "" {
		n := strings.ToLower(path.Base(i.Path))
		for _, e := range l.endings {
			if strings.HasSuffix(n, e[0]) {
				c = e[1]
			}
		}
	}
	return l.ink(c, s)
}

func (l *lister) ink(c, s string) string {
	if strings.Trim(c, "0") == "" || c == "target" {
		return s
	}
	return "\x1b[" + c + "m" + s + "\x1b[0m"
}

// put writes a painted text, with a reset before the first colour of all.
func (l *lister) put(s string) bool {
	if i := strings.Index(s, "\x1b["); i >= 0 && l.colours != nil && !l.started {
		l.started = true
		s = s[:i] + "\x1b[0m" + s[i:]
	}
	return l.o.s(s)
}

func (l *lister) indicator(i vfs.Info) string {
	types := l.mark == "classify" || l.mark == "file-type"
	switch m := i.Mode; {
	case m.IsDir() && l.mark != "" && l.mark != "none":
		return "/"
	case !types:
	case m&fs.ModeSymlink != 0:
		return "@"
	case m&fs.ModeSocket != 0:
		return "="
	case m&fs.ModeNamedPipe != 0:
		return "|"
	case m.IsRegular() && m&0o111 != 0 && l.mark == "classify":
		return "*"
	}
	return ""
}

// quoted is a name in the quoting style.
func (l *lister) quoted(n string) string {
	switch l.quoting {
	case "shell", "shell-escape":
		return shellQuote(n, l.quoting == "shell-escape", false, l.utf8)
	case "shell-always", "shell-escape-always":
		return shellQuote(n, l.quoting == "shell-escape-always", true, l.utf8)
	case "c":
		return `"` + cQuote(n, `"`, l.utf8) + `"`
	case "c-maybe":
		if q := cQuote(n, `"`, l.utf8); q != n {
			return `"` + q + `"`
		}
	case "locale", "clocale":
		if l.utf8 {
			return "‘" + cQuote(n, "’", true) + "’"
		}
		if l.quoting == "clocale" {
			return `"` + cQuote(n, `"`, false) + `"`
		}
		return "'" + cQuote(n, "'", false) + "'"
	case "escape":
		return cQuote(n, " ", l.utf8)
	default:
		if l.f.has("q") || l.tty && !l.f.has("show-control-chars") {
			return masked(n, l.utf8)
		}
	}
	return n
}

// masked shows a ? for each character that cannot be printed.
func masked(s string, utf bool) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		n := 1
		if utf {
			_, n = utf8.DecodeRuneInString(s[i:])
		}
		if printable(s[i:i+n], utf) {
			b.WriteString(s[i : i+n])
		} else {
			b.WriteByte('?')
		}
		i += n
	}
	return b.String()
}

// name is an entry's name with its colour and mark, and the columns it takes.
func (l *lister) name(e lsEntry, pad bool) (text string, width int) {
	n := l.quoted(e.show)
	lead := ""
	if pad && n == e.show {
		lead = " "
	}
	width = len(lead) + textWidth(n)
	n = l.paint(e.Info, n)
	if l.host != "" {
		n = "\x1b]8;;" + l.host + e.Path + "\a" + n + "\x1b]8;;\a"
	}
	if ind := l.indicator(e.Info); ind != "" && (l.form != "long" || e.Mode&fs.ModeSymlink == 0) {
		n += ind
		width++
	}
	return lead + n, width
}

// print shows one directory's entries, or the files named on the command line.
func (l *lister) print(list []lsEntry, dir bool) {
	f := l.f
	end := "\n"
	if f.has("zero") {
		end = "\x00"
	}
	if dir && (l.form == "long" || f.has("s")) {
		var total int64
		for _, e := range list {
			total += e.Blocks() * 512
		}
		l.o.s("total ", l.blocks.show(total), end)
	}
	if len(list) == 0 {
		return
	}
	pad := false
	if l.pad {
		for _, e := range list {
			pad = pad || l.quoted(e.show) != e.show
		}
	}
	pre := l.before(list)
	if l.form == "long" {
		l.longList(list, pre, pad, end)
		return
	}
	texts, widths := make([]string, len(list)), make([]int, len(list))
	for i, e := range list {
		texts[i], widths[i] = l.name(e, pad)
		if pre != nil {
			texts[i] = pre[i] + texts[i]
			widths[i] += len(pre[i])
		}
	}
	switch l.form {
	case "commas":
		at := 0
		for i, t := range texts {
			if i > 0 {
				if at += 2; l.width > 0 && at+widths[i] >= l.width {
					l.o.s(",\n")
					at = 0
				} else {
					l.o.s(", ")
				}
			}
			at += widths[i]
			l.put(t)
		}
		l.o.s("\n")
	case "columns", "across":
		l.columns(texts, widths, l.form == "across")
	default:
		for _, t := range texts {
			if !l.put(t + end) {
				return
			}
		}
	}
}

// before is the columns that -i, -s and -Z put before the names or modes.
func (l *lister) before(list []lsEntry) []string {
	node, blocks, context := l.f.has("i"), l.f.has("s"), l.f.has("Z") && l.form != "long"
	if !node && !blocks && !context {
		return nil
	}
	a, b := make([]string, len(list)), make([]string, len(list))
	wa, wb := 0, 0
	for i, e := range list {
		a[i], b[i] = strconv.FormatUint(e.Ino, 10), l.blocks.show(e.Blocks()*512)
		wa, wb = max(wa, len(a[i])), max(wb, len(b[i]))
	}
	if l.form == "commas" {
		wa, wb = 0, 0
	}
	pre := make([]string, len(list))
	for i := range pre {
		if node {
			pre[i] = fmt.Sprintf("%*s ", wa, a[i])
		}
		if blocks {
			pre[i] += fmt.Sprintf("%*s ", wb, b[i])
		}
		if context {
			pre[i] += "? "
		}
	}
	return pre
}

// columns packs names into as many columns as fit, two spaces apart, the way GNU ls does.
func (l *lister) columns(texts []string, widths []int, across bool) {
	n := len(texts)
	width := l.width
	if l.width == 0 { // as wide as it needs to be
		for i, t := range texts {
			if i > 0 {
				l.o.s("  ")
			}
			l.put(t)
		}
		l.o.s("\n")
		return
	}
	best, bestW := 1, []int{0}
	for cols := min(n, max(1, (width+2)/3), 512); cols > 1; cols-- {
		rows := (n + cols - 1) / cols
		w := make([]int, cols)
		for c := range w {
			w[c] = 3
		}
		for i, x := range widths {
			c := i / rows
			if across {
				c = i % cols
			}
			if c < cols-1 {
				x += 2
			}
			w[c] = max(w[c], x)
		}
		sum := 0
		for _, x := range w {
			sum += x
		}
		if sum < width {
			best, bestW = cols, w
			break
		}
	}
	rows := (n + best - 1) / best
	for r := range rows {
		at := 0
		for c := range best {
			i := c*rows + r
			if across {
				i = r*best + c
			}
			if i >= n {
				break
			}
			l.put(texts[i])
			next := i + rows
			if across {
				next = i + 1
			}
			if c < best-1 && next < n {
				l.indent(at+widths[i], at+bestW[c])
			}
			at += bestW[c]
		}
		if !l.o.s("\n") {
			return
		}
	}
}

// indent moves from one column to another, with tabs where they reach, but not between coloured names.
func (l *lister) indent(from, to int) {
	for from < to {
		if l.tab > 0 && l.colours == nil && to/l.tab > (from+1)/l.tab {
			l.o.s("\t")
			from += l.tab - from%l.tab
		} else {
			l.o.s(" ")
			from++
		}
	}
}

func (l *lister) longList(list []lsEntry, pre []string, pad bool, end string) {
	f := l.f
	type row struct{ links, user, group, major, size, time string }
	rows := make([]row, len(list))
	var w struct{ links, user, group, major, minor, size, time int }
	for i, e := range list {
		r := row{links: strconv.Itoa(l.p.FS.Links(e.Info)), user: l.ids.user(e.UID), group: l.ids.group(e.GID), time: l.time(l.at(e.Info))}
		if f.has("n") {
			r.user, r.group = strconv.Itoa(e.UID), strconv.Itoa(e.GID)
		}
		if e.Mode&fs.ModeDevice != 0 {
			a, b := device(e.Info)
			r.major, r.size = strconv.Itoa(a), strconv.Itoa(b)
			w.major, w.minor = max(w.major, len(r.major)), max(w.minor, len(r.size))
		} else {
			r.size = l.sizes.show(e.Len())
			w.size = max(w.size, len(r.size))
		}
		w.links, w.user, w.group = max(w.links, len(r.links)), max(w.user, len(r.user)), max(w.group, len(r.group))
		w.time = max(w.time, len(r.time))
		rows[i] = r
	}
	if l.busy {
		w.links, w.user, w.group, w.size, w.major, w.minor = 4, 8, 8, 9, 4, 3
		if f.has("h") {
			w.size = 7
		}
	}
	if w.major > 0 {
		w.size = max(w.size, w.major+2+w.minor)
	}
	for i, e := range list {
		r := rows[i]
		if pre != nil {
			l.o.s(pre[i])
		}
		l.o.f("%s %*s ", modeString(e.Mode), w.links, r.links)
		if !f.has("g") {
			l.o.f("%-*s ", w.user, r.user)
		}
		if !f.has("o", "G") {
			l.o.f("%-*s ", w.group, r.group)
		}
		if f.has("author") {
			l.o.f("%-*s ", w.user, r.user)
		}
		if f.has("Z") {
			l.o.s("? ")
		}
		if r.major != "" {
			r.size = fmt.Sprintf("%*s, %*s", w.size-2-w.minor, r.major, w.minor, r.size)
		}
		n, _ := l.name(e, pad)
		l.o.f("%*s %*s ", w.size, r.size, w.time, r.time)
		l.put(n)
		if e.Mode&fs.ModeSymlink != 0 {
			l.o.s(" -> ")
			t := l.quoted(e.Target)
			if i, err := l.p.FS.Stat(e.Path); err == nil {
				if l.colours["or"] != "" { // otherwise it does not look what the link leads to
					t = l.paint(i, t)
				}
				t += l.indicator(i)
			} else if l.colours != nil {
				c := l.colours["mi"]
				if strings.Trim(c, "0") == "" {
					c = l.colours["or"]
				}
				t = l.ink(c, t)
			}
			l.put(t)
		}
		if !l.o.s(end) {
			return
		}
	}
}
