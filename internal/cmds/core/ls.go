package core

import (
	"context"
	"fmt"
	"hash/fnv"
	"io/fs"
	"path"
	"sort"
	"strconv"
	"strings"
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
	f.UID, f.GID = 0, 0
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
	if a, b, ok := strings.Cut(i.Target, ","); ok {
		x, e1 := strconv.Atoi(strings.TrimSpace(a))
		y, e2 := strconv.Atoi(strings.TrimSpace(b))
		if e1 == nil && e2 == nil {
			return x, y
		}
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

func inode(i vfs.Info) uint64 {
	h := fnv.New32a()
	_, _ = h.Write([]byte(i.Path))
	return 131072 + uint64(h.Sum32()%112_000_000)
}

// blocks is the space a file takes, in KiB.
func blocks(i vfs.Info) int64 {
	if !i.Mode.IsRegular() && !i.Mode.IsDir() || i.Gen != nil || pseudo(i.Path) {
		return 0
	}
	return (i.Len() + 4095) / 4096 * 4
}

func pseudo(p string) bool { return strings.HasPrefix(p, "/proc") || strings.HasPrefix(p, "/sys") }

// links is a file's link count: a directory has one for each subdirectory.
func links(p *shell.Proc, i vfs.Info) int {
	if !i.Mode.IsDir() {
		return 1
	}
	n := 2
	l, _ := asRoot(p).ReadDir(i.Path)
	for _, k := range l {
		if k.Mode.IsDir() {
			n++
		}
	}
	return n
}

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

type lister struct {
	p       *shell.Proc
	f       *flags
	o       *out
	ids     *ids
	long    bool
	tty     bool
	colour  bool
	quote   bool
	width   int
	started bool // a reset has been written before the first colour
	cmp     func(a, b string) int
}

func ls(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "a,all A,almost-all b,escape B,ignore-backups c C d,directory D,dired f F,classify? g G,no-group h,human-readable H,dereference-command-line i,inode I:,ignore k,kibibytes l L,dereference m n,numeric-uid-gid N,literal o p q,hide-control-chars Q,quote-name r,reverse R,recursive s,size S t T:,tabsize u U v w:,width x X Z,context 1 ,author ,block-size: ,color? ,file-type ,format: ,full-time ,group-directories-first ,si ,hide: ,hyperlink? ,indicator-style: ,quoting-style: ,show-control-chars ,sort: ,time: ,time-style: ,zero ,dereference-command-line-symlink-to-dir", 2)
	if f == nil {
		return st
	}
	l := &lister{p: p, f: f, o: stdout(p), tty: p.IsTTY(1), cmp: collate(p)}
	defer l.o.flush()
	l.long = f.has("l", "g", "o", "n", "full-time") || f.get("format", "") == "long" || f.get("format", "") == "verbose" || base(p) == "vdir"
	if k := f.last("l", "g", "o", "n", "full-time", "1", "C", "x", "m"); k == "C" || k == "x" || k == "m" {
		l.long = false
	}
	l.quote = l.tty && !f.has("N", "q", "Q") && f.get("quoting-style", "shell-escape") == "shell-escape"
	switch c := f.get("color", "never"); c {
	case "", "always", "yes", "force":
		l.colour = true
	case "auto", "tty", "if-tty":
		l.colour = l.tty
	case "never", "no", "none":
	default:
		errf(p, "invalid argument %s for %s", curly(c), curly("--color"))
		return 2
	}
	l.width, _ = p.Size()
	if w := f.get("w", ""); w != "" {
		if n, err := strconv.Atoi(w); err == nil && n >= 0 {
			l.width = n
		}
	}
	if l.long {
		l.ids = loadIDs(p)
	}
	names := f.args
	if len(names) == 0 {
		names = []string{"."}
	}
	status := 0
	var files, dirs []lsEntry
	for _, n := range names {
		full := p.Path(n)
		i, err := p.FS.Lstat(full)
		if err == nil && i.Mode&fs.ModeSymlink != 0 && (f.has("L", "H") || !l.long && !f.has("d", "F")) {
			if t, e := p.FS.Stat(full); e == nil {
				i = t
			}
		}
		if err != nil {
			l.o.flush()
			errf(p, "cannot access %s: %s", quote(n), errno(err))
			status = 2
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
	titles := len(names) > 1 || f.has("R")
	first := len(files) == 0
	left := maxWalk
	var visit func(d lsEntry, depth int)
	visit = func(d lsEntry, depth int) {
		if ctx.Err() != nil || !l.o.ok || left <= 0 || depth > 128 {
			return
		}
		all, err := p.FS.ReadDir(d.Path)
		if err != nil {
			l.o.flush()
			errf(p, "cannot open directory %s: %s", quote(d.show), errno(err))
			status = max(status, 2-min(depth, 1))
			return
		}
		if titles {
			if !first {
				l.o.s("\n")
			}
			n := d.show
			if l.quote {
				n = quoteName(n)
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
	return status
}

func (l *lister) sort(e []lsEntry) {
	f := l.f
	by := f.last("S", "t", "U", "f", "v", "X", "sort")
	if by == "sort" {
		by = map[string]string{"size": "S", "time": "t", "none": "U", "version": "v", "extension": "X"}[f.get("sort", "")]
	}
	if by == "U" || by == "f" {
		return
	}
	if by == "" && f.has("c", "u") && !l.long {
		by = "t"
	}
	sort.SliceStable(e, func(i, j int) bool {
		a, b := e[i], e[j]
		if f.has("group-directories-first") && a.Mode.IsDir() != b.Mode.IsDir() {
			return a.Mode.IsDir()
		}
		c := 0
		switch by {
		case "S":
			c = compareInt(b.Len(), a.Len())
		case "t":
			c = b.MTime.Compare(a.MTime)
		case "v":
			c = versionCompare(a.show, b.show)
		case "X":
			c = strings.Compare(path.Ext(a.show), path.Ext(b.show))
		}
		if c == 0 {
			c = l.cmp(a.show, b.show)
		}
		if f.has("r") {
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

func (l *lister) size(n int64) string {
	switch {
	case l.f.has("h"):
		return human(n)
	case l.f.has("si"):
		if n < 1000 {
			return strconv.FormatInt(n, 10)
		}
		return strings.ToLower(human(n * 1024 / 1000)[:1]) + human(n * 1024 / 1000)[1:]
	}
	if b := l.f.get("block-size", ""); b != "" {
		if u, ok := size(b); ok && u > 0 {
			s := strconv.FormatInt((n+u-1)/u, 10)
			if b[0] > '9' {
				s += b
			}
			return s
		}
	}
	return strconv.FormatInt(n, 10)
}

func (l *lister) time(t time.Time) string {
	now := now(l.p)
	t = t.In(now.Location())
	style := l.f.get("time-style", l.p.Getenv("TIME_STYLE"))
	if l.f.has("full-time") {
		style = "full-iso"
	}
	switch {
	case style == "full-iso":
		return t.Format("2006-01-02 15:04:05.000000000 -0700")
	case style == "long-iso":
		return t.Format("2006-01-02 15:04")
	case strings.HasPrefix(style, "+"):
		return cfmt.Time(style[1:], t)
	}
	recent := !t.After(now) && now.Sub(t) < 31556952/2*time.Second
	if style == "iso" {
		if recent {
			return t.Format("01-02 15:04")
		}
		return t.Format("2006-01-02 ")
	}
	if recent {
		return t.Format("Jan _2 15:04")
	}
	return t.Format("Jan _2  2006")
}

var endings = map[string]string{"tar": "01;31", "tgz": "01;31", "gz": "01;31", "zip": "01;31", "xz": "01;31", "bz2": "01;31", "zst": "01;31",
	"7z": "01;31", "deb": "01;31", "rpm": "01;31", "jar": "01;31", "jpg": "01;35", "jpeg": "01;35", "gif": "01;35", "png": "01;35",
	"svg": "01;35", "mp4": "01;35", "mkv": "01;35", "webm": "01;35", "mp3": "00;36", "wav": "00;36", "flac": "00;36", "bak": "00;90",
	"old": "00;90", "tmp": "00;90", "swp": "00;90"}

func (l *lister) paint(i vfs.Info, s string) string {
	if !l.colour {
		return s
	}
	c := ""
	switch m := i.Mode; {
	case m.IsDir() && m&fs.ModeSticky != 0 && m&0o002 != 0:
		c = "30;42"
	case m.IsDir() && m&0o002 != 0:
		c = "34;42"
	case m.IsDir() && m&fs.ModeSticky != 0:
		c = "37;44"
	case m.IsDir():
		c = "01;34"
	case m&fs.ModeSymlink != 0:
		c = "01;36"
		if _, err := l.p.FS.Stat(i.Path); err != nil {
			c = "40;31;01"
		}
	case m&fs.ModeDevice != 0:
		c = "40;33;01"
	case m&fs.ModeSocket != 0:
		c = "01;35"
	case m&fs.ModeNamedPipe != 0:
		c = "40;33"
	case m&fs.ModeSetuid != 0:
		c = "37;41"
	case m&fs.ModeSetgid != 0:
		c = "30;43"
	case m&0o111 != 0:
		c = "01;32"
	default:
		c = endings[strings.ToLower(strings.TrimPrefix(path.Ext(i.Path), "."))]
	}
	if c == "" {
		return s
	}
	reset := ""
	if !l.started {
		l.started = true
		reset = "\x1b[0m"
	}
	return reset + "\x1b[" + c + "m" + s + "\x1b[0m"
}

func (l *lister) indicator(i vfs.Info) string {
	style := l.f.get("indicator-style", "")
	classify := l.f.has("F") && (l.f.get("F", "") != "auto" || l.tty) || style == "classify"
	types := classify || l.f.has("file-type") || style == "file-type"
	switch m := i.Mode; {
	case m.IsDir() && (types || l.f.has("p") || style == "slash"):
		return "/"
	case !types:
	case m&fs.ModeSymlink != 0 && !l.long:
		return "@"
	case m&fs.ModeSocket != 0:
		return "="
	case m&fs.ModeNamedPipe != 0:
		return "|"
	case m.IsRegular() && m&0o111 != 0 && classify:
		return "*"
	}
	return ""
}

func (l *lister) name(e lsEntry, pad bool) (text string, width int) {
	n := e.show
	switch {
	case l.f.has("Q"):
		n = strconv.Quote(n)
	case l.quote:
		if q := quoteName(n); q != n {
			n = q
		} else if pad {
			n = " " + n
		}
	case l.f.has("q") || l.tty && !l.f.has("N"):
		n = strings.Map(func(r rune) rune {
			if r < ' ' || r == 0x7f {
				return '?'
			}
			return r
		}, n)
	}
	ind := l.indicator(e.Info)
	width = utf8.RuneCountInString(n) + len(ind)
	if lead := len(n) - len(strings.TrimLeft(n, " ")); lead == 1 && pad {
		return " " + l.paint(e.Info, n[1:]) + ind, width
	}
	return l.paint(e.Info, n) + ind, width
}

// print shows one directory's entries, or the files named on the command line.
func (l *lister) print(list []lsEntry, dir bool) {
	f := l.f
	if dir && (l.long || f.has("s")) {
		var total int64
		for _, e := range list {
			total += blocks(e.Info)
		}
		t := strconv.FormatInt(total, 10)
		if f.has("h") {
			t = human(total * 1024)
		}
		l.o.s("total ", t, "\n")
	}
	if len(list) == 0 {
		return
	}
	pad := false
	if l.quote {
		for _, e := range list {
			pad = pad || quoteName(e.show) != e.show
		}
	}
	var pre []string // inode and size columns
	if f.has("i", "s") {
		var a, b []string
		wa, wb := 0, 0
		for _, e := range list {
			x, y := "", ""
			if f.has("i") {
				x = strconv.FormatUint(inode(e.Info), 10)
			}
			if f.has("s") {
				if y = strconv.FormatInt(blocks(e.Info), 10); f.has("h") {
					y = human(blocks(e.Info) * 1024)
				}
			}
			a, b = append(a, x), append(b, y)
			wa, wb = max(wa, len(x)), max(wb, len(y))
		}
		for i := range a {
			s := ""
			if f.has("i") {
				s = fmt.Sprintf("%*s ", wa, a[i])
			}
			if f.has("s") {
				s += fmt.Sprintf("%*s ", wb, b[i])
			}
			pre = append(pre, s)
		}
	}
	if l.long {
		l.longList(list, pre, pad)
		return
	}
	end := "\n"
	if f.has("zero") {
		end = "\x00"
	}
	columns := l.tty || f.has("C", "x", "m") || f.get("format", "") == "vertical"
	if f.last("1", "C", "x", "m") == "1" || f.has("zero") || f.get("format", "") == "single-column" {
		columns = false
	}
	texts, widths := make([]string, len(list)), make([]int, len(list))
	for i, e := range list {
		texts[i], widths[i] = l.name(e, pad)
		if pre != nil {
			texts[i] = pre[i] + texts[i]
			widths[i] += len(pre[i])
		}
	}
	if !columns {
		for _, t := range texts {
			if !l.o.s(t, end) {
				return
			}
		}
		return
	}
	if f.last("1", "C", "x", "m") == "m" {
		at := 0
		for i, t := range texts {
			if i > 0 {
				if at += 2; at+widths[i] >= l.width {
					l.o.s(",\n")
					at = 0
				} else {
					l.o.s(", ")
				}
			}
			at += widths[i]
			l.o.s(t)
		}
		l.o.s("\n")
		return
	}
	l.columns(texts, widths, f.last("C", "x") == "x")
}

// columns packs names into as many columns as fit, two spaces apart, the way GNU ls does.
func (l *lister) columns(texts []string, widths []int, across bool) {
	n := len(texts)
	width := l.width
	if width == 0 {
		width = 1 << 20
	}
	best, bestW := 1, []int{0}
	for cols := min(n, max(1, width/3), 512); cols > 1; cols-- {
		rows := (n + cols - 1) / cols
		w := make([]int, cols)
		for i, x := range widths {
			c := i / rows
			if across {
				c = i % cols
			}
			w[c] = max(w[c], x+2)
		}
		sum := -2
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
		for c := range best {
			i := c*rows + r
			if across {
				i = r*best + c
			}
			if i >= n {
				break
			}
			l.o.s(texts[i])
			next := i + rows
			if across {
				next = i + 1
			}
			if c < best-1 && next < n {
				l.o.s(strings.Repeat(" ", bestW[c]-widths[i]))
			}
		}
		if !l.o.s("\n") {
			return
		}
	}
}

func (l *lister) longList(list []lsEntry, pre []string, pad bool) {
	f := l.f
	numeric := f.has("n")
	type row struct{ links, user, group, major, size, time string }
	rows := make([]row, len(list))
	var w struct{ links, user, group, major, minor, size, time int }
	for i, e := range list {
		r := row{links: strconv.Itoa(links(l.p, e.Info)), user: l.ids.user(e.UID), group: l.ids.group(e.GID), time: l.time(e.MTime)}
		if numeric {
			r.user, r.group = strconv.Itoa(e.UID), strconv.Itoa(e.GID)
		}
		if e.Mode&fs.ModeDevice != 0 {
			a, b := device(e.Info)
			r.major, r.size = strconv.Itoa(a), strconv.Itoa(b)
			w.major, w.minor = max(w.major, len(r.major)), max(w.minor, len(r.size))
		} else if e.Gen != nil && pseudo(e.Path) {
			r.size = "0"
		} else {
			r.size = l.size(e.Len())
		}
		w.links, w.user, w.group = max(w.links, len(r.links)), max(w.user, len(r.user)), max(w.group, len(r.group))
		w.size, w.time = max(w.size, len(r.size)), max(w.time, len(r.time))
		rows[i] = r
	}
	if w.major > 0 {
		w.minor = max(w.minor, 3)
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
		if r.major != "" {
			r.size = fmt.Sprintf("%s, %*s", r.major, w.minor, r.size)
		}
		n, _ := l.name(e, pad)
		l.o.f("%*s %*s ", w.size, r.size, w.time, r.time)
		l.o.s(n)
		if e.Mode&fs.ModeSymlink != 0 {
			l.o.s(" -> ")
			t := e.Target
			if i, err := l.p.FS.Stat(e.Path); err == nil {
				t = l.paint(i, t)
			}
			l.o.s(t)
		}
		if !l.o.s("\n") {
			return
		}
	}
}
