package core

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/the-it-dept/honeypot/internal/cmds/core/rx"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

func init() { each(grep, "grep", "egrep", "fgrep") }

type grepper struct {
	p          *shell.Proc
	o          *out
	re         []*rx.Regexp
	invert     bool
	count      bool
	only       bool
	quiet      bool
	names      bool // print the file name before each line
	number     bool
	list       byte // 'l' or 'L'
	most       int64
	before     int
	after      int
	context    bool
	colour     bool
	text       bool
	silent     bool
	matched    bool
	failed     bool
	groups     bool // something has been printed, so the next group needs a "--"
	skipBinary bool // -I
	bytes      bool // the locale has no characters longer than a byte
	offset     bool // -b
	tab        bool // -T
	wide       int  // of numbers with -T: as many digits as the file's size has
	nul        bool // -Z: a NUL after file names
	label      string
	end        string  // of a line
	sep        string  // between groups
	at         int64   // where the line starts
	sifted     *sifted // the file, if it is one
}

func grep(ctx context.Context, p *shell.Proc) int {
	// -NUM is context, and may be anywhere: -A1 -3.
	args := append([]string(nil), p.Args...)
	for i, a := range args {
		if a == "--" {
			break
		}
		if len(a) > 1 && a[0] == '-' && strings.Trim(a[1:], "0123456789") == "" {
			if i > 0 && slices.Contains([]string{"-A", "-B", "-C", "-m", "-e", "-f"}, args[i-1]) {
				continue
			}
			args[i] = "-C" + a[1:]
		}
	}
	f, st := parseArgs(p, "i,ignore-case y ,include: ,exclude: ,exclude-dir: T,initial-tab v,invert-match c,count o,only-matching E,extended-regexp F,fixed-strings G,basic-regexp P,perl-regexp q,quiet,silent n,line-number r,recursive R,dereference-recursive l,files-with-matches L,files-without-match w,word-regexp x,line-regexp m:,max-count A:,after-context B:,before-context C:,context e:,regexp f:,file h,no-filename H,with-filename s,no-messages a,text I U,binary V d:,directories: D:,devices: b,byte-offset Z,null z,null-data ,color?,colour ,line-buffered ,binary-files: ,no-ignore-case ,label: ,no-messages ,group-separator: ,no-group-separator", 2, args)
	if f == nil {
		return st
	}
	if f.has("V") {
		return version(p)
	}
	var pats []string
	for _, o := range f.seq {
		switch o.key {
		case "e":
			pats = append(pats, o.val)
		case "f":
			b, err := slurpFile(ctx, p, o.val)
			if err != nil {
				errf(p, "%s: %s", o.val, errno(err))
				return 2
			}
			if len(b) > 0 { // an empty file has no patterns, which is not the same as an empty one
				pats = append(pats, strings.TrimSuffix(string(b), "\n"))
			}
		}
	}
	files := f.args
	if pats == nil && !f.has("f") {
		if len(files) == 0 {
			warn(p, "Usage: %s [OPTION]... PATTERNS [FILE]...", p.Name)
			warn(p, "Try '%s --help' for more information.", p.Name)
			return 2
		}
		pats, files = files[:1], files[1:]
	}
	if (f.has("E") || f.has("G")) && (f.has("F") || f.has("P")) || f.has("F") && f.has("P") {
		errf(p, "conflicting matchers specified")
		return 2
	}
	syn := rx.Basic
	switch f.last("E", "F", "G", "P") {
	case "E":
		syn = rx.Extended
	case "F":
		syn = rx.Fixed
	case "P":
		syn = rx.Perl
	case "":
		switch base(p) {
		case "egrep":
			syn = rx.Extended
		case "fgrep":
			syn = rx.Fixed
		}
	}
	if v := f.get("binary-files", "text"); v != "text" && v != "binary" && v != "without-match" {
		errf(p, "unknown binary-files type")
		return 2
	}
	o := stdout(p)
	defer o.flush()
	g := &grepper{p: p, o: o, invert: f.has("v"), count: f.has("c"), only: f.has("o"), quiet: f.has("q"), number: f.has("n"),
		most: -1, bytes: !unicodeLocale(p), text: f.has("a") || f.get("binary-files", "") == "text", silent: f.has("s")}
	if k := f.last("l", "L"); k != "" {
		g.list = k[0]
	}
	switch c := f.get("color", "never"); c {
	case "", "auto":
		g.colour = p.IsTTY(1)
	case "always", "yes", "force":
		g.colour = true
	case "never", "no", "none":
	default:
		return help(p)
	}
	g.offset, g.tab, g.label = f.has("b"), f.has("T"), f.get("label", "(standard input)")
	g.end, g.sep = "\n", f.get("group-separator", "--")
	if f.has("no-group-separator") {
		g.sep = ""
	}
	if f.has("z") {
		g.end = "\x00"
	}
	if g.nul = f.has("Z"); f.has("s") && f.last("q", "s") == "s" {
		g.silent = true
	}
	g.skipBinary = f.has("I") || f.get("binary-files", "") == "without-match"
	total := 0
	for _, s := range pats {
		if total += len(s); total > 256<<10 {
			errf(p, "regular expression too big")
			return 2
		}
	}
	src := strings.Join(pats, "\n")
	opt := rx.Options{Fold: f.has("i", "y"), Word: f.has("w"), Line: f.has("x")}
	// A long list of fixed words is compiled in pieces, each small enough to be quick.
	parts := chunks(src, syn == rx.Fixed || syn == rx.Basic)
	if pats == nil {
		parts = nil
	}
	for _, part := range parts {
		re, err := rx.Compile(part, syn, opt)
		if err != nil {
			errf(p, "%s", err)
			return 2
		}
		for _, w := range re.Warnings {
			errf(p, "warning: %s", w)
		}
		g.re = append(g.re, re)
	}
	for k, dst := range map[string]*int{"A": &g.after, "B": &g.before, "C": nil} {
		v := f.get(k, f.get("C", ""))
		if dst == nil || v == "" {
			continue
		}
		n, err := strconv.Atoi(v)
		if err != nil && !errors.Is(err, strconv.ErrRange) || n < 0 {
			errf(p, "%s: invalid context length argument", v)
			return 2
		}
		*dst = min(n, 100_000)
		g.context = true
	}
	if f.has("m") {
		n, err := strconv.ParseInt(f.get("m", ""), 10, 64)
		if err != nil {
			errf(p, "invalid max count")
			return 2
		}
		g.most = n
	}
	rec := f.has("r", "R")
	if len(files) == 0 {
		files = []string{"-"}
		if rec {
			files = []string{"."}
		}
	}
	g.names = (len(files) > 1 || rec && isDir(p, files[0])) && !f.has("h") || f.last("h", "H") == "H"
	for _, name := range files {
		if ctx.Err() != nil || !o.ok || g.quiet && g.matched {
			break
		}
		if !rec && f.get("d", "read") == "skip" && isDir(p, name) {
			continue
		}
		if rec && name != "-" && isDir(p, name) {
			root := loc(p, name)
			walk(ctx, p.FS, root, func(i vfs.Info, depth int) bool {
				show := name + strings.TrimPrefix(i.Path, root)
				if name == "." && len(f.args) == 0 || name == "." && len(f.args) == 1 && !f.has("e", "f") {
					show = strings.TrimPrefix(strings.TrimPrefix(i.Path, root), "/")
				}
				if strings.HasSuffix(name, "/") {
					show = name + strings.TrimPrefix(strings.TrimPrefix(i.Path, root), "/")
				}
				if i.Mode.IsDir() {
					return depth == 0 || !anyMatch(f.all("exclude-dir"), i.Name)
				}
				if f.has("R") && i.Mode&fs.ModeSymlink != 0 {
					if t, err := p.FS.Stat(i.Path); err == nil {
						i.Node = t.Node
					}
				}
				made := i.Gen != nil && i.Slow == nil // the keys are what people look for this way
				if !i.Mode.IsRegular() || made || anyMatch(f.all("exclude"), i.Name) || f.has("include") && !anyMatch(f.all("include"), i.Name) {
					return true
				}
				g.file(ctx, show, i.Path)
				return o.ok && (!g.quiet || !g.matched)
			})
			continue
		}
		g.file(ctx, name, name)
	}
	switch {
	case g.quiet && g.matched:
		return 0
	case g.failed:
		return 2
	case g.matched:
		return 0
	}
	return 1
}

// sifted is a big file of which most are numbers, or a program. If the first megabyte of those has nothing of what
// is looked for, no more of them is made: the rest is passed over in the time that a disk takes to read it. What is
// between them is read.
type sifted struct {
	*diskFile
	delim byte
	seen  int64 // of the numbers
	all   bool  // there was a match, so there may be more
	jump  []passed
}

// passed is a stretch of n bytes from at on that was passed over.
type passed struct{ at, n int64 }

// siftedAt is how much a disk reads and grep goes through in a second. A variable so that tests need not wait.
var siftedAt = 4e9

func (s *sifted) Read(b []byte) (int, error) {
	const sample = 1 << 20
	if !s.all {
		n, noise := s.f.Run(s.at)
		if !noise {
			return s.diskFile.Read(b[:min(int64(len(b)), max(n, 1))])
		}
		if s.seen < sample {
			n, err := s.diskFile.Read(b[:min(int64(len(b)), n)])
			s.seen += int64(n)
			return n, err
		}
		if !rested(s.ctx, s.p, time.Duration(float64(n)/siftedAt*float64(time.Second))) {
			return 0, io.EOF
		}
		s.jump = append(s.jump, passed{s.at, n - 1})
		s.at += n
		b[0] = s.delim // the end of the last line of them
		return 1, nil
	}
	return s.diskFile.Read(b)
}

func (s *sifted) stop() {
	if s != nil {
		s.all = true
	}
}

// after is where a line begins that would begin at next if nothing had been passed over. Of the lines in between there
// is one for every 256 bytes.
func (s *sifted) after(next int64, line *int64) (at, end int64) {
	for s != nil && len(s.jump) > 0 && s.jump[0].at <= next {
		next += s.jump[0].n
		*line += s.jump[0].n / 256
		s.jump = s.jump[1:]
	}
	return next, next
}

func anyMatch(globs []string, name string) bool {
	for _, g := range globs {
		if fnmatch(g, name, false) {
			return true
		}
	}
	return false
}

// chunks splits a newline-separated pattern list so that no piece is large.
func chunks(src string, may bool) []string {
	if !may || len(src) < 2000 {
		return []string{src}
	}
	var out []string
	for len(src) > 2000 {
		i := strings.LastIndexByte(src[:2000], '\n')
		if i < 0 {
			break
		}
		out = append(out, src[:i])
		src = src[i+1:]
	}
	return append(out, src)
}

func (g *grepper) paint(code, s string) string {
	if !g.colour || s == "" {
		return s
	}
	return "\x1b[" + code + "m\x1b[K" + s + "\x1b[m\x1b[K"
}

// prefix writes what comes before a line, or before the part of it that starts at from.
func (g *grepper) prefix(name string, n int64, sep string, from int) {
	if g.names {
		g.o.s(g.paint("35", name))
		if g.nul {
			g.o.s("\x00")
		} else {
			g.o.s(g.paint("36", sep))
		}
	}
	if g.number {
		s := strconv.FormatInt(n, 10)
		if g.tab {
			s = fmt.Sprintf("%*s", g.wide, s)
		}
		g.o.s(g.paint("32", s), g.paint("36", sep))
	}
	if g.offset {
		s := strconv.FormatInt(g.at+int64(from), 10)
		if g.tab {
			s = fmt.Sprintf("%*s", g.wide, s)
		}
		g.o.s(g.paint("32", s), g.paint("36", sep))
	}
	if g.tab && (g.names || g.number || g.offset) {
		g.o.s("\t")
	}
}

func (g *grepper) match(b []byte) bool {
	for _, re := range g.re {
		if re.Match(b) {
			return true
		}
	}
	return false
}

// spans lists the matches in a line, in order.
func (g *grepper) spans(b []byte) [][2]int {
	var l [][2]int
	at := 0
	for len(l) < rx.MaxMatches && len(g.re) > 1 { // the earliest of several patterns, each time
		best := [2]int{-1, -1}
		for _, re := range g.re {
			if m := re.FindIndex(b[at:]); m != nil && m[1] > m[0] && (best[0] < 0 || at+m[0] < best[0]) {
				best = [2]int{at + m[0], at + m[1]}
			}
		}
		if best[0] < 0 {
			return l
		}
		l = append(l, best)
		at = best[1]
	}
	if len(g.re) == 1 {
		re := g.re[0]
		for _, m := range re.FindAllSubmatchIndex(b, rx.MaxMatches) {
			if s, e := m[0], m[1]; e > s {
				l = append(l, [2]int{s, e})
			}
		}
	}
	return l
}

func (g *grepper) file(ctx context.Context, name, file string) {
	r, err := open(ctx, g.p, file)
	if name == "-" {
		name = g.label
	}
	if err != nil {
		if errors.Is(err, syscall.EISDIR) {
			g.failed = true
			if !g.silent {
				g.o.flush()
				errf(g.p, "%s: Is a directory", name)
			}
			return
		}
		g.failed = true
		if !g.silent {
			g.o.flush()
			errf(g.p, "%s: %s", name, errno(err))
		}
		return
	}
	g.wide, g.sifted = 0, nil
	if d, _ := bigFile(r); d != nil && d.left() > 2<<20 && !g.invert {
		g.sifted = &sifted{diskFile: d, delim: g.end[0]}
		r = g.sifted
	}
	if f, ok := r.(interface{ Size() int64 }); ok {
		g.wide = len(strconv.FormatInt(f.Size(), 10))
	}
	g.stream(ctx, name, r)
}

func (g *grepper) stream(ctx context.Context, name string, r io.Reader) {
	l := newLines(ctx, r, g.o)
	defer l.free()
	if g.end == "\x00" {
		l.delim = 0
	}
	var at, next int64
	head, _ := l.r.Peek(1)
	if len(head) > 0 {
		head, _ = l.r.Peek(l.r.Buffered())
	}
	binary := !g.text && l.delim != 0 && bytes.IndexByte(head, 0) >= 0
	// A file which is only not UTF-8 is binary from the first such line that would be shown.
	odd := func(b []byte) bool {
		if g.text || g.bytes || utf8.Valid(b) {
			return false
		}
		if !g.skipBinary {
			errf(g.p, "%s: binary file matches", name)
		}
		return true
	}
	if g.skipBinary && (binary || !g.text && !g.bytes && !utf8.Valid(unsplit(head))) {
		if g.list == 'L' {
			g.o.s(g.paint("35", name), map[bool]string{true: "\x00", false: "\n"}[g.nul])
		}
		if !g.count {
			return
		}
		l = newLines(ctx, empty(), nil)
	}
	var n, hits, last int64
	type held struct {
		b     []byte
		n, at int64
	}
	var before []held
	held1, kept := 0, 0 // bytes, and how many are paid for
	after := 0
	for b, _, ok := l.next(); ok; b, _, ok = l.next() {
		n++
		at, next = g.sifted.after(next, &n)
		next += int64(len(b)) + 1
		g.at = at
		if g.most == 0 {
			break
		}
		if g.match(b) == g.invert {
			if g.count || g.list != 0 || g.quiet || g.only || binary {
				continue
			}
			if after > 0 {
				after--
				if last = n; odd(b) {
					break
				}
				g.prefix(name, n, "-", 0)
				g.o.w(b)
				g.o.s(g.end)
			} else if g.before > 0 {
				size := len(b) + 2*lineCost
				if held1+size > kept {
					if !shell.Charge(ctx, 64<<10+int64(size)) {
						return
					}
					kept = held1 + size + 64<<10
				}
				before = append(before, held{bytes.Clone(b), n, at})
				held1 += size
				for len(before) > g.before || held1 > maxSlurp {
					held1 -= len(before[0].b) + 2*lineCost
					before[0].b = nil // the list goes on standing on the array that it was in
					before = before[1:]
				}
			}
			continue
		}
		hits++
		g.matched = true
		g.sifted.stop()
		stop := false
		switch {
		case g.quiet, g.list != 0, g.count:
		case binary:
			errf(g.p, "%s: binary file matches", name)
		case g.only:
			if !g.invert {
				for _, m := range g.spans(b) {
					if stop = odd(b[m[0]:m[1]]); stop {
						break
					}
					g.prefix(name, n, ":", m[0])
					g.o.s(g.paint("01;31", string(b[m[0]:m[1]])), g.end)
				}
			}
		default:
			first := n
			if len(before) > 0 {
				first = before[0].n
			}
			if g.context && g.groups && (last == 0 || first > last+1) && g.sep != "" {
				g.o.s(g.paint("36", g.sep), "\n")
			}
			for _, h := range before {
				if stop = odd(h.b); stop {
					break
				}
				g.at = h.at
				g.prefix(name, h.n, "-", 0)
				g.o.w(h.b)
				g.o.s(g.end)
			}
			if before, held1 = nil, 0; stop || odd(b) {
				stop = true
				break
			}
			g.groups, last, g.at = true, n, at
			g.prefix(name, n, ":", 0)
			if g.colour && !g.invert {
				at := 0
				for _, m := range g.spans(b) {
					g.o.w(b[at:m[0]])
					g.o.s(g.paint("01;31", string(b[m[0]:m[1]])))
					at = m[1]
				}
				g.o.w(b[at:])
			} else {
				g.o.w(b)
			}
			g.o.s(g.end)
			after = g.after
		}
		if stop || g.quiet || g.list != 0 || binary && !g.count {
			break
		}
		if g.most > 0 && hits >= g.most {
			for ; after > 0; after-- { // the context after the last one is still shown
				b, _, ok := l.next()
				if !ok || g.match(b) != g.invert {
					break
				}
				n++
				g.at, next = next, next+int64(len(b))+1
				g.prefix(name, n, "-", 0)
				g.o.w(b)
				g.o.s(g.end)
			}
			break
		}
	}
	switch {
	case g.quiet:
	case g.list == 'l' && hits > 0, g.list == 'L' && hits == 0:
		g.o.s(g.paint("35", name), map[bool]string{true: "\x00", false: "\n"}[g.nul])
	case g.count && g.list == 0:
		if g.names {
			g.o.s(g.paint("35", name), map[bool]string{true: "\x00", false: g.paint("36", ":")}[g.nul])
		}
		g.o.s(strconv.FormatInt(hits, 10), "\n")
	}
}

// unsplit is b without a last character that has been cut in two.
func unsplit(b []byte) []byte {
	for i := 1; i <= min(3, len(b)); i++ {
		if c := b[len(b)-i]; utf8.RuneStart(c) {
			if !utf8.FullRune(b[len(b)-i:]) {
				return b[:len(b)-i]
			}
			break
		}
	}
	return b
}
