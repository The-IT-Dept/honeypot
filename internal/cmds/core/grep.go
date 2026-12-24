package core

import (
	"bytes"
	"context"
	"errors"
	"io"
	"path"
	"strconv"
	"strings"
	"syscall"

	"github.com/the-it-dept/honeypot/internal/cmds/core/rx"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

func init() { each(grep, "grep", "egrep", "fgrep") }

type grepper struct {
	p       *shell.Proc
	o       *out
	re      []*rx.Regexp
	invert  bool
	count   bool
	only    bool
	quiet   bool
	names   bool // print the file name before each line
	number  bool
	list    byte // 'l' or 'L'
	most    int64
	before  int
	after   int
	context bool
	colour  bool
	text    bool
	silent  bool
	matched bool
	failed  bool
	groups  bool // something has been printed, so the next group needs a "--"
}

func grep(ctx context.Context, p *shell.Proc) int {
	// -NUM is context, and may be anywhere: -A1 -3.
	args := append([]string(nil), p.Args...)
	for i, a := range args {
		if a == "--" {
			break
		}
		if len(a) > 1 && a[0] == '-' && strings.Trim(a[1:], "0123456789") == "" {
			args[i] = "-C" + a[1:]
		}
	}
	f, st := parseArgs(p, "i,ignore-case y v,invert-match c,count o,only-matching E,extended-regexp F,fixed-strings G,basic-regexp P,perl-regexp q,quiet,silent n,line-number r,recursive R,dereference-recursive l,files-with-matches L,files-without-match w,word-regexp x,line-regexp m:,max-count A:,after-context B:,before-context C:,context e:,regexp f:,file h,no-filename H,with-filename s,no-messages a,text I U b,byte-offset Z,null z,null-data ,color? ,colour? ,include: ,exclude: ,exclude-dir: ,line-buffered ,binary-files: T,initial-tab ,no-ignore-case ,label:", 2, args)
	if f == nil {
		return st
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
			pats = append(pats, strings.TrimSuffix(string(b), "\n"))
		}
	}
	files := f.args
	if pats == nil {
		if len(files) == 0 {
			warn(p, "Usage: %s [OPTION]... PATTERNS [FILE]...", p.Name)
			warn(p, "Try '%s --help' for more information.", p.Name)
			return 2
		}
		pats, files = files[:1], files[1:]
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
	if n := base(p); n == "egrep" || n == "fgrep" {
		warn(p, "%s: warning: %s is obsolescent; using grep -%s", n, n, strings.ToUpper(n[:1]))
	}
	o := stdout(p)
	defer o.flush()
	g := &grepper{p: p, o: o, invert: f.has("v"), count: f.has("c"), only: f.has("o"), quiet: f.has("q"), number: f.has("n"),
		most: -1, text: f.has("a") || f.get("binary-files", "") == "text", silent: f.has("s")}
	if k := f.last("l", "L"); k != "" {
		g.list = k[0]
	}
	switch c := f.get("color", f.get("colour", "never")); c {
	case "", "auto":
		g.colour = p.IsTTY(1)
	case "always":
		g.colour = true
	}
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
	for _, part := range chunks(src, syn == rx.Fixed || syn == rx.Basic) {
		re, err := rx.Compile(part, syn, opt)
		if err != nil {
			errf(p, "%s", err)
			return 2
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
	g.names = (len(files) > 1 || rec) && !f.has("h") || f.last("h", "H") == "H"
	for _, name := range files {
		if ctx.Err() != nil || !o.ok || g.quiet && g.matched {
			break
		}
		if rec && name != "-" && isDir(p, name) {
			root := p.Path(name)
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
				if !i.Mode.IsRegular() || i.Gen != nil || anyMatch(f.all("exclude"), i.Name) || f.has("include") && !anyMatch(f.all("include"), i.Name) {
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

func anyMatch(globs []string, name string) bool {
	for _, g := range globs {
		if ok, _ := path.Match(g, name); ok {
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

func (g *grepper) prefix(name string, n int64, sep string) {
	if g.names {
		g.o.s(g.paint("35", name), g.paint("36", sep))
	}
	if g.number {
		g.o.s(g.paint("32", strconv.FormatInt(n, 10)), g.paint("36", sep))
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
			if s, e := m[2*re.Report], m[2*re.Report+1]; e > s {
				l = append(l, [2]int{s, e})
			}
		}
	}
	return l
}

func (g *grepper) file(ctx context.Context, name, file string) {
	r, err := open(ctx, g.p, file)
	if name == "-" {
		name = "(standard input)"
	}
	if err != nil {
		if errors.Is(err, syscall.EISDIR) {
			g.o.flush()
			errf(g.p, "%s: Is a directory", name)
			return
		}
		g.failed = true
		if !g.silent {
			g.o.flush()
			errf(g.p, "%s: %s", name, errno(err))
		}
		return
	}
	g.stream(ctx, name, r)
}

func (g *grepper) stream(ctx context.Context, name string, r io.Reader) {
	l := newLines(ctx, r, g.o)
	head, _ := l.r.Peek(1)
	if len(head) > 0 {
		head, _ = l.r.Peek(l.r.Buffered())
	}
	binary := !g.text && bytes.IndexByte(head, 0) >= 0
	var n, hits, last int64
	type held struct {
		b []byte
		n int64
	}
	var before []held
	held1 := 0
	after := 0
	for b, _, ok := l.next(); ok; b, _, ok = l.next() {
		n++
		if g.most == 0 {
			break
		}
		if g.match(b) == g.invert {
			if g.count || g.list != 0 || g.quiet || g.only || binary {
				continue
			}
			if after > 0 {
				after--
				last = n
				g.prefix(name, n, "-")
				g.o.w(b)
				g.o.s("\n")
			} else if g.before > 0 {
				before = append(before, held{bytes.Clone(b), n})
				held1 += len(b)
				for len(before) > g.before || held1 > maxSlurp/4 {
					held1 -= len(before[0].b)
					before = before[1:]
				}
			}
			continue
		}
		hits++
		g.matched = true
		switch {
		case g.quiet, g.list != 0, g.count:
		case binary:
			g.o.flush()
			g.o.s(g.p.Name, ": ", name, ": binary file matches\n")
		case g.only:
			if !g.invert {
				for _, m := range g.spans(b) {
					g.prefix(name, n, ":")
					g.o.s(g.paint("01;31", string(b[m[0]:m[1]])), "\n")
				}
			}
		default:
			first := n
			if len(before) > 0 {
				first = before[0].n
			}
			if g.context && g.groups && (last == 0 || first > last+1) {
				g.o.s(g.paint("36", "--"), "\n")
			}
			for _, h := range before {
				g.prefix(name, h.n, "-")
				g.o.w(h.b)
				g.o.s("\n")
			}
			before, held1 = nil, 0
			g.groups, last = true, n
			g.prefix(name, n, ":")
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
			g.o.s("\n")
			after = g.after
		}
		if g.quiet || g.list != 0 || binary && !g.count {
			break
		}
		if g.most > 0 && hits >= g.most {
			for ; after > 0; after-- { // the context after the last one is still shown
				b, _, ok := l.next()
				if !ok || g.match(b) != g.invert {
					break
				}
				n++
				g.prefix(name, n, "-")
				g.o.w(b)
				g.o.s("\n")
			}
			break
		}
	}
	switch {
	case g.quiet:
	case g.list == 'l' && hits > 0, g.list == 'L' && hits == 0:
		g.o.s(g.paint("35", name), "\n")
	case g.count && g.list == 0:
		if g.names {
			g.o.s(g.paint("35", name), g.paint("36", ":"))
		}
		g.o.s(strconv.FormatInt(hits, 10), "\n")
	}
}
