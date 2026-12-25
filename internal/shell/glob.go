package shell

import (
	"context"
	"slices"
	"strconv"
	"strings"

	"github.com/the-it-dept/honeypot/internal/vfs"
)

// glob replaces a field that is a pattern with the names of the files it matches, or leaves it as it is.
func (r *runner) glob(ctx context.Context, f field) ([]string, bool) {
	meta := false
	for _, c := range f {
		meta = meta || !c.quoted && strings.ContainsAny(c.s, "*?[(")
	}
	text := f.text()
	if !meta || r.opts.noglob {
		return []string{text}, true
	}
	pat := f.pattern()
	if !hasMeta(pat, r.opts.extglob && !r.dash) {
		return []string{text}, true
	}
	g := &globber{r: r, ctx: ctx, m: matcher{fold: r.opts.nocaseglob, bytes: r.narrow(), extglob: r.opts.extglob && !r.dash}}
	at := ""
	for strings.HasPrefix(pat, "/") {
		at += "/"
		pat = pat[1:]
	}
	r.seen(vfs.Abs(r.dir, at+pat))
	g.walk(at, strings.Split(pat, "/"))
	if ctx.Err() != nil {
		return nil, false
	}
	if ignore := r.getVar("GLOBIGNORE"); ignore != "" && !r.dash {
		m := r.matcher(r.opts.extglob)
		pats := splitOutside(ignore, ':')
		g.out = slices.DeleteFunc(g.out, func(p string) bool {
			return slices.ContainsFunc(pats, func(pat string) bool { return m.match(pat, p) })
		})
	}
	switch {
	case len(g.out) > 0:
		slices.Sort(g.out)
		return slices.Compact(g.out), true
	case r.opts.failglob:
		r.errorf("no match: %s", text)
		r.discard(1)
		return nil, false
	case r.opts.nullglob:
		return nil, true
	}
	return []string{text}, true
}

type globber struct {
	r   *runner
	ctx context.Context
	m   matcher
	out []string

	found bool // the path so far came from a pattern
}

// walk matches the components rest below the path at, which ends in a slash or is empty.
func (g *globber) walk(at string, rest []string) {
	if !g.r.b.step(g.ctx, 1) || len(g.out) > maxFields || len(at) > 4096 { // PATH_MAX
		return
	}
	ufs := g.r.sys.FS
	for len(rest) > 0 && !hasMeta(rest[0], g.m.extglob) {
		name := unescapePattern(rest[0])
		if len(rest) == 1 {
			if name == "" { // a/ matches directories
				if at == "" {
					return
				}
				if i, err := ufs.Stat(vfs.Abs(g.r.dir, at)); err == nil && i.Mode.IsDir() {
					g.out = append(g.out, at)
				}
			} else if _, err := ufs.Lstat(vfs.Abs(g.r.dir, at+name)); err == nil {
				g.out = append(g.out, at+name)
			}
			return
		}
		if at += name; !strings.HasSuffix(at, "/") {
			at += "/"
		}
		rest = rest[1:]
	}
	if len(rest) == 0 {
		return
	}
	pat := rest[0]
	last := len(rest) == 1
	l, err := ufs.ReadDir(vfs.Abs(g.r.dir, or(at, ".")))
	if err != nil {
		return
	}
	deep := pat == "**" && g.r.opts.globstar
	was := g.found
	defer func() { g.found = was }()
	g.found = true
	if deep {
		switch {
		case !last:
			g.walk(at, rest[1:])
		case at != "" && was:
			g.out = append(g.out, strings.TrimSuffix(at, "/"))
		case at != "":
			g.out = append(g.out, at)
		}
	}
	dot := g.r.opts.dotglob || strings.HasPrefix(pat, ".") || strings.HasPrefix(pat, `\.`)
	for _, e := range l {
		if e.Name[0] == '.' && !dot {
			continue
		}
		g.m.work = 1 << 20
		if !deep && !g.m.match(pat, e.Name) {
			continue
		}
		isDir := e.Mode.IsDir()
		if !isDir && !last {
			i, err := ufs.Stat(e.Path)
			isDir = err == nil && i.Mode.IsDir() && !deep
		}
		if last {
			g.out = append(g.out, at+e.Name)
		} else if isDir && !deep {
			g.walk(at+e.Name+"/", rest[1:])
		}
		if deep && isDir {
			g.walk(at+e.Name+"/", rest)
		}
	}
}

// braces applies brace expansion, which works on the text of a word before anything in it is expanded.
func (r *runner) braces(w *word) []*word {
	if l := w.split.Load(); l != nil {
		return *l
	}
	one := []*word{w}
	if r.dash || r.opts.noBrace || strings.IndexByte(w.src, '{') < 0 || !strings.ContainsAny(w.src, ",.") {
		return one
	}
	b := &bracer{left: maxFields, room: maxVars, ask: r.lend}
	l := b.expand(w.src, 0)
	switch {
	case b.full: // lend has said why
		return nil
	case b.left < 0:
		r.errorf("brace expansion: failed to allocate memory for %d elements", maxFields)
		r.discard(1)
		return nil
	case len(l) == 1 && l[0] == w.src:
		w.split.Store(&one)
		return one
	}
	out := make([]*word, 0, len(l))
	for _, s := range l {
		if s == "" {
			continue
		}
		if !strings.ContainsAny(s, "$`\\'\"~<>") {
			out = append(out, &word{src: s, parts: []part{lit(s)}})
			continue
		}
		p := r.parser(s, r.line)
		var x *word
		if err := p.catch(func() { x = p.word(atArg) }); err != nil {
			return one
		}
		if !r.lend(4 * wordCost * int64(p.words)) {
			return nil
		}
		out = append(out, x)
	}
	if len(out) < 64 && b.room > maxVars-4096 { // it is kept for as long as the function is
		w.split.Store(&out)
	}
	return out
}

type bracer struct {
	left int // words
	room int // bytes
	ask  func(int64) bool
	full bool // it said no
}

// expand returns what s stands for: itself, or the words its first brace makes.
func (b *bracer) expand(s string, depth int) []string {
	if depth > 200 {
		return []string{s}
	}
	for from := 0; ; {
		open := skipTo(s, from, '{')
		if open < 0 {
			return []string{s}
		}
		end, commas := braceClose(s, open)
		if end < 0 {
			from = open + 1
			continue
		}
		var mid []string
		if len(commas) > 0 {
			at := open + 1
			for _, c := range append(commas, end) {
				mid = append(mid, b.expand(s[at:c], depth+1)...)
				if at = c + 1; b.left < 0 {
					return nil
				}
			}
		} else if mid = b.sequence(s[open+1 : end]); mid == nil {
			from = open + 1
			continue
		}
		tail := b.expand(s[end+1:], depth+1)
		if b.left -= len(mid) * len(tail); b.left < 0 {
			return nil
		}
		size := open * len(mid) * len(tail)
		for _, m := range mid {
			size += len(m) * len(tail)
		}
		for _, t := range tail {
			size += len(t) * len(mid)
		}
		b.room -= size
		b.full = b.room >= 0 && !b.ask(int64(size+16*len(mid)*len(tail)))
		if b.full || b.room < 0 {
			b.left = -1
			return nil
		}
		out := make([]string, 0, len(mid)*len(tail))
		for _, m := range mid {
			for _, t := range tail {
				out = append(out, s[:open]+m+t)
			}
		}
		return out
	}
}

// skipTo finds c outside quotes, ${…}, $(…) and `…`.
func skipTo(s string, i int, c byte) int {
	for ; i < len(s); i++ {
		if j := skipQuoted(s, i); j > i {
			i = j - 1
			continue
		}
		if s[i] == c {
			return i
		}
	}
	return -1
}

// skipQuoted returns the end of the quoted text or expansion at i, or i when there is none.
func skipQuoted(s string, i int) int { return skipNested(s, i, 0) }

func skipNested(s string, i, depth int) int {
	if depth > 200 {
		return i
	}
	switch s[i] {
	case '\\':
		return min(i+2, len(s))
	case '\'':
		if j := strings.IndexByte(s[i+1:], '\''); j >= 0 {
			return i + j + 2
		}
	case '"', '`':
		for j := i + 1; j < len(s); j++ {
			switch s[j] {
			case '\\':
				j++
			case s[i]:
				return j + 1
			case '$': // the quotes of a command in quotes are its own. Those of a ${…} are not, to bash
				if s[i] == '"' && strings.HasPrefix(s[j:], "$(") {
					k := skipNested(s, j, depth+1)
					if k == j {
						return i
					}
					j = k - 1
				}
			}
		}
	case '$':
		if i+1 < len(s) && (s[i+1] == '{' || s[i+1] == '(') {
			left, right := s[i+1], byte('}')
			if left == '(' {
				right = ')'
			}
			open := 0
			for j := i + 1; j < len(s); j++ {
				switch s[j] {
				case left:
					open++
				case right:
					if open--; open == 0 {
						return j + 1
					}
				case '\\', '\'', '"', '`':
					k := skipNested(s, j, depth+1)
					if k == j && s[j] == '"' { // nothing closes it, so nothing closes this
						return i
					}
					j = max(j, k-1)
				}
			}
		}
	}
	return i
}

// braceClose finds the end of the brace at i and the commas directly in it.
func braceClose(s string, i int) (end int, commas []int) {
	depth := 0
	for i++; i < len(s); i++ {
		if j := skipQuoted(s, i); j > i {
			i = j - 1
			continue
		}
		switch s[i] {
		case '{':
			depth++
		case '}':
			if depth == 0 {
				return i, commas
			}
			depth--
		case ',':
			if depth == 0 {
				commas = append(commas, i)
			}
		}
	}
	return -1, nil
}

// sequence is {1..5}, {01..10..2} or {a..e}; nil when it is none.
func (b *bracer) sequence(s string) []string {
	f := strings.Split(s, "..")
	if len(f) != 2 && len(f) != 3 {
		return nil
	}
	by := int64(1)
	if len(f) == 3 {
		n, err := strconv.ParseInt(f[2], 10, 64)
		if err != nil {
			return nil
		}
		if by = max(n, -n); by <= 0 {
			by = 1
		}
	}
	letter := func(s string) bool { return len(s) == 1 && (s[0]|0x20 >= 'a' && s[0]|0x20 <= 'z') }
	x, err1 := strconv.ParseInt(f[0], 10, 64)
	y, err2 := strconv.ParseInt(f[1], 10, 64)
	chars := false
	if err1 != nil || err2 != nil {
		if chars = letter(f[0]) && letter(f[1]); !chars {
			return nil
		}
		x, y = int64(f[0][0]), int64(f[1][0])
	}
	d := y/2 - x/2
	n := max(d, -d)/by*2 + 2
	if n > int64(b.left)+2 {
		b.left = -1
		return []string{""}
	}
	width := 0
	for _, s := range f[:2] {
		if t := strings.TrimLeft(s, "+-"); !chars && len(t) > 1 && t[0] == '0' {
			width = max(len(f[0]), len(f[1]))
		}
	}
	var out []string
	for v := x; int64(len(out)) <= n+1; {
		switch {
		case chars:
			out = append(out, string(rune(v)))
		case width > 0:
			s := strconv.FormatInt(max(v, -v), 10)
			sign := ""
			if v < 0 {
				sign = "-"
			}
			out = append(out, sign+strings.Repeat("0", max(0, width-len(s)-len(sign)))+s)
		default:
			out = append(out, strconv.FormatInt(v, 10))
		}
		if x <= y {
			if v > y-by {
				return out
			}
			v += by
		} else {
			if v < y+by {
				return out
			}
			v -= by
		}
	}
	return out
}
