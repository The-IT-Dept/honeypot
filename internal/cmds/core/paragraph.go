package core

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/the-it-dept/honeypot/internal/shell"
)

// fmtWord is a word of a paragraph, and what follows it.
type fmtWord struct {
	text         string
	width, space int
	paren        bool // it starts with an opening bracket or quote
	stop, punct  bool // it ends in a full stop and the like, or in any punctuation
	final        bool // it ends a sentence
}

// fmtLine is an input line: where its words start, and the words.
type fmtLine struct {
	indent int
	words  []fmtWord
}

// fmtCmd fills paragraphs. It weighs every way to break one: lines should be near the goal and alike, and a break is
// better after a sentence than inside one, or beside a word that would be left alone.
func fmtCmd(ctx context.Context, p *shell.Proc) int {
	args := slices.Clone(p.Args)
	if len(args) > 0 && len(args[0]) > 1 && args[0][0] == '-' && args[0][1] >= '0' && args[0][1] <= '9' {
		args[0] = "-w" + args[0][1:]
	}
	f, st := parseArgs(p, "w:,width s,split-only u,uniform-spacing c,crown-margin t,tagged-paragraph g:,goal p:,prefix", 1, args)
	if f == nil {
		return st
	}
	width := 75
	limits := func(k string, most int) (int, bool) {
		s := f.get(k, "")
		n, err := strconv.Atoi(s)
		switch {
		case err != nil || n < 0:
			errf(p, "invalid width: %s", curly(s))
		case n > most:
			errf(p, "invalid width: %s: Numerical result out of range", curly(s))
		default:
			return n, true
		}
		return 0, false
	}
	if f.has("w") {
		n, ok := limits("w", 2500)
		if !ok {
			return 1
		}
		width = n
	}
	goal := width * 187 / 200
	if f.has("g") {
		most := 75
		if f.has("w") {
			most = width
		}
		n, ok := limits("g", most)
		if !ok {
			return 1
		}
		if goal = n; !f.has("w") {
			width = goal + 10
		}
	}
	prefix := f.get("p", "")
	lead := len(prefix) - len(strings.TrimLeft(prefix, " "))
	trimmed := strings.TrimRight(prefix[lead:], " ")
	o := stdout(p)
	defer o.flush()
	tabs := false
	blank := func(from, to int) {
		if tabs {
			o.s(tabbed(from, to))
		} else {
			o.s(strings.Repeat(" ", max(0, to-from)))
		}
	}
	var para []fmtWord
	first, rest := 0, 0 // the indents
	held, size := 0, 0  // input lines in para, and bytes
	begun := false      // lines of this paragraph are written already
	// fill writes w as lines, all but the last if there is more to come, and returns how many words it wrote.
	fill := func(w []fmtWord, more bool) int {
		in := first
		if begun {
			in = rest
		}
		breaks := fmtBreaks(w, len(trimmed)+in, len(trimmed)+rest, goal, width)
		if more && len(breaks) > 1 {
			breaks = breaks[:len(breaks)-1]
		}
		at := 0
		for _, end := range breaks {
			if in = rest; !begun {
				in = first
			}
			begun = true
			blank(0, lead)
			o.s(trimmed)
			col := lead + len(trimmed)
			blank(col, lead+len(trimmed)+in)
			for i, one := range w[at:end] {
				if i > 0 {
					o.s(strings.Repeat(" ", w[at+i-1].space))
				}
				o.s(one.text)
			}
			o.s("\n")
			at = end
		}
		return at
	}
	flush := func() {
		if len(para) > 0 {
			para[len(para)-1].final, para[len(para)-1].stop = true, true // the end of a paragraph is that of a sentence
			fill(para, false)
		}
		para, held, size, begun = nil, 0, 0, false
	}
	read := func(s string) (l fmtLine, ok bool) {
		if prefix != "" {
			x := strings.TrimLeft(s, " \t")
			if len(s)-len(x) < lead || !strings.HasPrefix(x, trimmed) {
				return l, false
			}
			s = x[len(trimmed):]
		}
		col := 0
		skip := func() int {
			from := col
			i := 0
			for ; i < len(s) && strings.IndexByte(" \t\v\f\r", s[i]) >= 0; i++ {
				if s[i] == '\t' {
					tabs = true
					col += 8 - col%8
				} else {
					col++
				}
			}
			s = s[i:]
			return col - from
		}
		l.indent = skip()
		for s != "" {
			i := strings.IndexAny(s, " \t\v\f\r")
			if i < 0 {
				i = len(s)
			}
			w := fmtWord{text: s[:i], width: textWidth(s[:i])}
			w.paren = strings.IndexByte("(['`\"", w.text[0]) >= 0
			w.punct = strings.IndexByte("!\"#%&'()*,-./:;?@[\\]_{}", w.text[len(w.text)-1]) >= 0
			end := strings.TrimRight(w.text, ")]'\"")
			w.stop = end != "" && strings.IndexByte(".?!", end[len(end)-1]) >= 0
			col += w.width
			s = s[i:]
			w.space = skip()
			last := s == ""
			if w.final = w.stop && (last || w.space > 1); f.has("u") || last {
				if w.space = 1; w.final {
					w.space = 2
				}
			}
			l.words = append(l.words, w)
		}
		return l, true
	}
	names := f.args
	if len(names) == 0 {
		names = []string{"-"}
	}
	status := 0
	for _, name := range names {
		r, err := open(ctx, p, name)
		switch {
		case errors.Is(err, syscall.EISDIR):
			status = errf(p, "read error")
			continue
		case err != nil:
			status = errf(p, "cannot open %s for reading: %s", quote(name), errno(err))
			continue
		}
		in := newLines(ctx, r, o)
		for b, _, ok := in.next(); ok; b, _, ok = in.next() {
			l, ours := read(string(b))
			if !ours || len(l.words) == 0 {
				flush()
				o.w(bytesTrimRight(b))
				o.s("\n")
				continue
			}
			join := held > 0 && !f.has("s")
			switch {
			case !join:
			case f.has("c", "t") && held == 1:
				if join = !f.has("t") || l.indent != first; join {
					rest = l.indent
				}
			default:
				join = l.indent == rest
			}
			if !join {
				flush()
				if first, rest = l.indent, l.indent; f.has("t") {
					if rest = 0; first == 0 {
						rest = 3
					}
				}
			}
			para = append(para, l.words...)
			held++
			for _, w := range l.words {
				size += len(w.text)
			}
			for len(para) > fmtMany || size > fmtBytes && len(para) > 1 {
				para = slices.Clone(para[max(1, fill(para[:min(len(para), fmtMany)], true)):])
				size = 0
				for _, w := range para {
					size += len(w.text)
				}
			}
		}
		flush()
	}
	return status
}

func bytesTrimRight(b []byte) []byte { return []byte(strings.TrimRight(string(b), " \t")) }

// fmtMany is how many words are weighed at once. Longer paragraphs are done in pieces, so that neither the work nor what
// is held grows with them.
const (
	fmtMany  = 5000
	fmtBytes = 1 << 20
)

// fmtBreaks finds the cheapest places to break a paragraph: the index after the last word of each line.
func fmtBreaks(w []fmtWord, first, rest, goal, width int) []int {
	sq := func(n int) int64 { return int64(n) * int64(n) }
	before := func(i int) int64 { // what it costs to start a line at word i
		c := sq(70)
		if i > 0 {
			switch prev := w[i-1]; {
			case prev.stop && prev.final:
				c -= sq(50)
			case prev.stop:
				c += sq(600)
			case prev.punct:
				c -= sq(40)
			case i > 1 && w[i-2].final:
				c += sq(200) / int64(prev.width+2)
			}
		}
		if w[i].paren {
			c -= sq(40)
		} else if w[i].final {
			c += sq(150) / int64(w[i].width+2)
		}
		return c
	}
	best, next, length := make([]int64, len(w)+1), make([]int, len(w)+1), make([]int, len(w)+1)
	for i := len(w) - 1; i >= 0; i-- {
		n := rest
		if i == 0 {
			n = first
		}
		best[i] = 1 << 62
		n += w[i].width
		for j := i + 1; ; j++ {
			c := best[j]
			if j < len(w) {
				short := goal - n
				if c += sq(short * 10); next[j] != len(w) {
					c += sq((n-length[j])*10) / 2
				}
			}
			if c < best[i] {
				best[i], next[i], length[i] = c, j, n
			}
			if j == len(w) {
				break
			}
			if n += w[j-1].space + w[j].width; n >= width {
				break
			}
		}
		best[i] += before(i)
	}
	var out []int
	for i := 0; i < len(w); i = next[i] {
		out = append(out, next[i])
	}
	return out
}
