package cc

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/the-it-dept/honeypot/internal/budget"
)

// diag writes messages as gcc 13 does.
type diag struct {
	*toll
	files    []*source
	out      *budget.Text
	utf8     bool
	quiet    bool // -w
	all      bool // -Wall
	pedantic bool
	extra    bool // -Wextra
	strict   bool // -Werror
	hard     bool // with optimisation, which brings _FORTIFY_SOURCE on Ubuntu
	errors   int
	warnings int
	within   string         // the function that is being read
	said     string         // the one that was named last
	told     map[place]bool // the #includes that led to a message before
	last     place
	omp      bool
	seen     map[string]bool // headers that were proposed
}

// stopped ends the reading of a source after a fatal error, which has been told.
type stopped struct{}

var errTooLarge = errors.New("too large to compile")

// gone ends the reading of a source for which nobody waits any more.
type gone struct{}

const (
	maxSaid = 200 << 10 // after which no more is said
	maxLine = 2000      // of what a message shows of the source
)

// newDiag begins the messages of one source.
func newDiag(ctx context.Context) *diag {
	d := &diag{toll: newToll(ctx, func(err error) {
		if ctx.Err() != nil {
			panic(gone{})
		}
		panic(errTooLarge)
	})}
	d.out = d.text(2 * maxText) // of which one message can be most
	return d
}

// hint is what else a message shows.
type hint struct {
	marks []place
	put   string // what should be there
	at    place  // where it goes
}

func (d *diag) nameOf(at place) string { return d.files[at.file].name }

func (d *diag) line(at place) string {
	x := d.files[at.file]
	if at.line <= 0 || x.src == "" {
		return ""
	}
	if x.lines == nil {
		n := strings.Count(x.src, "\n") + 1
		d.take(4 * n)
		x.lines = append(make([]int32, 0, n), 0)
		for i := range len(x.src) {
			if x.src[i] == '\n' {
				x.lines = append(x.lines, int32(i+1))
			}
		}
	}
	if int(at.line) > len(x.lines) {
		return ""
	}
	s, _, _ := strings.Cut(x.src[x.lines[at.line-1]:], "\n")
	d.step(len(s) / 16)
	return strings.TrimSuffix(s, "\r")
}

// short is the beginning of a line, which for nearly all is the whole.
func (d *diag) short(at place) string { l := d.line(at); return l[:min(len(l), maxLine)] }

// column is where a byte of a line is on the screen.
func column(l string, col int32) int {
	if col > 4096 { // nobody has tabs there, and a line of a megabyte can have a message for every word of it
		return int(col)
	}
	n := 0
	for i := range l {
		if int32(i) >= col-1 {
			return n + 1
		}
		if n++; l[i] == '\t' {
			n = (n + 7) &^ 7
		}
	}
	return n + 1
}

// wide is a line of the source with spaces for tabs.
func wide(l string) string {
	b := budget.NewText(context.Background(), 8*maxLine, nil)
	n := 0
	for _, r := range l {
		if n++; r != '\t' {
			b.WriteRune(r)
			continue
		}
		b.WriteByte(' ')
		for n&7 != 0 {
			b.WriteByte(' ')
			n++
		}
	}
	return b.String()
}

// said is all the messages.
func (d *diag) messages() string {
	s := d.out.String()
	if d.utf8 {
		return s
	}
	b := budget.NewText(context.Background(), len(s), nil) // it gets no longer
	for i := strings.IndexAny(s, "‘’"); i >= 0; i = strings.IndexAny(s, "‘’") {
		b.WriteString(s[:i])
		b.WriteByte('\'')
		s = s[i+len("‘"):]
	}
	b.WriteString(s)
	return b.String()
}

// head says in which function the next messages are, and what included the file.
func (d *diag) head(at place) {
	if at.file != d.last.file {
		lead := "In file included from "
		for from := d.files[at.file].from; from.line > 0 && !d.told[from]; from = d.files[from.file].from {
			if d.told == nil {
				d.told = map[place]bool{}
			}
			d.told[from] = true
			fmt.Fprintf(d.out, "%s%s:%d", lead, d.nameOf(from), from.line)
			lead = ",\n                 from "
		}
		if lead[0] == ',' {
			d.out.WriteString(":\n")
		}
	}
	if d.within != d.said {
		d.said = d.within
		if d.within == "" {
			fmt.Fprintf(d.out, "%s: At top level:\n", d.nameOf(at))
		} else {
			fmt.Fprintf(d.out, "%s: In function ‘%s’:\n", d.nameOf(at), d.within)
		}
	}
}

func (d *diag) say(at place, level, msg string) { d.show(at, level, msg, hint{marks: []place{at}}) }

func (d *diag) sayf(at place, format string, a ...any) { d.say(at, "error", worded(format, a...)) }

// worded is fmt.Sprintf for a message, where all that comes from the source is a word of it, a type or an expression, and
// none of those is longer than maxWord.
func worded(format string, a ...any) string { return fmt.Sprintf(format, a...) }

func (d *diag) note(at place, format string, a ...any) {
	if !d.files[at.file].fixed {
		d.say(at, "note", worded(format, a...))
	}
}

func (d *diag) warn(at place, flag, msg string) { d.warned(at, flag, msg, hint{marks: []place{at}}) }

func (d *diag) warned(at place, flag, msg string, h hint) bool {
	if d.quiet || d.files[at.file].fixed {
		return false
	}
	level := "warning"
	if d.strict {
		level = "error"
		flag = "error=" + flag
	}
	if d.warnings++; flag != "" && flag != "error=" {
		msg += " [-W" + flag + "]"
	} else if d.strict {
		msg += " [-Werror]"
	}
	d.show(at, level, msg, h)
	return true
}

func (d *diag) show(at place, level, msg string, h hint) {
	if level == "note" && d.quiet && d.errors == 0 {
		return
	}
	if strings.HasSuffix(level, "error") {
		d.errors++
	}
	if d.out.Len() > maxSaid {
		panic(stopped{})
	}
	d.head(at)
	l := d.line(at)
	fmt.Fprintf(d.out, "%s:%d:%d: %s: %s\n", d.nameOf(at), at.line, column(l, at.col), level, msg)
	same := d.last.file == at.file && d.last.line == at.line && d.last.col == at.col
	d.last = at
	if l == "" || same && h.put == "" {
		return
	}
	d.snippet(at, h)
}

// snippet prints the lines that a message is about, with marks below them.
func (d *diag) snippet(at place, h hint) {
	lines := []int{int(at.line)}
	for _, m := range h.marks {
		if m.file == at.file && m.line > 0 && m.line-at.line < 50 {
			lines = append(lines, int(m.line))
		}
	}
	sort.Ints(lines)
	before := 0
	for i, n := range lines {
		if i > 0 && n == before {
			continue
		}
		if i > 0 && n > before+1 {
			d.out.WriteString("......\n")
		}
		before = n
		here := place{file: at.file, line: int32(n)}
		l := d.line(here)
		if len(l) > maxLine {
			return
		}
		fmt.Fprintf(d.out, "%5d | %s\n", n, wide(l))
		row := []byte(blanks(len(wide(l)) + 300))
		end := 0
		mark := func(from, to int, c byte) {
			for i := from; i < to && i < len(row); i++ {
				if row[i] == ' ' || c == '^' {
					row[i] = c
				}
			}
			end = max(end, to)
		}
		for _, m := range h.marks {
			if m.line == int32(n) {
				from := column(l, m.col)
				mark(from, max(column(l, m.col+m.n), from+1), '~')
			}
		}
		if at.line == int32(n) {
			c := column(l, at.col)
			mark(c, c+1, '^')
		} else {
			end = max(end, column(d.line(at), at.col)+1)
		}
		d.out.WriteString("      | " + string(row[1:end]) + "\n")
		if h.put != "" && h.at.line == int32(n) {
			fmt.Fprintf(d.out, "      | %s%s\n", blanks(column(l, h.at.col)-1), h.put)
		}
	}
}

// add proposes a line that should be there, before the first line that is not an #include.
func (d *diag) header(at place, name, of string) {
	d.header1(at, worded("include ‘<%s>’ or provide a declaration of ‘%s’", name, of), name)
}

func (d *diag) header1(at place, msg, name string) {
	f := d.files[at.file]
	line, i := int32(1), int32(0)
	for l := range strings.Lines(f.src) {
		if i++; strings.HasPrefix(strings.TrimSpace(l), "#include") {
			line = i + 1
		}
		if i > 200 {
			break
		}
	}
	key := fmt.Sprint(at.file, name)
	if d.seen == nil {
		d.seen = map[string]bool{}
	}
	if d.seen[key] {
		d.say(at, "note", msg)
		return
	}
	d.seen[key] = true
	to := place{file: at.file, line: line, col: 1, n: 1}
	if level := d.errors; d.quiet && level == 0 {
		return
	}
	d.head(to)
	fmt.Fprintf(d.out, "%s:%d:1: note: %s\n", d.nameOf(to), line, msg)
	if line > 1 {
		fmt.Fprintf(d.out, "%5d | %s\n", line-1, wide(d.short(place{file: at.file, line: line - 1})))
	}
	fmt.Fprintf(d.out, "  +++ |+#include <%s>\n%5d | %s\n", name, line, wide(d.short(to)))
	d.last = to
}

// unclosed is for a string or a character without its end.
func (p *prep) unclosed(at place, quote byte) {
	at1 := at
	at1.n = 1
	p.say(at1, "warning", "missing terminating "+string(quote)+" character")
	p.errors++
	p.last = place{}
	p.head(at)
	fmt.Fprintf(p.out, "%s:%d:%d: error: missing terminating %c character\n", p.nameOf(at), at.line, column(p.line(at), at.col), quote)
	p.snippet(at, hint{marks: []place{at}})
	p.last = at
}
