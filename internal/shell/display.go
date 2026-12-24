package shell

import (
	"math"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// What the line editor draws is compared byte for byte by people who have a real one next to it, so changes are drawn
// the way readline draws them: row by row, moving to the first difference, and using the terminal's own insert and
// delete when what follows can stay.

// cell is a character on the screen. The ones a prompt has in \[ \] are hidden: they take no room.
type cell struct {
	c           rune
	w           int8
	hidden, lit bool
}

// picture is a line as it is laid out in rows.
type picture struct {
	cells    []cell
	rows     []int // where each one starts
	col      int   // of the end
	text     int   // how much of the line it shows
	row, at  int   // the cursor
	prompt   int   // width of the prompt
	unseen   int   // how many of its cells are hidden
	promptTo int   // where the prompt ends
}

// line is a row's cells.
func (p *picture) line(i int) []cell {
	switch {
	case i >= len(p.rows):
		return nil
	case i == len(p.rows)-1:
		return p.cells[p.rows[i]:]
	}
	return p.cells[p.rows[i]:p.rows[i+1]]
}

func (p *picture) wrap() {
	p.rows = append(p.rows, len(p.cells))
	p.col = 0
}

func (p *picture) add(c cell, cols int) {
	for p.col+int(c.w) > cols {
		if p.cells, p.col = append(p.cells, cell{c: ' ', w: 1}), p.col+1; p.col >= cols {
			p.wrap()
		}
	}
	p.cells = append(p.cells, c)
	if p.col += int(c.w); p.col >= cols {
		p.wrap()
	}
}

// draw adds a character of the line.
func (p *picture) draw(c rune, lit bool, cols int) {
	switch {
	case c == '\n':
		p.wrap()
	case c == '\t':
		for n := 8 - p.col%8; n > 0; n-- {
			p.add(cell{c: ' ', w: 1, lit: lit}, cols)
		}
	case isControl(c):
		p.add(cell{c: '^', w: 1, lit: lit}, cols)
		p.add(cell{c: c ^ 64, w: 1, lit: lit}, cols)
	default:
		p.add(cell{c: c, w: int8(cellWidth(c)), lit: lit}, cols)
	}
}

func width(l []cell) int {
	n := 0
	for _, c := range l {
		n += int(c.w)
	}
	return n
}

func (e *editor) cols() int {
	cols, _ := e.r.sys.Size()
	return max(cols, 4)
}

func (e *editor) height() int {
	_, rows := e.r.sys.Size()
	return max(rows, 2)
}

// layout works out what the screen should show.
func (e *editor) layout() picture {
	cols := e.cols()
	p := picture{rows: []int{0}, cells: make([]cell, 0, len(e.prompt)+len(e.buf)+16)}
	prompt, hidden := e.prompt, false
	if e.message != "" {
		prompt = e.message
	}
	for _, c := range encodeRaw(prompt) {
		switch {
		case c == 1 && !hidden:
			hidden = true
		case c == 2 && hidden:
			hidden = false
		case hidden:
			p.cells = append(p.cells, cell{c: c, hidden: true})
			p.unseen++
		default:
			w := 1
			if c >= ' ' {
				w = cellWidth(c)
			}
			p.add(cell{c: c, w: int8(w)}, cols)
			p.prompt += w
		}
	}
	p.promptTo = len(p.cells)
	for i, c := range e.buf {
		if i == e.pos {
			p.row, p.at = len(p.rows)-1, p.col
		}
		p.draw(c, i >= e.lit[0] && i < e.lit[1], cols)
	}
	if e.pos == len(e.buf) {
		p.row, p.at = len(p.rows)-1, p.col
	}
	p.text = len(e.buf)
	return p
}

// refresh brings the screen up to date.
func (e *editor) refresh() {
	var b strings.Builder
	old, next, from := e.pic, picture{}, 0
	if e.low >= old.text && e.pos == len(e.buf) && old.rows != nil && e.lit == [2]int{} && !e.wasLit {
		// Text was added at the end: only that has to be looked at, however long the line is.
		next, from = old, len(old.rows)-1
		for _, c := range e.buf[old.text:] {
			next.draw(c, false, e.cols())
		}
		next.text, next.row, next.at = len(e.buf), len(next.rows)-1, next.col
	} else {
		next = e.layout()
	}
	bottom := len(next.rows) - 1
	for i := from; i <= bottom; i++ {
		e.update(&b, &old, &next, i)
	}
	for i := bottom + 1; i < len(old.rows); i++ {
		e.vertical(&b, i)
		e.horizontal(&b, 0)
		b.WriteString("\x1b[K")
	}
	e.bottom = bottom
	e.vertical(&b, next.row)
	if next.row == 0 && next.unseen > 0 && len(next.line(0)) >= next.promptTo && e.col > 0 && e.col < next.prompt {
		e.promptAgain(&b, &next)
	}
	e.horizontal(&b, next.at)
	e.pic, e.low, e.wasLit = next, math.MaxInt, e.lit != [2]int{}
	e.put(decodeRaw(b.String()))
}

func (e *editor) promptAgain(b *strings.Builder, p *picture) {
	b.WriteByte('\r')
	e.col = 0
	e.write(b, p.cells[:p.promptTo])
}

// update changes one row from what it was to what it should be.
func (e *editor) update(b *strings.Builder, before, after *picture, row int) {
	cols := e.cols()
	was, now := before.line(row), after.line(row)
	if e.col >= cols && e.row == row-1 {
		// The cursor waits at the end of the row above. Writing something takes it to this one.
		if e.row, e.col = row, 0; len(now) == 0 {
			b.WriteByte(' ')
			e.col = 1
		} else {
			e.write(b, now[:1])
			was = under(now[0], was)
		}
	}
	i := 0
	for !e.plainly && i < len(was) && i < len(now) && was[i] == now[i] {
		i++
	}
	if i == len(was) && i == len(now) {
		return
	}
	mark := func(l []cell) bool { return i < len(l) && l[i].w == 0 && !l[i].hidden }
	for i > 0 && (mark(was) || mark(now)) {
		i--
	}
	// What is the same at the end can stay, but readline only sees that when there is a blank in it.
	we, ne, blank := len(was)-1, len(now)-1, false
	for we > i && ne > i && was[we] == now[ne] {
		blank = blank || now[ne].c == ' '
		we, ne = we-1, ne-1
	}
	switch {
	case !blank:
		we, ne = len(was), len(now)
	case was[we] != now[ne]:
		we, ne = we+1, ne+1
	}
	e.vertical(b, row)
	if row == 0 && after.unseen > 0 && len(now) >= after.promptTo && i >= after.promptTo && e.col > 0 && e.col < after.prompt {
		e.promptAgain(b, after)
	}
	e.horizontal(b, width(was[:i]))
	all := width(now[i:])
	if e.plainly {
		if e.write(b, now[i:]); len(was) > len(now) {
			b.WriteString("\x1b[K")
		}
		return
	}
	switch grow := width(now[i:ne]) - width(was[i:we]); {
	case grow > 0:
		if we < len(was) && (row < e.bottom || len(after.rows)-1 <= e.bottom) && (row > 0 || before.unseen >= after.unseen) {
			b.WriteString("\x1b[" + strconv.Itoa(grow) + "@")
			now = now[:ne]
		}
		e.write(b, now[i:])
	case 2*all >= -grow:
		if grow < 0 {
			b.WriteString("\x1b[" + strconv.Itoa(-grow) + "P")
		}
		if row == 0 && before.unseen != after.unseen {
			ne = max(ne, min(after.promptTo, len(now)))
		}
		e.write(b, now[i:ne])
	default:
		e.write(b, now[i:])
		if n := width(was[i:]) - all; row < len(after.rows)-1 {
			b.WriteString(strings.Repeat(" ", max(0, n)))
			e.col += n
		} else {
			b.WriteString("\x1b[K")
		}
	}
}

// under is what a row shows after its first column was written over.
func under(c cell, was []cell) []cell {
	n, i := 0, 0
	for ; i < len(was) && n < int(c.w); i++ {
		n += int(was[i].w)
	}
	out := []cell{c}
	if n > int(c.w) {
		out = append(out, cell{w: 1}) // half of a wide character
	}
	return append(out, was[i:]...)
}

// write puts cells where the cursor is.
func (e *editor) write(b *strings.Builder, l []cell) {
	lit := false
	for _, c := range l {
		if c.lit != lit {
			lit = c.lit
			b.WriteString(map[bool]string{true: "\x1b[7m", false: "\x1b[27m"}[lit])
		}
		b.WriteRune(c.c)
		e.col += int(c.w)
	}
	if lit {
		b.WriteString("\x1b[27m")
	}
}

// vertical moves the cursor to another row. One that is further than the screen is high is out of reach.
func (e *editor) vertical(b *strings.Builder, row int) {
	switch n := row - e.row; {
	case n == 0 || row > e.height():
		return
	case n > 0:
		b.WriteString(strings.Repeat("\n", n) + "\r")
		e.col = 0
	default:
		b.WriteString(strings.Repeat("\x1b[A", -n))
	}
	e.row = row
}

// horizontal moves the cursor in its row.
func (e *editor) horizontal(b *strings.Builder, col int) {
	if col == e.col {
		return
	}
	if col == 0 || col+1 < e.col-col || e.col >= e.cols() {
		b.WriteByte('\r')
		e.col = 0
	}
	b.WriteString(strings.Repeat("\x1b[C", max(0, col-e.col)) + strings.Repeat("\b", max(0, e.col-col)))
	e.col = col
}

// leave takes the cursor to the row under the line.
func (e *editor) leave() {
	var b strings.Builder
	bottom := len(e.pic.rows) - 1
	filled := bottom > 0 && e.col == 0 && len(e.pic.line(bottom)) == 0
	if filled {
		bottom--
	}
	e.vertical(&b, bottom)
	last := e.pic.line(bottom)
	n := width(last)
	if filled && n == e.cols() {
		e.horizontal(&b, n-1)
		b.WriteString("\x1b[K")
		e.write(&b, last[len(last)-1:])
	}
	if n > 0 || e.col > 0 {
		b.WriteByte('\n')
	}
	e.put(decodeRaw(b.String()))
}

// say shows a message in place of the prompt, or with none the prompt again.
func (e *editor) say(message string) {
	e.message, e.low = message, -1
	e.refresh()
}

// anew shows the prompt and the line on an empty screen, or under what was printed.
func (e *editor) anew() {
	e.pic, e.row, e.col, e.bottom = picture{}, 0, 0, 0
	e.put(e.above)
	e.refresh()
}

func isControl(c rune) bool { return c < 32 || c == 127 }

// wide are the characters that take two columns.
var wide = [][2]rune{{0x1100, 0x115f}, {0x2e80, 0x303e}, {0x3041, 0x33ff}, {0x3400, 0x4dbf}, {0x4e00, 0x9fff}, {0xa000, 0xa4cf},
	{0xac00, 0xd7a3}, {0xf900, 0xfaff}, {0xfe30, 0xfe6f}, {0xff00, 0xff60}, {0xffe0, 0xffe6}, {0x1f300, 0x1f64f}, {0x1f680, 0x1f6ff},
	{0x1f900, 0x1f9ff}, {0x20000, 0x3fffd}}

func cellWidth(c rune) int {
	if c < 0x300 {
		return 1
	}
	if unicode.In(c, unicode.Mn, unicode.Me) {
		return 0
	}
	for _, w := range wide {
		if c >= w[0] && c <= w[1] {
			return 2
		}
	}
	return 1
}

// textWidth is how many columns text takes.
func textWidth(s string) int {
	n := 0
	for len(s) > 0 {
		c, size := utf8.DecodeRuneInString(s)
		n += cellWidth(c)
		s = s[size:]
	}
	return n
}
