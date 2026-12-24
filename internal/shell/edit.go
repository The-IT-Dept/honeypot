package shell

import (
	"context"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// maxEdit is the longest line that can be typed at a prompt.
const maxEdit = 1 << 20

// editor is the part of readline people use. The line is runes; a byte that is not UTF-8 is a private one (rawBase),
// so that nothing typed is lost.
type editor struct {
	r      *runner
	ctx    context.Context
	prompt string // expanded, with \[ \] taken out
	lead   int    // width of the prompt's last row

	buf  []rune
	pos  int
	kill []rune // for ^Y

	shown   []rune // what the screen has after the prompt
	at      int    // where its cursor is, in shown
	stale   bool
	history []string
	hist    int            // the entry being edited; len(history) is the new line
	edits   map[int]string // changed entries, and the new line while others are looked at
	tabs    int            // Tabs in a row
	woke    time.Time      // when the last key came
	partial []byte         // the first bytes of a character
}

// A line ends in one of these ways.
type ending uint8

const (
	endLine ending = iota
	endEOF
	endInterrupt
	endGone // the client hung up, or the login is over
)

// readCommand shows a prompt and edits a line.
func (r *runner) readCommand(ctx context.Context, prompt string) (string, ending) {
	t := r.sh.tty
	defer t.editing()()
	e := &editor{r: r, ctx: ctx, prompt: prompt, edits: map[int]string{}}
	r.sh.mu.Lock()
	e.history = slices.Clone(r.sh.history)
	r.sh.mu.Unlock()
	e.hist = len(e.history)
	e.lead = promptWidth(prompt)
	e.show("\x1b[?2004h" + prompt)
	end := e.loop()
	switch end {
	case endGone:
	case endEOF:
		e.put("\x1b[?2004l\r\n")
	default:
		e.put("\x1b[?2004l\r")
	}
	return decodeRaw(string(e.buf)), end
}

func (e *editor) put(s string) {
	if s != "" {
		_, _ = e.r.sh.stdout.write(task{ctx: e.ctx}, []byte(s))
	}
}

// show writes a prompt, whose width is lead. If it fills its row the cursor goes to the next.
func (e *editor) show(prompt string) {
	if e.lead > 0 && e.lead%e.cols() == 0 {
		prompt += " \r"
	}
	e.put(prompt)
}

func (e *editor) bell() { e.put("\a") }

// key waits for a byte, bringing the screen up to date first when there is none waiting.
func (e *editor) key() (byte, bool) {
	// Editing a very long line costs time of its own; it counts towards the login's.
	lim := e.r.sh.lim
	if !e.woke.IsZero() {
		lim.work.Add(int64(time.Since(e.woke)))
	}
	if lim.spent() {
		return 0, false
	}
	c, err := e.r.sh.tty.key(e.ctx, e.refresh)
	e.woke = time.Now()
	return c, err == nil
}

func (e *editor) loop() ending {
	for {
		c, ok := e.key()
		if !ok {
			return endGone
		}
		if c != '\t' {
			e.tabs = 0
		}
		switch c {
		case '\r', '\n', 15:
			e.pos = len(e.buf)
			e.refresh()
			e.put("\n")
			return endLine
		case 3:
			e.pos = len(e.buf)
			e.refresh()
			e.put("^C\n")
			e.buf = nil
			return endInterrupt
		case 4:
			if len(e.buf) == 0 {
				return endEOF
			}
			e.erase(e.pos, e.pos+1)
		case 1:
			e.pos = 0
		case 5:
			e.pos = len(e.buf)
		case 2:
			e.move(-1)
		case 6:
			e.move(1)
		case 8, 127:
			e.erase(e.pos-1, e.pos)
		case 11:
			e.cut(e.pos, len(e.buf))
		case 21:
			e.cut(0, e.pos)
		case 23:
			e.cut(e.back(unicode.IsSpace), e.pos)
		case 25:
			e.insert(e.kill)
		case 20: // ^T swaps two characters
			if e.pos > 0 && len(e.buf) > 1 {
				i := min(e.pos, len(e.buf)-1)
				e.buf[i-1], e.buf[i] = e.buf[i], e.buf[i-1]
				e.pos, e.stale = i+1, true
			}
		case 12:
			e.show("\x1b[H\x1b[2J" + e.prompt)
			e.shown, e.at, e.stale = nil, 0, true
		case 16:
			e.recall(e.hist - 1)
		case 14:
			e.recall(e.hist + 1)
		case 18:
			if end, done := e.search(); done {
				return end
			}
		case '\t':
			e.complete()
		case 22: // ^V takes the next byte as it is
			if c, ok = e.key(); !ok {
				return endGone
			}
			e.insert([]rune{rune(c)})
		case 27:
			if !e.escape() {
				return endGone
			}
		case 0, 7, 17, 19, 24, 26, 28, 29, 30, 31:
			if c == 7 {
				e.bell()
			}
		default:
			e.typed(c)
		}
	}
}

// typed takes a byte of ordinary text.
func (e *editor) typed(c byte) {
	e.partial = append(e.partial, c)
	for len(e.partial) > 0 {
		if !utf8.FullRune(e.partial) {
			return
		}
		x, size := utf8.DecodeRune(e.partial)
		if x == utf8.RuneError && size == 1 {
			x = rawBase + rune(e.partial[0])
		}
		e.partial = e.partial[size:]
		e.insert([]rune{x})
	}
	e.partial = nil
}

func (e *editor) insert(p []rune) {
	if len(e.buf)+len(p) > maxEdit {
		e.bell()
		return
	}
	if e.pos == len(e.buf) {
		e.buf = append(e.buf, p...)
	} else {
		e.buf = slices.Insert(e.buf, e.pos, p...)
	}
	e.pos += len(p)
	e.stale = true
}

func (e *editor) erase(from, to int) {
	if from < 0 || to > len(e.buf) {
		e.bell()
		return
	}
	// A combining mark goes with its letter.
	for from > 0 && cellWidth(e.buf[from]) == 0 && to-from == 1 {
		from--
	}
	e.buf = slices.Delete(e.buf, from, to)
	e.pos, e.stale = from, true
}

func (e *editor) cut(from, to int) {
	if from < to {
		e.kill = slices.Clone(e.buf[from:to])
		e.erase(from, to)
	}
}

func (e *editor) move(by int) {
	to := e.pos + by
	for to > 0 && to < len(e.buf) && cellWidth(e.buf[to]) == 0 {
		to += by
	}
	if to < 0 || to > len(e.buf) {
		e.bell()
		return
	}
	e.pos = to
}

func notWord(c rune) bool { return !unicode.IsLetter(c) && !unicode.IsDigit(c) }

// back is where the word before the cursor starts.
func (e *editor) back(gap func(rune) bool) int {
	i := e.pos
	for i > 0 && gap(e.buf[i-1]) {
		i--
	}
	for i > 0 && !gap(e.buf[i-1]) {
		i--
	}
	return i
}

func (e *editor) forward() int {
	i := e.pos
	for i < len(e.buf) && notWord(e.buf[i]) {
		i++
	}
	for i < len(e.buf) && !notWord(e.buf[i]) {
		i++
	}
	return i
}

// escape reads the rest of a function key or an Alt combination.
func (e *editor) escape() bool {
	c, ok := e.key()
	if !ok {
		return false
	}
	seq := ""
	switch c {
	case '[':
		for {
			if c, ok = e.key(); !ok {
				return false
			}
			if seq += string(rune(c)); c >= 0x40 && c <= 0x7e || len(seq) > 32 {
				break
			}
		}
	case 'O':
		if c, ok = e.key(); !ok {
			return false
		}
		seq = string(rune(c))
	default:
		switch c {
		case 'b', 'B':
			e.pos = e.back(notWord)
		case 'f', 'F':
			e.pos = e.forward()
		case 'd', 'D':
			e.cut(e.pos, e.forward())
		case 8, 127:
			e.cut(e.back(notWord), e.pos)
		case '.', '_':
			if n := len(e.history); n > 0 {
				w := strings.Fields(e.history[n-1])
				if len(w) > 0 {
					e.insert([]rune(encodeRaw(w[len(w)-1])))
				}
			}
		case '<':
			e.recall(0)
		case '>':
			e.recall(len(e.history))
		}
		return true
	}
	switch seq {
	case "A":
		e.recall(e.hist - 1)
	case "B":
		e.recall(e.hist + 1)
	case "C":
		e.move(1)
	case "D":
		e.move(-1)
	case "H", "1~", "7~":
		e.pos = 0
	case "F", "4~", "8~":
		e.pos = len(e.buf)
	case "3~":
		if e.pos < len(e.buf) {
			e.erase(e.pos, e.pos+1)
		}
	case "1;5C", "1;3C", "5C":
		e.pos = e.forward()
	case "1;5D", "1;3D", "5D":
		e.pos = e.back(notWord)
	case "200~":
		return e.paste()
	}
	return true
}

// paste takes a bracketed paste as text: a line feed in it does not run anything.
func (e *editor) paste() bool {
	const end = "\x1b[201~"
	var b []byte
	for !strings.HasSuffix(string(b[max(0, len(b)-len(end)):]), end) {
		c, ok := e.key()
		if !ok {
			return false
		}
		if len(b) >= maxEdit {
			b = append(b[:len(b)-len(end)], b[len(b)-len(end)+1:]...) // keep looking for the end
		}
		b = append(b, c)
	}
	s := strings.ReplaceAll(string(b[:len(b)-len(end)]), "\r\n", "\n")
	e.insert([]rune(encodeRaw(strings.ReplaceAll(s, "\r", "\n"))))
	return true
}

// recall shows another line of the history, keeping what was typed.
func (e *editor) recall(i int) {
	if i < 0 || i > len(e.history) {
		e.bell()
		return
	}
	if len(e.edits) < 64 || i == len(e.history) || e.hist == len(e.history) {
		e.edits[e.hist] = string(e.buf)
	}
	s, ok := e.edits[i]
	if !ok && i < len(e.history) {
		s = encodeRaw(e.history[i])
	}
	e.hist = i
	e.buf = []rune(s)
	e.pos, e.stale = len(e.buf), true
}

// search is Ctrl-R. done is set when it also ended the line.
func (e *editor) search() (end ending, done bool) {
	var want []rune
	at, found := len(e.history), true
	prompt, lead, before := e.prompt, e.lead, slices.Clone(e.buf)
	hit := ""
	find := func(from int) {
		if len(want) == 0 {
			return
		}
		for i := min(from, len(e.history)-1); i >= 0; i-- {
			if strings.Contains(e.history[i], decodeRaw(string(want))) {
				at, hit, found = i, e.history[i], true
				return
			}
		}
		found = false
		e.bell()
	}
	leave := func(keep bool) {
		e.wipe()
		e.prompt, e.lead = prompt, lead
		e.show(lastLine(prompt))
		e.buf = before
		if keep && hit != "" {
			e.edits[e.hist] = string(before)
			e.hist, e.buf = at, []rune(encodeRaw(hit))
		}
		e.pos, e.stale = len(e.buf), true
		e.shown, e.at = nil, 0
	}
	for {
		fail := ""
		if !found {
			fail = "failed "
		}
		p := "(" + fail + "reverse-i-search)`" + decodeRaw(string(want)) + "': "
		e.wipe()
		e.lead = promptWidth(p)
		e.show(p)
		e.buf = []rune(encodeRaw(hit))
		e.pos, e.stale, e.shown, e.at = len(e.buf), true, nil, 0
		c, ok := e.key()
		if !ok {
			return endGone, true
		}
		switch {
		case c == 18:
			find(at - 1)
		case c == 8 || c == 127:
			if len(want) > 0 {
				want = want[:len(want)-1]
				find(len(e.history) - 1)
			}
		case c == 7:
			leave(false)
			return 0, false
		case c == 3:
			leave(false)
			e.buf, e.pos = nil, 0
			e.refresh()
			e.put("^C\n")
			return endInterrupt, true
		case c == '\r' || c == '\n':
			leave(true)
			e.refresh()
			e.put("\n")
			return endLine, true
		case c < 32:
			leave(true)
			if c == 27 && !e.escape() {
				return endGone, true
			}
			return 0, false
		default:
			if len(want) < 1024 {
				want = append(want, []rune(encodeRaw(string([]byte{c})))...)
				if s := decodeRaw(string(want)); utf8.ValidString(s) {
					want = []rune(s)
				}
				find(at)
			}
		}
	}
}

// wipe clears the rows of the line and its prompt.
func (e *editor) wipe() {
	row, _ := e.place(e.shown, e.at)
	s := "\r"
	if row > 0 {
		s = "\x1b[" + strconv.Itoa(row) + "A\r"
	}
	e.put(s + "\x1b[J")
	e.shown, e.at = nil, 0
}

func lastLine(s string) string { return s[strings.LastIndexByte(s, '\n')+1:] }

// refresh brings the screen up to date, writing only what changed.
func (e *editor) refresh() {
	if !e.stale && e.at == e.pos {
		return
	}
	var b strings.Builder
	if e.stale {
		k := 0
		for k < len(e.shown) && k < len(e.buf) && e.shown[k] == e.buf[k] {
			k++
		}
		for k > 0 && k < max(len(e.buf), len(e.shown)) && (k < len(e.buf) && cellWidth(e.buf[k]) == 0 || k < len(e.shown) && cellWidth(e.shown[k]) == 0) {
			k--
		}
		if k < len(e.shown) || k < len(e.buf) {
			e.jump(&b, e.shown, e.at, k)
			e.draw(&b, k)
			e.at = len(e.buf)
			e.shown = append(e.shown[:k], e.buf[k:]...)
		}
		e.stale = false
	}
	e.jump(&b, e.shown, e.at, e.pos)
	e.at = e.pos
	e.put(b.String())
}

// draw writes the line from k on, over what the screen had there.
func (e *editor) draw(b *strings.Builder, k int) {
	cols := e.cols()
	oldRow, oldCol := e.place(e.shown, len(e.shown))
	old := len(e.shown) > k
	row, col := e.place(e.buf, k)
	full := false // the last character filled its row, and the terminal has not wrapped yet
	for _, c := range e.buf[k:] {
		w := glyphWidth(c)
		if c == '\n' || col+w > cols && !isControl(c) {
			if full {
				b.WriteString(" \r")
			}
			if old {
				b.WriteString("\x1b[K")
			}
		}
		b.WriteString(glyph(c))
		row, col = advance(row, col, c, cols)
		full = col == 0 && c != '\n'
	}
	if full {
		b.WriteString(" \r") // it wraps only when there is something to put on the next row
	}
	switch {
	case !old:
	case row < oldRow:
		b.WriteString("\x1b[J")
	case row == oldRow && col < oldCol:
		b.WriteString("\x1b[K")
	}
}

func (e *editor) cols() int {
	cols, _ := e.r.sys.Size()
	return max(cols, 4)
}

// jump moves the cursor between two places in text on the screen.
func (e *editor) jump(b *strings.Builder, text []rune, from, to int) {
	if from == to {
		return
	}
	r0, c0 := e.place(text, from)
	r1, c1 := e.place(text, to)
	switch {
	case r1 < r0:
		b.WriteString("\x1b[" + strconv.Itoa(r0-r1) + "A")
	case r1 > r0:
		b.WriteString("\x1b[" + strconv.Itoa(r1-r0) + "B")
	}
	switch {
	case c1 == c0:
	case c1 == 0:
		b.WriteByte('\r')
	case c1 < c0 && c0-c1 <= 4:
		b.WriteString(strings.Repeat("\b", c0-c1))
	case c1 < c0:
		b.WriteString("\x1b[" + strconv.Itoa(c0-c1) + "D")
	default:
		b.WriteString("\x1b[" + strconv.Itoa(c1-c0) + "C")
	}
}

// place is the row and column of text[n], counted from the row the prompt ends on.
func (e *editor) place(text []rune, n int) (row, col int) {
	cols := e.cols()
	row, col = e.lead/cols, e.lead%cols
	for _, c := range text[:n] {
		row, col = advance(row, col, c, cols)
	}
	return row, col
}

// advance is where the cursor goes after c.
func advance(row, col int, c rune, cols int) (int, int) {
	if c == '\n' {
		return row + 1, 0
	}
	w, n := glyphWidth(c), 1
	if isControl(c) {
		w, n = 1, 2 // ^X is two characters, and can be split between rows
	}
	for range n {
		if col+w > cols {
			row, col = row+1, 0
		}
		if col += w; col >= cols {
			row, col = row+1, 0
		}
	}
	return row, col
}

// glyph is how a character of the line is shown.
func glyph(c rune) string {
	switch {
	case c == '\n':
		return "\n"
	case c < 32:
		return "^" + string(c+64)
	case c == 127:
		return "^?"
	case isRaw(c):
		return "?"
	case c == '\t', unicode.Is(unicode.Cf, c), unicode.Is(unicode.Cc, c):
		return " "
	}
	return string(c)
}

func isControl(c rune) bool { return c < 32 || c == 127 }

func glyphWidth(c rune) int {
	switch {
	case isControl(c):
		return 2
	case isRaw(c), unicode.Is(unicode.Cf, c), unicode.Is(unicode.Cc, c):
		return 1
	}
	return cellWidth(c)
}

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

// promptWidth is the width of a prompt's last row, without its escape sequences.
func promptWidth(s string) int {
	n := 0
	for i := 0; i < len(s); {
		switch {
		case strings.HasPrefix(s[i:], "\x1b]"):
			j := strings.IndexByte(s[i:], '\a')
			if j < 0 {
				return n
			}
			i += j + 1
			continue
		case strings.HasPrefix(s[i:], "\x1b["):
			i += 2
			for i < len(s) && (s[i] < 0x40 || s[i] > 0x7e) {
				i++
			}
			i++
			continue
		case s[i] == '\n' || s[i] == '\r':
			n = 0
			i++
			continue
		case s[i] < 32:
			i++
			continue
		}
		c, size := utf8.DecodeRuneInString(s[i:])
		n += cellWidth(c)
		i += size
	}
	return n
}
