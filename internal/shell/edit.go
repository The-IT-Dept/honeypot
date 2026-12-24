package shell

import (
	"context"
	"math"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	maxEdit = 1 << 20 // the longest line that can be typed at a prompt
	maxUndo = 1000    // changes that can be taken back
)

// editor is the part of readline people use. The line is runes; a byte that is not UTF-8 is a private one (rawBase),
// so that nothing typed is lost.
type editor struct {
	r       *runner
	ctx     context.Context
	above   string // the rows of the prompt before its last
	prompt  string // its last row, with hidden parts between \x01 and \x02
	message string // shown in its place

	buf  []rune
	pos  int
	mark int
	lit  [2]int // highlighted: a match, or what was pasted

	pic      picture // what the screen shows
	row, col int     // where its cursor is
	bottom   int     // its last row
	low      int     // the first change since
	wasLit   bool
	plainly  bool // draw it all

	undo    []change
	kill    []rune // for ^Y
	killed  bool   // the last command was a kill, which the next adds to
	keep    bool   // so was this one
	history []string
	hist    int            // the entry being edited; len(history) is the new line
	edits   map[int]string // changed entries, and the new line while others are looked at
	last    string         // the function of the key before
	sought  int            // the entry whose last word was inserted, and how long that was
	word    int
	arg     int  // Esc and a number before a command
	counted bool // there was one
	listing bool
	woke    time.Time // when the last key came
	partial []byte    // the first bytes of a character
}

// change is an edit that can be taken back: at a place, what was there and how much there is now.
type change struct {
	at, now int
	was     []rune
	typed   bool // more typing joins it
}

// A line ends in one of these ways.
type ending uint8

const (
	endNot ending = iota
	endLine
	endEOF
	endInterrupt
	endGone // the client hung up, or the login is over
)

func newEditor(ctx context.Context, r *runner, prompt string, history []string) *editor {
	e := &editor{r: r, ctx: ctx, prompt: prompt, edits: map[int]string{}, history: history, hist: len(history), low: math.MaxInt, arg: 1}
	if i := strings.LastIndexByte(prompt, '\n'); i >= 0 {
		e.above, e.prompt = strings.NewReplacer("\x01", "", "\x02", "").Replace(prompt[:i+1]), prompt[i+1:]
	}
	return e
}

// readCommand shows a prompt and edits a line.
func (r *runner) readCommand(ctx context.Context, prompt string) (string, ending) {
	defer r.sh.tty.editing()()
	r.sh.mu.Lock()
	h := slices.Clone(r.sh.history)
	r.sh.mu.Unlock()
	e := newEditor(ctx, r, prompt, h)
	e.put("\x1b[?2004h")
	e.anew()
	end := e.loop()
	switch end {
	case endGone:
	case endEOF:
		e.put("\x1b[?2004l\r\n")
	case endInterrupt:
		e.interrupted()
	default:
		e.put("\x1b[?2004l\r")
	}
	return decodeRaw(string(e.buf)), end
}

// interrupted is what a real one prints as the signal passes through readline's handler and then the shell's.
func (e *editor) interrupted() {
	var b strings.Builder
	b.WriteString("^C")
	e.vertical(&b, e.bottom)
	e.put(b.String() + "\x1b[?2004l\r\x1b[?2004h\x1b[?2004l\r")
}

func (e *editor) put(s string) {
	if s != "" {
		_, _ = e.r.sh.stdout.write(task{ctx: e.ctx}, []byte(s))
	}
}

func (e *editor) bell() { e.put("\a") }

// key waits for a byte.
func (e *editor) key() (byte, bool) {
	// Editing a very long line costs time of its own; it counts towards the login's.
	lim := e.r.sh.lim
	if !e.woke.IsZero() {
		lim.work.Add(int64(time.Since(e.woke)))
	}
	if lim.spent() {
		return 0, false
	}
	c, err := e.r.sh.tty.key(e.ctx)
	e.woke = time.Now()
	return c, err == nil
}

// keyAction is what a key does.
type keyAction func(e *editor) ending

// bindings are bash's own, with those Ubuntu adds in /etc/inputrc. \M- is Esc.
const bindings = `abort \C-g \C-x\C-g \M-\C-g
accept-line \C-j \C-m
backward-char \C-b \M-OD \M-[D
backward-delete-char \C-h \C-?
backward-kill-line \C-x\C-?
backward-kill-word \M-\C-h \M-\C-?
backward-word \M-\M-[D \M-[1;3D \M-[1;5D \M-[5D \M-b
beginning-of-history \M-<
beginning-of-line \C-a \M-OH \M-[1~ \M-[H
bracketed-paste-begin \M-[200~
capitalize-word \M-c
character-search \C-]
character-search-backward \M-\C-]
clear-display \M-\C-l
clear-screen \C-l
complete \C-i
complete-filename \M-/
delete-char \C-d \M-[3~
delete-horizontal-space \M-\
display-shell-version \C-x\C-v
downcase-word \M-l
end-of-history \M->
end-of-line \C-e \M-OF \M-[4~ \M-[F
exchange-point-and-mark \C-x\C-x
forward-char \C-f \M-OC \M-[C
forward-search-history \C-s
forward-word \M-\M-[C \M-[1;3C \M-[1;5C \M-[5C \M-f
history-search-backward \M-[5~
history-search-forward \M-[6~
insert-comment \M-#
insert-completions \M-*
kill-line \C-k
kill-word \M-[3;5~ \M-d
next-history \C-n \M-OB \M-[B
operate-and-get-next \C-o
possible-completions \M-= \M-?
previous-history \C-p \M-OA \M-[A
quoted-insert \C-q \C-v \M-[2~
reverse-search-history \C-r
revert-line \M-r \M-\C-r
set-mark \C-@ \M- 
transpose-chars \C-t
transpose-words \M-t
undo \C-x\C-u \C-_
unix-line-discard \C-u
unix-word-rubout \C-w
upcase-word \M-u
yank \C-y
yank-last-arg \M-. \M-_`

// keymap is bindings by what is typed, with every beginning of a longer one.
var keymap = sync.OnceValue(func() map[string]string {
	m := map[string]string{}
	for l := range strings.SplitSeq(bindings, "\n") {
		f := strings.Split(l, " ")
		for i, k := range f[1:] {
			if k == "" {
				continue // from the blank of \M-<space>
			}
			if k == `\M-` && i+2 == len(f)-1 {
				k += " "
			}
			seq := unkey(k)
			for n := range len(seq) - 1 {
				if m[seq[:n+1]] == "" {
					m[seq[:n+1]] = "prefix"
				}
			}
			m[seq] = f[0]
		}
	}
	for c := byte('0'); c <= '9'; c++ {
		m["\x1b"+string(rune(c))] = "digit-argument"
	}
	m["\x1b-"] = "digit-argument"
	return m
})

// unkey is the bytes of a key as bind writes it.
func unkey(k string) string {
	var b strings.Builder
	for k != "" {
		switch {
		case strings.HasPrefix(k, `\M-`):
			b.WriteByte(27)
			k = k[3:]
		case strings.HasPrefix(k, `\C-?`):
			b.WriteByte(127)
			k = k[4:]
		case strings.HasPrefix(k, `\C-`):
			b.WriteByte(k[3] & 31)
			k = k[4:]
		default:
			b.WriteByte(k[0])
			k = k[1:]
		}
	}
	return b.String()
}

var editing map[string]keyAction

func init() {
	nothing := func(f func(*editor)) keyAction { return func(e *editor) ending { f(e); return endNot } }
	editing = map[string]keyAction{
		"accept-line":               (*editor).accept,
		"operate-and-get-next":      (*editor).accept,
		"insert-comment":            func(e *editor) ending { e.splice(0, 0, []rune{'#'}); e.refresh(); return e.accept() },
		"delete-char":               (*editor).deleteChar,
		"reverse-search-history":    func(e *editor) ending { return e.search(-1) },
		"forward-search-history":    func(e *editor) ending { return e.search(1) },
		"quoted-insert":             (*editor).quoted,
		"bracketed-paste-begin":     (*editor).paste,
		"digit-argument":            nil, // see dispatch
		"character-search":          func(e *editor) ending { return e.find(1) },
		"character-search-backward": func(e *editor) ending { return e.find(-1) },
		"possible-completions":      func(e *editor) ending { return e.complete('?') },
		"insert-completions":        func(e *editor) ending { return e.complete('*') },
		"complete-filename":         func(e *editor) ending { return e.complete('/') },
		"complete": func(e *editor) ending {
			if e.listing && e.last == "complete" && e.pos > 0 {
				return e.complete('?')
			}
			return e.complete('\t')
		},
		"abort":                   nothing((*editor).bell),
		"backward-char":           nothing(func(e *editor) { e.move(-e.arg) }),
		"forward-char":            nothing(func(e *editor) { e.move(e.arg) }),
		"backward-word":           nothing(func(e *editor) { e.pos = e.back(notWord) }),
		"forward-word":            nothing(func(e *editor) { e.pos = e.forward(notWord) }),
		"beginning-of-line":       nothing(func(e *editor) { e.pos = 0 }),
		"end-of-line":             nothing(func(e *editor) { e.pos = len(e.buf) }),
		"beginning-of-history":    nothing(func(e *editor) { e.recall(0) }),
		"end-of-history":          nothing(func(e *editor) { e.recall(len(e.history)) }),
		"previous-history":        nothing(func(e *editor) { e.recall(e.hist - e.arg) }),
		"next-history":            nothing(func(e *editor) { e.recall(e.hist + e.arg) }),
		"history-search-backward": nothing(func(e *editor) { e.like(-1) }),
		"history-search-forward":  nothing(func(e *editor) { e.like(1) }),
		"backward-delete-char":    nothing((*editor).rubout),
		"kill-line":               nothing(func(e *editor) { e.cut(e.pos, len(e.buf), true) }),
		"unix-line-discard":       nothing(func(e *editor) { e.cutBack(0) }),
		"backward-kill-line":      nothing(func(e *editor) { e.cutBack(0) }),
		"unix-word-rubout":        nothing(func(e *editor) { e.cutBack(e.back(unicode.IsSpace)) }),
		"kill-word":               nothing(func(e *editor) { e.cut(e.pos, e.forward(notWord), true) }),
		"backward-kill-word":      nothing(func(e *editor) { e.cutBack(e.back(notWord)) }),
		"delete-horizontal-space": nothing((*editor).squeeze),
		"yank":                    nothing(func(e *editor) { e.mark = e.pos; e.insert(e.kill) }),
		"yank-last-arg":           nothing((*editor).lastWord),
		"transpose-chars":         nothing((*editor).swap),
		"transpose-words":         nothing((*editor).swapWords),
		"upcase-word":             nothing(func(e *editor) { e.recase(unicode.ToUpper, unicode.ToUpper) }),
		"downcase-word":           nothing(func(e *editor) { e.recase(unicode.ToLower, unicode.ToLower) }),
		"capitalize-word":         nothing(func(e *editor) { e.recase(unicode.ToUpper, unicode.ToLower) }),
		"undo":                    nothing((*editor).takeBack),
		"revert-line": nothing(func(e *editor) {
			for len(e.undo) > 0 {
				e.takeBack()
			}
		}),
		"set-mark":                nothing(func(e *editor) { e.mark = e.pos }),
		"exchange-point-and-mark": nothing(func(e *editor) { e.mark, e.pos = e.pos, min(e.mark, len(e.buf)) }),
		"clear-screen":            nothing(func(e *editor) { e.put("\x1b[H\x1b[2J"); e.anew() }),
		"clear-display":           nothing(func(e *editor) { e.put("\x1b[H\x1b[2J\x1b[3J"); e.anew() }),
		"display-shell-version": nothing(func(e *editor) {
			e.leave()
			e.put("GNU bash, version " + bashVersion + " (x86_64-pc-linux-gnu)" + "\n")
			e.anew()
		}),
	}
}

func (e *editor) loop() ending {
	for {
		c, ok := e.key()
		if !ok {
			return endGone
		}
		if end := e.dispatch(c); end != endNot {
			return end
		}
	}
}

// dispatch does what the key that starts with c does.
func (e *editor) dispatch(c byte) ending {
	if e.arg, e.counted = 1, false; c >= ' ' && c != 127 {
		return e.typed(c)
	}
	return e.press(c)
}

// press does what a control character or the sequence it starts does.
func (e *editor) press(c byte) ending {
	if c == 3 {
		return endInterrupt
	}
	seq := string([]byte{c})
	name := keymap()[seq]
	for name == "prefix" {
		var ok bool
		if c, ok = e.key(); !ok {
			return endGone
		}
		if c == 3 {
			return endInterrupt
		}
		if seq == "\x1b" && c >= 'A' && c <= 'Z' && keymap()[seq+string(rune(c))] == "" {
			c += 'a' - 'A'
		}
		seq += string([]byte{c})
		name = keymap()[seq]
	}
	if name == "digit-argument" {
		return e.number(c)
	}
	return e.do(name)
}

// do runs a function by its name. An unknown one is a key that does nothing, but for the bell.
func (e *editor) do(name string) ending {
	f := editing[name]
	e.lit, e.keep = [2]int{}, false
	end := endNot
	if f == nil {
		e.bell()
	} else {
		end = f(e)
	}
	e.last, e.killed = name, e.keep
	if end == endNot {
		e.refresh()
	}
	return end
}

// number reads the rest of Esc and a number, and does the command after it that many times. Another Esc and a number
// goes on with the same one.
func (e *editor) number(c byte) ending {
	say := func(n int) { e.say("(arg: " + itoa(n) + ") ") }
	n, sign := e.arg, 1
	for say(n); ; {
		if c == '-' {
			sign = -1
			say(-1)
		} else {
			if !e.counted {
				n = 0
			}
			n, e.counted = min(n*10+int(c-'0'), maxEdit), true
			say(sign * n)
		}
		var ok bool
		if c, ok = e.key(); !ok {
			return endGone
		}
		if !isDigit(c) {
			break
		}
	}
	e.arg = n
	e.say("")
	if c < ' ' || c >= 127 {
		return e.press(c)
	}
	e.insert([]rune(strings.Repeat(string(rune(c)), min(n, 4096))))
	e.refresh()
	return endNot
}

// typed takes a byte of ordinary text, and what more of it is waiting: that is drawn in one go.
func (e *editor) typed(c byte) ending {
	e.lit = [2]int{}
	for {
		e.take(c)
		next, ok := e.r.sh.tty.peek()
		if !ok {
			e.killed = false
			break
		}
		if next < ' ' || next == 127 {
			break
		}
		if c, ok = e.key(); !ok {
			return endGone
		}
	}
	e.last = "self-insert"
	e.refresh()
	return endNot
}

func (e *editor) take(c byte) {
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

// splice replaces part of the line, and puts the cursor after what is new.
func (e *editor) splice(from, to int, p []rune) {
	if len(e.buf)-(to-from)+len(p) > maxEdit {
		e.bell()
		return
	}
	// Typing is taken back about twenty characters at a time.
	typed := from == to && len(p) == 1
	if n := len(e.undo); typed && n > 0 && e.undo[n-1].typed && e.undo[n-1].at+e.undo[n-1].now == from && e.undo[n-1].now < 20 {
		e.undo[n-1].now++
	} else {
		if n == maxUndo {
			e.undo = slices.Delete(e.undo, 0, n/2)
		}
		e.undo = append(e.undo, change{at: from, now: len(p), was: slices.Clone(e.buf[from:to]), typed: typed})
	}
	e.replace(from, to, p)
}

func (e *editor) replace(from, to int, p []rune) {
	if from == len(e.buf) {
		e.buf = append(e.buf, p...)
	} else {
		e.buf = slices.Replace(e.buf, from, to, p...)
	}
	e.pos, e.low = from+len(p), min(e.low, from)
}

func (e *editor) insert(p []rune) { e.splice(e.pos, e.pos, p) }

// takeBack undoes the last change.
func (e *editor) takeBack() {
	n := len(e.undo) - 1
	if n < 0 {
		e.bell()
		return
	}
	c := e.undo[n]
	e.undo = e.undo[:n]
	e.replace(c.at, c.at+c.now, c.was)
}

func (e *editor) accept() ending {
	if e.wasLit {
		e.refresh()
	}
	e.leave()
	return endLine
}

func (e *editor) deleteChar() ending {
	switch {
	case len(e.buf) == 0 && e.last != "delete-char":
		return endEOF
	case e.pos == len(e.buf):
		e.bell()
	default:
		e.splice(e.pos, e.step(e.pos, min(e.arg, len(e.buf)-e.pos)), nil)
	}
	return endNot
}

func (e *editor) rubout() {
	switch from := e.step(e.pos, -min(e.arg, e.pos)); {
	case e.pos == 0:
		e.bell()
	case e.arg > 1:
		e.cutBack(from)
	default:
		e.splice(from, e.pos, nil)
	}
}

// step is the place n characters from i, with the marks that belong to them.
func (e *editor) step(i, n int) int {
	d := 1
	if n < 0 {
		d, n = -1, -n
	}
	for ; n > 0 && i+d >= 0 && i+d <= len(e.buf); n-- {
		for i += d; i > 0 && i < len(e.buf) && cellWidth(e.buf[i]) == 0; {
			i += d
		}
	}
	return i
}

func (e *editor) move(by int) {
	to := e.step(e.pos, by)
	if by > 0 && by > len(e.buf)-e.pos || by < 0 && -by > e.pos {
		e.bell()
	}
	e.pos = to
}

// cut kills part of the line. Kills in a row are yanked as one.
func (e *editor) cut(from, to int, after bool) {
	if e.keep = true; from >= to {
		return
	}
	p := slices.Clone(e.buf[from:to])
	switch {
	case !e.killed:
	case len(p)+len(e.kill) > maxEdit:
	case after:
		p = append(slices.Clone(e.kill), p...)
	default:
		p = append(p, e.kill...)
	}
	e.kill = p
	e.splice(from, to, nil)
}

func (e *editor) cutBack(from int) {
	if e.pos == 0 {
		e.bell()
	}
	e.cut(from, e.pos, false)
}

func (e *editor) squeeze() {
	from, to := e.pos, e.pos
	for from > 0 && unicode.IsSpace(e.buf[from-1]) {
		from--
	}
	for to < len(e.buf) && unicode.IsSpace(e.buf[to]) {
		to++
	}
	e.splice(from, to, nil)
}

func notWord(c rune) bool { return !unicode.IsLetter(c) && !unicode.IsDigit(c) }

// back is where the word before the cursor starts.
func (e *editor) back(gap func(rune) bool) int {
	i := e.pos
	for range e.arg {
		for i > 0 && gap(e.buf[i-1]) {
			i--
		}
		for i > 0 && !gap(e.buf[i-1]) {
			i--
		}
	}
	return i
}

func (e *editor) forward(gap func(rune) bool) int {
	i := e.pos
	for range e.arg {
		for i < len(e.buf) && gap(e.buf[i]) {
			i++
		}
		for i < len(e.buf) && !gap(e.buf[i]) {
			i++
		}
	}
	return i
}

// swap is ^T.
func (e *editor) swap() {
	if e.pos == 0 || len(e.buf) < 2 {
		e.bell()
		return
	}
	i := min(e.pos, len(e.buf)-1)
	e.splice(i-1, i+1, []rune{e.buf[i], e.buf[i-1]})
}

// swapWords exchanges the word before the cursor with the one after it, or the last two.
func (e *editor) swapWords() {
	at := e.pos
	e.pos = e.forward(notWord)
	end2 := e.pos
	e.pos = e.back(notWord)
	start2 := e.pos
	start1 := e.back(notWord)
	e.pos = start1
	end1 := e.forward(notWord)
	if e.pos = at; start1 == start2 || end1 > start2 {
		e.bell()
		return
	}
	e.splice(start1, end2, slices.Concat(e.buf[start2:end2], e.buf[end1:start2], e.buf[start1:end1]))
}

func (e *editor) recase(first, rest func(rune) rune) {
	from, to := e.pos, e.forward(notWord)
	p := slices.Clone(e.buf[from:to])
	f := first
	for i, c := range p {
		if notWord(c) {
			f = first
			continue
		}
		p[i], f = f(c), rest
	}
	e.splice(from, to, p)
}

// find goes to the next place of a character, or the one before.
func (e *editor) find(d int) ending {
	c, ok := e.key()
	if !ok {
		return endGone
	}
	for i := e.pos + d; i >= 0 && i < len(e.buf); i += d {
		if e.buf[i] == rune(c) {
			e.pos = i
			return endNot
		}
	}
	e.bell()
	return endNot
}

// quoted takes the next byte as it is.
func (e *editor) quoted() ending {
	c, ok := e.key()
	if !ok {
		return endGone
	}
	if c >= 128 {
		e.take(c)
	} else {
		e.insert([]rune{rune(c)})
	}
	return endNot
}

// paste takes a bracketed paste as text: a line feed in it does not run anything. It is highlighted until the next key.
func (e *editor) paste() ending {
	const end = "\x1b[201~"
	var b []byte
	for !strings.HasSuffix(string(b[max(0, len(b)-len(end)):]), end) {
		c, ok := e.key()
		if !ok {
			return endGone
		}
		if c == 3 {
			return endInterrupt
		}
		if len(b) >= maxEdit {
			b = append(b[:len(b)-len(end)], b[len(b)-len(end)+1:]...) // keep looking for the end
		}
		b = append(b, c)
	}
	s := strings.ReplaceAll(string(b[:len(b)-len(end)]), "\r", "\n")
	from := e.pos
	e.insert([]rune(encodeRaw(s)))
	e.mark, e.lit = from, [2]int{from, e.pos}
	return endNot
}

// lastWord inserts the last word of the command before, and of older ones when it is pressed again.
func (e *editor) lastWord() {
	if e.last != "yank-last-arg" {
		e.sought, e.word = len(e.history), 0
	}
	from := e.pos - min(e.word, e.pos)
	e.sought, e.word = e.sought-1, 0
	if e.sought < 0 {
		e.sought = 0
		e.bell()
		e.splice(from, e.pos, nil)
		return
	}
	p := []rune(encodeRaw(lastWordOf(e.history[e.sought])))
	e.word = len(p)
	e.splice(from, e.pos, p)
}

// lastWordOf is the last word of a line, with its quotes.
func lastWordOf(line string) string {
	w := historyWords(line)
	if len(w) == 0 {
		return ""
	}
	return w[len(w)-1]
}

// recall shows another line of the history, keeping what was typed.
func (e *editor) recall(i int) {
	if i == e.hist {
		return
	}
	if i = max(0, min(i, len(e.history))); i == e.hist {
		e.bell()
		return
	}
	e.stash()
	s, ok := e.edits[i]
	if !ok && i < len(e.history) {
		s = encodeRaw(e.history[i])
	}
	e.hist = i
	e.set([]rune(s))
}

func (e *editor) stash() {
	if len(e.edits) < 64 || e.hist == len(e.history) {
		e.edits[e.hist] = string(e.buf)
	}
}

func (e *editor) set(line []rune) {
	e.buf, e.pos, e.low, e.undo = line, len(line), 0, nil
}

// like recalls the next entry in a direction that starts with what is before the cursor.
func (e *editor) like(d int) {
	at, want := e.pos, decodeRaw(string(e.buf[:e.pos]))
	if at == len(e.buf) && (e.last == "history-search-backward" || e.last == "history-search-forward") {
		at = min(e.sought, at)
		want = decodeRaw(string(e.buf[:at]))
	}
	now := decodeRaw(string(e.buf))
	for i := e.hist + d; i >= 0 && i < len(e.history); i += d {
		if strings.HasPrefix(e.history[i], want) && e.history[i] != now {
			e.recall(i)
			if e.sought = at; at > 0 {
				e.pos = at
			}
			return
		}
	}
	if d > 0 && e.hist < len(e.history) {
		e.recall(len(e.history))
		return
	}
	e.bell()
}

// search is ^R. The line shows the entry that has what was typed, with that highlighted, until another key than those
// of the search itself is pressed; it then does what it always does.
func (e *editor) search(d int) ending {
	home, before, pos := e.hist, slices.Clone(e.buf), e.pos
	lines := append(slices.Clone(e.history), "")
	lines[home] = decodeRaw(string(e.buf))
	// Where it looks: the place in a line, and which of them that is. After a failure that is past the end of one.
	line, off, at := lines[home], len(decodeRaw(string(e.buf[:e.pos]))), home
	want, shown, any, failed := "", home, false, false
	look := func() {
		for start := time.Now(); ; {
			for ; off >= 0 && off <= len(line)-len(want); off += d {
				if d < 0 {
					off = strings.LastIndex(line[:off+len(want)], want)
				} else if i := strings.Index(line[off:], want); i >= 0 {
					off += i
				} else {
					off = -1
				}
				if off >= 0 {
					shown, any, failed = at, true, false
					e.buf, e.pos = []rune(encodeRaw(line)), utf8.RuneCountInString(encodeRaw(line[:off]))
					e.lit = [2]int{e.pos, e.pos + utf8.RuneCountInString(encodeRaw(want))}
					return
				}
				break
			}
			at += d
			for at >= 0 && at < len(lines) && (len(lines[at]) < len(want) || any && lines[at] == lines[shown]) {
				at += d
			}
			if at < 0 || at >= len(lines) || time.Since(start) > time.Second {
				break
			}
			if line, off = lines[at], 0; d < 0 {
				off = len(line) - len(want)
			}
		}
		at, off, failed, e.lit = shown, -1, true, [2]int{}
		if d > 0 {
			off = len(line)
		}
		e.bell()
	}
	draw := func() {
		e.plainly = want == "" // it does not look for what could stay
		e.say("(" + map[bool]string{true: "failed "}[failed] + map[bool]string{true: "reverse-"}[d < 0] + "i-search)`" + want + "': ")
		e.plainly = false
	}
	draw()
	for {
		c, ok := e.key()
		if !ok {
			return endGone
		}
		again := map[byte]int{18: -1, 19: 1}[c]
		switch {
		case c >= ' ' && c != 127:
			if len(want) > 1024 {
				break
			}
			want += string([]byte{c})
			for !utf8.FullRuneInString(want[runeStart(want):]) {
				if c, ok = e.key(); !ok {
					return endGone
				}
				want += string([]byte{c})
			}
			off = min(off, len(line)-len(want))
			look()
		case again != 0 && want == "":
			if d, want = again, e.r.sh.sought; want == "" {
				e.bell()
				break
			}
			draw()
			off = min(off, len(line)-len(want))
			look()
		case again != 0:
			if again == d {
				off += d
			}
			d = again
			look()
		case c == 8 || c == 127:
			if want == "" {
				e.bell()
			} else {
				_, n := utf8.DecodeLastRuneInString(want)
				want = want[:len(want)-n]
			}
			if want == "" {
				failed, e.lit = true, [2]int{}
				e.bell()
				e.bell()
				break
			}
			look()
		default:
			e.message, e.lit, e.low = "", [2]int{}, -1
			if c == 3 {
				return endInterrupt
			}
			if c == 7 {
				e.buf, e.pos = before, pos
				return endNot
			}
			e.r.sh.sought = or(want, e.r.sh.sought)
			if shown != home {
				line, at := e.buf, e.pos
				e.buf = before
				e.stash()
				e.hist = shown
				e.set(line)
				if e.pos = at; failed {
					e.pos = 0
				}
				e.low = -1
			}
			e.refresh()
			if c == 27 {
				if _, more := e.r.sh.tty.peek(); !more {
					return endNot
				}
			}
			return e.press(c)
		}
		draw()
	}
}

// runeStart is where the last character of s begins.
func runeStart(s string) int {
	i := len(s) - 1
	for i > 0 && len(s)-i < utf8.UTFMax && !utf8.RuneStart(s[i]) {
		i--
	}
	return i
}
