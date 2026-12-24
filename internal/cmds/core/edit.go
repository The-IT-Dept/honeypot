package core

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/the-it-dept/honeypot/internal/cmds/core/rx"
	"github.com/the-it-dept/honeypot/internal/shell"
)

func init() {
	bin(vim, "vim", "vi", "view", "vimdiff", "ex")
	bin(nano, "nano", "pico", "rnano", "editor")
}

const maxEdit = 4 << 20 // the largest file an editor opens

// buffer is a file being edited.
type buffer struct {
	p       *shell.Proc
	name    string
	lines   []string
	size    int
	x, y    int // the cursor: a byte in a line, and the line
	top     int
	left    int
	dirty   bool
	fresh   bool // not on disk yet
	partial bool // the last line has no newline
	reading bool // read-only
}

func (b *buffer) load(ctx context.Context, name string) error {
	b.name, b.lines, b.x, b.y, b.top, b.dirty, b.fresh = name, []string{""}, 0, 0, 0, false, false
	if name == "" {
		return nil
	}
	data, err := slurpFile(ctx, b.p, name)
	if isNotExist(err) {
		b.fresh = true
		return nil
	}
	if err != nil {
		return err
	}
	if len(data) > maxEdit {
		return errTooMuch
	}
	b.size = len(data)
	b.partial = len(data) > 0 && !bytes.HasSuffix(data, []byte("\n"))
	if s := strings.TrimSuffix(string(data), "\n"); s != "" || len(data) > 0 {
		b.lines = strings.Split(s, "\n")
	}
	return nil
}

func (b *buffer) bytes() []byte {
	if len(b.lines) == 1 && b.lines[0] == "" && b.size == 0 {
		return nil
	}
	s := strings.Join(b.lines, "\n")
	if !b.partial {
		s += "\n"
	}
	return []byte(s)
}

func (b *buffer) save(name string) (int, error) {
	data := b.bytes()
	if err := save(b.p, name, data, umasked, false); err != nil {
		return 0, err
	}
	b.dirty, b.size, b.fresh = false, len(data), false
	return len(data), nil
}

func (b *buffer) line() string { return b.lines[b.y] }

func (b *buffer) set(s string) { b.lines[b.y], b.dirty = s, true }

func (b *buffer) insert(s string) {
	if b.size += len(s); b.size > 2*maxEdit || len(b.line()) > 64<<10 {
		return
	}
	l := b.line()
	b.x = min(b.x, len(l))
	b.set(l[:b.x] + s + l[b.x:])
	b.x += len(s)
}

func (b *buffer) split() {
	if b.size++; b.size > 2*maxEdit {
		return
	}
	l := b.line()
	b.x = min(b.x, len(l))
	b.set(l[:b.x])
	b.open(b.y+1, l[b.x:])
	b.x = 0
}

// open puts a new line at y and moves there.
func (b *buffer) open(y int, s string) {
	b.lines = append(b.lines, "")
	copy(b.lines[y+1:], b.lines[y:])
	b.lines[y], b.y, b.dirty = s, y, true
}

func (b *buffer) back() {
	l := b.line()
	switch b.x = min(b.x, len(l)); {
	case b.x > 0:
		_, n := utf8.DecodeLastRuneInString(l[:b.x])
		b.set(l[:b.x-n] + l[b.x:])
		b.x -= n
	case b.y > 0:
		b.y--
		b.x = len(b.line())
		b.set(b.line() + l)
		b.lines = append(b.lines[:b.y+1], b.lines[b.y+2:]...)
	}
}

func (b *buffer) del() {
	l := b.line()
	if b.x < len(l) {
		_, n := utf8.DecodeRuneInString(l[b.x:])
		b.set(l[:b.x] + l[b.x+n:])
	} else if b.y+1 < len(b.lines) {
		b.set(l + b.lines[b.y+1])
		b.lines = append(b.lines[:b.y+1], b.lines[b.y+2:]...)
	}
}

// cut removes n lines from the cursor on and returns them.
func (b *buffer) cut(n int) []string {
	n = max(1, min(n, len(b.lines)-b.y))
	gone := append([]string(nil), b.lines[b.y:b.y+n]...)
	b.lines = append(b.lines[:b.y], b.lines[b.y+n:]...)
	if len(b.lines) == 0 {
		b.lines = []string{""}
	}
	b.y, b.x, b.dirty = min(b.y, len(b.lines)-1), 0, true
	return gone
}

func (b *buffer) move(k rune, page int) bool {
	l := b.line()
	switch k {
	case keyLeft:
		_, n := utf8.DecodeLastRuneInString(l[:min(b.x, len(l))])
		b.x = max(0, min(b.x, len(l))-n)
	case keyRight:
		if b.x < len(l) {
			_, n := utf8.DecodeRuneInString(l[b.x:])
			b.x += n
		}
	case keyUp:
		b.y--
	case keyDown:
		b.y++
	case keyHome:
		b.x = 0
	case keyEnd:
		b.x = len(l)
	case keyPgUp:
		b.y -= page
	case keyPgDn:
		b.y += page
	default:
		return false
	}
	b.settle()
	return true
}

// settle keeps the cursor on the text and at the start of a character.
func (b *buffer) settle() {
	b.y = max(0, min(b.y, len(b.lines)-1))
	b.x = max(0, min(b.x, len(b.line())))
	for b.x > 0 && b.x < len(b.line()) && !utf8.RuneStart(b.line()[b.x]) {
		b.x--
	}
}

// view draws rows of the text, scrolled so that the cursor shows, and says where that is.
func (b *buffer) view(cols, rows int, past string) (lines []string, x, y int) {
	if b.y < b.top || b.y >= b.top+rows {
		b.top = max(0, b.y-rows/2)
		if b.y < rows {
			b.top = 0
		}
	}
	_, col := cells(b.line(), b.x, 0, 0)
	if col < b.left || col >= b.left+cols {
		b.left = max(0, col-cols/2)
		if col < cols {
			b.left = 0
		}
	}
	for i := b.top; i < b.top+rows; i++ {
		s := past
		if i < len(b.lines) {
			left := 0
			if i == b.y {
				left = b.left
			}
			s, _ = cells(b.lines[i], 0, left, cols)
		}
		lines = append(lines, s)
	}
	return lines, col - b.left, b.y - b.top
}

type vi struct {
	buffer
	s       *screen
	mode    byte // 'n'ormal, 'i'nsert, 'r'eplace, ':', '/' or '?'
	typed   string
	msg     string
	find    string
	yank    []string
	undo    []string // the text before the last change
	undoX   [2]int
	files   []string
	quit    bool
	status  int
	pending string // a command that wants another key: d, y, g…
	count   int
	esc     byte // the mode Escape left, in case it began a cursor key
	escX    int  // and where the cursor was
}

func vim(ctx context.Context, p *shell.Proc) int {
	v := &vi{buffer: buffer{p: p}, mode: 'n'}
	var cmds []string
	quiet := base(p) == "ex"
	v.reading = base(p) == "view"
	for i := 0; i < len(p.Args); i++ {
		switch a := p.Args[i]; {
		case a == "--version":
			_, _ = io.WriteString(p.Stdout, "VIM - Vi IMproved 9.1 (2024 Jan 02, compiled Apr 01 2025 20:12:31)\nIncluded patches: 1-16, 647, 678, 697, 689, 17-579, 1-16, 647\n"+
				"Modified by team+vim@tracker.debian.org\nCompiled by team+vim@tracker.debian.org\nHuge version without GUI.  Features included (+) or not (-):\n")
			return 0
		case a == "-h" || a == "--help":
			_, _ = io.WriteString(p.Stdout, "VIM - Vi IMproved 9.1 (2024 Jan 02, compiled Apr 01 2025 20:12:31)\n\nUsage: vim [arguments] [file ..]       edit specified file(s)\n   or: vim [arguments] -               read text from stdin\n")
			return 0
		case a == "-c" || a == "--cmd" || a == "-S" || a == "-u" || a == "-i":
			if i++; i < len(p.Args) && a == "-c" {
				cmds = append(cmds, p.Args[i])
			}
		case strings.HasPrefix(a, "+"):
			if a = a[1:]; a == "" {
				a = "$"
			}
			cmds = append(cmds, a)
		case a == "-R":
			v.reading = true
		case a == "-es" || a == "-s" || a == "-e":
			quiet = true
		case a == "--" || len(a) > 1 && a[0] == '-':
		default:
			v.files = append(v.files, a)
		}
	}
	if !quiet {
		if !p.IsTTY(1) {
			warn(p, "Vim: Warning: Output is not to a terminal")
		}
		if !p.IsTTY(0) {
			warn(p, "Vim: Warning: Input is not from a terminal")
		}
	}
	name := ""
	if len(v.files) > 0 {
		name = v.files[0]
	}
	v.edit(ctx, name)
	if quiet && !p.IsTTY(0) {
		for _, c := range cmds {
			if v.command(ctx, c); v.quit {
				return v.status
			}
		}
		for !v.quit {
			l, err := p.ReadLine()
			if err != nil {
				break
			}
			v.command(ctx, l)
		}
		return v.status
	}
	v.s = newScreen(p)
	defer v.s.close()
	for _, c := range cmds {
		if v.command(ctx, c); v.quit {
			return v.status
		}
	}
	for ctx.Err() == nil && !v.quit {
		if !v.draw() {
			break
		}
		k, err := v.s.key()
		if err != nil {
			if !p.IsTTY(0) {
				warn(p, "Vim: Error reading input, exiting...\nVim: Finished.")
			}
			return 1
		}
		if v.esc != 0 && k == '[' {
			if k, err = v.s.csi(); err != nil {
				return 1
			}
			if v.esc == 'i' || v.esc == 'r' {
				v.mode, v.x = v.esc, v.escX
			}
		}
		v.esc = 0
		v.press(ctx, k)
	}
	return v.status
}

func (v *vi) edit(ctx context.Context, name string) {
	switch err := v.load(ctx, name); {
	case name == "":
		v.msg = ""
	case isDir(v.p, name):
		v.msg = fmt.Sprintf("%q is a directory", name)
	case err != nil:
		v.msg = fmt.Sprintf("%q [Permission Denied]", name)
	case v.fresh:
		v.msg = fmt.Sprintf("\"%s\" [New]", name)
	default:
		v.msg = fmt.Sprintf("\"%s\" %s%dL, %dB", name, map[bool]string{true: "[readonly] "}[v.locked()], v.count1(), v.size)
	}
}

func (v *vi) count1() int {
	if v.size == 0 {
		return 0
	}
	return len(v.lines)
}

func (v *vi) locked() bool {
	i, err := v.p.FS.Stat(loc(v.p, v.name))
	return v.reading || err == nil && !may(v.p, i, 2)
}

func (v *vi) draw() bool {
	if v.s.in.Buffered() > 0 { // keys are waiting: what is on the screen now would never be seen
		return true
	}
	lines, x, y := v.view(v.s.cols, v.s.rows-1, "\x1b[94m~")
	if v.name == "" && !v.dirty && len(v.lines) == 1 && v.lines[0] == "" && v.s.rows > 20 && v.mode == 'n' {
		for i, l := range []string{"VIM - Vi IMproved", "", "version 9.1.697", "by Bram Moolenaar et al.", "Modified by team+vim@tracker.debian.org",
			"Vim is open source and freely distributable", "", "Help poor children in Uganda!", "type  :help iccf<Enter>       for information ", "",
			"type  :q<Enter>               to exit         ", "type  :help<Enter>  or  <F1>  for on-line help", "type  :help version9<Enter>   for version info"} {
			if l != "" {
				lines[v.s.rows/2-7+i] = "\x1b[94m~\x1b[m" + strings.Repeat(" ", max(0, (v.s.cols-len(l))/2-1)) + l
			}
		}
	}
	bar := v.msg
	switch v.mode {
	case 'i':
		bar = "\x1b[1m-- INSERT --"
	case 'r':
		bar = "\x1b[1m-- REPLACE --"
	case ':', '/', '?':
		bar, _ = cells(string(v.mode)+v.typed, 0, 0, v.s.cols)
		x, y = 1+len(v.typed), v.s.rows-1
	default:
		bar, _ = cells(bar, 0, 0, v.s.cols-20)
		pos := fmt.Sprintf("%d,%d", v.y+1, v.x+1)
		if v.line() == "" {
			pos = fmt.Sprintf("%d,0-1", v.y+1)
		}
		where := "All"
		if n := len(v.lines) - (v.s.rows - 1); n > 0 {
			switch {
			case v.top == 0:
				where = "Top"
			case v.top >= n:
				where = "Bot"
			default:
				where = strconv.Itoa(v.top*100/n) + "%"
			}
		}
		bar += strings.Repeat(" ", max(1, v.s.cols-18-utf8.RuneCountInString(bar))) + fmt.Sprintf("%-14s%s", pos, where)
	}
	return v.s.draw(append(lines, bar), x, y)
}

// mark remembers the text for u. Lines are shared, so it costs a slice.
func (v *vi) mark() {
	v.undo = append(v.undo[:0:0], v.lines...)
	v.undoX = [2]int{v.x, v.y}
}

func (v *vi) press(ctx context.Context, k rune) {
	switch v.mode {
	case 'i', 'r':
		switch {
		case k == 27 || k == 3:
			v.esc, v.escX, v.mode = v.mode, v.x, 'n'
			v.move(keyLeft, 0)
		case k == '\r' || k == '\n':
			v.split()
		case k == 127 || k == 8:
			v.back()
		case k == keyDel:
			v.del()
		case k == '\t' || k >= 32 && k < keyUp:
			if v.mode == 'r' && v.x < len(v.line()) {
				v.del()
			}
			v.insert(string(k))
		default:
			v.move(k, v.s.rows-2)
		}
		return
	case ':', '/', '?':
		switch {
		case k == 27:
			v.esc, v.mode = 'n', 'n'
		case k == '\r' || k == '\n':
			m := v.mode
			v.mode = 'n'
			if m == ':' {
				v.command(ctx, v.typed)
				return
			}
			if v.typed != "" {
				v.find = v.typed
			}
			v.next(map[byte]int{'/': 1, '?': -1}[m])
		case k == 127 || k == 8:
			if v.typed == "" {
				v.mode = 'n'
				return
			}
			_, n := utf8.DecodeLastRuneInString(v.typed)
			v.typed = v.typed[:len(v.typed)-n]
		case k == 21:
			v.typed = ""
		case k >= 32 && k < keyUp && len(v.typed) < 4096:
			v.typed += string(k)
		}
		return
	}
	v.msg = ""
	if k >= '1' && k <= '9' || k == '0' && v.count > 0 {
		v.count = min(v.count*10+int(k-'0'), 1_000_000)
		return
	}
	n := v.count
	op := v.pending
	v.pending = ""
	if op == "" && (k == 'd' || k == 'y' || k == 'g' || k == 'Z' || k == 'c' || k == '>' || k == '"') || op == "\"" {
		if op == "" {
			v.pending = string(k)
		}
		return
	}
	v.count = 0
	times := max(1, n)
	end := func() { // normal mode cannot stand past the last character
		if v.mode == 'n' && v.x >= len(v.line()) && v.x > 0 {
			v.x = len(v.line())
			v.move(keyLeft, 0)
		}
	}
	defer end()
	if op != "" {
		switch op + string(k) {
		case "dd":
			v.mark()
			v.yank = v.cut(times)
			if len(v.yank) > 2 {
				v.msg = fmt.Sprintf("%d fewer lines", len(v.yank))
			}
		case "dG":
			v.mark()
			v.yank = v.cut(len(v.lines))
		case "dw", "cw", "de", "ce", "d$", "c$":
			v.mark()
			l := v.line()
			e := len(l)
			if k != '$' {
				e = word(l, v.x)
				if op == "c" || k == 'e' {
					e = len(strings.TrimRight(l[:e], " \t"))
				}
			}
			v.set(l[:v.x] + l[max(e, v.x):])
		case "d0":
			v.mark()
			v.set(v.line()[v.x:])
			v.x = 0
		case "cc":
			v.mark()
			v.set("")
			v.x = 0
		case "yy":
			v.yank = append([]string(nil), v.lines[v.y:min(len(v.lines), v.y+times)]...)
		case "gg":
			v.y, v.x = min(max(n, 1), len(v.lines))-1, 0
		case "ZZ":
			v.command(ctx, "x")
		case "ZQ":
			v.command(ctx, "q!")
		}
		if op == "c" && k != 27 {
			v.mode = 'i'
		}
		return
	}
	switch k {
	case ':', '/', '?':
		v.mode, v.typed = byte(k), ""
	case 'i':
		v.mark()
		v.mode = 'i'
	case 'I':
		v.mark()
		v.x, v.mode = len(v.line())-len(strings.TrimLeft(v.line(), " \t")), 'i'
	case 'a':
		v.mark()
		v.move(keyRight, 0)
		v.mode = 'i'
	case 'A':
		v.mark()
		v.x, v.mode = len(v.line()), 'i'
	case 'o':
		v.mark()
		v.open(v.y+1, "")
		v.x, v.mode = 0, 'i'
	case 'O':
		v.mark()
		v.open(v.y, "")
		v.x, v.mode = 0, 'i'
	case 'R':
		v.mark()
		v.mode = 'r'
	case 'x', keyDel:
		v.mark()
		for range min(times, len(v.line())) {
			if v.x < len(v.line()) {
				v.del()
			}
		}
	case 'D', 'C':
		v.mark()
		v.set(v.line()[:v.x])
		if k == 'C' {
			v.mode = 'i'
		}
	case 'J':
		if v.y+1 < len(v.lines) {
			v.mark()
			v.lines[v.y+1] = strings.TrimLeft(v.lines[v.y+1], " \t")
			v.x = len(v.line())
			v.insert(" ")
			v.del()
		}
	case 'p', 'P':
		if len(v.yank) > 0 {
			v.mark()
			at := v.y
			if k == 'p' {
				at++
			}
			for _, l := range v.yank {
				v.size += len(l)
			}
			if v.size < 2*maxEdit {
				v.lines = append(v.lines[:at:at], append(append([]string(nil), v.yank...), v.lines[at:]...)...)
				v.y, v.x, v.dirty = at, 0, true
			}
		}
	case 'u':
		if v.undo == nil {
			v.msg = "Already at oldest change"
			return
		}
		old, x := v.undo, v.undoX
		v.mark()
		v.lines, v.x, v.y = old, x[0], x[1]
		v.settle()
		v.msg = "1 change; before #1  1 second ago"
	case 'G':
		v.y, v.x = len(v.lines)-1, 0
		if n > 0 {
			v.y = min(n, len(v.lines)) - 1
		}
	case 'w':
		for range min(times, 1000) {
			if e := word(v.line(), v.x); e < len(v.line()) {
				v.x = e
			} else if v.y+1 < len(v.lines) {
				v.y, v.x = v.y+1, 0
			} else {
				v.x = len(v.line())
			}
		}
	case 'b':
		l := strings.TrimRight(v.line()[:v.x], " \t")
		v.x = strings.LastIndexAny(l, " \t") + 1
	case '^':
		v.x = len(v.line()) - len(strings.TrimLeft(v.line(), " \t"))
	case 'n':
		v.next(1)
	case 'N':
		v.next(-1)
	default:
		if m, ok := map[rune]rune{'h': keyLeft, 'j': keyDown, 'k': keyUp, 'l': keyRight, '0': keyHome, '$': keyEnd, 6: keyPgDn, 2: keyPgUp, 4: keyPgDn, 21: keyPgUp, 8: keyLeft, 127: keyLeft,
			'\r': keyDown, '\n': keyDown, ' ': keyRight}[k]; ok {
			k = m
		}
		for range min(times, len(v.lines)+len(v.line())) {
			v.move(k, max(1, v.s.rows-3))
		}
	}
}

// word is where the word after x starts.
func word(l string, x int) int {
	kind := func(c byte) int {
		switch {
		case c == ' ' || c == '\t':
			return 0
		case c == '_' || c >= 0x80 || unicode.IsLetter(rune(c)) || unicode.IsDigit(rune(c)):
			return 1
		}
		return 2
	}
	if x >= len(l) {
		return len(l)
	}
	for k := kind(l[x]); x < len(l) && kind(l[x]) == k && k != 0; {
		x++
	}
	for x < len(l) && kind(l[x]) == 0 {
		x++
	}
	return x
}

func (v *vi) next(step int) {
	if v.find == "" {
		v.msg = "E35: No previous regular expression"
		return
	}
	re, err := rx.Compile(v.find, rx.Basic, rx.Options{Escapes: true})
	for i := 1; i <= len(v.lines) && err == nil; i++ {
		y := ((v.y+step*i)%len(v.lines) + len(v.lines)) % len(v.lines)
		if m := re.FindStringIndex(v.lines[y]); m != nil {
			v.y, v.x = y, m[0]
			return
		}
	}
	v.msg = "E486: Pattern not found: " + v.find
}

// command runs an ex command.
func (v *vi) command(ctx context.Context, s string) {
	s = strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(s), ":"))
	whole := strings.HasPrefix(s, "%")
	s = strings.TrimPrefix(s, "%")
	if n, err := strconv.Atoi(s); err == nil {
		v.y, v.x = max(0, min(n, len(v.lines))-1), 0
		return
	}
	cut := len(s) - len(strings.TrimLeftFunc(s, unicode.IsLetter))
	name, rest := s[:cut], s[cut:]
	force := strings.HasPrefix(rest, "!")
	arg := strings.TrimSpace(strings.TrimPrefix(rest, "!"))
	switch name {
	case "":
		switch {
		case s == "":
		case s == "$":
			v.y, v.x = len(v.lines)-1, 0
		case force: // :!cmd
			note(v.p, scriptEvent(v.p, "vim", arg))
			child(v.p).Script(ctx, arg)
			v.msg = "Press ENTER or type command to continue"
			if v.s != nil {
				v.s.last = nil
			}
		default:
			v.msg = "E492: Not an editor command: " + s
		}
	case "w", "write", "wq", "x", "xit", "wa", "wqa", "xa", "wqall", "up", "update":
		if v.write(arg, force) && strings.ContainsAny(name, "qx") {
			v.quit = true
		}
	case "q", "quit", "qa", "qall":
		if v.dirty && !force {
			v.msg = "E37: No write since last change (add ! to override)"
			return
		}
		v.quit = true
	case "cq":
		v.quit, v.status = true, 1
	case "e", "edit":
		if v.dirty && !force {
			v.msg = "E37: No write since last change (add ! to override)"
			return
		}
		if arg == "" {
			arg = v.name
		}
		v.edit(ctx, arg)
	case "n", "next":
		for i, f := range v.files {
			if f == v.name && i+1 < len(v.files) {
				v.edit(ctx, v.files[i+1])
				return
			}
		}
		v.msg = "E165: Cannot go beyond last file"
	case "r", "read":
		b, err := slurpFile(ctx, v.p, arg)
		if err != nil {
			v.msg = "E484: Can't open file " + arg
			return
		}
		if v.size += len(b); len(b) > 0 && v.size < 2*maxEdit {
			v.mark()
			l := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
			v.lines = append(v.lines[:v.y+1:v.y+1], append(l, v.lines[v.y+1:]...)...)
			v.dirty = true
		}
	case "d", "delete":
		v.mark()
		if whole {
			v.y = 0
			v.yank = v.cut(len(v.lines))
		} else {
			v.yank = v.cut(1)
		}
	case "s":
		v.replace(rest, whole)
	case "set", "se", "syntax", "syn", "noh", "nohl", "nohlsearch", "help", "h", "filetype":
	default:
		v.msg = "E492: Not an editor command: " + s
	}
}

func (v *vi) write(arg string, force bool) bool {
	name := arg
	if name == "" {
		name = v.name
	}
	if name == "" {
		v.msg = "E32: No file name"
		return false
	}
	if v.locked() && arg == "" && !force {
		v.msg = "E45: 'readonly' option is set (add ! to override)"
		return false
	}
	fresh := !exists(v.p, name)
	if arg != "" && arg != v.name && !fresh && !force {
		v.msg = "E13: File exists (add ! to override)"
		return false
	}
	n, err := v.save(name)
	if err != nil {
		v.msg = fmt.Sprintf("\"%s\" E212: Can't open file for writing", name)
		v.dirty = true
		return false
	}
	v.msg = fmt.Sprintf("\"%s\" %s%dL, %dB written", name, map[bool]string{true: "[New] "}[fresh], v.count1(), n)
	if v.name == "" {
		v.name = name
	}
	return true
}

// replace is :s/a/b/g.
func (v *vi) replace(s string, whole bool) {
	if len(s) < 2 {
		return
	}
	part := strings.Split(s[1:], s[:1])
	part = append(part, "", "")
	re, err := rx.Compile(part[0], rx.Basic, rx.Options{Escapes: true})
	if err != nil || part[0] == "" {
		v.msg = "E486: Pattern not found: " + part[0]
		return
	}
	from, to := v.y, v.y+1
	if whole {
		from, to = 0, len(v.lines)
	}
	v.mark()
	n := 0
	for i := from; i < to; i++ {
		most := 1
		if strings.Contains(part[2], "g") {
			most = -1
		}
		m := re.FindAllStringIndex(v.lines[i], most)
		if m == nil {
			continue
		}
		var b strings.Builder
		at := 0
		for _, x := range m {
			b.WriteString(v.lines[i][at:x[0]])
			b.WriteString(strings.ReplaceAll(part[1], "&", v.lines[i][x[0]:x[1]]))
			at = x[1]
		}
		b.WriteString(v.lines[i][at:])
		if v.size += b.Len(); v.size > 2*maxEdit {
			break
		}
		v.lines[i], v.dirty, v.y, v.x = b.String(), true, i, 0
		n++
	}
	if n == 0 {
		v.msg = "E486: Pattern not found: " + part[0]
	} else if n > 2 {
		v.msg = fmt.Sprintf("%d substitutions on %d lines", n, n)
	}
}

func nano(ctx context.Context, p *shell.Proc) int {
	b := buffer{p: p}
	name, at := "", 0
	for i := 0; i < len(p.Args); i++ {
		switch a := p.Args[i]; {
		case a == "-V" || a == "--version":
			_, _ = io.WriteString(p.Stdout, " GNU nano, version 7.2\n (C) 2023 the Free Software Foundation and various contributors\n Compiled options: --disable-libmagic --enable-utf8\n")
			return 0
		case a == "-h" || a == "--help":
			_, _ = io.WriteString(p.Stdout, "Usage: nano [OPTIONS] [[+LINE[,COLUMN]] FILE]...\n\nTo place the cursor on a specific line of a file, put the line number with\n"+
				"a '+' before the filename.  The column number can be added after a comma.\nWhen a filename is '-', nano reads data from standard input.\n")
			return 0
		case strings.HasPrefix(a, "+"):
			at, _ = strconv.Atoi(strings.Split(a[1:], ",")[0])
		case len(a) > 1 && a[0] == '-':
			if len(a) == 2 && strings.IndexByte("CJQTXYorsf", a[1]) >= 0 {
				i++
			}
			b.reading = b.reading || a == "-v" || a == "--view"
		default:
			if name == "" {
				name = a
			}
		}
	}
	if p.Getenv("TERM") == "" {
		warn(p, "Error opening terminal: unknown.")
		return 1
	}
	if !p.IsTTY(0) {
		warn(p, "Standard input is not a terminal")
		return 1
	}
	msg := ""
	switch err := b.load(ctx, name); {
	case name != "" && isDir(p, name):
		msg = quoteName(name) + " is a directory"
		b.name = ""
	case err != nil:
		msg = "Error reading " + name + ": " + errno(err)
	case b.fresh || name == "":
		msg = map[bool]string{true: "New File", false: "Welcome to nano.  For basic help, type Ctrl+G."}[b.fresh]
	default:
		n := len(b.lines)
		if b.size == 0 {
			n = 0
		}
		msg = fmt.Sprintf("Read %d line%s", n, map[bool]string{false: "s"}[n == 1])
	}
	b.y = max(0, at-1)
	b.settle()
	s := newScreen(p)
	defer s.close()
	const (
		editing = iota
		naming  // ^O: File Name to Write
		asking  // ^X: Save modified buffer?
		finding
	)
	state, leaving, typed, esc := editing, false, "", false
	var clip []string
	cutting := false
	find := ""
	for ctx.Err() == nil {
		lines, x, y := b.view(s.cols, max(1, s.rows-5), "")
		title := b.name
		if title == "" {
			title = "New Buffer"
		}
		right := ""
		if b.dirty {
			right = "Modified"
		}
		head := "  GNU nano 7.2"
		pad := max(1, (s.cols-len(title))/2-len(head))
		top := head + strings.Repeat(" ", pad) + title
		top += strings.Repeat(" ", max(1, s.cols-len(top)-len(right)-1)) + right + " "
		view := append([]string{"\x1b[7m" + top[:min(len(top), s.cols)], ""}, lines...)
		y += 2
		bar := ""
		keys := [2]string{"^G Help      ^O Write Out ^W Where Is  ^K Cut       ^T Execute   ^C Location", "^X Exit      ^R Read File ^\\ Replace   ^U Paste     ^J Justify   ^/ Go To Line"}
		switch state {
		case naming:
			bar = "File Name to Write: " + typed
			keys = [2]string{"^G Help             M-D DOS Format      M-A Append          M-B Backup File", "^C Cancel           M-M Mac Format      M-P Prepend         ^T Browse"}
		case asking:
			bar = "Save modified buffer? "
			keys = [2]string{" Y Yes", " N No           ^C Cancel"}
		case finding:
			bar = "Search: " + typed
		default:
			if msg != "" {
				bar = "[ " + msg + " ]"
				bar = strings.Repeat(" ", max(0, (s.cols-len(bar))/2)) + "\x1b[7m" + bar
			}
		}
		if state != editing {
			x, y = len(bar), s.rows-3
			bar = "\x1b[7m" + bar + strings.Repeat(" ", max(0, s.cols-len(bar)))
		}
		view = append(view, bar, keys[0][:min(len(keys[0]), s.cols)], keys[1][:min(len(keys[1]), s.cols)])
		if !s.draw(view, x, y) {
			break
		}
		k, err := s.key()
		if err != nil {
			return 1
		}
		if esc && k == '[' {
			if k, err = s.csi(); err != nil {
				return 1
			}
		}
		esc = k == 27
		msg = ""
		switch state {
		case asking:
			switch k {
			case 'y', 'Y':
				state, typed, leaving = naming, b.name, true
			case 'n', 'N':
				return 0
			case 3, 7:
				state, msg = editing, "Cancelled"
			}
			continue
		case naming, finding:
			switch {
			case k == '\r' || k == '\n':
				if state == finding {
					if state = editing; typed != "" {
						find = typed
					}
					found := false
					for i := 1; i <= len(b.lines) && find != ""; i++ {
						y := (b.y + i) % len(b.lines)
						if at := strings.Index(strings.ToLower(b.lines[y]), strings.ToLower(find)); at >= 0 {
							b.y, b.x, found = y, at, true
							break
						}
					}
					if !found {
						msg = "\"" + find + "\" not found"
					}
					continue
				}
				state = editing
				if typed == "" {
					msg, leaving = "Cancelled", false
					continue
				}
				if _, err := b.save(typed); err != nil {
					msg, leaving = "Error writing "+typed+": "+errno(err), false
					continue
				}
				if leaving {
					return 0
				}
				b.name = typed
				msg = fmt.Sprintf("Wrote %d line%s", len(b.lines), map[bool]string{false: "s"}[len(b.lines) == 1])
			case k == 3 || k == 7:
				state, msg, leaving = editing, "Cancelled", false
			case k == 127 || k == 8:
				_, n := utf8.DecodeLastRuneInString(typed)
				typed = typed[:len(typed)-n]
			case k >= 32 && k < keyUp && len(typed) < 1000:
				typed += string(k)
			}
			continue
		}
		if k != 11 {
			cutting = false
		}
		switch k {
		case 24: // ^X
			if !b.dirty {
				return 0
			}
			state = asking
		case 15, 19: // ^O, ^S
			if state, typed = naming, b.name; k == 19 && b.name != "" {
				state = editing
				if _, err := b.save(b.name); err != nil {
					msg = "Error writing " + b.name + ": " + errno(err)
				} else {
					msg = fmt.Sprintf("Wrote %d line%s", len(b.lines), map[bool]string{false: "s"}[len(b.lines) == 1])
				}
			}
		case 23: // ^W
			state, typed = finding, ""
		case 11: // ^K
			if !cutting {
				clip = nil
			}
			cutting = true
			clip = append(clip, b.cut(1)...)
		case 21: // ^U
			for _, l := range clip {
				if b.size += len(l); b.size < 2*maxEdit {
					b.open(b.y, l)
					b.y++
				}
			}
			b.x = 0
			b.settle()
		case 3: // ^C
			msg = fmt.Sprintf("line %d/%d (%d%%), col %d/%d", b.y+1, len(b.lines), (b.y+1)*100/len(b.lines), b.x+1, len(b.line())+1)
		case 1:
			b.move(keyHome, 0)
		case 5:
			b.move(keyEnd, 0)
		case 22:
			b.move(keyPgDn, s.rows-6)
		case 25:
			b.move(keyPgUp, s.rows-6)
		case '\r', '\n':
			b.split()
		case 127, 8:
			b.back()
		case 4, keyDel:
			b.del()
		case 27, keyNone:
		default:
			if !b.move(k, s.rows-6) && (k == '\t' || k >= 32 && k < keyUp) {
				b.insert(string(k))
			}
		}
	}
	return 1
}
