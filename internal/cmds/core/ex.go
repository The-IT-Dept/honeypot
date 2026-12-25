package core

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/cmds/core/rx"
)

// This file is what vim does after a colon.

// maxPanes is how many windows there can be, and maxNested how deep one command can hold others (:g/x/g/y/d).
const (
	maxPanes  = 8
	maxNested = 4
)

var errRange = errors.New("E16: Invalid range")

// address reads a line number of an ex command. The last result is false when there is none.
func (v *vi) address(s string) (y int, rest string, given bool, err error) {
	y = v.y
	switch digits := len(s) - len(strings.TrimLeft(s, "0123456789")); {
	case digits > 0:
		n, _ := strconv.Atoi(s[:min(digits, 9)])
		y, s, given = n-1, s[digits:], true
	case strings.HasPrefix(s, "."):
		s, given = s[1:], true
	case strings.HasPrefix(s, "$"):
		y, s, given = len(v.lines)-1, s[1:], true
	case strings.HasPrefix(s, "'"):
		return y, s, true, errors.New("E20: Mark not set")
	case strings.HasPrefix(s, "/"):
		part := delimited(s)
		re, err := rx.Compile(part[0], rx.Basic, rx.Options{Escapes: true})
		if err != nil {
			return y, s, true, errors.New("E486: Pattern not found: " + part[0])
		}
		for i := 1; i <= len(v.lines); i++ {
			if at := (v.y + i) % len(v.lines); re.MatchString(v.lines[at]) {
				_, s, _ = strings.Cut(s[1+len(part[0]):], "/")
				return at, s, true, nil
			}
		}
		return y, s, true, errors.New("E486: Pattern not found: " + part[0])
	}
	for len(s) > 1 && (s[0] == '+' || s[0] == '-') {
		digits := len(s[1:]) - len(strings.TrimLeft(s[1:], "0123456789"))
		n := 1
		if digits > 0 {
			n, _ = strconv.Atoi(s[1 : 1+min(digits, 9)])
		}
		if s[0] == '-' {
			n = -n
		}
		y, s, given = y+n, s[1+digits:], true
	}
	return y, s, given, nil
}

// span reads the lines that a command is for: from, and to after the last of them. given is how many addresses there
// were.
func (v *vi) span(s string) (from, to int, rest string, given int, err error) {
	if r, ok := strings.CutPrefix(s, "%"); ok {
		return 0, len(v.lines), strings.TrimLeft(r, " "), 2, nil
	}
	from, rest, one, err := v.address(s)
	to = from + 1
	if err != nil {
		return from, to, rest, 1, err
	}
	if one {
		given = 1
	}
	if r := strings.TrimLeft(rest, " "); r != "" && (r[0] == ',' || r[0] == ';') {
		y, r, _, err := v.address(strings.TrimLeft(r[1:], " "))
		if err != nil {
			return from, to, r, 2, err
		}
		to, rest, given = y+1, r, 2
	}
	if given == 2 && to <= from {
		if v.s != nil && v.ask("Backwards range given, OK to swap (y/n)?", "yn") != 'y' {
			return from, to, rest, given, errors.New("")
		}
		from, to = to-1, from+1
	}
	return from, to, strings.TrimLeft(rest, " "), given, nil
}

// inside reports whether these lines exist.
func (v *vi) inside(from, to int) bool { return from >= 0 && to <= len(v.lines) && from < to }

// ask waits for one of keys, with a question where the message goes.
func (v *vi) ask(question, keys string) rune {
	for {
		v.msg = question
		if !v.draw() {
			return 27
		}
		k, err := v.s.key()
		if err != nil || k == 27 || k == 3 {
			return 27
		}
		if strings.ContainsRune(keys, k) {
			v.msg = ""
			return k
		}
	}
}

// delimited splits "/a/b/c" at its first character, which a backslash takes the meaning from.
func delimited(s string) []string {
	if s == "" {
		return []string{""}
	}
	part, at := []string{}, 1
	for i := 1; i < len(s); i++ {
		if s[i] == '\\' {
			i++
		} else if s[i] == s[0] && len(part) < 2 {
			part, at = append(part, s[at:i]), i+1
		}
	}
	return append(part, s[at:])
}

// command runs an ex command.
func (v *vi) command(ctx context.Context, s string) {
	if v.nested++; v.nested > maxNested || ctx.Err() != nil {
		v.nested--
		return
	}
	defer func() { v.nested-- }()
	s = strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(s), ":"))
	if strings.HasPrefix(s, `"`) { // a comment
		return
	}
	from, to, s, given, err := v.span(s)
	if err != nil {
		v.msg = err.Error()
		return
	}
	if s == "" { // to a line
		if given > 0 {
			v.y, v.x = max(0, min(to, len(v.lines))-1), 0
		}
		return
	}
	cut := len(s) - len(strings.TrimLeftFunc(s, unicode.IsLetter))
	if strings.HasPrefix(s, "py3") || strings.HasPrefix(s, "python3") {
		cut = strings.IndexByte(s, '3') + 1
	}
	name, rest := s[:cut], s[cut:]
	force := strings.HasPrefix(rest, "!")
	arg := strings.TrimSpace(strings.TrimPrefix(rest, "!"))
	switch name { // those that take the rest as it is, bars and all
	case "", "s", "substitute", "g", "global", "v", "vglobal", "norm", "normal", "py", "python", "py3", "python3", "r", "read", "w", "write":
	default:
		if first, more, ok := strings.Cut(arg, "|"); ok {
			v.command(ctx, name+map[bool]string{true: "!"}[force]+" "+first)
			if !v.quit {
				v.command(ctx, more)
			}
			return
		}
	}
	if given > 0 && !v.inside(from, to) {
		v.msg = errRange.Error()
		return
	}
	switch name {
	case "":
		switch {
		case force && given > 0:
			v.filter(ctx, from, to, arg)
		case force:
			v.outside(ctx, func(q *vi) int { return q.run(ctx, arg, nil, nil) })
		default:
			v.msg = "E492: Not an editor command: " + s
		}
	case "sh", "shell":
		v.outside(ctx, func(q *vi) int { return child(q.p).Exec(ctx, q.shell()) })
	case "py", "python", "py3", "python3":
		if name == "py" || name == "python" {
			v.msg = "E319: Sorry, the command is not available in this version"
			return
		}
		v.outside(ctx, func(q *vi) int { return child(q.p).Exec(ctx, "python3", "-c", arg) })
	case "w", "write", "wq", "x", "xit", "wa", "wqa", "xa", "wqall", "up", "update":
		if cmd, ok := strings.CutPrefix(strings.TrimSpace(rest), "!"); ok && name[0] == 'w' && len(rest) > 0 && rest[0] == ' ' { // :w !sudo tee %
			if given == 0 {
				from, to = 0, len(v.lines)
			}
			text := strings.Join(v.lines[from:to], "\n") + "\n"
			v.outside(ctx, func(q *vi) int { return q.run(ctx, strings.TrimSpace(cmd), strings.NewReader(text), nil) })
			return
		}
		if given > 0 && arg != "" {
			part := buffer{p: v.p, lines: v.lines[from:to], size: 1}
			fresh := !exists(v.p, arg)
			if !fresh && !force {
				v.msg = "E13: File exists (add ! to override)"
				return
			}
			n, err := part.save(arg)
			if v.msg = fmt.Sprintf("\"%s\" %s%dL, %dB written", arg, map[bool]string{true: "[New] "}[fresh], to-from, n); err != nil {
				v.msg = fmt.Sprintf("\"%s\" E212: Can't open file for writing", arg)
			}
			return
		}
		if v.write(arg, force) && strings.ContainsAny(name, "qx") {
			v.leave(strings.HasSuffix(name, "a") || strings.HasSuffix(name, "all"))
		}
	case "q", "quit", "clo", "close", "qa", "qall":
		all := name == "qa" || name == "qall"
		if v.dirty && !force && !v.shared() && (all || len(v.panes) < 2 || name[0] == 'q') {
			v.msg = "E37: No write since last change (add ! to override)"
			return
		}
		if name[0] == 'c' && len(v.panes) < 2 {
			v.msg = "E444: Cannot close last window"
			return
		}
		v.leave(all)
	case "on", "only":
		v.panes = nil
	case "cq":
		v.quit, v.status = true, 1
	case "sp", "split", "vs", "vsp", "vsplit", "new", "vnew", "sv", "sview":
		v.divide(ctx, name[0] == 'v', strings.HasSuffix(name, "new"), arg)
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
		v.read(ctx, strings.TrimSpace(rest), to-1)
	case "d", "delete":
		v.mark()
		v.y = from
		v.yank = v.cut(to - from)
		if len(v.yank) > 2 {
			v.msg = fmt.Sprintf("%d fewer lines", len(v.yank))
		}
	case "y", "yank":
		if v.yank = slices.Clone(v.lines[from:to]); len(v.yank) > 2 {
			v.msg = fmt.Sprintf("%d lines yanked", len(v.yank))
		}
	case "s", "substitute":
		if n, found, lines := v.replace(ctx, rest, from, to); !found {
			v.msg = "E486: Pattern not found: " + v.find
		} else if n > 2 {
			v.msg = plural(n, "substitution") + " on " + plural(lines, "line")
		}
	case "g", "global", "v", "vglobal":
		if given == 0 {
			from, to = 0, len(v.lines)
		}
		v.global(ctx, rest, from, to, name[0] == 'v' || force)
	case "norm", "normal":
		if v.s == nil {
			return
		}
		for y := from; y < to && y < len(v.lines) && ctx.Err() == nil; y++ {
			v.y, v.x = y, 0
			for _, k := range rest[min(1, len(rest)):] {
				v.press(ctx, k)
			}
			v.mode = 'n'
		}
	case "set", "se", "setl", "setlocal":
		for _, o := range strings.Fields(arg) {
			v.option(o)
		}
	case "syntax", "syn", "noh", "nohl", "nohlsearch", "help", "h", "filetype", "colorscheme", "colo", "hi", "highlight", "map", "nmap", "imap", "vmap", "noremap", "nnoremap", "inoremap", "let", "au", "autocmd", "retab", "cd", "echo", "redraw":
	default:
		v.msg = "E492: Not an editor command: " + s
	}
}

// vimOptions are those that people set, short and long. The others are unknown, as most words are.
var vimOptions = strings.Fields("ai autoindent aw autowrite bg background bs backspace backup cin cindent cul cursorline enc encoding et expandtab fenc fileencoding ff fileformat fdm foldmethod ft filetype hid hidden hls hlsearch ic ignorecase is incsearch lbr linebreak list ls laststatus ml modeline mouse nu number paste rnu relativenumber ro readonly ru ruler sc showcmd sh shell shellcmdflag shcf si smartindent scs smartcase sm showmatch smd showmode so scrolloff sts softtabstop sw shiftwidth swf swapfile syn syntax tgc termguicolors ts tabstop tw textwidth udf undofile wb writebackup wmnu wildmenu wrap ws wrapscan cp compatible nocp clipboard cb cc colorcolumn tabline stal showtabline history viminfo vi path")

func (v *vi) option(s string) {
	name := s[:len(s)-len(strings.TrimLeftFunc(s, unicode.IsLetter))]
	on := true
	if n, ok := strings.CutPrefix(name, "no"); ok && !slices.Contains(vimOptions, name) {
		name, on = n, false
	}
	if n, ok := strings.CutPrefix(name, "inv"); ok {
		name = n
	}
	if name != "all" && !slices.Contains(vimOptions, name) {
		v.msg = "E518: Unknown option: " + s
		return
	}
	toggle := strings.HasSuffix(s, "!") || strings.HasPrefix(s, "inv")
	asks := strings.HasSuffix(s, "?")
	flip := func(b *bool, long string) {
		switch {
		case asks:
			v.msg = map[bool]string{true: "  ", false: "no"}[*b] + long
		case toggle:
			*b = !*b
		default:
			*b = on
		}
	}
	switch name {
	case "nu", "number":
		flip(&v.numbers, "number")
	case "rnu", "relativenumber":
		flip(&v.relative, "relativenumber")
	case "ro", "readonly":
		flip(&v.reading, "readonly")
	case "sh", "shell":
		if _, x, ok := strings.Cut(s, "="); ok {
			v.sh = x
		} else {
			v.msg = "  shell=" + v.shell()
		}
	}
}

func (v *vi) shell() string {
	if v.sh != "" {
		return v.sh
	}
	if s := v.p.Getenv("SHELL"); s != "" {
		return s
	}
	return "sh"
}

// run runs a command of the user's in his shell, and records it.
func (v *vi) run(ctx context.Context, cmd string, in io.Reader, out io.Writer) int {
	var b strings.Builder
	for i := 0; i < len(cmd) && b.Len() < 64<<10; i++ {
		switch c := cmd[i]; {
		case c == '\\' && i+1 < len(cmd) && (cmd[i+1] == '%' || cmd[i+1] == '!'):
			i++
			b.WriteByte(cmd[i])
		case c == '%':
			b.WriteString(v.name)
		case c == '!':
			b.WriteString(v.last)
		default:
			b.WriteByte(c)
		}
	}
	v.last = b.String()
	note(v.p, scriptEvent(v.p, "vim", v.last))
	return with(v.p, in, out, out).Exec(ctx, v.shell(), "-c", v.last)
}

// outside leaves the screen to what f runs, and comes back when a key is pressed.
func (v *vi) outside(ctx context.Context, f func(*vi) int) {
	if v.s == nil {
		f(v)
		return
	}
	_, _ = io.WriteString(v.p.Stdout, "\x1b[?1049l\n")
	v.s.restore()
	st := f(v)
	v.s.restore = v.p.Terminal(true, false)
	said := "\nPress ENTER or type command to continue"
	if st != 0 {
		said = fmt.Sprintf("\nshell returned %d\n", st) + said
	}
	_, _ = io.WriteString(v.p.Stdout, said)
	k, _ := v.s.key()
	_, _ = io.WriteString(v.p.Stdout, "\x1b[?1049h\x1b[H\x1b[2J")
	if v.s.last, v.msg = nil, ""; k == ':' {
		v.mode, v.typed = ':', ""
	}
}

// output is what a command prints, no more than an editor holds.
func (v *vi) output(ctx context.Context, cmd, in string) []string {
	var b printed
	v.run(ctx, cmd, strings.NewReader(in), &b)
	s := strings.TrimSuffix(b.String(), "\n")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

// printed keeps what is written to it up to the size of a file here.
type printed struct{ bytes.Buffer }

func (t *printed) Write(p []byte) (int, error) {
	if t.Len()+len(p) > maxEdit {
		return 0, io.ErrShortWrite
	}
	return t.Buffer.Write(p)
}

// put has l take the place of some lines.
func (v *vi) put(from, to int, l []string) bool {
	n := 0
	for _, s := range l {
		n += len(s) + 1
	}
	if v.size+n > 2*maxEdit {
		return false
	}
	v.mark()
	v.size += n
	v.lines = slices.Concat(v.lines[:from], l, v.lines[to:])
	if len(v.lines) == 0 {
		v.lines = []string{""}
	}
	v.y, v.x, v.dirty = from, 0, true
	v.settle()
	return true
}

// filter is :1,3!sort.
func (v *vi) filter(ctx context.Context, from, to int, cmd string) {
	l := v.output(ctx, cmd, strings.Join(v.lines[from:to], "\n")+"\n")
	if v.put(from, to, l) && to-from > 2 {
		v.msg = fmt.Sprintf("%d lines filtered", to-from)
	}
}

// read is :r, of a file or a command.
func (v *vi) read(ctx context.Context, arg string, after int) {
	var l []string
	if cmd, ok := strings.CutPrefix(arg, "!"); ok {
		l = v.output(ctx, cmd, "")
	} else if b, err := slurpFile(ctx, v.p, arg); err != nil {
		v.msg = "E484: Can't open file " + arg
		return
	} else if len(b) > 0 {
		l = strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
		v.msg = fmt.Sprintf("\"%s\" %dL, %dB", arg, len(l), len(b))
	}
	if len(l) > 0 {
		v.put(after+1, after+1, l)
	}
}

// global is :g/pattern/command.
func (v *vi) global(ctx context.Context, s string, from, to int, not bool) {
	part := append(delimited(strings.TrimPrefix(s, "!")), "")
	re, err := rx.Compile(part[0], rx.Basic, rx.Options{Escapes: true})
	if err != nil || part[0] == "" {
		v.msg = "E486: Pattern not found: " + part[0]
		return
	}
	v.find = part[0]
	cmd := strings.Join(part[1:max(2, len(part)-1)], s[:1])
	if d := strings.TrimSpace(cmd); d == "d" || d == "delete" { // thousands of lines at once
		l, was := []string(nil), len(v.lines)
		for i, x := range v.lines {
			if i < from || i >= to || re.MatchString(x) == not {
				l = append(l, x)
			}
		}
		if len(l) == was {
			v.msg = "E486: Pattern not found: " + part[0]
			return
		}
		if v.put(0, was, l); was-len(l) > 2 {
			v.msg = fmt.Sprintf("%d fewer lines", was-len(l))
		}
		return
	}
	hit := 0
	for y := from; y < to && y < len(v.lines) && hit < 10_000 && ctx.Err() == nil; y++ {
		if re.MatchString(v.lines[y]) != not {
			hit++
			was := len(v.lines)
			v.y, v.x = y, 0
			v.command(ctx, cmd)
			y, to = y+len(v.lines)-was, to+len(v.lines)-was
		}
	}
	if hit == 0 {
		v.msg = "E486: Pattern not found: " + part[0]
	}
}

// replace is :s/a/b/g. It says how many it changed, and whether there was anything to change.
func (v *vi) replace(ctx context.Context, s string, from, to int) (n int, found bool, lines int) {
	if len(s) < 2 {
		return 0, true, 0
	}
	part := append(delimited(s), "", "")
	if part[0] == "" {
		part[0] = v.find
	}
	v.find = part[0]
	has := func(f string) bool { return strings.Contains(part[2], f) }
	re, err := rx.Compile(part[0], rx.Basic, rx.Options{Escapes: true, Fold: has("i"), Groups: 9})
	if err != nil || part[0] == "" {
		return 0, has("e"), 0
	}
	most, asks := 1, has("c") && v.s != nil
	if has("g") {
		most = -1
	}
	v.mark()
	left := false
	for i := from; i < to && i < len(v.lines) && !left; i++ {
		line := v.lines[i]
		m := re.FindAllSubmatchIndex([]byte(line), most)
		if m == nil {
			continue
		}
		found = true
		if has("n") {
			n, lines = n+len(m), lines+1
			continue
		}
		b := budget.NewText(ctx, max(0, 2*maxEdit-v.size), nil)
		at, did := 0, 0
		for _, x := range m {
			if asks && !left {
				v.y, v.x = i, min(x[0], len(line))
				switch v.ask("replace with "+part[1]+" (y/n/a/q/l/^E/^Y)?", "ynaql") {
				case 'n':
					continue
				case 'a':
					asks = false
				case 'l':
					left = true
				case 'q', 27:
					left = true
					continue
				}
			} else if left {
				continue
			}
			_, _ = b.WriteString(line[at:x[0]])
			_, _ = b.WriteString(expanded(part[1], line, x))
			at = x[1]
			did++
		}
		if did == 0 {
			continue
		}
		_, _ = b.WriteString(line[at:])
		if v.size += b.Len(); b.Err() != nil {
			break
		}
		n, lines = n+did, lines+1
		v.lines[i], v.dirty, v.y, v.x = b.String(), true, i, 0
	}
	return n, found || has("e"), lines
}

// expanded is the text that takes the place of a match, with & and \1 in it.
func expanded(to, line string, m []int) string {
	var b strings.Builder
	group := func(i int) {
		if 2*i+1 < len(m) && m[2*i] >= 0 && b.Len() < maxEdit {
			b.WriteString(line[m[2*i]:m[2*i+1]])
		}
	}
	for i := 0; i < len(to); i++ {
		switch c := to[i]; {
		case c == '&':
			group(0)
		case c == '\\' && i+1 < len(to):
			if i++; to[i] >= '0' && to[i] <= '9' {
				group(int(to[i] - '0'))
			} else if to[i] == 't' {
				b.WriteByte('\t')
			} else {
				b.WriteByte(to[i])
			}
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// Windows. The one with the cursor is the vi's own buffer; panes has them all, with a stale copy of that one.

// shared reports whether another window has the same file, so that nothing is lost when this one goes.
func (v *vi) shared() bool {
	return slices.ContainsFunc(v.panes, func(b *buffer) bool { return b != v.panes[v.pane] && b.name == v.name })
}

// divide makes a window above this one, or to its left.
func (v *vi) divide(ctx context.Context, tall, blank bool, name string) {
	if v.s == nil {
		return
	}
	if len(v.panes) == 0 {
		b := v.buffer
		v.panes, v.pane, v.tall = []*buffer{&b}, 0, tall
	}
	if len(v.panes) >= maxPanes || v.s.rows/(len(v.panes)+1) < 3 {
		v.msg = "E36: Not enough room"
		return
	}
	v.park()
	b := v.buffer
	v.panes = slices.Insert(v.panes, v.pane, &b)
	if name != "" || blank {
		v.edit(ctx, name)
	}
	v.s.last = nil
}

// park puts the text of this window where the others see it.
func (v *vi) park() {
	if len(v.panes) == 0 {
		return
	}
	*v.panes[v.pane] = v.buffer
	for _, b := range v.panes {
		if b.name == v.name && b.name != "" {
			b.lines, b.dirty, b.size, b.fresh = v.lines, v.dirty, v.size, v.fresh
			b.settle()
		}
	}
}

// visit goes to the next window, or the one before.
func (v *vi) visit(step int) {
	if n := len(v.panes); n > 0 {
		v.park()
		v.pane = (v.pane + step + n) % n
		v.buffer = *v.panes[v.pane]
		v.undo = nil
	}
}

// leave closes the window, and vim with the last of them.
func (v *vi) leave(all bool) {
	if all || len(v.panes) < 2 {
		v.quit = true
		return
	}
	v.park()
	v.panes = slices.Delete(v.panes, v.pane, v.pane+1)
	v.pane = min(v.pane, len(v.panes)-1)
	v.buffer = *v.panes[v.pane]
	if v.undo, v.s.last = nil, nil; len(v.panes) == 1 {
		v.panes = nil
	}
}

// window draws a buffer with its line numbers in so much room.
func (v *vi) window(b *buffer, cols, rows int) (lines []string, x, y int) {
	if !v.numbers && !v.relative {
		return b.view(cols, rows, "\x1b[94m~")
	}
	wide := max(3, len(strconv.Itoa(len(b.lines))))
	lines, x, y = b.view(max(1, cols-wide-1), rows, "")
	for i := range lines {
		n := b.top + i
		if n >= len(b.lines) {
			lines[i] = "\x1b[94m~"
			continue
		}
		if v.relative && n != b.y {
			n = max(n-b.y, b.y-n) - 1
		} else if v.relative && !v.numbers {
			n = -1
		}
		lines[i] = fmt.Sprintf("\x1b[33m%*d \x1b[m%s", wide, n+1, lines[i])
	}
	return lines, x + wide + 1, y
}

// ruler is where the cursor is in a window of so many rows.
func (b *buffer) ruler(rows int) (pos, where string) {
	pos = fmt.Sprintf("%d,%d", b.y+1, b.x+1)
	if b.line() == "" {
		pos = fmt.Sprintf("%d,0-1", b.y+1)
	}
	where = "All"
	if n := len(b.lines) - rows; n > 0 {
		switch {
		case b.top == 0:
			where = "Top"
		case b.top >= n:
			where = "Bot"
		default:
			where = strconv.Itoa(b.top*100/n) + "%"
		}
	}
	return pos, where
}

// windows draws all of them over so many rows.
func (v *vi) windows(rows int) (lines []string, x, y int) {
	v.park()
	n := len(v.panes)
	bar := func(b *buffer, own bool, cols, rows int) string {
		name := b.name
		if name == "" {
			name = "[No Name]"
		}
		if b.dirty {
			name += " [+]"
		}
		pos, where := b.ruler(rows)
		at := max(cols-18, cols/2)
		name, _ = cells(name, 0, 0, max(1, at-1))
		s, _ := cells(name+strings.Repeat(" ", max(1, at-utf8.RuneCountInString(name)))+fmt.Sprintf("%-14s%s", pos, where), 0, 0, cols)
		return map[bool]string{true: "\x1b[1;7m", false: "\x1b[7m"}[own] + s + strings.Repeat(" ", max(0, cols-utf8.RuneCountInString(s))) + "\x1b[m"
	}
	if !v.tall {
		for i, b := range v.panes {
			high := rows/n - 1
			if i < rows%n {
				high++
			}
			l, cx, cy := v.window(b, v.s.cols, high)
			if i == v.pane {
				x, y = cx, len(lines)+cy
			}
			lines = append(append(lines, l...), bar(b, i == v.pane, v.s.cols, high))
		}
		return lines, x, y
	}
	lines = make([]string, rows)
	left := 0
	for i, b := range v.panes {
		wide := (v.s.cols - left - (n - 1 - i)) / (n - i)
		l, cx, cy := v.window(b, wide, rows-1)
		if i == v.pane {
			x, y = left+cx, cy
		}
		for j, s := range l { // the cursor finds the column, whatever the width of what is before it
			if lines[j] += fmt.Sprintf("\x1b[%dG", left+1) + s + "\x1b[m\x1b[K"; i < n-1 {
				lines[j] += fmt.Sprintf("\x1b[%dG\x1b[7m|\x1b[m", left+wide+1)
			}
		}
		lines[rows-1] += bar(b, i == v.pane, wide, rows-1)
		if i < n-1 {
			lines[rows-1] += " "
		}
		left += wide + 1
	}
	return lines, x, y
}
