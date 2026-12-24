package core

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/the-it-dept/honeypot/internal/cmds/core/cfmt"
	"github.com/the-it-dept/honeypot/internal/cmds/core/helptext"
	"github.com/the-it-dept/honeypot/internal/shell"
)

func init() {
	bin(clearCmd, "clear")
	bin(resetCmd, "reset", "tset")
	bin(tput, "tput")
	bin(stty, "stty")
	bin(ttyCmd, "tty")
	bin(script, "script")
	bin(less, "less", "pager")
	bin(more, "more")
}

// knownTerm says whether the machine has a description of the terminal.
func knownTerm(p *shell.Proc, t string) bool {
	return t != "" && !strings.Contains(t, "/") && (isFile(p, "/usr/share/terminfo/"+t[:1]+"/"+t) || isFile(p, "/lib/terminfo/"+t[:1]+"/"+t) ||
		hasWord("ansi cygwin dumb linux rxvt rxvt-unicode screen screen-256color sun tmux tmux-256color vt100 vt102 vt220 vt52 xterm xterm-256color xterm-color xterm-mono", t))
}

// terminfoOptions reads the options of clear, tset and tput, and gives the operands and what -T named.
func terminfoOptions(p *shell.Proc, spec string, status int) (args []string, term string, st int, ok bool) {
	term = p.Getenv("TERM")
	args = p.Args
	for len(args) > 0 && len(args[0]) > 1 && args[0][0] == '-' {
		a := args[0][1:]
		args = args[1:]
		for i := 0; i < len(a); i++ {
			switch k := strings.IndexByte(spec, a[i]); {
			case k < 0:
				errf(p, "invalid option -- '%c'", a[i])
				if t, ok := helptext.Get(p.Name, "--help"); ok { // it takes that for a mistake too
					_, rest, _ := strings.Cut(t.Err+t.Out, "\n")
					_, _ = io.WriteString(p.Stderr, rest)
				} else {
					warn(p, "Usage: %s [options]%s\n\nOptions:\n  -T TERM     the terminal, if not $TERM\n  -V          print the version", p.Name, map[string]string{"tput": " [command]", "tset": " [terminal]", "reset": " [terminal]"}[p.Name])
				}
				return nil, "", status, false
			case a[i] == 'V':
				_, _ = io.WriteString(p.Stdout, "ncurses 6.4.20240113\n")
				return nil, "", 0, false
			case k+1 < len(spec) && spec[k+1] == ':':
				v := a[i+1:]
				if v == "" && len(args) > 0 {
					v, args = args[0], args[1:]
				}
				if a[i] == 'T' {
					term = v
				}
				i = len(a)
			}
		}
	}
	return args, term, 0, true
}

func clearCmd(_ context.Context, p *shell.Proc) int {
	_, term, st, ok := terminfoOptions(p, "T:Vx", 1)
	switch {
	case !ok:
		return st
	case term == "":
		warn(p, "TERM environment variable not set.")
		return 1
	case !knownTerm(p, term):
		warn(p, "'%s': unknown terminal type.", term)
		return 1
	}
	_, _ = io.WriteString(p.Stdout, "\x1b[H\x1b[2J\x1b[3J")
	return 0
}

func resetCmd(_ context.Context, p *shell.Proc) int {
	_, term, st, ok := terminfoOptions(p, "a:cd:e:Ii:k:m:p:QqrSsVw", 1)
	switch {
	case !ok:
		return st
	case !p.IsTTY(0) && !p.IsTTY(1) && !child(p).IsTTY(2):
		errf(p, "terminal attributes: No such device or address\n")
		return 10
	case !knownTerm(p, term):
		errf(p, "unknown terminal type %s", or(term, "unknown"))
		return 1
	}
	_, _ = io.WriteString(p.Stdout, "\x1bc\x1b[!p\x1b[?3;4l\x1b[4l\x1b>\r")
	return 0
}

func tput(ctx context.Context, p *shell.Proc) int {
	args, term, st, ok := terminfoOptions(p, "ST:Vvx", 2)
	switch {
	case !ok:
		return st
	case term == "":
		errf(p, "No value for $TERM and no -T specified")
		return 2
	case !knownTerm(p, term):
		errf(p, "unknown terminal \"%s\"", term)
		return 3
	case len(args) == 0:
		warn(p, "Usage: tput [options] [command]")
		return 2
	}
	if term == "dumb" && args[0] != "cols" && args[0] != "lines" {
		return 1
	}
	cols, rows := p.Size()
	arg := func(i int) int {
		if i >= len(args) {
			return 0
		}
		n, _ := strconv.Atoi(args[i])
		return max(0, min(n, 9999))
	}
	colour := func(base, bright, n int) string {
		switch {
		case n < 8:
			return fmt.Sprintf("\x1b[%dm", base+n)
		case n < 16:
			return fmt.Sprintf("\x1b[%dm", bright+n-8)
		}
		return fmt.Sprintf("\x1b[%d;5;%dm", base+8, n)
	}
	s := ""
	switch args[0] {
	case "cols":
		s = strconv.Itoa(cols) + "\n"
	case "lines":
		s = strconv.Itoa(rows) + "\n"
	case "colors":
		s = "8\n"
		if strings.Contains(term, "256color") {
			s = "256\n"
		}
	case "setaf", "AF":
		s = colour(30, 90, arg(1))
	case "setab", "AB":
		s = colour(40, 100, arg(1))
	case "cup":
		s = fmt.Sprintf("\x1b[%d;%dH", arg(1)+1, arg(2)+1)
	case "clear":
		return clearCmd(ctx, p)
	case "reset", "init":
		return resetCmd(ctx, p)
	case "longname":
		s = "xterm terminal emulator (X Window System)"
	default:
		var ok bool
		if s, ok = map[string]string{"bold": "\x1b[1m", "sgr0": "\x1b(B\x1b[m", "smul": "\x1b[4m", "rmul": "\x1b[24m", "rev": "\x1b[7m", "dim": "\x1b[2m",
			"smso": "\x1b[7m", "rmso": "\x1b[27m", "sitm": "\x1b[3m", "ritm": "\x1b[23m", "blink": "\x1b[5m", "op": "\x1b[39;49m", "el": "\x1b[K", "el1": "\x1b[1K",
			"ed": "\x1b[J", "home": "\x1b[H", "sc": "\x1b7", "rc": "\x1b8", "civis": "\x1b[?25l", "cnorm": "\x1b[?12l\x1b[?25h", "smcup": "\x1b[?1049h\x1b[22;0;0t",
			"rmcup": "\x1b[?1049l\x1b[23;0;0t", "bel": "\a", "cuu1": "\x1b[A", "cud1": "\n", "cub1": "\b", "cuf1": "\x1b[C", "cr": "\r"}[args[0]]; !ok {
			errf(p, "unknown terminfo capability '%s'", args[0])
			return 4
		}
	}
	_, _ = io.WriteString(p.Stdout, s)
	return 0
}

func stty(_ context.Context, p *shell.Proc) int {
	if len(p.Args) == 1 && (p.Args[0] == "--help" || p.Args[0] == "--version") {
		_, st := parse(p, "", 1)
		return st
	}
	for _, a := range p.Args {
		if strings.HasPrefix(a, "-") && !hasWord("-a --all -g --save -F -I", a) && !strings.HasPrefix(a, "--file") && !strings.Contains(sttyAll, a[1:]) && !hasWord("-raw -cbreak -cooked -evenp -oddp -parity -nl -litout -pass8 -LCASE -lcase", a) {
			errf(p, "invalid argument %s", curly(a))
			warn(p, "Try '%s --help' for more information.", p.Name)
			return 1
		}
	}
	if !p.IsTTY(0) {
		return errf(p, "'standard input': Inappropriate ioctl for device")
	}
	cols, rows := p.Size()
	if len(p.Args) == 0 {
		_, _ = io.WriteString(p.Stdout, "speed 38400 baud; line = 0;\n-brkint -imaxbel iutf8\n")
		return 0
	}
	for i := 0; i < len(p.Args); i++ {
		switch a := p.Args[i]; a {
		case "size":
			_, _ = fmt.Fprintf(p.Stdout, "%d %d\n", rows, cols)
		case "speed":
			_, _ = io.WriteString(p.Stdout, "38400\n")
		case "-a", "--all":
			_, _ = fmt.Fprintf(p.Stdout, "speed 38400 baud; rows %d; columns %d; line = 0;\n%s", rows, cols, sttyAll)
		case "-g", "--save":
			_, _ = io.WriteString(p.Stdout, "4500:5:bf:8a3b:3:1c:7f:15:4:0:1:0:11:13:1a:0:12:f:17:16:0:0:0:0:0:0:0:0:0:0:0:0:0:0:0:0\n")
		case "-echo":
			p.Terminal(false, false)
		case "raw", "cbreak", "-icanon":
			p.Terminal(true, false)
		case "echo", "sane", "cooked", "-raw", "-cbreak", "icanon":
			p.Terminal(false, true)
		case "rows", "cols", "columns", "min", "time", "intr", "erase", "kill", "eof", "susp", "quit", "ispeed", "ospeed", "-F", "line":
			if i++; i >= len(p.Args) {
				errf(p, "missing argument to %s", curly(a))
				warn(p, "Try '%s --help' for more information.", p.Name)
				return 1
			}
		default:
			if strings.Count(a, ":") > 10 { // what -g printed
				p.Terminal(false, true)
				continue
			}
			if !strings.Contains(sttyAll, " "+strings.TrimPrefix(a, "-")) && !strings.Contains(sttyAll, "-"+strings.TrimPrefix(a, "-")) {
				errf(p, "invalid argument %s", curly(a))
				warn(p, "Try '%s --help' for more information.", p.Name)
				return 1
			}
		}
	}
	return 0
}

const sttyAll = `intr = ^C; quit = ^\; erase = ^?; kill = ^U; eof = ^D; eol = <undef>;
eol2 = <undef>; swtch = <undef>; start = ^Q; stop = ^S; susp = ^Z; rprnt = ^R;
werase = ^W; lnext = ^V; discard = ^O; min = 1; time = 0;
-parenb -parodd -cmspar cs8 -hupcl -cstopb cread -clocal -crtscts
-ignbrk -brkint -ignpar -parmrk -inpck -istrip -inlcr -igncr icrnl ixon -ixoff
-iuclc -ixany -imaxbel iutf8
opost -olcuc -ocrnl onlcr -onocr -onlret -ofill -ofdel nl0 cr0 tab0 bs0 vt0 ff0
isig icanon iexten echo echoe echok -echonl -noflsh -xcase -tostop -echoprt
echoctl echoke -flusho -extproc
`

func ttyCmd(_ context.Context, p *shell.Proc) int {
	f, st := parse(p, "s,silent,quiet", 2)
	if f == nil {
		return st
	}
	s := "not a tty\n"
	if p.IsTTY(0) && p.TTY != "" {
		s, st = "/dev/"+p.TTY+"\n", 0
	} else {
		st = 1
	}
	if !f.has("s") {
		_, _ = io.WriteString(p.Stdout, s)
	}
	return st
}

func script(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "a,append c:,command e,return f,flush q,quiet t?,timing O:,log-out I:,log-in B:,log-io E:,echo T:,log-timing o:,output-limit", 1)
	if f == nil {
		return st
	}
	file := "typescript"
	if len(f.args) > 0 {
		file = f.args[0]
	}
	file = f.get("O", f.get("B", file))
	if !f.has("q") {
		_, _ = fmt.Fprintf(p.Stdout, "Script started, output log file is '%s'.\n", file)
	}
	start := now(p)
	var log bytes.Buffer
	status := 0
	in, w := p.Stdin, io.MultiWriter(p.Stdout, &transcript{&log})
	if cmd := f.get("c", ""); cmd != "" {
		status = with(p, in, w, w).Script(ctx, cmd)
	} else {
		status = child(p).Exec(ctx, "bash") // the engine's line editor wants the terminal itself
	}
	if loc(p, file) != "/dev/null" {
		head := fmt.Sprintf("Script started on %s [COMMAND=\"%s\" <not executed on terminal>]\n", cfmt.Time("%Y-%m-%d %H:%M:%S%:z", start), f.get("c", "bash"))
		tail := fmt.Sprintf("\nScript done on %s [COMMAND_EXIT_CODE=\"%d\"]\n", cfmt.Time("%Y-%m-%d %H:%M:%S%:z", now(p)), status)
		if err := save(p, file, []byte(head+log.String()+tail), umasked, f.has("a")); err != nil {
			errf(p, "cannot open %s: %s", file, errno(err))
		}
	}
	if !f.has("q") {
		_, _ = io.WriteString(p.Stdout, "Script done.\n")
	}
	if f.has("e") || f.has("c") {
		return status
	}
	return 0
}

// transcript keeps the first megabyte and loses the rest.
type transcript struct{ b *bytes.Buffer }

func (t *transcript) Write(p []byte) (int, error) {
	t.b.Write(p[:max(0, min(len(p), 1<<20-t.b.Len()))])
	return len(p), nil
}

// screen draws a full-screen program and reads its keys.
type screen struct {
	p          *shell.Proc
	in         *bufio.Reader
	cols, rows int
	last       []string
	restore    func()
}

func newScreen(p *shell.Proc) *screen {
	s := &screen{p: p, in: bufio.NewReaderSize(p.Stdin, 4096), restore: p.Terminal(true, false)}
	s.cols, s.rows = p.Size()
	s.cols, s.rows = max(20, min(s.cols, 500)), max(4, min(s.rows, 200))
	_, _ = io.WriteString(p.Stdout, "\x1b[?1049h\x1b[22;0;0t\x1b[H\x1b[2J")
	return s
}

func (s *screen) close() {
	_, _ = fmt.Fprintf(s.p.Stdout, "\x1b[%d;1H\x1b[K\x1b[?1049l\x1b[23;0;0t", s.rows)
	s.restore()
}

// draw shows the lines that changed and puts the cursor at x, y, from 0. It is false once nobody is looking.
func (s *screen) draw(lines []string, x, y int) bool {
	var b strings.Builder
	b.WriteString("\x1b[?25l")
	for i, l := range lines[:min(len(lines), s.rows)] {
		if i < len(s.last) && s.last[i] == l {
			continue
		}
		fmt.Fprintf(&b, "\x1b[%d;1H%s\x1b[m\x1b[K", i+1, l)
	}
	s.last = lines
	fmt.Fprintf(&b, "\x1b[%d;%dH\x1b[?25h", y+1, min(x, s.cols-1)+1)
	_, err := io.WriteString(s.p.Stdout, b.String())
	return err == nil
}

// Keys that are not a character.
const (
	keyUp = 0x110000 + iota
	keyDown
	keyRight
	keyLeft
	keyHome
	keyEnd
	keyPgUp
	keyPgDn
	keyDel
	keyNone
)

// key reads one key. Escape comes back at once: the rest of a cursor key, "[A", may arrive after it, and csi reads
// that when the next key is "[".
func (s *screen) key() (rune, error) {
	r, _, err := s.in.ReadRune()
	return r, err
}

func (s *screen) csi() (rune, error) {
	arg := ""
	for range 16 {
		b, err := s.in.ReadByte()
		if err != nil {
			return 0, err
		}
		if b >= '0' && b <= '?' {
			arg += string(rune(b))
			continue
		}
		switch b {
		case 'A':
			return keyUp, nil
		case 'B':
			return keyDown, nil
		case 'C':
			return keyRight, nil
		case 'D':
			return keyLeft, nil
		case 'H':
			return keyHome, nil
		case 'F':
			return keyEnd, nil
		case '~':
			switch arg {
			case "1", "7":
				return keyHome, nil
			case "4", "8":
				return keyEnd, nil
			case "5":
				return keyPgUp, nil
			case "6":
				return keyPgDn, nil
			case "3":
				return keyDel, nil
			}
		}
		break
	}
	return keyNone, nil
}

// cells is a line as a terminal shows it: tabs as spaces, control characters as ^X, bad UTF-8 as <ff>. It returns the
// part from column left that fits, and the column byte at falls in.
func cells(line string, at, left, width int) (string, int) {
	var b strings.Builder
	col, where := 0, -1
	for i := 0; i < len(line) && (col < left+width || i <= at); {
		if i >= at && where < 0 {
			where = col
		}
		r, n := utf8.DecodeRuneInString(line[i:])
		s := string(r)
		switch {
		case r == '\t':
			s = strings.Repeat(" ", 8-col%8)
		case r < 32 || r == 127:
			s = "^" + string(r^64)
		case r == utf8.RuneError && n == 1:
			s = fmt.Sprintf("<%02x>", line[i])
		case r >= 0x80 && r < 0xa0:
			s = fmt.Sprintf("<%02x>", r)
		}
		for _, c := range s {
			if col >= left && col < left+width {
				b.WriteRune(c)
			}
			col++
		}
		i += n
	}
	if where < 0 {
		where = col
	}
	return b.String(), where
}

func less(ctx context.Context, p *shell.Proc) int { return pager(ctx, p, false) }
func more(ctx context.Context, p *shell.Proc) int { return pager(ctx, p, true) }

func pager(ctx context.Context, p *shell.Proc, isMore bool) int {
	f, st := parse(p, "e E F g G i I m M n N q Q r R s S X K w W a f d l c p u h: j: k: o: P: t: x: y: z: b: D: ,quit-if-one-screen ,RAW-CONTROL-CHARS ,no-init ,chop-long-lines ,mouse V", 1)
	if f == nil {
		return st
	}
	if f.has("V") {
		_, _ = io.WriteString(p.Stdout, "less 590 (GNU regular expressions)\nCopyright (C) 1984-2021  Mark Nudelman\n")
		return 0
	}
	names := f.args
	if len(names) == 0 {
		if p.IsTTY(0) {
			if isMore {
				errf(p, "bad usage\nTry '%s --help' for more information.", p.Name)
			} else {
				_, _ = io.WriteString(p.Stdout, "Missing filename (\"less --help\" for help)\n")
			}
			return 1
		}
		names = []string{"-"}
	}
	var text []byte
	status := 0
	for _, n := range names {
		if isDir(p, n) {
			if isMore {
				_, _ = fmt.Fprintf(p.Stdout, "\n*** %s: directory ***\n\n", n)
			} else {
				warn(p, "%s is a directory", n)
				status = 1
			}
			continue
		}
		b, err := slurpFile(ctx, p, n)
		if err != nil && len(b) == 0 {
			if isMore {
				warn(p, "more: cannot open %s: %s", n, errno(err))
			} else {
				warn(p, "%s: %s", n, errno(err))
			}
			status = 1
			continue
		}
		if len(text)+len(b) <= maxSlurp {
			text = append(text, b...)
		}
	}
	_, rows := p.Size()
	lines := splitKeep(text)
	if len(lines) == 0 && status != 0 {
		return status
	}
	if !p.IsTTY(1) || !p.IsTTY(0) || isMore && len(lines) < rows || f.has("F", "quit-if-one-screen") && len(lines) < rows {
		_, _ = p.Stdout.Write(text)
		return status
	}
	name := names[0]
	if isMore {
		return pageMore(ctx, p, lines, len(text), rows)
	}
	s := newScreen(p)
	defer s.close()
	top, left, find, typed, colon := 0, 0, "", "", rune(0)
	page := s.rows - 1
	note, first, esc := "", true, false
	for ctx.Err() == nil {
		top = max(0, min(top, len(lines)-page))
		view := make([]string, 0, s.rows)
		for i := range page {
			if top+i < len(lines) {
				l, _ := cells(strings.TrimSuffix(string(lines[top+i]), "\n"), 0, left, s.cols)
				view = append(view, l)
			} else {
				view = append(view, "~")
			}
		}
		bar := ":"
		switch {
		case colon != 0:
			bar = string(colon) + typed
		case note != "":
			bar = "\x1b[7m" + note
		case top+page >= len(lines) && first:
			bar = "\x1b[7m" + name + " (END)"
		case top+page >= len(lines):
			bar = "\x1b[7m(END)"
		case first:
			bar = "\x1b[7m" + name
		}
		if !s.draw(append(view, bar), len(strings.TrimPrefix(bar, "\x1b[7m")), page) {
			break
		}
		k, err := s.key()
		if err != nil {
			break
		}
		if esc && k == '[' {
			if k, err = s.csi(); err != nil {
				break
			}
		}
		esc = k == 27
		note, first = "", false
		if colon != 0 {
			switch {
			case k == '\n' || k == '\r':
				if colon == ':' {
					if typed == "q" {
						return status
					}
				} else if typed != "" {
					find = typed
				}
				switch colon {
				case '/':
					top, note = search(lines, find, top+1, 1, top)
				case '?':
					top, note = search(lines, find, top-1, -1, top)
				}
				colon, typed = 0, ""
			case k == 127 || k == 8:
				if typed == "" {
					colon = 0
				} else {
					_, n := utf8.DecodeLastRuneInString(typed)
					typed = typed[:len(typed)-n]
				}
			case k == 27:
				colon, typed = 0, ""
			case k >= 32 && len(typed) < 200:
				typed += string(k)
			}
			continue
		}
		switch k {
		case 'q', 'Q':
			return status
		case ' ', 'f', 6, 22, keyPgDn, 'z':
			top += page
		case 'b', 2, keyPgUp, 'w':
			top -= page
		case 'd', 4:
			top += page / 2
		case 'u', 21:
			top -= page / 2
		case '\n', '\r', 'j', 'e', 5, 14, keyDown:
			top++
		case 'k', 'y', 25, 16, keyUp:
			top--
		case 'g', '<', keyHome, 'p':
			top = 0
		case 'G', '>', keyEnd:
			top = len(lines)
		case keyRight:
			left += s.cols / 2
		case keyLeft:
			left = max(0, left-s.cols/2)
		case '/', '?', ':':
			colon = k
		case 'n':
			top, note = search(lines, find, top+1, 1, top)
		case 'N':
			top, note = search(lines, find, top-1, -1, top)
		case '=':
			note = fmt.Sprintf("%s lines %d-%d/%d", name, top+1, min(top+page, len(lines)), len(lines))
		case 'h', 'H':
			note = "HELP -- Press q to quit, SPACE for the next page, / to search"
		case 'v', 27, keyNone:
		default:
			_, _ = io.WriteString(p.Stdout, "\a")
		}
	}
	return status
}

func search(lines [][]byte, find string, from, step, stay int) (int, string) {
	if find == "" {
		return stay, "No previous regular expression"
	}
	for i := from; i >= 0 && i < len(lines); i += step {
		if bytes.Contains(lines[i], []byte(find)) {
			return i, ""
		}
	}
	return stay, "Pattern not found  (press RETURN)"
}

func pageMore(ctx context.Context, p *shell.Proc, lines [][]byte, size, rows int) int {
	defer p.Terminal(true, false)()
	o := stdout(p)
	defer o.flush()
	at, seen, n := 0, 0, rows-1
	for ctx.Err() == nil && o.ok {
		for ; n > 0 && at < len(lines); n-- {
			o.w(lines[at])
			seen += len(lines[at])
			at++
		}
		if at >= len(lines) {
			return 0
		}
		o.f("\x1b[7m--More--(%d%%)\x1b[27m", seen*100/max(size, 1))
		o.flush()
		var k [1]byte
		if _, err := p.Stdin.Read(k[:]); err != nil {
			break
		}
		o.s("\r\x1b[K")
		switch k[0] {
		case ' ', 'f':
			n = rows - 1
		case '\n', '\r', 'j':
			n = 1
		case 'd', 4:
			n = rows / 2
		case 'q', 'Q':
			return 0
		}
	}
	return 0
}
