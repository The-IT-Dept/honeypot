package shell

import (
	"context"
	"errors"
	"path"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"mvdan.cc/sh/v3/syntax"

	"github.com/the-it-dept/honeypot/internal/vfs"
)

const (
	defaultPS1  = `\[\e]0;\u@\h: \w\a\]\u@\h:\w\$ `
	maxHistory  = 1000    // HISTSIZE
	maxHistFile = 2000    // lines read from the file
	maxHistSize = 4 << 20 // bytes kept
)

// prompting makes r a shell that shows prompts. It comes before the startup files, which look for it.
func (r *runner) prompting() {
	r.mode = modePrompt
	r.opts.interactive, r.opts.expandAlias = true, true
	if r.dash {
		r.setVar("PS1", map[bool]string{true: "# ", false: "$ "}[r.sys.User.UID == 0])
		r.setVar("PS2", "> ")
		return
	}
	for k, v := range map[string]string{"PS1": defaultPS1, "PS2": "> ", "HISTFILE": r.getVar("HOME") + "/.bash_history",
		"HISTSIZE": "1000", "HISTFILESIZE": "2000"} {
		if r.getVar(k) == "" {
			r.setVar(k, v)
		}
	}
}

// startup runs the files bash reads as it starts.
func (r *runner) startup(ctx context.Context, login bool) {
	home := r.getVar("HOME")
	files := []string{"/etc/bash.bashrc", home + "/.bashrc"}
	if login {
		files = []string{"/etc/profile"}
		for _, f := range []string{".bash_profile", ".bash_login", ".profile"} {
			if _, err := r.sys.FS.Stat(home + "/" + f); err == nil && !r.dash {
				files = append(files, home+"/"+f)
				break
			}
		}
		if r.dash {
			files = append(files, home+"/.profile")
		}
	}
	line := r.line
	r.starting = true
	for _, f := range files {
		if i, err := r.sys.FS.Stat(f); err != nil || !i.Mode.IsRegular() || r.stopped(ctx) {
			continue
		}
		r.status = source("source")(r, ctx, []string{f})
		if r.flow == flowDiscard {
			r.flow = flowNone
		}
	}
	r.starting = false
	r.line, r.status = line, 0
}

// aside runs something of the shell's own between commands, leaving $? as it was.
func (r *runner) aside(ctx context.Context, f func(context.Context)) {
	st, pipes, line := r.status, r.pipes, r.line
	r.sh.line(ctx, r, "", f)
	r.status, r.pipes, r.line = st, pipes, line
}

// interact is a shell at a terminal: it prompts, and runs each command under its own budget with its own record. A
// shell started inside another, such as sudo -i, does the same, off the clock of the line that started it.
func (r *runner) interact(ctx context.Context, login bool) {
	r.prompting()
	if old := r.b; old != nil {
		defer func() { r.b = old }()
		defer old.idle()()
	}
	r.opts.login = r.opts.login || login
	if login {
		r.aside(ctx, func(ctx context.Context) { r.startup(ctx, true) })
	}
	defer r.openHistory()()
	g := gatherer{r: r}
	var lines []string // left from a paste or a multi-line entry
	for r.flow != flowExit && ctx.Err() == nil && !r.sh.lim.spent() {
		if len(lines) == 0 {
			line, end := r.nextTyped(ctx, g.buf.Len() > 0)
			switch end {
			case endGone:
				return
			case endInterrupt:
				g.take()
				r.status = 130
				continue
			case endEOF:
				if g.buf.Len() > 0 {
					r.entered(ctx, g.take())
					continue
				}
				if !r.dash {
					r.printErr(map[bool]string{true: "logout\n", false: "exit\n"}[r.opts.login])
				}
				r.exitTrapLine(ctx)
				return
			}
			if !r.dash && !r.opts.noBang {
				full, changed, bad := r.sh.bang(line)
				if bad != "" {
					r.errorf("%s: event not found", bad)
					continue
				}
				if line = full; changed {
					r.printErr(line + "\n")
				}
			}
			lines = strings.Split(line, "\n")
		}
		line := lines[0]
		lines = lines[1:]
		if g.add(line + "\n") {
			r.entered(ctx, g.take())
		}
	}
	r.exitTrapLine(ctx)
}

func (r *runner) exitTrapLine(ctx context.Context) {
	if r.traps["EXIT"] != "" {
		r.aside(ctx, r.exitTrap)
	}
}

// nextTyped shows the prompt and reads a line.
func (r *runner) nextTyped(ctx context.Context, more bool) (string, ending) {
	name := "PS1"
	if more {
		name = "PS2"
	} else if pc := r.getVar("PROMPT_COMMAND"); pc != "" && !r.dash {
		r.aside(ctx, func(ctx context.Context) { r.eval(ctx, pc) })
		if r.flow == flowExit {
			return "", endGone
		}
	}
	prompt := r.expandPrompt(ctx, r.getVar(name))
	if !r.dash {
		return r.readCommand(ctx, prompt)
	}
	// dash leaves editing to the terminal.
	r.printErr(prompt)
	rctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	defer r.sh.tty.foreground(cancel)()
	line, eof := r.nextLine(rctx, r.sh.stdin)
	switch {
	case errors.Is(context.Cause(rctx), errInterrupt):
		r.printErr("\n")
		return "", endInterrupt
	case ctx.Err() != nil:
		return "", endGone
	case eof && line == "":
		return "", endEOF
	}
	return line, endLine
}

// entered runs a command that was typed.
func (r *runner) entered(ctx context.Context, src string) {
	if strings.TrimSpace(src) == "" {
		return
	}
	if !r.dash {
		r.keep(src)
	}
	r.line = 0
	r.sh.line(ctx, r, src, func(ctx context.Context) { r.program(ctx, src) })
}

// expandPrompt turns PS1 into what is printed.
func (r *runner) expandPrompt(ctx context.Context, ps string) string {
	out := ps
	if !r.dash {
		out = r.promptEscapes(ps)
	}
	if !strings.ContainsAny(out, "$`\\") {
		return out
	}
	r.aside(ctx, func(ctx context.Context) {
		w, err := syntax.NewParser().Document(strings.NewReader(encodeRaw(out)))
		if err != nil {
			return
		}
		if s, ok := r.document(ctx, w); ok {
			out = decodeRaw(s)
		}
		if r.flow == flowDiscard {
			r.flow = flowNone
		}
	})
	return out[:min(len(out), 64<<10)]
}

// promptEscapes does \u, \w and the rest. What they stand for is quoted, so that a directory called $(x) is not run.
func (r *runner) promptEscapes(ps string) string {
	q := strings.NewReplacer("$", `\$`, "`", "\\`", `\`, `\\`)
	host := r.sys.Deps.Machine.Hostname
	now := r.sys.Now()
	var b strings.Builder
	for i := 0; i < len(ps); i++ {
		if ps[i] != '\\' || i+1 == len(ps) {
			b.WriteByte(ps[i])
			continue
		}
		i++
		dir := r.tilde(r.dir)
		switch c := ps[i]; c {
		case 'u':
			b.WriteString(q.Replace(r.sys.User.Name))
		case 'h':
			h, _, _ := strings.Cut(host, ".")
			b.WriteString(q.Replace(h))
		case 'H':
			b.WriteString(q.Replace(host))
		case 'w':
			b.WriteString(q.Replace(dir))
		case 'W':
			if dir != "/" && dir != "~" {
				dir = path.Base(dir)
			}
			b.WriteString(q.Replace(dir))
		case '$':
			b.WriteString(map[bool]string{true: "#", false: `\$`}[r.sys.User.UID == 0])
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		case 'a':
			b.WriteByte('\a')
		case 'e':
			b.WriteByte(27)
		case '[', ']':
		case 't':
			b.WriteString(now.Format("15:04:05"))
		case 'T':
			b.WriteString(now.Format("03:04:05"))
		case '@':
			b.WriteString(now.Format("03:04 PM"))
		case 'A':
			b.WriteString(now.Format("15:04"))
		case 'd':
			b.WriteString(now.Format("Mon Jan 02"))
		case 'D':
			if f, ok := strings.CutPrefix(ps[i+1:], "{"); ok {
				if f, _, ok = strings.Cut(f, "}"); ok {
					i += len(f) + 2
					b.WriteString(q.Replace(strftime(or(f, "%X"), now)))
				}
			}
		case 's':
			b.WriteString(q.Replace(strings.TrimPrefix(path.Base(r.name), "-")))
		case 'v':
			b.WriteString("5.2")
		case 'V':
			b.WriteString("5.2.21")
		case 'j':
			b.WriteString(strconv.Itoa(len(r.jobs.all())))
		case 'l':
			b.WriteString(path.Base(or(r.sys.TTY, "tty")))
		case '!', '#':
			r.sh.mu.Lock()
			n := len(r.sh.history) + 1
			r.sh.mu.Unlock()
			b.WriteString(strconv.Itoa(n))
		case '\\':
			b.WriteString(`\\`)
		case '0', '1', '2', '3', '4', '5', '6', '7':
			n, j := 0, i
			for j < len(ps) && j < i+3 && ps[j] >= '0' && ps[j] <= '7' {
				n = n*8 + int(ps[j]-'0')
				j++
			}
			i = j - 1
			b.WriteByte(byte(n))
		default:
			b.WriteString(`\\`)
			b.WriteByte(c)
		}
	}
	return b.String()
}

// historyFile is where the history is kept, or "" when the attacker turned that off.
func (r *runner) historyFile() string {
	f := r.getVar("HISTFILE")
	if f == "" || strings.HasPrefix(f, "/dev/") {
		return ""
	}
	return vfs.Abs(r.dir, f)
}

// openHistory reads the history file. The function it returns appends what was typed since, and gives an outer shell
// its own history back.
func (r *runner) openHistory() func() {
	if r.dash {
		return func() {}
	}
	s := r.sh
	s.mu.Lock()
	old, saved, nosave := s.history, s.saved, s.nosave
	s.history, s.saved, s.nosave = nil, 0, false
	s.mu.Unlock()
	if f := r.historyFile(); f != "" {
		if b, err := r.sys.FS.ReadFile(f); err == nil {
			b = b[max(0, len(b)-maxHistSize):]
			l := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
			for _, h := range l[max(0, len(l)-maxHistFile):] {
				if h != "" && (h[0] != '#' || atoi(h[1:]) == 0) { // HISTTIMEFORMAT's times
					s.remember(h)
				}
			}
		}
	}
	s.mu.Lock()
	s.saved = len(s.history)
	s.mu.Unlock()
	return func() {
		r.saveHistory()
		s.mu.Lock()
		s.history, s.saved, s.nosave = old, saved, nosave
		s.mu.Unlock()
	}
}

func (r *runner) saveHistory() {
	s, f := r.sh, r.historyFile()
	s.mu.Lock()
	fresh := slices.Clone(s.history[min(s.saved, len(s.history)):])
	skip := s.nosave || f == "" || len(fresh) == 0
	s.saved = len(s.history)
	s.mu.Unlock()
	if !skip {
		_ = r.sys.FS.AppendFile(f, []byte(strings.Join(fresh, "\n")+"\n"), 0o600)
	}
}

// remember adds an entry to the history.
func (s *Shell) remember(line string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.history = append(s.history, line)
	size, from := 0, len(s.history)
	for from > 0 && len(s.history)-from < maxHistory && size+len(s.history[from-1]) <= maxHistSize {
		from--
		size += len(s.history[from])
	}
	if from > 0 {
		s.history = slices.Clone(s.history[from:])
		s.saved = max(0, s.saved-from)
	}
}

// keep puts a typed command in the history, minding HISTCONTROL.
func (r *runner) keep(src string) {
	if r.opts.noHistory {
		return
	}
	src = strings.TrimRight(src, "\n")
	c := r.getVar("HISTCONTROL")
	if (strings.Contains(c, "ignorespace") || strings.Contains(c, "ignoreboth")) && strings.HasPrefix(src, " ") {
		return
	}
	r.sh.mu.Lock()
	n := len(r.sh.history)
	dup := n > 0 && r.sh.history[n-1] == src
	r.sh.mu.Unlock()
	if dup && (strings.Contains(c, "ignoredups") || strings.Contains(c, "ignoreboth")) {
		return
	}
	r.sh.remember(joinLines(src))
}

// joinLines makes one line of a command typed over several, where that means the same.
func joinLines(src string) string {
	if !strings.Contains(src, "\n") || strings.Contains(src, "<<") || strings.ContainsAny(src, `'"`) || strings.Contains(src, "\\\n") {
		return src
	}
	var b strings.Builder
	for l := range strings.SplitSeq(src, "\n") {
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		if s := b.String(); s != "" {
			w := s[strings.LastIndexByte(s, ' ')+1:]
			if strings.HasSuffix(s, "&") || strings.HasSuffix(s, "|") || strings.HasSuffix(s, ";") || strings.HasSuffix(s, "(") ||
				slices.Contains([]string{"do", "then", "else", "{", "in"}, w) {
				b.WriteByte(' ')
			} else {
				b.WriteString("; ")
			}
		}
		b.WriteString(l)
	}
	return b.String()
}

// bang does history expansion: !!, !$, !n, !-n, !text, !?text? and ^old^new. bad is a reference that found nothing.
func (s *Shell) bang(line string) (out string, changed bool, bad string) {
	if !strings.ContainsAny(line, "!^") {
		return line, false, ""
	}
	s.mu.Lock()
	h := s.history
	s.mu.Unlock()
	last := ""
	if len(h) > 0 {
		last = h[len(h)-1]
	}
	if f := strings.SplitN(line, "^", 4); line[0] == '^' && len(f) > 2 && f[1] != "" {
		if !strings.Contains(last, f[1]) {
			return line, false, ":s" + line
		}
		return strings.Replace(last, f[1], f[2], 1), true, ""
	}
	var b strings.Builder
	single, double := false, false
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case c == '\\' && !single && i+1 < len(line):
			b.WriteString(line[i : i+2])
			i++
			continue
		case c == '\'' && !double:
			single = !single
		case c == '"' && !single:
			double = !double
		}
		if c != '!' || single || i+1 == len(line) || strings.IndexByte(" \t\n=(\r", line[i+1]) >= 0 || double && line[i+1] == '"' ||
			i > 0 && (line[i-1] == '$' || line[i-1] == '{' || line[i-1] == '[') {
			b.WriteByte(c)
			continue
		}
		rest := line[i+1:]
		n, text, ok := 1, last, len(h) > 0
		word := func(k int) {
			w := strings.Fields(last)
			switch {
			case len(w) == 0:
				ok = false
			case k < 0:
				text = w[len(w)-1]
			case k < len(w):
				text = w[k]
			default:
				ok = false
			}
		}
		switch d := rest[0]; {
		case d == '!':
			switch {
			case strings.HasPrefix(rest, "!:$"), strings.HasPrefix(rest, "!:^"), strings.HasPrefix(rest, "!:*"):
				rest, i = rest[2:], i+2
				return s.bang(line[:i-2] + "!" + rest)
			}
		case d == '$':
			word(-1)
		case d == '^':
			word(1)
		case d == '*':
			_, text, _ = strings.Cut(last, " ")
		case d == '-' || d >= '0' && d <= '9':
			for n < len(rest) && rest[n] >= '0' && rest[n] <= '9' {
				n++
			}
			k := atoi(strings.TrimPrefix(rest[:n], "-"))
			if d == '-' {
				k = len(h) + 1 - k
			}
			if ok = k >= 1 && k <= len(h); ok {
				text = h[k-1]
			}
		default:
			inside := d == '?'
			if inside {
				rest = rest[1:]
				i++
			}
			if n = strings.IndexAny(rest, " \t\n;&|()<>\"'?:"); n < 0 {
				n = len(rest)
			}
			want := rest[:n]
			if ok = false; want != "" {
				for j := len(h) - 1; j >= 0 && !ok; j-- {
					if strings.HasPrefix(h[j], want) || inside && strings.Contains(h[j], want) {
						text, ok = h[j], true
					}
				}
			}
			if inside && n < len(rest) && rest[n] == '?' {
				i++
			}
			if n == 0 {
				b.WriteByte('!')
				continue
			}
		}
		if !ok {
			return line, false, "!" + rest[:n]
		}
		if b.Len()+len(text) > maxEdit {
			return line, false, "!" + rest[:n]
		}
		b.WriteString(text)
		changed = true
		i += n
	}
	return b.String(), changed, ""
}

// commandNames are the words that can start a command.
func (r *runner) commandNames() []string {
	set := map[string]bool{}
	for k := range builtins {
		set[k] = true
	}
	for _, k := range keywords {
		set[k] = true
	}
	for k := range r.funcs {
		set[k] = true
	}
	for k := range r.aliases {
		set[k] = true
	}
	for i, d := range strings.Split(r.getVar("PATH"), ":") {
		if i == 64 {
			break
		}
		l, _ := r.sys.FS.ReadDir(vfs.Abs(r.dir, d))
		for _, f := range l {
			if !f.Mode.IsDir() && r.sys.FS.CanExec(f.Path) {
				set[f.Name] = true
			}
		}
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// fileNames lists the paths that begin with prefix, directories with a slash at the end.
func (r *runner) fileNames(prefix string, dirsOnly bool) []string {
	dir, name := path.Split(prefix)
	at := dir
	if rest, ok := strings.CutPrefix(dir, "~/"); ok {
		at = r.getVar("HOME") + "/" + rest
	}
	l, err := r.sys.FS.ReadDir(vfs.Abs(r.dir, at))
	if err != nil {
		return nil
	}
	var out []string
	for _, f := range l {
		if !strings.HasPrefix(f.Name, name) || name == "" && strings.HasPrefix(f.Name, ".") {
			continue
		}
		isDir := f.Mode.IsDir()
		if i, err := r.sys.FS.Stat(f.Path); err == nil {
			isDir = i.Mode.IsDir()
		}
		switch {
		case isDir:
			out = append(out, dir+f.Name+"/")
		case !dirsOnly:
			out = append(out, dir+f.Name)
		}
	}
	slices.Sort(out)
	return out
}

// complete is Tab.
func (e *editor) complete() {
	e.tabs++
	e.refresh()
	line := e.buf[:e.pos]
	from, quoted := 0, rune(0)
	for i := 0; i < len(line); i++ {
		switch c := line[i]; {
		case c == '\\' && quoted != '\'':
			i++
		case quoted != 0:
			if c == quoted {
				quoted = 0
			}
		case c == '"' || c == '\'':
			quoted = c
			from = i + 1
		case strings.ContainsRune(" \t\n;&|(<>=`", c):
			from = i + 1
		}
	}
	from = min(from, len(line))
	word := string(line[from:])
	if quoted == 0 {
		word = strings.ReplaceAll(word, `\`, "")
	}
	word = decodeRaw(word)
	before := strings.TrimRight(string(line[:from]), " \t")
	first := before == "" || strings.ContainsAny(before[len(before)-1:], ";&|(`\n") || strings.HasSuffix(before, "sudo")
	var all []string
	switch {
	case strings.HasPrefix(word, "$"):
		for k := range (environ{r: e.r}).Each {
			if strings.HasPrefix(k, word[1:]) {
				all = append(all, "$"+k)
			}
		}
	case first && !strings.Contains(word, "/"):
		for _, c := range e.r.commandNames() {
			if strings.HasPrefix(c, word) {
				all = append(all, c)
			}
		}
	default:
		all = e.r.fileNames(word, before == "cd" || strings.HasSuffix(before, " cd"))
	}
	slices.Sort(all)
	all = slices.Compact(all)
	if len(all) == 0 {
		e.bell()
		return
	}
	same := all[0]
	for _, s := range all[1:] {
		for !strings.HasPrefix(s, same) {
			_, n := utf8.DecodeLastRuneInString(same)
			same = same[:len(same)-n]
		}
	}
	if len(same) > len(word) {
		add := same
		if quoted == 0 && !strings.HasPrefix(same, "$") {
			add = escapeWord(same)
		}
		e.buf = slices.Concat(e.buf[:from], []rune(encodeRaw(add)), e.buf[e.pos:])
		e.pos, e.stale = from+utf8.RuneCountInString(encodeRaw(add)), true
	}
	switch {
	case len(all) == 1:
		e.tabs = 0
		if !strings.HasSuffix(same, "/") {
			if quoted != 0 {
				e.insert([]rune{quoted})
			}
			e.insert([]rune{' '})
		}
	case e.tabs == 1:
		e.bell()
	default:
		e.list(all)
	}
}

func escapeWord(s string) string {
	var b strings.Builder
	for i, c := range s {
		if strings.ContainsRune(" \t\n\\'\"`$&|;()<>*?[]{}!#", c) || c == '~' && i > 0 {
			b.WriteByte('\\')
		}
		b.WriteRune(c)
	}
	return b.String()
}

// list shows the possible completions under the line, then the line again.
func (e *editor) list(all []string) {
	pos := e.pos
	e.pos = len(e.buf)
	e.refresh()
	e.put("\n")
	show := true
	if len(all) > 100 {
		e.put("Display all " + strconv.Itoa(len(all)) + " possibilities? (y or n)")
		c, ok := e.key()
		show = ok && (c == 'y' || c == 'Y' || c == ' ' || c == '\t')
		e.put("\n")
	}
	if show {
		wide := 0
		for i, s := range all {
			if j := strings.LastIndexByte(strings.TrimSuffix(s, "/"), '/'); j >= 0 {
				s = s[j+1:]
			}
			all[i] = decodeRaw(strings.ToValidUTF8(s, "?"))
			wide = max(wide, promptWidth(s)+2)
		}
		n := max(1, e.cols()/wide)
		rows := (len(all) + n - 1) / n
		var b strings.Builder
		for y := range rows {
			for x := y; x < len(all); x += rows {
				b.WriteString(all[x])
				if x+rows < len(all) {
					b.WriteString(strings.Repeat(" ", max(0, wide-promptWidth(all[x]))))
				}
			}
			b.WriteByte('\n')
		}
		e.put(b.String())
	}
	e.show(e.prompt)
	e.shown, e.at, e.stale, e.pos = nil, 0, true, pos
}
