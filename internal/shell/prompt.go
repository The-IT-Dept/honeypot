package shell

import (
	"context"
	"errors"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/vfs"
)

const (
	ashPS1      = `\w \$ ` // busybox's
	defaultPS1  = `\[\e]0;\u@\h: \w\a\]\u@\h:\w\$ `
	maxHistory  = 1000    // HISTSIZE
	maxHistFile = 2000    // lines read from the file
	maxHistSize = 4 << 20 // bytes kept
)

// prompting makes r a shell that shows prompts. It comes before the startup files, which look for it. The prompt is the
// one that Ubuntu's set, unless they are not read.
func (r *runner) prompting(norc bool) {
	r.mode = modePrompt
	r.opts.interactive, r.opts.expandAlias = true, true
	r.opts.monitor = r.sh.tty != nil && r.fds[0] != nil && r.fds[0].tty != nil
	if r.proc != nil {
		r.proc.mu.Lock()
		r.proc.interrupt = func() {}
		r.proc.mu.Unlock()
	}
	if r.dash {
		if r.setVar("PS1", map[bool]string{true: "# ", false: "$ "}[r.sys.User.UID == 0]); r.ash {
			r.setVar("PS1", ashPS1)
		}
		r.setVar("PS2", "> ")
		return
	}
	ps1 := defaultPS1
	if norc {
		ps1 = `\s-\v\$ `
	}
	for k, v := range map[string]string{"PS1": ps1, "PS2": "> ", "HISTFILE": r.getVar("HOME") + "/.bash_history",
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
	if login {
		r.prompting(false)
	}
	if old := r.b; old != nil {
		defer func() { r.b = old }()
		defer old.idle()()
	}
	r.opts.login = r.opts.login || login
	if login {
		r.firstLocale(r.name)
		r.aside(ctx, func(ctx context.Context) { r.startup(ctx, true) })
	}
	defer r.openHistory()()
	g := gatherer{r: r}
	var lines []string // left from a paste or a multi-line entry
	for r.flow != flowExit && ctx.Err() == nil && !r.sh.lim.spent() {
		if len(lines) == 0 {
			line, end := r.nextTyped(ctx, g.buf.Len() > 0)
			for _, j := range r.jobs.all() {
				j.strike(false)
			}
			switch end {
			case endGone:
				return
			case endInterrupt:
				r.typed += strings.Count(g.take(), "\n") + 1
				r.status = 130
				if src := r.traps["INT"]; src != "" {
					r.aside(ctx, func(ctx context.Context) { r.trap(ctx, "INT", src) })
				}
				r.printErr("\n")
				continue
			case endEOF:
				if g.buf.Len() > 0 {
					document := g.until != ""
					if r.entered(ctx, g.take()); document || r.dash {
						continue
					}
				}
				r.entries++
				if !r.dash {
					r.printErr(map[bool]string{true: "logout\n", false: "exit\n"}[r.opts.login])
				}
				if r.lingering() {
					continue
				}
				r.exitTrapLine(ctx)
				return
			}
			if !r.dash && !r.opts.noBang {
				x := r.bang(line)
				if x.bad != "" {
					r.errorf("%s", x.bad)
					r.typed++
					continue
				}
				if line = x.line; x.changed {
					r.printErr(line + "\n")
				}
				if x.printOnly {
					r.keep(line)
					continue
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

// lingering warns once that jobs are stopped, instead of leaving them.
func (r *runner) lingering() bool {
	if r.warned >= r.entries-1 && r.warned > 0 || !slices.ContainsFunc(r.jobs.all(), func(j *job) bool { return j.stopped() && !j.ended() }) {
		return false
	}
	if r.warned = r.entries; r.dash {
		r.printErr("\nYou have stopped jobs.\n")
	} else {
		r.printErr("There are stopped jobs.\n")
	}
	return true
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
		r.aside(ctx, func(ctx context.Context) { r.eval(ctx, pc, "PROMPT_COMMAND") })
		if r.flow == flowExit {
			return "", endGone
		}
	}
	in := r.fds[0]
	editing := !r.dash && in != nil && in.tty != nil
	prompt := r.expandPrompt(ctx, r.getVar(name), editing)
	if in == nil {
		return "", endGone
	}
	if editing {
		return r.readCommand(ctx, prompt)
	}
	// dash leaves editing to the terminal, and bash -i cannot edit what comes from a socket.
	r.printErr(prompt)
	rctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	if in.tty != nil {
		defer in.tty.foreground(func(sig int) {
			if sig == sigINT {
				cancel(errInterrupt)
			}
		})()
	}
	line, eof := r.nextLine(rctx, in)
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
	line := r.typed + 1
	r.typed += strings.Count(src, "\n")
	if strings.TrimSpace(src) == "" {
		return
	}
	if !r.dash {
		r.keep(src)
	}
	r.entries++
	r.sh.line(ctx, r, src, func(ctx context.Context) { r.program(ctx, src, line) })
}

// maxPrompt is how much of a prompt is shown.
const maxPrompt = 64 << 10

// expandPrompt turns PS1 into what is printed. For the line editor what is in \[ \] goes between \x01 and \x02, and a
// line feed has its carriage return.
func (r *runner) expandPrompt(ctx context.Context, ps string, editing bool) string {
	out := ps
	if !r.dash || r.ash {
		out = r.promptEscapes(ps, editing)
	}
	if !strings.ContainsAny(out, "$`\\") {
		return out
	}
	r.aside(ctx, func(ctx context.Context) {
		if s, ok := r.document(ctx, out); ok {
			out = s
		}
		if r.flow == flowDiscard {
			r.flow = flowNone
		}
	})
	return out[:min(len(out), maxPrompt)]
}

// promptEscapes does \u, \w and the rest. What they stand for is quoted, so that a directory called $(x) is not run.
func (r *runner) promptEscapes(ps string, editing bool) string {
	q := strings.NewReplacer("$", `\$`, "`", "\\`", `\`, `\\`)
	host := r.sys.Deps.Nodename()
	now := r.sys.Now()
	var b strings.Builder
	for i := 0; i < len(ps) && b.Len() < maxPrompt; i++ { // \w is two bytes, and what it stands for may be four thousand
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
			if editing {
				b.WriteByte('\r')
			}
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		case 'a':
			b.WriteByte('\a')
		case 'e':
			b.WriteByte(27)
		case '[', ']':
			if editing {
				b.WriteByte(map[byte]byte{'[': 1, ']': 2}[c])
			}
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
	old, times, saved, nosave := s.history, s.times, s.saved, s.nosave
	s.history, s.times, s.saved, s.nosave = nil, nil, 0, false
	s.mu.Unlock()
	if f := r.historyFile(); f != "" {
		if b, err := r.sys.FS.ReadFile(f); err == nil {
			r.readHistory(b)
		}
	}
	s.mu.Lock()
	s.saved = len(s.history)
	s.mu.Unlock()
	return func() {
		r.saveHistory(r.historyFile())
		s.mu.Lock()
		s.history, s.times, s.saved, s.nosave = old, times, saved, nosave
		s.mu.Unlock()
	}
}

// saveHistory appends what was typed since the last time to a file.
func (r *runner) saveHistory(f string) {
	s := r.sh
	stamped := r.get("HISTTIMEFORMAT").Set
	var b strings.Builder
	s.mu.Lock()
	for i := min(s.saved, len(s.history)); i < len(s.history); i++ {
		if stamped {
			b.WriteString("#" + strconv.FormatInt(s.times[i].Unix(), 10) + "\n")
		}
		b.WriteString(s.history[i] + "\n")
	}
	skip := s.nosave || f == "" || b.Len() == 0
	s.saved = len(s.history)
	s.mu.Unlock()
	if !skip {
		_ = r.sys.FS.AppendFile(f, []byte(b.String()), 0o600)
	}
}

// forgetful has the history not saved: somebody did not want it to be.
func (s *Shell) forgetful() { s.mu.Lock(); s.nosave = true; s.mu.Unlock() }

// remember adds an entry to the history.
func (s *Shell) remember(line string, at time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.history, s.times = append(s.history, line), append(s.times, at)
	size, from := 0, len(s.history)
	for from > 0 && len(s.history)-from < maxHistory && size+len(s.history[from-1]) <= maxHistSize {
		from--
		size += len(s.history[from])
	}
	if from > 0 {
		s.history, s.times = slices.Clone(s.history[from:]), slices.Clone(s.times[from:])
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
	r.sh.remember(joinLines(src), r.sys.Now())
}

// joinLines makes one line of a command typed over several, where that means the same.
func joinLines(src string) string {
	src = strings.ReplaceAll(src, "\\\n", "")
	switch {
	case !strings.Contains(src, "\n") || strings.ContainsAny(src, `'"`):
		return src
	case strings.Contains(src, "<<"):
		return src + "\n"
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
	for _, f := range []string{".", ".."} {
		if name != "" && strings.HasPrefix(f, name) {
			out = append(out, dir+f+"/")
		}
	}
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
