package winshell

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"math/rand/v2"
	"path"
	"strconv"
	"strings"

	"github.com/the-it-dept/honeypot/internal/vfs"
)

// stdio is what a command reads and writes.
type stdio struct {
	in       io.Reader
	out, err io.Writer
}

// call is a running command.
type call struct {
	*frame
	stdio
	name string
	raw  string   // the arguments as typed
	args []string // split, without their quotes

	listed bool // it is in the process list already
}

// program is a command of either kind: part of cmd.exe, or an executable. It returns the exit code.
type program func(c *call) int

var (
	internal = map[string]program{} // cmd.exe's own
	programs = map[string]program{} // executables
)

// print writes text, making its line ends CR LF.
func (c *call) print(s string) { _, _ = io.WriteString(c.out, crlf(s)) }

// fail writes text to the error stream and returns 1.
func (c *call) fail(s string) int {
	_, _ = io.WriteString(c.err, crlf(s))
	return 1
}

func crlf(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\n", "\r\n")
}

// tick charges a step to the line.
func (s *Shell) tick() { s.b.tick(1) }

// batch is a .bat file, or a CALL :label inside one.
type batch struct {
	file  string
	args  []string // %0 to %9 and beyond
	lines []string
	at    int
	calls int
	saved []saved // SETLOCAL
}

type saved struct {
	env, names map[string]string
	size       int
	delayed    bool
	drive      byte
	dir        string
}

// runCmd runs a line of cmd.exe.
func (f *frame) runCmd(src string, io3 stdio) {
	n, err := parseCmd(f.percent(src))
	if err != nil {
		_, _ = io.WriteString(io3.err, err.Error()+"\r\n")
		f.code = 255
		return
	}
	f.exec(n, io3)
}

func (f *frame) exec(n node, o stdio) {
	f.tick()
	if f.quit || f.script != nil && f.script.at < 0 {
		return
	}
	switch n := n.(type) {
	case nil:
	case *seq:
		f.exec(n.l, o)
		if n.op == "&&" && f.code != 0 || n.op == "||" && f.code == 0 {
			return
		}
		f.exec(n.r, o)
	case *pipeNode:
		var b pipe
		c := f.child()
		c.script, c.loop, c.delayed, c.noEcho = f.script, f.loop, f.delayed, f.noEcho
		c.exec(n.l, stdio{o.in, &b, o.err})
		c.quit = false
		c.exec(n.r, stdio{&b.Buffer, o.out, o.err})
		f.code = c.code
	case *block:
		o, done, ok := f.redirect(n.redir, o)
		if ok {
			f.exec(n.body, o)
			done()
		}
	case *ifNode:
		if f.test(n) != n.not {
			f.exec(n.then, o)
		} else {
			f.exec(n.els, o)
		}
	case *forNode:
		f.each(n, o)
	case *simple:
		o, done, ok := f.redirect(n.redir, o)
		if ok {
			f.simple(f.late(n.text), o)
			done()
		}
	}
}

// pipe holds what a command writes for the next to read, up to a limit. Past it the writer is told the pipe has gone.
type pipe struct{ bytes.Buffer }

func (p *pipe) Write(b []byte) (int, error) {
	if p.Len()+len(b) > maxPipe {
		return 0, io.ErrClosedPipe
	}
	return p.Buffer.Write(b)
}

// charge is a writer that costs steps, for output that does not go to the client.
type charge struct {
	s *Shell
	w io.Writer
}

func (c charge) Write(p []byte) (int, error) { c.s.b.tick(1 + len(p)/4096); return c.w.Write(p) }

// redirect opens files for a command. done writes what they were given to the disk.
func (f *frame) redirect(rs []redir, o stdio) (_ stdio, done func(), ok bool) {
	type file struct {
		path string
		add  bool
		b    *pipe
	}
	var files []file
	fd := func(n int) *io.Writer {
		if n == 2 {
			return &o.err
		}
		return &o.out
	}
	for _, r := range rs {
		name := strings.Trim(f.late(r.file), `"`)
		switch r.op {
		case ">&":
			switch name {
			case "1":
				*fd(r.fd) = o.out
			case "2":
				*fd(r.fd) = o.err
			}
		case "<":
			if strings.EqualFold(name, "nul") {
				o.in = strings.NewReader("")
				continue
			}
			b, err := f.disk.Read(f.path(name))
			if err != nil {
				_, _ = io.WriteString(o.err, winError(err)+"\r\n")
				f.code = 1
				return o, nil, false
			}
			o.in = bytes.NewReader(b)
		default:
			if l := strings.ToLower(strings.TrimSuffix(name, ":")); l == "nul" || strings.HasSuffix(l, `\nul`) {
				*fd(r.fd) = charge{f.Shell, io.Discard}
				continue
			} else if l == "con" {
				continue
			}
			p, err := f.disk.Write(f.path(name), nil, r.op == ">>")
			if err != nil {
				_, _ = io.WriteString(o.err, winError(err)+"\r\n")
				f.code = 1
				return o, nil, false
			}
			b := &pipe{}
			files = append(files, file{p, r.op == ">>", b})
			*fd(r.fd) = charge{f.Shell, b}
		}
	}
	return o, func() {
		for _, x := range files {
			var err error
			if x.add {
				err = f.disk.fs.AppendFile(x.path, x.b.Bytes(), 0o644)
			} else {
				err = f.disk.fs.WriteFile(x.path, x.b.Bytes(), 0o644)
			}
			if err != nil {
				_, _ = io.WriteString(o.err, "There is not enough space on the disk.\r\n")
				f.code = 1
			}
			f.wroteFile(x.path, "command")
		}
	}, true
}

// winError is what cmd.exe says about err.
func winError(err error) string {
	switch {
	case errors.Is(err, errNoFile):
		return "The system cannot find the file specified."
	case errors.Is(err, errNoPath):
		return "The system cannot find the path specified."
	case errors.Is(err, errInUse):
		return "The process cannot access the file because it is being used by another process."
	case errors.Is(err, errName):
		return "The filename, directory name, or volume label syntax is incorrect."
	case errors.Is(err, errNetwork):
		return "The network path was not found."
	case errors.Is(err, fs.ErrPermission):
		return "Access is denied."
	case errors.Is(err, fs.ErrExist):
		return "Cannot create a file when that file already exists."
	case strings.Contains(err.Error(), "not empty"):
		return "The directory is not empty."
	}
	return "There is not enough space on the disk."
}

// path makes an argument an absolute Windows path. Shares of this machine become the directories they stand for.
func (f *frame) path(p string) string {
	p = strings.ReplaceAll(strings.Trim(p, `"`), "/", `\`)
	if strings.HasPrefix(p, `\\`) && !strings.HasPrefix(p, `\\?\`) && !strings.HasPrefix(p, `\\.\`) {
		part := strings.SplitN(p[2:], `\`, 3)
		if len(part) < 2 || !f.isMe(part[0]) {
			return "" // View.Find says the name is bad
		}
		root := ShareRoot(part[1])
		if len(part) == 3 && root != "" {
			root = strings.TrimSuffix(root, `\`) + `\` + part[2]
		}
		return root
	}
	p = strings.TrimPrefix(strings.TrimPrefix(p, `\\?\`), `\\.\`)
	if len(p) >= 2 && p[1] == ':' {
		d := p[0] &^ 0x20
		if len(p) == 2 || p[2] != '\\' {
			dir := f.dirs[d]
			if dir == "" {
				dir = string(d) + `:\`
			}
			p = strings.TrimSuffix(dir, `\`) + `\` + p[2:]
		}
		return clean(p)
	}
	if strings.HasPrefix(p, `\`) {
		return clean(string(f.drive) + ":" + p)
	}
	return clean(strings.TrimSuffix(f.cwd(), `\`) + `\` + p)
}

// isMe reports whether a host name or address means this machine.
func (s *Shell) isMe(name string) bool {
	n := strings.ToLower(strings.TrimSuffix(name, "."))
	return n == "localhost" || n == "." || strings.HasPrefix(n, "127.") || n == "::1" || n == strings.ToLower(s.m.WinHostname) || n == strings.ToLower(FQDN(s.m)) ||
		n == s.m.WinIP.String() || s.m.PublicIP.IsValid() && n == s.m.PublicIP.String()
}

// ShareRoot is the directory a share stands for, or "".
func ShareRoot(share string) string {
	switch strings.ToLower(share) {
	case "c$":
		return `C:\`
	case "d$":
		return `D:\`
	case "admin$":
		return `C:\Windows`
	case "data":
		return `D:\Projects`
	}
	return ""
}

// lookVar finds a variable, including the ones made when read.
func (f *frame) lookVar(k string) (string, bool) {
	if v, ok := f.env[strings.ToUpper(k)]; ok {
		return v, true
	}
	switch strings.ToUpper(k) {
	case "CD":
		return f.cwd(), true
	case "DATE":
		return f.now().Format("Mon 01/02/2006"), true
	case "TIME":
		return clock(f.now()), true
	case "RANDOM":
		return strconv.Itoa(rand.IntN(32768)), true //nolint:gosec // %RANDOM%
	case "ERRORLEVEL":
		return strconv.Itoa(f.code), true
	case "CMDEXTVERSION":
		return "2", true
	case "CMDCMDLINE":
		return `"C:\Windows\system32\cmd.exe"`, true
	}
	return "", false
}

// percent expands %VAR% and, in a batch file, its arguments.
func (f *frame) percent(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if b.Len() > maxText {
			panic(halt{errKilled})
		}
		if s[i] != '%' {
			b.WriteByte(s[i])
			continue
		}
		rest := s[i+1:]
		if f.script != nil {
			if strings.HasPrefix(rest, "%") {
				b.WriteByte('%')
				i++
				continue
			}
			if v, n, ok := f.argument(rest); ok {
				b.WriteString(v)
				i += n
				continue
			}
		}
		end := strings.IndexByte(rest, '%')
		nl := strings.IndexByte(rest, '\n')
		if end <= 0 || nl >= 0 && nl < end {
			if f.script == nil {
				b.WriteByte('%')
			}
			continue
		}
		v, ok := f.modified(rest[:end])
		if !ok {
			if f.script == nil {
				b.WriteByte('%')
				continue // what follows may still hold a variable
			}
			v = ""
		}
		b.WriteString(v)
		i += end + 1
	}
	return b.String()
}

// modified reads VAR, VAR:~from,count or VAR:old=new.
func (f *frame) modified(e string) (string, bool) {
	name, mod, has := strings.Cut(e, ":")
	v, ok := f.lookVar(name)
	if !ok || !has {
		return v, ok
	}
	if r, ok := strings.CutPrefix(mod, "~"); ok {
		a, n, count := strings.Cut(r, ",")
		from, err := strconv.Atoi(strings.TrimSpace(a))
		if err != nil && a != "" {
			return "", false
		}
		if from < 0 {
			from = max(0, len(v)+from)
		}
		v = v[min(from, len(v)):]
		if count {
			c, err := strconv.Atoi(strings.TrimSpace(n))
			if err != nil {
				return "", false
			}
			if c < 0 {
				c = max(0, len(v)+c)
			}
			v = v[:min(c, len(v))]
		}
		return v, true
	}
	old, repl, ok := strings.Cut(mod, "=")
	if !ok || old == "" {
		return "", false
	}
	if tail, ok := strings.CutPrefix(old, "*"); ok && tail != "" {
		if i := strings.Index(lower(v), lower(tail)); i >= 0 {
			v = repl + v[i+len(tail):]
		}
		return v, true
	}
	return replaceFold(v, old, repl), true
}

// lower is strings.ToLower for ASCII alone: the text keeps its length, so an index into one is good for the other.
func lower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c | 0x20
		}
	}
	return string(b)
}

// replaceFold is strings.ReplaceAll without regard to case, giving up at maxText.
func replaceFold(s, old, repl string) string {
	if old == "" {
		return s
	}
	low, o := lower(s), lower(old)
	var b strings.Builder
	for {
		i := strings.Index(low, o)
		if i < 0 || b.Len() > maxText {
			b.WriteString(s)
			return b.String()
		}
		b.WriteString(s[:i] + repl)
		s, low = s[i+len(o):], low[i+len(o):]
	}
}

// argument reads %1, %* or %~dp0 after its first percent sign, and says how much it took.
func (f *frame) argument(s string) (string, int, bool) {
	arg := func(c byte) string {
		if n := int(c - '0'); n < len(f.script.args) {
			return f.script.args[n]
		}
		return ""
	}
	switch {
	case s == "":
	case s[0] == '*':
		return strings.Join(f.script.args[min(1, len(f.script.args)):], " "), 1, true
	case s[0] >= '0' && s[0] <= '9':
		return arg(s[0]), 1, true
	case s[0] == '~':
		for i := 1; i < len(s) && i < 12; i++ {
			if s[i] >= '0' && s[i] <= '9' {
				v := arg(s[i])
				if s[i] == '0' {
					v = f.script.file
				}
				return f.parts(v, s[1:i]), i + 1, true
			}
			if strings.IndexByte("fdpnxsatz", s[i]|0x20) < 0 {
				break
			}
		}
	}
	return "", 0, false
}

// parts applies the letters of %~dpnx to a path.
func (f *frame) parts(v, letters string) string {
	v = strings.Trim(v, `"`)
	if letters == "" {
		return v
	}
	full := f.path(v)
	dir, name := splitPath(full)
	ext := ""
	if i := strings.LastIndexByte(name, '.'); i >= 0 {
		name, ext = name[:i], name[i:]
	}
	_, info, err := f.disk.Find(full)
	var out strings.Builder
	for _, c := range strings.ToLower(letters) {
		switch c {
		case 'f':
			out.WriteString(full)
		case 'd':
			out.WriteString(full[:min(2, len(full))])
		case 'p':
			if len(dir) > 2 {
				out.WriteString(strings.TrimSuffix(dir[2:], `\`) + `\`)
			}
		case 'n':
			out.WriteString(name)
		case 'x':
			out.WriteString(ext)
		case 'z':
			if err == nil {
				out.WriteString(strconv.FormatInt(info.Len(), 10))
			}
		case 't':
			if err == nil {
				out.WriteString(info.MTime.UTC().Format("01/02/2006 03:04 PM"))
			}
		case 'a':
			if err == nil {
				out.WriteString("--a--------")
			}
		}
	}
	return out.String()
}

// splitPath cuts a path before its last name. The directory of C:\x is C:\.
func splitPath(p string) (dir, name string) {
	i := strings.LastIndexByte(p, '\\')
	if i < 0 {
		return "", p
	}
	if dir = p[:i]; len(dir) == 2 {
		dir += `\`
	}
	return dir, p[i+1:]
}

// late does what is left until a command runs: FOR variables, then !VAR!.
func (f *frame) late(s string) string {
	if len(f.loop) > 0 && strings.Contains(s, "%") {
		var b strings.Builder
		for i := 0; i < len(s); i++ {
			if s[i] == '%' && i+1 < len(s) {
				if v, ok := f.loop[s[i+1]]; ok {
					b.WriteString(v)
					i++
					continue
				}
				if s[i+1] == '~' {
					j := i + 2
					for ; j < len(s) && j < i+12; j++ {
						// The variable is the last letter: %~nxi is n, x and then %i.
						if _, ok := f.loop[s[j]]; ok && (j+1 == len(s) || !isLetter(s[j+1]) || strings.IndexByte("fdpnxsatz", s[j]|0x20) < 0) {
							break
						}
						if strings.IndexByte("fdpnxsatz", s[j]|0x20) < 0 {
							j = len(s)
						}
					}
					if j < len(s) && j < i+12 {
						if v, ok := f.loop[s[j]]; ok {
							b.WriteString(f.parts(v, s[i+2:j]))
							i = j
							continue
						}
					}
				}
			}
			b.WriteByte(s[i])
			if b.Len() > maxText {
				panic(halt{errKilled})
			}
		}
		s = b.String()
	}
	if f.delayed && strings.Contains(s, "!") {
		var b strings.Builder
		for {
			i := strings.IndexByte(s, '!')
			if i < 0 {
				break
			}
			j := strings.IndexByte(s[i+1:], '!')
			if j < 0 {
				s = s[:i] + s[i+1:]
				break
			}
			v, _ := f.modified(s[i+1 : i+1+j])
			b.WriteString(s[:i] + v)
			s = s[i+j+2:]
			if b.Len() > maxText {
				panic(halt{errKilled})
			}
		}
		b.WriteString(s)
		s = b.String()
	}
	return s
}

func isLetter(c byte) bool { return c|0x20 >= 'a' && c|0x20 <= 'z' }

func (f *frame) test(n *ifNode) bool {
	a, b := f.late(n.a), f.late(n.b)
	switch n.op {
	case "exist":
		a = strings.Trim(a, `"`)
		if strings.ContainsAny(a, "*?") {
			return len(f.glob(a)) > 0
		}
		_, _, err := f.disk.Find(f.path(strings.TrimSuffix(a, `\nul`)))
		return err == nil
	case "defined":
		_, ok := f.lookVar(a)
		return ok
	case "errorlevel":
		v, _ := strconv.Atoi(a)
		return f.code >= v
	case "cmdextversion":
		v, _ := strconv.Atoi(a)
		return v <= 2
	case "==":
		return a == b || n.fold && strings.EqualFold(a, b)
	}
	x, e1 := strconv.ParseInt(a, 0, 64)
	y, e2 := strconv.ParseInt(b, 0, 64)
	cmp := 0
	switch {
	case e1 == nil && e2 == nil && x != y:
		cmp = 1
		if x < y {
			cmp = -1
		}
	case e1 != nil || e2 != nil:
		if n.fold {
			a, b = strings.ToLower(a), strings.ToLower(b)
		}
		cmp = strings.Compare(a, b)
	}
	switch n.op {
	case "equ":
		return cmp == 0
	case "neq":
		return cmp != 0
	case "lss":
		return cmp < 0
	case "leq":
		return cmp <= 0
	case "gtr":
		return cmp > 0
	}
	return cmp >= 0
}

// each runs a FOR loop.
func (f *frame) each(n *forNode, o stdio) {
	old := f.loop
	defer func() { f.loop = old }()
	set := f.late(n.set)
	do := func(vars map[byte]string) bool {
		f.tick()
		f.loop = map[byte]string{}
		for k, v := range old {
			f.loop[k] = v
		}
		for k, v := range vars {
			f.loop[k] = v
		}
		f.exec(n.body, o)
		return !f.quit && (f.script == nil || f.script.at >= 0)
	}
	one := func(v string) bool { return do(map[byte]string{n.name: v}) }
	switch n.kind {
	case 'l':
		v := [3]int{}
		for i, x := range strings.FieldsFunc(set, blank) {
			if i < 3 {
				v[i], _ = strconv.Atoi(x)
			}
		}
		for i := v[0]; v[1] >= 0 && i <= v[2] || v[1] < 0 && i >= v[2]; i += v[1] {
			if !one(strconv.Itoa(i)) {
				return
			}
		}
	case 'f':
		f.eachLine(n, set, o, do)
	default:
		dirs := []string{""}
		if n.kind == 'r' {
			root := f.path(n.opt)
			if n.opt == "" {
				root = f.cwd()
			}
			dirs = f.tree(root)
		}
		for _, d := range dirs {
			for _, w := range words(set) {
				if d != "" {
					w = strings.TrimSuffix(d, `\`) + `\` + strings.Trim(w, `"`)
				}
				if !strings.ContainsAny(w, "*?") {
					if !one(w) {
						return
					}
					continue
				}
				for _, m := range f.glob(strings.Trim(w, `"`)) {
					if m.info.Mode.IsDir() == (n.kind == 'd') && !one(m.shown) {
						return
					}
				}
			}
		}
	}
}

func blank(r rune) bool { return strings.ContainsRune(" \t,;=\r\n", r) }

// words splits at blanks outside quotes, keeping the quotes.
func words(s string) []string {
	var out []string
	start, quoted := -1, false
	for i, r := range s {
		if r == '"' {
			quoted = !quoted
		}
		if blank(r) && !quoted {
			if start >= 0 {
				out = append(out, s[start:i])
			}
			start = -1
		} else if start < 0 {
			start = i
		}
	}
	if start >= 0 {
		out = append(out, s[start:])
	}
	return out
}

func (f *frame) eachLine(n *forNode, set string, o stdio, do func(map[byte]string) bool) {
	delims, tokens, skip, eol, back := " \t", "1", 0, byte(';'), false
	opt := n.opt
	low := lower(opt)
	if i := strings.Index(low, "delims="); i >= 0 {
		delims = opt[i+7:]
		if j := strings.IndexByte(delims, ' '); j >= 0 && strings.Contains(delims[j:], "=") {
			delims = delims[:j]
		}
		low = low[:i] + low[i+7+len(delims):]
	}
	for _, w := range strings.Fields(low) {
		k, v, _ := strings.Cut(w, "=")
		switch k {
		case "tokens":
			tokens = v
		case "skip":
			skip, _ = strconv.Atoi(v)
		case "eol":
			eol = 0
			if v != "" {
				eol = v[0]
			}
		case "usebackq":
			back = true
		}
	}
	var text string
	quote := func(q string) bool { return len(set) > 1 && strings.HasPrefix(set, q) && strings.HasSuffix(set, q) }
	switch {
	case !back && quote("'") || back && quote("`"):
		var b pipe
		c := f.child()
		c.script, c.loop, c.delayed = f.script, f.loop, f.delayed
		if p, err := parseCmd(set[1 : len(set)-1]); err == nil {
			c.exec(p, stdio{o.in, &b, o.err})
		}
		text = b.String()
	case !back && quote(`"`) || back && quote("'"):
		text = set[1 : len(set)-1]
	default:
		for _, w := range words(set) {
			b, err := f.disk.Read(f.path(w))
			if err != nil {
				_, _ = io.WriteString(o.err, "The system cannot find the file "+strings.Trim(w, `"`)+".\r\n")
				f.code = 1
				return
			}
			text += string(b[:min(len(b), maxPipe)]) + "\n"
		}
	}
	want, rest := tokenList(tokens)
	for _, l := range strings.Split(text, "\n") {
		f.tick()
		l = strings.TrimSuffix(l, "\r")
		if skip > 0 {
			skip--
			continue
		}
		if l == "" || eol != 0 && l[0] == eol {
			continue
		}
		vars, name := map[byte]string{}, n.name
		var parts []string
		left := l
		most := 0
		for _, w := range want {
			most = max(most, w)
		}
		for len(parts) < most {
			left = strings.TrimLeft(left, delims)
			if left == "" {
				break
			}
			i := strings.IndexAny(left, delims)
			if i < 0 || delims == "" {
				i = len(left)
			}
			parts = append(parts, left[:i])
			left = left[i:]
		}
		if len(want) > 0 && len(parts) == 0 && !rest {
			continue
		}
		for _, w := range want {
			vars[name] = ""
			if w <= len(parts) {
				vars[name] = parts[w-1]
			}
			name++
		}
		if rest {
			vars[name] = strings.TrimLeft(left, delims)
		}
		if !do(vars) {
			return
		}
	}
}

// tokenList reads "1,3-5,*".
func tokenList(s string) (want []int, rest bool) {
	if strings.HasSuffix(s, "*") {
		rest = true
		s = strings.TrimSuffix(s, "*")
	}
	for _, w := range strings.Split(s, ",") {
		a, b, ok := strings.Cut(w, "-")
		x, err := strconv.Atoi(a)
		if err != nil || x < 1 || x > 31 {
			continue
		}
		y := x
		if ok {
			y, _ = strconv.Atoi(b)
		}
		for ; x <= min(y, 31) && len(want) < 31; x++ {
			want = append(want, x)
		}
	}
	return want, rest
}

// simple runs one command.
func (f *frame) simple(text string, o stdio) {
	text = strings.TrimLeft(text, " \t,;=")
	if text == "" || text[0] == ':' {
		return
	}
	// cmd.exe's own names may run into what follows: cd\, dir/s, echo.
	n := 0
	for n < len(text) && isLetter(text[n]) {
		n++
	}
	name := strings.ToLower(text[:n])
	if p := internal[name]; p != nil && (n == len(text) || strings.IndexByte(" \t,;=./\\:+[]()\"<>|&*%!", text[n]) >= 0) && (text[n:] == "" || text[n] != '.' || !f.isFile(text)) {
		f.code = p(&call{frame: f, stdio: o, name: name, raw: text[n:], args: argv(text[n:])})
		return
	}
	word, rest := firstWord(text)
	f.launch(word, rest, o)
}

// isFile tells echo.bat from echo.
func (f *frame) isFile(text string) bool {
	w, _ := firstWord(text)
	_, i, err := f.disk.Find(f.path(w))
	return err == nil && !i.Mode.IsDir()
}

// firstWord takes the name of an executable off a command.
func firstWord(s string) (word, rest string) {
	if s[0] == '"' {
		if i := strings.IndexByte(s[1:], '"'); i >= 0 {
			return s[1 : i+1], s[i+2:]
		}
		return s[1:], ""
	}
	i := strings.IndexAny(s, " \t,;=\"")
	if i < 0 {
		i = len(s)
	}
	word = s[:i]
	if j := strings.IndexByte(word, '/'); j > 0 && programs[progName(word[:j])] != nil {
		i, word = j, word[:j]
	}
	return word, s[i:]
}

// argv splits arguments as most programs do. Quotes are removed; \" is a quote.
func argv(s string) []string {
	var out []string
	var b strings.Builder
	quoted, some := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\\' && i+1 < len(s) && s[i+1] == '"' && (i == 0 || s[i-1] != ':'):
			b.WriteByte('"')
			some = true
			i++
		case c == '"':
			quoted, some = !quoted, true
		case (c == ' ' || c == '\t' || c == '\r' || c == '\n') && !quoted:
			if some {
				out = append(out, b.String())
			}
			b.Reset()
			some = false
		default:
			b.WriteByte(c)
			some = true
		}
		if len(out) > 20_000 {
			break
		}
	}
	if some {
		out = append(out, b.String())
	}
	return out
}

func progName(s string) string {
	s = strings.ToLower(s)
	return strings.TrimSuffix(strings.TrimSuffix(s, ".exe"), ".com")
}

// launch runs something that is not part of the interpreter: a program, a script, or a file the attacker brought.
func (f *frame) launch(word, rest string, o stdio) {
	c := &call{frame: f, stdio: o, name: word, raw: rest, args: argv(rest)}
	code, ok := c.start()
	if ok {
		f.code = code
		return
	}
	f.code = 9009
	if strings.ContainsAny(word, `\/`) {
		dir, _ := splitPath(f.path(word))
		if _, _, err := f.disk.Find(dir); err != nil {
			f.code = c.fail("The system cannot find the path specified.\n")
			return
		}
	}
	c.fail("'" + word + "' is not recognized as an internal or external command,\noperable program or batch file.\n")
}

// start finds and runs an executable. ok is false when there is none.
func (c *call) start() (code int, ok bool) {
	c.tick()
	word := strings.Trim(c.name, `"`)
	if word == "" || len(word) > 1024 {
		return 0, false
	}
	base := path.Base(strings.ReplaceAll(word, `\`, "/"))
	name := progName(base)
	if !strings.ContainsAny(word, `\/:`) {
		if i, ok := c.which(word, []string{c.cwd()}); ok && c.mine(i) {
			return c.runFile(i), true
		}
		if p := programs[name]; p != nil {
			c.name = name
			return p(c), true
		}
		i, ok := c.which(word, strings.Split(c.getenv("PATH"), ";"))
		if !ok {
			return 0, false
		}
		return c.runFile(i), true
	}
	i, ok := c.which(word, []string{""})
	if !ok {
		return 0, false
	}
	if p := programs[name]; p != nil && !c.mine(i) {
		c.name = name
		return p(c), true
	}
	return c.runFile(i), true
}

// mine reports whether a file is one the source brought or changed, and not the machine's own.
func (s *Shell) mine(i vfs.Info) bool {
	b, err := s.h.base.Stat(i.Path)
	return err != nil || b.Node != i.Node
}
