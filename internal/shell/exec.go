package shell

import (
	"bytes"
	"context"
	"errors"
	"path"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"

	"mvdan.cc/sh/v3/expand"
	"mvdan.cc/sh/v3/syntax"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// Kinds only the shell records.
const (
	// MalwareRun is an attacker starting a program of their own: File, SHA256, Size, Command, Data["args"], ["arch"].
	MalwareRun event.Kind = "malware.run"
	// ScriptRun is a script given to a shell through a pipe or in a file: SHA256, Size, Data["from"], Data["script"].
	ScriptRun event.Kind = "shell.script"
)

// call runs a simple command: words, assignments and redirections.
func (r *runner) call(ctx context.Context, st *syntax.Stmt, ce *syntax.CallExpr) {
	defer r.cleanup(len(r.temps))
	r.subst = -1
	words := ce.Args
	if len(words) > 0 && r.opts.expandAlias && len(r.aliases) > 0 {
		if r.alias(ctx, st, ce) {
			return
		}
	}
	args, ok := r.fields(ctx, words)
	if !ok {
		return
	}
	keep := len(args) == 1 && args[0] == "exec"
	undo, ok := r.redirect(ctx, st.Redirs)
	if !ok || !keep {
		defer undo()
	}
	if !ok {
		r.status = r.redirStatus()
		return
	}
	if r.dash {
		for _, a := range ce.Assigns {
			if a.Append || a.Index != nil { // no such assignment in dash, so it is the command's name
				r.status = r.notFound(r.text(a), statusMissing)
				return
			}
		}
	}
	if len(args) == 0 {
		r.trace(ctx, ce.Assigns, nil)
		for _, a := range ce.Assigns {
			if !r.assignment(ctx, a, assignPlain) {
				if r.flow == flowNone {
					r.discard(1)
				}
				return
			}
		}
		r.status = max(r.subst, 0)
		r.pipes = nil
		return
	}
	r.trace(ctx, ce.Assigns, args)
	if len(ce.Assigns) > 0 && !keep {
		r.vars = &scope{vars: map[string]expand.Variable{}, up: r.vars}
		defer r.dropScope()
		for _, a := range ce.Assigns {
			if !r.assignment(ctx, a, assignTemp) && r.stopped(ctx) {
				return
			}
		}
	}
	r.run(ctx, args)
	r.pipes = nil
	if l := args[len(args)-1]; len(l) < 4096 && !r.dash {
		r.vars.global().vars["_"] = str(l)
	}
	for _, f := range r.fds {
		if o, ok := f.device.(*output); ok {
			o.sync()
		}
	}
}

// trace is set -x.
func (r *runner) trace(ctx context.Context, as []*syntax.Assign, args []string) {
	if !r.opts.xtrace {
		return
	}
	r.opts.xtrace = false
	defer func() { r.opts.xtrace = true }()
	ps4 := r.getVar("PS4")
	if strings.ContainsAny(ps4, "$`") {
		if w, err := syntax.NewParser().Document(strings.NewReader(ps4)); err == nil {
			ps4, _ = r.document(ctx, w)
		}
	}
	if r.stopped(ctx) {
		return
	}
	var b strings.Builder
	for _, a := range as {
		b.WriteString(ps4 + r.text(a) + "\n")
	}
	if len(args) > 0 {
		b.WriteString(ps4)
		for i, a := range args {
			if i > 0 {
				b.WriteByte(' ')
			}
			b.WriteString(quote(a))
		}
		b.WriteByte('\n')
	}
	r.printErr(b.String())
}

// alias runs the command again with its first word replaced, if that is an alias. An alias that begins with its own
// name (ls='ls --color=auto') is not expanded twice.
func (r *runner) alias(ctx context.Context, st *syntax.Stmt, ce *syntax.CallExpr) bool {
	w := ce.Args[0]
	name := w.Lit()
	val, ok := r.aliases[name]
	if !ok || strings.ContainsRune(name, '\\') || r.aliased[name] {
		return false
	}
	src := val + " "
	if len(ce.Args) > 1 {
		a, b := ce.Args[1].Pos().Offset(), ce.End().Offset()
		if a > b || b > uint(len(r.src)) {
			return false
		}
		src += r.src[a:b]
	}
	undo, ok := r.redirect(ctx, st.Redirs)
	defer undo()
	if !ok {
		r.status = r.redirStatus()
		return true
	}
	if r.aliased == nil {
		r.aliased = map[string]bool{}
	}
	r.aliased[name] = true
	r.eval(ctx, src)
	delete(r.aliased, name)
	return true
}

// eval runs source text in this process.
func (r *runner) eval(ctx context.Context, src string) {
	if r.depth++; r.depth > maxDepth {
		r.depth--
		r.crash()
		return
	}
	old, base := r.src, r.base
	line := r.line
	r.base = max(line-1, 0)
	r.program(ctx, src)
	r.src, r.base, r.line = old, base, line
	r.depth--
}

// program runs a whole script. Like bash it reads a line, runs it, and only then looks at the next, so a syntax error
// half way down does not stop what comes before it.
func (r *runner) program(ctx context.Context, src string) {
	if len(src) > maxSource {
		src = src[:maxSource]
	}
	raw := r.raw
	defer func() { r.raw = raw }()
	src = r.encode(src)
	if r.dash {
		src = r.posix(src)
	}
	r.src = src
	var group []*syntax.Stmt
	end := uint(0)
	run := func() bool {
		r.stmts(ctx, group)
		group = group[:0]
		if r.flow == flowDiscard {
			r.flow = flowNone
			if r.b != nil && r.mode == modePrompt {
				r.flow = flowDiscard
			}
		}
		return !r.stopped(ctx)
	}
	for st, err := range r.parser().StmtsSeq(strings.NewReader(src)) {
		if err != nil {
			if len(group) > 0 && !strings.Contains(tail(src, end), "\n") {
				group = group[:0] // the error is on their line, so none of it runs
			}
			if len(group) == 0 || run() {
				r.syntaxError(src, err)
			}
			return
		}
		pos := st.Pos().Offset()
		if len(group) > 0 && pos > end && strings.Contains(src[min(end, uint(len(src))):min(pos, uint(len(src)))], "\n") && !run() {
			return
		}
		group = append(group, st)
		end = max(end, st.End().Offset())
	}
	run()
}

// tail is the blank text from off to the next command.
func tail(src string, off uint) string {
	s := src[min(off, uint(len(src))):]
	return s[:len(s)-len(strings.TrimLeft(s, " \t\r\n;&"))]
}

func (r *runner) parser() *syntax.Parser {
	if r.dash {
		return syntax.NewParser(syntax.Variant(syntax.LangPOSIX))
	}
	return syntax.NewParser(syntax.Variant(syntax.LangBash))
}

// run finds and runs a command: a function, a builtin, or a program.
func (r *runner) run(ctx context.Context, args []string) {
	name := args[0]
	if f := r.funcs[name]; f != nil {
		r.function(ctx, name, f, args[1:])
		return
	}
	if b := r.builtin(name); b != nil {
		r.status = b(r, ctx, args[1:])
		return
	}
	r.status = r.external(ctx, args)
}

// external runs a program found through PATH, or by name if it has a slash.
func (r *runner) external(ctx context.Context, args []string) int {
	name := args[0]
	p, status := r.find(name)
	if status != 0 {
		return r.notFound(name, status)
	}
	return r.execute(ctx, p, args)
}

// Why find did not find something runnable, as the exit status to give.
const (
	statusDenied  = 126
	statusMissing = 127
	statusDir     = -126
	statusNotDir  = -127
)

// find resolves a command name to an absolute path.
func (r *runner) find(name string) (string, int) {
	ufs := r.sys.FS
	if strings.Contains(name, "/") {
		p := vfs.Abs(r.dir, name)
		i, err := ufs.Stat(p)
		switch {
		case errors.Is(err, syscall.EACCES):
			return "", statusDenied
		case errors.Is(err, syscall.ENOTDIR):
			return "", statusNotDir
		case err != nil:
			if _, ok := program(path.Base(name)); ok && !r.sh.furnished() {
				return p, 0
			}
			return "", statusMissing
		case i.Mode.IsDir():
			return "", statusDir
		case !ufs.CanExec(p):
			return "", statusDenied
		}
		return p, 0
	}
	if name == "" {
		return "", statusMissing
	}
	status := statusMissing
	for i, dir := range strings.Split(r.getVar("PATH"), ":") {
		if i == 64 {
			break
		}
		p := vfs.Abs(r.dir, path.Join(vfs.Abs(r.dir, dir), name))
		if i, err := ufs.Stat(p); err == nil && !i.Mode.IsDir() {
			if ufs.CanExec(p) {
				return p, 0
			}
			status = statusDenied
		}
	}
	if e, ok := program(name); ok && !r.sh.furnished() && strings.Contains(r.getVar("PATH"), "/bin") {
		return or(e.Path, "/usr/bin/"+name), 0
	}
	return "", status
}

// furnished reports whether the machine has programs in its file system. In a unit test it may not, and commands are
// then found by name alone.
func (s *Shell) furnished() bool {
	_, err := s.pristine().Stat("/usr/bin/ls")
	return err == nil
}

// pristine is the machine as it was before the attacker changed anything.
func (s *Shell) pristine() *vfs.FS { return s.sys.Deps.Homes.For("base").As(0, 0) }

// program finds a registered command, or one of the shell's own.
func program(name string) (Entry, bool) {
	if e, ok := own[name]; ok {
		return e, true
	}
	return Lookup(name)
}

func (r *runner) notFound(name string, status int) int {
	switch status {
	case statusDir:
		if r.dash {
			r.errorf("%s: Permission denied", name)
		} else {
			r.errorf("%s: Is a directory", name)
		}
		return 126
	case statusNotDir:
		r.errorf("%s: Not a directory", name)
		return 126
	case statusDenied:
		r.errorf("%s: Permission denied", name)
		return 126
	}
	switch {
	case r.dash:
		r.errorf("%s: not found", name)
	case strings.Contains(name, "/"):
		r.errorf("%s: No such file or directory", name)
	case r.mode == modePrompt && r.advice(name):
	default:
		r.errorf("%s: command not found", name)
	}
	return 127
}

// advice prints what Ubuntu's command-not-found package says, if the machine has it.
func (r *runner) advice(name string) bool {
	if _, err := r.sys.FS.Stat("/usr/lib/command-not-found"); err != nil {
		return false
	}
	pkg, ok := packages[name]
	if !ok {
		r.printErr(name + ": command not found\n")
		return true
	}
	sudo := "sudo "
	if r.sys.User.UID == 0 {
		sudo = ""
	}
	r.printErr("\nCommand '" + name + "' not found, but can be installed with:\n\n" + sudo + "apt install " + pkg + "\n\n")
	return true
}

// packages are commands people miss on a server, and where Ubuntu has them.
var packages = map[string]string{"nmap": "nmap", "masscan": "masscan", "zmap": "zmap", "hydra": "hydra", "screen": "screen",
	"ifconfig": "net-tools", "netstat": "net-tools", "route": "net-tools", "arp": "net-tools", "gcc": "gcc", "make": "make",
	"cmake": "cmake", "go": "golang-go", "node": "nodejs", "npm": "npm", "pip": "python3-pip", "pip3": "python3-pip", "java": "default-jre",
	"php": "php-cli", "ruby": "ruby", "neofetch": "neofetch", "htop": "htop", "tree": "tree", "zip": "zip", "unzip": "unzip", "7z": "p7zip-full",
	"unrar": "unrar", "telnet": "inetutils-telnet", "ftp": "tnftp", "tftp": "tftp-hpa", "nc": "netcat-openbsd", "socat": "socat", "tor": "tor",
	"proxychains": "proxychains", "sshpass": "sshpass", "dos2unix": "dos2unix", "jq": "jq", "mysql": "mysql-client-core-8.0", "psql": "postgresql-client-common",
	"redis-cli": "redis-tools", "iperf3": "iperf3", "traceroute": "traceroute", "whois": "whois", "sl": "sl", "cowsay": "cowsay"}

// execute runs the file at p as the kernel would.
func (r *runner) execute(ctx context.Context, p string, args []string) int {
	if r.depth >= maxDepth {
		r.errorf("fork: retry: Resource temporarily unavailable")
		return 254
	}
	r.remember(args[0])
	info, err := r.sys.FS.Stat(p)
	if err != nil {
		if e, ok := program(path.Base(p)); ok {
			return r.start(ctx, e.Run, args)
		}
		return r.notFound(args[0], statusMissing)
	}
	if e, ok := r.genuine(p, info); ok {
		return r.start(ctx, e.Run, args)
	}
	data, err := r.root().ReadFile(p)
	if err != nil {
		r.errorf("%s: %s", args[0], errText(err))
		return 126
	}
	if r.untouched(info) && !isText(data) {
		// One of the machine's own programs that nobody has written: it fails the way a broken install does.
		lib := strings.TrimLeft(strings.TrimPrefix(path.Base(p), "lib"), "-.")
		r.printErr(args[0] + ": error while loading shared libraries: lib" + lib + ".so.1: cannot open shared object file: No such file or directory\n")
		return 127
	}
	if bytes.HasPrefix(data, []byte("\x7fELF")) {
		return r.binaryFile(ctx, info.Path, data, args)
	}
	if !isText(data) {
		r.errorf("%s: cannot execute binary file: Exec format error", args[0])
		return 126
	}
	return r.scriptFile(ctx, info.Path, data, args)
}

// isText is bash's test for a script: no NUL before the first line feed.
func isText(b []byte) bool {
	b = b[:min(len(b), 128)]
	if i := bytes.IndexByte(b, '\n'); i >= 0 {
		b = b[:i]
	}
	return bytes.IndexByte(b, 0) < 0
}

// genuine finds the Go command for a file, if it is one of the machine's own programs: still in its place, or a copy
// or a renamed one, which attackers make of wget and busybox.
func (r *runner) genuine(p string, info vfs.Info) (Entry, bool) {
	if r.untouched(info) {
		if !inBin(p) && !inBin(info.Path) {
			return Entry{}, false // /etc/init.d/ssh is not ssh
		}
		if e, ok := program(path.Base(p)); ok {
			return e, true
		}
		return program(path.Base(info.Path))
	}
	if !bytes.HasPrefix(info.Data, []byte("\x7fELF")) {
		return Entry{}, false
	}
	base := r.sh.pristine()
	found, n := Entry{}, 0
	for _, name := range slices.Concat(Names(), ownNames()) {
		e, _ := program(name)
		b, err := base.Stat(e.Path)
		if err == nil && len(b.Data) == len(info.Data) && bytes.Equal(b.Data, info.Data) {
			if name == path.Base(p) {
				return e, true
			}
			if path.Base(e.Path) == name {
				found = e
				n++
			}
		}
	}
	return found, n == 1
}

func inBin(p string) bool {
	switch path.Base(path.Dir(p)) {
	case "bin", "sbin", "games":
		return true
	}
	e, ok := program(path.Base(p))
	return ok && e.Path == p
}

// untouched reports whether a file is as the machine came with it.
func (r *runner) untouched(i vfs.Info) bool {
	b, err := r.sh.pristine().Stat(i.Path)
	if err != nil {
		return false
	}
	return b.Node == i.Node || len(i.Data) > 0 && len(b.Data) == len(i.Data) && &b.Data[0] == &i.Data[0]
}

// start runs a Go command as a process.
func (r *runner) start(ctx context.Context, run Command, args []string) int {
	p := r.proc(ctx, args)
	ctx = withFrame(ctx, frame{b: r.b, depth: r.depth, nest: r.nest})
	ps := r.sys.Procs
	safely := func() (st int) {
		defer func() {
			if v := recover(); v != nil {
				r.panicked(v)
				st = 139
			}
		}()
		return run(ctx, p)
	}
	if r.direct != 0 {
		p.PID, r.direct = r.direct, 0
		return safely()
	}
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	p.PID = ps.spawn(r.sys, r.process(strings.Join(args, " ")), func() { cancel(errKilled) })
	defer ps.done(p.PID)
	st := safely()
	if errors.Is(context.Cause(ctx), errKilled) && st == 0 {
		return 137
	}
	return st
}

// process describes something this shell starts, for ps.
func (r *runner) process(args string) Process {
	tty, stat := "?", "S"
	if r.sh.tty != nil {
		tty, stat = r.sys.TTY, "S+"
	}
	size := int64(3000 + len(args)*137%9000)
	return Process{PPID: r.pid, User: r.sys.User.Name, TTY: tty, Stat: stat, Start: r.sys.Now(), VSZ: size * 3, RSS: size,
		Args: event.Cut(args, 4096)}
}

// proc is what a command sees of this shell.
func (r *runner) proc(ctx context.Context, args []string) *Proc {
	env := sync.OnceValue(r.environList)
	return &Proc{Sys: r.sys, Name: args[0], Args: args[1:], Dir: r.dir, Stdin: r.stream(ctx, 0), Stdout: r.stream(ctx, 1),
		Stderr: r.stream(ctx, 2), Sh: r.sh, Environ: func() []string { return slices.Clone(env()) }, Getenv: getenv(env)}
}

func getenv(env func() []string) func(string) string {
	return func(k string) string {
		l := env()
		i := sort.SearchStrings(l, k+"=")
		if i < len(l) && strings.HasPrefix(l[i], k+"=") {
			return l[i][len(k)+1:]
		}
		return ""
	}
}

// machines are ELF machine numbers.
var machines = map[uint16]string{3: "i386", 62: "x86-64", 40: "arm", 183: "aarch64", 8: "mips", 20: "powerpc", 21: "powerpc64", 2: "sparc",
	42: "sh4", 4: "m68k", 22: "s390", 243: "riscv", 93: "arc", 258: "loongarch"}

// binaryFile is an attacker running a program they brought. It is only recorded: what they see is a process that went
// into the background, or the error for a program built for another processor.
func (r *runner) binaryFile(ctx context.Context, p string, data []byte, args []string) int {
	m := uint16(0)
	if len(data) >= 20 {
		m = uint16(data[18]) | uint16(data[19])<<8
		if data[5] == 2 {
			m = m<<8 | m>>8
		}
	}
	arch := or(machines[m], "unknown")
	sum, _ := r.sys.Deps.Quarantine.Put(data)
	line := strings.Join(args, " ")
	r.sys.Sess.Tag("malware")
	r.mark(line)
	r.log(event.Event{Kind: MalwareRun, File: p, SHA256: sum, Size: int64(len(data)), Command: line,
		Data: map[string]any{"args": args[1:], "arch": arch, "cwd": r.dir}})
	if m != 62 && m != 3 {
		r.errorf("%s: cannot execute binary file: Exec format error", args[0])
		return 126
	}
	pause(ctx, r.b, launchPause)
	if ctx.Err() != nil {
		return 130
	}
	x := r.process(line)
	x.PPID, x.Stat, x.CPU, x.VSZ, x.RSS = 1, "Sl", 97.3, 2_437_120, 14_336
	mine := 0
	for _, q := range r.sys.Procs.List() {
		if q.PPID == 1 && q.VSZ == x.VSZ && q.RSS == x.RSS {
			mine++
		}
	}
	if mine < 64 {
		r.sys.Procs.spawn(r.sys, x, nil)
	}
	return 0
}

// scriptFile runs a text file through the program its first line names, or this shell.
func (r *runner) scriptFile(ctx context.Context, p string, data []byte, args []string) int {
	line, _, _ := bytes.Cut(data[:min(len(data), 256)], []byte("\n"))
	interp, opt := "/bin/bash", ""
	if r.dash {
		interp = "/bin/sh"
	}
	if s, ok := bytes.CutPrefix(line, []byte("#!")); ok {
		interp, opt, _ = strings.Cut(strings.TrimSpace(string(s)), " ")
		opt = strings.TrimSpace(opt)
		if bytes.HasSuffix(line, []byte("\r")) && opt == "" {
			interp += "\r"
		}
	}
	if interp == "" {
		interp = "/bin/sh"
	}
	argv := []string{interp}
	if opt != "" {
		argv = append(argv, opt)
	}
	script := args[0]
	if !strings.Contains(script, "/") {
		script = p // found through PATH
	}
	argv = append(append(argv, script), args[1:]...)
	ip, status := r.find(interp)
	if status != 0 || !strings.HasPrefix(interp, "/") {
		if r.dash {
			r.errorf("%s: not found", args[0])
		} else {
			r.errorf("%s: cannot execute: required file not found", args[0])
		}
		return 127
	}
	if e, ok := own[path.Base(interp)]; ok && e.Run != nil {
		return r.start(ctx, e.Run, argv)
	}
	if strings.HasSuffix(script, interp) {
		return 126 // a script that names itself
	}
	r.depth++
	defer func() { r.depth-- }()
	return r.execute(ctx, ip, argv)
}

// recordScript keeps a script that was given to a shell.
func (r *runner) recordScript(from, src string) {
	if strings.TrimSpace(src) == "" {
		return
	}
	r.mark(src)
	sum, _ := r.sys.Deps.Quarantine.Put([]byte(src))
	r.log(event.Event{Kind: ScriptRun, File: from, SHA256: sum, Size: int64(len(src)), Data: map[string]any{"from": from, "script": src}})
}
