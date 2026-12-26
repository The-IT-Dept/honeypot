package shell

import (
	"bytes"
	"context"
	"errors"
	"path"
	"slices"
	"strings"
	"sync"
	"syscall"
	"unicode"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/svc"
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
func (r *runner) call(ctx context.Context, st *stmt, c *simple) {
	defer r.cleanup(len(r.temps))
	direct := r.direct
	r.direct = apart
	r.debug(ctx, commandText(st))
	if r.stopped(ctx) {
		return
	}
	r.subst = -1
	if len(c.words) > 0 && r.declares(c.words[0]) {
		r.declCommand(ctx, st, c)
		return
	}
	args, ok := r.fields(ctx, c.words)
	if !ok {
		return
	}
	if len(args) == 0 && !r.dash { // done first, whatever comes of the redirections
		if !r.assignments(ctx, c) {
			return
		}
	}
	keep := len(args) > 0 && args[0] == "exec" && r.funcs["exec"] == nil
	undo, ok := r.redirect(ctx, st)
	if !ok {
		undo(false)
		r.status = r.redirStatus()
		if len(args) > 0 {
			r.lastArg(args[len(args)-1])
		}
		if r.dash && len(args) > 0 && specialBuiltins[args[0]] {
			r.discard(2)
		}
		return
	}
	kept := false
	defer func() { undo(kept) }()
	if len(args) == 0 {
		if r.dash && !r.assignments(ctx, c) {
			return
		}
		r.lastArg("")
		if r.dash && len(c.assigns) > 0 {
			r.trace(ctx, r.made(c.assigns), nil)
		}
		r.status = max(r.subst, 0)
		r.pipes = nil
		return
	}
	if len(c.assigns) > 0 && (!r.dash || !specialBuiltins[args[0]]) && !keep {
		r.vars = &scope{vars: map[string]variable{}, up: r.vars}
		defer r.dropScope()
		r.hushed = r.builtin(args[0]) == nil && r.funcs[args[0]] == nil
		defer func() { r.hushed = false }()
		for _, a := range c.assigns {
			if !r.assignment(ctx, a, true) && r.stopped(ctx) {
				return
			}
		}
	} else {
		for _, a := range c.assigns {
			if !r.assignment(ctx, a, false) && r.stopped(ctx) {
				return
			}
		}
	}
	r.hushed = false
	var before []string
	if r.dash && r.opts.xtrace {
		before = r.made(c.assigns)
	}
	r.trace(ctx, before, args)
	r.direct = direct
	r.run(ctx, args)
	r.direct = apart
	kept = keep && len(args) == 1 && r.status == 0
	r.pipes = nil
	r.lastArg(args[len(args)-1])
	for _, f := range r.fds {
		if o, ok := f.device.(*output); ok {
			o.sync()
		}
	}
}

// assignments makes those of a command without words.
func (r *runner) assignments(ctx context.Context, c *simple) bool {
	for _, a := range c.assigns {
		if !r.assignment(ctx, a, false) {
			if r.flow == flowNone {
				r.discard(1)
			}
			return false
		}
	}
	return true
}

// specialBuiltins are POSIX's: an error in one ends dash, and assignments before them stay.
var specialBuiltins = map[string]bool{".": true, ":": true, "break": true, "continue": true, "eval": true, "exec": true, "exit": true,
	"export": true, "local": true, "readonly": true, "return": true, "set": true, "shift": true, "times": true, "trap": true, "unset": true}

// dashOptions are the letters that those of dash's builtins take that check them all in one way.
var dashOptions = map[string]string{"umask": "S", "wait": "", "unalias": "a", "printf": "", "pwd": "LP", "fg": "", "bg": "", ".": "", "jobs": "lp",
	"command": "pvV"}

// lastArg sets $_, which dash leaves as it was.
func (r *runner) lastArg(s string) {
	if len(s) < 4096 && !r.dash {
		r.vars.global().vars["_"] = str(s)
	}
}

// made shows assignments that have been made, for dash's set -x.
func (r *runner) made(l []*assign) []string {
	var out []string
	for _, a := range l {
		out = append(out, a.name+"="+r.getVar(a.name))
	}
	return out
}

// trace is set -x for a simple command. bash shows its assignments as they are made; dash before the command.
func (r *runner) trace(ctx context.Context, before, args []string) {
	if !r.opts.xtrace {
		return
	}
	n := 0
	for _, a := range args {
		n += len(a)
	}
	if n > freeWords && !r.lend(2*int64(n)) { // each is written out, and then all of them together
		return
	}
	l := slices.Clone(before)
	for _, a := range args {
		if r.dash {
			l = append(l, a)
		} else {
			l = append(l, quoteTrace(a))
		}
	}
	r.printErr(r.ps4(ctx) + strings.Join(l, " ") + "\n")
}

// eval runs source text in this process, its lines numbered from the current one. in is what an error in it calls it,
// "eval" if that is empty.
func (r *runner) eval(ctx context.Context, src, in string) {
	if r.depth++; r.depth > maxDepth {
		r.depth--
		r.crash()
		return
	}
	line, old := r.line, r.in
	r.indent++
	r.in = or(in, "eval")
	from := max(line, 1)
	if r.dash {
		from = 1
	}
	r.program(ctx, src, from)
	r.indent--
	r.line, r.in = line, old
	r.depth--
}

// parser reads src for this shell, with its aliases.
func (r *runner) parser(src string, line int) *parser {
	p := newParser(src, line, r.dash, r.opts.extglob)
	p.alias = func(s string) (string, bool) {
		v, ok := r.aliases[s]
		return v, ok && (r.opts.expandAlias || r.dash)
	}
	p.warn = func(line int, s string) {
		if !r.dash {
			old := r.line
			r.line = line
			r.errorf("warning: %s", s)
			r.line = old
		}
	}
	return p
}

// lines gives source text the line feed that bash puts at its end when there is none.
func (r *runner) lines(src string) string {
	if r.dash || strings.HasSuffix(src, "\n") {
		return src
	}
	return src + "\n"
}

// program runs a whole script. Like the real shells it reads a line, or as many as a command takes, runs it, and only
// then looks at the next, so a syntax error half way down does not stop what comes before it.
func (r *runner) program(ctx context.Context, src string, line int) {
	defer func(n int) { r.offset = n }(r.offset)
	r.offset = 0
	if len(src) > maxSource {
		src = src[:maxSource]
	}
	if n := 3 * int64(len(src)); n > stageCost { // it is copied on the way here, and here
		if !r.sh.lim.charge(n) {
			r.tooBig(n)
			return
		}
		defer r.sh.lim.charge(-n)
	}
	src = r.lines(strings.ReplaceAll(src, "\x00", ""))
	p := r.parser(src, line)
	for !r.stopped(ctx) {
		p.extglob = r.opts.extglob
		from := len(p.src) - p.pos
		at := len(src) - from
		list, done, err := p.next()
		if r.opts.verbose && r.mode != modePrompt && at >= 0 {
			if to := len(src) - (len(p.src) - p.pos); to > at {
				r.printErr(src[at:to])
			}
		}
		switch {
		case err != nil:
			r.syntaxError(p, err)
			return
		case done:
			return
		}
		if r.oneShot && p.pos >= len(p.src) && r.indent == 0 && r.inTrap == "" {
			r.tail = r.lastOf(list)
		}
		tree := 4 * wordCost * int64(p.words) // it is held for as long as the command runs
		if tree < stageCost {
			tree = 0
		}
		if !r.sh.lim.charge(tree) {
			r.tooBig(tree)
			return
		}
		r.stmts(ctx, list)
		r.sh.lim.charge(-tree)
		if r.flow == flowDiscard && r.mode != modePrompt && r.level == 0 {
			r.flow = flowNone
		}
	}
	if r.flow == flowDiscard && r.level > 0 && r.mode != modePrompt { // an error ends a subshell
		r.flow = flowExit
	}
}

// run finds and runs a command: a function, a persona's own command, a builtin, or a program.
func (r *runner) run(ctx context.Context, args []string) {
	name := args[0]
	if f := r.funcs[name]; f != nil && (!r.dash || !specialBuiltins[name]) {
		r.function(ctx, name, f, args[1:])
		return
	}
	if c, ok := r.sh.o.Commands[name]; ok {
		r.status = r.start(ctx, c, "/bin/"+name, args)
		return
	}
	if b := r.builtin(name); b != nil {
		defer r.spare(name)
		if was := r.doing; r.dash {
			r.doing = name
			defer func() { r.doing = was }()
		}
		if opts, ok := dashOptions[name]; ok && r.dash && len(args) > 1 && len(args[1]) > 1 && args[1][0] == '-' && args[1][1] != '-' {
			if i := strings.IndexFunc(args[1][1:], func(c rune) bool { return !strings.ContainsRune(opts, c) }); i >= 0 {
				if r.status = r.badOption(name, "-"+args[1][1+i:2+i]); specialBuiltins[name] {
					r.discard(2)
				}
				return
			}
		}
		if name != "command" && name != "exec" {
			r.direct = apart
		}
		r.status = b(r, ctx, args[1:])
		return
	}
	r.status = r.external(ctx, args)
}

// spare keeps dash going after an error in a builtin that is not a special one.
func (r *runner) spare(name string) {
	if r.broken && !specialBuiltins[name] {
		r.broken, r.flow, r.status = false, flowNone, 2
	}
}

// external runs a program found through PATH, or by name if it has a slash.
func (r *runner) external(ctx context.Context, args []string) int {
	name := args[0]
	p, status := r.find(name)
	if h, ok := r.hashed[name]; ok {
		if _, err := r.sys.FS.Stat(h.path); err != nil && !r.dash {
			r.remember(name, "")
			r.errorf("%s: No such file or directory", h.path)
			return 127
		}
		p, status = h.path, 0
	}
	if status != 0 {
		if f := r.funcs["command_not_found_handle"]; f != nil && status == statusMissing && !strings.Contains(name, "/") && name != "" && r.mode != modePrompt && !r.dash {
			c := r.fork()
			defer c.end()
			c.live(ctx, nil, func(ctx context.Context) { c.function(ctx, "command_not_found_handle", f, args) })
			return c.status
		}
		return r.notFound(name, status)
	}
	if r.under = p; strings.Contains(name, "/") {
		r.under = name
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
			if _, ok := r.sh.command(path.Base(name)); ok && !r.furnished() {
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
	if e, ok := r.sh.command(name); ok && !r.furnished() && strings.Contains(r.getVar("PATH"), "/bin") {
		return or(e.Path, "/usr/bin/"+name), 0
	}
	return "", status
}

// furnished reports whether the machine has programs in its file system. In a unit test it may not, and commands are
// then found by name alone. A persona has only what is in its own tree.
func (r *runner) furnished() bool {
	if r.sh.o.Commands != nil {
		return true
	}
	_, err := r.pristine().Stat("/usr/bin/ls")
	return err == nil
}

// pristine is the machine as it was before the attacker changed anything: the one that the process is on, which after
// chroot, nsenter or docker exec is not the one that its shell began on.
func (r *runner) pristine() *vfs.FS { return r.sys.Deps.Homes.For("base").As(0, 0) }

// command finds a persona's own command, or one that every machine has.
func (s *Shell) command(name string) (Entry, bool) {
	if c, ok := s.o.Commands[name]; ok {
		e, _ := program(name)
		e.Run = c
		return e, true
	}
	return program(name)
}

// program finds a registered command, or one of the shell's own.
func program(name string) (Entry, bool) {
	if e, ok := own[name]; ok {
		return e, true
	}
	return Lookup(name)
}

func (r *runner) notFound(name string, status int) int {
	if !r.dash && strings.ContainsFunc(name, unicode.IsControl) {
		name = quoteANSI(name)
	}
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

// Outline is every program of the machine's own that is not a registered command: the servers that ps shows, mostly. The
// package that knows what they say of themselves sets it.
var Outline Command = func(context.Context, *Proc) int { return 1 }

// execute runs the file at p as the kernel would.
func (r *runner) execute(ctx context.Context, p string, args []string) int {
	if r.depth >= maxDepth {
		r.errorf("fork: retry: Resource temporarily unavailable")
		return 254
	}
	r.remember(args[0], p)
	if r.tooLong(args) {
		if r.dash {
			p = args[0]
		}
		r.errorf("%s: Argument list too long", p)
		return 126
	}
	if n := weight(args); n > 0 {
		if !r.sh.lim.charge(n) {
			r.errorf("%s: Cannot allocate memory", p)
			return 126
		}
		defer r.sh.lim.charge(-n)
	}
	info, err := r.sys.FS.Stat(p)
	if err != nil {
		if e, ok := r.sh.command(path.Base(p)); ok {
			return r.start(ctx, e.Run, p, args)
		}
		return r.notFound(args[0], statusMissing)
	}
	if e, ok := r.genuine(p, info); ok {
		return r.start(ctx, e.Run, info.Path, args)
	}
	data, err := r.root().ReadFile(p)
	if err != nil {
		r.errorf("%s: %s", args[0], errText(err))
		return 126
	}
	if Theirs(r.sys.Deps, info.Path) {
		return r.linger(ctx, p, args, false)
	}
	if inBin(info.Path) && r.untouched(info) && (bytes.HasSuffix(data, []byte("\n    sys.exit(main())\n")) && !bytes.Contains(data, []byte("\nfrom ray.")) && !bytes.Contains(data, []byte("\nfrom torch.")) || bytes.HasSuffix(data, []byte("/bin/cli.js')\n"))) { // pip's script, or npm's, for a program that is not there
		return r.start(ctx, Outline, info.Path, args)
	}
	if !isText(data) && (r.untouched(info) || Ours(r.sys.Deps, path.Base(info.Path), data)) { // the machine's, of which there is only an outline
		if r.sh.o.Commands != nil {
			return r.notFound(args[0], statusMissing)
		}
		return r.start(ctx, Outline, info.Path, args)
	}
	if bytes.HasPrefix(data, []byte("\x7fELF")) {
		if run := Built(data); run != nil && r.sh.o.CPU == "" {
			r.recordRun(info.Path, data, args, "x86-64")
			return r.start(ctx, run, info.Path, args)
		}
		return r.binaryFile(ctx, info.Path, data, args)
	}
	if !isText(data) {
		r.recordRun(info.Path, data, args, "unknown")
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
		if b := path.Base(info.Path); b == "busybox" && path.Base(p) != b && !r.applet { // in Alpine nearly every program is a link to it
			return r.sh.command(b)
		}
		if e, ok := r.sh.command(path.Base(p)); ok {
			return e, true
		}
		return r.sh.command(path.Base(info.Path))
	}
	if !bytes.HasPrefix(info.Data, []byte("\x7fELF")) {
		return Entry{}, false
	}
	if r.sh.o.Commands != nil {
		base := r.pristine()
		for dir := range strings.SplitSeq(personaPath, ":") {
			l, _ := base.ReadDir(dir)
			for _, i := range l {
				if i.Mode.IsRegular() && vfs.Same(i.Node, info.Node) {
					return r.sh.command(i.Name)
				}
			}
		}
		return Entry{}, false
	}
	for _, h := range append([]*vfs.Homes{r.sys.Deps.Homes}, Outer(r.sys.Deps)...) {
		found, n := Entry{}, 0
		base := h.For("base").As(0, 0)
		for _, name := range slices.Concat(Names(), ownNames()) {
			e, _ := program(name)
			b, err := base.Stat(e.Path)
			if err == nil && vfs.Same(b.Node, info.Node) {
				if name == path.Base(p) {
					return e, true
				}
				if path.Base(e.Path) == name {
					found = e
					n++
				}
			}
		}
		if n == 1 {
			return found, true
		}
	}
	return Entry{}, false
}

// Outer names the machines that d's is a container of, whose programs may have been copied into it. The package that has
// the containers sets it.
var Outer = func(svc.Deps) []*vfs.Homes { return nil }

// Ours reports whether a program came with a package that the machine installed. The package that has the files of such
// programs sets it.
var Ours = func(d svc.Deps, name string, data []byte) bool { return false }

// Theirs reports whether the file at p is a program of an image that only its maker has, of which there is no more than
// its name. The package that has the containers sets it.
var Theirs = func(d svc.Deps, p string) bool { return false }

// personaPath is where small devices keep their programs.
const personaPath = "/bin:/sbin:/usr/bin:/usr/sbin:/system/bin:/system/xbin"

func inBin(p string) bool {
	switch path.Base(path.Dir(p)) {
	case "bin", "sbin", "xbin", "games":
		return true
	}
	e, ok := program(path.Base(p))
	return ok && e.Path == p
}

// untouched reports whether a file is as the machine came with it.
func (r *runner) untouched(i vfs.Info) bool {
	b, err := r.pristine().Stat(i.Path)
	if err != nil {
		return false
	}
	return b.Node == i.Node || len(i.Data) > 0 && len(b.Data) == len(i.Data) && &b.Data[0] == &i.Data[0]
}

// start runs a Go command as a process: in place of this one when that has nothing else to do, or else as its child,
// which at a prompt is a job.
func (r *runner) start(ctx context.Context, run Command, exe string, args []string) int {
	r.refresh()
	up := func() {
		if r.proc != nil && r.proc.up != nil && !slices.Contains(becoming, path.Base(args[0])) {
			r.proc.up()
		}
	}
	if how := r.direct; how != apart {
		r.direct = apart
		if r.proc != nil {
			r.become(exe, args)
			up()
			if n := atoi(r.getVar("SHLVL")); n > 0 && how == instead && !r.dash {
				r.setVar("SHLVL", itoa(n-1)) // the shell counts itself out
				defer r.setVar("SHLVL", itoa(n))
			}
			return r.invoke(ctx, r.proc, run, args)
		}
	}
	if r.controls() {
		j := r.launch(ctx, commandText(r.last), true, func(ctx context.Context, c *runner) {
			c.become(exe, args)
			c.status = c.invoke(ctx, c.proc, run, args)
		})
		if j != nil {
			r.attend(ctx, j)
		}
		return r.status
	}
	x := r.process(strings.Join(args, " "))
	if r.entry != NoEntrance {
		if x.PPID = 0; r.entry == AsInit {
			x.PID = 1
		}
		r.entry = NoEntrance
	}
	p, end := r.sys.Procs.live(ctx, r.sys, x, r.b, r.proc, r.group)
	p.describe(r, exe, args)
	up()
	st := r.invoke(p.ctx, p, run, args)
	sig := died(p.ctx)
	end()
	if sig != 0 {
		st = 128 + sig
		r.tellDeath(sig, p.pid, r.last)
	}
	return st
}

// invoke calls the command, catching its panics.
func (r *runner) invoke(ctx context.Context, p *process, run Command, args []string) (st int) {
	ctx, over := r.counted(ctx, p, args)
	defer over()
	c := r.command(ctx, p, args)
	defer func() {
		if v := recover(); v != nil {
			r.panicked(v)
			st = 139
		}
	}()
	return run(ctx, c) & 255
}

// counted is ctx for the program that p runs: with a holding of its own, whose end is p's, and its turn at the processor.
func (r *runner) counted(ctx context.Context, p *process, args []string) (_ context.Context, over func()) {
	ctx, hold := r.sh.lim.account.Open(withFrame(budget.WithRest(ctx, r.b.turn, r.b.idle), frame{b: r.b, depth: r.depth, nest: r.nest, proc: p}), r.sh.lim.src)
	hold.Named(func() string { return event.Safe(event.Cut(strings.Join(args, " "), 300)) })
	if r.sh.lim.guest {
		hold.Guest()
	}
	ended := r.b.running(p)
	die := sync.OnceFunc(func() {
		if errors.Is(context.Cause(ctx), budget.ErrReclaimed) {
			r.b.note("memory reclaimed")
			p.starved()
			p.signal(sigKILL)
			if errors.Is(context.Cause(ctx), budget.ErrGrown) { // the program alone may not be all of it
				r.b.kill("memory reclaimed")
			}
		}
	})
	still := context.AfterFunc(ctx, die)
	return ctx, func() {
		if ctx.Err() != nil {
			die() // which may not have begun, and the program has ended already
		}
		still()
		ended()
		hold.Close()
	}
}

// become is exec: this process is another program from now on.
func (r *runner) become(exe string, args []string) {
	line := event.Cut(strings.Join(args, " "), 4096)
	r.sys.Procs.change(r.pid, func(p *Process) {
		p.Args, p.CUDA = line, event.Cut(r.getVar("CUDA_VISIBLE_DEVICES"), 400)
	})
	r.proc.mu.Lock()
	r.proc.caught, r.proc.pending, r.proc.interrupt = 0, nil, nil
	r.proc.mu.Unlock()
	r.proc.describe(r, exe, args)
}

// process describes something this shell starts, for ps.
func (r *runner) process(args string) Process {
	tty, stat := "?", "S"
	if r.sh.tty != nil {
		tty, stat = r.sys.TTY, "S+"
	}
	size := int64(3000+len(args)*137%9000) &^ 3 // memory comes in pages
	return Process{PPID: max(r.pid, 1), User: r.sys.User.Name, TTY: tty, Stat: stat, Start: r.sys.Now(), VSZ: size * 3, RSS: size,
		Args: event.Cut(args, 4096), CUDA: event.Cut(r.getVar("CUDA_VISIBLE_DEVICES"), 400)}
}

// command is what a Go command sees of this shell. Its files are the user's, but /proc/self is its own.
func (r *runner) command(ctx context.Context, p *process, args []string) *Proc {
	given, list, under := r.given, r.exports(), r.under
	if r.dash {
		under = ""
	}
	env := sync.OnceValue(func() []string { // most programs never ask; a child of one that does may outlast it, and then the shell goes on
		if given != nil {
			return given
		}
		l := list()
		if under != "" {
			l = setEnv(l, "_="+under)
		}
		return l
	})
	p.mu.Lock()
	p.about.env = env
	p.mu.Unlock()
	sys := r.sys.forProcess(p, r.umask)
	sys.FS.Idle = task{ctx, r.b}.idle
	return &Proc{Sys: sys, PID: p.pid, Name: args[0], Args: args[1:], Dir: r.dir, Stdin: r.stream(ctx, 0),
		Stdout: r.stream(ctx, 1), Stderr: r.stream(ctx, 2), Sh: r.sh, Environ: func() []string { return slices.Clone(env()) }, Getenv: getenv(env),
		fds: r.fds.given(), ash: r.ash}
}

func getenv(env func() []string) func(string) string {
	return func(k string) string {
		for _, kv := range env() {
			if v, ok := strings.CutPrefix(kv, k+"="); ok {
				return v
			}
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
	sum := r.recordRun(p, data, args, arch)
	if cpu := r.sh.o.CPU; cpu == "" && m != 62 && m != 3 || cpu != "" && arch != cpu {
		r.errorf("%s: cannot execute binary file: Exec format error", args[0])
		return 126
	}
	if r.sh.o.Commands == nil && r.sys.Procs.playing() < maxPlays {
		l := r.exports()
		if y := Known(&Proc{Sys: r.sys, Name: args[0], Args: args[1:], Dir: r.dir, Stdout: r.stream(ctx, 1), Sh: r.sh, Environ: func() []string { return slices.Clone(l()) }, Getenv: getenv(l)}, Brought{p, data, sum, args}); y != nil {
			return r.start(ctx, func(ctx context.Context, q *Proc) int { return r.act(ctx, q, y, p) }, p, args)
		}
	}
	return r.linger(ctx, p, args, slices.ContainsFunc(minerWords, func(w string) bool { return bytes.Contains(data, []byte(w)) }))
}

// minerWords are what is in a program that mines, whatever its file is called.
var minerWords = []string{"xmrig", "XMRig", "RandomX", "randomx/", "cryptonight", "stratum+tcp"}

// linger is what a program that nobody here can run does, for all that they see: it goes on.
func (r *runner) linger(ctx context.Context, p string, args []string, mines bool) int {
	if r.serves && r.direct != apart {
		pause(ctx, r.b, launchPause)
		return r.start(ctx, func(ctx context.Context, p *Proc) int { return r.lasts(ctx, p, mines) }, p, args)
	}
	x := r.process(strings.Join(args, " "))
	x.PPID, x.Stat, x.CPU, x.VSZ, x.RSS, x.Exe, x.Dir = 1, "Sl", 97.3, 2_437_120, 14_336, p, r.dir
	if mines {
		r.mines(&x)
	}
	mine := 0
	for _, q := range r.sys.Procs.List() {
		if q.PPID == 1 && q.VSZ == x.VSZ && q.RSS == x.RSS {
			mine++
		}
	}
	pid := 0
	switch {
	case mine >= 64:
	case r.direct != apart && r.proc != nil && r.proc.job: // whoever started it has its number in $!
		r.become(p, args)
		pid = r.proc.pid
		x.Start = r.sys.Now()
		r.proc.mu.Lock()
		r.proc.stays = &x
		r.proc.mu.Unlock()
		r.sys.Procs.change(pid, func(q *Process) { x.PID = pid; q.Stat, q.CPU, q.VSZ, q.RSS = x.Stat, x.CPU, x.VSZ, x.RSS })
		r.proc.up()
	default:
		pid = r.sys.Procs.spawn(r.sys, x, nil)
	}
	if pause(ctx, r.b, launchPause); ctx.Err() != nil {
		if pid != 0 {
			r.sys.Procs.Kill(pid)
		}
		return 130
	}
	if r.sh.tty != nil && r.proc != nil && r.proc.job && r.proc.pid == pid { // jobs has it as running
		pause(ctx, r.b, leftLife*99/100) // before that is the end of it
	}
	return 0
}

// mines has x take a thread for each core, and the table that they all read.
func (r *runner) mines(x *Process) {
	x.CPU, x.VSZ, x.RSS = float64(r.sys.Deps.Machine.CPUs)/2*99.3, 2_911_744, 2_441_216
}

// recordRun keeps a program that an attacker started, and returns its hash.
func (r *runner) recordRun(p string, data []byte, args []string, arch string) string {
	sum, _ := r.sys.Deps.Quarantine.Put(data)
	line := strings.Join(args, " ")
	r.sys.Sess.Tag("malware")
	r.mark(line)
	r.log(event.Event{Kind: MalwareRun, File: p, SHA256: sum, Size: int64(len(data)), Command: line,
		Data: map[string]any{"args": args[1:], "arch": arch, "cwd": r.dir}})
	return sum
}

// scriptFile runs a text file through the program its first line names, or this shell.
func (r *runner) scriptFile(ctx context.Context, p string, data []byte, args []string) int {
	line, _, _ := bytes.Cut(data[:min(len(data), 256)], []byte("\n"))
	interp, opt := "/bin/bash", ""
	if r.dash || r.sh.o.Commands != nil {
		interp = "/bin/sh"
		if _, err := r.sys.FS.Stat("/system/bin/sh"); err == nil && r.sh.o.Commands != nil {
			interp = "/system/bin/sh"
		}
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
	r.script = path.Base(script)
	if e, ok := own[path.Base(interp)]; ok && e.Run != nil && r.sh.o.Commands[path.Base(interp)] == nil {
		return r.start(ctx, e.Run, ip, argv)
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
