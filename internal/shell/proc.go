package shell

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/vfs"
)

// This file is what commands use to run other commands. Every helper works on a Proc with a nil Sh (a unit test's):
// it then runs over a shell of its own made from the Proc's Sys.
//
//	sudo CMD…        p.As(user).Exec(ctx, args[0], args[1:]...)
//	xargs, env       p.With("K=V").Exec(ctx, name, args...)
//	timeout 5 CMD    ctx, cancel := context.WithTimeout(ctx, 5*time.Second); p.Exec(ctx, …)
//	nohup CMD        q := *p; q.Stdout = …; q.Exec(ctx, …)
//	sh -c, crontab   p.Script(ctx, "text")
//	busybox APPLET   p.Exec(ctx, applet, args...)
//	sudo -i, su -    p.As(user).Exec(ctx, "bash", "-l")
//
// Pass the ctx the command was given: it carries the line's budget, so nesting cannot get round the limits.

// becoming are the programs that set something up and then become another one, which ps shows with their number.
var becoming = []string{"nohup", "env", "nice", "ionice", "setsid", "stdbuf", "taskset", "chrt", "numactl", "prlimit"}

// Exec runs a command with p's environment, directory and streams, looking it up as a shell would, and returns its
// exit status: 127 when there is none, 126 when it may not be run. Shell builtins are found last.
func (p *Proc) Exec(ctx context.Context, name string, args ...string) int {
	r, end, ok := p.runner(ctx)
	if !ok {
		return 254
	}
	defer end()
	r.name = p.Name
	r.applet = path.Base(p.Name) == name // busybox, which has sh among its applets and would find itself again
	r.ash = r.ash || r.applet || path.Base(p.Name) == "busybox"
	st := 0
	r.guard(func() {
		if (r.applet || slices.Contains(becoming, path.Base(p.Name))) && r.proc != nil && r.proc.pid == p.PID {
			r.direct = instead // busybox does not start a process for an applet
		}
		argv := append([]string{name}, args...)
		file, status := r.find(name)
		if b := r.builtin(name); status == statusMissing && b != nil && !strings.Contains(name, "/") {
			st = b(r, r.context(ctx), args)
			return
		}
		if b := path.Base(name); p.Entry != NoEntrance && b != "sh" && b != "bash" && b != "ash" && b != "dash" {
			if _, ok := Lookup(b); ok {
				r.given = p.environ() // no shell has sorted it
			}
		}
		if status != 0 {
			switch {
			case path.Base(p.Name) == "sudo":
				r.printErr("sudo: " + name + ": command not found\n")
				st = 1
				return
			case status == statusMissing:
				r.printErr(p.Name + ": " + name + ": No such file or directory\n")
			default:
				r.printErr(p.Name + ": " + name + ": Permission denied\n")
			}
			st = b2i(status != statusMissing)*126 + b2i(status == statusMissing)*127
			return
		}
		st = r.execute(r.context(ctx), file, argv)
	})
	return st
}

// Has reports whether a command could be run by name.
func (p *Proc) Has(name string) bool {
	r, end, ok := p.prepare(context.Background(), false)
	if !ok {
		return false
	}
	defer end()
	_, status := r.find(name)
	return status == 0
}

// Find returns the path a command name resolves to through PATH, or "".
func (p *Proc) Find(name string) string {
	r, end, ok := p.prepare(context.Background(), false)
	if !ok {
		return ""
	}
	defer end()
	f, _ := r.find(name)
	return f
}

// Script evaluates shell source, as sh -c does: args are $1 and so on.
func (p *Proc) Script(ctx context.Context, src string, args ...string) int {
	if len(args) > 0 {
		args = append([]string{"sh"}, args...)
	}
	return p.Exec(ctx, "sh", append([]string{"-c", src}, args...)...)
}

// With returns a copy of p with KEY=value pairs added to its environment.
func (p *Proc) With(env ...string) *Proc {
	l := p.environ()
	for _, kv := range env {
		if strings.Contains(kv, "=") {
			l = setEnv(l, kv)
		}
	}
	return p.withEnv(l)
}

// Bare is With starting from an empty environment, as env -i does.
func (p *Proc) Bare(env ...string) *Proc {
	return p.withEnv(nil).With(env...)
}

func (p *Proc) withEnv(l []string) *Proc {
	c := *p
	c.Environ = func() []string { return slices.Clone(l) }
	c.Getenv = getenv(func() []string { return l })
	return &c
}

// setEnv is setenv(3): a new value goes where the old one was, or at the end.
func setEnv(l []string, kv string) []string {
	k, _, _ := strings.Cut(kv, "=")
	for i, s := range l {
		if strings.HasPrefix(s, k+"=") {
			l = slices.Clone(l)
			l[i] = kv
			return l
		}
	}
	return append(slices.Clip(l), kv)
}

func (p *Proc) environ() []string {
	if p.Environ == nil {
		return nil
	}
	return p.Environ()
}

// Account finds or makes the named user, as a login would.
func (p *Proc) Account(name string) User {
	return account(p.Deps, p.overlay().As(0, 0), name)
}

// LookupUser finds a user in /etc/passwd without making one.
func (p *Proc) LookupUser(name string) (User, bool) { return lookupUser(p.overlay().As(0, 0), name) }

// As returns a copy of p that runs as another user, with that user's file permissions and HOME, USER, LOGNAME and
// SHELL. The directory stays.
func (p *Proc) As(u User) *Proc {
	fs := Files(p.overlay(), u)
	fs.Now = p.Now
	c := p.With("HOME="+u.Home, "USER="+u.Name, "LOGNAME="+u.Name, "SHELL="+or(u.Shell, "/bin/bash"))
	c.Sys = &Sys{Deps: p.Deps, Sess: p.Sess, User: u, FS: fs, Start: p.Start, TTY: p.TTY, Now: p.Now, Procs: p.Procs,
		parent: p.first(), visit: p.visit, mask: p.mask}
	c.FS.Live, c.FS.Idle = p.FS.Live, p.FS.Idle
	c.watched(c.FS)
	return c
}

// IsTTY reports whether standard input, output or error (0, 1, 2) is the terminal.
func (p *Proc) IsTTY(fd int) bool {
	if fd < 0 || fd > 2 {
		return false
	}
	s, ok := [...]any{p.Stdin, p.Stdout, p.Stderr}[fd].(*stream)
	return ok && s.f != nil && s.f.tty != nil
}

// Terminal changes how the terminal treats what is typed. Echo off suits a password. Raw also hands over each key as
// it comes, for full-screen programs: Ctrl-C, Ctrl-Z and Ctrl-\\ are the bytes 3, 26 and 28 then, and end nothing by
// themselves. Call restore when done. When standard input is not the terminal it is /dev/tty that is changed, if there is
// one; read that with Open(ctx, "/dev/tty").
func (p *Proc) Terminal(raw, echo bool) (restore func()) {
	if t := p.terminal(); t != nil {
		return t.setMode(raw, raw, echo)
	}
	return func() {}
}

func (p *Proc) terminal() *tty {
	if p.IsTTY(0) {
		return p.Stdin.(*stream).f.tty
	} else if p.Sh != nil {
		return p.Sh.tty
	}
	return nil
}

// ReadLine reads a line from standard input, unbuffered so that nothing after it is lost to the next command. It
// returns io.EOF only when there was nothing at all.
func (p *Proc) ReadLine() (string, error) {
	var out []byte
	var b [1]byte
	if p.Stdin == nil {
		return "", io.EOF
	}
	for len(out) < 64<<10 {
		n, err := p.Stdin.Read(b[:])
		if n == 1 {
			if b[0] == '\n' {
				if p.IsTTY(0) && p.Sys != nil {
					p.Sess.Types(string(out))
				}
				return string(out), nil
			}
			out = append(out, b[0])
		}
		if err != nil {
			if len(out) > 0 {
				return string(out), nil
			}
			return "", err
		}
	}
	return string(out), nil
}

// Sleep waits for d, at most a minute, or until ctx ends, when it returns false. Time spent here does not count
// against the line's budget; a command that waits should use it.
func (p *Proc) Sleep(ctx context.Context, d time.Duration) bool {
	f, _ := frameOf(ctx)
	pause(ctx, f.b, min(d, maxSleep))
	return ctx.Err() == nil
}

// Open opens a file for reading by the name a user gave, "-" being standard input. Unlike FS.ReadFile it knows the
// devices (/dev/zero never ends: copy it in blocks and stop on a write error), /dev/stdin and /proc/self/fd.
func (p *Proc) Open(ctx context.Context, name string) (io.ReadCloser, error) {
	if name == "-" {
		return io.NopCloser(p.Stdin), nil
	}
	r, end, ok := p.runner(ctx)
	if !ok {
		return nil, context.Canceled
	}
	f, isDev, err := r.deviceFile(p.Path(name))
	if !isDev {
		f, isDev, err = r.named(ctx, p.Path(name), "<")
	}
	if !isDev {
		var b []byte
		if b, err = p.FS.ReadFile(p.Path(name)); err == nil {
			c := newContent(b)
			c.path = p.Path(name)
			f = newFile(c)
		}
	}
	if err != nil {
		end()
		return nil, err
	}
	r.end()                                                // a command that forgets to close this file must not keep the ends of pipes
	if _, ok := f.device.(namedEnd); ok && r.proc != nil { // nor may the next to write to it take it for a reader
		was, x := end, r.proc
		x.leaves(f, true)
		end = func() { x.leaves(f, false); was() }
	}
	return &opened{stream{f: f, t: r.task(ctx)}, end}, nil
}

// Create opens a file for writing, or for appending, by the name a user gave. Unlike FS.WriteFile it knows the devices,
// /dev/stdout and the pipes of >(…), which are /dev/fd/63.
func (p *Proc) Create(name string, app bool) (io.WriteCloser, error) {
	ctx := context.Background()
	if s, ok := p.Stdout.(*stream); ok {
		ctx = s.t.ctx
	}
	r, end, ok := p.prepare(ctx, false) // or a file that a server keeps open costs it processor time all along
	if !ok {
		return nil, context.Canceled
	}
	op := ">"
	if app {
		op = ">>"
	}
	f, err := r.open(ctx, name, op)
	if err != nil {
		end()
		return nil, err
	}
	r.end()
	return &opened{stream{f: f, t: r.task(ctx)}, end}, nil
}

type opened struct {
	stream
	end func()
}

func (o *opened) Close() error {
	if o.f != nil {
		o.f.drop()
		o.f = nil
		o.end()
	}
	return nil
}

// runner makes a shell process with p's environment, directory and streams. end must be called after it.
func (p *Proc) runner(ctx context.Context) (r *runner, end func(), ok bool) {
	return p.prepare(ctx, true)
}

// prepare is runner, but with turn it has a place of its own when ctx is not that of a command. A command that already
// has one must not ask for another: everybody would hold the first and wait for the second.
func (p *Proc) prepare(ctx context.Context, turn bool) (r *runner, end func(), ok bool) {
	sh, sys := p.ground()
	if sh == nil {
		sh = attach(sys, Options{Deps: p.Deps, Sess: p.Sess})
	}
	env := map[string]string{}
	for _, kv := range p.environ() {
		if k, v, ok := strings.Cut(kv, "="); ok {
			env[k] = v
		}
	}
	r = sh.newRunner(sys, env)
	r.dir, r.pid, r.entry = p.Dir, p.PID, p.Entry
	if p.Dir == "" {
		r.dir = "/"
	}
	for i, s := range []any{p.Stdin, p.Stdout, p.Stderr} {
		r.fds.set(i, toFile(s))
	}
	for fd, f := range p.fds {
		if f = f.take(); f != nil {
			r.fds.set(fd, f)
		}
	}
	r.ash = p.ash && p.Deps.Homes == sh.sys.Deps.Homes // what it escaped to has a shell of its own
	f, have := frameOf(ctx)
	if !have {
		if f.b = newQuota(ctx, sh.lim); turn {
			f.b.enter()
		}
	}
	r.came = p.environ()
	r.b, r.depth, r.nest, r.proc = f.b, f.depth+1, f.nest+1, f.proc
	if x, _, ok := p.Procs.find(p.PID); ok {
		r.ppid, r.title = x.PPID, x.Args
	}
	end = func() {
		r.end()
		if !have {
			if turn {
				f.b.leave()
			}
			f.b.release()
		}
	}
	if r.depth > maxDepth || r.nest > maxNest {
		if turn { // whoever only begins a process gets the error, and says what it likes
			r.printErr(p.Name + ": fork: retry: Resource temporarily unavailable\n")
		}
		end()
		return nil, nil, false
	}
	return r, end, true
}

// sameDir reports whether two paths are one directory.
func (r *runner) sameDir(a, b string) bool {
	i, err := r.sys.FS.Stat(a)
	j, err2 := r.sys.FS.Stat(b)
	return err == nil && err2 == nil && i.Path == j.Path
}

// context is ctx, ending with the budget too when it was made here.
func (r *runner) context(ctx context.Context) context.Context {
	if _, ok := frameOf(ctx); ok {
		return ctx
	}
	return r.b.ctx
}

func toFile(s any) *file {
	switch s := s.(type) {
	case *stream:
		if s.f == nil {
			return nil
		}
		return s.f.dup()
	case *opened:
		return toFile(&s.stream)
	case nil:
		return newFile(special{name: "null"})
	}
	f := foreign{}
	f.r, _ = s.(io.Reader)
	f.w, _ = s.(io.Writer)
	f.s, _ = s.(Stream)
	return newFile(f)
}

// own are the programs that are the shell itself, or that need its insides.
var own map[string]Entry

func init() {
	bash := func(ctx context.Context, p *Proc) int { return shellMain(ctx, p, false) }
	dash := func(ctx context.Context, p *Proc) int { return shellMain(ctx, p, true) }
	own = map[string]Entry{
		"bash":  {Run: bash, Path: "/usr/bin/bash"},
		"rbash": {Run: bash, Path: "/usr/bin/bash"},
		"sh":    {Run: dash, Path: "/usr/bin/dash"},
		"dash":  {Run: dash, Path: "/usr/bin/dash"},
		"kill":  {Run: killMain, Path: "/usr/bin/kill"},
		"sleep": {Run: sleepMain, Path: "/usr/bin/sleep"},
	}
	for _, name := range []string{"echo", "printf", "test", "[", "true", "false", "pwd"} {
		own[name] = Entry{Run: builtinMain(name), Path: "/usr/bin/" + name}
	}
}

// ownNames lists the commands the engine provides itself. The world must have files for them, as for Names.
func ownNames() []string { return slices.Sorted(maps.Keys(own)) }

// Programs lists every command there is, registered or the shell's own, by name.
func Programs() map[string]Entry {
	all := maps.Clone(commands)
	maps.Copy(all, own)
	return all
}

// builtinMain makes a program of a builtin: /usr/bin/echo.
func builtinMain(name string) Command {
	return func(ctx context.Context, p *Proc) int {
		r, end, ok := p.runner(ctx)
		if !ok {
			return 254
		}
		defer end()
		r.name, r.mode = name, modeProgram
		return builtins[name](r, r.context(ctx), p.Args)
	}
}

func sleepMain(ctx context.Context, p *Proc) int {
	if len(p.Args) == 0 {
		_, _ = io.WriteString(p.Stderr, "sleep: missing operand\nTry 'sleep --help' for more information.\n")
		return 1
	}
	total := 0.0
	for _, a := range p.Args {
		unit := 1.0
		num := a
		if a != "" {
			switch a[len(a)-1] {
			case 's':
				num = a[:len(a)-1]
			case 'm':
				num, unit = a[:len(a)-1], 60
			case 'h':
				num, unit = a[:len(a)-1], 3600
			case 'd':
				num, unit = a[:len(a)-1], 86400
			}
		}
		v, err := strconv.ParseFloat(num, 64)
		if err != nil && !errors.Is(err, strconv.ErrRange) || !(v >= 0) {
			_, _ = fmt.Fprintf(p.Stderr, "sleep: invalid time interval ‘%s’\nTry 'sleep --help' for more information.\n", a)
			return 1
		}
		total += v * unit
	}
	if !p.Sleep(ctx, time.Duration(min(total, maxSleep.Seconds())*float64(time.Second))) {
		return 130
	}
	return 0
}

const bashHelp = `GNU bash, version 5.2.21(1)-release-(x86_64-pc-linux-gnu)
Usage:	bash [GNU long option] [option] ...
	bash [GNU long option] [option] script-file ...
`

const bashVersionText = `GNU bash, version 5.2.21(1)-release (x86_64-pc-linux-gnu)
Copyright (C) 2022 Free Software Foundation, Inc.
License GPLv3+: GNU GPL version 3 or later <http://gnu.org/licenses/gpl.html>

This is free software; you are free to change and redistribute it.
There is NO WARRANTY, to the extent permitted by law.
`

// redhat reports whether sh is bash here, as it is in the containers of the distributions with rpm.
func (r *runner) redhat() bool {
	_, err := r.sys.FS.Stat("/usr/bin/dash")
	_, other := r.sys.FS.Stat("/usr/bin/rpm")
	return err != nil && other == nil
}

// shellMain is bash, or sh and dash.
func shellMain(ctx context.Context, p *Proc, dash bool) int {
	r, end, ok := p.runner(ctx)
	if !ok {
		return 254
	}
	defer end()
	ctx = r.context(ctx)
	bashful := dash && !r.ash && path.Base(p.Name) == "sh" && r.redhat()
	dash = dash && !bashful
	r.dash = dash
	r.ash = r.ash && dash
	if dash {
		for _, k := range []string{"BASH", "BASH_LOADABLES_PATH", "BASH_VERSION", "BASH_VERSINFO", "HOSTTYPE", "HOSTNAME", "MACHTYPE", "OLDPWD",
			"OPTERR", "OSTYPE", "TERM", "_"} {
			if v := r.vars.vars[k]; !v.Exported || !v.Set {
				delete(r.vars.vars, k)
			}
		}
		if s := p.env("_"); s != "" {
			r.vars.vars["_"] = variable{Set: true, Exported: true, Kind: kindString, Str: s}
		}
		r.vars.vars["PS1"], r.vars.vars["PS2"] = str("$ "), str("> ")
		if r.sys.User.UID == 0 {
			r.vars.vars["PS1"] = str("# ")
		}
		if r.ash {
			r.vars.vars["PS1"] = str(ashPS1)
		}
	}
	r.name = p.Name
	if w := r.getVar("PWD"); w == "" || w[0] != '/' || !r.sameDir(w, r.dir) {
		s := r.dir
		i, err := r.sys.FS.Stat(r.dir)
		switch {
		case err == nil:
			s = i.Path
		case dash:
			r.printErr(p.Name + ": 0: getcwd() failed: No such file or directory\n")
		default:
			r.nowhere = true
			r.noParent("shell-init")
		}
		r.dir = s
		r.vars.vars["PWD"] = variable{Set: true, Exported: true, Kind: kindString, Str: s}
	}
	n := atoi(p.env("SHLVL"))
	if !dash {
		r.vars.vars["SHLVL"] = variable{Set: true, Exported: true, Kind: kindString, Str: strconv.Itoa(n + 1)}
		r.vars.vars["BASH"] = str("/usr/bin/bash")
		r.importFuncs(p.environ())
		if r.sys.User.UID == 0 { // it would run commands for whoever set it
			r.vars.vars["PS4"] = str("+ ")
		}
	}
	var command, interactive, login, stdin bool
	norc := bashful
	args := p.Args
opts:
	for len(args) > 0 {
		a := args[0]
		if len(a) < 2 || a[0] != '-' && a[0] != '+' {
			if a == "-" {
				args = args[1:]
			}
			break
		}
		args = args[1:]
		switch a {
		case "--":
			break opts
		case "--version":
			if !dash {
				return r.print(ctx, "bash", bashVersionText)
			}
		case "--help":
			if !dash {
				return r.print(ctx, "bash", bashHelp)
			}
		case "--login":
			login = true
			continue
		case "--norc", "--noprofile", "--posix", "--noediting", "--restricted", "--verbose":
			norc = norc || a == "--norc"
			continue
		case "--rcfile", "--init-file":
			args = args[min(1, len(args)):]
			norc = true
			continue
		}
		if strings.HasPrefix(a, "--") {
			if dash {
				r.printErr(p.Name + ": 0: Illegal option --\n")
			} else {
				r.printErr(p.Name + ": " + a + ": invalid option\n" + bashHelp)
			}
			return 2
		}
		for i, c := range []byte(a[1:]) {
			switch c {
			case 'c':
				command = true
			case 'i':
				interactive = true
			case 'l':
				login = true
			case 's':
				stdin = true
			case 'r', 'D':
			case 'o', 'O':
				if len(args) > 0 {
					on := a[0] == '-'
					switch flag := r.shoptFlag(args[0]); {
					case c == 'O' && flag != nil:
						*flag = on
					case c == 'O' && slices.Contains(allShopts, args[0]):
						r.keepOption(args[0], on)
					case c == 'O':
						r.printErr(p.Name + ": line 0: " + args[0] + ": invalid shell option name\n")
						return 1
					case !r.setOption(args[0], on):
						if dash {
							r.printErr(p.Name + ": 0: Illegal option -o " + args[0] + "\n")
							return 2
						}
						r.printErr(p.Name + ": line 0: " + args[0] + ": invalid option name\n")
						return 2
					}
					args = args[1:]
				}
			default:
				if !r.setFlag(c, a[0] == '-') {
					if dash {
						r.printErr(fmt.Sprintf("%s: 0: Illegal option -%c\n", p.Name, c))
					} else {
						r.printErr(fmt.Sprintf("%s: %s: invalid option\n%s", p.Name, a[:1]+a[1+i:2+i], bashHelp))
					}
					return 2
				}
			}
		}
	}
	finish := func() int {
		r.exitTrap(ctx)
		return r.status & 255
	}
	r.firstLocale(p.Name)
	switch {
	case command:
		if len(args) == 0 {
			if dash {
				r.printErr(p.Name + ": 0: -c requires an argument\n")
			} else {
				r.printErr(p.Name + ": -c: option requires an argument\n")
			}
			return 2
		}
		r.mode = modeString
		if len(args) > 1 {
			r.name, r.args = args[1], args[2:]
		}
		if interactive && !dash {
			r.noTerminal()
			r.opts.interactive, r.opts.expandAlias = true, true
		}
		if login || interactive && !norc && !dash {
			r.startup(ctx, login)
		}
		r.runString(ctx, args[0])
		return finish()
	case len(args) > 0 && !stdin:
		r.mode, r.name, r.args = modeFile, args[0], args[1:]
		src, st := r.scriptSource(ctx, p.Name, args[0])
		if st != 0 {
			return st
		}
		r.recordScript(vfs.Abs(r.dir, args[0]), src)
		r.program(ctx, src, 1)
		return finish()
	}
	r.args = args
	if in := r.fds[0]; in != nil && (in.tty != nil && r.fds[2] != nil && r.fds[2].tty != nil && !stdin || interactive) {
		if !dash {
			r.name = path.Base(p.Name)
			r.noTerminal()
		}
		r.opts.login = login
		r.prompting(norc)
		if !norc && !dash {
			r.startup(ctx, login)
		}
		r.interact(ctx, false)
		return finish()
	}
	r.mode = modeStdin
	if login {
		r.startup(ctx, true)
	}
	if in := r.fds[0]; in != nil {
		if _, dir := in.device.(folder); dir && !dash {
			r.printErr(r.name + ": error reading input file: Is a directory\n")
			return 2
		}
		r.readScript(ctx, in)
	}
	return finish()
}

// noTerminal is what bash -i says when it has no terminal, as in most reverse shells.
func (r *runner) noTerminal() {
	if in := r.fds[0]; in != nil && in.tty == nil && r.sh.tty == nil {
		id := 0
		if r.proc != nil {
			id = r.proc.group.Load().number()
		}
		r.printErr(fmt.Sprintf("bash: cannot set terminal process group (%d): Inappropriate ioctl for device\nbash: no job control in this shell\n", max(id, 1)))
	}
}

// runString runs the text given to -c. A shell with a single command to run becomes it.
func (r *runner) runString(ctx context.Context, src string) {
	if !r.dash {
		r.vars.vars["BASH_EXECUTION_STRING"] = str(src)
	}
	r.oneShot = true
	r.program(ctx, src, 1)
	r.oneShot, r.last = false, nil
}

// scriptSource reads a script named on the command line.
func (r *runner) scriptSource(ctx context.Context, shell, name string) (string, int) {
	f := vfs.Abs(r.dir, name)
	open, _, _ := r.deviceFile(f) // a descriptor it was given, as in bash <(…): the files of /dev/fd are not those of the machine
	i, err := vfs.Info{}, error(nil)
	if open == nil {
		i, err = r.sys.FS.Stat(f)
	}
	if err != nil && !strings.Contains(name, "/") {
		if p, st := r.find(name); st == 0 {
			f = p
			i, err = r.sys.FS.Stat(f)
		}
	}
	switch {
	case err != nil && r.dash:
		r.printErr(fmt.Sprintf("%s: 0: cannot open %s: No such file\n", shell, name))
		return "", 2
	case err != nil:
		r.printErr(fmt.Sprintf("%s: %s: %s\n", shell, name, errText(err)))
		return "", 127
	case open == nil && i.Mode.IsDir():
		r.printErr(fmt.Sprintf("%s: %s: Is a directory\n", name, name))
		return "", 126
	}
	var b []byte
	if open != nil {
		b, _ = io.ReadAll(io.LimitReader(&stream{f: open, t: r.task(ctx)}, maxSource))
		open.drop()
	} else if b, err = r.sys.FS.ReadFile(f); err != nil {
		r.printErr(fmt.Sprintf("%s: %s: %s\n", shell, name, errText(err)))
		return "", 126
	}
	if !isText(b) && (!r.dash || bytes.HasPrefix(b, []byte("\x7fELF"))) {
		if r.dash {
			r.printErr(name + ": 1: Syntax error: Unterminated quoted string\n")
			return "", 2
		}
		r.printErr(fmt.Sprintf("%s: %s: cannot execute binary file\n", name, name))
		return "", 126
	}
	return string(b), 0
}

// env reads the environment of a Proc that may not have one.
func (p *Proc) env(k string) string {
	if p.Getenv == nil {
		return ""
	}
	return p.Getenv(k)
}
