package shell

import (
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

	"mvdan.cc/sh/v3/expand"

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

// Exec runs a command with p's environment, directory and streams, looking it up as a shell would, and returns its
// exit status: 127 when there is none, 126 when it may not be run. Shell builtins are found last.
func (p *Proc) Exec(ctx context.Context, name string, args ...string) int {
	r, end, ok := p.runner(ctx)
	if !ok {
		return 254
	}
	defer end()
	r.name = p.Name
	st := 0
	r.guard(func() {
		argv := append([]string{name}, args...)
		file, status := r.find(name)
		if b := r.builtin(name); status == statusMissing && b != nil && !strings.Contains(name, "/") {
			st = b(r, r.context(ctx), args)
			return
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
	r, end, ok := p.runner(context.Background())
	if !ok {
		return false
	}
	defer end()
	_, status := r.find(name)
	return status == 0
}

// Find returns the path a command name resolves to through PATH, or "".
func (p *Proc) Find(name string) string {
	r, end, ok := p.runner(context.Background())
	if !ok {
		return ""
	}
	defer end()
	f, _ := r.find(name)
	return f
}

// Script evaluates shell source, as sh -c does: args are $1 and so on.
func (p *Proc) Script(ctx context.Context, src string, args ...string) int {
	return p.Exec(ctx, "sh", append([]string{"-c", src, "sh"}, args...)...)
}

// With returns a copy of p with KEY=value pairs added to its environment.
func (p *Proc) With(env ...string) *Proc {
	m := map[string]string{}
	for _, kv := range append(p.environ(), env...) {
		if k, v, ok := strings.Cut(kv, "="); ok {
			m[k] = v
		}
	}
	return p.withEnv(m)
}

// Bare is With starting from an empty environment, as env -i does.
func (p *Proc) Bare(env ...string) *Proc {
	return p.withEnv(nil).With(env...)
}

func (p *Proc) withEnv(m map[string]string) *Proc {
	c := *p
	l := make([]string, 0, len(m))
	for k, v := range m {
		l = append(l, k+"="+v)
	}
	slices.Sort(l)
	c.Environ = func() []string { return slices.Clone(l) }
	c.Getenv = getenv(func() []string { return l })
	return &c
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
	fs := p.overlay().As(u.UID, u.GID)
	fs.Now = p.Now
	c := p.With("HOME="+u.Home, "USER="+u.Name, "LOGNAME="+u.Name, "SHELL="+or(u.Shell, "/bin/bash"))
	c.Sys = &Sys{Deps: p.Deps, Sess: p.Sess, User: u, FS: fs, Start: p.Start, TTY: p.TTY, Now: p.Now, Procs: p.Procs,
		parent: p.Sys, visit: p.visit}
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
// it comes, unechoed, for full-screen programs; Ctrl-C still ends the command. Call restore when done. It does nothing
// when standard input is not the terminal.
func (p *Proc) Terminal(raw, echo bool) (restore func()) {
	if !p.IsTTY(0) {
		return func() {}
	}
	return p.Stdin.(*stream).f.tty.setMode(raw, echo)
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
		var b []byte
		if b, err = p.FS.ReadFile(p.Path(name)); err == nil {
			f = newFile(newContent(b))
		}
	}
	if err != nil {
		end()
		return nil, err
	}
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
	sh := p.Sh
	if sh == nil {
		sh = attach(p.Sys, Options{Deps: p.Deps, Sess: p.Sess})
	}
	env := map[string]string{}
	for _, kv := range p.environ() {
		if k, v, ok := strings.Cut(kv, "="); ok {
			env[k] = v
		}
	}
	r = sh.newRunner(p.Sys, env)
	r.dir, r.pid = p.Dir, p.PID
	if p.Dir == "" {
		r.dir = "/"
	}
	for i, s := range []any{p.Stdin, p.Stdout, p.Stderr} {
		r.fds.set(i, toFile(s))
	}
	f, have := frameOf(ctx)
	if !have {
		f.b = newBudget(ctx, sh.lim)
		f.b.enter()
	}
	r.b, r.depth, r.nest = f.b, f.depth+1, f.nest+1
	end = func() {
		r.end()
		if !have {
			f.b.leave()
			f.b.release()
		}
	}
	if r.depth > maxDepth || r.nest > maxNest {
		r.printErr(p.Name + ": fork: retry: Resource temporarily unavailable\n")
		end()
		return nil, nil, false
	}
	return r, end, true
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
		"sleep": {Run: sleepMain, Path: "/usr/bin/sleep"},
	}
	for _, name := range []string{"echo", "printf", "test", "[", "true", "false", "pwd", "kill"} {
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

// shellMain is bash, or sh and dash.
func shellMain(ctx context.Context, p *Proc, dash bool) int {
	r, end, ok := p.runner(ctx)
	if !ok {
		return 254
	}
	defer end()
	ctx = r.context(ctx)
	r.dash = dash
	if dash {
		for _, k := range []string{"BASH", "BASH_VERSION", "BASH_VERSINFO", "HOSTTYPE", "HOSTNAME", "MACHTYPE", "OSTYPE"} {
			if !r.vars.vars[k].Exported {
				delete(r.vars.vars, k)
			}
		}
	}
	r.name = p.Name
	r.pid = p.PID
	n := atoi(p.env("SHLVL"))
	if !dash {
		r.setVar("SHLVL", strconv.Itoa(n+1))
		r.export("SHLVL")
	}
	var command, interactive, login, stdin, norc bool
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
					r.setOption(ctx, args[0], a[0] == '-', c == 'O')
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
		if r.jobs.running() {
			r.jobs.disown()
		}
		return r.status & 255
	}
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
		if login {
			r.startup(ctx, true)
		}
		r.opts.interactive = interactive
		r.program(ctx, args[0])
		return finish()
	case len(args) > 0 && !stdin:
		r.mode, r.name, r.args = modeFile, args[0], args[1:]
		src, st := r.scriptSource(p.Name, args[0])
		if st != 0 {
			return st
		}
		r.recordScript(vfs.Abs(r.dir, args[0]), src)
		r.program(ctx, src)
		return finish()
	}
	r.args = args
	if in := r.fds[0]; in != nil && in.tty != nil {
		if !dash {
			r.name = path.Base(p.Name)
		}
		r.opts.login = login
		r.prompting()
		if !norc && !dash {
			r.startup(ctx, login)
		}
		r.interact(ctx, false)
		return finish()
	}
	r.mode = modeStdin
	if r.fds[0] != nil {
		r.readScript(ctx, r.fds[0])
	}
	return finish()
}

// scriptSource reads a script named on the command line.
func (r *runner) scriptSource(shell, name string) (string, int) {
	f := vfs.Abs(r.dir, name)
	i, err := r.sys.FS.Stat(f)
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
	case i.Mode.IsDir():
		r.printErr(fmt.Sprintf("%s: %s: Is a directory\n", name, name))
		return "", 126
	}
	var b []byte
	if df, ok, _ := r.deviceFile(f); ok && df != nil { // sh /dev/stdin
		b, _ = io.ReadAll(io.LimitReader(&stream{f: df, t: r.task(r.b.ctx)}, maxSource))
		df.drop()
	} else if b, err = r.sys.FS.ReadFile(f); err != nil {
		r.printErr(fmt.Sprintf("%s: %s: %s\n", shell, name, errText(err)))
		return "", 126
	}
	if !isText(b) {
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

func (r *runner) export(name string) {
	s := r.vars.find(name)
	if s == nil {
		s = r.vars.global()
	}
	v := s.vars[name]
	v.Exported = true
	if v.Kind == expand.Unknown && v.Set {
		v.Kind = expand.String
	}
	s.vars[name] = v
}
