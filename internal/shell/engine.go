package shell

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/rand/v2"
	"net/netip"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// Shell is one login's shell. Its variables, working directory and history last from one Run to the next. Use it from
// one goroutine at a time, except for Resize.
type Shell struct {
	o      Options
	sys    *Sys
	lim    *limits
	screen *screen
	stdin  *file
	stdout *file
	stderr *file
	tty    *tty // nil without a terminal
	login  *runner
	pipes  int64        // the number of standard output's pipe or socket, in /proc
	signal atomic.Int32 // that ended it in the last line

	mu      sync.Mutex
	random  *rand.Rand
	history []string
	times   []time.Time // when each was typed
	saved   int         // how many of history are in the file already
	nosave  bool

	life   context.Context // of what it starts: see stay.go
	die    context.CancelCauseFunc
	hangUp func()        // ends sshd's process for it
	within []string      // the environment of the service that does itself what is run
	gone   chan struct{} // closed when the client has gone
	lease  func()        // gives back a place in served
}

// New opens a login shell. The user is made if the machine does not have one of that name, and sees the files that
// earlier logins from the same source left.
func New(o Options) *Shell {
	if o.Sess == nil {
		o.Sess = svc.NewSession(o.Deps.Bus, "shell", netip.AddrPort{}, 0)
	}
	src := o.Sess.Src.Addr()
	u := Account(o.Deps, src, o.User)
	over := o.Deps.Homes.For(HomeKey(src))
	o.Deps = o.Deps.Seen(src)
	sys := &Sys{Deps: o.Deps, Sess: o.Sess, User: u, FS: Files(over, u), Start: utc(), Now: utc,
		cols: o.Cols, rows: o.Rows, bare: o.Bare != nil}
	sys.FS.Now = utc
	sys.login, sys.number = o.Remote != "", o.Env["XDG_SESSION_ID"]
	if o.TTY {
		sys.TTY = or(o.Line, "pts/0") // before arrive, whose jobs may look at it at once
	}
	made := false
	sys.visit, made = visit(o.Deps, HomeKey(src), sys, o.Processes)
	sys.Procs = sys.visit.procs
	if o.Processes == nil {
		sys.arrive(made)
		sys.resume(made)
	}
	o.Sess.AtEnd(over, sys.settleAll)
	s := attach(sys, o)
	env := map[string]string{"SHELL": u.Shell, "PWD": u.Home, "LOGNAME": u.Name, "HOME": u.Home, "USER": u.Name,
		"LANG": "en_US.UTF-8", "PATH": loginPath, "SHLVL": "0"}
	if f := strings.Fields(o.Remote); len(f) == 4 {
		env["SSH_CONNECTION"] = o.Remote
		env["SSH_CLIENT"] = f[0] + " " + f[1] + " " + f[3]
		env["XDG_SESSION_TYPE"], env["XDG_SESSION_CLASS"], env["MOTD_SHOWN"] = "tty", "user", "pam"
		env["XDG_SESSION_ID"] = sys.session()
		env["XDG_RUNTIME_DIR"] = fmt.Sprintf("/run/user/%d", u.UID)
		env["DBUS_SESSION_BUS_ADDRESS"] = "unix:path=" + env["XDG_RUNTIME_DIR"] + "/bus"
		if o.TTY {
			env["SSH_TTY"] = "/dev/" + sys.TTY
		}
	}
	if o.TTY {
		env["TERM"] = "xterm-256color"
	}
	if o.Bare != nil {
		clear(env)
		for _, kv := range o.Bare {
			k, v, _ := strings.Cut(kv, "=")
			env[k] = v
		}
	}
	home := u.Home
	if o.Bare == nil && !o.TTY && o.Remote == "" {
		if l, dir, ok := Served(sys); ok {
			clear(env)
			for _, kv := range l {
				if k, v, _ := strings.Cut(kv, "="); o.Few == nil || slices.Contains(o.Few, k) {
					env[k] = v
				}
			}
			if home = dir; o.Within {
				s.within = l
			} else {
				env["PWD"], env["SHLVL"] = dir, "0"
			}
		}
	}
	maps.Copy(env, o.Env)
	s.login = s.newRunner(sys, env)
	for k, v := range map[string]string{"HOME": u.Home, "SHELL": u.Shell} { // which bash has also when nobody gave it any
		if o.Bare == nil && env[k] == "" {
			s.login.vars.vars[k] = str(v)
		}
	}
	s.login.dir = or(o.Dir, home)
	if i, err := sys.FS.Stat(s.login.dir); err != nil || !i.Mode.IsDir() {
		s.login.dir = "/"
	}
	if o.Bare == nil {
		s.login.setVar("PWD", s.login.dir)
	}
	return s
}

// utc is the machine's clock: servers are kept in UTC, whatever the host this runs on.
func utc() time.Time { return time.Now().UTC() }

const loginPath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/games:/usr/local/games:/snap/bin"

// attach builds the plumbing over sys: New's, or that of a command run by a test without a shell.
func attach(sys *Sys, o Options) *Shell {
	s := &Shell{o: o, sys: sys, lim: newLimits(o.Deps.Budget, sys.Sess.Src.Addr(), !sys.Sess.Inside()), pipes: pipeIDs.Add(3),
		gone: make(chan struct{}), hangUp: func() {}}
	s.screen = &screen{lim: s.lim, crlf: o.TTY, sess: sys.Sess}
	if o.TTY {
		s.tty = newTTY(s, o.Stdin, o.Stdout)
		o.Stderr = o.Stdout
		s.stdin = newFile(&screenEnd{s: s.screen, w: o.Stdout, in: s.tty, stays: o.Stays, paced: o.Paced})
		s.stdin.tty = s.tty
	} else {
		s.stdin = newFile(&input{p: newPipe(64 << 10), src: o.Stdin, start: sys.Sess.Go})
	}
	s.stdout = newFile(&screenEnd{s: s.screen, w: o.Stdout, in: s.tty, stays: o.Stays, paced: o.Paced})
	s.stderr = newFile(&screenEnd{s: s.screen, w: o.Stderr, in: s.tty, stays: o.Stays, paced: o.Paced})
	s.stdout.tty, s.stderr.tty = s.tty, s.tty
	return s
}

// Sys is the state its commands share.
func (s *Shell) Sys() *Sys { return s.sys }

func (s *Shell) rng() *rand.Rand {
	return rand.New(rand.NewPCG(rand.Uint64(), rand.Uint64())) //nolint:gosec // the content of a fake /dev/urandom
}

func (s *Shell) rand(n int) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.random == nil {
		s.random = s.rng()
	}
	return s.random.IntN(n)
}

// begin readies the login's runner for ctx and shows it in the process table, below the sshd that serves it. What it
// starts lives on when ctx has ended, and when the login is over.
func (s *Shell) begin(ctx context.Context, args string) (_ context.Context, end func()) {
	life := s.alive(ctx)
	r, u, ps := s.login, s.sys.User.Name, s.sys.Procs
	who, parent := "?", "sshd: "+u+"@notty"
	if s.tty != nil {
		who, parent = s.sys.TTY, "sshd: "+u+"@"+s.sys.TTY
	}
	b := newQuota(life, s.lim)
	r.b = b
	s.ends()
	now := s.sys.Now()
	var daemon, above *process
	hang := func() {}
	if !s.o.Window && s.o.Bare == nil && (s.sys.Sess.Service == "ssh" || s.o.Remote != "") {
		x := Process{PID: s.o.PID, PPID: ps.listener(), User: u, TTY: "?", Stat: "S", Start: now, VSZ: 17840, RSS: 8212, Args: parent}
		of, over := life, hang
		if s.sys.User.UID != 0 { // the one that root keeps, which the logs name, has let another go on as the user
			first := x
			first.User, first.Stat, first.VSZ, first.RSS, first.Args = "root", "Ss", 14964, 10240, "sshd: "+u+" [priv]"
			above, over = ps.live(life, s.sys, first, r.b, nil, nil)
			above.uid = 0
			of, x.PID, x.PPID = above.ctx, 0, above.pid
		}
		daemon, hang = ps.live(of, s.sys, x, r.b, nil, nil)
		r.ppid = daemon.pid
		if end := hang; above != nil {
			hang = func() { end(); over() }
		}
	}
	if daemon == nil && r.ppid == 0 && !s.o.Window && s.o.Bare == nil && s.o.Processes == nil && !s.o.Init && Daemon != nil {
		r.ppid = Daemon(s.sys)
	}
	x := Process{PPID: r.ppid, User: u, TTY: who, Stat: "Ss", Start: now, VSZ: 11148, RSS: 5376, Args: args}
	if s.o.Init {
		x.PID = 1
	} else if s.within != nil {
		x.PID, r.given = r.ppid, s.within
	}
	p, done := ps.live(ctx, s.sys, x, r.b, daemon, &group{})
	p.outer, p.lasting, p.serves = life, s.tty != nil, s.within != nil && p.pid == r.ppid
	for _, x := range []*process{above, daemon} {
		if x != nil {
			x.mu.Lock()
			x.login = p
			x.mu.Unlock()
		}
	}
	s.mu.Lock()
	s.hangUp = sync.OnceFunc(hang)
	s.mu.Unlock()
	r.proc, r.pid, r.title = p, p.pid, args
	p.about.env = sync.OnceValue(r.exports())
	p.describe(r, "/usr/bin/bash", []string{args})
	r.sys = s.sys.forProcess(p, r.umask)
	if in, ok := s.stdin.device.(*input); ok && in.ctx == nil {
		in.ctx = life
	}
	if s.tty != nil {
		s.tty.begin(ctx)
	}
	if s.o.OnStart != nil {
		s.o.OnStart()
	}
	return p.ctx, func() {
		done()
		s.linger(ctx)
		b.release()     // r.b is that of the last line by now
		if !s.leave() { // which has nothing to do unless something is left
			s.kill()
		}
		s.hangUp()
		r.sys, r.proc = s.sys, nil
	}
}

// Run evaluates a script, as sshd does for an exec request, and returns its exit status. Variables, functions and the
// working directory stay for the next Run; a script that calls exit ends only itself.
func (s *Shell) Run(ctx context.Context, src string) int {
	return s.stay(ctx, func(ctx context.Context) int { return s.runText(ctx, src) })
}

func (s *Shell) runText(ctx context.Context, src string) int {
	pctx, end := s.begin(ctx, "bash -c "+src)
	defer end()
	r := s.login
	r.mode, r.name = modeString, "bash"
	r.opts.interactive = false
	r.setVar("SHLVL", "1")
	r.firstLocale(r.name)
	s.greet(pctx, r)
	st := s.line(pctx, r, src, func(ctx context.Context) {
		r.runString(ctx, src)
		r.exitTrap(ctx)
	})
	r.flow = flowNone
	return st
}

// Exec starts one program in dir with the environment the shell was given, as the runtime of a container does: no shell
// is between them. line is how it is written down.
func (s *Shell) Exec(ctx context.Context, dir, line string, argv []string) int {
	pctx, end := s.begin(ctx, strings.Join(argv, " "))
	defer end()
	r := s.login
	r.mode, r.dir, r.given = modeString, dir, s.o.Bare
	st := s.line(pctx, r, line, func(ctx context.Context) {
		file, status := r.find(argv[0])
		if status != 0 {
			r.status = 127
			return
		}
		r.direct = instead
		r.status = r.execute(ctx, file, argv)
	})
	r.flow = flowNone
	return st
}

// greet runs the script that sshd has for a login before it starts what was asked for: the user's own, or else that of
// the machine. Intruders have it put their keys back.
func (s *Shell) greet(ctx context.Context, r *runner) {
	if s.sys.Sess.Service != "ssh" || s.o.Bare != nil || s.o.Window {
		return
	}
	for _, f := range []string{s.sys.User.Home + "/.ssh/rc", "/etc/ssh/sshrc"} {
		if i, err := s.sys.FS.Stat(f); err != nil || i.Mode.IsDir() {
			continue
		}
		s.line(ctx, r, "", func(ctx context.Context) { r.program(ctx, "(/bin/sh "+quoteSingle(f)+" </dev/null)", 1) })
		r.status, r.flow = 0, flowNone
		return
	}
}

// line evaluates one line under its own budget and records it. The status is that of its last command. src is empty for
// what nobody typed.
func (s *Shell) line(ctx context.Context, r *runner, src string, eval func(context.Context)) int {
	if OnRun != nil {
		OnRun(s.sys, src)
	}
	start, wall := s.sys.Now(), time.Now()
	dir := r.dir
	p := r.proc
	b := newQuota(p.outer, s.lim) // what it leaves in the background does not end with the shell
	b.mu.Lock()
	b.shell = p
	b.mu.Unlock()
	b.enter()
	defer b.release()
	defer b.leave()
	fg, cancel := context.WithCancelCause(budget.With(ctx, s.lim.hold()))
	defer cancel(nil)
	defer context.AfterFunc(b.ctx, func() { cancel(context.Cause(b.ctx)) })()
	defer p.serve(b, func() { cancel(errInterrupt) })()
	if s.tty != nil && r.fds[0] != nil {
		defer s.tty.foreground(func(sig int) {
			if r.mode == modePrompt && sig == sigTSTP {
				return
			}
			p.group.Load().signal(sig)
		})()
	}
	if src != "" {
		defer s.sys.Sess.Begin(event.Event{Kind: event.Command, User: r.sys.User.Name, Command: strings.TrimRight(src, "\r\n"), Data: map[string]any{"cwd": dir}})()
	}
	old := r.b
	if r.b = b; r == s.login {
		r.nest, r.depth, old = 0, 0, b
	}
	r.guard(func() { eval(r.framed(fg)) })
	r.b = old
	why := context.Cause(b.ctx)
	if why == nil {
		why = context.Cause(fg)
	}
	switch {
	case errors.Is(why, errKilled):
		r.printErr("Killed\n")
		r.status = 137
	case errors.Is(why, errForks):
		r.errorf("fork: Resource temporarily unavailable")
		r.status = 254
	case errors.Is(why, errInterrupt):
		r.printErr("\n")
		r.status = 130
	case died(fg) != 0:
		s.signal.Store(int32(died(fg))) //nolint:gosec // at most 64
		r.status, r.flow = 128+died(fg), flowExit
	}
	if r.flow != flowExit {
		r.flow = flowNone
	}
	if r.reap(); src == "" {
		return r.status
	}
	s.record(r, src, b.reached(), start, time.Since(wall), dir)
	return r.status
}

// Signalled is the signal that the shell died of, or 0.
func (s *Shell) Signalled() int { return int(s.signal.Load()) }

// record logs a command line, with the limits that it reached.
func (s *Shell) record(r *runner, src, limit string, at time.Time, took time.Duration, dir string) {
	defer s.sys.Settle(vfs.Line)
	src = strings.TrimRight(src, "\r\n")
	if strings.TrimSpace(src) == "" {
		return
	}
	r.mark(src)
	e := event.Event{Kind: event.Command, Time: at.UTC(), User: r.sys.User.Name, Command: src,
		Data: map[string]any{"status": r.status, "duration_ms": took.Milliseconds(), "cwd": dir}}
	if s.o.TTY {
		e.Data["tty"] = true
	}
	if limit != "" {
		e.Data["limit"] = limit
	}
	if len(src) > event.MaxField { // the event has the beginning, and the sample all of it
		e.SHA256, _ = s.sys.Deps.Quarantine.Put([]byte(src))
		e.Size = int64(len(src))
	}
	if s.o.OnCommand == nil || s.o.OnCommand(&e) {
		s.sys.Sess.Log(e)
	}
}

// guard turns a panic into a crash of the pretend program.
func (r *runner) guard(f func()) {
	defer func() {
		if p := recover(); p != nil {
			r.panicked(p)
			r.status, r.flow = 139, flowDiscard
		}
	}()
	f()
}

func (r *runner) panicked(p any) {
	r.sys.Sess.Log(event.Event{Kind: event.Internal, Data: map[string]any{"panic": fmt.Sprint(p), "stack": string(debug.Stack())}})
	r.printErr("Segmentation fault (core dumped)\n")
}

// Resize tells the shell its terminal changed size.
func (s *Shell) Resize(cols, rows int) {
	if cols <= 0 || rows <= 0 || cols > 10_000 || rows > 10_000 {
		return
	}
	s.sys.mu.Lock()
	s.sys.cols, s.sys.rows = cols, rows
	s.sys.mu.Unlock()
}

// Interactive shows the login banner and a prompt, and runs what is typed until exit, end of input or ctx. It does its
// own line editing: Stdin is a raw terminal and Stdout must be given CR LF. Without a TTY it reads commands from Stdin
// with no prompt and no echo, as bash does when its input is not a terminal. It returns the last exit status. Close Stdin
// after it, or end the session: a goroutine of the session is still reading it.
func (s *Shell) Interactive(ctx context.Context) int { return s.stay(ctx, s.converse) }

func (s *Shell) converse(ctx context.Context) int {
	name := "-bash"
	if s.o.Plain {
		name = "/bin/bash"
	}
	ctx, end := s.begin(ctx, name)
	defer end()
	r := s.login
	r.name = name
	r.setVar("SHLVL", "1")
	if s.tty == nil {
		r.mode = modeStdin
		s.greet(ctx, r)
		r.readScript(ctx, s.stdin)
	} else {
		if !s.o.Window && !s.o.Ungreeted && !s.o.Plain {
			s.banner(ctx)
			s.greet(ctx, r)
		}
		r.guard(func() {
			if s.o.Plain {
				r.prompting(false)
				r.aside(ctx, func(ctx context.Context) { r.startup(ctx, false) })
			}
			r.interact(ctx, !s.o.Plain)
		})
	}
	s.unread()
	return r.status
}

// banner is what sshd and login print before the first prompt.
func (s *Shell) banner(ctx context.Context) {
	t := task{ctx: ctx}
	last := ""
	if s.sys.visit != nil {
		last = s.sys.visit.login(s.sys, s.sys.Sess.Src.Addr().String())
	}
	if s.o.Last != "" {
		last = s.o.Last
	}
	if _, err := s.sys.FS.Stat(s.sys.User.Home + "/.hushlogin"); err == nil {
		return
	}
	for _, p := range []string{"/run/motd.dynamic", "/etc/motd"} {
		if b, err := s.sys.FS.ReadFile(p); err == nil && len(b) > 0 {
			_, _ = s.stdout.write(t, b)
		}
	}
	if s.o.Mute {
		return
	}
	// sshd writes CR LF itself and the terminal turns its LF into another CR LF.
	_, _ = s.stdout.write(t, []byte("Last login: "+last+"\r\n"))
}

var _ io.Writer = (*stream)(nil)
