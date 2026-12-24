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
	"strings"
	"sync"
	"time"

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
	pipes  int64 // the number of standard output's pipe or socket, in /proc

	mu      sync.Mutex
	random  *rand.Rand
	history []string
	times   []time.Time // when each was typed
	noisy   []*job      // background jobs that may still write to the client
	saved   int         // how many of history are in the file already
	nosave  bool
	bangs   bangState
	sought  string // by ^R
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
	sys := &Sys{Deps: o.Deps, Sess: o.Sess, User: u, FS: over.As(u.UID, u.GID), Start: utc(), Now: utc,
		cols: o.Cols, rows: o.Rows, bare: o.Bare != nil}
	sys.FS.Now = utc
	if o.TTY {
		sys.TTY = "pts/0"
	}
	made := false
	sys.visit, made = visit(o.Deps, HomeKey(src), sys, o.Processes)
	sys.Procs = sys.visit.procs
	if o.Processes == nil {
		sys.arrive(made)
	}
	o.Sess.AtEnd(over, func() { // when hundreds leave at once, what they leave is a lot of work
		turn := o.Deps.Budget.Turns().Runner(src)
		turn.Enter(context.Background())
		defer turn.Leave()
		sys.Settle(vfs.End)
	})
	s := attach(sys, o)
	env := map[string]string{"SHELL": u.Shell, "PWD": u.Home, "LOGNAME": u.Name, "HOME": u.Home, "USER": u.Name,
		"LANG": "en_US.UTF-8", "PATH": loginPath, "SHLVL": "0"}
	if f := strings.Fields(o.Remote); len(f) == 4 {
		env["SSH_CONNECTION"] = o.Remote
		env["SSH_CLIENT"] = f[0] + " " + f[1] + " " + f[3]
		env["XDG_SESSION_TYPE"], env["XDG_SESSION_CLASS"], env["MOTD_SHOWN"] = "tty", "user", "pam"
		env["XDG_SESSION_ID"] = fmt.Sprint(3 + int(sys.Now().Sub(o.Deps.Machine.Boot).Minutes())/9)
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
	maps.Copy(env, o.Env)
	s.login = s.newRunner(sys, env)
	s.login.dir = u.Home
	if i, err := sys.FS.Stat(u.Home); err != nil || !i.Mode.IsDir() {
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
	s := &Shell{o: o, sys: sys, lim: newLimits(o.Deps.Budget, sys.Sess.Src.Addr()), pipes: pipeIDs.Add(3)}
	s.screen = &screen{lim: s.lim, crlf: o.TTY}
	if o.TTY {
		s.tty = newTTY(s, o.Stdin, o.Stdout)
		o.Stderr = o.Stdout
		s.stdin = newFile(&screenEnd{s: s.screen, w: o.Stdout, in: s.tty})
		s.stdin.tty = s.tty
	} else {
		s.stdin = newFile(&input{p: newPipe(64 << 10), src: o.Stdin, start: sys.Sess.Go})
	}
	s.stdout = newFile(&screenEnd{s: s.screen, w: o.Stdout, in: s.tty})
	s.stderr = newFile(&screenEnd{s: s.screen, w: o.Stderr, in: s.tty})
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

// begin readies the login's runner for ctx and shows it in the process table, below the sshd that serves it.
func (s *Shell) begin(ctx context.Context, args string) (_ context.Context, end func()) {
	r, u, ps := s.login, s.sys.User.Name, s.sys.Procs
	who, parent := "?", "sshd: "+u+"@notty"
	if s.tty != nil {
		who, parent = s.sys.TTY, "sshd: "+u+"@"+s.sys.TTY
	}
	b := newQuota(ctx, s.lim)
	r.b = b
	now := s.sys.Now()
	var daemon *process
	leave := func() {}
	if s.sys.Sess.Service == "ssh" || s.o.Remote != "" {
		daemon, leave = ps.live(ctx, s.sys, Process{PPID: 1, User: u, TTY: "?", Stat: "S", Start: now, VSZ: 17840, RSS: 8212, Args: parent}, r.b, nil, nil)
		r.ppid = daemon.pid
		ctx = daemon.ctx
	}
	pid := 0
	if s.o.Init {
		pid = 1
	}
	p, done := ps.live(ctx, s.sys, Process{PID: pid, PPID: r.ppid, User: u, TTY: who, Stat: "Ss", Start: now, VSZ: 11148, RSS: 5376, Args: args}, r.b, daemon, &group{})
	r.proc, r.pid, r.title = p, p.pid, args
	p.describe(r, "/usr/bin/bash", []string{args})
	r.sys = s.sys.forProcess(p, r.umask)
	if in, ok := s.stdin.device.(*input); ok && in.ctx == nil {
		in.ctx = ctx
	}
	if s.tty != nil {
		s.tty.begin(ctx)
	}
	return p.ctx, func() {
		done()
		leave()
		b.release() // r.b is that of the last line by now
		r.sys, r.proc = s.sys, nil
	}
}

// Run evaluates a script, as sshd does for an exec request, and returns its exit status. Variables, functions and the
// working directory stay for the next Run; a script that calls exit ends only itself.
func (s *Shell) Run(ctx context.Context, src string) int {
	pctx, end := s.begin(ctx, "bash -c "+src)
	defer end()
	r := s.login
	r.mode, r.name = modeString, "bash"
	r.opts.interactive = false
	r.setVar("SHLVL", "1")
	r.firstLocale(r.name)
	st := s.line(pctx, r, src, func(ctx context.Context) {
		r.runString(ctx, src)
		r.exitTrap(ctx)
	})
	r.flow = flowNone
	s.linger(ctx)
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
	s.linger(ctx)
	return st
}

// linger waits for background jobs that still write to the client, as sshd keeps a channel open for them.
func (s *Shell) linger(ctx context.Context) {
	s.mu.Lock()
	jobs := s.noisy
	s.noisy = nil
	s.mu.Unlock()
	t := time.NewTimer(lingerWait)
	defer t.Stop()
wait:
	for _, j := range jobs {
		select {
		case <-j.done:
		case <-ctx.Done():
			break wait
		case <-t.C:
			break wait
		}
	}
	s.screen.mu.Lock()
	defer s.screen.mu.Unlock()
	for _, j := range jobs {
		j.b.muted = true
	}
}

// line evaluates one line under its own budget and records it. The status is that of its last command.
func (s *Shell) line(ctx context.Context, r *runner, src string, eval func(context.Context)) int {
	start, wall := s.sys.Now(), time.Now()
	dir := r.dir
	p := r.proc
	b := newQuota(p.outer, s.lim) // what it leaves in the background does not end with the shell
	b.enter()
	defer b.release()
	defer b.leave()
	fg, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	defer context.AfterFunc(b.ctx, func() { cancel(context.Cause(b.ctx)) })()
	defer p.serve(b, func() { cancel(errInterrupt) })()
	if s.tty != nil && r.fds[0] != nil {
		defer s.tty.foreground(func(sig int) {
			if r.mode == modePrompt && sig == sigTSTP {
				return
			}
			p.group.signal(sig)
		})()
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
		r.status, r.flow = 128+died(fg), flowExit
	}
	if r.flow != flowExit {
		r.flow = flowNone
	}
	r.reap()
	s.record(r, src, start, time.Since(wall), dir)
	return r.status
}

// record logs a command line.
func (s *Shell) record(r *runner, src string, at time.Time, took time.Duration, dir string) {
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
func (s *Shell) Interactive(ctx context.Context) int {
	outer := ctx
	ctx, end := s.begin(ctx, "-bash")
	defer end()
	r := s.login
	r.name = "-bash"
	r.setVar("SHLVL", "1")
	if s.tty == nil {
		r.mode = modeStdin
		r.readScript(ctx, s.stdin)
	} else {
		s.banner(ctx)
		r.guard(func() { r.interact(ctx, true) })
	}
	s.linger(outer)
	return r.status
}

// banner is what sshd and login print before the first prompt.
func (s *Shell) banner(ctx context.Context) {
	t := task{ctx: ctx}
	last := ""
	if s.sys.visit != nil {
		last = s.sys.visit.login(s.sys, s.sys.Sess.Src.Addr().String())
	}
	if _, err := s.sys.FS.Stat(s.sys.User.Home + "/.hushlogin"); err == nil {
		return
	}
	for _, p := range []string{"/run/motd.dynamic", "/etc/motd"} {
		if b, err := s.sys.FS.ReadFile(p); err == nil && len(b) > 0 {
			_, _ = s.stdout.write(t, b)
		}
	}
	// sshd writes CR LF itself and the terminal turns its LF into another CR LF.
	_, _ = s.stdout.write(t, []byte("Last login: "+last+"\r\n"))
}

var _ io.Writer = (*stream)(nil)
