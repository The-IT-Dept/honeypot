package box

import (
	"context"
	"errors"
	"io"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

const (
	taskLife = 10 * time.Minute
	maxTasks = 64 // over all sources
)

var tasks = make(chan struct{}, maxTasks)

// Detach runs f apart from the command or request that asked for it: a container's first process, a screen session. f
// must end with its context, which stop and ten minutes end, unless a file is on its way to the visitor. Without room for another it reports false.
func Detach(sess *svc.Session, f func(context.Context)) (stop func(), ok bool) {
	select {
	case tasks <- struct{}{}:
	default:
		return func() {}, false
	}
	ctx, cancel := sess.Lasting(context.Background(), taskLife)
	sess.Go(func() {
		defer func() { cancel(); <-tasks }()
		f(ctx)
	})
	return cancel, true
}

// Busy reports whether a program that the attacker brought still runs in the table: such a one goes on after the script
// that started it has returned.
func Busy(l []shell.Process, since time.Time) bool {
	for _, x := range l {
		if x.CPU > 50 && !x.Start.Before(since) {
			return true
		}
	}
	return false
}

// endless commands keep a container up although nothing happens.
var endless = regexp.MustCompile(`\bsleep +(inf|\d{3,}|\d+[hd])|\btail +-[fF]|\bwhile +(true|:|\[ *1)|\bdaemon off\b`)

// Start runs the first process of the container, or args in its place, with the streams of o, in the background. over is
// called when it ends by itself or is stopped; one that would go on for ever is left running in name only.
func (b *Box) Start(sess *svc.Session, o shell.Options, args []string, over func(code int)) bool {
	o.Sess = sess
	own := len(args) == 0
	if own {
		args = b.Args
	}
	if len(args) == 0 {
		args = strings.Fields(Command(b.Image))
	}
	b.mu.Lock()
	b.again = time.Now()
	b.mu.Unlock()
	prompt := len(args) == 1 && IsShell(args[0])
	theirs := Foreign(b.from(), args)
	switch {
	case theirs:
	case prompt && o.TTY && o.Stdin == nil, own && !prompt && b.Base == "" && strings.Join(args, " ") == Command(b.Image) && !Ends(b.Image), server(args) != "":
		b.greet(o)
		return true
	case prompt && o.Stdin == nil: // it has nothing to read
		over(0)
		return true
	}
	if o.Stdout == nil {
		o.Stdout = io.Discard
	}
	var seen func(string) bool
	if out := o.Stdout; out != io.Discard {
		seen = func(s string) bool { _, err := io.WriteString(out, s); return err == nil }
	}
	o.Stdout = io.MultiWriter(&b.Log, o.Stdout)
	if o.Stderr != nil {
		o.Stderr = io.MultiWriter(&b.Log, o.Stderr)
	} else {
		o.Stderr = o.Stdout
	}
	begun := time.Now()
	if b.dropped.Load() { // while it was being made
		over(137)
		return true
	}
	stop, ok := Detach(sess, func(ctx context.Context) {
		if theirs { // it stays in the list when this ends
			if code, ended := b.runs(ctx, sess, args, seen); ended {
				over(code)
			}
			return
		}
		done := make(chan struct{})
		defer close(done)
		if len(b.binds()) > 0 {
			sess.Go(func() { // what it writes to the host shows there while it runs
				t := time.NewTicker(time.Second)
				defer t.Stop()
				for {
					select {
					case <-done:
						return
					case <-t.C:
						b.Sync(true)
					}
				}
			})
		}
		o.Init = !b.HostPID
		code := b.run(ctx, o, "", args)
		b.Sync(true)
		switch {
		case errors.Is(context.Cause(ctx), context.Canceled):
			over(137)
		case ctx.Err() == nil && !Busy(b.procs(sess), begun) && (!endless.MatchString(strings.Join(args, " ")) || time.Since(begun) <= 50*time.Second):
			over(code)
		}
	})
	b.ends.Lock()
	if b.stop = stop; b.dropped.Load() { // while this began
		stop()
	}
	b.ends.Unlock()
	return ok
}

// greet has a server say what it says when it starts.
func (b *Box) greet(o shell.Options) {
	s := b.greeting()
	_, _ = io.WriteString(&b.Log, s)
	if o.Stdout != nil {
		_, _ = io.WriteString(o.Stdout, s)
	}
}

// Stop ends what Start began.
func (b *Box) Stop() {
	b.ends.Lock()
	defer b.ends.Unlock()
	b.Log.end()
	if b.stop != nil {
		b.stop()
	}
}

// discard is Stop for a container that goes: what is about to start in it does not go on either.
func (b *Box) discard() {
	b.ends.Lock()
	b.dropped.Store(true)
	l := slices.Collect(maps.Keys(b.sess))
	b.ends.Unlock()
	b.Stop()
	for _, s := range l {
		s.Go(func() { b.part(s) }) // the caller has a lock, and this may take a while
	}
}

func (b *Box) procs(sess *svc.Session) []shell.Process {
	return b.Shell(shell.Options{Sess: sess}).Sys().Procs.List()
}

// Exec runs a command in the container with the streams of o, in dir if that is given, and returns its status.
func (b *Box) Exec(ctx context.Context, o shell.Options, dir string, args []string) int {
	b.Sync(false)
	defer b.Sync(true)
	return b.run(ctx, o, dir, args)
}

func (b *Box) run(ctx context.Context, o shell.Options, dir string, args []string) int {
	if dir == "" {
		dir = b.Workdir()
	}
	sh := b.Shell(o)
	defer func() {
		if b.dropped.Load() { // and its session has parted with it already
			sh.Sys().Settle(vfs.End)
		}
	}()
	if !b.Has(args[0]) {
		_, _ = io.WriteString(o.Stderr, NoProgram(args[0])+"\r\n")
		return 127
	}
	return sh.Exec(ctx, dir, Quote(args), args)
}

// NoProgram is runc's complaint about a program that is not in the image.
func NoProgram(name string) string {
	r := []rune(name)
	name = string(r[:min(len(r), 200)])
	if strings.Contains(name, "/") {
		return `OCI runtime exec failed: exec failed: unable to start container process: exec: "` + name + `": stat ` + name + `: no such file or directory: unknown`
	}
	return `OCI runtime exec failed: exec failed: unable to start container process: exec: "` + name + `": executable file not found in $PATH: unknown`
}

// NoStart is Docker's complaint when the first process of a container is a program that is not in its image.
func NoStart(name string) string {
	name = short(name, 200)
	why := "executable file not found in $PATH"
	if strings.Contains(name, "/") {
		why = "stat " + name + ": no such file or directory"
	}
	return `failed to create task for container: failed to create shim task: OCI runtime create failed: runc create failed: unable to start container process: error during container init: exec: "` + name + `": ` + why
}

// NoCard is Docker's complaint when a container shall have a GPU that is not there.
func NoCard(name string) string {
	return "failed to create task for container: failed to create shim task: OCI runtime create failed: runc create failed: unable to start container process: error during container init: error running prestart hook #0: exit status 1, stdout: , stderr: Auto-detected mode as 'legacy'\nnvidia-container-cli: device error: " + name + ": unknown device: unknown"
}

// IsShell reports whether a program is a shell, which reads commands when it gets no arguments.
func IsShell(s string) bool {
	switch path.Base(s) {
	case "sh", "bash", "ash", "dash":
		return true
	}
	return false
}

// Quote makes a command line of an argument list.
func Quote(args []string) string {
	q := make([]string, len(args))
	for i, s := range args {
		if q[i] = s; s == "" || strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-./=:,+@%") != "" {
			q[i] = "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
		}
	}
	return strings.Join(q, " ")
}
