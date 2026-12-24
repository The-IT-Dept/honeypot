package box

import (
	"context"
	"io"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
)

const (
	taskLife = 10 * time.Minute
	maxTasks = 64 // over all sources
)

var tasks = make(chan struct{}, maxTasks)

// Detach runs f apart from the command or request that asked for it: a container's first process, a screen session. f
// must end with its context, which stop and ten minutes end. Without room for another it reports false.
func Detach(sess *svc.Session, f func(context.Context)) (stop func(), ok bool) {
	select {
	case tasks <- struct{}{}:
	default:
		return func() {}, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), taskLife)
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
	switch {
	case prompt && o.TTY && o.Stdin == nil, own && !prompt && strings.Join(args, " ") == Command(b.Image), server(args) != "":
		return true
	case prompt && o.Stdin == nil: // it has nothing to read
		over(0)
		return true
	}
	if o.Stdout == nil {
		o.Stdout = io.Discard
	}
	o.Stdout = io.MultiWriter(&b.Log, o.Stdout)
	if o.Stderr != nil {
		o.Stderr = io.MultiWriter(&b.Log, o.Stderr)
	} else {
		o.Stderr = o.Stdout
	}
	begun := time.Now()
	stop, ok := Detach(sess, func(ctx context.Context) {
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
		case ctx.Err() == context.Canceled:
			over(137)
		case ctx.Err() == nil && !Busy(b.procs(sess), begun) && (!endless.MatchString(strings.Join(args, " ")) || time.Since(begun) <= 50*time.Second):
			over(code)
		}
	})
	b.mu.Lock()
	b.stop = stop
	b.mu.Unlock()
	return ok
}

// Stop ends what Start began.
func (b *Box) Stop() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.stop != nil {
		b.stop()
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
