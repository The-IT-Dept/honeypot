package shell

import (
	"context"
	"io"
	"strings"
	"time"
)

// Desk is a terminal of its own with a shell on it that belongs to no login, as screen and tmux keep them.
type Desk struct {
	s     *Shell
	timer *time.Timer
	over  chan struct{}
}

// Desk opens one of cols by rows on tty, with p's place and environment, and runs line there, or a shell that reads what
// is typed when line is empty. It lasts until that ends, somebody stops it, or nobody has watched it for leftLife and
// nothing on it goes on. ok is false when the source has too many that go on by themselves.
func (p *Proc) Desk(in io.Reader, out io.Writer, tty string, cols, rows int, line string, env map[string]string) (d *Desk, ok bool) {
	free, ok := berth(p.Sess.Src.Addr())
	if !ok {
		return nil, false
	}
	o := Options{Deps: p.Deps, Sess: p.Sess, TTY: true, Cols: cols, Rows: rows, Stdin: in, Stdout: out, Stderr: out, Window: true}
	if p.Sh != nil {
		o.Commands, o.CPU, o.Life = p.Sh.o.Commands, p.Sh.o.CPU, p.Sh.o.Life
	}
	fs := *p.FS
	sys := &Sys{Deps: p.Deps, Sess: p.Sess, User: p.User, FS: &fs, Start: p.Now(), TTY: tty, Now: p.Now, Procs: p.Procs, cols: cols, rows: rows, bare: p.bare, visit: p.visit, mask: p.mask, group: p.cgroup()}
	s := attach(sys, o)
	vars := map[string]string{}
	for _, kv := range p.environ() {
		k, v, _ := strings.Cut(kv, "=")
		vars[k] = v
	}
	for k, v := range env {
		vars[k] = v
	}
	s.login = s.newRunner(sys, vars)
	s.login.dir, s.login.ppid = p.Dir, p.PID
	life := s.alive(context.Background())
	d = &Desk{s: s, over: make(chan struct{})}
	since := time.Now()
	d.timer = time.AfterFunc(leftLife, func() {
		if !s.longer(since) {
			s.kill()
			return
		}
		d.timer.Reset(leftLife)
	})
	p.Sess.Go(func() {
		defer close(d.over)
		defer free()
		defer s.release()
		defer d.timer.Stop()
		if line != "" {
			s.runText(life, line)
		} else {
			s.converse(life)
		}
	})
	return d, true
}

// Over is closed when what ran on it has ended.
func (d *Desk) Over() <-chan struct{} { return d.over }

// Stop ends it and all that runs on it.
func (d *Desk) Stop() { d.s.kill() }

// Resize is Shell.Resize.
func (d *Desk) Resize(cols, rows int) { d.s.Resize(cols, rows) }

// Watched says whether somebody is looking: while they do, it does not grow old.
func (d *Desk) Watched(on bool) {
	if on {
		d.timer.Stop()
	} else {
		d.timer.Reset(leftLife)
	}
}
