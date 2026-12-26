package shell

import (
	"context"
	"fmt"
	"io"
	"slices"
)

// Pty is a pseudoterminal. A program holds one end of it; the other is a terminal like that of a login, so that a shell
// which is started on it prompts and edits lines, as those who came in without a terminal want it.
type Pty struct {
	Name string // "pts/1"
	s    *Shell
	f    *file
}

// NewPty makes one: what is typed is read from in, and what the programs on it say goes to out. over is called when the
// last of them has let go.
func (p *Proc) NewPty(in io.Reader, out io.Writer, over func()) *Pty {
	name := ""
	for n := 1; name == "" || slices.ContainsFunc(p.Procs.List(), func(x Process) bool { return x.TTY == name }); n++ {
		name = fmt.Sprintf("pts/%d", n)
	}
	from := p.Sh
	if from == nil {
		from = attach(p.Sys, Options{Deps: p.Deps, Sess: p.Sess})
	}
	o := from.o
	o.TTY = true
	sys := p.on(&Sys{TTY: name})
	s := &Shell{o: o, sys: sys, lim: from.lim, pipes: pipeIDs.Add(3), life: from.life, die: from.die, gone: from.gone, hangUp: func() {}}
	s.screen = &screen{lim: s.lim, crlf: true}
	s.tty = newTTY(s, in, out)
	end := &screenEnd{s: s.screen, w: out, in: s.tty, over: over}
	s.stdin = newFile(end)
	s.stdin.tty = s.tty
	s.stdout, s.stderr = s.stdin, s.stdin // not counted: they are the shell's own, for echo and prompts
	y := &Pty{Name: name, s: s, f: s.stdin}
	return y
}

// on is what the commands on t's terminal share.
func (p *Proc) on(t *Sys) *Sys {
	c := &Sys{Deps: p.Deps, Sess: p.Sess, User: p.User, FS: p.FS, Start: p.Start, TTY: t.TTY, Now: p.Now, Procs: p.Procs, visit: p.visit, mask: p.mask, bare: p.bare, group: p.cgroup()}
	if t.Procs != nil {
		c.parent = t
	}
	return c
}

// Begin starts to take what is typed. It must be called once, before anything reads.
func (y *Pty) Begin(ctx context.Context) { y.s.tty.begin(ctx) }

// Stream is the terminal for a program of ctx, as standard input, output or both.
func (y *Pty) Stream(ctx context.Context) io.ReadWriter {
	f, _ := frameOf(ctx)
	return &stream{f: y.f, t: task{ctx: ctx, b: f.b}}
}

// Close is the end of its maker's hold on the terminal. What was started there has its own.
func (y *Pty) Close() { y.f.drop() }

// Hangup is what happens to those on it when its maker has gone.
func (y *Pty) Hangup() {
	t := y.s.tty
	t.mu.Lock()
	fg := t.fg
	t.mu.Unlock()
	if fg != nil {
		fg(sigHUP)
	}
}

// Woken is closed when something has been typed.
func (y *Pty) Woken() <-chan struct{} {
	y.s.tty.mu.Lock()
	defer y.s.tty.mu.Unlock()
	return y.s.tty.wake
}

// Ready reports whether a read would not wait.
func (y *Pty) Ready() bool { return y.f.ready() }

// Resize tells the programs on it how large it is.
func (y *Pty) Resize(cols, rows int) { y.s.Resize(cols, rows) }

// Mode sets how it treats what goes through.
func (y *Pty) Mode(d Discipline) { y.s.tty.follow(d) }

// Discipline is how a terminal treats what goes through it: raw hands over each key, Keys makes ordinary ones of those
// that send signals, CR leaves a carriage return one, and LF a line feed.
type Discipline struct{ Raw, Keys, Echo, CR, LF bool }

func (t *tty) follow(d Discipline) (restore func()) {
	undo := t.setMode(d.Raw, d.Keys, d.Echo)
	scr := t.s.screen
	t.mu.Lock()
	cr := t.cr
	t.cr = d.CR
	t.mu.Unlock()
	scr.mu.Lock()
	crlf := scr.crlf
	scr.crlf = !d.LF
	scr.mu.Unlock()
	return func() {
		undo()
		t.mu.Lock()
		t.cr = cr
		t.mu.Unlock()
		scr.mu.Lock()
		scr.crlf = crlf
		scr.mu.Unlock()
	}
}

// Discipline sets that of the terminal the program is at, for those who have its flags. Terminal is enough for others.
func (p *Proc) Discipline(d Discipline) (restore func()) {
	if t := p.terminal(); t != nil {
		return t.follow(d)
	}
	return func() {}
}

// ground is the terminal's own shell and what its commands share, if standard input is another than the login's.
func (p *Proc) ground() (*Shell, *Sys) {
	if s, ok := p.Stdin.(*stream); ok && s.f != nil && s.f.tty != nil && s.f.tty.s != p.Sh {
		return s.f.tty.s, p.on(s.f.tty.s.sys)
	}
	return p.Sh, p.Sys
}
