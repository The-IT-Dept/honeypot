package unix

import (
	"context"
	"io"
	"sync"
	"syscall"

	"github.com/the-it-dept/honeypot/internal/shell"
)

// line is a pseudoterminal that a program made. The shell has the terminal itself; here are the two ends.
type line struct {
	*shell.Pty
	in, out *pipe // what is typed, and what is shown

	mu         sync.Mutex
	iflag      uint32
	oflag      uint32
	lflag      uint32
	cols, rows uint16
}

// The flags of termios that matter here.
const (
	icrnl, opost, onlcr, isig, icanon, echo = 0x100, 1, 4, 1, 2, 8
)

type (
	master struct{ *line }
	slave  struct{ *line }
	// piped is an end of a pipe for the shell, for as long as the program lives that made the terminal.
	piped struct {
		p   *pipe
		ctx context.Context
	}
)

func (x piped) Read(b []byte) (int, error)  { return x.p.take(x.ctx, b, nil, false) }
func (x piped) Write(b []byte) (int, error) { return x.p.give(x.ctx, b, nil) }

// Pty is openpty(3).
func (p *Proc) Pty() (a, b int, err error) {
	l := &line{in: newPipe(p.Sh, 64<<10), out: newPipe(p.Sh, 256<<10), iflag: 0x500, oflag: 5, lflag: 0x8a3b}
	l.Pty = p.Sh.NewPty(piped{l.in, p.Ctx}, piped{l.out, p.Ctx}, l.out.finish)
	l.Begin(p.Ctx)
	if a, err = p.Add(&File{kind: master{l}, Name: "/dev/ptmx", Flags: ORdwr}, 0); err != nil {
		l.Close()
		return -1, -1, err
	}
	if b, err = p.Add(&File{kind: slave{l}, Name: "/dev/" + l.Name, Flags: ORdwr}, 0); err != nil {
		_ = p.Close(a)
	}
	return a, b, err
}

func (p *Proc) line(fd int) *line {
	f, err := p.File(fd)
	if err != nil {
		return nil
	}
	switch x := f.kind.(type) {
	case master:
		return x.line
	case slave:
		return x.line
	}
	return nil
}

// TTYName is ttyname(3) of a pseudoterminal, or nothing for what is none.
func (p *Proc) TTYName(fd int) string {
	if l := p.line(fd); l != nil {
		return "/dev/" + l.Name
	}
	return ""
}

// Discipline is what the flags of termios say.
func Discipline(in, out, local uint32) shell.Discipline {
	return shell.Discipline{Raw: local&icanon == 0, Keys: local&isig == 0, Echo: local&echo != 0, CR: in&icrnl == 0, LF: out&(opost|onlcr) != opost|onlcr}
}

// Modes are the three flags of a pseudoterminal: input, output and local. ok is false for what is none; with a function,
// it may change them.
func (p *Proc) Modes(fd int, change func(in, out, local *uint32)) (in, out, local uint32, ok bool) {
	l := p.line(fd)
	if l == nil {
		return 0, 0, 0, false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if change != nil {
		change(&l.iflag, &l.oflag, &l.lflag)
		l.Mode(Discipline(l.iflag, l.oflag, l.lflag))
	}
	return l.iflag, l.oflag, l.lflag, true
}

// Window is the size of a pseudoterminal, which it gets if cols is not 0.
func (p *Proc) Window(fd int, set bool, c, r uint16) (cols, rows uint16, ok bool) {
	l := p.line(fd)
	if l == nil {
		return 0, 0, false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if set {
		l.cols, l.rows = c, r
		l.Resize(int(c), int(r))
	}
	return l.cols, l.rows, true
}

func (m master) read(ctx context.Context, b []byte) (int, error) {
	n, err := m.out.take(ctx, b, nil, false)
	if err == io.EOF { //nolint:errorlint // as take gives it
		return 0, syscall.EIO // nobody has the other end any more
	}
	return n, err
}

func (m master) write(ctx context.Context, b []byte) (int, error) { return m.in.give(ctx, b, nil) }

func (m master) close() {
	m.in.finish()
	m.out.shut()
	m.Hangup()
}

func (s slave) read(ctx context.Context, b []byte) (int, error)  { return s.Stream(ctx).Read(b) }
func (s slave) write(ctx context.Context, b []byte) (int, error) { return s.Stream(ctx).Write(b) }
func (s slave) close()                                           { s.Close() }
