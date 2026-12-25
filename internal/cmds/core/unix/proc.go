package unix

import (
	"context"
	"errors"
	"io"
	"path"
	"slices"
	"strings"
	"syscall"

	"github.com/the-it-dept/honeypot/internal/shell"
)

// kid is a process that this one started and has not waited for.
type kid struct{ *shell.Child }

// stream is a descriptor as programs that are commands of the shell see it.
type stream struct{ f *File }

var _ shell.Stream = stream{}

func (s stream) ReadFor(ctx context.Context, b []byte) (int, error) { return s.f.read(ctx, b) }

func (s stream) WriteFor(ctx context.Context, b []byte) (int, error) { return s.f.write(ctx, b) }

func (s stream) Read(b []byte) (int, error) { return s.f.read(context.Background(), b) }

func (s stream) Write(b []byte) (int, error) { return s.f.write(context.Background(), b) }

func (s stream) Close() error { s.f.drop(); return nil }

func (s stream) Ready() bool { r, _ := s.f.state(false); return r }

// native is the stream that the shell gave, which says more than a wrapped one, or f as a stream.
func (p *Proc) native(f *File) any {
	if s, ok := f.kind.(*std); ok {
		if s.r != nil && (s.w == nil || s.fd == 0) {
			return s.r
		}
		if s.w != nil {
			return s.w
		}
	}
	if s, ok := f.kind.(slave); ok {
		return s.Stream(p.Ctx)
	}
	f.hold()
	return stream{f}
}

// Find looks a program up as execvp does.
func (p *Proc) Find(name string, env []string) (string, error) {
	if strings.Contains(name, "/") {
		return name, p.runnable(p.Path(name))
	}
	dirs := "/bin:/usr/bin"
	for _, l := range env {
		if v, ok := strings.CutPrefix(l, "PATH="); ok {
			dirs = v
		}
	}
	last := error(syscall.ENOENT)
	for _, d := range strings.Split(dirs, ":") {
		if d == "" {
			d = "."
		}
		file := strings.TrimSuffix(d, "/") + "/" + name
		err := p.runnable(p.Path(file))
		if err == nil {
			return file, nil
		}
		if errors.Is(err, syscall.EACCES) {
			last = err
		}
	}
	return "", last
}

func (p *Proc) runnable(file string) error {
	i, err := p.FS().Stat(file)
	if err != nil {
		return errno(err)
	}
	if i.Mode.IsDir() || !p.Sh.FS.CanExec(file) {
		return syscall.EACCES
	}
	return nil
}

// Program is what Start runs.
type Program struct {
	File string
	Argv []string
	Env  []string // KEY=value
	Dir  string
	Fds  map[int]int // which descriptor of ours each of its own is; what is not here is closed
}

// Start runs a program beside this one, as posix_spawn does. The error is that of the exec.
func (p *Proc) Start(x Program) (pid int, err error) {
	file, err := p.Find(x.File, x.Env)
	if err != nil {
		return 0, err
	}
	b, err := p.Sh.FS.ReadFile(p.Path(file))
	if err == nil && len(b) > 0 && !strings.HasPrefix(string(b[:min(4, len(b))]), "\x7fELF") && !strings.HasPrefix(string(b[:min(2, len(b))]), "#!") {
		return 0, syscall.ENOEXEC
	}
	sh := p.Sh.Bare(x.Env...)
	q := *sh
	q.Dir = p.Getcwd()
	if x.Dir != "" {
		i, err := p.Sh.FS.Stat(p.Path(x.Dir))
		if err != nil {
			return 0, errno(err)
		}
		if !i.Mode.IsDir() {
			return 0, syscall.ENOTDIR
		}
		q.Dir = i.Path
	}
	give := func(fd int) any {
		from, ok := x.Fds[fd]
		if !ok {
			return nil
		}
		f, err := p.File(from)
		if err != nil {
			return nil
		}
		return p.native(f)
	}
	q.Stdin, q.Stdout, q.Stderr = strings.NewReader(""), io.Discard, io.Discard
	if r, ok := give(0).(io.Reader); ok {
		q.Stdin = r
	}
	if w, ok := give(1).(io.Writer); ok {
		q.Stdout = w
	}
	if w, ok := give(2).(io.Writer); ok {
		q.Stderr = w
	}
	others := map[int]any{}
	for fd := range x.Fds {
		if fd > 2 {
			if s := give(fd); s != nil {
				others[fd] = s
			}
		}
	}
	p.settle()
	if !path.IsAbs(file) {
		file = path.Join(q.Dir, file)
	}
	c, err := q.Spawn(p.Ctx, file, x.Argv, others)
	if err != nil {
		return 0, err
	}
	p.mu.Lock()
	p.kids = append(p.kids, &kid{c})
	p.mu.Unlock()
	return c.PID, nil
}

// Inherited are the descriptors that a program gets without being told of any.
func (p *Proc) Inherited() map[int]int {
	p.mu.Lock()
	defer p.mu.Unlock()
	m := map[int]int{}
	for fd := range p.keep {
		if p.fds[fd] != nil {
			m[fd] = fd
		}
	}
	return m
}

// Fork makes a copy of the process that does what run says, with a program of its own.
func (p *Proc) Fork(title string, run func(q *Proc) int) (pid int, err error) {
	p.settle()
	q := p.Copy(p.Ctx, p.Sh)
	c, err := p.Sh.Fork(p.Ctx, title, func(ctx context.Context, sh *shell.Proc) int {
		defer q.End()
		q.Ctx, q.Sh = ctx, sh
		return run(q)
	})
	if err != nil {
		q.End()
		return 0, err
	}
	p.mu.Lock()
	p.kids = append(p.kids, &kid{c})
	for _, f := range p.fds {
		if s, ok := f.kind.(*socket); ok {
			s.share(c.PID)
		}
	}
	p.mu.Unlock()
	return c.PID, nil
}

// Wait waits for a child, or for any if pid is -1. It is 0 with none and quick if none has ended.
func (p *Proc) Wait(pid int, quick bool) (got, status, sig int, err error) {
	rest := func() {}
	defer func() { rest() }()
	for first := true; ; first = false {
		var waits []<-chan struct{}
		p.mu.Lock()
		for i, k := range p.kids {
			if pid > 0 && k.PID != pid {
				continue
			}
			select {
			case <-k.Done():
				status, sig = k.Status()
				p.kids = slices.Delete(p.kids, i, i+1)
				p.mu.Unlock()
				k.Told()
				return k.PID, status, sig, nil
			default:
				waits = append(waits, k.Done())
			}
		}
		p.mu.Unlock()
		if len(waits) == 0 {
			return -1, 0, 0, syscall.ECHILD
		}
		if quick {
			return 0, 0, 0, nil
		}
		if first {
			rest = shell.Idle(p.Ctx)
		}
		if _, err := p.anyOf(waits, nil); err != nil {
			return -1, 0, 0, err
		}
	}
}

// AsChild runs f, which a program does between fork and exec, and says which group it moved to: -1 for none.
func (p *Proc) AsChild(f func()) (group int) {
	asked := -1
	p.mu.Lock()
	p.before = &asked
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		p.before, group = nil, asked
		p.mu.Unlock()
	}()
	f()
	return -1
}

// Group is getpgid(2).
func (p *Proc) Group(pid int) (int, error) {
	if pid == 0 {
		pid = p.Sh.PID
	}
	if n := p.Sh.Procs.Group(pid); n > 0 {
		return n, nil
	}
	return 0, syscall.ESRCH
}

// SetGroup is setpgid(2).
func (p *Proc) SetGroup(pid, group int) error {
	p.mu.Lock()
	if p.before != nil && pid == 0 {
		defer p.mu.Unlock()
		*p.before = group
		return nil
	}
	p.mu.Unlock()
	if pid == 0 {
		pid = p.Sh.PID
	}
	if group == 0 {
		group = pid
	}
	if group < 0 {
		return syscall.EINVAL
	}
	if p.Sh.Procs.Group(pid) == 0 {
		return syscall.ESRCH
	}
	if !p.Sh.Procs.Regroup(pid, group) {
		return syscall.EPERM
	}
	return nil
}

// Setsid is setsid(2), which who leads a group already may not.
func (p *Proc) Setsid() error {
	if n, _ := p.Group(0); p.before == nil && n == p.Sh.PID {
		return syscall.EPERM
	}
	return p.SetGroup(0, 0)
}

// Kill sends a signal, or with 0 only asks whether it could.
func (p *Proc) Kill(pid, sig int) error {
	if sig < 0 || sig > 64 {
		return syscall.EINVAL
	}
	if pid == 0 {
		pid = p.Sh.PID
	}
	switch m := p.Sh.Signal(pid, sig); {
	case m == "":
		return nil
	case strings.Contains(m, "permitted"):
		return syscall.EPERM
	default:
		return syscall.ESRCH
	}
}

// Ghost is the child of a fork whose exec failed: it has ended already, with 255.
func (p *Proc) Ghost() int {
	pid, err := p.Fork(p.Sh.Name, func(*Proc) int { return 255 })
	if err != nil {
		return p.Sh.PID + 1
	}
	return pid
}

// Parent is getppid.
func (p *Proc) Parent() int {
	for _, x := range p.Sh.Procs.List() {
		if x.PID == p.Sh.PID {
			return x.PPID
		}
	}
	return 1
}

// Space is how large the file system of a path is and what is free of it, in bytes. The package with df knows.
var Space func(p *shell.Proc, name string) (size, free int64)

// Space asks it.
func (p *Proc) Space(name string) (size, free int64) {
	if Space == nil {
		return 100 << 30, 60 << 30
	}
	return Space(p.Sh, name)
}
