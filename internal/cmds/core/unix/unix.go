// Package unix is what the interpreters of Python and C have in place of the kernel: descriptors, files, pipes, sockets
// and processes, all of the pretend machine. Errors are of type syscall.Errno.
package unix

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"maps"
	"net/netip"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// Flags of open, as Linux on x86 numbers them.
const (
	ORdonly    = 0
	OWronly    = 1
	ORdwr      = 2
	OCreat     = 0o100
	OExcl      = 0o200
	OTrunc     = 0o1000
	OAppend    = 0o2000
	ONonblock  = 0o4000
	ODirectory = 0o200000
	ONofollow  = 0o400000
	OCloexec   = 0o2000000
)

// maxFiles is ulimit -n.
const maxFiles = 1024

// Proc is a process as the program in it sees it.
type Proc struct {
	Ctx context.Context
	Sh  *shell.Proc

	mu      sync.Mutex
	fds     map[int]*File
	keep    map[int]bool // those that programs it starts get
	dir     string
	mask    fs.FileMode
	kids    []*kid
	started time.Time
	before  *int // the group that the child about to start asks for, while its parent acts for it

	// Own is asked for a file of the process's directory in /proc first, for what only its program can tell.
	Own func(name string) (string, bool)
	// Calls is told of an address before a TCP connection to it is tried. It may be called on several goroutines at once.
	Calls func(to netip.AddrPort)
}

// File is an open file, which several descriptors may share.
type File struct {
	kind
	Name  string
	Flags int // once it is open, see Mode

	mu   sync.Mutex
	refs int
}

// Mode is the flags that f was opened with, and those that Block and Reflag changed since.
func (f *File) Mode() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.Flags
}

// Reflag is F_SETFL: how f was opened stays.
func (f *File) Reflag(flags int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Flags = f.Flags&3 | flags&^3
}

// kind is what a file does. Calls may wait: they return when ctx ends.
type kind interface {
	read(ctx context.Context, b []byte) (int, error)
	write(ctx context.Context, b []byte) (int, error)
	close()
}

// New makes the view that the program run by sh has.
func New(ctx context.Context, sh *shell.Proc) *Proc {
	p := &Proc{Ctx: ctx, Sh: sh, fds: map[int]*File{}, keep: map[int]bool{}, dir: sh.Dir, mask: MaskOf(sh), started: time.Now()}
	if p.dir == "" {
		p.dir = "/"
	}
	for i, s := range []any{sh.Stdin, sh.Stdout, sh.Stderr} {
		x := &std{fd: i, sh: sh}
		x.r, _ = s.(io.Reader)
		x.w, _ = s.(io.Writer)
		if c, ok := s.(interface{ Closed() bool }); ok && c.Closed() {
			continue
		}
		p.put(i, &File{kind: x, Name: []string{"<stdin>", "<stdout>", "<stderr>"}[i], Flags: []int{ORdonly, OWronly, OWronly}[i]}, true)
	}
	for fd, s := range sh.Descriptors(ctx) {
		p.put(fd, &File{kind: &std{r: s, w: s, c: s, fd: fd, sh: sh}, Flags: ORdwr}, true)
	}
	return p
}

// Move makes the process go on as another one of the shell's, as that of a notebook does with each cell. It keeps its
// files and its directory, but talks to what sh does.
func (p *Proc) Move(ctx context.Context, sh *shell.Proc) {
	q := New(ctx, sh)
	p.Ctx, p.Sh = ctx, sh
	for fd := range 3 {
		_ = p.Close(fd)
		if f, err := q.File(fd); err == nil {
			p.put(fd, f, true)
		}
	}
}

// Copy is what fork makes of the process, for the child that sh is.
func (p *Proc) Copy(ctx context.Context, sh *shell.Proc) *Proc {
	p.mu.Lock()
	defer p.mu.Unlock()
	q := &Proc{Ctx: ctx, Sh: sh, fds: map[int]*File{}, keep: maps.Clone(p.keep), dir: p.dir, mask: p.mask, started: p.started}
	for fd, f := range p.fds {
		f.hold()
		q.fds[fd] = f
	}
	return q
}

func (f *File) hold() { f.mu.Lock(); f.refs++; f.mu.Unlock() }

func (f *File) drop() {
	f.mu.Lock()
	f.refs--
	last := f.refs == 0
	f.mu.Unlock()
	if last {
		locks.Lock()
		unlocked(f)
		locks.Unlock()
		f.close()
	}
}

// put gives f the descriptor fd, which replaces what was there.
func (p *Proc) put(fd int, f *File, keep bool) {
	f.hold()
	p.mu.Lock()
	old := p.fds[fd]
	p.fds[fd] = f
	if p.keep[fd] = keep; !keep {
		delete(p.keep, fd)
	}
	p.mu.Unlock()
	if old != nil {
		old.drop()
	}
}

// Add gives f the lowest free descriptor from least on.
func (p *Proc) Add(f *File, least int) (int, error) {
	f.hold()
	p.mu.Lock()
	fd := least
	for p.fds[fd] != nil {
		fd++
	}
	if fd < maxFiles { // before another thread finds it free too
		p.fds[fd] = f
		delete(p.keep, fd)
	}
	p.mu.Unlock()
	if fd >= maxFiles {
		f.drop()
		return -1, syscall.EMFILE
	}
	return fd, nil
}

// File is what a descriptor stands for.
func (p *Proc) File(fd int) (*File, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if f := p.fds[fd]; f != nil {
		return f, nil
	}
	return nil, syscall.EBADF
}

// Fds are the open descriptors.
func (p *Proc) Fds() []int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Sorted(maps.Keys(p.fds))
}

// Close closes a descriptor.
func (p *Proc) Close(fd int) error {
	p.mu.Lock()
	f := p.fds[fd]
	delete(p.fds, fd)
	delete(p.keep, fd)
	p.mu.Unlock()
	if f == nil {
		return syscall.EBADF
	}
	f.drop()
	return nil
}

// End closes everything, as the end of a process does.
func (p *Proc) End() {
	for _, fd := range p.Fds() {
		_ = p.Close(fd)
	}
}

// Dup makes another descriptor for the same file.
func (p *Proc) Dup(fd, least int) (int, error) {
	f, err := p.File(fd)
	if err != nil {
		return -1, err
	}
	return p.Add(f, least)
}

// Dup2 makes to stand for what fd does.
func (p *Proc) Dup2(fd, to int, keep bool) error {
	f, err := p.File(fd)
	if err != nil {
		return err
	}
	if to < 0 || to >= maxFiles {
		return syscall.EBADF
	}
	if fd == to {
		p.Keep(fd, keep)
		return nil
	}
	p.put(to, f, keep)
	return nil
}

// Keep says whether the programs that this one starts get a descriptor.
func (p *Proc) Keep(fd int, yes bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if delete(p.keep, fd); yes && p.fds[fd] != nil {
		p.keep[fd] = true
	}
}

// Kept is what Keep last said.
func (p *Proc) Kept(fd int) bool { p.mu.Lock(); defer p.mu.Unlock(); return p.keep[fd] }

// FS is the machine's files, as the process may see them.
func (p *Proc) FS() *vfs.FS { p.settle(); return p.Sh.FS }

// settle writes what is only in memory yet, so that others see it.
func (p *Proc) settle() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, f := range p.fds {
		if r, ok := f.kind.(*regular); ok {
			r.flush()
		}
	}
}

// Path is the whole path of a name.
func (p *Proc) Path(name string) string {
	if strings.HasPrefix(name, "/") {
		return name
	}
	return strings.TrimSuffix(p.Getcwd(), "/") + "/" + name
}

// Getcwd is the working directory.
func (p *Proc) Getcwd() string { p.mu.Lock(); defer p.mu.Unlock(); return p.dir }

// Chdir changes it.
func (p *Proc) Chdir(name string) error {
	if name == "" {
		return syscall.ENOENT
	}
	i, err := p.FS().Stat(p.Path(name))
	if err != nil {
		return errno(err)
	}
	if !i.Mode.IsDir() {
		return syscall.ENOTDIR
	}
	if _, err := p.Sh.FS.ReadDir(i.Path); err != nil {
		return errno(err)
	}
	p.mu.Lock()
	p.dir = i.Path
	p.mu.Unlock()
	return nil
}

// MaskOf is the umask that sh was started with.
func MaskOf(sh *shell.Proc) fs.FileMode {
	b, _ := sh.FS.ReadFile("/proc/self/status")
	if _, s, ok := strings.Cut(string(b), "Umask:\t"); ok {
		s, _, _ = strings.Cut(s, "\n")
		if n, err := strconv.ParseUint(s, 8, 9); err == nil {
			return fs.FileMode(n)
		}
	}
	return 0o022
}

// Umask sets the mask for new files and returns the old one.
func (p *Proc) Umask(m fs.FileMode) (old fs.FileMode) {
	p.mu.Lock()
	defer p.mu.Unlock()
	old, p.mask = p.mask, m&0o777
	return old
}

// Mode is what a new file asked for with m gets.
func (p *Proc) Mode(m fs.FileMode) fs.FileMode { p.mu.Lock(); defer p.mu.Unlock(); return m &^ p.mask }

func errno(err error) error {
	if err == nil {
		return nil
	}
	for e := err; e != nil; {
		if n, ok := e.(syscall.Errno); ok { //nolint:errorlint // what is wrapped is looked at one by one
			return n
		}
		u, ok := e.(interface{ Unwrap() error })
		if !ok {
			break
		}
		e = u.Unwrap()
	}
	return syscall.EIO
}

// Open opens a file.
func (p *Proc) Open(name string, flags int, mode fs.FileMode) (int, error) {
	f, err := p.open(name, flags, mode)
	if err != nil {
		return -1, errno(err)
	}
	return p.Add(f, 0)
}

func (p *Proc) own(clean string) (string, bool) {
	dir, name := path.Split(clean)
	if p.Own == nil || dir != "/proc/self/" && dir != "/proc/thread-self/" && dir != "/proc/"+strconv.Itoa(p.Sh.PID)+"/" {
		return "", false
	}
	return p.Own(name)
}

func (p *Proc) open(name string, flags int, mode fs.FileMode) (*File, error) {
	if name == "" {
		return nil, syscall.ENOENT
	}
	full := p.Path(name)
	rw := flags & 3
	switch clean := path.Clean(full); {
	case clean == "/dev/null", clean == "/dev/zero", clean == "/dev/full", clean == "/dev/random", clean == "/dev/urandom":
		return &File{kind: &device{name: clean[5:], p: p}, Name: name, Flags: flags}, nil
	case clean == "/dev/stdin", clean == "/dev/stdout", clean == "/dev/stderr":
		return p.File(map[string]int{"n": 0, "t": 1, "r": 2}[clean[len(clean)-1:]])
	case strings.HasPrefix(clean, "/dev/fd/"), strings.HasPrefix(clean, "/proc/self/fd/"):
		n := 0
		for _, c := range clean[strings.LastIndexByte(clean, '/')+1:] {
			if n = n*10 + int(c-'0'); c < '0' || c > '9' || n > maxFiles {
				return nil, syscall.ENOENT
			}
		}
		return p.File(n)
	case clean == "/dev/tty":
		r, err := p.Sh.Open(p.Ctx, clean)
		if err != nil {
			return nil, syscall.ENXIO
		}
		w, _ := p.Sh.Create(clean, true)
		return &File{kind: &std{r: r, w: w, c: r, fd: 0, sh: p.Sh, tty: true}, Name: name, Flags: flags}, nil
	}
	if own, ok := p.own(path.Clean(full)); ok && rw == ORdonly {
		return &File{kind: &std{r: &text{r: strings.NewReader(own)}, fd: -1, sh: p.Sh}, Name: name, Flags: flags}, nil
	}
	files := p.FS()
	i, err := files.Stat(full)
	if err != nil {
		if !errors.Is(errno(err), syscall.ENOENT) || flags&OCreat == 0 {
			return nil, err
		}
		if strings.HasSuffix(name, "/") {
			return nil, syscall.EISDIR
		}
		if err := files.WriteFile(full, nil, p.Mode(mode)); err != nil {
			return nil, err
		}
		if i, err = files.Stat(full); err != nil {
			return nil, err
		}
	} else {
		switch {
		case flags&OCreat != 0 && flags&OExcl != 0:
			return nil, syscall.EEXIST
		case i.Mode.IsDir() && rw != ORdonly:
			return nil, syscall.EISDIR
		case !i.Mode.IsDir() && (flags&ODirectory != 0 || strings.HasSuffix(name, "/")):
			return nil, syscall.ENOTDIR
		case flags&ONofollow != 0:
			if l, err := files.Lstat(full); err == nil && l.Mode&fs.ModeSymlink != 0 {
				return nil, syscall.ELOOP
			}
		}
		if rw != ORdonly {
			if err := files.MayWrite(full, flags&OAppend != 0); err != nil {
				return nil, err
			}
		}
		if i.Mode&fs.ModeSocket != 0 {
			return nil, syscall.ENXIO
		}
		if i.Mode&(fs.ModeDevice|fs.ModeCharDevice|fs.ModeNamedPipe) != 0 {
			var r io.ReadCloser
			var w io.WriteCloser
			if rw != OWronly {
				if r, err = p.Sh.Open(p.Ctx, full); err != nil {
					return nil, err
				}
			}
			if rw != ORdonly {
				if w, err = p.Sh.Create(full, flags&OAppend != 0); err != nil {
					return nil, err
				}
			}
			return &File{kind: &std{r: r, w: w, c: closers{r, w}, fd: -1, sh: p.Sh}, Name: name, Flags: flags}, nil
		}
	}
	if i.Mode.IsDir() {
		if _, err := files.ReadDir(full); err != nil {
			return nil, err
		}
		return &File{kind: directory{i.Path}, Name: name, Flags: flags}, nil
	}
	x := &regular{sys: p.Sh.Sys, fs: files, path: i.Path, r: rw != OWronly, w: rw != ORdonly, app: flags&OAppend != 0}
	if x.w {
		q := *files
		q.OnWrite = nil // told once it is closed
		x.fs = &q
	}
	if x.r {
		f, err := files.Open(i.Path)
		if err != nil {
			return nil, err
		}
		x.f = f
	}
	if flags&OTrunc != 0 && x.w {
		if err := x.fs.WriteFile(i.Path, nil, mode); err != nil {
			return nil, err
		}
		x.wrote = true
		x.f = nil
	}
	return &File{kind: x, Name: name, Flags: flags}, nil
}

type closers struct {
	r io.Closer
	w io.Closer
}

func (c closers) Close() error {
	for _, x := range []io.Closer{c.r, c.w} {
		if x != nil {
			_ = x.Close()
		}
	}
	return nil
}

// Read reads up to n bytes. None and no error is the end.
func (p *Proc) Read(fd, n int) ([]byte, error) {
	f, err := p.File(fd)
	if err != nil {
		return nil, err
	}
	b := make([]byte, min(n, 1<<20))
	k, err := f.read(p.Ctx, b)
	if k > 0 || err == nil || err == io.EOF { //nolint:errorlint // what the kinds return is not wrapped
		return b[:k], nil
	}
	return nil, errno(err)
}

// Write writes b, all of it unless there is an error.
func (p *Proc) Write(fd int, b []byte) (int, error) {
	f, err := p.File(fd)
	if err != nil {
		return 0, err
	}
	n, err := f.write(p.Ctx, b)
	if n > 0 {
		return n, nil
	}
	if err != nil {
		if p.Ctx.Err() != nil {
			return 0, p.Ctx.Err()
		}
		return 0, errno(err)
	}
	return n, nil
}

// Seek moves the place in a file.
func (p *Proc) Seek(fd int, off int64, whence int) (int64, error) {
	f, err := p.File(fd)
	if err != nil {
		return 0, err
	}
	r, ok := f.kind.(*regular)
	if !ok {
		if d, ok := f.kind.(*device); ok {
			return d.seek()
		}
		if s, ok := f.kind.(*std); ok {
			if k, ok := s.r.(io.Seeker); ok {
				n, err := k.Seek(off, whence)
				return n, errno(err)
			}
		}
		return 0, syscall.ESPIPE
	}
	return r.seek(off, whence)
}

// Isatty reports whether a descriptor is the terminal.
func (p *Proc) Isatty(fd int) bool {
	f, err := p.File(fd)
	if err != nil {
		return false
	}
	if p.line(fd) != nil {
		return true
	}
	s, ok := f.kind.(*std)
	return ok && (s.tty || s.fd >= 0 && s.fd < 3 && p.Sh.IsTTY(s.fd))
}

// Stat is stat of an open file.
func (p *Proc) Stat(fd int) (vfs.Info, error) {
	f, err := p.File(fd)
	if err != nil {
		return vfs.Info{}, err
	}
	switch x := f.kind.(type) {
	case *regular:
		x.flush()
		i, err := x.fs.Stat(x.path)
		return i, errno(err)
	case directory:
		i, err := p.FS().Stat(x.path)
		return i, errno(err)
	case *device:
		i, err := p.FS().Stat("/dev/" + x.name)
		return i, errno(err)
	case *std:
		if p.Isatty(fd) {
			if i, err := p.FS().Stat("/dev/pts/0"); err == nil {
				return i, nil
			}
		}
		if s, ok := x.r.(interface{ Size() int64 }); ok {
			return vfs.Info{Node: &vfs.Node{Mode: 0o644, Size: s.Size()}}, nil
		}
		return vfs.Info{Node: &vfs.Node{Mode: fs.ModeNamedPipe | 0o600}}, nil
	case *socket:
		return vfs.Info{Node: &vfs.Node{Mode: fs.ModeSocket | 0o777}}, nil
	}
	return vfs.Info{Node: &vfs.Node{Mode: fs.ModeNamedPipe | 0o600}}, nil
}

// PathOf is the path of the file or directory behind a descriptor, or "".
func (p *Proc) PathOf(fd int) string {
	f, err := p.File(fd)
	if err != nil {
		return ""
	}
	switch x := f.kind.(type) {
	case *regular:
		return x.path
	case directory:
		return x.path
	}
	return ""
}

// Truncate sets the size of an open file.
func (p *Proc) Truncate(fd int, size int64) error {
	f, err := p.File(fd)
	if err != nil {
		return err
	}
	x, ok := f.kind.(*regular)
	if !ok || !x.w {
		return syscall.EINVAL
	}
	x.flush()
	x.mu.Lock()
	defer x.mu.Unlock()
	x.f, x.wrote = nil, true
	return errno(x.fs.Truncate(x.path, size, false, 0o644))
}

// Sync writes an open file out.
func (p *Proc) Sync(fd int) error {
	f, err := p.File(fd)
	if err != nil {
		return err
	}
	if x, ok := f.kind.(*regular); ok {
		x.flush()
	}
	return nil
}

// Sleep waits. It reports whether the time passed without the process having ended or caught a signal.
func (p *Proc) Sleep(d time.Duration) bool {
	wake := shell.Signalled(p.Ctx)
	if wake == nil {
		return p.Sh.Sleep(p.Ctx, d)
	}
	defer shell.Idle(p.Ctx)()
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-wake:
	case <-p.Ctx.Done():
	}
	return false
}
