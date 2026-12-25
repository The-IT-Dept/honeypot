package unix

import (
	"context"
	"io"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// std is a stream that the process was given.
type std struct {
	r   io.Reader
	w   io.Writer
	c   io.Closer
	fd  int
	tty bool
	sh  *shell.Proc
}

func (s *std) read(_ context.Context, b []byte) (int, error) {
	if s.r == nil {
		return 0, syscall.EBADF
	}
	return s.r.Read(b)
}

func (s *std) write(_ context.Context, b []byte) (int, error) {
	if s.w == nil {
		return 0, syscall.EBADF
	}
	return s.w.Write(b)
}

func (s *std) close() {
	if s.c != nil {
		_ = s.c.Close()
	}
}

// text is a file whose content is made when it is opened. Several threads and processes may read it at once.
type text struct {
	mu sync.Mutex
	r  *strings.Reader
}

func (x *text) Read(b []byte) (int, error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.r.Read(b)
}

func (x *text) Seek(off int64, whence int) (int64, error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.r.Seek(off, whence)
}

func (x *text) Size() int64 { return x.r.Size() }

type directory struct{ path string }

func (directory) read(context.Context, []byte) (int, error)  { return 0, syscall.EISDIR }
func (directory) write(context.Context, []byte) (int, error) { return 0, syscall.EBADF }
func (directory) close()                                     {}

type device struct {
	name string
	p    *Proc
}

func (d *device) read(_ context.Context, b []byte) (int, error) {
	switch d.name {
	case "null":
		return 0, io.EOF
	case "zero", "full":
		clear(b)
	default:
		Random(b)
	}
	return len(b), nil
}

func (d *device) write(_ context.Context, b []byte) (int, error) {
	if d.name == "full" {
		return 0, syscall.ENOSPC
	}
	return len(b), nil
}

func (*device) close() {}

func (d *device) seek() (int64, error) { return 0, nil }

// Random fills b with what nobody can foretell well enough to matter here.
func Random(b []byte) {
	for i := 0; i < len(b); i += 8 {
		v := rand.Uint64() //nolint:gosec // nothing of value depends on it
		for j := i; j < min(i+8, len(b)); j++ {
			b[j] = byte(v)
			v >>= 8
		}
	}
}

// regular is a file with content. Writes at its end go there at once; others are made in memory first, since a file that
// is written all over would otherwise be copied each time.
type regular struct {
	sys     *shell.Sys
	fs      *vfs.FS
	path    string
	r, w    bool
	app     bool
	wrote   bool
	mu      sync.Mutex
	off     int64
	f       *vfs.File // what was there when it was last looked at
	whole   []byte    // all of it, with what was not written yet
	changed bool
}

func (x *regular) look() error {
	if x.f != nil {
		return nil
	}
	f, err := x.fs.Open(x.path)
	x.f = f
	return err
}

func (x *regular) read(ctx context.Context, b []byte) (int, error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if !x.r {
		return 0, syscall.EBADF
	}
	if x.changed {
		if x.off >= int64(len(x.whole)) {
			return 0, io.EOF
		}
		n := copy(b, x.whole[x.off:])
		x.off += int64(n)
		return n, nil
	}
	for again := range 2 {
		if err := x.look(); err != nil {
			return 0, err
		}
		n, err := x.f.ReadAt(b, x.off)
		if n > 0 || err == nil {
			shell.Reads(ctx, x.f, x.off, int64(n))
			x.off += int64(n)
			return n, nil
		}
		if again == 0 {
			x.f = nil // it may have grown
		}
	}
	return 0, io.EOF
}

func (x *regular) size() int64 {
	if x.changed {
		return int64(len(x.whole))
	}
	i, err := x.fs.Stat(x.path)
	if err != nil {
		return 0
	}
	return i.Len()
}

// maxWhole is the largest file that can be written elsewhere than at its end.
const maxWhole = 32 << 20

func (x *regular) write(_ context.Context, b []byte) (int, error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if !x.w {
		return 0, syscall.EBADF
	}
	size := x.size()
	if x.app {
		x.off = size
	}
	x.wrote = true
	if x.off == size && !x.changed {
		if err := x.fs.AppendFile(x.path, b, 0o644); err != nil {
			return 0, err
		}
		x.f = nil
		x.off += int64(len(b))
		return len(b), nil
	}
	if x.off+int64(len(b)) > maxWhole {
		return 0, syscall.EFBIG
	}
	if !x.changed {
		d, err := x.fs.ReadFile(x.path)
		if err != nil {
			return 0, err
		}
		if len(d) > maxWhole {
			return 0, syscall.EFBIG
		}
		x.whole, x.changed = slices.Clone(d), true
	}
	if n := x.off + int64(len(b)); n > int64(len(x.whole)) {
		x.whole = append(x.whole, make([]byte, n-int64(len(x.whole)))...)
	}
	copy(x.whole[x.off:], b)
	x.off += int64(len(b))
	return len(b), nil
}

// Splice has the end of one file go on with n bytes of another, as sendfile does, where these are too many to hold. ok is
// false if the two are no such files, and nothing was done.
func (p *Proc) Splice(to, from int, n int64) (moved int64, ok bool, err error) {
	a, err := p.File(from)
	b, err2 := p.File(to)
	if err != nil || err2 != nil {
		return 0, false, nil //nolint:nilerr // whoever reads it says so
	}
	in, is := a.kind.(*regular)
	out, too := b.kind.(*regular)
	if !is || !too || in == out || n <= 1<<20 {
		return 0, false, nil
	}
	body, at, ok := in.piece(n)
	if !ok {
		return 0, false, nil
	}
	out.mu.Lock()
	defer out.mu.Unlock()
	size := out.size()
	if out.app {
		out.off = size
	}
	if !out.w || out.changed || out.off != size {
		return 0, false, nil
	}
	if err := out.fs.WriteBody(out.path, body, true, 0o644); err != nil {
		return 0, true, errno(err)
	}
	out.wrote, out.f, out.off = true, nil, size+body.Size()
	_, _ = in.seek(at+body.Size(), io.SeekStart)
	return body.Size(), true, nil
}

func (x *regular) piece(n int64) (b *vfs.Body, at int64, ok bool) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if !x.r || x.changed || x.look() != nil {
		return nil, 0, false
	}
	b, ok = x.f.Piece(x.off, n)
	return b, x.off, ok
}

func (x *regular) flush() {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.changed {
		_ = x.fs.WriteFile(x.path, x.whole, 0o644)
		x.whole, x.changed, x.f = nil, false, nil
	}
}

func (x *regular) close() {
	x.flush()
	x.mu.Lock()
	wrote := x.wrote
	x.mu.Unlock()
	if wrote && shell.OnWrite != nil {
		shell.OnWrite(x.sys, x.path)
	}
}

func (x *regular) seek(off int64, whence int) (int64, error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	switch whence {
	case io.SeekCurrent:
		off += x.off
	case io.SeekEnd:
		off += x.size()
	case io.SeekStart:
	default:
		return 0, syscall.EINVAL
	}
	if off < 0 {
		return 0, syscall.EINVAL
	}
	x.off = off
	return off, nil
}

// pipe is what pipe(2) makes, and each half of a connection.
type pipe struct {
	mu      sync.Mutex
	unread  unread
	buf     []byte
	most    int
	eof     bool // nobody will write any more
	broken  bool // nobody will read
	changes chan struct{}
	more    *poured // comes after buf
}

func newPipe(of *shell.Proc, most int) *pipe {
	return &pipe{most: most, changes: make(chan struct{}), unread: unread{of: of}}
}

// changed wakes all that wait. The caller holds the lock.
func (p *pipe) changed() {
	close(p.changes)
	p.changes = make(chan struct{})
}

// take reads what is there, waiting until something is. limit is nil for no time limit.
func (p *pipe) take(ctx context.Context, b []byte, limit <-chan time.Time, peek bool) (int, error) {
	rest := func() {}
	defer func() { rest() }()
	for first := true; ; first = false {
		p.mu.Lock()
		if len(p.buf) > 0 {
			n := copy(b, p.buf)
			if !peek {
				if p.buf = p.buf[n:]; len(p.buf) == 0 {
					p.buf = nil
				}
				if p.unread.is(len(p.buf), p.lose); p.eof && p.buf == nil {
					p.unread.end()
				}
				p.changed()
			}
			p.mu.Unlock()
			return n, nil
		}
		if p.more != nil {
			defer p.mu.Unlock()
			return p.pourInto(b, peek), nil
		}
		if p.eof {
			p.mu.Unlock()
			return 0, io.EOF
		}
		wait := p.changes
		p.mu.Unlock()
		if first {
			rest = shell.Idle(ctx)
		}
		select {
		case <-wait:
		case <-limit:
			return 0, syscall.EAGAIN
		case <-shell.Signalled(ctx):
			return 0, syscall.EINTR
		case <-ctx.Done():
			return 0, ctx.Err()
		}
	}
}

func (p *pipe) give(ctx context.Context, b []byte, limit <-chan time.Time) (int, error) {
	done := 0
	rest := func() {}
	defer func() { rest() }()
	for first := true; ; first = false {
		p.mu.Lock()
		if p.broken || p.eof {
			p.mu.Unlock()
			return done, syscall.EPIPE
		}
		if n := min(len(b)-done, p.most-len(p.buf)); n > 0 && p.more == nil {
			if !p.unread.is(len(p.buf)+n, p.lose) {
				p.mu.Unlock()
				return done, syscall.ENOMEM
			}
			p.buf = append(p.buf, b[done:done+n]...)
			done += n
			p.changed()
		}
		wait := p.changes
		p.mu.Unlock()
		if done == len(b) {
			return done, nil
		}
		if first {
			rest = shell.Idle(ctx)
		}
		select {
		case <-wait:
		case <-limit:
			return done, syscall.EAGAIN
		case <-ctx.Done():
			return done, ctx.Err()
		}
	}
}

func (p *pipe) finish() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.eof {
		if p.eof = true; p.buf == nil {
			p.unread.end()
		}
		p.changed()
	}
}

func (p *pipe) shut() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.broken {
		p.broken, p.buf, p.more = true, nil, nil
		p.unread.end()
		p.changed()
	}
}

// lose is for a pipe whose memory is wanted back.
func (p *pipe) lose() { p.finish(); p.shut() }

func (p *pipe) state(write bool) (ok bool, wait <-chan struct{}) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if write {
		return len(p.buf) < p.most && p.more == nil || p.broken, p.changes
	}
	return len(p.buf) > 0 || p.more != nil || p.eof, p.changes
}

// Hole gives a descriptor to what the kernel keeps for a program that neither reads nor writes it, such as an epoll.
func (p *Proc) Hole(name string) (int, error) {
	return p.Add(&File{kind: hole{}, Name: "anon_inode:[" + name + "]", Flags: ORdwr}, 0)
}

type hole struct{}

func (hole) read(context.Context, []byte) (int, error)  { return 0, syscall.EINVAL }
func (hole) write(context.Context, []byte) (int, error) { return 0, syscall.EINVAL }
func (hole) close()                                     {}

type readEnd struct {
	p     *pipe
	quick *atomic.Bool // it does not wait
}

type writeEnd struct {
	p     *pipe
	quick *atomic.Bool
}

func now(quick bool) <-chan time.Time {
	if !quick {
		return nil
	}
	c := make(chan time.Time)
	close(c)
	return c
}

func (e readEnd) read(ctx context.Context, b []byte) (int, error) {
	return e.p.take(ctx, b, now(e.quick.Load()), false)
}
func (readEnd) write(context.Context, []byte) (int, error) { return 0, syscall.EBADF }
func (e readEnd) close()                                   { e.p.shut() }

func (writeEnd) read(context.Context, []byte) (int, error) { return 0, syscall.EBADF }
func (e writeEnd) write(ctx context.Context, b []byte) (int, error) {
	return e.p.give(ctx, b, now(e.quick.Load()))
}
func (e writeEnd) close() { e.p.finish() }

// Pipe is pipe(2).
func (p *Proc) Pipe() (r, w int, err error) {
	x := newPipe(p.Sh, 64<<10)
	if r, err = p.Add(&File{kind: readEnd{x, new(atomic.Bool)}, Name: "pipe"}, 0); err != nil {
		return -1, -1, err
	}
	if w, err = p.Add(&File{kind: writeEnd{x, new(atomic.Bool)}, Name: "pipe", Flags: OWronly}, 0); err != nil {
		_ = p.Close(r)
		return -1, -1, err
	}
	return r, w, nil
}

// Block says whether calls on a descriptor wait.
func (p *Proc) Block(fd int, yes bool) error {
	f, err := p.File(fd)
	if err != nil {
		return err
	}
	switch x := f.kind.(type) {
	case readEnd:
		x.quick.Store(!yes)
	case writeEnd:
		x.quick.Store(!yes)
	case *socket:
		x.mu.Lock()
		x.quick = !yes
		x.mu.Unlock()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.Flags &^= ONonblock; !yes {
		f.Flags |= ONonblock
	}
	return nil
}

// state is whether reading and writing would not wait, and what closes when that changes.
// state reports whether f can be read, or written, at once. wait is closed when that may have changed.
func (f *File) state(write bool) (ok bool, wait <-chan struct{}) {
	switch x := f.kind.(type) {
	case readEnd:
		if !write {
			return x.p.state(false)
		}
		return false, nil
	case writeEnd:
		if write {
			return x.p.state(true)
		}
		return false, nil
	case *socket:
		return x.state(write)
	case master:
		if write {
			return true, nil
		}
		return x.out.state(false)
	case slave:
		if write {
			return x.out.state(true)
		}
		if !x.Ready() {
			return false, x.Woken()
		}
	case *std:
		if r, ok := shell.Ready(x.r); ok && !r && !write {
			c := make(chan struct{})
			time.AfterFunc(50*time.Millisecond, func() { close(c) }) // it does not say when
			return false, c
		}
	}
	return true, nil
}

// Hangup is what poll says of a descriptor besides that it can be read or written: POLLERR, POLLHUP and POLLRDHUP.
// in is false if nothing is there to read even though a read would not wait.
func (p *Proc) Hangup(fd int) (events int, in bool) {
	f, err := p.File(fd)
	if err != nil {
		return 0, false
	}
	over := func(x *pipe) (eof, broken bool) {
		if x == nil {
			return false, false
		}
		x.mu.Lock()
		defer x.mu.Unlock()
		return x.eof && len(x.buf) == 0 && x.more == nil, x.broken
	}
	switch x := f.kind.(type) {
	case readEnd:
		if eof, _ := over(x.p); eof {
			return 0x10, false
		}
	case writeEnd:
		if _, broken := over(x.p); broken {
			return 8, false
		}
	case *socket:
		x.mu.Lock()
		in, out, failed := x.in, x.out, x.failed
		x.mu.Unlock()
		if failed != nil {
			return 0x18, true
		}
		eof, _ := over(in)
		if _, broken := over(out); eof && broken {
			return 0x2010, true
		} else if eof {
			return 0x2000, true
		}
	}
	return 0, true
}

// Poll waits until one of the descriptors can be read, or one of the others written, for at most limit unless that is
// negative.
func (p *Proc) Poll(read, write []int, limit time.Duration) (r, w []int, err error) {
	var end <-chan time.Time
	if limit >= 0 {
		t := time.NewTimer(limit)
		defer t.Stop()
		end = t.C
	}
	rest := func() {}
	defer func() { rest() }()
	for first := true; ; first = false {
		var waits []<-chan struct{}
		for _, fd := range read {
			f, err := p.File(fd)
			if err != nil {
				return nil, nil, err
			}
			ok, c := f.state(false)
			if waits = append(waits, c); ok {
				r = append(r, fd)
			}
		}
		for _, fd := range write {
			f, err := p.File(fd)
			if err != nil {
				return nil, nil, err
			}
			ok, c := f.state(true)
			if waits = append(waits, c); ok {
				w = append(w, fd)
			}
		}
		if len(r)+len(w) > 0 || limit == 0 {
			return r, w, nil
		}
		if first {
			rest = shell.Idle(p.Ctx)
		}
		if out, err := p.anyOf(waits, end); out || err != nil {
			return nil, nil, err
		}
	}
}

// anyOf waits for the first of some channels.
func (p *Proc) anyOf(l []<-chan struct{}, end <-chan time.Time) (late bool, err error) {
	if len(l) <= 3 {
		l = append(l, nil, nil, nil)
		select {
		case <-l[0]:
		case <-l[1]:
		case <-l[2]:
		case <-end:
			return true, nil
		case <-shell.Signalled(p.Ctx):
			return false, syscall.EINTR
		case <-p.Ctx.Done():
			return false, p.Ctx.Err()
		}
		return false, nil
	}
	t := time.NewTimer(20 * time.Millisecond)
	defer t.Stop()
	select {
	case <-l[0]:
	case <-l[1]:
	case <-t.C:
	case <-end:
		return true, nil
	case <-shell.Signalled(p.Ctx):
		return false, syscall.EINTR
	case <-p.Ctx.Done():
		return false, p.Ctx.Err()
	}
	return false, nil
}
