package shell

import (
	"bytes"
	"context"
	"errors"
	"io"
	"maps"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/the-it-dept/honeypot/internal/vfs"
)

// task is who is reading or writing: how to stop it, and whose clock runs.
type task struct {
	ctx context.Context
	b   *budget
}

// device is what an open file does. Calls may block; they return when the task's context ends.
type device interface {
	read(t task, p []byte) (int, error)
	write(t task, p []byte) (int, error)
	close()
}

// file is an open file description: descriptors share it, and it closes with the last of them.
type file struct {
	device
	refs atomic.Int32
	tty  *tty // set when it is the terminal
}

func newFile(d device) *file { f := &file{device: d}; f.refs.Store(1); return f }

func (f *file) dup() *file { f.refs.Add(1); return f }

func (f *file) drop() {
	if f.refs.Add(-1) == 0 {
		f.close()
	}
}

// fdTable is a process's descriptors.
type fdTable map[int]*file

func (t fdTable) clone() fdTable {
	n := maps.Clone(t)
	for _, f := range n {
		f.dup()
	}
	return n
}

// set puts f at fd, taking over its reference, and closes what was there. A nil f only closes.
func (t fdTable) set(fd int, f *file) {
	if old := t[fd]; old != nil {
		old.drop()
	}
	if f == nil {
		delete(t, fd)
		return
	}
	t[fd] = f
}

func (t fdTable) closeAll() {
	for fd, f := range t {
		f.drop()
		delete(t, fd)
	}
}

// stream is a file as a command sees it.
type stream struct {
	f *file // nil when the descriptor is closed
	t task
}

func (s *stream) Read(p []byte) (int, error) {
	if s.f == nil {
		return 0, syscall.EBADF
	}
	if err := s.t.ctx.Err(); err != nil {
		return 0, err
	}
	if len(p) == 0 {
		return 0, nil
	}
	return s.f.read(s.t, p)
}

func (s *stream) Write(p []byte) (int, error) {
	if s.f == nil {
		return 0, syscall.EBADF
	}
	if len(p) == 0 {
		return 0, nil
	}
	if !s.t.b.step(s.t.ctx, int64(len(p)>>14)) {
		return 0, context.Cause(s.t.ctx)
	}
	return s.f.write(s.t, p)
}

// noDevice is embedded by devices that only read or only write.
type noDevice struct{}

func (noDevice) read(task, []byte) (int, error)  { return 0, syscall.EBADF }
func (noDevice) write(task, []byte) (int, error) { return 0, syscall.EBADF }
func (noDevice) close()                          {}

// special is /dev/null, zero, full and urandom.
type special struct {
	noDevice
	name string
	rng  interface{ Uint64() uint64 }
}

func (d special) read(t task, p []byte) (int, error) {
	switch d.name {
	case "zero", "full":
		p = p[:min(len(p), 64<<10)]
		if !t.b.step(t.ctx, int64(len(p)>>14)) {
			return 0, context.Cause(t.ctx)
		}
		clear(p)
		return len(p), nil
	case "urandom":
		p = p[:min(len(p), 16<<10)]
		if !t.b.step(t.ctx, 1) {
			return 0, context.Cause(t.ctx)
		}
		for i := range p {
			if i%8 == 0 {
				v := d.rng.Uint64()
				for j := i; j < min(i+8, len(p)); j++ {
					p[j] = byte(v)
					v >>= 8
				}
			}
		}
		return len(p), nil
	}
	return 0, io.EOF
}

func (d special) write(t task, p []byte) (int, error) {
	if d.name == "full" {
		return 0, syscall.ENOSPC
	}
	return len(p), nil
}

// content reads bytes that are already in memory.
type content struct {
	noDevice
	mu sync.Mutex
	r  *bytes.Reader
}

func newContent(b []byte) *content { return &content{r: bytes.NewReader(b)} }

func (c *content) read(_ task, p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.r.Read(p)
}

// output writes to a file. Small writes are gathered, so that a loop appending a byte at a time does not copy the
// whole file for each.
type output struct {
	fs   *vfs.FS
	path string
	in   *content // for <>

	mu   sync.Mutex
	size int
	buf  []byte
	err  error
}

func (o *output) read(t task, p []byte) (int, error) {
	if o.in == nil {
		return 0, syscall.EBADF
	}
	return o.in.read(t, p)
}

func (o *output) write(_ task, p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.err != nil {
		return 0, o.err
	}
	o.buf = append(o.buf, p...)
	if len(o.buf) > 256<<10 {
		o.flush()
	}
	if o.err != nil {
		return 0, o.err
	}
	return len(p), nil
}

func (o *output) flush() {
	if len(o.buf) == 0 || o.err != nil {
		return
	}
	o.size += len(o.buf)
	o.err = o.fs.AppendFile(o.path, o.buf, 0o666)
	o.buf = nil
}

// sync makes what was written visible to other readers, unless the file has grown so large that it is worth waiting.
func (o *output) sync() {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.size < 64<<10 || len(o.buf)*8 > o.size {
		o.flush()
	}
}

func (o *output) close() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.flush()
}

// pipe is a bounded buffer between two goroutines.
type pipe struct {
	mu      sync.Mutex
	buf     []byte
	max     int
	eof     bool // the writer has gone
	eofOnce bool // Ctrl-D: one end of file, then more
	broken  bool // the reader has gone
	wake    chan struct{}
}

func newPipe(size int) *pipe { return &pipe{max: size, wake: make(chan struct{})} }

// changed wakes everyone waiting. The caller holds mu.
func (p *pipe) changed() {
	close(p.wake)
	p.wake = make(chan struct{})
}

func (p *pipe) wait(t task) error {
	wake := p.wake
	p.mu.Unlock()
	defer p.mu.Lock()
	if t.b != nil {
		defer t.b.idle()()
	}
	select {
	case <-wake:
		return nil
	case <-t.ctx.Done():
		return context.Cause(t.ctx)
	}
}

func (p *pipe) read(t task, b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for len(p.buf) == 0 {
		if p.eofOnce {
			p.eofOnce = false
			return 0, io.EOF
		}
		if p.eof {
			return 0, io.EOF
		}
		if err := p.wait(t); err != nil {
			return 0, err
		}
	}
	n := copy(b, p.buf)
	if p.buf = p.buf[n:]; len(p.buf) == 0 {
		p.buf = nil
	}
	p.changed()
	return n, nil
}

func (p *pipe) write(t task, b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	done := 0
	for {
		if p.broken {
			return done, syscall.EPIPE
		}
		if n := min(len(b)-done, p.max-len(p.buf)); n > 0 {
			p.buf = append(p.buf, b[done:done+n]...)
			done += n
			p.changed()
		}
		if done == len(b) {
			return done, nil
		}
		if err := p.wait(t); err != nil {
			return done, err
		}
	}
}

func (p *pipe) closeWrite() { p.mu.Lock(); p.eof = true; p.changed(); p.mu.Unlock() }
func (p *pipe) closeRead()  { p.mu.Lock(); p.broken = true; p.buf = nil; p.changed(); p.mu.Unlock() }

type readEnd struct {
	noDevice
	p *pipe
}

func (r readEnd) read(t task, b []byte) (int, error) { return r.p.read(t, b) }
func (r readEnd) close()                             { r.p.closeRead() }

type writeEnd struct {
	noDevice
	p *pipe
}

func (w writeEnd) write(t task, b []byte) (int, error) { return w.p.write(t, b) }
func (w writeEnd) close()                              { w.p.closeWrite() }

// capture gathers the output of a substitution, dropping what is over the limit.
type capture struct {
	noDevice
	mu   sync.Mutex
	buf  []byte
	max  int
	done chan struct{} // closed when nothing can write to it any more
}

func newCapture(size int) *capture { return &capture{max: size, done: make(chan struct{})} }

func (c *capture) write(_ task, p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.buf)+len(p) > c.max {
		c.buf = append(c.buf, p[:c.max-len(c.buf)]...)
		return 0, syscall.EPIPE
	}
	c.buf = append(c.buf, p...)
	return len(p), nil
}

func (c *capture) close() { close(c.done) }

func (c *capture) bytes() []byte { c.mu.Lock(); defer c.mu.Unlock(); return c.buf }

// screen is where the login's output goes. It is shared by standard output and standard error, which a service may
// have made the same writer.
type screen struct {
	mu   sync.Mutex
	lim  *limits
	crlf bool // a terminal: LF goes out as CR LF
}

var errOutput = errors.New("output limit")

func (s *screen) writeTo(w io.Writer, t task, p []byte) (int, error) {
	if w == nil {
		return len(p), nil
	}
	n := int64(len(p))
	if s.lim.out.Add(n) > maxOutput {
		return 0, errOutput
	}
	if t.b != nil && t.b.out.Add(n) > maxLineOutput {
		t.b.cancel(errKilled)
		return 0, errOutput
	}
	if t.b != nil {
		defer t.b.idle()()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if t.b != nil && t.b.muted {
		return 0, syscall.EPIPE
	}
	out := p
	if s.crlf && bytes.IndexByte(p, '\n') >= 0 {
		out = bytes.ReplaceAll(p, []byte("\n"), []byte("\r\n"))
	}
	if _, err := w.Write(out); err != nil {
		return 0, err
	}
	return len(p), nil
}

type screenEnd struct {
	s  *screen
	w  io.Writer
	in *tty // a terminal can be read from any of its descriptors
}

func (e *screenEnd) write(t task, p []byte) (int, error) { return e.s.writeTo(e.w, t, p) }
func (e *screenEnd) read(t task, p []byte) (int, error) {
	if e.in == nil {
		return 0, syscall.EBADF
	}
	return e.in.read(t, p)
}
func (e *screenEnd) close() {}

// input is standard input without a terminal. Nothing is read from the client until a command asks.
type input struct {
	noDevice
	once  sync.Once
	p     *pipe
	src   io.Reader
	ctx   context.Context // the connection's: it frees the goroutine below
	start func(func())
}

func (i *input) read(t task, b []byte) (int, error) {
	if i.src == nil {
		return 0, io.EOF
	}
	i.once.Do(func() {
		i.start(func() {
			defer i.p.closeWrite()
			buf := make([]byte, 16<<10)
			for {
				n, err := i.src.Read(buf)
				if n > 0 {
					if _, werr := i.p.write(task{ctx: i.ctx}, buf[:n]); werr != nil {
						return
					}
				}
				if err != nil {
					return
				}
			}
		})
	})
	return i.p.read(t, b)
}

// foreign wraps the plain readers and writers of a Proc made outside the engine.
type foreign struct {
	r io.Reader
	w io.Writer
}

func (f foreign) read(_ task, p []byte) (int, error) {
	if f.r == nil {
		return 0, io.EOF
	}
	return f.r.Read(p)
}

func (f foreign) write(_ task, p []byte) (int, error) {
	if f.w == nil {
		return len(p), nil
	}
	return f.w.Write(p)
}
func (foreign) close() {}

// deviceFile opens the paths that are not files: /dev/null and friends, and descriptors by name.
func (r *runner) deviceFile(path string) (*file, bool, error) {
	switch path {
	case "/dev/null":
		return newFile(special{name: "null"}), true, nil
	case "/dev/zero", "/dev/full":
		return newFile(special{name: path[5:]}), true, nil
	case "/dev/urandom", "/dev/random":
		return newFile(special{name: "urandom", rng: r.sh.rng()}), true, nil
	case "/dev/stdin":
		return r.fdFile(0)
	case "/dev/stdout":
		return r.fdFile(1)
	case "/dev/stderr":
		return r.fdFile(2)
	case "/dev/tty":
		if r.sh.tty == nil {
			return nil, true, syscall.ENXIO
		}
		return r.sh.stdout.dup(), true, nil
	}
	for _, dir := range []string{"/dev/fd/", "/proc/self/fd/", "/dev/pts/"} {
		rest, ok := strings.CutPrefix(path, dir)
		if !ok {
			continue
		}
		if dir == "/dev/pts/" {
			if r.sh.tty != nil && "pts/"+rest == r.sys.TTY {
				return r.sh.stdout.dup(), true, nil
			}
			return nil, false, nil
		}
		if n, err := strconv.Atoi(rest); err == nil && r.fds[n] != nil {
			return r.fdFile(n)
		}
	}
	return nil, false, nil
}

func (r *runner) fdFile(n int) (*file, bool, error) {
	if f := r.fds[n]; f != nil {
		return f.dup(), true, nil
	}
	return nil, true, syscall.ENOENT
}
