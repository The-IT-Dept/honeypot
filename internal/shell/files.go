package shell

import (
	"bytes"
	"context"
	"errors"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// task is who is reading or writing: how to stop it, and whose clock runs.
type task struct {
	ctx context.Context
	b   *quota
}

// idle is for a call that has to wait: neither the time nor what others allocate meanwhile is its program's.
func (t task) idle() (back func()) {
	if t.b == nil {
		return func() {}
	}
	f, _ := frameOf(t.ctx)
	still, in := budget.Still(t.ctx), t.b.idleOf(f.proc)
	return func() {
		in()
		still()
	}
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

// take is dup for whoever has no reference of its own: nil if the last one has gone.
func (f *file) take() *file {
	for {
		n := f.refs.Load()
		if n <= 0 {
			return nil
		}
		if f.refs.CompareAndSwap(n, n+1) {
			return f
		}
	}
}

func (f *file) drop() {
	if f.refs.Add(-1) == 0 {
		f.close()
	}
}

// ready reports whether a read would not wait.
func (f *file) ready() bool {
	switch d := f.device.(type) {
	case namedEnd:
		d.x.p.mu.Lock()
		defer d.x.p.mu.Unlock()
		return len(d.x.p.buf) > 0 || d.x.p.eof
	case readEnd:
		d.p.mu.Lock()
		defer d.p.mu.Unlock()
		return len(d.p.buf) > 0 || d.p.eof
	case *input:
		if d.src == nil {
			return true
		}
		d.fetch() // or somebody who waits until there is something to read would wait for ever
		d.p.mu.Lock()
		defer d.p.mu.Unlock()
		return len(d.p.buf) > 0 || d.p.eof
	case *screenEnd:
		if d.in == nil {
			return true
		}
		d.in.mu.Lock()
		defer d.in.mu.Unlock()
		return len(d.in.lines) > 0 || d.in.eof
	case foreign:
		return d.s == nil || d.s.Ready()
	}
	return true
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

// given are the descriptors above 2, for a program: a table of its own, since the shell goes on with t while children of
// that program still start others, and Go ends the whole process when a map is read and written at once.
func (t fdTable) given() fdTable {
	var n fdTable
	for fd, f := range t {
		if fd > 2 {
			if n == nil {
				n = fdTable{}
			}
			n[fd] = f
		}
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
	s.t.b.park(s.t.ctx)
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
	n, err := s.f.write(s.t, p)
	if errors.Is(err, syscall.EPIPE) {
		if f, ok := frameOf(s.t.ctx); ok && f.proc != nil {
			f.proc.signal(sigPIPE)
		}
	}
	return n, err
}

// Seek moves the place in a file that was opened for reading with <.
func (s *stream) Seek(off int64, from int) (int64, error) {
	if s.f != nil {
		if c, ok := s.f.device.(*content); ok {
			c.mu.Lock()
			defer c.mu.Unlock()
			if k, ok := c.r.(io.Seeker); ok && c.self == nil {
				n, err := k.Seek(off, from)
				if err == nil {
					c.at = n
				}
				return n, err
			}
		}
	}
	return 0, syscall.ESPIPE
}

// Onto reports whether it writes to a file, so that Splice may.
func (s *stream) Onto() bool {
	if s.f == nil {
		return false
	}
	_, ok := s.f.device.(*output)
	return ok
}

// Splice adds to a file that was opened for writing what nobody has to move there.
func (s *stream) Splice(b *vfs.Body) error {
	if s.f == nil {
		return syscall.EBADF
	}
	o, ok := s.f.device.(*output)
	if !ok {
		return syscall.EINVAL
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.flush(); o.err != nil {
		return o.err
	}
	o.wrote = true
	return o.fs.WriteBody(o.path, b, true, 0o666)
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
	path string // of the file, or "" for the text of a here-document
	id   int64
	mu   sync.Mutex
	r    io.Reader
	at   int64
	self *Sys // for a file below /proc/self, which is about whoever reads it first
}

func newContent(b []byte) *content { return &content{id: pipeIDs.Add(1), r: bytes.NewReader(b)} }

func (c *content) read(t task, p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.self != nil {
		s := c.self
		if f, ok := frameOf(t.ctx); ok && f.proc != nil {
			s = s.forProcess(f.proc, 0)
		}
		c.self, c.r = nil, strings.NewReader("")
		if f, err := s.FS.Open(c.path); err == nil {
			c.r = f
		}
	}
	n, err := c.r.Read(p)
	if f, ok := c.r.(*vfs.File); ok && t.b != nil {
		fr, _ := frameOf(t.ctx)
		t.b.reads(fr.proc, f, c.at, int64(n))
	}
	c.at += int64(n)
	return n, err
}

// output writes to a file. Small writes are gathered, so that a loop appending a byte at a time does not copy the
// whole file for each.
type output struct {
	noDevice
	sys  *Sys
	fs   *vfs.FS // that of whoever opened it
	path string

	mu    sync.Mutex
	size  int
	buf   []byte
	wrote bool
	err   error
	due   bool // it is to be synced soon
}

// showAfter is how long what a program prints may be missing from its file.
const showAfter = 100 * time.Millisecond

func (o *output) write(_ task, p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.err != nil {
		return 0, o.err
	}
	o.buf = append(o.buf, p...)
	if !o.due { // for whoever looks at the log of a program that goes on
		o.show()
		o.due = true
		time.AfterFunc(showAfter, func() {
			o.mu.Lock()
			o.due = false
			o.mu.Unlock()
			o.sync()
		})
	}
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
	o.wrote = true
	o.size += len(o.buf)
	o.err = o.fs.AppendFile(o.path, o.buf, 0o666)
	o.buf = nil
}

// sync makes what was written visible to other readers, unless the file has grown so large that it is worth waiting.
func (o *output) sync() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.show()
}

func (o *output) show() {
	if o.size < 64<<10 || len(o.buf)*8 > o.size {
		o.flush()
	}
}

func (o *output) close() {
	o.mu.Lock()
	o.flush()
	wrote := o.wrote && o.err == nil
	o.mu.Unlock()
	if wrote {
		o.sys.wrote(o.path)
	}
}

// update is a file opened with <>, which is read and written from one offset.
type update struct {
	sys  *Sys
	fs   *vfs.FS
	path string

	mu    sync.Mutex
	off   int
	wrote bool
}

func (u *update) read(t task, p []byte) (int, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	b, err := u.fs.ReadFile(u.path)
	if err != nil {
		return 0, err
	}
	if !t.b.step(t.ctx, int64(len(b)>>14)) {
		return 0, context.Cause(t.ctx)
	}
	if u.off >= len(b) {
		return 0, io.EOF
	}
	n := copy(p, b[u.off:])
	u.off += n
	return n, nil
}

func (u *update) write(t task, p []byte) (int, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	b, err := u.fs.ReadFile(u.path)
	if err != nil {
		return 0, err
	}
	if !t.b.step(t.ctx, int64(len(b)>>14)) {
		return 0, context.Cause(t.ctx)
	}
	if u.off >= len(b) {
		b = append(b[:len(b):len(b)], make([]byte, u.off-len(b))...)
		err = u.fs.WriteFile(u.path, append(b, p...), 0o666)
	} else {
		b = append(b[:u.off:u.off], append(slices.Clone(p), b[min(u.off+len(p), len(b)):]...)...)
		err = u.fs.WriteFile(u.path, b, 0o666)
	}
	if err != nil {
		return 0, err
	}
	u.off += len(p)
	u.wrote = true
	return len(p), nil
}

func (u *update) close() {
	if u.wrote {
		u.sys.wrote(u.path)
	}
}

// pipe is a bounded buffer between two goroutines.
type pipe struct {
	id      int64
	mu      sync.Mutex
	buf     []byte
	max     int
	eof     bool // the writer has gone
	eofOnce bool // Ctrl-D: one end of file, then more
	broken  bool // the reader has gone
	wake    chan struct{}
}

func newPipe(size int) *pipe { return &pipe{id: pipeIDs.Add(1), max: size, wake: make(chan struct{})} }

// pipeIDs numbers pipes, for /proc/self/fd.
var pipeIDs atomic.Int64

// changed wakes everyone waiting. The caller holds mu.
func (p *pipe) changed() {
	close(p.wake)
	p.wake = make(chan struct{})
}

func (p *pipe) wait(t task) error {
	wake := p.wake
	p.mu.Unlock()
	defer p.mu.Lock()
	defer t.idle()()
	select {
	case <-wake:
		if t.b != nil {
			t.b.park(t.ctx)
		}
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

func (p *pipe) unread() bool { p.mu.Lock(); defer p.mu.Unlock(); return len(p.buf) > 0 }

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
	id   int64
	mu   sync.Mutex
	buf  []byte
	max  int
	lim  *limits       // which its bytes are charged to
	done chan struct{} // closed when nothing can write to it any more
}

func newCapture(size int, lim *limits) *capture {
	return &capture{id: pipeIDs.Add(1), max: size, lim: lim, done: make(chan struct{})}
}

func (c *capture) write(_ task, p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.buf)+len(p) > c.max {
		p = p[:c.max-len(c.buf)]
		if c.lim.charge(int64(len(p))) {
			c.buf = append(c.buf, p...)
		}
		return 0, syscall.EPIPE
	}
	if !c.lim.charge(int64(len(p))) {
		return 0, syscall.ENOMEM
	}
	c.buf = append(c.buf, p...)
	return len(p), nil
}

func (c *capture) close() { close(c.done) }

// take returns what was written and forgets it.
func (c *capture) take() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	b := c.buf
	c.lim.charge(-int64(len(b)))
	c.buf = nil
	return b
}

// screen is where the login's output goes. It is shared by standard output and standard error, which a service may
// have made the same writer.
type screen struct {
	mu   sync.Mutex
	lim  *limits
	crlf bool          // a terminal: LF goes out as CR LF
	held chan struct{} // Ctrl-S; closed by Ctrl-Q
	away atomic.Bool   // nobody is there to see it any more
	sess *svc.Session  // told of the files that go out
}

// hold stops the output, or lets it go on.
func (s *screen) hold(stop bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case stop && s.held == nil:
		s.held = make(chan struct{})
	case !stop && s.held != nil:
		close(s.held)
		s.held = nil
	}
}

func (s *screen) isHeld() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.held != nil
}

var errOutput = errors.New("output limit")

// screenEnd is a descriptor that leads to the client.
type screenEnd struct {
	s      *screen
	w      io.Writer
	in     *tty          // a terminal can be read from any of its descriptors
	stays  bool          // what writes to it does not mind that the client has gone
	paced  bool          // see Options.Paced
	lost   atomic.Int64  // bytes written since it has
	closed chan struct{} // closed with it
	over   func()        // called when it is closed
	muted  bool          // guarded by the screen's lock
}

func (e *screenEnd) write(t task, p []byte) (_ int, err error) {
	s, w := e.s, e.w
	if w == nil {
		return len(p), nil
	}
	n := int64(len(p))
	if !e.paced {
		if s.lim.out.Add(n) > maxOutput {
			return 0, errOutput
		}
		if t.b != nil && t.b.out.Add(n) > maxLineOutput {
			t.b.kill("output")
			return 0, errOutput
		}
	}
	defer t.idle()()
	if t.b != nil {
		for _, x := range t.b.taking.went(n) {
			s.lim.paid.Add(x.N)
			defer func() {
				if err == nil && !s.away.Load() {
					s.sess.Took(x)
				}
			}()
		}
	}
	s.mu.Lock()
	for s.held != nil && t.ctx != nil {
		held := s.held
		s.mu.Unlock()
		select {
		case <-held:
		case <-t.ctx.Done():
			return 0, context.Cause(t.ctx)
		}
		s.mu.Lock()
	}
	defer s.mu.Unlock()
	if s.away.Load() || e.muted { // a real program would get SIGPIPE for it, and then nobody would see what it came to do
		if e.lost.Add(n) > goneWait && t.b != nil && t.b.taking.carried.Load() > goneWait { // unless that was to send a file
			return 0, syscall.EPIPE
		}
		return len(p), nil
	}
	out := p
	if s.crlf && bytes.IndexByte(p, '\n') >= 0 {
		out = bytes.ReplaceAll(p, []byte("\n"), []byte("\r\n"))
	}
	if _, err := w.Write(out); err != nil && (!e.stays || e.lost.Add(n) > goneWait) {
		return 0, err
	}
	return len(p), nil
}

func (e *screenEnd) read(t task, p []byte) (int, error) {
	if e.in == nil {
		return 0, syscall.EBADF
	}
	return e.in.read(t, p)
}
func (e *screenEnd) close() {
	if e.closed != nil {
		close(e.closed)
	}
	if e.over != nil {
		e.over()
	}
}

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
	i.fetch()
	return i.p.read(t, b)
}

// fetch begins to read from the client.
func (i *input) fetch() {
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
}

// foreign wraps the plain readers and writers of a Proc made outside the engine.
type foreign struct {
	r io.Reader
	w io.Writer
	s Stream // when they are one
}

// Stream is a reader and writer of a Proc that knows whose call it is, so that a wait ends with the process. It is closed
// with the last descriptor for it.
type Stream interface {
	io.ReadWriteCloser
	ReadFor(ctx context.Context, p []byte) (int, error)
	WriteFor(ctx context.Context, p []byte) (int, error)
	Ready() bool
}

func (f foreign) read(t task, p []byte) (int, error) {
	if f.s != nil {
		return f.s.ReadFor(t.ctx, p)
	}
	if f.r == nil {
		return 0, io.EOF
	}
	return f.r.Read(p)
}

func (f foreign) write(t task, p []byte) (int, error) {
	if f.s != nil {
		return f.s.WriteFor(t.ctx, p)
	}
	if f.w == nil {
		return len(p), nil
	}
	return f.w.Write(p)
}

func (f foreign) close() {
	if f.s != nil {
		_ = f.s.Close()
	}
}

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
	if rest, ok := strings.CutPrefix(path, "/dev/"); ok && r.sh.tty != nil && rest == r.sys.TTY {
		return r.sh.stdout.dup(), true, nil
	}
	for _, dir := range []string{"/dev/fd/", "/proc/self/fd/", "/proc/" + strconv.Itoa(r.pid) + "/fd/"} {
		if rest, ok := strings.CutPrefix(path, dir); ok {
			if n, err := strconv.Atoi(rest); err == nil {
				return r.fdFile(n)
			}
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

// socket is a connection to another part of the honeypot.
type socket struct{ c io.ReadWriteCloser }

func (s socket) do(t task, f func() (int, error)) (int, error) {
	defer t.idle()()
	defer context.AfterFunc(t.ctx, func() { _ = s.c.Close() })()
	n, err := f()
	if t.ctx.Err() != nil {
		return n, context.Cause(t.ctx)
	}
	return n, err
}

func (s socket) read(t task, p []byte) (int, error) {
	return s.do(t, func() (int, error) { return s.c.Read(p) })
}

func (s socket) write(t task, p []byte) (int, error) {
	return s.do(t, func() (int, error) { return s.c.Write(p) })
}
func (s socket) close() { _ = s.c.Close() }
