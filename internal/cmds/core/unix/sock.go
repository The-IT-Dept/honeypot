package unix

import (
	"bufio"
	"context"
	"errors"
	"io"
	"io/fs"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/the-it-dept/honeypot/internal/names"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
)

// Families and types of sockets.
const (
	AFUnix     = 1
	AFInet     = 2
	AFInet6    = 10
	SockStream = 1
	SockDgram  = 2
	SockRaw    = 3
)

// Addr is where a socket is, or leads.
type Addr struct {
	netip.AddrPort
	Path string
}

// socket is what socket(2) makes. Those for datagrams reach only the visitor's own: a packet that goes out is lost.
type socket struct {
	sh          *shell.Proc // of the program that made it, which may be another by now
	family, typ int
	mu          sync.Mutex
	quick       bool
	vouched     bool // see Vouched
	conn        net.Conn
	in, out     *pipe
	ear         *shell.Listener
	link        *shell.Link // for ss
	at, peer    Addr
	failed      error
	connecting  chan struct{}
	timeouts    [2]time.Duration
	closed      bool
	grams       []gram
	waiting     int // bytes in them
	unread      unread
	rang        chan struct{} // closed when a datagram comes
	sender      Addr          // of the last one that was read
}

// Socket is socket(2).
func (p *Proc) Socket(family, typ int) (int, error) {
	switch {
	case family != AFUnix && family != AFInet && family != AFInet6:
		return -1, syscall.EAFNOSUPPORT
	case typ&0xf == SockRaw && p.Sh.User.UID != 0:
		return -1, syscall.EPERM
	}
	fd, err := p.Add(&File{kind: &socket{sh: p.Sh, family: family, typ: typ & 0xf, quick: typ&ONonblock != 0}, Name: "socket", Flags: ORdwr}, 0)
	return fd, err
}

func (p *Proc) sock(fd int) (*socket, error) {
	f, err := p.File(fd)
	if err != nil {
		return nil, err
	}
	s, ok := f.kind.(*socket)
	if !ok {
		return nil, syscall.ENOTSOCK
	}
	return s, nil
}

// IsSocket reports whether fd is one, with its family and type.
func (p *Proc) IsSocket(fd int) (family, typ int, ok bool) {
	s, err := p.sock(fd)
	if err != nil {
		return 0, 0, false
	}
	return s.family, s.typ, true
}

// Pair is socketpair(2).
func (p *Proc) Pair() (a, b int, err error) {
	x, y := newPipe(p.Sh, 200<<10), newPipe(p.Sh, 200<<10)
	if a, err = p.Add(&File{kind: &socket{sh: p.Sh, family: AFUnix, typ: SockStream, in: x, out: y}, Name: "socket", Flags: ORdwr}, 0); err != nil {
		return -1, -1, err
	}
	b, err = p.Add(&File{kind: &socket{sh: p.Sh, family: AFUnix, typ: SockStream, in: y, out: x}, Name: "socket", Flags: ORdwr}, 0)
	return a, b, err
}

// near is one end of a connection between two programs of the visitor. What one sends is there for the other at once.
type near struct {
	flat
	ctx     context.Context //nolint:containedctx // of the command whose end it is, which lets others run while it waits
	in, out *pipe
	from    Addr
	who     *svc.Session  // whose connection it is
	due     *atomic.Int64 // when reading ends, for a command such as "nc -w"; 0 is never
}

func (n near) Read(b []byte) (int, error) {
	at := n.due.Load()
	if at == 0 {
		return n.in.take(n.ctx, b, nil, false)
	}
	t := time.NewTimer(time.Until(time.Unix(0, at)))
	defer t.Stop()
	k, err := n.in.take(n.ctx, b, t.C, false)
	if errors.Is(err, syscall.EAGAIN) {
		err = os.ErrDeadlineExceeded
	}
	return k, err
}

func (n near) SetDeadline(t time.Time) error { return n.SetReadDeadline(t) }

// SetReadDeadline holds from the next read on: nobody here changes his mind about one that waits.
func (n near) SetReadDeadline(t time.Time) error {
	n.due.Store(0)
	if !t.IsZero() {
		n.due.Store(t.UnixNano())
	}
	return nil
}

func (n near) Write(b []byte) (int, error) { return n.out.give(n.ctx, b, nil) }
func (n near) CloseWrite() error           { n.out.finish(); return nil }
func (n near) Close() error                { n.out.finish(); n.in.shut(); return nil }

func (p *Proc) nearby(from Addr) func() (here, there net.Conn) {
	return Near(p.Ctx, p.Sh, from.AddrPort)
}

// Near makes the two ends of a connection from an address to a program of the visitor's, as shell.Sys.Call wants them.
func Near(ctx context.Context, sh *shell.Proc, from netip.AddrPort) func() (here, there net.Conn) {
	return func() (here, there net.Conn) {
		a, b := newPipe(sh, 256<<10), newPipe(sh, 256<<10)
		return near{ctx: ctx, in: a, out: b, due: new(atomic.Int64)}, near{ctx: context.Background(), in: b, out: a, from: Addr{AddrPort: from}, who: sh.Sess, due: new(atomic.Int64)}
	}
}

// Taken is a connection as the command of ctx has it that took it from a listener, and where it comes from.
func Taken(ctx context.Context, c net.Conn) (net.Conn, netip.AddrPort) {
	n, ok := c.(near)
	if !ok {
		return c, netip.AddrPort{}
	}
	n.ctx = ctx
	return n, n.from.AddrPort
}

// Caller is the session that a connection from Near comes from, or nil.
func Caller(c net.Conn) *svc.Session {
	n, _ := c.(near)
	return n.who
}

// carry moves what a connection brings to where it can be waited for, and sends what is written.
func (s *socket) carry(ctx context.Context, c net.Conn) {
	if n, ok := c.(near); ok {
		s.conn, s.in, s.out = c, n.in, n.out
		return
	}
	in, out := newPipe(s.sh, 256<<10), newPipe(s.sh, 256<<10)
	s.conn, s.in, s.out = c, in, out
	ctx = context.WithoutCancel(ctx)
	s.sh.Sess.Go(func() {
		b := make([]byte, 16<<10)
		for {
			n, err := c.Read(b)
			if n > 0 {
				if _, err := in.give(ctx, b[:n], nil); err != nil {
					return
				}
			}
			if err != nil {
				in.finish()
				return
			}
		}
	})
	s.sh.Sess.Go(func() {
		defer func() { _ = c.Close() }()
		b := make([]byte, 16<<10)
		for {
			n, err := out.take(ctx, b, nil, false)
			if n > 0 {
				if _, err := c.Write(b[:n]); err != nil {
					out.shut()
					return
				}
			}
			if err != nil {
				if h, ok := c.(interface{ CloseWrite() error }); ok && h.CloseWrite() == nil {
					in.over()
				} else {
					_ = c.SetReadDeadline(time.Now().Add(time.Second)) // the answer may still be on its way
					in.over()
				}
				return
			}
		}
	})
}

// over waits until nothing more comes in, or nobody wants it.
func (p *pipe) over() {
	for {
		p.mu.Lock()
		if p.eof || p.broken {
			p.mu.Unlock()
			return
		}
		wait := p.changes
		p.mu.Unlock()
		<-wait
	}
}

func (s *socket) read(ctx context.Context, b []byte) (int, error) { return s.recv(ctx, b, false) }

func (s *socket) recv(ctx context.Context, b []byte, peek bool) (int, error) {
	s.mu.Lock()
	in, quick, limit := s.in, s.quick, s.timeouts[0]
	s.mu.Unlock()
	if in == nil {
		if s.typ != SockStream {
			return s.recvGram(ctx, b, peek, quick, limit)
		}
		return 0, syscall.ENOTCONN
	}
	end := now(quick)
	if limit > 0 && !quick {
		t := time.NewTimer(limit)
		defer t.Stop()
		end = t.C
	}
	return in.take(ctx, b, end, peek)
}

func (s *socket) write(ctx context.Context, b []byte) (int, error) {
	s.mu.Lock()
	out, quick, peer := s.out, s.quick, s.peer
	s.mu.Unlock()
	if out == nil {
		if s.typ != SockStream {
			if peer == (Addr{}) {
				return 0, syscall.EDESTADDRREQ
			}
			return s.sendGram(b, peer)
		}
		return 0, syscall.EPIPE
	}
	return out.give(ctx, b, now(quick))
}

// share notes, for ss, that a process that was forked has the socket too.
func (s *socket) share(pid int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.link.Share(pid)
	if s.ear != nil {
		s.ear.Share(pid)
	}
}

func (s *socket) close() {
	s.mu.Lock()
	s.closed, s.grams = true, nil
	s.unread.end()
	ear, in, out, port := s.ear, s.in, s.out, s.gramPort()
	link := s.link
	s.link = nil
	s.mu.Unlock()
	link.Close()
	if ear != nil {
		ear.Close()
	}
	if s.typ != SockStream {
		s.unpost(port)
	}
	if out != nil {
		out.finish()
	}
	if in != nil {
		in.shut()
	}
}

func (s *socket) state(write bool) (ok bool, wait <-chan struct{}) {
	s.mu.Lock()
	in, out, ear, connecting := s.in, s.out, s.ear, s.connecting
	s.mu.Unlock()
	if connecting != nil {
		select {
		case <-connecting:
		default:
			return false, connecting
		}
	}
	switch {
	case ear != nil:
		return !write && ear.Waits(), ear.Called()
	case in != nil && write:
		return out.state(true)
	case in != nil:
		return in.state(false)
	case s.typ != SockStream && !write:
		s.mu.Lock()
		defer s.mu.Unlock()
		return len(s.grams) > 0, s.ring()
	}
	return true, nil
}

// Connect is connect(2). Outside addresses take as long as those that nothing gets out to.
func (p *Proc) Connect(fd int, to Addr) error {
	s, err := p.sock(fd)
	if err != nil {
		return err
	}
	s.mu.Lock()
	if s.connecting != nil { // the second call tells how the first ended
		defer s.mu.Unlock()
		select {
		case <-s.connecting:
			s.connecting = nil
			return s.failed
		default:
			return syscall.EALREADY
		}
	}
	if s.in != nil {
		s.mu.Unlock()
		return syscall.EISCONN
	}
	s.peer = to
	if s.typ != SockStream {
		s.mu.Unlock()
		return nil
	}
	if s.at.Port() == 0 && s.family != AFUnix {
		s.at = Addr{AddrPort: netip.AddrPortFrom(p.Self(to.Addr()), freePort())}
	}
	quick, limit, at := s.quick, s.timeouts[1], s.at
	if s.family != AFUnix && s.link == nil {
		s.link = p.Sh.Link(shell.Link{Local: at.AddrPort, Peer: to.AddrPort, PIDs: []int{p.Sh.PID}, FD: fd})
	}
	s.mu.Unlock()
	q := &Proc{Ctx: p.Ctx, Sh: p.Sh, Calls: p.Calls, dir: p.Getcwd()} // p may Move before this is done
	dial := func() error {
		c, err := q.dial(q.Ctx, at, to, limit)
		s.mu.Lock()
		defer s.mu.Unlock()
		if err != nil {
			s.link.Close()
			s.link, s.failed = nil, err
			return err
		}
		if s.closed {
			_ = c.Close()
			return nil
		}
		s.carry(q.Ctx, c)
		s.link.Made()
		return nil
	}
	if !quick {
		if err := dial(); err != nil {
			s.mu.Lock()
			defer s.mu.Unlock()
			s.peer, s.failed = Addr{}, nil
			return err
		}
		return nil
	}
	done := make(chan struct{})
	s.mu.Lock()
	s.connecting = done
	s.mu.Unlock()
	p.Sh.Thread(p.Ctx, func() {
		defer close(done)
		_ = dial()
	})
	return syscall.EINPROGRESS
}

// Answer is what a web server somewhere else would say, and how that is known.
type Answer struct {
	Serve   func(net.Conn) // answers a request; nil when there is no way to the server
	At      netip.Addr
	Outcome string
	SHA256  string
	Size    int64
}

// Far finds the answer to a web request, as the commands that do nothing else find it, and leaves in head what may be in the
// log. The package that has those sets it.
var Far = func(ctx context.Context, p *shell.Proc, method, url string, head map[string]string, body []byte) Answer {
	return Answer{}
}

// Carry connects a socket to what answers in the place of a server.
func (p *Proc) Carry(fd int, to Addr, a Answer) error {
	s, err := p.sock(fd)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.in != nil {
		return syscall.EISCONN
	}
	here, there := p.nearby(Addr{})()
	s.peer, s.vouched = to, true
	s.at = Addr{AddrPort: netip.AddrPortFrom(p.Self(to.Addr()), freePort())}
	s.carry(p.Ctx, here)
	p.Sh.Sess.Go(func() { a.Serve(there); _ = there.Close() })
	return nil
}

// Vouched says that nobody need look at the certificate of the other end.
func (p *Proc) Vouched(fd int) bool {
	s, err := p.sock(fd)
	if err != nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.vouched
}

// FreePort is one for the near end of a connection.
func FreePort() uint16 { return freePort() }

func freePort() uint16 { return uint16(32768 + rand.IntN(28232)) } //nolint:gosec // as the kernel picks them

// Self is the address that packets for to are sent from.
func (p *Proc) Self(to netip.Addr) netip.Addr { return self(p.Sh, to) }

func self(sh *shell.Proc, to netip.Addr) netip.Addr {
	if to.IsLoopback() || sh.Deps.Machine == nil {
		return to
	}
	return sh.Deps.Machine.PrivateIP
}

// flat makes a connection's reads and writes wait for each other no more than those of the kernel do.
type flat struct {
	io.ReadWriteCloser
}

func (flat) LocalAddr() net.Addr              { return nil }
func (flat) RemoteAddr() net.Addr             { return nil }
func (flat) SetDeadline(time.Time) error      { return nil }
func (flat) SetReadDeadline(time.Time) error  { return nil }
func (flat) SetWriteDeadline(time.Time) error { return nil }

func (p *Proc) dial(ctx context.Context, at, to Addr, limit time.Duration) (net.Conn, error) {
	var c io.ReadWriteCloser
	var err error
	call := func(port uint16, file string, at Addr) (net.Conn, bool) { // it may wait for one that does not accept, which may be of this very program
		defer shell.Idle(p.Ctx)()
		return p.Sh.Call(port, file, p.nearby(at))
	}
	if to.Path != "" {
		file := to.Path
		if file[0] != 0 {
			if i, err := p.FS().Stat(p.Path(file)); err == nil {
				file = i.Path
			} else {
				return nil, errno(err)
			}
		}
		if c, ok := call(0, file, Addr{}); ok {
			return c, nil
		}
		c, err = shell.Dial(ctx, p.Sh.Sys, "unix", file, "")
	} else if to.Port() == 0 {
		return nil, syscall.ECONNREFUSED
	} else {
		a := to.Addr().Unmap()
		if a.IsUnspecified() {
			a = netip.MustParseAddr("127.0.0.1")
		}
		if a.IsLoopback() || a == p.Self(a) {
			if c, ok := call(to.Port(), "", at); ok {
				return c, nil
			}
		}
		if p.Calls != nil && !a.IsLoopback() {
			p.Calls(netip.AddrPortFrom(a, to.Port()))
		}
		c, err = p.Sh.Connect(ctx, a.String(), strconv.Itoa(int(to.Port())), limit)
	}
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		var e syscall.Errno
		if errors.As(err, &e) {
			return nil, e
		}
		return nil, syscall.ECONNREFUSED
	}
	if c == nil {
		return nil, syscall.ECONNREFUSED
	}
	if n, ok := c.(net.Conn); ok {
		return n, nil
	}
	return flat{c}, nil
}

// Bind is bind(2).
func (p *Proc) Bind(fd int, at Addr) error {
	s, err := p.sock(fd)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.at != (Addr{}) {
		return syscall.EINVAL
	}
	if at.Path != "" {
		if at.Path[0] != 0 {
			full := p.Path(at.Path)
			if _, err := p.FS().Lstat(full); err == nil {
				return syscall.EADDRINUSE
			}
			if err := p.Sh.FS.Mknod(full, fs.ModeSocket|p.Mode(0o777), 0, 0); err != nil {
				return errno(err)
			}
			i, err := p.Sh.FS.Stat(full)
			if err != nil {
				return errno(err)
			}
			at.Path = i.Path
		}
		s.at = at
		return nil
	}
	a := at.Addr().Unmap()
	if a.IsValid() && !a.IsUnspecified() && !a.IsLoopback() && a != p.Self(a) {
		return syscall.EADDRNOTAVAIL
	}
	if at.Port() != 0 && at.Port() < 1024 && p.Sh.User.UID != 0 {
		return syscall.EACCES
	}
	if at.Port() == 0 {
		at.AddrPort = netip.AddrPortFrom(at.Addr(), freePort())
	} else if s.typ == SockStream && p.taken(at.Port()) {
		return syscall.EADDRINUSE
	}
	s.at = at
	if s.typ != SockStream {
		if err := s.post(); err != nil {
			s.at = Addr{}
			return err
		}
	}
	return nil
}

// taken reports whether something listens on a port of the machine.
func (p *Proc) taken(port uint16) bool {
	for _, l := range p.Sh.Listeners() {
		if l.Path == "" && l.Addr.Port() == port {
			return true
		}
	}
	if InUse != nil {
		return InUse(p.Sh, port)
	}
	return false
}

// InUse says whether a server of the machine's own listens on a port. The package with ss knows.
var InUse func(p *shell.Proc, port uint16) bool

// ServePHP is php -S. The package that has the network sets it.
var ServePHP func(ctx context.Context, p *shell.Proc) int

// Listen is listen(2).
func (p *Proc) Listen(fd, backlog int) error {
	s, err := p.sock(fd)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ear != nil {
		return nil
	}
	if s.closed { // by another thread meanwhile: nobody would close it again
		return syscall.EBADF
	}
	if s.typ != SockStream {
		return syscall.EOPNOTSUPP
	}
	if !s.at.IsValid() && s.at.Path == "" {
		s.at.AddrPort = netip.AddrPortFrom(netip.IPv4Unspecified(), freePort())
	}
	s.ear, err = p.Sh.Listen(shell.Ear{Addr: s.at.AddrPort, Path: s.at.Path, FD: fd, Backlog: min(max(backlog, 0), 4096)})
	return err
}

// Accept is accept(2).
func (p *Proc) Accept(fd int) (int, Addr, error) {
	s, err := p.sock(fd)
	if err != nil {
		return -1, Addr{}, err
	}
	s.mu.Lock()
	ear, quick, limit, at := s.ear, s.quick, s.timeouts[0], s.at
	s.mu.Unlock()
	if ear == nil {
		return -1, Addr{}, syscall.EINVAL
	}
	if quick && !ear.Waits() {
		return -1, Addr{}, syscall.EAGAIN
	}
	ctx, stop := p.Ctx, context.CancelFunc(func() {})
	if limit > 0 {
		ctx, stop = context.WithTimeout(ctx, limit)
	}
	defer stop()
	if wake := shell.Signalled(p.Ctx); wake != nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithCancel(ctx)
		defer cancel()
		p.Sh.Sess.Go(func() { // no Thread: it would be on the clock, and the program computes while it waits
			select {
			case <-wake:
				cancel()
			case <-ctx.Done():
			}
		})
	}
	rest := shell.Idle(p.Ctx)
	c, err := ear.Accept(ctx)
	rest()
	if err != nil {
		switch {
		case p.Ctx.Err() != nil:
			return -1, Addr{}, p.Ctx.Err()
		case errors.Is(err, context.DeadlineExceeded):
			return -1, Addr{}, syscall.EAGAIN
		case errors.Is(err, context.Canceled):
			return -1, Addr{}, syscall.EINTR
		}
		return -1, Addr{}, errno(err)
	}
	from := Addr{}
	if s.family != AFUnix {
		a := netip.MustParseAddr("127.0.0.1")
		if s.family == AFInet6 {
			a = netip.MustParseAddr("::1")
		}
		from.AddrPort = netip.AddrPortFrom(a, freePort())
	}
	if n, ok := c.(near); ok && n.from.IsValid() {
		from = n.from
	}
	x := &socket{sh: p.Sh, family: s.family, typ: s.typ, at: at, peer: from}
	x.carry(p.Ctx, c)
	n, err := p.Add(&File{kind: x, Name: "socket", Flags: ORdwr}, 0)
	if err == nil && s.family != AFUnix {
		x.mu.Lock()
		here := at.AddrPort
		if here.Addr().IsUnspecified() {
			here = netip.AddrPortFrom(from.Addr(), here.Port())
		}
		if x.link = p.Sh.Link(shell.Link{Local: here, Peer: from.AddrPort, PIDs: []int{p.Sh.PID}, FD: n, Up: true}); x.closed {
			x.link.Close()
		}
		x.mu.Unlock()
	}
	return n, from, err
}

// Recv is recv(2).
func (p *Proc) Recv(fd, n int, peek, quick bool) ([]byte, error) {
	s, err := p.sock(fd)
	if err != nil {
		return nil, err
	}
	b := make([]byte, min(n, 1<<20))
	if quick {
		if r, _ := s.state(false); !r {
			return nil, syscall.EAGAIN
		}
	}
	k, err := s.recv(p.Ctx, b, peek)
	if err == io.EOF || err == nil { //nolint:errorlint // not wrapped
		return b[:k], nil
	}
	if p.Ctx.Err() != nil {
		return nil, p.Ctx.Err()
	}
	return nil, errno(err)
}

// SendTo is sendto(2) with an address, for datagrams. Those to other machines get lost.
func (p *Proc) SendTo(fd int, b []byte, to Addr) (int, error) {
	s, err := p.sock(fd)
	if err != nil {
		return 0, err
	}
	if s.typ == SockStream {
		return p.Write(fd, b)
	}
	return s.sendGram(b, to)
}

// Shutdown is shutdown(2): 0 for reading, 1 for writing, 2 for both.
func (p *Proc) Shutdown(fd, how int) error {
	s, err := p.sock(fd)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.in == nil {
		return syscall.ENOTCONN
	}
	if how != 1 {
		s.in.finish()
	}
	if how != 0 {
		s.out.finish()
	}
	return nil
}

// Names are the addresses of both ends.
func (p *Proc) Names(fd int) (at, peer Addr, connected bool, err error) {
	s, err := p.sock(fd)
	if err != nil {
		return Addr{}, Addr{}, false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.at.IsValid() && s.family != AFUnix {
		s.at.AddrPort = netip.AddrPortFrom(netip.IPv4Unspecified(), 0)
		if s.family == AFInet6 {
			s.at.AddrPort = netip.AddrPortFrom(netip.IPv6Unspecified(), 0)
		}
	}
	return s.at, s.peer, s.in != nil || s.typ != SockStream && s.peer != (Addr{}), nil
}

// Limit sets how long receiving and sending may take, as SO_RCVTIMEO and SO_SNDTIMEO do.
func (p *Proc) Limit(fd int, d time.Duration, send bool) error {
	s, err := p.sock(fd)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.timeouts[0] = d; send {
		s.timeouts[1] = d
	}
	return nil
}

// Failed is SO_ERROR.
func (p *Proc) Failed(fd int) error {
	s, err := p.sock(fd)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.failed
	s.failed = nil
	return e
}

// Resolve finds the addresses of a name as getaddrinfo does: the hosts file first.
func (p *Proc) Resolve(tool, name string) ([]netip.Addr, error) {
	if a, err := netip.ParseAddr(name); err == nil {
		return []netip.Addr{a}, nil
	}
	if a, ok := oldForm(name); ok {
		return []netip.Addr{a}, nil
	}
	want := strings.ToLower(strings.TrimSuffix(name, "."))
	var out []netip.Addr
	b, _ := p.FS().ReadFile("/etc/hosts")
	for l := bufio.NewScanner(strings.NewReader(string(b))); l.Scan(); {
		line, _, _ := strings.Cut(l.Text(), "#")
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		a, err := netip.ParseAddr(f[0])
		if err != nil {
			continue
		}
		for _, n := range f[1:] {
			if strings.EqualFold(n, want) {
				out = append(out, a)
				break
			}
		}
	}
	if len(out) > 0 {
		return out, nil
	}
	if want == "localhost" {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	a, err := names.Lookup(p.Sh.Deps, p.Sh.Sess, tool, name)
	if err != nil {
		return nil, err
	}
	return append(a.V4, a.V6...), nil
}

// oldForm reads the forms of inet_aton that netip does not know: 127.1, 0x7f000001, 2130706433.
func oldForm(s string) (netip.Addr, bool) {
	parts := strings.Split(s, ".")
	if len(parts) > 4 {
		return netip.Addr{}, false
	}
	var v uint64
	for i, x := range parts {
		n, err := strconv.ParseUint(x, 0, 32)
		if err != nil || strings.Contains(x, "_") {
			return netip.Addr{}, false
		}
		if i < len(parts)-1 {
			if n > 255 {
				return netip.Addr{}, false
			}
			v |= n << (24 - 8*i)
		} else {
			if n >= 1<<(32-8*i) {
				return netip.Addr{}, false
			}
			v |= n
		}
	}
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}), true
}
