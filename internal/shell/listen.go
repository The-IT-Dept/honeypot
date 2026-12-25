package shell

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/the-it-dept/honeypot/internal/vfs"
)

// This file is for the servers that visitors write: what a program of theirs listens on can be reached by their other
// programs, and by nobody else. Nothing of it is a socket of the honeypot's own.

// Listener is a TCP port, or a Unix socket, that a program of the visitor listens on.
type Listener struct {
	Addr netip.AddrPort
	Path string // of a Unix socket
	FD   int
	pids []int // the processes that have it

	calls chan net.Conn
	mu    sync.Mutex
	rang  chan struct{} // closed when somebody calls
	over  chan struct{}
	close func()
}

// callers is how many may wait for an accept.
const callers = 512

// maxListeners is how many one source may have.
const maxListeners = 64

var ears = struct {
	sync.Mutex
	of map[*vfs.Overlay][]*Listener
}{of: map[*vfs.Overlay][]*Listener{}}

// Listen starts to listen as the process pid. Close ends it.
func (s *Sys) Listen(at netip.AddrPort, path string, pid, fd int) (*Listener, error) {
	home := s.overlay()
	ears.Lock()
	defer ears.Unlock()
	l := ears.of[home]
	if len(l) >= maxListeners {
		return nil, syscall.ENOBUFS
	}
	if slices.ContainsFunc(l, func(x *Listener) bool { return x.Path == path && x.Addr.Port() == at.Port() }) {
		return nil, syscall.EADDRINUSE
	}
	x := &Listener{Addr: at, Path: path, FD: fd, pids: []int{pid}, calls: make(chan net.Conn, callers), over: make(chan struct{}), rang: make(chan struct{})}
	x.close = sync.OnceFunc(func() {
		close(x.over)
		ears.Lock()
		defer ears.Unlock()
		if l := slices.DeleteFunc(ears.of[home], func(y *Listener) bool { return y == x }); len(l) > 0 {
			ears.of[home] = l
		} else {
			delete(ears.of, home)
		}
	})
	ears.of[home] = append(l, x)
	return x, nil
}

// Close stops listening. Whoever still waits is let down.
func (l *Listener) Close() { l.close() }

// Accept waits for a caller, for as long as ctx.
func (l *Listener) Accept(ctx context.Context) (net.Conn, error) {
	select {
	case c := <-l.calls:
		return c, nil
	case <-l.over:
		return nil, syscall.EINVAL
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Waits reports whether Accept would return at once.
func (l *Listener) Waits() bool { return len(l.calls) > 0 }

// Called is closed at the next call.
func (l *Listener) Called() <-chan struct{} {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.rang
}

// PIDs are the processes that have the listener.
func (l *Listener) PIDs() []int {
	ears.Lock()
	defer ears.Unlock()
	return l.pids
}

// Listeners are those of the visitor, in the order they came.
func (s *Sys) Listeners() []*Listener {
	home := s.overlay()
	ears.Lock()
	defer ears.Unlock()
	return slices.Clone(ears.of[home])
}

// Call connects to a listener of the visitor's own, over the two ends that wire makes. ok is false when there is none.
func (s *Sys) Call(port uint16, path string, wire func() (here, there net.Conn)) (c net.Conn, ok bool) {
	for _, l := range s.Listeners() {
		if l.Path != path || l.Addr.Port() != port {
			continue
		}
		here, there := wire()
		late := time.NewTimer(3 * time.Second) // a full queue lets callers wait
		defer late.Stop()
		select {
		case l.calls <- there:
			l.mu.Lock()
			close(l.rang)
			l.rang = make(chan struct{})
			l.mu.Unlock()
			return here, true
		case <-l.over:
			_, _ = here.Close(), there.Close()
			return nil, false
		case <-late.C: // it does not answer the ones it has
			_, _ = here.Close(), there.Close()
			return nil, false
		}
	}
	return nil, false
}

// maxHolders is how many processes are remembered of those that have one socket.
const maxHolders = 32

// share notes that the process pid has the socket too, which a fork gave it.
func share(l []int, pid int) []int {
	if len(l) == maxHolders {
		l = slices.Delete(l, 1, 2) // not the first: servers fork for each caller
	}
	return append(slices.Clone(l), pid)
}

// Share notes that a process has the listener too.
func (l *Listener) Share(pid int) {
	ears.Lock()
	defer ears.Unlock()
	l.pids = share(l.pids, pid)
}

// Holder is the process to name for a socket: the first that is left of those that have it. ok is false if none is.
func (s *Sys) Holder(pids []int) (x Process, ok bool) {
	for _, pid := range pids {
		if x, _, ok = s.Procs.find(pid); ok {
			return x, true
		}
	}
	return Process{}, false
}

// Link is a TCP connection that a program of the visitor holds, or tries to make.
type Link struct {
	Local, Peer netip.AddrPort
	PIDs        []int // the processes that have it
	FD          int
	Up          bool // it has been made

	home *vfs.Overlay
}

// maxLinks is how many of one source are remembered. A scanner has many more, all for a moment.
const maxLinks = 128

var links = struct {
	sync.Mutex
	of map[*vfs.Overlay][]*Link
}{of: map[*vfs.Overlay][]*Link{}}

// Link remembers a connection for those that list them. What it returns may be nil, which is as good.
func (s *Sys) Link(x Link) *Link {
	home := s.overlay()
	links.Lock()
	defer links.Unlock()
	if len(links.of[home]) >= maxLinks {
		return nil
	}
	x.home = home
	links.of[home] = append(links.of[home], &x)
	return &x
}

// Share notes that a process has the connection too.
func (l *Link) Share(pid int) {
	if l != nil {
		links.Lock()
		defer links.Unlock()
		l.PIDs = share(l.PIDs, pid)
	}
}

// Made says that the other end has answered.
func (l *Link) Made() {
	if l != nil {
		links.Lock()
		defer links.Unlock()
		l.Up = true
	}
}

// Close forgets the connection.
func (l *Link) Close() {
	if l == nil {
		return
	}
	links.Lock()
	defer links.Unlock()
	if left := slices.DeleteFunc(links.of[l.home], func(y *Link) bool { return y == l }); len(left) > 0 {
		links.of[l.home] = left
	} else {
		delete(links.of, l.home)
	}
}

// Links are the connections of the visitor's programs, in the order they came.
func (s *Sys) Links() (out []Link) {
	home := s.overlay()
	links.Lock()
	defer links.Unlock()
	for _, l := range links.of[home] {
		out = append(out, *l)
	}
	return out
}
