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
	PID  int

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
func (s *Sys) Listen(at netip.AddrPort, path string, pid int) (*Listener, error) {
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
	x := &Listener{Addr: at, Path: path, PID: pid, calls: make(chan net.Conn, callers), over: make(chan struct{}), rang: make(chan struct{})}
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
