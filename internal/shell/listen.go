package shell

import (
	"context"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	parties "github.com/the-it-dept/honeypot/internal/source"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// This file is for the servers that visitors write: what a program of theirs listens on can be reached by their other
// programs, and by nobody else. Nothing of it is a socket of the honeypot's own.

// Ear is where a program of the visitor listens: a TCP port, or a Unix socket.
type Ear struct {
	Addr        netip.AddrPort
	Path        string // of a Unix socket
	FD, Backlog int    // for ss
}

// Listener is what comes of an Ear.
type Listener struct {
	Ear
	PID int

	calls chan net.Conn
	mu    sync.Mutex
	rang  chan struct{} // closed when somebody calls
	over  chan struct{}
	close func()
	of    *limits // of the login whose program it is
}

// callers is how many may wait for an accept.
const callers = 512

// maxListeners is how many one source may have.
const maxListeners = 64

var ears = struct {
	sync.Mutex
	of map[*vfs.Overlay][]*Listener
}{of: map[*vfs.Overlay][]*Listener{}}

// Listen has the program p listen on what l says. Close ends it.
func (p *Proc) Listen(at Ear) (*Listener, error) {
	x, err := p.listen(at)
	if err == nil {
		p.heard(x)
	}
	return x, err
}

func (p *Proc) listen(at Ear) (*Listener, error) {
	home := p.overlay()
	ears.Lock()
	defer ears.Unlock()
	l := ears.of[home]
	if len(l) >= maxListeners {
		return nil, syscall.ENOBUFS
	}
	if slices.ContainsFunc(l, func(x *Listener) bool { return x.Path == at.Path && x.Addr.Port() == at.Addr.Port() }) {
		return nil, syscall.EADDRINUSE
	}
	x := &Listener{Ear: at, PID: p.PID, calls: make(chan net.Conn, callers), over: make(chan struct{}), rang: make(chan struct{})}
	if p.Sh != nil {
		x.of = p.Sh.lim
	}
	gone := p.recorded(at.Addr.Port())
	hide := p.Procs.holds(p.PID, at.FD, fmt.Sprintf("socket:[%d]", 30_000+p.PID*3+at.FD)) // as lsof has it
	x.close = sync.OnceFunc(func() {
		close(x.over)
		hide()
		gone()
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

// noted keeps a program that listens over and over from filling the log.
var noted = parties.NewRate(1.0/30, 30)

// heard records that x listens, and opens its port to the network if there is a way.
func (p *Proc) heard(x *Listener) {
	if p.Sess == nil || x.Path != "" || x.Addr.Port() == 0 || p.first().bare {
		return
	}
	public := !x.Addr.Addr().IsLoopback() && p.Deps.Doors != nil && p.Deps.Doors.Open(svc.Door{From: p.Sess, Port: x.Addr.Port(), Call: x.Call, Over: x.over})
	if !noted.Allow(parties.Of(p.Sess.Src.Addr())) {
		return
	}
	t, _, _ := p.Procs.find(p.PID)
	d := map[string]any{"port": x.Addr.Port(), "address": x.Addr.Addr().String()}
	if public {
		d["public"] = true
	}
	p.Sess.Log(event.Event{Kind: event.Listen, User: p.User.Name, Command: event.Safe(t.Args[:min(len(t.Args), 4096)]), Data: d})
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

// serving reports whether a program of the login that l belongs to listens.
func serving(l *limits) bool {
	ears.Lock()
	defer ears.Unlock()
	for _, all := range ears.of {
		if slices.ContainsFunc(all, func(x *Listener) bool { return x.of == l }) {
			return true
		}
	}
	return false
}

// holds shows a descriptor of a program in its /proc/PID/fd until what it returns is called.
func (t *Procs) holds(pid, fd int, what string) (done func()) {
	t.mu.Lock()
	p := t.running[pid]
	t.mu.Unlock()
	if p == nil {
		return func() {}
	}
	set := func(what string) {
		p.mu.Lock()
		defer p.mu.Unlock()
		l := maps.Clone(p.about.fds) // somebody may be reading the old one
		if l == nil {
			l = map[int]string{}
		}
		if l[fd] = what; what == "" {
			delete(l, fd)
		}
		p.about.fds = l
	}
	set(what)
	return func() { set("") }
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
		return l.Call(wire)
	}
	return nil, false
}

// Call connects to l.
func (l *Listener) Call(wire func() (here, there net.Conn)) (c net.Conn, ok bool) {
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
	case <-late.C: // it does not answer the ones it has
	}
	_, _ = here.Close(), there.Close()
	return nil, false
}
