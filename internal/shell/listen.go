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
	pids []int // the processes that have it
	node int   // the number of the socket, as /proc and lsof have it

	calls chan net.Conn
	mu    sync.Mutex
	rang  chan struct{} // closed when somebody calls
	over  chan struct{}
	close func()
	of    *limits        // of the login whose program it is
	serve func(net.Conn) // answers each caller, for one that has no program to accept them
	play  *Play          // which that is
	late  bool           // it no longer listens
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
	x, err := p.listen(at, p.recorded)
	if err == nil {
		p.heard(x)
	}
	return x, err
}

// Forward has the sshd of a login, the process pid, listen for "ssh -R" of the visitor's own client. That is no program
// of theirs that would come back after a restart, and the port is on the loopback address, as GatewayPorts is off. One
// login asks for one after the other.
func (s *Sys) Forward(pid int, port uint16) (*Listener, error) {
	p := &Proc{Sys: s, PID: pid}
	fd, l := 9, s.Listeners()
	for slices.ContainsFunc(l, func(x *Listener) bool { return x.FD == fd && slices.Contains(x.PIDs(), pid) }) {
		fd++
	}
	return p.listen(Ear{Addr: netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), port), FD: fd, Backlog: 128}, func(uint16) func() { return func() {} })
}

func (p *Proc) listen(at Ear, recorded func(port uint16) (gone func())) (*Listener, error) {
	home := p.overlay()
	ears.Lock()
	defer ears.Unlock()
	l := there(home)
	if len(l) >= maxListeners {
		return nil, syscall.ENOBUFS
	}
	if slices.ContainsFunc(l, func(x *Listener) bool { return x.Path == at.Path && x.Addr.Port() == at.Addr.Port() }) {
		return nil, syscall.EADDRINUSE
	}
	x := &Listener{Ear: at, pids: []int{p.PID}, node: 30_000 + p.PID*3 + at.FD, calls: make(chan net.Conn, callers), over: make(chan struct{}), rang: make(chan struct{})}
	if p.Sh != nil {
		x.of = p.Sh.lim
	}
	gone := recorded(at.Addr.Port())
	hide := p.Procs.holds(p.PID, at.FD, fmt.Sprintf("socket:[%d]", x.node))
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

// PIDs are the processes that have the listener.
func (l *Listener) PIDs() []int {
	ears.Lock()
	defer ears.Unlock()
	return l.pids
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
	return slices.Clone(there(home))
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

// Call connects to l.
func (l *Listener) Call(wire func() (here, there net.Conn)) (c net.Conn, ok bool) {
	here, there := wire()
	if l.serve != nil {
		l.serve(there)
		return here, true
	}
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
