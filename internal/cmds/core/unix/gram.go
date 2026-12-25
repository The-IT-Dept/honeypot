package unix

import (
	"context"
	"net/netip"
	"sync"
	"syscall"
	"time"

	"github.com/the-it-dept/honeypot/internal/shell"
)

// gram is a datagram that waits to be read.
type gram struct {
	b    []byte
	from Addr
}

// maxGrams is how many may wait at one socket, and maxWaiting how many bytes. More get lost, as they do in reality.
const (
	maxGrams   = 64
	maxWaiting = 212992
)

type gramPort struct {
	home string
	port uint16
}

// gramPorts are the visitors' sockets for datagrams that have a port. Only those of the same visitor reach each other.
var gramPorts = struct {
	sync.Mutex
	of map[gramPort]*socket
}{of: map[gramPort]*socket{}}

func (s *socket) gramPort() gramPort {
	return gramPort{shell.HomeKey(s.sh.Sess.Src.Addr()), s.at.Port()}
}

// post gives a socket for datagrams its port. The caller holds the lock of s.
func (s *socket) post() error {
	if s.at.Port() == 0 {
		at := netip.IPv4Unspecified()
		if s.family == AFInet6 {
			at = netip.IPv6Unspecified()
		}
		s.at = Addr{AddrPort: netip.AddrPortFrom(at, freePort())}
	}
	if s.closed { // by another thread meanwhile: it would stay among the ports for good
		return syscall.EBADF
	}
	k := s.gramPort()
	gramPorts.Lock()
	defer gramPorts.Unlock()
	if o := gramPorts.of[k]; o != nil && o != s {
		return syscall.EADDRINUSE
	}
	gramPorts.of[k] = s
	return nil
}

func (s *socket) unpost(k gramPort) {
	gramPorts.Lock()
	defer gramPorts.Unlock()
	if gramPorts.of[k] == s {
		delete(gramPorts.of, k)
	}
}

// sendGram delivers a datagram if it is for a program of the same visitor. Any other gets lost.
func (s *socket) sendGram(b []byte, to Addr) (int, error) {
	if len(b) > 65507 {
		return 0, syscall.EMSGSIZE
	}
	a := to.Addr().Unmap()
	if s.family == AFUnix || !a.IsValid() || !a.IsLoopback() && a != self(s.sh, a) {
		return len(b), nil
	}
	s.mu.Lock()
	if s.at.Port() == 0 {
		if err := s.post(); err != nil {
			s.mu.Unlock()
			return 0, err
		}
	}
	from := Addr{AddrPort: netip.AddrPortFrom(self(s.sh, a), s.at.Port())}
	k := s.gramPort()
	s.mu.Unlock()
	k.port = to.Port()
	gramPorts.Lock()
	o := gramPorts.of[k]
	gramPorts.Unlock()
	if o == nil {
		return len(b), nil
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.unread.of = o.sh; !o.closed && len(o.grams) < maxGrams && o.waiting+len(b) <= maxWaiting && o.unread.is(o.waiting+len(b), o.lose) {
		o.waiting += len(b)
		o.grams = append(o.grams, gram{append([]byte(nil), b...), from})
		if o.rang != nil {
			close(o.rang)
			o.rang = nil
		}
	}
	return len(b), nil
}

// lose is for datagrams whose memory is wanted back.
func (s *socket) lose() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.grams, s.waiting = nil, 0
	s.unread.end()
}

// ring is closed when a datagram comes. The caller holds the lock.
func (s *socket) ring() <-chan struct{} {
	if s.rang == nil {
		s.rang = make(chan struct{})
	}
	return s.rang
}

// recvGram waits for a datagram.
func (s *socket) recvGram(ctx context.Context, b []byte, peek, quick bool, limit time.Duration) (int, error) {
	var end <-chan time.Time
	if limit > 0 {
		t := time.NewTimer(limit)
		defer t.Stop()
		end = t.C
	}
	rest := func() {}
	defer func() { rest() }()
	for first := true; ; first = false {
		s.mu.Lock()
		if len(s.grams) > 0 {
			g := s.grams[0]
			if !peek {
				s.grams = s.grams[1:]
				s.waiting -= len(g.b)
				s.unread.is(s.waiting, s.lose)
			}
			s.sender = g.from
			s.mu.Unlock()
			return copy(b, g.b), nil
		}
		rang := s.ring()
		s.mu.Unlock()
		if quick {
			return 0, syscall.EAGAIN
		}
		if first {
			rest = shell.Idle(ctx)
		}
		select {
		case <-rang:
		case <-end:
			return 0, syscall.EAGAIN
		case <-shell.Signalled(ctx):
			return 0, syscall.EINTR
		case <-ctx.Done():
			return 0, ctx.Err()
		}
	}
}

// From is who sent what was last received, or the other end of a connection.
func (p *Proc) From(fd int) Addr {
	s, err := p.sock(fd)
	if err != nil {
		return Addr{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.typ == SockStream {
		return s.peer
	}
	return s.sender
}
