package main

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/pace"
	"github.com/the-it-dept/honeypot/internal/svc"
)

// passive implements svc.Passive over a range of ports: one listener for one connection from one source.
type passive struct {
	host        string // tests listen on loopback
	first, last int
	wait        time.Duration
	pace        *pace.Pace // of what is sent, which the other connections of the source share

	mu   sync.Mutex
	from map[netip.Prefix]int
}

const (
	passiveWait      = 30 * time.Second
	passivePerSource = 4
	passiveMost      = 2000 // ports in the range
)

var errPassiveBusy = errors.New("no port is free for a data connection")

// newPassive reads a range such as "50100-50150". For an empty one it returns nil.
func newPassive(ports string) (*passive, error) {
	first, last, err := portRange("passive_ports", ports, "50100-50150")
	if first == 0 {
		return nil, err
	}
	return &passive{first: first, last: last, wait: passiveWait, from: map[netip.Prefix]int{}}, nil
}

// pacedConn is a data connection.
type pacedConn struct {
	net.Conn
	flow *pace.Flow
}

func (c *pacedConn) Write(b []byte) (int, error) { return c.flow.Write(c.Conn.Write, b) }

// portRange reads a range that goes by a name in the configuration. An empty one is 0.
func portRange(name, ports, like string) (first, last int, err error) {
	if ports == "" {
		return 0, 0, nil
	}
	a, b, ok := strings.Cut(ports, "-")
	first, err = strconv.Atoi(strings.TrimSpace(a))
	last, err2 := strconv.Atoi(strings.TrimSpace(b))
	if !ok || err != nil || err2 != nil || first < 1024 || last > 65535 || last < first || last-first >= passiveMost {
		return 0, 0, fmt.Errorf("%s: %q is not a range like %s, above 1023 and of at most %d ports", name, ports, like, passiveMost)
	}
	return first, last, nil
}

// orNil keeps a nil *passive from becoming a svc.Passive that is not nil.
func (p *passive) orNil() svc.Passive {
	if p == nil {
		return nil
	}
	return p
}

// Open implements svc.Passive.
func (p *passive) Open(src netip.Addr) (uint16, func(context.Context) (net.Conn, error), error) {
	who := svc.Source(src)
	p.mu.Lock()
	if p.from[who] >= passivePerSource {
		p.mu.Unlock()
		return 0, nil, errPassiveBusy
	}
	p.from[who]++
	p.mu.Unlock()
	leave := func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.from[who]--; p.from[who] <= 0 {
			delete(p.from, who)
		}
	}
	n := p.last - p.first + 1
	at := rand.IntN(n) //nolint:gosec // it only spreads them out
	for i := range min(n, 50) {
		port := p.first + (at+i)%n
		l, err := net.Listen("tcp", net.JoinHostPort(p.host, strconv.Itoa(port)))
		if err != nil {
			continue // taken: by another transfer, most likely
		}
		once := sync.OnceFunc(func() { _ = l.Close(); leave() })
		late := time.AfterFunc(p.wait, once) // also when accept is never called
		return uint16(port), func(ctx context.Context) (net.Conn, error) {
			defer once()
			defer late.Stop()
			stop := context.AfterFunc(ctx, once)
			defer stop()
			for {
				c, err := l.Accept()
				if err != nil {
					return nil, errors.Join(err, ctx.Err())
				}
				if a, err := netip.ParseAddrPort(c.RemoteAddr().String()); err == nil && svc.Source(a.Addr()) == who {
					return &pacedConn{c, p.pace.Flow(who)}, nil
				}
				_ = c.Close() // somebody else, trying to get at the transfer
			}
		}, nil
	}
	leave()
	return 0, nil, errPassiveBusy
}
