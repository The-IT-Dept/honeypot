package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/the-it-dept/honeypot/internal/cmds/core/unix"
	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/source"
	"github.com/the-it-dept/honeypot/internal/svc"
)

// doors implements svc.Doors over a range of ports: what a visitor's program listens on there is open to the network
// while it listens. Only that visitor gets to the program, from whichever address is known to be theirs. Everybody else
// gets what an unused port gets: or whoever leaves a file here could hand it to the world from our address.
type doors struct {
	host        string // tests listen on loopback
	first, last int
	life, half  time.Duration
	d           svc.Deps
	runner      *svc.Runner
	other       svc.Service
	one, all    *source.Rate // bytes a second, to one source and to all

	ctx  context.Context //nolint:containedctx // of the honeypot
	wg   sync.WaitGroup
	mu   sync.Mutex
	open map[uint16]*door
}

// door is an open port. Several visitors may have a program there, each on their own machine.
type door struct {
	s  *doors
	l  net.Listener
	in []svc.Door
}

const (
	doorLife       = 12 * time.Hour // a port that is open for longer is closed, whatever the program does
	doorsMost      = 64             // programs that are reached at once
	doorsPerSource = 4
	doorConns      = 64
	doorHalf       = time.Minute // for a program to say more to somebody who has hung up
	doorSession    = 30 * time.Minute
	doorBytes      = 256 << 20
	doorSpeed      = 128 << 10 // to one source: the weights of a model take days
	doorSpeedAll   = 512 << 10
)

// newDoors reads the range. For an empty one it returns nil. begin must be called before anybody can visit.
func newDoors(ports string) (*doors, error) {
	first, last, err := portRange("visitor_ports", ports, "8000-8999")
	if first == 0 {
		return nil, err
	}
	return &doors{first: first, last: last, life: doorLife, half: doorHalf, open: map[uint16]*door{}, one: source.NewRate(doorSpeed, doorSpeed/2), all: source.NewRate(doorSpeedAll, doorSpeedAll/2)}, nil
}

// orNil keeps a nil *doors from becoming a svc.Doors that is not nil.
func (s *doors) orNil() svc.Doors {
	if s == nil {
		return nil
	}
	return s
}

// begin takes what there is only once the honeypot is up. like is its runner.
func (s *doors) begin(ctx context.Context, d svc.Deps, like *svc.Runner) error {
	f, _ := svc.Lookup("catchall")
	x, err := f(d)
	if err != nil {
		return err
	}
	s.ctx, s.d, s.other = ctx, d, x.(svc.Service)
	s.runner = &svc.Runner{Bus: like.Bus, Log: like.Log, Budget: like.Budget, Ignore: like.Ignore, Seed: like.Seed, Bait: like.Bait, Apart: true,
		Limits: svc.Limits{Conns: doorConns, PerSource: doorsPerSource, Idle: 5 * time.Minute, Session: doorSession, Bytes: doorBytes}}
	return nil
}

// Open implements svc.Doors.
func (s *doors) Open(x svc.Door) bool {
	if int(x.Port) < s.first || int(x.Port) > s.last || s.ctx == nil {
		return false
	}
	who := shell.HomeKey(x.From.Src.Addr())
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ctx.Err() != nil {
		return false
	}
	all, own := 0, 0
	for _, o := range s.open {
		for _, y := range o.in {
			if all++; shell.HomeKey(y.From.Src.Addr()) == who {
				own++
			}
		}
	}
	if all >= doorsMost || own >= doorsPerSource {
		return false
	}
	o := s.open[x.Port]
	if o == nil {
		l, err := net.Listen("tcp", net.JoinHostPort(s.host, strconv.Itoa(int(x.Port))))
		if err != nil {
			return false // something of the operator's has it
		}
		o = &door{s: s, l: l}
		s.open[x.Port] = o
		s.wg.Go(func() { _ = s.runner.Serve(s.ctx, "visitor", l, o) })
	}
	o.in = append(o.in, x)
	s.wg.Go(func() {
		late := time.NewTimer(s.life)
		defer late.Stop()
		select {
		case <-x.Over:
		case <-late.C:
		case <-s.ctx.Done():
		}
		s.close(o, x)
	})
	return true
}

// wait returns when the honeypot stops and every port is closed.
func (s *doors) wait() {
	<-s.ctx.Done()
	s.mu.Lock()   // whoever comes after sees that it is over
	s.mu.Unlock() //nolint:staticcheck // nothing to do in between
	s.wg.Wait()
}

// close takes x from o, and closes the port when nobody else has a program there.
func (s *doors) close(o *door, x svc.Door) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, y := range o.in {
		if y.Over == x.Over {
			o.in = append(o.in[:i:i], o.in[i+1:]...)
			break
		}
	}
	if len(o.in) == 0 && s.open[x.Port] == o {
		_ = o.l.Close()
		delete(s.open, x.Port)
	}
}

// Serve implements svc.Service.
func (o *door) Serve(ctx context.Context, c *svc.Conn) {
	who := shell.HomeKey(c.Sess.Src.Addr())
	ctx, cancel := context.WithCancel(ctx) // a program that never hangs up holds nothing here once the caller is gone
	defer cancel()
	o.s.mu.Lock()
	in := o.in
	o.s.mu.Unlock()
	for _, x := range in {
		if shell.HomeKey(x.From.Src.Addr()) != who {
			continue
		}
		p := &shell.Proc{Sys: &shell.Sys{Deps: o.s.d, Sess: c.Sess}}
		if v, ok := x.Call(unix.Near(ctx, p, c.Sess.Src)); ok {
			c.Sess.Tag("own-program")
			o.s.carry(ctx, cancel, c, v)
			return
		}
	}
	o.s.other.Serve(ctx, c)
}

// carry joins the network to the program, slowly, and records how the conversation begins.
func (s *doors) carry(ctx context.Context, cancel func(), c *svc.Conn, v net.Conn) {
	c.SetIdle(0) // the runner's limit for the whole holds
	late := time.AfterFunc(doorSession, cancel)
	defer late.Stop()
	var half atomic.Bool
	var said []byte
	heard := make(chan struct{})
	c.Sess.Go(func() {
		defer close(heard)
		b := make([]byte, 16<<10)
		for {
			n, err := c.Read(b)
			said = append(said, b[:min(n, 4096-len(said))]...)
			if n > 0 {
				if _, err := v.Write(b[:n]); err != nil {
					return
				}
			}
			if err != nil {
				if h, ok := v.(interface{ CloseWrite() error }); ok && errors.Is(err, io.EOF) {
					half.Store(true)
					late.Reset(s.half)
					_ = h.CloseWrite()
				} else {
					_ = v.Close()
					cancel()
				}
				return
			}
		}
	})
	b := make([]byte, 16<<10)
	from := source.Of(c.Sess.Src.Addr())
	for {
		n, err := v.Read(b)
		if n > 0 {
			if _, err := c.Write(b[:n]); err != nil {
				break
			}
			wait := max(s.one.Take(from, float64(n), time.Minute), s.all.Take(netip.Prefix{}, float64(n), time.Minute))
			t := time.NewTimer(wait)
			select {
			case <-t.C:
			case <-ctx.Done():
			}
			t.Stop()
			if half.Load() {
				late.Reset(s.half)
			}
		}
		if err != nil || ctx.Err() != nil {
			break
		}
	}
	_, _ = v.Close(), c.Close()
	<-heard
	wire.Payload(c.Sess, said, "to a program of the visitor's own")
}
