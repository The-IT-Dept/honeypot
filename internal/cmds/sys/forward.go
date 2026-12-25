package sys

import (
	"context"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"

	gossh "golang.org/x/crypto/ssh"

	"github.com/the-it-dept/honeypot/internal/shell"
)

// What ssh does beside running a command: it goes into the background, and forwards ports of this machine to what the
// other end can reach.

const (
	maxForwards = 16 // -L of one ssh
	maxCarried  = 8  // connections at a time over one ssh
)

// behind runs what "ssh -f" does. It goes on by itself once it has said that it is ready: before that it may ask for a
// password. What it prints is seen for as long as the visitor would still be looking.
func behind(ctx context.Context, p *shell.Proc, run func(ctx context.Context, q *shell.Proc, ready func()) int) int {
	var away atomic.Bool
	ready, done := make(chan struct{}), make(chan int, 1)
	over, stop, ok := p.Apart(0, func(life context.Context, q *shell.Proc) {
		q.PID = 1 // whose child it is once ssh has forked
		c, err := q.Fork(life, self(p)+" "+strings.Join(p.Args, " "), func(ctx context.Context, q *shell.Proc) int {
			q.Stdin, q.Stdout, q.Stderr = p.Stdin, &whileSeen{p.Stdout, &away}, &whileSeen{p.Stderr, &away}
			st := run(ctx, q, func() { close(ready) })
			done <- st
			return st
		})
		if err == nil {
			<-c.Done()
		}
	})
	if !ok {
		warn(p, "fork: Resource temporarily unavailable")
		return 255
	}
	defer away.Store(true)
	began := time.Time{}
	for p.Sleep(ctx, 10*time.Millisecond) {
		select {
		case st := <-done:
			if began.IsZero() {
				return st
			}
			return 0
		case <-over:
			return 255
		case <-ready:
			if began.IsZero() {
				began = time.Now()
			} else if time.Since(began) > 300*time.Millisecond {
				return 0
			}
		default:
		}
	}
	stop()
	return 130
}

// whileSeen drops what is written once the command in the foreground has returned.
type whileSeen struct {
	w    io.Writer
	away *atomic.Bool
}

func (x *whileSeen) Write(b []byte) (int, error) {
	if x.away.Load() {
		return len(b), nil
	}
	return x.w.Write(b)
}

// forward is one -L.
type forward struct {
	at netip.AddrPort
	to string
}

func parseForward(s string) (f forward, ok bool) {
	l := strings.Split(clip(s, 512), ":")
	f.at = netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), 0)
	if len(l) == 4 {
		if a, err := netip.ParseAddr(l[0]); err == nil {
			f.at = netip.AddrPortFrom(a, 0)
		} else if l[0] == "" || l[0] == "*" {
			f.at = netip.AddrPortFrom(netip.IPv4Unspecified(), 0)
		}
		l = l[1:]
	}
	if len(l) != 3 {
		return f, false
	}
	here, ok := portOf(l[0])
	_, ok2 := portOf(l[2])
	f.at, f.to = netip.AddrPortFrom(f.at.Addr(), uint16(here)), net.JoinHostPort(l[1], l[2])
	return f, ok && ok2
}

// forwarding starts what each -L asks for, until ctx ends.
func forwarding(ctx context.Context, p *shell.Proc, c *gossh.Client, given []string) {
	room := make(chan struct{}, maxCarried)
	for _, s := range given[:min(len(given), maxForwards)] {
		f, _ := parseForward(s)
		ear, err := p.Listen(f.at, "", p.PID)
		if err != nil {
			warn(p, "bind [%s]:%d: Address already in use\nchannel_setup_fwd_listener_tcpip: cannot listen to port: %[2]d\nCould not request local forwarding.", f.at.Addr(), f.at.Port())
			continue
		}
		p.Sess.Go(func() {
			defer ear.Close()
			for {
				in, err := ear.Accept(ctx)
				if err != nil {
					return
				}
				select {
				case room <- struct{}{}:
					p.Sess.Go(func() {
						defer func() { <-room }()
						carry(ctx, p, c, in, f.to)
					})
				default:
					_ = in.Close()
				}
			}
		})
	}
}

// carry joins a connection to what the server reaches for it.
func carry(ctx context.Context, p *shell.Proc, c *gossh.Client, in net.Conn, to string) {
	defer func() { _ = in.Close() }()
	out, err := c.DialContext(ctx, "tcp", to)
	if err != nil {
		return
	}
	defer context.AfterFunc(ctx, func() { _, _ = in.Close(), out.Close() })()
	done := make(chan struct{})
	p.Sess.Go(func() {
		defer close(done)
		_, _ = io.Copy(out, in)
		if w, ok := out.(interface{ CloseWrite() error }); ok {
			_ = w.CloseWrite()
		}
	})
	_, _ = io.Copy(in, out)
	_, _ = in.Close(), out.Close()
	<-done
}

// waits is "ssh -N": it does nothing until it is ended or the server goes.
func waits(ctx context.Context, p *shell.Proc, c *gossh.Client) int {
	gone := make(chan struct{})
	p.Sess.Go(func() {
		_ = c.Wait()
		close(gone)
	})
	for p.Sleep(ctx, time.Second) {
		select {
		case <-gone:
			return 255
		default:
		}
	}
	return 130
}

func badForward(given []string) (string, bool) {
	for _, s := range given {
		if _, ok := parseForward(s); !ok {
			return s, true
		}
	}
	return "", false
}
