package sys

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	gossh "golang.org/x/crypto/ssh"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world/box"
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
	out := &whileSeen{}
	ready, done := make(chan struct{}), make(chan int, 1)
	over, stop, ok := p.Apart(0, func(life context.Context, q *shell.Proc) {
		q.PID = 1 // whose child it is once ssh has forked
		c, err := q.Fork(life, self(p)+" "+strings.Join(p.Args, " "), func(ctx context.Context, q *shell.Proc) int {
			q.Stdin, q.Stdout, q.Stderr = p.Stdin, out.to(p.Stdout), out.to(p.Stderr)
			st := run(ctx, q, func() { close(ready) })
			done <- st
			return st
		})
		if err == nil {
			defer shell.Idle(life)()
			<-c.Done()
		}
	})
	if !ok {
		warn(p, "fork: Resource temporarily unavailable")
		return 255
	}
	defer out.show(true)
	began := time.Time{}
	for p.Sleep(ctx, 10*time.Millisecond) {
		out.show(false)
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

// whileSeen is what the program behind prints, until the command in the foreground returns. That one shows it: a stream
// belongs to a login, and to write to it from another would be to wait for the turn of both.
type whileSeen struct {
	mu   sync.Mutex
	said []func()
	size int
	away bool
}

const maxSeen = 64 << 10 // what may wait to be shown

func (x *whileSeen) to(w io.Writer) io.Writer {
	return writing(func(b []byte) {
		x.mu.Lock()
		defer x.mu.Unlock()
		if x.away || x.size+len(b) > maxSeen {
			return
		}
		x.size += len(b)
		b = bytes.Clone(b)
		x.said = append(x.said, func() { _, _ = w.Write(b) })
	})
}

func (x *whileSeen) show(last bool) {
	x.mu.Lock()
	l := x.said
	x.said, x.size, x.away = nil, 0, last
	x.mu.Unlock()
	for _, f := range l {
		f()
	}
}

type writing func([]byte)

func (w writing) Write(b []byte) (int, error) { w(b); return len(b), nil }

// forward is one -L, -D or -R.
type forward struct {
	kind byte
	at   netip.AddrPort // where it listens
	to   string         // "" if whoever connects says it, over SOCKS
}

func parseForward(kind byte, s string) (f forward, ok bool) {
	l := strings.Split(clip(s, 512), ":")
	f.kind, f.at = kind, netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), 0)
	if len(l) == 4 || len(l) == 2 {
		if a, err := netip.ParseAddr(l[0]); err == nil {
			f.at = netip.AddrPortFrom(a, 0)
		} else if l[0] == "" || l[0] == "*" {
			f.at = netip.AddrPortFrom(netip.IPv4Unspecified(), 0)
		}
		l = l[1:]
	}
	here, ok := portOf(l[0])
	f.at = netip.AddrPortFrom(f.at.Addr(), uint16(here))
	if len(l) == 1 {
		return f, ok && kind != 'L'
	}
	if len(l) != 3 || kind == 'D' {
		return f, false
	}
	_, ok2 := portOf(l[2])
	f.to = net.JoinHostPort(l[1], l[2])
	return f, ok && ok2
}

// forwarding starts what each of them asks for, until ctx ends. t is the other end. Without ok ssh has been told to give up.
func forwarding(ctx context.Context, p *shell.Proc, c *gossh.Client, t *target, given []forward) (ok bool) {
	room := make(chan struct{}, maxCarried)
	for i, f := range given[:min(len(given), maxForwards)] {
		at, dial, fd := p, func(to string) (net.Conn, error) { return c.DialContext(ctx, "tcp", to) }, 4+i
		if f.kind == 'R' {
			at, dial, fd = t.other(ctx, p, c, f), func(to string) (net.Conn, error) { return dialFrom(ctx, p, to) }, 8+i
			f.at = netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), f.at.Port()) // whatever was asked for: GatewayPorts is off
		}
		var ear *shell.Listener
		bad := "refused"
		if at != nil {
			if bad = hinders(at, f.at.Addr(), int(f.at.Port())); bad == "" {
				var err error
				if ear, err = at.Listen(shell.Ear{Addr: f.at, FD: fd, Backlog: 128}); err != nil {
					bad = "Address already in use"
				}
			}
		}
		if bad != "" {
			if at != p && at != nil {
				at.Procs.Kill(at.PID)
			}
			if f.kind == 'R' {
				warn(p, "%s: remote port forwarding failed for listen port %d", pick(t.strict, "Error", "Warning"), f.at.Port())
			} else {
				warn(p, "bind [%s]:%d: %s\nchannel_setup_fwd_listener_tcpip: cannot listen to port: %[2]d\nCould not request local forwarding.", f.at.Addr(), f.at.Port(), bad)
			}
			if t.strict {
				return false
			}
			continue
		}
		p.Sess.Go(func() {
			defer ear.Close()
			if at != p {
				defer at.Procs.Kill(at.PID)
			}
			for {
				in, err := ear.Accept(ctx)
				if err != nil {
					return
				}
				select {
				case room <- struct{}{}:
					p.Sess.Go(func() {
						defer func() { <-room }()
						carry(ctx, p, in, f.to, dial)
					})
				default:
					_ = in.Close()
				}
			}
		})
	}
	return true
}

// other is the sshd that listens for -R, where the server has agreed to it, or nil. Its programs find the port there,
// which is as close as anything comes to a way in from outside: both ends are in this process.
func (t *target) other(ctx context.Context, p *shell.Proc, c *gossh.Client, f forward) *shell.Proc {
	ok, _, err := c.SendRequest("tcpip-forward", true, gossh.Marshal(struct {
		Host string
		Port uint32
	}{"localhost", uint32(f.at.Port())}))
	if err != nil || !ok {
		return nil
	}
	q := t.machine(ctx, p)
	if q == nil {
		return nil
	}
	q.PID = q.Procs.Add(shell.Process{PPID: 1, User: t.user, TTY: "?", Stat: "S", Start: q.Now(), VSZ: 17840, RSS: 8212, Args: "sshd: " + t.user + "@notty"})
	box.Settle(q.Deps.Homes.For(shell.HomeKey(p.Sess.Src.Addr())), q.Procs)
	return q
}

// dialFrom connects p's machine to what it reaches itself.
func dialFrom(ctx context.Context, p *shell.Proc, to string) (net.Conn, error) {
	host, port, _ := net.SplitHostPort(to)
	n, _ := portOf(port)
	a, e := reach(ctx, p, host, n, 0)
	if e == fine {
		var c net.Conn
		if c, e = join(ctx, p, a, n); e == fine {
			return svc.Apart(c), nil
		}
	}
	return nil, errors.New(e.String())
}

// carry joins a connection to what the other side reaches for it.
func carry(ctx context.Context, p *shell.Proc, in net.Conn, to string, dial func(to string) (net.Conn, error)) {
	defer func() { _ = in.Close() }()
	if to == "" {
		var ok bool
		if to, ok = socksAsked(in); !ok {
			return
		}
	}
	out, err := dial(to)
	if err != nil {
		return
	}
	defer context.AfterFunc(ctx, func() { _, _ = in.Close(), out.Close() })()
	done := make(chan struct{})
	p.Sess.Go(func() {
		defer close(done)
		_, _ = io.Copy(out, in)
		if w, ok := out.(interface{ CloseWrite() error }); !ok || w.CloseWrite() != nil {
			_ = out.SetReadDeadline(time.Now().Add(time.Second)) // the answer may still be on its way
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

// forwards are those that ssh was told to make, in the order of the kinds. bad is what it says of one that is none.
func forwardsOf(o *opts) (l []forward, bad string) {
	for _, k := range []struct {
		option, what string
	}{{"D", "dynamic"}, {"L", "local"}, {"R", "remote"}} {
		for _, s := range o.all(k.option) {
			f, ok := parseForward(k.option[0], s)
			if !ok {
				return nil, fmt.Sprintf("Bad %s forwarding specification '%s'", k.what, clip(s, 300))
			}
			l = append(l, f)
		}
	}
	return l, ""
}
