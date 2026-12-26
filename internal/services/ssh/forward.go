package ssh

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	gossh "golang.org/x/crypto/ssh"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/names"
	"github.com/the-it-dept/honeypot/internal/services/net/proxy"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/xcrypto/ssh"
)

func itoa[T uint16 | uint32](n T) string { return strconv.FormatUint(uint64(n), 10) }

const (
	maxTunnel    = 4 << 10  // bytes kept of what is sent into a tunnel
	tunnelCost   = 72 << 10 // what one holds: a buffer each way, and that
	maxListens   = 64
	tunnelLinger = 2 * time.Second // how long a service may still answer a client that has sent its last
)

// forward opens a tunnel. One to the machine itself, or to a neighbour, reaches what the shell's commands reach there:
// a service in this process. A host that is not on the machine's networks is not there. One in the outside world seems to
// answer, or whoever wants this machine for a proxy would leave without a word: a web server, a mail server or silence,
// played in this process, which records what it is sent. Nothing is ever connected.
func (l *login) forward(ctx context.Context, nc ssh.NewChannel) {
	e := event.Event{Kind: event.Forward, Data: map[string]any{"type": nc.ChannelType()}}
	proto, host, port := "tcp", "", uint32(0)
	if nc.ChannelType() == "direct-tcpip" {
		var m struct {
			Host   string
			Port   uint32
			Orig   string
			OrigPt uint32
		}
		if gossh.Unmarshal(nc.ExtraData(), &m) != nil {
			_ = l.conn.Close() // as sshd does
			return
		}
		host, port = m.Host, m.Port
		e.Data["target"], e.Data["originator"] = net.JoinHostPort(m.Host, itoa(m.Port)), net.JoinHostPort(m.Orig, itoa(m.OrigPt))
	} else {
		var m struct {
			Path, Reserved string
			Port           uint32
		}
		if gossh.Unmarshal(nc.ExtraData(), &m) != nil {
			_ = l.conn.Close()
			return
		}
		proto, host = "unix", m.Path
		e.Data["target"] = m.Path
	}
	defer func() { l.sess.Log(e) }()
	if port > 65535 {
		e.Data["outcome"] = "refused"
		_ = nc.Reject(ssh.Prohibited, "open failed")
		return
	}
	ctx, hold := l.s.d.Budget.Open(svc.Tunnel(ctx), l.sess.Src.Addr())
	defer hold.Close()
	err := hold.Charge(tunnelCost)
	if proto == "tcp" && port == 0 { // no program listens there
		err = syscall.ECONNREFUSED
	}
	var far io.ReadWriteCloser
	if err == nil {
		var played bool
		if far, played, err = l.beyond(ctx, proto, host, port); !played {
			far, err = l.dial(ctx, proto, host, port)
		} else if err == nil {
			e.Data["played"] = true
		}
	}
	if err != nil {
		why := reason(err)
		e.Data["outcome"] = strings.ToLower(why)
		if ctx.Err() != nil {
			e.Data["outcome"] = "the client left"
		}
		if proto == "unix" {
			why = "open failed" // sshd says no more of a socket
		}
		_ = nc.Reject(ssh.ConnectionFailed, why)
		return
	}
	defer func() { _ = far.Close() }()
	e.Data["outcome"] = "connected"
	ch, reqs, err := nc.Accept()
	if err != nil {
		return
	}
	defer func() { _ = ch.Close() }()
	l.start(func() {
		for r := range reqs {
			_ = r.Reply(false, nil)
		}
	})
	sent := &start{}
	over := make(chan struct{})
	l.start(func() { // ends with the channel, which this function closes, or with the far end
		defer close(over)
		_, _ = io.Copy(io.MultiWriter(sent, far), ch)
		if t, ok := far.(interface{ SetReadDeadline(time.Time) error }); ok {
			_ = t.SetReadDeadline(time.Now().Add(tunnelLinger))
		}
	})
	defer context.AfterFunc(ctx, func() { _ = far.Close() })()
	_, _ = io.Copy(ch, far)
	_ = ch.CloseWrite()
	_ = far.Close()
	_ = ch.Close()
	select { // for the record to have the last of what was sent
	case <-over:
	case <-time.After(time.Second):
	}
	if b, n := sent.kept(); n > 0 {
		e.Size, e.Data["raw"] = n, event.Printable(b)
	}
}

// beyond connects a tunnel to somebody who plays a server in the outside world. played is false for any other place.
func (l *login) beyond(ctx context.Context, proto, host string, port uint32) (far io.ReadWriteCloser, played bool, err error) {
	trip, ok := names.Beyond(l.s.d, host, int(port))
	if proto != "tcp" {
		return nil, false, nil
	}
	select {
	case <-time.After(trip): // a site that the shell's programs reach as well is not next door either
	case <-ctx.Done():
		return nil, true, ctx.Err()
	}
	if !ok {
		return nil, false, nil
	}
	c, err := svc.JoinLocal(ctx, l.sess, uint16(port), "proxied", proxy.Far(l.s.d, host)) //nolint:gosec // the caller has checked it
	if err != nil {                                                                       // not a nil net.Conn in an interface
		return nil, true, err
	}
	return c, true, nil
}

// dial connects a tunnel to what is at an address of the pretend network.
func (l *login) dial(ctx context.Context, proto, host string, port uint32) (io.ReadWriteCloser, error) {
	if l.windows { // whose programs are not the Linux machine's
		a, err := netip.ParseAddr(host)
		if here := host == "localhost" || err == nil && (a.Unmap().IsLoopback() || a.Unmap() == l.s.d.Machine.WinIP); !here || proto != "tcp" {
			t := time.NewTimer(3 * time.Second)
			defer t.Stop()
			select {
			case <-t.C:
			case <-ctx.Done():
			}
			return nil, syscall.EHOSTUNREACH
		}
		c, err := svc.DialLocal(ctx, l.sess, uint16(port)) //nolint:gosec // the caller has checked it
		if err != nil {
			return nil, err
		}
		return c, nil
	}
	p := &shell.Proc{Sys: l.shell().Sys(), Getenv: func(string) string { return "" }}
	if proto == "unix" {
		c, err := shell.Dial(ctx, p.Sys, proto, host, "")
		if c == nil && err == nil {
			err = syscall.ECONNREFUSED
		}
		return c, err
	}
	return p.Connect(ctx, host, itoa(port), 0)
}

// reason is how sshd words why a tunnel did not open.
func reason(err error) string {
	switch {
	case errors.Is(err, shell.ErrNoHost):
		return "Name or service not known"
	case errors.Is(err, syscall.EHOSTUNREACH):
		return "No route to host"
	case errors.Is(err, syscall.ETIMEDOUT):
		return "Connection timed out"
	}
	return "Connection refused"
}

// start keeps the first of what is written to it.
type start struct {
	mu sync.Mutex
	b  []byte
	n  int64
}

func (s *start) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.n += int64(len(p))
	s.b = append(s.b, p[:min(len(p), maxTunnel-len(s.b))]...)
	return len(p), nil
}

func (s *start) kept() ([]byte, int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b, s.n
}

// listen agrees to pass connections back to the client, where sshd could. The port is there for the visitor's programs,
// in ss and to connect to, but nothing is passed back: whoever connects is let down, as by a client that cannot reach the
// other end.
func (l *login) listen(r *ssh.Request) {
	name, port, ok := l.end(r)
	if !ok {
		return
	}
	taken := l.listens[name] != nil || len(l.listens) >= maxListens
	var reply []byte
	closes := func() {}
	if r.Type == "tcpip-forward" {
		served, _ := svc.Listening(l.s.d.Bus)
		port %= 1 << 16 // sshd does no more about a larger one
		if port == 0 {
			port = 32768 + uint32(time.Now().UnixNano()/1000%28000) //nolint:gosec // an ephemeral port
			reply = binary.BigEndian.AppendUint32(nil, port)
			host, _, _ := net.SplitHostPort(name)
			name = net.JoinHostPort(host, itoa(port))
		}
		taken = taken || served[uint16(port)] != "" || port < 1024 && l.user.UID != 0 && !l.windows
		for other := range l.listens { // whatever the address, it is the loopback one: GatewayPorts is off
			taken = taken || strings.HasSuffix(other, ":"+itoa(port))
		}
		if !taken && !l.windows && !l.sess.Ours() { // or the client is one of ours, which sees to it
			ear, err := l.shell().Sys().Forward(l.visitor.PID, uint16(port))
			if taken = err != nil; !taken { // it may be a program of theirs that has it
				closes = ear.Close
				l.start(func() { deaf(ear) })
			}
		}
	} else if !l.windows {
		_, err := l.over().As(0, 0).Stat(name)
		taken = taken || err == nil
	}
	l.sess.Log(event.Event{Kind: event.Forward, Data: map[string]any{"type": r.Type, "target": name, "accepted": !taken}})
	if taken {
		_ = r.Reply(false, nil)
		return
	}
	if l.listens == nil {
		l.listens = map[string]func(){}
	}
	l.listens[name] = closes
	_ = r.Reply(true, reply)
}

// deaf lets down whoever connects, after the time that a client takes to say that it cannot.
func deaf(ear *shell.Listener) {
	for {
		c, err := ear.Accept(context.Background()) // it ends when the listener is closed
		if err != nil {
			return
		}
		time.AfterFunc(80*time.Millisecond, func() { _ = c.Close() })
	}
}

func (l *login) unlisten(r *ssh.Request) {
	if name, _, ok := l.end(r); ok {
		closes := l.listens[name]
		if delete(l.listens, name); closes != nil {
			closes()
		}
		_ = r.Reply(closes != nil, nil)
	}
}

// end is where a request wants the machine to listen, or to do so no longer.
func (l *login) end(r *ssh.Request) (name string, port uint32, ok bool) {
	if !strings.Contains(r.Type, "tcpip") {
		var m struct{ Path string }
		if ok = gossh.Unmarshal(r.Payload, &m) == nil; !ok {
			_ = l.conn.Close()
		}
		return m.Path, 0, ok
	}
	var m struct {
		Host string
		Port uint32
	}
	if ok = gossh.Unmarshal(r.Payload, &m) == nil; !ok {
		_ = l.conn.Close()
	}
	return net.JoinHostPort(m.Host, itoa(m.Port)), m.Port, ok
}
