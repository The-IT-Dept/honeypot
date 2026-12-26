package shell_test

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
)

// A program that is acted out may be started and killed all day, each time with a port: nothing of one stays after it.
func TestNothingStaysOfOneThatListened(t *testing.T) {
	h := newHost(t)
	p := &shell.Proc{Sys: &shell.Sys{Deps: h.deps, Sess: svc.NewSession(h.deps.Bus, "ssh", netip.MustParseAddrPort(h.src), 22)}}
	talk := make(chan struct{})
	y := &shell.Play{API: shell.Ear{Addr: netip.MustParseAddrPort("127.0.0.1:4067")}, Call: func(c net.Conn, _ time.Duration) { <-talk; _ = c.Close() }}
	p.Answers(77, y)
	if p.Ears() != 1 {
		t.Fatal("it does not listen")
	}
	// Of those who call and say nothing it has only so many.
	l := p.Listeners()[0]
	for range shell.MaxCalls {
		l.Call(net.Pipe)
	}
	c, _ := l.Call(net.Pipe)
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Errorf("one more may talk to it: %v", err)
	}
	close(talk)
	y.End()
	for end := time.Now().Add(5 * time.Second); p.Ears() != 0; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("it is kept after its end")
		}
	}
}
