package svc

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/bait"
	"github.com/the-it-dept/honeypot/internal/event"
)

type greeter struct{}

func (greeter) Serve(ctx context.Context, c *Conn) {
	_, _ = fmt.Fprintf(c, "hello %s on %d\n", c.Sess.Src.Addr(), c.Sess.DstPort)
	if next, err := DialLocal(ctx, c.Sess, c.Sess.DstPort); err == nil {
		l, _ := bufio.NewReader(next).ReadString('\n')
		_, _ = fmt.Fprint(c, l)
		_ = next.Close()
	}
}

func (greeter) Packet(_ context.Context, p *Packet) []byte { return p.Data }

func TestLocal(t *testing.T) {
	log := &event.Memory{}
	bus := event.NewBus("test", log)
	r := &Runner{Bus: bus, Limits: DefaultLimits}
	l, err := net.Listen("tcp", "127.0.0.1:0") //nolint:noctx // a test
	if err != nil {
		t.Fatal(err)
	}
	port := addrPort(l.Addr()).Port()
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = r.Serve(ctx, "greeter", l, greeter{}) }()
	from := NewSession(bus, "ssh", netip.MustParseAddrPort("198.51.100.7:40000"), 22)
	var c net.Conn
	for range 100 { // Serve has to get going
		if c, err = DialLocal(context.Background(), from, port); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	if tcp, _ := Listening(bus); tcp[port] != "greeter" {
		t.Errorf("listening: %v", tcp)
	}
	line, _ := bufio.NewReader(c).ReadString('\n')
	if want := fmt.Sprintf("hello 198.51.100.7 on %d\n", port); line != want {
		t.Errorf("got %q, want %q", line, want)
	}
	_ = c.Close()
	if _, err := DialLocal(context.Background(), from, port+1); !errors.Is(err, syscall.ECONNREFUSED) {
		t.Errorf("a closed port: %v", err)
	}
	if _, err := DialLocal(context.WithValue(context.Background(), depthKey{}, localDepth), from, port); err == nil {
		t.Error("services may call each other without end")
	}
	stop()
	<-done
	if _, err := DialLocal(context.Background(), from, port); err == nil {
		t.Error("still there after the runner stopped")
	}
	for busy := 1; busy > 0; time.Sleep(time.Millisecond) { // the conversations wind up
		local.Lock()
		busy = len(local.from)
		local.Unlock()
	}
	bus.Close()
	var open, closed int
	for _, e := range log.Events() {
		if e.Kind == event.ConnOpen && e.Data["from_session"] != nil {
			open++
		}
		if e.Kind == event.ConnClose && len(e.Tags) > 0 && e.Tags[0] == "local" {
			closed++
		}
	}
	if open == 0 || open != closed {
		t.Errorf("%d local sessions opened, %d closed with their tag", open, closed)
	}
}

// When there are many, whoever has his part of them gets no more, and somebody new still gets one.
func TestConversationsAreShared(t *testing.T) {
	bus := event.NewBus("test", &event.Memory{})
	defer bus.Close()
	ctx, stop := context.WithCancel(context.Background())
	begun := 0
	open := func(i, n int) (got int) {
		from := NewSession(bus, "ssh", netip.MustParseAddrPort(fmt.Sprintf("198.51.%d.7:40000", i)), 22)
		for range n {
			if _, err := JoinLocal(ctx, from, 22, "silent", silent{}); err == nil {
				got++
			}
		}
		begun += got
		return got
	}
	for i := range 80 {
		open(i, localPerSource)
	}
	if begun > 2*localCrowd {
		t.Errorf("%d conversations at once", begun)
	}
	if n := open(200, 3); n != 3 {
		t.Errorf("somebody new gets %d", n)
	}
	if n := open(0, 1); n != 0 {
		t.Error("somebody who has many gets another")
	}
	stop()
	for busy := 1; busy > 0; time.Sleep(time.Millisecond) {
		local.Lock()
		busy = local.all
		local.Unlock()
	}
}

// tells logs a login and what it was shown.
type tells struct{}

func (tells) Serve(_ context.Context, c *Conn) {
	end := c.Sess.Begin(event.Event{Kind: event.Command, Command: "cat key"})
	c.Sess.Log(event.Event{Kind: event.HTTPRequest, Path: "/"})
	end()
	_, _ = io.WriteString(c, "Pewter-0123456789")
}

// asks logs a request.
type asks struct{}

func (asks) Serve(_ context.Context, c *Conn) {
	c.Sess.Log(event.Event{Kind: event.HTTPRequest, Path: "/"})
}

// What a session on another machine shows goes out by the first, and what it does comes of what the visitor runs.
func TestASessionOfAnotherMachine(t *testing.T) {
	log := &event.Memory{}
	bus := event.NewBus("test", log)
	from := NewSession(bus, "ssh", netip.MustParseAddrPort("192.0.2.9:4000"), 22)
	from.shown.ledger = bait.New([]bait.Item{{Name: "password", Value: "Pewter-0123456789"}})
	from.Begin(event.Event{Kind: event.Command, Command: "ssh gpu-2"})()
	within := make(chan string, 2)
	bus.Vet = func(e *event.Event) {
		if e.Kind == event.HTTPRequest {
			within <- e.Within
		}
	}
	c, err := JoinLocal(At(context.Background(), Place{Machine: "gpu-2"}), from, 22, "ssh", tells{})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(c)
	from.Sent(b)
	if got := <-within; got != "cat key" {
		t.Errorf("within %q", got)
	}
	if c, err = JoinLocal(Tunnel(context.Background()), from, 80, "http", asks{}); err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(c)
	if got := <-within; got != "" {
		t.Errorf("by a tunnel: within %q", got)
	}
	bus.Close()
	got := log.Events(event.BaitTaken)
	if len(got) != 1 || got[0].Session != from.ID || got[0].Machine != "gpu-2" || got[0].Data["where"] != "cat key" {
		t.Errorf("%+v", got)
	}
}

// What comes by a tunnel is the work of a program at the visitor's end, unless he has begun that here as well.
func TestWhatATunnelBrings(t *testing.T) {
	bus := event.NewBus("test")
	defer bus.Close()
	made := func(opener *Session, tunnel, shell bool) *Session {
		s := NewSession(bus, "ssh", netip.MustParseAddrPort("192.0.2.9:4000"), 22)
		s.opener, s.tunnel = opener, tunnel
		if shell {
			s.Begin(event.Event{Kind: event.Command, Command: "ssh -J a b"})()
		}
		return s
	}
	for _, x := range []struct {
		name string
		s    *Session
		want string
	}{
		{"from outside", made(nil, false, false), ""},
		{"by a tunnel from outside", made(made(nil, false, false), true, false), ""},
		{"by one of a login that runs commands too", made(made(nil, false, true), true, false), ""},
		{"by two", made(made(made(nil, false, true), true, false), true, false), ""},
		{"from a shell", made(made(nil, false, true), false, false), "ssh -J a b"},
		{"by a tunnel that was begun in a shell", made(made(made(nil, false, true), false, false), true, false), "ssh -J a b"},
		{"from what runs no commands", made(made(nil, false, false), false, false), "a command"},
	} {
		if got := x.s.within(); got != x.want {
			t.Errorf("%s: %q, not %q", x.name, got, x.want)
		}
	}
}

// A part of a session on another machine is no way round the limit of the session, and what is held back says where it was.
func TestPartsShareTheLimit(t *testing.T) {
	log := &event.Memory{}
	bus := event.NewBus("test", log)
	s := NewSession(bus, "ssh", netip.MustParseAddrPort("192.0.2.9:4000"), 22)
	for range 3 * freeEvents {
		s.On(Place{Machine: "gpu-2"}).Log(event.Event{Kind: event.Command, Command: "true"})
	}
	s.Log(event.Event{Kind: event.ConnClose})
	bus.Close()
	l := log.Events(event.Command)
	if len(l) > freeEvents+2 {
		t.Errorf("%d events", len(l))
	}
	if x := l[len(l)-1]; x.Machine != "gpu-2" || event.Number(x.Data["sampled"]) != 2*freeEvents {
		t.Errorf("%+v", x)
	}
}
