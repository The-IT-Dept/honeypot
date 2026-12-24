package svc

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"time"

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
