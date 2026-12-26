package svc

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
)

type echo struct{}

func (echo) Serve(_ context.Context, c *Conn) { _, _ = io.Copy(c, c) }

// A source that restarted the machine finds nobody on any port, not even on the connections it had, until it is back.
func TestAway(t *testing.T) {
	log := &event.Memory{}
	bus := event.NewBus("test", log)
	r := &Runner{Bus: bus, Limits: DefaultLimits}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = r.Serve(ctx, "echo", l, echo{}) }()
	defer func() { stop(); <-done; bus.Close() }()

	talk := func() (net.Conn, bool) {
		c, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			return nil, false
		}
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		_, _ = c.Write([]byte("hi"))
		_, err = io.ReadFull(c, make([]byte, 2))
		return c, err == nil
	}
	had, ok := talk()
	if !ok {
		t.Fatal("no echo")
	}
	d := Deps{Bus: bus}
	me := addrPort(had.LocalAddr()).Addr()
	d.TakeDown(me, time.Now().Add(700*time.Millisecond))
	if _, err := had.Read(make([]byte, 1)); err == nil {
		t.Error("the connection is still open")
	}
	if _, ok := talk(); ok || !d.Away(me) {
		t.Error("it answers while it is away")
	}
	time.Sleep(800 * time.Millisecond)
	if _, ok := talk(); !ok || d.Away(me) {
		t.Error("it did not come back")
	}
	if l := log.Events(event.ConnRefused); len(l) != 1 || l[0].Data["why"] != "restarting" {
		t.Errorf("recorded: %+v", l)
	}
}

// A service that somebody told to end is away for him alone, and alone it is.
func TestStop(t *testing.T) {
	d, soon := Deps{Bus: event.NewBus("test")}, time.Now().Add(time.Hour)
	me, you := netip.MustParseAddr("192.0.2.7"), netip.MustParseAddr("192.0.2.8")
	d.Stop(me, "mysql", soon)
	for _, c := range []struct {
		who     netip.Addr
		service string
		want    bool
	}{{me, "mysql", true}, {me, "redis", false}, {me, "", false}, {you, "mysql", false}} {
		if got := away(d.Bus, c.who, c.service); got != c.want {
			t.Errorf("%s of %s away: %v", c.service, c.who, got)
		}
	}
	d.Stop(me, "mysql", time.Now())
	if away(d.Bus, me, "mysql") {
		t.Error("it did not come back")
	}
}

// A machine behind the one that the network reaches goes down alone, and ends the connections to it.
func TestAwayBehind(t *testing.T) {
	bus := event.NewBus("test")
	defer bus.Close()
	d := Deps{Bus: bus, Machine: identity.New(identity.Seed{}, "HGX H100", netip.Addr{}, time.Now())}
	n := *d.Machine
	n.Hostname, n.Role = "node-2", "node"
	from := NewSession(bus, "ssh", netip.MustParseAddrPort("198.51.100.7:40000"), 22)
	defer from.End()
	join := func(machine string) net.Conn {
		c, err := JoinLocal(t.Context(), from.On(Place{Machine: machine, From: from.Src.Addr()}), 22, "echo", echo{})
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		return c
	}
	down, up := join("node-2"), join("node-3")
	behind, src := Deps{Bus: bus, Machine: &n}, from.Src.Addr()
	behind.TakeDown(src, time.Now().Add(time.Hour))
	if _, err := down.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Errorf("a connection to it is still open: %v", err)
	}
	_, _ = up.Write([]byte("hi"))
	if _, err := io.ReadFull(up, make([]byte, 2)); err != nil {
		t.Errorf("the connection to another machine: %v", err)
	}
	if !behind.Away(src) || d.Away(src) || behind.Away(netip.MustParseAddr("198.51.100.8")) {
		t.Error("the wrong machine is away, or for the wrong one")
	}
}
