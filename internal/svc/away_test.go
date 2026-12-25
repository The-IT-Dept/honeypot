package svc

import (
	"context"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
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
