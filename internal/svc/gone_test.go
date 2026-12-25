package svc

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/testkit/raced"
)

type busy struct{ took chan time.Duration }

func (b busy) Serve(ctx context.Context, c *Conn) {
	_, _ = io.ReadFull(c, make([]byte, 1))
	c.Sess.Log(event.Event{Kind: event.Command, Command: "a loop without end"})
	start := time.Now()
	budget.Work(ctx, time.Minute, func(ctx context.Context) {
		for budget.Rest(ctx) == nil {
			time.Sleep(time.Millisecond)
		}
	})
	b.took <- time.Since(start)
}

type flushing struct {
	event.Memory
	flushed chan int
}

func (f *flushing) Flush() {
	select {
	case f.flushed <- len(f.Events()):
	default:
	}
}

// Work ends within a second of its visitor leaving, and what asked for it was in the log before it began.
func TestWorkEndsWhenTheVisitorLeaves(t *testing.T) {
	log := &flushing{flushed: make(chan int, 64)}
	bus := event.NewBus("test", log)
	defer bus.Close()
	r := &Runner{Bus: bus, Limits: DefaultLimits, Budget: budget.New(budget.Options{})}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(t.Context())
	s := busy{make(chan time.Duration, 1)}
	done := make(chan struct{})
	go func() { defer close(done); _ = r.Serve(ctx, "busy", l, s) }()
	defer func() { stop(); <-done }()
	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c.Write([]byte("x"))
	for end := time.After(5 * time.Second); ; {
		select {
		case n := <-log.flushed:
			if n < 2 {
				continue
			}
		case <-end:
			t.Fatal("the command is not in the log while it runs")
		}
		break
	}
	time.Sleep(700 * time.Millisecond)
	_ = c.Close()
	select {
	case d := <-s.took:
		if d < 700*time.Millisecond || d > raced.Limit(1700*time.Millisecond) {
			t.Errorf("it ran for %v", d)
		}
	case <-time.After(raced.Limit(3 * time.Second)):
		t.Error("it goes on without its visitor")
	}
}
