package svc

import (
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/testkit/raced"
)

// How many connections a port keeps, and for how long, may not be a number that installs or ports have in common.
func TestNoTwoPortsHaveTheSameHabits(t *testing.T) {
	limits, ages := map[int]int{}, map[time.Duration]int{}
	n := 0
	for i := range 20 {
		for port, name := range map[uint16]string{80: "http", 6379: "redis", 8000: "vllm", 2375: "docker", 11434: "ollama"} {
			h := HabitsOf(name, port, identity.Seed(fmt.Sprint("habits", i)))
			if h.PerSource < 100 {
				t.Errorf("%s keeps only %d connections of one source: 90 are what the real ones are asked for", name, h.PerSource)
			}
			if h.Idle != 0 {
				t.Errorf("%s hangs up after %s, and the real one never does", name, h.Idle)
			}
			n++
			limits[h.PerSource]++
			ages[h.under(DefaultLimits).Session.Round(time.Second)]++
		}
	}
	if len(limits) < n*3/4 || len(ages) < n*3/4 {
		t.Errorf("%d ports have %d limits and %d ages between them", n, len(limits), len(ages))
	}
}

// What the operator sets wins.
func TestLimitsOfTheOperator(t *testing.T) {
	want := Limits{Conns: 1, PerSource: 7, Idle: time.Second, Session: time.Minute, Bytes: 9}
	if got := HabitsOf("redis", 6379, identity.Seed("x")).under(want); got != want {
		t.Errorf("%+v", got)
	}
}

// sshd turns connections away at random from the eleventh on, and says so. OpenSSH 9.6p1 of Ubuntu 24.04 kept 44 and 51
// of 90 when it was asked.
func TestSSHStartups(t *testing.T) {
	r := &Runner{Bus: event.NewBus("t", &event.Memory{}), Limits: DefaultLimits}
	defer r.Bus.Close()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	go func() { _ = r.Serve(ctx, "ssh", l, silent{}) }()
	kept, told := 0, 0
	var all []net.Conn
	for i := range 90 {
		c, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, c)
		_ = c.SetReadDeadline(time.Now().Add(raced.Limit(30 * time.Millisecond)))
		b, err := io.ReadAll(c)
		switch {
		case err != nil:
			kept++
		case string(b) == exceeded:
			told++
		default:
			t.Errorf("connection %d ended with %q", i, b)
		}
		if i == 9 && kept != 10 {
			t.Errorf("%d of the first ten were kept", kept)
		}
	}
	if kept < 25 || kept > 75 || kept+told != 90 {
		t.Errorf("%d of 90 were kept, and %d turned away", kept, told)
	}
	for _, c := range all {
		_ = c.Close()
	}
}
