package svc

import (
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/testkit/raced"
)

func talk(f func(*Session)) []event.Event {
	m := &event.Memory{}
	b := event.NewBus("t", m)
	s := NewSession(b, "ssh", netip.MustParseAddrPort("198.51.100.7:4000"), 22)
	f(s)
	s.Log(event.Event{Kind: event.ConnClose, Data: map[string]any{"bytes_in": 5}})
	b.Close()
	return m.Events()
}

func find(l []event.Event, command string) *event.Event {
	i := slices.IndexFunc(l, func(e event.Event) bool { return e.Command == command })
	if i < 0 {
		return nil
	}
	return &l[i]
}

// Thousands of empty commands do not hide the one after them.
func TestRepeatsDoNotHideWhatFollows(t *testing.T) {
	l := talk(func(s *Session) {
		for range 5200 {
			s.Log(event.Event{Kind: event.Command, Command: ":"})
		}
		s.Log(event.Event{Kind: event.Command, Command: "echo hidden"})
		s.Log(event.Event{Kind: event.Download, URL: "http://198.51.100.9/hidden.sh"})
	})
	if find(l, "echo hidden") == nil || !slices.ContainsFunc(l, func(e event.Event) bool { return e.Kind == event.Download }) {
		t.Error("what came after the flood is not there")
	}
	n := 0
	for _, e := range l {
		if e.Command == ":" {
			if k, ok := e.Data["sampled"].(int); ok {
				n += k
			} else {
				n++
			}
		}
	}
	if len(l) > 250 || n != 5200 {
		t.Errorf("%d events stand for %d commands", len(l), n)
	}
	end := l[len(l)-1]
	if end.Kind != event.ConnClose || end.Data["suppressed"].(int) < 4000 || end.Data["bytes_in"] != 5 || !slices.Contains(end.Tags, "flood") {
		t.Errorf("%+v", end)
	}
}

// When every command is another one, a sample is kept, with the last of them, and files and logins all the same.
func TestDifferentCommandsAreSampled(t *testing.T) {
	l := talk(func(s *Session) {
		for i := range 9000 {
			s.Log(event.Event{Kind: event.Command, Command: fmt.Sprint(": ", i)})
		}
		s.Log(event.Event{Kind: "malware.run", File: "/tmp/x"})
		s.Log(event.Event{Kind: event.Command, Command: "echo the end"})
	})
	if len(l) > maxEvents+200 || find(l, "echo the end") == nil || !slices.ContainsFunc(l, func(e event.Event) bool { return e.Kind == "malware.run" }) {
		t.Errorf("%d events, the end is %v", len(l), find(l, "echo the end"))
	}
	if !slices.IsSortedFunc(l[len(l)-10:len(l)-1], func(a, b event.Event) int { return a.Time.Compare(b.Time) }) {
		t.Error("the last ones are out of order")
	}
}

func TestAShortSessionIsWhole(t *testing.T) {
	l := talk(func(s *Session) {
		s.Tag("b")
		s.Tag("a")
		for range 100 {
			s.Log(event.Event{Kind: event.Command, Command: "id"})
		}
	})
	end := l[len(l)-1]
	if len(l) != 101 || end.Data["suppressed"] != nil || fmt.Sprint(end.Tags) != "[a b]" {
		t.Errorf("%d events, %+v", len(l), end)
	}
}

// One that floods waits for each event, except where a datagram would wait.
func TestAFloodWaits(t *testing.T) {
	b := event.NewBus("t", &event.Memory{})
	defer b.Close()
	b.Pace(10, 5)
	s := NewSession(b, "ssh", netip.MustParseAddrPort("198.51.100.7:4000"), 22)
	took := func(s *Session, n int) time.Duration {
		start := time.Now()
		for i := range n {
			s.Log(event.Event{Kind: event.Command, Command: fmt.Sprint(i)})
		}
		return time.Since(start)
	}
	if d := took(s, 5); d > raced.Limit(100*time.Millisecond) {
		t.Errorf("the first five took %v", d)
	}
	if d := took(s, 5); d < 300*time.Millisecond {
		t.Errorf("the next five took %v", d)
	}
	s.packet = true
	if d := took(s, 50); d > raced.Limit(100*time.Millisecond) {
		t.Errorf("datagrams waited %v", d)
	}
}

// A datagram has no close event, so that its tags are on what it logs.
func TestTagsOfDatagrams(t *testing.T) {
	mem := &event.Memory{}
	bus := event.NewBus("test", mem)
	s := NewSession(bus, "ipmi", netip.MustParseAddrPort("198.51.100.7:4000"), 623)
	s.packet = true
	s.Tag("ipmi-hash-dump")
	s.Log(event.Event{Kind: event.Command, Command: "x"})
	bus.Close()
	if l := mem.Events(event.Command); len(l) != 1 || !slices.Equal(l[0].Tags, []string{"ipmi-hash-dump"}) {
		t.Errorf("%+v", l)
	}
}
