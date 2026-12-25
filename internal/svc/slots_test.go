package svc

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
)

// end is a connection as far as the runner's places go.
type end struct {
	net.Conn
	local, remote string
	closed        bool
}

func (e *end) addr(s string) net.Addr { return net.TCPAddrFromAddrPort(netip.MustParseAddrPort(s)) }
func (e *end) LocalAddr() net.Addr    { return e.addr(e.local) }
func (e *end) RemoteAddr() net.Addr   { return e.addr(e.remote) }
func (e *end) Close() error           { e.closed = true; return nil }

func from(remote string, port string) *end { return &end{local: "192.0.2.1:" + port, remote: remote} }

func places(conns, each int) (*Runner, *event.Memory, func()) {
	m := &event.Memory{}
	r := &Runner{Bus: event.NewBus("t", m), Limits: Limits{Conns: conns, PerSource: each}}
	return r, m, r.Bus.Close
}

// A source that holds all it may on one port still gets an answer on the others, and its next connection to the same
// port takes the place of the one it has left alone longest.
func TestABusyPortDoesNotCloseTheOthers(t *testing.T) {
	r, m, stop := places(1000, 4)
	var old []*end
	for i := range 4 {
		e := from("198.51.100.7:1000", "9999")
		x := r.enter(e, Habits{})
		if x == nil {
			t.Fatal("refused")
		}
		x.heard.Store(int64(i + 1))
		old = append(old, e)
	}
	for _, port := range []string{"22", "80", "6379"} {
		if r.enter(from("198.51.100.7:1000", port), Habits{}) == nil {
			t.Errorf("port %s is mute", port)
		}
	}
	if r.enter(from("198.51.100.7:1000", "9999"), Habits{}) == nil || !old[0].closed || old[1].closed {
		t.Error("the fifth connection did not take the place of the first")
	}
	if n := r.Active(); n != 7 {
		t.Errorf("%d are open", n)
	}
	stop()
	l := m.Events(event.ConnRefused)
	if len(l) != 1 || l[0].DstPort != 9999 || l[0].SrcIP.String() != "198.51.100.7" {
		t.Errorf("%+v", l)
	}
}

// While there is room a source may hold as much as it likes on all ports together. In a crowd it gets a share, and what
// it opens then takes the place of its own.
func TestOneSourceCannotFillThePlace(t *testing.T) {
	r, _, stop := places(100, 90)
	defer stop()
	many, share := r.crowd()
	for i := range 300 {
		if r.enter(from("198.51.100.7:1000", []string{"1", "2", "3", "4", "5"}[i%5]), Habits{}) == nil {
			t.Fatal("refused")
		}
	}
	if n := r.Active(); n != many+1 {
		t.Errorf("%d are open, and a crowd is %d", n, many)
	}
	for range 30 {
		r.enter(from("203.0.113.9:1000", "1"), Habits{})
	}
	if n := r.Active(); n != many+1+share {
		t.Errorf("%d are open after another came, whose share is %d", n, share)
	}
}

// When a few sources hold every place, a newcomer gets one of theirs. One that is of use is not the first to go.
func TestTheCrowdMakesRoom(t *testing.T) {
	r, _, stop := places(40, 64)
	defer stop()
	busy := from("198.51.100.1:1000", "22")
	x := r.enter(busy, Habits{})
	s := NewSession(r.Bus, "ssh", netip.MustParseAddrPort("198.51.100.1:1000"), 22)
	x.meet(s)
	s.Log(event.Event{Kind: event.Login})
	x.heard.Store(1)
	for i := range 60 {
		r.enter(from([]string{"198.51.100.1:1", "198.51.100.2:1", "198.51.100.3:1", "198.51.100.4:1", "198.51.100.5:1"}[i%5], "22"), Habits{})
	}
	if n := r.Active(); n != 40 {
		t.Fatalf("%d are open", n)
	}
	for _, a := range []string{"203.0.113.1:1", "203.0.113.2:1", "203.0.113.3:1"} {
		if r.enter(from(a, "22"), Habits{}) == nil {
			t.Errorf("%s was refused", a)
		}
	}
	if busy.closed || r.Active() != 40 {
		t.Errorf("the one that logged in was closed: %v; %d are open", busy.closed, r.Active())
	}
}

// Nobody is pushed out by an equal while they are talking.
func TestEqualsAreLeftAlone(t *testing.T) {
	r, _, stop := places(4, 64)
	defer stop()
	var all []*slot
	for _, a := range []string{"198.51.100.1:1", "198.51.100.2:1", "198.51.100.3:1", "198.51.100.4:1"} {
		all = append(all, r.enter(from(a, "22"), Habits{}))
	}
	if r.enter(from("203.0.113.1:1", "22"), Habits{}) != nil {
		t.Error("a connection that was talking was closed for another")
	}
	all[2].heard.Store(time.Now().Add(-time.Minute).UnixNano())
	if r.enter(from("203.0.113.1:1", "22"), Habits{}) == nil || !all[2].gone {
		t.Error("a connection that is silent kept its place")
	}
	if n, _ := r.Turned(); n != 1 {
		t.Errorf("%d refused", n)
	}
	for _, x := range all {
		r.leave(x)
		r.leave(x)
	}
	if r.Active() != 1 {
		t.Errorf("%d are open", r.Active())
	}
}

func TestOneIPv6PartyIsOne(t *testing.T) {
	r, _, stop := places(20, 2)
	defer stop()
	many, _ := r.crowd()
	for i := range byte(40) {
		a := netip.AddrPortFrom(netip.AddrFrom16([16]byte{0x20, 1, 0xd, 0xb8, 0, 1, 0, i, 15: 1}), 1000)
		r.enter(from(a.String(), "22"), Habits{})
	}
	if n := r.Active(); n != many+1 {
		t.Errorf("a /48 has %d connections", n)
	}
}
