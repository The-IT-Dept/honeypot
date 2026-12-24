package svc

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
)

// longwinded answers with as many bytes as the first of the datagram says, times the length of it.
type longwinded struct{}

func (longwinded) Packet(_ context.Context, p *Packet) []byte {
	return bytes.Repeat([]byte("x"), int(p.Data[0])*len(p.Data))
}

type resolver struct{ longwinded }

func (resolver) MaxReply(int) int { return 512 }

// A datagram's source may be forged, so a stranger gets no more than was sent. A TCP connection proves an address.
func TestDatagramReplies(t *testing.T) {
	a := netip.MustParseAddr("127.0.0.1")
	for name, c := range map[string]struct {
		s     PacketService
		prove func(*Runner)
		want  map[byte]bool // times the request: answered
	}{
		"a stranger":     {longwinded{}, func(*Runner) {}, map[byte]bool{1: true, 2: false, 3: false}},
		"proven":         {longwinded{}, func(r *Runner) { r.prove(a) }, map[byte]bool{1: true, 3: true, 4: false}},
		"another proven": {longwinded{}, func(r *Runner) { r.prove(netip.MustParseAddr("127.0.0.2")) }, map[byte]bool{1: true, 2: false}},
		"proven long ago": {longwinded{}, func(r *Runner) {
			r.prove(a)
			r.proven[a] = time.Now().Add(-provenFor - time.Second)
		}, map[byte]bool{1: true, 2: false}},
		"its own limit": {resolver{}, func(*Runner) {}, map[byte]bool{51: true, 52: false}},
	} {
		r := &Runner{Bus: event.NewBus("test"), Limits: DefaultLimits}
		c.prove(r)
		pc, err := net.ListenPacket("udp", "127.0.0.1:0") //nolint:noctx // a test
		if err != nil {
			t.Fatal(err)
		}
		ctx, stop := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { defer close(done); _ = r.ServePacket(ctx, "x", pc, c.s) }()
		for times, answered := range c.want {
			q, err := net.Dial("udp", pc.LocalAddr().String()) //nolint:noctx // a test
			if err != nil {
				t.Fatal(err)
			}
			_, _ = q.Write([]byte{times, 0, 0, 0, 0, 0, 0, 0, 0, 0})
			_ = q.SetReadDeadline(time.Now().Add(map[bool]time.Duration{true: 5 * time.Second, false: 100 * time.Millisecond}[answered]))
			b := make([]byte, 2048)
			n, _ := q.Read(b)
			if want := map[bool]int{true: int(times) * 10}[answered]; n != want {
				t.Errorf("%s: %d times the request: got %d bytes, want %d", name, times, n, want)
			}
			_ = q.Close()
		}
		stop()
		<-done
		r.Bus.Close()
	}
}

// The table of proven addresses is bounded, and makes room by forgetting old ones.
func TestProvenIsBounded(t *testing.T) {
	r := &Runner{}
	at := func(i int) netip.Addr { return netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}) }
	for i := range maxProven + 10 {
		r.prove(at(i))
	}
	if len(r.proven) != maxProven || r.isProven(at(maxProven+5)) {
		t.Errorf("%d addresses", len(r.proven))
	}
	for k := range r.proven {
		r.proven[k] = time.Now().Add(-time.Hour)
	}
	r.swept = time.Time{}
	if r.prove(at(maxProven + 5)); len(r.proven) != 1 || !r.isProven(at(maxProven+5)) {
		t.Errorf("%d addresses after an hour", len(r.proven))
	}
}

type service func(context.Context, *Conn)

func (f service) Serve(ctx context.Context, c *Conn) { f(ctx, c) }

// A stream's patience can be changed from anywhere, over or under a layer, while something waits for it.
func TestSetIdle(t *testing.T) {
	took := make(chan time.Duration, 1)
	c, _, wait := ServeTest(service(func(_ context.Context, c *Conn) {
		top := c.Upgrade(func(nc net.Conn) net.Conn { return nc })
		var wg sync.WaitGroup
		for i := range 8 {
			wg.Go(func() {
				for range 200 {
					[]*Conn{c, top}[i%2].SetIdle(time.Hour)
				}
			})
		}
		wg.Go(func() {
			time.Sleep(50 * time.Millisecond)
			c.SetIdle(50 * time.Millisecond) // the read below has begun, with an hour to go
		})
		start := time.Now()
		_, _ = top.Read(make([]byte, 1))
		took <- time.Since(start)
		wg.Wait()
	}), "x")
	defer wait()
	defer func() { _ = c.Close() }()
	select {
	case d := <-took:
		if d < 50*time.Millisecond {
			t.Errorf("gave up after %v", d)
		}
	case <-time.After(5 * time.Second):
		t.Error("the read did not notice")
	}
}

func TestCloseWrite(t *testing.T) {
	got := make(chan string, 1)
	c, _, wait := ServeTest(service(func(_ context.Context, c *Conn) {
		_, _ = io.WriteString(c, "bye")
		if err := c.CloseWrite(); err != nil {
			t.Error(err)
		}
		b, _ := io.ReadAll(c)
		got <- string(b)
	}), "x")
	b, _ := io.ReadAll(c)
	_, _ = io.WriteString(c, "late")
	_ = c.Close()
	wait()
	if s := <-got; string(b) != "bye" || s != "late" {
		t.Errorf("%q %q", b, s)
	}
}

// chatty records each datagram.
type chatty struct{}

func (chatty) Packet(_ context.Context, p *Packet) []byte {
	p.Sess.Log(event.Event{Kind: event.Command, Command: string(p.Data)})
	return nil
}

// spoofed is a socket whose datagrams come from wherever they are said to.
type spoofed struct {
	net.PacketConn
	at    []netip.AddrPort
	block chan struct{}
}

func (f *spoofed) ReadFrom(b []byte) (int, net.Addr, error) {
	if len(f.at) == 0 {
		<-f.block
		return 0, nil, net.ErrClosed
	}
	a := f.at[0]
	f.at = f.at[1:]
	return copy(b, "M-SEARCH"), net.UDPAddrFromAddrPort(a), nil
}

func (f *spoofed) LocalAddr() net.Addr { return &net.UDPAddr{Port: 1900} }

// What only a datagram says is marked, and a flood with a new address on each is thinned out. Somebody who has shown
// that the address is theirs is recorded in full all the while.
func TestForgedSourcesAreMarkedAndThinnedOut(t *testing.T) {
	real := netip.MustParseAddr("198.51.100.7")
	pc := &spoofed{block: make(chan struct{})}
	for i := range 6000 {
		pc.at = append(pc.at, netip.AddrPortFrom(netip.AddrFrom4([4]byte{203, 0, byte(i >> 8), byte(i)}), 99))
		if i%1000 == 999 {
			pc.at = append(pc.at, netip.AddrPortFrom(real, 99))
		}
	}
	m := &event.Memory{}
	r := &Runner{Bus: event.NewBus("test", m), Limits: DefaultLimits}
	r.prove(real)
	done := make(chan struct{})
	go func() { defer close(done); _ = r.ServePacket(context.Background(), "ssdp", pc, chatty{}) }()
	time.Sleep(500 * time.Millisecond)
	close(pc.block)
	<-done
	r.Bus.Close()
	forged, stood, honest := 0, 0, 0
	for _, e := range m.Events() {
		if e.Proto != "udp" {
			t.Fatalf("%+v", e)
		}
		if !e.Unverified {
			honest++
			continue
		}
		forged++
		if n, ok := e.Data["sampled"].(int); ok {
			stood += n
		} else {
			stood++
		}
	}
	if honest != 6 || forged < 500 || forged > 700 || stood < 5900 {
		t.Errorf("%d events of the real one, %d of the forged, which stand for %d", honest, forged, stood)
	}
}

// One listener stops while another is still taking connections, as they do when the honeypot does.
func TestListenersStopApart(t *testing.T) {
	r := &Runner{Bus: event.NewBus("test", &event.Memory{}), Limits: DefaultLimits}
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	listen := func(ctx context.Context) (string, chan struct{}) {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() { defer close(done); _ = r.Serve(ctx, "echo", l, silent{}) }()
		return l.Addr().String(), done
	}
	busy, last := listen(ctx)
	for range 50 {
		short, end := context.WithCancel(ctx)
		_, done := listen(short)
		c, err := net.Dial("tcp", busy)
		if err != nil {
			t.Fatal(err)
		}
		end()
		<-done // which must not wait for c
		_ = c.Close()
	}
	stop()
	<-last
}

// silent holds a connection until the other side leaves.
type silent struct{}

func (silent) Serve(_ context.Context, c *Conn) { _, _ = io.Copy(io.Discard, c) }
