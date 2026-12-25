package main

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"testing"
	"time"
)

var local = netip.MustParseAddr("127.0.0.1")

// testPassive has three ports that are free just now.
func testPassive(t *testing.T) *passive {
	t.Helper()
	for first := 40_000; first < 60_000; first += 7 {
		p, err := newPassive(strconv.Itoa(first) + "-" + strconv.Itoa(first+2))
		if err != nil {
			t.Fatal(err)
		}
		p.host = "127.0.0.1"
		free := true
		for port := first; port < first+3; port++ {
			l, err := net.Listen("tcp", net.JoinHostPort(p.host, strconv.Itoa(port)))
			if err != nil {
				free = false
				break
			}
			_ = l.Close()
		}
		if free {
			return p
		}
	}
	t.Fatal("no free ports")
	return nil
}

func dial(t *testing.T, port uint16) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port))))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func TestPassiveTakesOneConnectionAndFreesThePort(t *testing.T) {
	p := testPassive(t)
	for range 10 { // more often than there are ports
		port, accept, err := p.Open(local)
		if err != nil {
			t.Fatal(err)
		}
		dial(t, port)
		c, err := accept(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		_ = c.Close()
		if _, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port)))); err == nil {
			t.Fatal("the port still answers")
		}
	}
	if len(p.from) != 0 {
		t.Fatalf("still counted: %v", p.from)
	}
}

func TestPassiveRefusesSomebodyElse(t *testing.T) {
	p := testPassive(t)
	p.wait = 300 * time.Millisecond
	port, accept, err := p.Open(netip.MustParseAddr("198.51.100.7"))
	if err != nil {
		t.Fatal(err)
	}
	dial(t, port)
	if c, err := accept(t.Context()); err == nil {
		t.Fatalf("took a connection from %v", c.RemoteAddr())
	}
}

func TestPassiveGivesUp(t *testing.T) {
	p := testPassive(t)
	p.wait = 50 * time.Millisecond
	for range passivePerSource - 1 { // never accepted
		if _, _, err := p.Open(local); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := p.Open(local); err == nil {
		t.Fatal("a port was found where there are none left")
	}
	for i := 0; ; i++ {
		p.mu.Lock()
		n := len(p.from)
		p.mu.Unlock()
		if n == 0 {
			break
		}
		if i > 300 {
			t.Fatal("ports that nobody used are still held")
		}
		time.Sleep(10 * time.Millisecond)
	}
	p.wait = time.Minute
	_, accept, err := p.Open(local)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if _, err := accept(ctx); err == nil {
		t.Fatal("accepted nobody")
	}
}

func TestPassiveRange(t *testing.T) {
	for in, ok := range map[string]bool{"50100-50150": true, " 50100 - 50100 ": true, "50000": false, "50050-50000": false, "80-90": false, "50000-70000": false, "20000-60000": false, "a-b": false} {
		if _, err := newPassive(in); (err == nil) != ok {
			t.Errorf("%q: %v", in, err)
		}
	}
	if p, err := newPassive(""); err != nil || p.orNil() != nil {
		t.Errorf("no range: %v %v", p, err)
	}
}
