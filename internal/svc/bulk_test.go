package svc

import (
	"net/netip"
	"testing"
	"time"
)

func TestBulkIsHeldBack(t *testing.T) {
	b := newBulk()
	one, other := netip.MustParseAddr("198.51.100.1"), netip.MustParseAddr("198.51.100.2")
	if d := b.take(one, 8<<20); d != 0 {
		t.Errorf("an upload waits %v from the start", d)
	}
	var d time.Duration
	for range 8 {
		d = b.take(one, 8<<20)
	}
	if d < 500*time.Millisecond || d > time.Second {
		t.Errorf("a source that sends without end waits %v", d)
	}
	b = newBulk()
	for i := range 100 { // each of them within its own rate
		d = b.take(netip.AddrFrom4([4]byte{203, 0, 113, byte(i)}), 1<<20)
	}
	if d < 500*time.Millisecond {
		t.Errorf("a hundred sources wait %v", d)
	}
	if d := b.one.Take(netip.PrefixFrom(other, 32), 1, time.Second); d != 0 {
		t.Errorf("one that sent nothing owes %v", d)
	}
}
