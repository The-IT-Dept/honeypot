package box

import (
	"net/netip"
	"strconv"
	"strings"
	"testing"
)

// However much is asked, and by however many, what is kept of it stays small, and the newest is what stays.
func TestAskedIsBounded(t *testing.T) {
	from, long := netip.MustParseAddr("203.0.113.5"), strings.Repeat("a", 30<<10)
	for i := range 40 {
		Asked(from, strconv.Itoa(i)+long)
	}
	Asked(from, strings.Repeat("a", askedMax)) // too long to keep at all
	key := "203.0.113.5"
	l := taken(key)
	if n := len(strings.Join(l, "")); n > askedMax || len(l) < 2 || !strings.HasPrefix(l[len(l)-1], "39a") {
		t.Errorf("%d lines of %d bytes", len(l), n)
	}
	if taken(key) != nil {
		t.Error("what was taken is still there")
	}
	for i := range 2000 {
		Asked(netip.AddrFrom4([4]byte{100, byte(i >> 8), byte(i), 1}), long)
	}
	if asking.size > askedAll || asking.l.Len() != len(asking.at) || asking.l.Len() == 0 {
		t.Errorf("%d bytes for %d sources", asking.size, asking.l.Len())
	}
}
