package wire

import (
	"fmt"
	"net/netip"
	"testing"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/svc"
)

type shelves struct {
	m    map[string][]byte
	save []func()
}

func (s *shelves) Load(kind, source string) []byte    { return s.m[kind+" "+source] }
func (s *shelves) Save(kind, source string, b []byte) { s.m[kind+" "+source] = b }
func (s *shelves) OnSave(f func())                    { s.save = append(s.save, f) }

type note struct {
	q *Quota
	s string
}

func (n *note) Save() []byte  { return []byte(n.s) }
func (n *note) Load(b []byte) { n.set(string(b)) }
func (n *note) set(s string) bool {
	if !n.q.Add(len(s) - len(n.s)) {
		return false
	}
	n.s = s
	return true
}

func newNotes(d svc.Deps) *Sources[*note] {
	d.Machine = new(identity.Machine)
	return SourcesOf(d, "note", func(q *Quota) *note { return &note{q: q} })
}

func TestSourcesAreKept(t *testing.T) {
	disk := &shelves{m: map[string][]byte{}}
	d := svc.Deps{Memory: disk}
	s := newNotes(d)
	addr := func(i int) netip.Addr { return netip.MustParseAddr(fmt.Sprintf("198.51.%d.%d", i/256, i%256)) }
	s.For(addr(0)).set("the first")
	s.For(addr(1))
	for _, f := range disk.save {
		f()
	}
	if len(disk.m) != 1 {
		t.Errorf("%d were saved, but one wrote", len(disk.m))
	}
	s = newNotes(d) // as after a restart
	if got := s.For(addr(0)).s; got != "the first" {
		t.Errorf("%q", got)
	}
	// Those that only look round go first, and one that wrote is written away before it goes.
	for i := 2; i < 1000; i++ {
		if s.For(addr(i)); i%2 == 0 {
			s.For(addr(i)).set(fmt.Sprint(i))
		}
	}
	if s.m["198.51.0.0"] != nil || len(s.m) > maxSources {
		t.Errorf("%d are held", len(s.m))
	}
	for i := 2; i < 1000; i += 2 {
		if got := s.For(addr(i)).s; got != fmt.Sprint(i) {
			t.Fatalf("%d: %q", i, got)
		}
	}
	if s.For(addr(0)).s != "the first" || s.For(addr(1)).s != "" {
		t.Error("an old one is not as it was")
	}
}

func TestStateIsBounded(t *testing.T) {
	s, before := newNotes(svc.Deps{}), stored.Load()
	big := string(make([]byte, 10<<20))
	for i := range 60 {
		n := s.For(netip.AddrFrom4([4]byte{198, 51, 100, byte(i)}))
		if !n.set(big) {
			t.Fatalf("no room for the first write of source %d", i)
		}
		if n.set(big + big) {
			t.Error("20 MB for one source")
		}
	}
	if n := stored.Load(); n > allSources() {
		t.Errorf("%d bytes are held", n)
	}
	for len(s.m) > 0 {
		s.evict()
	}
	if n := stored.Load(); n != before {
		t.Errorf("%d bytes are still counted", n)
	}
}
