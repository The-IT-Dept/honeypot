package store

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
)

// site is a visit that goes from the first machine to two others, with somebody else's in between, and a later one.
func site(began time.Time, me, other string) (l []event.Event) {
	add := func(after time.Duration, src, session, machine string, e event.Event) {
		e.Time, e.SrcIP, e.Session, e.Machine, e.Service = began.Add(after), netip.MustParseAddr(src), session, machine, "ssh"
		e.Normalize()
		l = append(l, e)
	}
	ran := func(s string) event.Event { return event.Event{Kind: event.Command, Command: s} }
	from := func(s string) event.Event {
		return event.Event{Kind: event.ConnOpen, Data: map[string]any{"from_session": s}}
	}
	add(0, me, "early", "", ran("long before"))
	add(time.Hour, me, "a", "", event.Event{Kind: event.ConnOpen})
	add(time.Hour+time.Second, me, "a", "", ran("ssh gpu-2"))
	add(time.Hour+2*time.Second, me, "b", "gpu-2", from("a"))
	add(time.Hour+3*time.Second, me, "b", "gpu-2", ran("nvidia-smi"))
	add(time.Hour+3*time.Second, other, "x", "", ran("somebody else"))
	add(time.Hour+4*time.Second, me, "c", "gitlab", from("b"))
	add(time.Hour+5*time.Second, me, "c", "gitlab", event.Event{Kind: event.HTTPRequest, Method: "GET", Path: "/api"})
	add(time.Hour+6*time.Second, me, "a", "gpu-3", ran("a job of the scheduler"))
	add(time.Hour+7*time.Second, me, "z", "", ran("another connection"))
	add(9*time.Hour, me, "late", "", ran("long after"))
	return l
}

func TestAVisitAcrossMachines(t *testing.T) {
	t.Run("IPv4", func(t *testing.T) { visitAcross(t, "192.0.2.1", "198.51.100.1") })
	t.Run("IPv6", func(t *testing.T) { visitAcross(t, "2001:db8:0:1::1", "2001:db8:0:2::1") })
}

func visitAcross(t *testing.T, me, other string) {
	dir := t.TempDir()
	began := time.Now().UTC().Add(-12 * time.Hour)
	log := openLog(t, Options{Dir: dir})
	for _, e := range site(began, me, other) {
		log.Write(e)
	}
	_ = log.Close()
	of := func(l []event.Event) (s string) {
		for _, e := range l {
			s += e.Session + " "
		}
		return strings.TrimSpace(s)
	}
	for _, id := range []string{"a", "b", "c", "z"} {
		l, more, err := ScanVisit(t.Context(), dir, id, time.Time{}, time.Time{}, 100)
		if got := of(l); err != nil || more || got != "a a b b c c a z" {
			t.Errorf("%s: %q, %v, %v", id, got, more, err)
		}
	}
	if l, more, _ := ScanVisit(t.Context(), dir, "c", began.Add(time.Hour), time.Now(), 4); len(l) != 4 || !more {
		t.Errorf("%q, %v", of(l), more)
	}
	for most, want := range map[int]string{1: "c", 2: "b c", 4: "b b c c", 5: "b b c c a"} {
		if l, _, _ := ScanVisit(t.Context(), dir, "c", time.Time{}, time.Time{}, most); of(l) != want {
			t.Errorf("the session asked for is not in %d: %q, not %q", most, of(l), want)
		}
	}
	if l, _, err := ScanVisit(t.Context(), dir, "nobody", time.Time{}, time.Time{}, 4); len(l) > 0 || err != nil {
		t.Errorf("%q, %v", of(l), err)
	}
	var opened []event.Event
	if err := ScanOpened(t.Context(), dir, "a", time.Time{}, time.Time{}, func(e event.Event) error { opened = append(opened, e); return nil }); err != nil || of(opened) != "b" {
		t.Errorf("%q, %v", of(opened), err)
	}
}

func TestSessionsByMachine(t *testing.T) {
	began := time.Now().UTC().Add(-12 * time.Hour)
	x, err := OpenIndex(IndexOptions{Dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = x.Close() }()
	ids := func(l []Session) string {
		m := map[string]bool{}
		for _, s := range l {
			m[s.ID] = true
		}
		return fmt.Sprint(m)
	}
	where := map[string]string{"early": "", "a": "also on gpu-3", "b": "on gpu-2, from a", "c": "on gitlab, from b"}
	for _, e := range site(began, "192.0.2.1", "198.51.100.1") {
		x.Write(e)
	}
	for _, c := range []struct{ machine, from, want string }{
		{"", "", "map[a:true b:true c:true early:true late:true x:true z:true]"},
		{"gpu-2", "", "map[b:true]"},
		{"GPU-3", "", "map[a:true]"},
		{First, "", "map[a:true early:true late:true x:true z:true]"},
		{Others, "", "map[a:true b:true c:true]"},
		{"", "a", "map[b:true]"},
		{"nowhere", "", "map[]"},
	} {
		for _, when := range []string{"held", "on disk"} {
			if when == "on disk" {
				x.mu.Lock()
				x.settle(time.Now(), true)
				clear(x.drafts)
				_ = x.scans.flush()
				_ = x.acted.flush()
				x.mu.Unlock()
			}
			l, _ := x.Search(Query{Machine: c.machine, From: c.from})
			if got := ids(l); got != c.want {
				t.Errorf("%q %q, %s: %s, not %s", c.machine, c.from, when, got, c.want)
			}
			for _, s := range l {
				if w, ok := where[s.ID]; ok && s.Where() != w {
					t.Errorf("%s: %q, not %q", s.ID, s.Where(), w)
				}
			}
		}
		if c.from != "" {
			continue
		}
		r := NewRoll(Filter{Machine: c.machine}, Connected, 10)
		for _, e := range site(began, "192.0.2.1", "198.51.100.1") {
			r.Write(e)
		}
		if l, _ := r.Latest(); ids(l) != c.want {
			t.Errorf("roll of %q: %s", c.machine, ids(l))
		}
	}
	if r, ok := parse([]byte(`{"part":1,"rank":2,"id":"old","service":"ssh","source":"192.0.2.1","events":3}`)); !ok || r.Where() != "" || !r.on(First) { // of an older version
		t.Errorf("%+v", r)
	}
}
