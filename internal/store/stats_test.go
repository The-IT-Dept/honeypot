package store

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
)

func login(src, user, pw string, at time.Time) event.Event {
	e := event.Event{Time: at, Kind: event.Login, Service: "ssh", Session: event.NewID(), SrcIP: netip.MustParseAddr(src), User: user, Password: pw,
		Data: map[string]any{"accepted": true}}
	e.Normalize()
	return e
}

func TestTopFindsTheFrequentAmongMillionsOfRare(t *testing.T) {
	top := NewTop(100)
	r := rand.New(rand.NewPCG(1, 2))
	for i := range 200_000 {
		if r.IntN(10) == 0 {
			top.Add("123456", 1, time.Now())
		} else {
			top.Add(fmt.Sprint("random ", i), 1, time.Now())
		}
	}
	l := top.List(3)
	if l[0].Key != "123456" || top.Len() != 100 {
		t.Fatalf("first is %+v of %d", l[0], top.Len())
	}
	if lo := l[0].N - l[0].Err; lo > 20_500 || l[0].N < 19_500 {
		t.Fatalf("about 20000 were counted as %d to %d", lo, l[0].N)
	}
}

// TestAFloodStandsBelowWhatWasSeen: each value of a flood takes the count of the one it pushed out.
func TestAFloodStandsBelowWhatWasSeen(t *testing.T) {
	top := NewTop(50)
	top.Add("seen", 5, time.Now())
	for i := range 240 {
		top.Add(fmt.Sprint("flood ", i), 1, time.Now())
	}
	if l := top.List(50); l[0].Key != "seen" || l[1].Low() != 1 || l[1].N < 4 {
		t.Fatalf("%+v", l[:2])
	}
}

func TestTopBoundsKeys(t *testing.T) {
	top := NewTop(4)
	for i := range 100 {
		top.Add(strings.Repeat("x", 1<<20)+fmt.Sprint(i), 1, time.Now())
		top.Add(strings.Repeat(fmt.Sprint(i), 1000), 1, time.Now())
	}
	for _, i := range top.List(9) {
		if len(i.Key) > maxKey {
			t.Fatalf("a key of %d bytes", len(i.Key))
		}
	}
}

func TestSketchCounts(t *testing.T) {
	for _, n := range []int{0, 1, 10, 500, 50_000} {
		var s sketch
		for i := range n {
			s.add(fmt.Sprint(i))
			s.add(fmt.Sprint(i))
		}
		if got := s.count(); got < n*96/100 || got > n*104/100+1 {
			t.Errorf("%d different values counted as %d", n, got)
		}
	}
}

func TestStatsKeepTheDayAndAllTimeApart(t *testing.T) {
	s := NewStats(100)
	now := time.Now()
	s.Write(login("198.51.100.1", "root", "old", now.Add(-48*time.Hour)))
	for range 3 {
		s.Write(login("198.51.100.2", "root", "new", now))
	}
	s.Write(login("2001:db8::1", "admin", "", now.Add(-5*time.Hour)))
	s.Write(login("2001:db8::2", "admin", "", now.Add(-5*time.Hour)))
	s.Write(event.Event{Time: now, Kind: event.DNSQuery, Service: "dns", Host: "x.example.test", Data: map[string]any{"sampled": 100}})
	s.Write(event.Event{Time: now.Add(-48 * time.Hour), Kind: event.Mining, SrcIP: netip.MustParseAddr("198.51.100.2"), Data: map[string]any{"pool": "p.example:3333", "wallet": "w1"}})
	v := s.View(10)
	if l := v.All.List("pools", 5); len(l) != 1 || l[0].Key != "p.example:3333 w1" || len(v.Day.List("pools", 5)) != 0 {
		t.Fatalf("pools %+v", l)
	}
	if v.All.Events != 107 || v.Day.Events != 105 || v.All.Networks() != 3 || v.Day.Networks() != 2 {
		t.Fatalf("all %d from %d, day %d from %d", v.All.Events, v.All.Networks(), v.Day.Events, v.Day.Networks())
	}
	if l := v.Day.List("pairs", 5); l[0].Key != "root / new" || l[0].N != 3 || l[1].Key != "admin / (empty)" || len(l) != 2 {
		t.Fatalf("pairs %+v", l)
	}
	if l := v.All.List("sources", 9); l[1].Key != "2001:db8::/64" || l[0].Key != "198.51.100.2" {
		t.Fatalf("sources %+v", l)
	}
	if len(v.Hours) != 24 || v.Hours[23].Counts.Kinds["login"] != 3 || v.Hours[18].Counts.Kinds["login"] != 2 {
		t.Fatalf("hours are wrong: %+v", v.Hours[23].Counts)
	}
}

func TestStatsSnapshot(t *testing.T) {
	path := filepath.Join(t.TempDir(), "stats.json.gz")
	s := NewStats(50)
	if err := s.Load(path); err != nil {
		t.Fatalf("no snapshot yet: %v", err)
	}
	for i := range 200 {
		e := login(fmt.Sprintf("198.51.100.%d", i%20), "root", fmt.Sprint(i%60), time.Now())
		e.SHA256, e.File = strings.Repeat(fmt.Sprint(i%10), 64), "x86_64"
		s.Write(e)
	}
	if err := s.Save(path); err != nil {
		t.Fatal(err)
	}
	b := NewStats(50)
	if err := b.Load(path); err != nil {
		t.Fatal(err)
	}
	x, y := s.View(20), b.View(20)
	if fmt.Sprint(x.All.List("passwords", 20)) != fmt.Sprint(y.All.List("passwords", 20)) || fmt.Sprint(x.Day.List("pairs", 20)) != fmt.Sprint(y.Day.List("pairs", 20)) ||
		x.All.Networks() != y.All.Networks() || x.Day.Events != y.Day.Events || !x.Since.Equal(y.Since) || len(b.Samples()) != 10 {
		t.Fatalf("a snapshot changed the counts:\n%+v\n%+v", x.All.List("passwords", 20), y.All.List("passwords", 20))
	}
	b.Write(login("203.0.113.9", "root", "1", time.Now())) // it goes on counting
	if err := os.WriteFile(path, []byte("rubbish"), 0o600); err != nil {
		t.Fatal(err)
	}
	if NewStats(50).Load(path) == nil {
		t.Fatal("a damaged snapshot loaded")
	}
}

func TestStatsStayBounded(t *testing.T) {
	s := NewStats(64)
	for i := range 20_000 {
		n := fmt.Sprint(i)
		s.Write(event.Event{Time: time.Now(), Kind: event.Kind("k" + n), Service: "s" + n, Session: n, Client: n, SHA256: fmt.Sprintf("%064d", i), Tags: []string{n}, User: n,
			SrcIP: netip.AddrFrom4([4]byte{198, 51, byte(i >> 8), byte(i)})})
	}
	if len(s.all.Kinds) > 513 || len(s.all.Services) > 513 || len(s.samples) > maxSamples || s.all.Top["tags"].Len() > 64 || len(s.clients) > 4096 {
		t.Fatalf("%d kinds, %d services, %d samples", len(s.all.Kinds), len(s.all.Services), len(s.samples))
	}
}

// An address in a datagram may be anybody's: the event counts, and the address does not.
func TestForgedSourcesAreNotCounted(t *testing.T) {
	s := NewStats(10)
	e := login("203.0.113.9", "public", "x", time.Now())
	e.Proto, e.Unverified = "udp", true
	s.Write(e)
	if v := s.View(10); v.All.Events != 1 || v.All.Networks() != 0 || len(v.All.List("sources", 9)) != 0 || len(v.All.List("users", 9)) != 1 {
		t.Errorf("%d events of %d networks: %+v", v.All.Events, v.All.Networks(), v.All.List("sources", 9))
	}
}

func TestStatsForget(t *testing.T) {
	s, now := NewStats(10), time.Now()
	for _, days := range []int{100, 1} {
		e := login(fmt.Sprintf("198.51.100.%d", days), fmt.Sprint("user", days), "same", now.Add(-time.Duration(days)*24*time.Hour))
		e.SHA256 = strings.Repeat(fmt.Sprint(days%10), 64)
		s.Write(e)
	}
	path := filepath.Join(t.TempDir(), "s")
	if err := s.Save(path); err != nil {
		t.Fatal(err)
	}
	s = NewStats(10)
	if err := s.Load(path); err != nil {
		t.Fatal(err)
	}
	s.Forget(now.Add(-90 * 24 * time.Hour))
	v := s.View(10)
	if l := v.All.List("users", 9); len(l) != 1 || l[0].Key != "user1" || len(v.All.List("sources", 9)) != 1 || len(s.Samples()) != 1 || v.All.Events != 2 {
		t.Errorf("%+v, %d samples", l, len(s.Samples()))
	}
	if l := v.All.List("passwords", 9); len(l) != 1 || l[0].N != 2 {
		t.Errorf("%+v", l)
	}
}

func BenchmarkView(b *testing.B) {
	s := NewStats(2000)
	for h := range 24 {
		for i := range 3000 {
			n := fmt.Sprint(h, " ", i)
			s.Write(event.Event{Time: time.Now().Add(-time.Duration(h) * time.Hour), Kind: event.Login, Service: "ssh", Session: n, Client: n, User: n, Password: n, Tags: []string{n}, SrcIP: netip.AddrFrom4([4]byte{198, byte(h), byte(i >> 8), byte(i)})})
		}
	}
	for b.Loop() {
		s.View(40)
	}
}
