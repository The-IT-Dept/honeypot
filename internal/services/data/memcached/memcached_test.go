package memcached

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/net/wire/wiretest"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

// cfg is where the machine that the tests have keeps the address of its database.
var cfg = func() string {
	d, _, stop := testkit.Deps()
	defer stop()
	return cfgKey(d.Machine)
}()

func TestTalk(t *testing.T) {
	s := wiretest.Make(t, New)
	if _, udp := s.(svc.PacketService); udp {
		t.Fatal("memcached must never answer datagrams")
	}
	c := wiretest.Dial(t, s, "memcached")
	c.Ask("version\r\n", "VERSION 1.6.24\r\n")
	c.Ask("set k 7 0 3\r\nabc\r\n", "STORED\r\n")
	c.Ask("get k nope\r\n", "VALUE k 7 3\r\nabc\r\nEND\r\n")
	c.Ask("append k 0 0 1\r\nd\r\nget k\r\n", "STORED\r\nVALUE k 7 4\r\nabcd\r\nEND\r\n")
	c.Ask("set n 0 0 1 noreply\r\n5\r\nincr n 6\r\n", "11\r\n")
	c.Ask("bogus\r\n", "ERROR\r\n")
	c.Send("stats\r\n")
	if got := c.Until("END\r\n"); !strings.HasPrefix(got, "STAT pid ") || !regexp.MustCompile(`STAT curr_items ([7-9]|[1-6]\d)\r\n`).MatchString(got) {
		t.Errorf("stats %q", got)
	}
	// The names that 1.6.24 has, and in its order: a search for that version without one of them would find us.
	for ask, n := range map[string]int{"stats": 92, "stats settings": 73, "stats items": 28, "stats slabs": 17} {
		c.Send(ask + "\r\n")
		got := strings.Split(c.Until("END\r\n"), "\r\n")
		if have := len(got) - 2; ask == "stats" && (have != n || !strings.HasPrefix(got[24], "STAT cmd_touch ")) || have < n {
			t.Errorf("%s: %d lines, not %d: %q", ask, have, n, got)
		}
	}
	c.Send("lru_crawler metadump all\r\n")
	if got := c.Until("END\r\n"); !strings.Contains(got, "key="+cfg+" ") {
		t.Errorf("metadump %q", got)
	} else if used := regexp.MustCompile(`key=(?:session|ratelimit)\S+ exp=-1 la=(\d+)`).FindAllStringSubmatch(got, -1); len(used) < 2 || used[0][1] == used[1][1] {
		t.Errorf("all are used at the same moment: %q", got) // which is how every copy could be found
	} else if !regexp.MustCompile(`key=k exp=-1 la=\d+ cas=\d+ fetch=(yes|no) `).MatchString(got) {
		t.Errorf("metadump %q", got)
	}
	c.Ask("flush_all\r\nget "+cfg+"\r\n", "OK\r\nEND\r\n")
	wiretest.Find(t, c.End(), event.Command, func(e event.Event) bool { return e.Command == "set k 7 0 3" && e.Data["value"] == "abc" })
	c = wiretest.Dial(t, s, "memcached")
	c.Ask("get "+cfg+"\r\n", "END\r\n") // what was flushed stays flushed for that source
	c.End()
}

// A source cannot store more than its share, and a claimed length costs nothing. What was too much is kept as evidence,
// and so is what came in pieces.
func TestLimits(t *testing.T) {
	c := wiretest.Dial(t, wiretest.Make(t, New), "memcached")
	v := strings.Repeat("x", 1_000_000)
	for i := range 16 {
		c.Ask(fmt.Sprintf("set k%d 0 0 1000000\r\n", i)+v+"\r\n", "STORED\r\n")
	}
	c.Ask("set b 0 0 1000000\r\n"+v+"\r\n", "SERVER_ERROR out of memory storing object\r\n")
	c.Ask("set c 0 0 2000000\r\n"+strings.Repeat("y", 2_000_000)+"\r\n", "SERVER_ERROR object too large for cache\r\n")
	c.Ask("delete k0\r\nset p 0 0 1\r\n1\r\n", "DELETED\r\nSTORED\r\n")
	for range 3 {
		c.Ask("append p 0 0 50000\r\n"+v[:50_000]+"\r\n", "STORED\r\n")
	}
	ev := c.End()
	for _, n := range []int64{2_000_000, 150_001} {
		wiretest.Find(t, ev, event.Payload, func(e event.Event) bool { return e.Size == n && e.SHA256 != "" })
	}
	wiretest.Junk(t, wiretest.Make(t, New), "set k 0 0 99999999999999999999\r\n", "set k 0 0 -1\r\n", "set k 0 0 4294967295\r\nabc", "set k 0 0 1000000\r\nabc", "stats cachedump 99999999 -1\r\n", "cas a b c d e\r\n", "gat\r\nmg\r\nms\r\ndelete\r\n", "set k 0 0 2\r\nabcdef\r\n")
}

func TestRestart(t *testing.T) {
	d, _, stop := testkit.Deps()
	defer stop()
	s := wiretest.Restart(t, New, d, func(s any) {
		c := wiretest.Dial(t, s, "memcached")
		c.Ask("flush_all\r\nset k 7 0 2\r\n\xff\x00\r\nset n 0 0 1\r\n5\r\nincr n 1\r\n", "OK\r\nSTORED\r\nSTORED\r\n6\r\n")
		c.End()
	})
	c := wiretest.Dial(t, s, "memcached")
	c.Ask("get k n "+cfg+"\r\n", "VALUE k 7 2\r\n\xff\x00\r\nVALUE n 0 1\r\n6\r\nEND\r\n")
	c.End()
}

func FuzzLoad(f *testing.F) {
	f.Add([]byte(`{"Items":{"YQ==":{"Value":"YQ==","Flags":1}},"CAS":4}`))
	d, _, stop := testkit.Deps()
	f.Cleanup(stop)
	f.Fuzz(func(t *testing.T, b []byte) {
		s, _ := New(d)
		s.(*service).sources.For(netip.MustParseAddr("127.0.0.1")).Load(b)
		wiretest.Script(t, s, []byte("stats items\r\nlru_crawler metadump all\r\n"))
	})
}

func FuzzServe(f *testing.F) {
	for _, s := range []string{"set k 0 0 3\r\nabc\r\nget k\r\n", "stats items\r\nstats cachedump 3 100\r\n", "ms k 2 T0\r\nhi\r\nmg k v\r\n", "cas k 0 0 1 5\r\na\r\nincr ratelimit 1\r\n", "lru_crawler metadump all\r\nflush_all\r\n"} {
		f.Add([]byte(s))
	}
	d, _, stop := testkit.Deps()
	f.Cleanup(stop)
	f.Fuzz(func(t *testing.T, b []byte) {
		s, _ := New(d)
		wiretest.Script(t, s, b)
	})
}

// It began when the machine did, also for whoever has started that again.
func TestUptimeAfterARestart(t *testing.T) {
	d, _, stop := testkit.Deps()
	t.Cleanup(stop)
	box.Restart(d, netip.MustParseAddr("127.0.0.1"), time.Now().Add(-300*time.Second), time.Now().Add(-241*time.Second))
	c := wiretest.Dial(t, wiretest.With(t, New, d), "memcached")
	c.Send("stats\r\n")
	if got := regexp.MustCompile(`STAT uptime (\d+)`).FindStringSubmatch(c.Until("END\r\n")); len(got) != 2 || len(got[1]) != 3 {
		t.Errorf("uptime %q", got)
	}
	c.End()
}
