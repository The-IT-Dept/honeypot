package memcached

import (
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/net/wire/wiretest"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit"
)

func TestTalk(t *testing.T) {
	s := wiretest.Make(t, New)
	if _, udp := s.(svc.PacketService); udp {
		t.Fatal("memcached must never answer datagrams")
	}
	c := wiretest.Dial(t, s, "memcached")
	c.Ask("version\r\n", "VERSION 1.6.24 Ubuntu\r\n")
	c.Ask("set k 7 0 3\r\nabc\r\n", "STORED\r\n")
	c.Ask("get k nope\r\n", "VALUE k 7 3\r\nabc\r\nEND\r\n")
	c.Ask("append k 0 0 1\r\nd\r\nget k\r\n", "STORED\r\nVALUE k 7 4\r\nabcd\r\nEND\r\n")
	c.Ask("set n 0 0 1 noreply\r\n5\r\nincr n 6\r\n", "11\r\n")
	c.Ask("bogus\r\n", "ERROR\r\n")
	c.Send("stats\r\n")
	if got := c.Until("END\r\n"); !strings.HasPrefix(got, "STAT pid ") || !strings.Contains(got, "STAT curr_items 7\r\n") {
		t.Errorf("stats %q", got)
	}
	c.Send("lru_crawler metadump all\r\n")
	if got := c.Until("END\r\n"); !strings.Contains(got, "key=cfg:gateway:db ") {
		t.Errorf("metadump %q", got)
	}
	c.Ask("flush_all\r\nget cfg:gateway:db\r\n", "OK\r\nEND\r\n")
	wiretest.Find(t, c.End(), event.Command, func(e event.Event) bool { return e.Command == "set k 7 0 3" && e.Data["value"] == "abc" })
	c = wiretest.Dial(t, s, "memcached")
	c.Ask("get cfg:gateway:db\r\n", "END\r\n") // what was flushed stays flushed for that source
	c.End()
}

// A source cannot store more than its share, and a claimed length costs nothing.
func TestLimits(t *testing.T) {
	c := wiretest.Dial(t, wiretest.Make(t, New), "memcached")
	v := strings.Repeat("x", 600_000)
	c.Ask("set a 0 0 600000\r\n"+v+"\r\n", "STORED\r\n")
	c.Ask("set b 0 0 600000\r\n"+v+"\r\n", "SERVER_ERROR out of memory storing object\r\n")
	c.Ask("set c 0 0 2000000\r\n"+strings.Repeat("y", 2_000_000)+"\r\n", "SERVER_ERROR object too large for cache\r\n")
	c.End()
	wiretest.Junk(t, wiretest.Make(t, New), "set k 0 0 99999999999999999999\r\n", "set k 0 0 -1\r\n", "set k 0 0 4294967295\r\nabc", "set k 0 0 1000000\r\nabc", "stats cachedump 99999999 -1\r\n", "cas a b c d e\r\n", "gat\r\nmg\r\nms\r\ndelete\r\n", "set k 0 0 2\r\nabcdef\r\n")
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
