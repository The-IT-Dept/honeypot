package zookeeper

import (
	"encoding/binary"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/net/wire/wiretest"
	"github.com/the-it-dept/honeypot/internal/testkit"
)

func TestWords(t *testing.T) {
	s := wiretest.Make(t, New)
	for w, want := range map[string]string{"ruok": "imok", "stat": "Mode: standalone\n", "envi\n": "host.name=", "mntr": "zk_znode_count\t15\n", "xxxx": ""} {
		c := wiretest.Dial(t, s, "zookeeper")
		c.Send(w)
		if got := c.All(); !strings.Contains(got, want) || want == "" && got != "" {
			t.Errorf("%s: %q", w, got)
		}
		wiretest.Find(t, c.End(), event.Command, func(e event.Event) bool { return e.Command == strings.TrimSpace(w) })
	}
}

func frame(parts ...any) string {
	var b []byte
	for _, p := range parts {
		switch v := p.(type) {
		case int:
			b = binary.BigEndian.AppendUint32(b, uint32(int32(v)))
		case string:
			b = str(b, v)
		case byte:
			b = append(b, v)
		}
	}
	return string(str(nil, string(b)))
}

var hello = frame(0, 0, 0, 30000, 0, 0, strings.Repeat("\x00", 16), byte(0))

func reply(c *wiretest.Client) *fields {
	c.T.Helper()
	return &fields{b: c.Read(int(binary.BigEndian.Uint32(c.Read(4))))}
}

func TestClient(t *testing.T) {
	c := wiretest.Dial(t, wiretest.Make(t, New), "zookeeper")
	c.Send(hello)
	if f := reply(c); len(f.b) != 37 || binary.BigEndian.Uint32(f.b[4:]) != 30000 {
		t.Fatalf("connect: %x", f.b)
	}
	c.Send(frame(-4, 100, 0, "digest", "super:admin"))
	reply(c)
	c.Send(frame(1, 8, "/brokers", byte(0)))
	f := reply(c)
	if f.b = f.b[12:]; f.num() != 0 || f.num() != 2 || f.str() != "ids" || f.str() != "topics" {
		t.Error("wrong children")
	}
	c.Send(frame(2, 4, "/gpu-scheduler/db", byte(0)))
	f = reply(c)
	if f.b = f.b[16:]; !strings.HasPrefix(f.str(), "postgresql://") || len(f.b) != 68 {
		t.Error("wrong data")
	}
	c.Send(frame(3, 1, "/pwned", "x", 1, 31, "world", "anyone", 0))
	f = reply(c)
	if f.b = f.b[12:]; f.num() != noAuth {
		t.Error("a write was allowed")
	}
	wiretest.Login(t, c.End(), "super", "admin")
}

func TestJunk(t *testing.T) {
	wiretest.Junk(t, wiretest.Make(t, New), "\x7f\xff\xff\xff", "\x00\x00\x00\x1c\x00", hello+"\xff\xff\xff\xff", hello+frame(1, 4, 0x7fffffff), hello+frame(-4, 100, 0, 0x7fffffff), hello+"\x00\x00\x00\x02ab")
}

func FuzzServe(f *testing.F) {
	f.Add([]byte("stat"))
	f.Add([]byte(hello + frame(1, 12, "/", byte(0)) + frame(2, 6, "/") + frame(-4, 100, 0, "digest", "a:b") + frame(3, 5, "/", "x", 1) + frame(4, -11)))
	d, _, stop := testkit.Deps()
	f.Cleanup(stop)
	s, _ := New(d)
	f.Fuzz(func(t *testing.T, b []byte) { wiretest.Script(t, s, b) })
}
