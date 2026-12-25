package zookeeper

import (
	"encoding/binary"
	"regexp"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/services/net/wire/wiretest"
	"github.com/the-it-dept/honeypot/internal/testkit"
)

func TestWords(t *testing.T) {
	s := wiretest.Make(t, New)
	for w, want := range map[string]string{"ruok": "imok", "stat": "Mode: standalone\n", "envi\n": "host.name=", "mntr": "zk_znode_count\t", "xxxx": ""} {
		c := wiretest.Dial(t, s, "zookeeper")
		c.Send(w)
		if got := c.All(); !strings.Contains(got, want) || want == "" && got != "" {
			t.Errorf("%s: %q", w, got)
		}
		wiretest.Find(t, c.End(), event.Command, func(e event.Event) bool { return e.Command == strings.TrimSpace(w) })
	}
}

// The snapshots and the logs are in one directory, which has one size, and not the same on every machine.
func TestOneDirectoryHasOneSize(t *testing.T) {
	c := wiretest.Dial(t, wiretest.Make(t, New), "zookeeper")
	c.Send("conf")
	got := c.All()
	f := regexp.MustCompile(`dataDirSize=(\d+)\n(?s:.*)dataLogSize=(\d+)\n`).FindStringSubmatch(got)
	if f == nil || f[1] != f[2] || f[1] == "67108880" {
		t.Errorf("%q", got)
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
	s := wiretest.Make(t, New)
	d := s.(*service).d
	c := wiretest.Dial(t, s, "zookeeper")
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
	c.Send(frame(2, 4, scheduler(d.Machine)+"/db", byte(0)))
	f = reply(c)
	if f.b = f.b[16:]; !strings.HasPrefix(f.str(), "postgresql://") || len(f.b) != 68 {
		t.Error("wrong data")
	}
	wiretest.Login(t, c.End(), "super", "admin")
}

// Anybody may write, as on a cluster that nobody locked, and it is there after a restart.
func TestWrites(t *testing.T) {
	d, _, stop := testkit.Deps()
	defer stop()
	want := func(c *wiretest.Client, code int32) *fields {
		t.Helper()
		f := reply(c)
		if f.b = f.b[12:]; f.num() != code {
			t.Errorf("want the code %d", code)
		}
		return f
	}
	s := wiretest.Restart(t, New, d, func(s any) {
		c := wiretest.Dial(t, s, "zookeeper")
		c.Send(hello)
		reply(c)
		create := func(xid int, path string, flags int) string {
			return frame(xid, 1, path, "x\xff", 1, 31, "world", "anyone", flags)
		}
		c.Send(create(1, "/pwned", 0) + create(2, "/pwned", 0) + create(3, "/no/such", 0) + create(4, "/pwned/n-", 2) + frame(5, 5, "/pwned", "again", 0) + frame(6, 5, "/pwned", "again", 0) + frame(7, 2, "/pwned", -1) + frame(8, 2, "/controller", -1))
		if f := want(c, 0); f.str() != "/pwned" {
			t.Error("create does not say what it made")
		}
		want(c, nodeExists)
		want(c, noNode)
		if f := want(c, 0); f.str() != "/pwned/n-0000000000" {
			t.Error("a sequential node has no number")
		}
		want(c, 0)
		want(c, badVersion)
		want(c, notEmpty)
		want(c, 0)
		c.End()
	})
	c := wiretest.Dial(t, s, "zookeeper")
	c.Send(hello)
	reply(c)
	c.Send(frame(1, 4, "/pwned", byte(0)) + frame(2, 3, "/controller", byte(0)))
	if f := want(c, 0); f.str() != "again" {
		t.Error("the data is gone")
	}
	want(c, noNode)
	c.End()
}

// A session's id is unsigned.
func TestDump(t *testing.T) {
	c := wiretest.Dial(t, wiretest.Make(t, New), "zookeeper")
	c.Send("dump")
	if got := c.All(); strings.Contains(got, "0x-") || !strings.Contains(got, "\n0x") {
		t.Errorf("%q", got)
	}
	c.End()
}

func FuzzLoad(f *testing.F) {
	f.Add([]byte(`{"Nodes":{"L2E=":{"Data":"eA=="}},"Next":3}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		s := &store{q: &wire.Quota{}, nodes: map[string]node{}}
		s.Load(b)
		s.Load(s.Save())
		s.create("/a", "b", 2)
	})
}

func TestJunk(t *testing.T) {
	wiretest.Junk(t, wiretest.Make(t, New), "\x7f\xff\xff\xff", "\x00\x00\x00\x1c\x00", hello+"\xff\xff\xff\xff", hello+frame(1, 4, 0x7fffffff), hello+frame(-4, 100, 0, 0x7fffffff), hello+"\x00\x00\x00\x02ab")
}

func FuzzServe(f *testing.F) {
	f.Add([]byte("stat"))
	f.Add([]byte(hello + frame(1, 12, "/", byte(0)) + frame(2, 6, "/") + frame(-4, 100, 0, "digest", "a:b") + frame(3, 5, "/", "x", 1) + frame(5, 1, "/a", "x", 0, 3) + frame(6, 2, "/a0", -1) + frame(4, -11)))
	d, _, stop := testkit.Deps()
	f.Cleanup(stop)
	s, _ := New(d)
	f.Fuzz(func(t *testing.T, b []byte) { wiretest.Script(t, s, b) })
}
