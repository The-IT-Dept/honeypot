package mysql

import (
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/the-it-dept/honeypot/internal/services/net/wire/wiretest"
)

// SHUTDOWN is answered, ends what else the source has open, and takes with it what was not committed.
func TestShutdown(t *testing.T) {
	s := wiretest.Make(t, New)
	a, b := login(t, s, 0, "root", "x"), login(t, s, 0, "root", "x")
	ok := func(c *client, q string) {
		t.Helper()
		if c.cmd("\x03" + q); c.recv()[0] != 0 {
			t.Fatalf("%s failed", q)
		}
	}
	ok(a, "create table "+app+".kept (id int)")
	ok(a, "insert into "+app+".kept values (1)")
	ok(b, "set autocommit=0")
	ok(b, "insert into "+app+".kept values (2)")
	ok(a, "shutdown")
	if left := a.All(); left != "" {
		t.Errorf("after the answer: %q", left)
	}
	b.All()
	b.End()
	you := s.(*service).sources.For(netip.MustParseAddr("203.0.113.77"))
	if you.runs.n != 0 {
		t.Error("another source's server ended too")
	}
	c := &client{Client: wiretest.Dial(t, s, "mysql")}
	g := c.recv()
	for i := range g {
		if g[i] == 0 {
			if id := binary.LittleEndian.Uint32(g[i+1:]); id != firstID {
				t.Errorf("connection %d after a start", id)
			}
			break
		}
	}
	d := login(t, s, 0, "root", "x")
	if r := d.rows("select * from " + app + ".kept"); len(r) != 1 || r[0] != "\x011" {
		t.Errorf("left: %q", r)
	}
}

// A client that knows of attributes sends a name with every parameter's type, whether there is one or not.
func TestParametersWithNames(t *testing.T) {
	c := &cursor{b: []byte("\x02\x00\x01" + "\x08\x00\x00" + "\xfd\x00\x01q" + "\x05\x00\x00\x00\x00\x00\x00\x00" + "\x02hi")}
	if v, ok := params(c, 2, true); !ok || v[0].S != "5" || v[1].S != "hi" {
		t.Errorf("%v %v", v, ok)
	}
}

// Values go out as their types have them.
func TestCells(t *testing.T) {
	for _, c := range []struct {
		v    string
		code byte
		want string
	}{
		{"-2", 1, "\xfe"}, {"258", 3, "\x02\x01\x00\x00"}, {"18446744073709551615", 8, "\xff\xff\xff\xff\xff\xff\xff\xff"}, {"0.5", 4, "\x00\x00\x00\x3f"}, {"1.50", 246, "\x041.50"},
		{"2026-02-03", 10, "\x04\xea\x07\x02\x03"}, {"2026-02-03 04:05:06", 12, "\x07\xea\x07\x02\x03\x04\x05\x06"}, {"2026-02-03 04:05:06.5", 12, "\x0b\xea\x07\x02\x03\x04\x05\x06\x20\xa1\x07\x00"}, {"0000-00-00 00:00:00", 7, "\x00"},
		{"-26:03:04", 11, "\x08\x01\x01\x00\x00\x00\x02\x03\x04"}, {"nonsense", 12, "\x00"},
	} {
		if got := string(cell(nil, c.v, c.code)); got != c.want {
			t.Errorf("%s as %d: %x", c.v, c.code, got)
		}
	}
}
