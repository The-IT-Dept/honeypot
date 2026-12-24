package postgres

import (
	"encoding/binary"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/net/wire/wiretest"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit"
)

func msg(kind byte, body string) string {
	return string(kind) + string(binary.BigEndian.AppendUint32(nil, uint32(len(body)+4))) + body
}

func start(user, db string) string {
	b := "\x00\x03\x00\x00user\x00" + user + "\x00database\x00" + db + "\x00application_name\x00test\x00\x00"
	return string(binary.BigEndian.AppendUint32(nil, uint32(len(b)+4))) + b
}

type client struct{ *wiretest.Client }

func (c client) recv() (byte, string) {
	h := c.Read(5)
	return h[0], string(c.Read(int(binary.BigEndian.Uint32(h[1:])) - 4))
}

// until collects message kinds and data rows up to ReadyForQuery.
func (c client) until() (kinds string, rows []string, last string) {
	for {
		k, b := c.recv()
		kinds += string(k)
		switch k {
		case 'Z':
			return kinds, rows, last
		case 'D':
			rows = append(rows, b)
		case 'C', 'E':
			last = b
		}
	}
}

func login(t *testing.T, s any, password string) client {
	c := client{wiretest.Dial(t, s, "postgres")}
	c.Ask(start("postgres", "inference"), "R\x00\x00\x00\x08\x00\x00\x00\x03")
	c.Send(msg('p', password+"\x00"))
	if k, _, _ := c.until(); !strings.HasPrefix(k, "RSSSS") || !strings.HasSuffix(k, "KZ") {
		t.Fatalf("after the password: %s", k)
	}
	return c
}

func TestLoginAndProgram(t *testing.T) {
	c := login(t, wiretest.Make(t, New), "hunter2")
	c.Send(msg('Q', "DROP TABLE IF EXISTS x; CREATE TABLE x(o text); COPY x FROM PROGRAM 'echo Zm9v|base64 -d|cat'; SELECT * FROM x;\x00"))
	k, rows, last := c.until()
	if k != "NCCCTDCZ" || len(rows) != 1 || rows[0] != "\x00\x01\x00\x00\x00\x03foo" || last != "SELECT 1\x00" {
		t.Errorf("%s %q %q", k, rows, last)
	}
	c.Send(msg('Q', "select nope\x00"))
	if k, _, last := c.until(); k != "EZ" || !strings.Contains(last, "\x00C42703\x00Mcolumn \"nope\" does not exist\x00") {
		t.Errorf("%s %q", k, last)
	}
	c.Send(msg('Q', "\x00"))
	if k, _, _ := c.until(); k != "IZ" {
		t.Errorf("an empty query gave %s", k)
	}
	c.Send(msg('Q', "copy x from stdin\x00"))
	if k, _ := c.recv(); k != 'G' {
		t.Fatalf("no copy-in: %c", k)
	}
	c.Send(msg('d', "a\nb\n") + msg('c', ""))
	if k, _, last := c.until(); k != "CZ" || last != "COPY 2\x00" {
		t.Errorf("%s %q", k, last)
	}
	c.Send(msg('Q', "copy x to stdout\x00"))
	if k, _, _ := c.until(); k != "HdddcCZ" {
		t.Errorf("copy out %s", k)
	}
	c.Send(msg('X', ""))
	ev := c.End()
	if e := wiretest.Login(t, ev, "postgres", "hunter2"); e.Data["database"] != "inference" {
		t.Errorf("%+v", e.Data)
	}
	wiretest.Find(t, ev, event.Command, func(e event.Event) bool { return e.Data["via"] == "COPY PROGRAM" })
}

func TestExtended(t *testing.T) {
	c := login(t, wiretest.Make(t, New), "x")
	c.Send(msg('P', "s\x00select id, email from users where id = $1\x00\x00\x01\x00\x00\x00\x17") + msg('D', "Ss\x00") + msg('S', ""))
	if k, _, _ := c.until(); k != "1tTZ" {
		t.Errorf("parse and describe: %s", k)
	}
	bind := msg('B', "\x00s\x00\x00\x01\x00\x01\x00\x01\x00\x00\x00\x04\x00\x00\x00\x07\x00\x01\x00\x01")
	c.Send(bind + msg('D', "P\x00") + msg('E', "\x00\x00\x00\x00\x00") + msg('S', ""))
	if k, rows, _ := c.until(); k != "2TDCZ" || len(rows) != 1 || !strings.HasPrefix(rows[0], "\x00\x02\x00\x00\x00\x017") {
		t.Errorf("%s %q", k, rows)
	}
	c.Send(msg('E', "gone\x00\x00\x00\x00\x00") + msg('P', "\x00select 1\x00\x00\x00") + msg('S', "")) // an error skips to Sync
	if k, _, _ := c.until(); k != "EZ" {
		t.Errorf("after an error: %s", k)
	}
	c.End()
}

func TestStrangers(t *testing.T) {
	s := wiretest.Make(t, New)
	c := wiretest.Dial(t, s, "postgres")
	c.Ask("\x00\x00\x00\x08\x04\xd2\x16\x30", "N") // GSSAPI, then a normal start on the same connection
	c.Ask(start("a", "b"), "R\x00\x00\x00\x08\x00\x00\x00\x03")
	wiretest.Login(t, c.End(), "a", "") // it left without a password
	c = wiretest.Dial(t, s, "postgres")
	c.Send("\x00\x00\x00\x09\x00\x02\x00\x01\x00")
	if got := c.All(); got != "EFATAL:  unsupported frontend protocol 2.1: server supports 3.0 to 3.0\n\x00" {
		t.Errorf("%q", got)
	}
	c.End()
	wiretest.Junk(t, s, "\x00\x00\x00\x00\x00\x03\x00\x00", "\xff\xff\xff\xff\x00\x03\x00\x00", start("a", "b")+"p\x7f\xff\xff\xff", start("a", "b")+msg('p', "x\x00")+"Q\x00\x00\x00\x00")
}

func FuzzServe(f *testing.F) {
	in := start("postgres", "postgres") + msg('p', "x\x00")
	for _, s := range []string{msg('Q', "select 1; table pg_database\x00"), msg('P', "\x00select $1::int\x00\x00\x00") + msg('D', "S\x00") + msg('B', "\x00\x00\x00\x00\x00\x01\x00\x00\x00\x011\x00\x00") + msg('E', "\x00\x00\x00\x00\x00") + msg('S', ""), msg('Q', "copy (select 1) to stdout\x00") + msg('C', "Sx\x00")} {
		f.Add([]byte(in + s))
	}
	d, _, stop := testkit.Deps()
	f.Cleanup(stop)
	f.Fuzz(func(t *testing.T, b []byte) {
		if strings.Contains(strings.ToLower(string(b)), "sleep") {
			return
		}
		s, _ := New(d)
		wiretest.Script(t, s.(svc.Service), b)
	})
}
