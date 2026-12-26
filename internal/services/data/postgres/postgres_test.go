package postgres

import (
	"encoding/binary"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/net/wire/wiretest"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/world"
)

// app is the database of the machine that the tests have.
var app = func() string {
	d, _, stop := testkit.Deps()
	defer stop()
	return world.AppDB(d.Machine)
}()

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
	c.Ask(start("postgres", app), "R\x00\x00\x00\x08\x00\x00\x00\x03")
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
	if e := wiretest.Login(t, ev, "postgres", "hunter2"); e.Data["database"] != app {
		t.Errorf("%+v", e.Data)
	}
	wiretest.Find(t, ev, event.Command, func(e event.Event) bool { return e.Data["via"] == "COPY PROGRAM" })
}

func TestExtended(t *testing.T) {
	c := login(t, wiretest.Make(t, New), "x")
	c.Send(msg('P', "s\x00select id, kind from jobs where id >= $1 limit 1\x00\x00\x01\x00\x00\x00\x17") + msg('D', "Ss\x00") + msg('S', ""))
	if k, _, _ := c.until(); k != "1tTZ" {
		t.Errorf("parse and describe: %s", k)
	}
	bind := msg('B', "\x00s\x00\x00\x01\x00\x01\x00\x01\x00\x00\x00\x04\x00\x00\x00\x07\x00\x01\x00\x01")
	c.Send(bind + msg('D', "P\x00") + msg('E', "\x00\x00\x00\x00\x00") + msg('S', ""))
	if k, rows, _ := c.until(); k != "2TDCZ" || len(rows) != 1 || !strings.HasPrefix(rows[0], "\x00\x02\x00\x00\x00") {
		t.Errorf("%s %q", k, rows)
	}
	c.Send(msg('E', "gone\x00\x00\x00\x00\x00") + msg('P', "\x00select 1\x00\x00\x00") + msg('S', "")) // an error skips to Sync
	if k, _, _ := c.until(); k != "EZ" {
		t.Errorf("after an error: %s", k)
	}
	c.End()
}

// What a client of libpq does with a large object: it asks for the functions' numbers and calls them by those.
func TestFunctionCalls(t *testing.T) {
	c := login(t, wiretest.Make(t, New), "x")
	c.Send(msg('Q', "select count(*) from pg_catalog.pg_proc where proname in ('lo_open','lo_close','lo_creat','lo_unlink','lo_lseek','lo_tell','loread','lowrite') and pronamespace = (select oid from pg_catalog.pg_namespace where nspname = 'pg_catalog'); begin\x00"))
	if k, rows, _ := c.until(); k != "TDCCZ" || !strings.HasSuffix(rows[0], "8") {
		t.Fatalf("%s %q", k, rows)
	}
	u32 := func(n uint32) string { return string(binary.BigEndian.AppendUint32(nil, n)) }
	call := func(id uint32, args ...string) string {
		b := u32(id) + "\x00\x01\x00\x01\x00" + string(rune(len(args)))
		for _, a := range args {
			b += u32(uint32(len(a))) + a
		}
		c.Send(msg('F', b+"\x00\x01"))
		k, v := c.recv()
		if z, _ := c.recv(); z != 'Z' {
			t.Fatalf("%d gave %c, %c", id, k, z)
		}
		return string(k) + v
	}
	lib := "\x7fELF\x00\xff\xfe"
	oid := call(957, u32(0x60000))
	if len(oid) != 9 || oid[0] != 'V' {
		t.Fatalf("lo_creat gave %q", oid)
	}
	oid = oid[5:]
	fd := u32(0)
	for _, x := range [][2]string{{call(952, oid, u32(0x60000)), "V" + u32(4) + fd}, {call(955, fd, lib), "V" + u32(4) + u32(uint32(len(lib)))}, {call(956, fd, u32(0), u32(0)), "V" + u32(4) + u32(0)},
		{call(954, fd, u32(100)), "V" + u32(uint32(len(lib))) + lib}, {call(953, fd), "V" + u32(4) + u32(0)}} {
		if x[0] != x[1] {
			t.Errorf("got %q, want %q", x[0], x[1])
		}
	}
	c.Send(msg('Q', "commit; select data from pg_largeobject\x00"))
	if k, rows, _ := c.until(); k != "CTDCZ" || rows[0] != "\x00\x01"+u32(16)+`\x7f454c4600fffe` {
		t.Errorf("%s %q", k, rows)
	}
	c.Send(msg('Q', "selec\x00"))
	if _, _, last := c.until(); !strings.Contains(last, "syntax error at or near \"selec\"\x00P1\x00") {
		t.Errorf("no position: %q", last)
	}
	c.End()
}

// A password changed here holds here, and a wrong one is refused in the server's words.
func TestAccounts(t *testing.T) {
	s := wiretest.Make(t, New)
	c := login(t, s, "x")
	c.Send(msg('Q', "alter user postgres with password 'mine'; create user back superuser password 'door'\x00"))
	c.until()
	c.End()
	try := func(user, pass string) byte {
		c := client{wiretest.Dial(t, s, "postgres")}
		c.Ask(start(user, "postgres"), "R\x00\x00\x00\x08\x00\x00\x00\x03")
		c.Send(msg('p', pass+"\x00"))
		k, b := c.recv()
		if k == 'E' && b != "SFATAL\x00VFATAL\x00C28P01\x00Mpassword authentication failed for user \""+user+"\"\x00\x00" {
			t.Errorf("the refusal says %q", b)
		}
		c.End()
		return k
	}
	for _, x := range []struct {
		user, pass string
		want       byte
	}{{"postgres", "x", 'E'}, {"postgres", "mine", 'R'}, {"back", "door", 'R'}, {"back", "no", 'E'}} {
		if got := try(x.user, x.pass); got != x.want {
			t.Errorf("%s with %s: %c", x.user, x.pass, got)
		}
	}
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
	for _, s := range []string{msg('Q', "select 1; table pg_database\x00"), msg('P', "\x00select $1::int\x00\x00\x00") + msg('D', "S\x00") + msg('B', "\x00\x00\x00\x00\x00\x01\x00\x00\x00\x011\x00\x00") + msg('E', "\x00\x00\x00\x00\x00") + msg('S', ""), msg('Q', "copy (select 1) to stdout\x00") + msg('C', "Sx\x00"),
		msg('F', "\x00\x00\x03\xbd\x00\x01\x00\x01\x00\x01\x00\x00\x00\x04\x00\x06\x00\x00\x00\x01"), msg('Q', "copy (select 1) from stdin with csv\x00") + msg('d', "1,2\n") + msg('c', "")} {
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

// The proxy's settings say where its database is, and with which password. It is there, with the keys that its API lists.
func TestTheProxysDatabase(t *testing.T) {
	d, _, stop := testkit.Deps()
	defer stop()
	first := d.Machine
	d.Machine = world.Neighbour(first, world.Peers(first)[world.Head].IP)
	s, err := New(d)
	if err != nil {
		t.Fatal(err)
	}
	c := client{wiretest.Dial(t, s, "postgres")}
	c.Ask(start("litellm", "litellm"), "R\x00\x00\x00\x08\x00\x00\x00\x03")
	c.Send(msg('p', world.ProxyDB(first)+"\x00"))
	if k, _, _ := c.until(); !strings.HasSuffix(k, "KZ") {
		t.Fatalf("after the password: %s", k)
	}
	c.Send(msg('Q', `select current_database(), token from "LiteLLM_VerificationToken"`+"\x00"))
	_, rows, last := c.until()
	if len(rows) != 2 || !strings.Contains(rows[0], "litellm") || !strings.Contains(rows[0], world.ProxyKey(first, 1)) {
		t.Errorf("%q %q", rows, last)
	}
}
