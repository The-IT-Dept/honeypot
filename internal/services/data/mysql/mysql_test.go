package mysql

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"net"
	"slices"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/net/wire/wiretest"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/world"
)

// client is just enough of a MySQL client.
type client struct {
	*wiretest.Client
	seq byte
}

// app is the database of the machine that the tests have.
var app = func() string {
	d, _, stop := testkit.Deps()
	defer stop()
	return world.AppDB(d.Machine)
}()

func (c *client) recv() []byte {
	h := c.Read(4)
	c.seq = h[3] + 1
	return c.Read(int(h[0]) | int(h[1])<<8 | int(h[2])<<16)
}

func (c *client) send(b []byte) {
	c.Send(string(append([]byte{byte(len(b)), byte(len(b) >> 8), byte(len(b) >> 16), c.seq}, b...)))
	c.seq++
}

func (c *client) cmd(b string) { c.seq = 0; c.send([]byte(b)) }

const caps = capProtocol41 | capSecure | capPluginAuth | capAttrs | capConnectDB

func hello(caps uint32, user, plugin string, auth []byte) []byte {
	b := binary.LittleEndian.AppendUint32(nil, caps)
	b = append(b, 0, 0, 0, 1, 0x2d)
	b = append(b, make([]byte, 23)...)
	b = append(append(b, user...), 0, byte(len(auth)))
	b = append(append(b, auth...), app+"\x00"...)
	b = append(append(b, plugin...), 0)
	return append(b, 22, 12, '_', 'c', 'l', 'i', 'e', 'n', 't', '_', 'n', 'a', 'm', 'e', 8, 't', 'e', 's', 't', 't', 'e', 's', 't')
}

func dial(t *testing.T, s any) (*client, []byte) {
	c := &client{Client: wiretest.Dial(t, s, "mysql")}
	g := c.recv()
	v := bytes.IndexByte(g, 0)
	if !strings.HasPrefix(string(g[1:v]), "8.0.") {
		t.Fatalf("version %q", g[1:v])
	}
	return c, append(bytes.Clone(g[v+5:v+13]), g[len(g)-35:len(g)-23]...)
}

// login gets in with the RSA exchange, which PyMySQL and Go's driver do without being asked.
func login(t *testing.T, s any, extra uint32, user, password string) *client {
	c, salt := dial(t, s)
	c.send(hello(caps|extra, user, sha2Password, caching(password, salt)))
	if b := c.recv(); !bytes.Equal(b, []byte{1, 4}) {
		t.Fatalf("not asked for the full password: %x", b)
	}
	c.send([]byte{2})
	p, _ := pem.Decode(c.recv()[1:])
	k, err := x509.ParsePKIXPublicKey(p.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	plain := append([]byte(password), 0)
	for i := range plain {
		plain[i] ^= salt[i%20]
	}
	enc, err := rsa.EncryptOAEP(sha1.New(), rand.Reader, k.(*rsa.PublicKey), plain, nil)
	if err != nil {
		t.Fatal(err)
	}
	c.send(enc)
	if b := c.recv(); b[0] != 0 {
		t.Fatalf("not let in: %q", b)
	}
	return c
}

func TestPasswordInClear(t *testing.T) {
	c := login(t, wiretest.Make(t, New), 0, "root", "correct horse")
	e := wiretest.Login(t, c.End(), "root", "correct horse")
	if e.Data["accepted"] != true || e.Data["attributes"].(map[string]string)["_client_name"] != "testtest" || e.Data["database"] != app {
		t.Errorf("login %+v", e.Data)
	}
}

func TestPasswordOverTLS(t *testing.T) {
	c, _ := dial(t, wiretest.Make(t, New))
	req := hello(caps|capSSL, "", "", nil)[:32]
	c.send(req)
	plain := c.Conn
	tc := tls.Client(plain, &tls.Config{InsecureSkipVerify: true})
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	c.Conn = net.Conn(tc)
	c.send(hello(caps|capSSL, "admin", sha2Password, make([]byte, 32)))
	if b := c.recv(); !bytes.Equal(b, []byte{1, 4}) {
		t.Fatalf("got %x", b)
	}
	c.send([]byte("s3cret\x00"))
	if b := c.recv(); b[0] != 0 {
		t.Fatalf("got %q", b)
	}
	wiretest.Login(t, c.End(), "admin", "s3cret")
}

func TestOldClient(t *testing.T) {
	s := wiretest.Make(t, New)
	c, salt := dial(t, s) // a common password is known from its hash alone
	c.send(hello(caps, "root", nativePassword, native("P@ssw0rd", salt)))
	if b := c.recv(); b[0] != 0 {
		t.Fatalf("got %x", b)
	}
	wiretest.Login(t, c.End(), "root", "P@ssw0rd")

	s = wiretest.Make(t, New)
	c, salt = dial(t, s) // any other is asked for, and one that hangs up on that...
	c.send(hello(caps, "root", nativePassword, native("Zx9!unusual", salt)))
	if b := c.recv(); b[0] != 0xfe || !strings.HasPrefix(string(b[1:]), sha2Password) {
		t.Fatalf("no switch: %x", b)
	}
	if e := wiretest.Login(t, c.End(), "root", ""); e.Data["note"] != "sent, not readable" || e.Data["hash"] == nil {
		t.Errorf("%+v", e.Data)
	}
	c, salt = dial(t, s) // ...gets in the next time
	c.send(hello(caps, "root", nativePassword, native("Zx9!unusual", salt)))
	if b := c.recv(); b[0] != 0 {
		t.Fatalf("got %x", b)
	}
	c.End()
}

func (c *client) rows(sql string) (out []string) {
	c.cmd("\x03" + sql)
	n := int(c.recv()[0])
	for range n {
		c.recv()
	}
	if b := c.recv(); b[0] != 0xfe {
		c.T.Fatalf("no EOF after the columns: %x", b)
	}
	for {
		b := c.recv()
		if b[0] == 0xfe && len(b) < 9 {
			return out
		}
		out = append(out, string(b))
	}
}

func TestQueries(t *testing.T) {
	c := login(t, wiretest.Make(t, New), 0, "root", "x")
	if r := c.rows("select @@version_comment limit 1"); len(r) != 1 || r[0] != "\x08(Ubuntu)" {
		t.Errorf("%q", r)
	}
	if r := c.rows("show databases"); len(r) != 6 || !slices.Contains(r, "\x09"+app) {
		t.Errorf("%q", r)
	}
	if r := c.rows("select * from api_keys limit 7"); len(r) != 7 {
		t.Errorf("%d rows", len(r))
	}
	c.cmd("\x03drop database " + app + "; select 1")
	if b := c.recv(); b[0] != 0 || b[3]&moreResults == 0 {
		t.Errorf("a first result that does not announce the second: %x", b)
	}
	for range 5 {
		c.recv()
	}
	c.cmd("\x03selec 1")
	if b := c.recv(); b[0] != 0xff || binary.LittleEndian.Uint16(b[1:]) != 1064 || !strings.HasPrefix(string(b[3:]), "#42000You have an error in your SQL syntax") {
		t.Errorf("%q", b)
	}
	c.cmd("\x03/*M!100100 SET note_verbosity=0 */;") // MariaDB's mysqldump, for which MySQL's server sees a comment
	if b := c.recv(); b[0] != 0 {
		t.Errorf("a comment alone: %q", b)
	}
	c.cmd("\x0e")
	if b := c.recv(); b[0] != 0 {
		t.Errorf("ping %x", b)
	}
	c.cmd("\x16select ? + 1, 'a'") // prepared, as Go's driver does
	p := c.recv()
	if p[0] != 0 || p[5] != 2 || p[7] != 1 {
		t.Fatalf("prepare %x", p)
	}
	for range 5 {
		c.recv()
	}
	c.cmd("\x17" + string(p[1:5]) + "\x00\x01\x00\x00\x00" + "\x00\x01\x08\x00" + "\x29\x00\x00\x00\x00\x00\x00\x00")
	for range 4 {
		c.recv()
	}
	if b := c.recv(); string(b) != "\x00\x00\x2a\x00\x00\x00\x00\x00\x00\x00\x01a" {
		t.Errorf("row %q", b)
	}
	c.recv()
	ev := c.End()
	wiretest.Find(t, ev, event.Command, func(e event.Event) bool { return e.Command == "drop database "+app+"; select 1" })
}

// A user made here is let in later, and no other password of his is.
func TestAccounts(t *testing.T) {
	s := wiretest.Make(t, New)
	c := login(t, s, 0, "root", "x")
	c.cmd("\x03create user 'back'@'%' identified by 'door'")
	if b := c.recv(); b[0] != 0 {
		t.Fatalf("%q", b)
	}
	c.cmd("\x03create table " + app + ".n (id int auto_increment primary key, v text)")
	c.recv()
	c.cmd("\x03insert into " + app + ".n(v) values ('a')")
	if b := c.recv(); string(b[:3]) != "\x00\x01\x01" {
		t.Errorf("no insert id: %x", b)
	}
	c.cmd("\x03begin")
	if b := c.recv(); b[3]&1 == 0 {
		t.Errorf("no transaction: %x", b)
	}
	c.End()
	for _, pass := range []string{"door", "window"} {
		c, _ := dial(t, s)
		c.send(hello(caps, "back", clearPassword, append([]byte(pass), 0)))
		b := c.recv()
		if want := pass == "door"; want != (b[0] == 0) || !want && string(b[3:]) != "#28000Access denied for user 'back'@'127.0.0.1' (using password: YES)" {
			t.Errorf("%s: %q", pass, b)
		}
		c.End()
	}
}

func TestDeprecatedEOFAndAttributes(t *testing.T) {
	c := login(t, wiretest.Make(t, New), capDeprecEOF|capQueryAttrs, "root", "x")
	c.cmd("\x03\x00\x01select 'ok'")
	var got []string
	for range 4 {
		got = append(got, string(c.recv()))
	}
	if got[0] != "\x01" || got[2] != "\x02ok" || got[3] != "\xfe\x00\x00\x02\x00\x00\x00" {
		t.Errorf("%q", got)
	}
	wiretest.Find(t, c.End(), event.Command, func(e event.Event) bool { return e.Command == "select 'ok'" })
}

func TestJunk(t *testing.T) {
	wiretest.Junk(t, wiretest.Make(t, New), "\xff\xff\xff\x01", "\x20\x00\x00\x01"+strings.Repeat("\x00", 32), "\x05\x00\x00\x01\x85\xa6\x03\x00\x00", string([]byte{40, 0, 0, 1})+string(hello(caps, "r", "", nil)[:40]))
}

func FuzzServe(f *testing.F) {
	one := func(seq byte, b []byte) []byte { return append([]byte{byte(len(b)), byte(len(b) >> 8), 0, seq}, b...) }
	in := one(1, hello(caps, "root", clearPassword, []byte("pw\x00")))
	for _, q := range []string{"\x03select * from users limit 1", "\x16select ?", "\x17\x01\x00\x00\x00\x00\x01\x00\x00\x00\x00\x01\xfd\x00\x01a", "\x04users\x00", "\x11a\x00\x00", "\x02billing"} {
		f.Add(bytes.Join([][]byte{in, one(0, []byte(q))}, nil))
	}
	f.Add(one(1, hello(caps, "root", nativePassword, make([]byte, 20))))
	d, _, stop := testkit.Deps()
	f.Cleanup(stop)
	f.Fuzz(func(t *testing.T, b []byte) {
		if l := strings.ToLower(string(b)); strings.Contains(l, "sleep") || strings.Contains(l, "bench") {
			return
		}
		s, _ := New(d)
		wiretest.Script(t, s.(svc.Service), b)
	})
}
