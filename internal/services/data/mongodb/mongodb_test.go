package mongodb

import (
	"bytes"
	"crypto/pbkdf2"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"strconv"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/services/net/wire/wiretest"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit"
)

func head(op uint32, body []byte) string {
	b := binary.LittleEndian.AppendUint32(nil, uint32(16+len(body)))
	b = append(b, 7, 0, 0, 0, 0, 0, 0, 0)
	return string(append(binary.LittleEndian.AppendUint32(b, op), body...))
}

func command(d doc) string { return head(opMsg, d.append([]byte{0, 0, 0, 0, 0})) }

type client struct{ *wiretest.Client }

func (c client) do(d doc) doc {
	c.T.Helper()
	c.Send(command(append(d, field{"$db", "gateway"})))
	return c.recv(5)
}

func (c client) recv(skip int) doc {
	c.T.Helper()
	h := c.Read(16)
	b := c.Read(int(binary.LittleEndian.Uint32(h)) - 16)
	d, rest, err := decode(b[skip:])
	if err != nil || len(rest) > 0 {
		c.T.Fatalf("a reply that does not decode: %v", err)
	}
	return d
}

func TestHello(t *testing.T) {
	c := client{wiretest.Dial(t, wiretest.Make(t, New), "mongodb")}
	q := append([]byte{0, 0, 0, 0}, "admin.$cmd\x00\x00\x00\x00\x00\xff\xff\xff\xff"...)
	c.Send(head(opQuery, doc{{"isMaster", 1}, {"client", doc{{"driver", doc{{"name", "nodejs|mongosh"}, {"version", "6.1"}}}}}}.append(q)))
	d := c.recv(20)
	if d[0].k != "helloOk" || d.get("ismaster") != true || d.get("maxWireVersion") != int32(21) || d.get("ok") != 1.0 {
		t.Errorf("legacy hello %s", d)
	}
	if d := c.do(doc{{"hello", 1}}); d[0].k != "isWritablePrimary" || d.get("ismaster") != nil {
		t.Errorf("hello %s", d)
	}
	if d := c.do(doc{{"buildInfo", 1}}); d.str("version") != version {
		t.Errorf("buildInfo %s", d)
	}
	if d := c.do(doc{{"nonsense", 1}}); d.get("code") != int32(59) || d.str("errmsg") != "no such command: 'nonsense'" {
		t.Errorf("%s", d)
	}
	if e := wiretest.Find(t, c.End(), "client.hello", nil); e.Client != "nodejs|mongosh 6.1" {
		t.Errorf("client %q", e.Client)
	}
	c = client{wiretest.Dial(t, wiretest.Make(t, New), "mongodb")}
	c.Send("GET / HTTP/1.0\r\n\r\n")
	if got := c.All(); !strings.HasSuffix(got, "Content-Length: 85\r\n\r\nIt looks like you are trying to access MongoDB over HTTP on the native driver port.\r\n") {
		t.Errorf("HTTP: %q", got)
	}
	c.End()
}

func databases(d doc) (out []string) {
	for _, x := range d.get("databases").(array) {
		out = append(out, x.(doc).str("name"))
	}
	return out
}

// A whole ransom: look, sample, drop, leave a note. The note is there on the next visit.
func TestRansom(t *testing.T) {
	s := wiretest.Make(t, New)
	c := client{wiretest.Dial(t, s, "mongodb")}
	if got := databases(c.do(doc{{"listDatabases", 1}})); strings.Join(got, " ") != "admin billing config gateway local" {
		t.Fatalf("databases %v", got)
	}
	first := func(d doc) array { return d.get("cursor").(doc).get("firstBatch").(array) }
	if l := first(c.do(doc{{"listCollections", 1}, {"nameOnly", true}})); len(l) != 3 {
		t.Errorf("%d collections", len(l))
	}
	l := first(c.do(doc{{"find", "users"}, {"filter", doc{{"id", doc{{"$gt", 3}}}}}, {"limit", 5}}))
	if len(l) != 5 || !strings.HasSuffix(l[0].(doc).str("email"), "@example.com") || l[0].(doc).get("id") != int32(4) {
		t.Errorf("sample %v", l)
	}
	if n := first(c.do(doc{{"aggregate", "users"}, {"pipeline", array{doc{{"$match", doc{}}}, doc{{"$group", doc{{"_id", 1}, {"n", doc{{"$sum", 1}}}}}}}}, {"cursor", doc{}}})); len(n) != 1 || n[0].(doc).get("n").(int32) < 100 {
		t.Errorf("count %v", n)
	}
	if d := c.do(doc{{"dropDatabase", 1}}); d.str("dropped") != "gateway" {
		t.Errorf("drop %s", d)
	}
	note := doc{{"content", "All your data is backed up. You must pay 0.0058 BTC to bc1qexampleexampleexampleexample"}}
	seq := note.append(append([]byte{0, 0, 0, 0}, "documents\x00"...)) // as drivers send bulk inserts
	binary.LittleEndian.PutUint32(seq, uint32(len(seq)))
	body := doc{{"insert", "README"}, {"$db", "READ__ME_TO_RECOVER_YOUR_DATA"}}.append([]byte{0, 0, 0, 0, 0})
	c.Send(head(opMsg, append(append(body, 1), seq...)))
	if d := c.recv(5); d.get("n") != int32(1) {
		t.Errorf("insert %s", d)
	}
	ev := c.End()
	if e := wiretest.Find(t, ev, "ransom.note", nil); !strings.Contains(e.Data["text"].(string), "0.0058 BTC") {
		t.Errorf("%+v", e.Data)
	}
	c = client{wiretest.Dial(t, s, "mongodb")}
	if got := databases(c.do(doc{{"listDatabases", 1}})); strings.Join(got, " ") != "READ__ME_TO_RECOVER_YOUR_DATA admin billing config local" {
		t.Errorf("the next visit sees %v", got)
	}
	c.End()
}

func auth(c client, user, password string) doc {
	first := "n=" + user + ",r=abcdef"
	d := c.do(doc{{"saslStart", 1}, {"mechanism", "SCRAM-SHA-256"}, {"payload", []byte("n,," + first)}})
	server := string(d.get("payload").([]byte))
	a := attrs(server)
	salt, _ := base64.StdEncoding.DecodeString(a["s"])
	n, _ := strconv.Atoi(a["i"])
	k, _ := pbkdf2.Key(sha256.New, password, salt, n, 32)
	last := "c=biws,r=" + a["r"]
	msg := first + "," + server + "," + last
	ck := mac(k, "Client Key")
	stored := sha256.Sum256(ck)
	p := make([]byte, 32)
	subtle.XORBytes(p, ck, mac(stored[:], msg))
	d = c.do(doc{{"saslContinue", 1}, {"conversationId", 1}, {"payload", []byte(last + ",p=" + base64.StdEncoding.EncodeToString(p))}})
	if b, _ := d.get("payload").([]byte); d.get("ok") == 1.0 && string(b) != "v="+base64.StdEncoding.EncodeToString(mac(mac(k, "Server Key"), msg)) {
		c.T.Errorf("the server's proof is wrong: %s", d)
	}
	return d
}

func TestScram(t *testing.T) {
	c := client{wiretest.Dial(t, wiretest.Make(t, New), "mongodb")}
	if d := auth(c, "admin", "123456"); d.get("ok") != 1.0 {
		t.Errorf("a common password was refused: %s", d)
	}
	if d := auth(c, "root", "not in any list"); d.get("code") != int32(18) {
		t.Errorf("%s", d)
	}
	ev := c.End()
	wiretest.Login(t, ev, "admin", "123456")
	if e := wiretest.Login(t, ev, "root", ""); e.Data["note"] != "sent, not readable" || e.Data["accepted"] != false {
		t.Errorf("%+v", e.Data)
	}
}

func TestJunk(t *testing.T) {
	deep := []byte{5, 0, 0, 0, 0}
	for range 200 {
		deep = append(append([]byte{0, 0, 0, 0, 3, 'a', 0}, deep...), 0)
		binary.LittleEndian.PutUint32(deep, uint32(len(deep)))
	}
	wiretest.Junk(t, wiretest.Make(t, New), head(opMsg, append([]byte{0, 0, 0, 0, 0}, deep...)), "\xff\xff\xff\x7f\x00\x00\x00\x00\x00\x00\x00\x00\xdd\x07\x00\x00", head(opMsg, []byte{0, 0, 0, 0, 1, 255, 255, 255, 127}), head(opQuery, []byte{0, 0, 0, 0}), head(opZip, []byte("x")),
		command(doc{{"find", "users"}, {"skip", -1e300}, {"limit", 1e300}}), command(doc{{"aggregate", 1}, {"pipeline", array{doc{{"$limit", -5}}, doc{{"$skip", 1e300}}, 3, doc{}}}}))
}

func FuzzDecode(f *testing.F) {
	f.Add(doc{{"a", 1}, {"b", "x"}, {"c", array{1.5, nil, true}}, {"d", doc{{"e", []byte("z")}}}, {"r", raw{0x0b, []byte("a\x00i\x00")}}}.append(nil))
	f.Fuzz(func(t *testing.T, b []byte) {
		d, _, err := decode(b)
		if err != nil {
			return
		}
		_ = d.String()
		again, rest, err := decode(d.append(nil))
		if err != nil || len(rest) > 0 || !bytes.Equal(again.append(nil), d.append(nil)) {
			t.Fatalf("does not survive a round trip: %v", err)
		}
	})
}

func FuzzServe(f *testing.F) {
	for _, d := range []doc{{{"find", "users"}, {"filter", doc{{"$or", array{doc{{"id", 1}}}}}}, {"$db", "gateway"}}, {{"insert", "x"}, {"documents", array{doc{{"a", "b"}}}}, {"$db", "y"}}, {{"delete", "users"}, {"deletes", array{doc{{"q", doc{}}}}}, {"$db", "gateway"}},
		{{"saslStart", 1}, {"mechanism", "SCRAM-SHA-256"}, {"payload", []byte("n,,n=a,r=b")}, {"$db", "admin"}}, {{"dropDatabase", 1}, {"$db", "billing"}}, {{"aggregate", "users"}, {"pipeline", array{doc{{"$count", "n"}}}}, {"$db", "gateway"}}} {
		f.Add([]byte(command(d)))
	}
	d, _, stop := testkit.Deps()
	f.Cleanup(stop)
	f.Fuzz(func(t *testing.T, b []byte) {
		s, _ := New(d)
		wiretest.Script(t, s.(svc.Service), b)
	})
}
