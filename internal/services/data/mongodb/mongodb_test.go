package mongodb

import (
	"bytes"
	"crypto/md5"
	"crypto/pbkdf2"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/services/net/wire/wiretest"
	"github.com/the-it-dept/honeypot/internal/story"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit"
)

func head(op uint32, body []byte) string {
	b := binary.LittleEndian.AppendUint32(nil, uint32(16+len(body)))
	b = append(b, 7, 0, 0, 0, 0, 0, 0, 0)
	return string(append(binary.LittleEndian.AppendUint32(b, op), body...))
}

func command(d doc) string { return head(opMsg, d.append([]byte{0, 0, 0, 0, 0})) }

type client struct {
	*wiretest.Client
	db string
}

func (c client) do(d doc) doc { c.T.Helper(); return c.in(c.db, d) }

func (c client) in(db string, d doc) doc {
	c.T.Helper()
	c.Send(command(append(d, field{"$db", db})))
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
	c := client{wiretest.Dial(t, wiretest.Make(t, New), "mongodb"), "x"}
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
	c = client{wiretest.Dial(t, wiretest.Make(t, New), "mongodb"), "x"}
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

func first(d doc) array {
	c, _ := d.get("cursor").(doc)
	l, _ := c.get("firstBatch").(array)
	return l
}

// A whole ransom: look, sample, drop, leave a note. The note is there on the next visit.
func TestRansom(t *testing.T) {
	d, _, stop := testkit.Deps()
	defer stop()
	st := d.Machine.Story
	chats, docs := st.Name(story.Database, "chats"), st.Name(story.Database, "documents")
	sv, err := New(d)
	if err != nil {
		t.Fatal(err)
	}
	s := sv.(svc.Service)
	c := client{wiretest.Dial(t, s, "mongodb"), chats}
	want := []string{"admin", "config", "local", chats, docs}
	slices.Sort(want)
	if got := databases(c.in("admin", doc{{"listDatabases", 1}})); !slices.Equal(got, want) {
		t.Fatalf("databases %v, not %v", got, want)
	}
	if e := c.do(doc{{"listDatabases", 1}}); e.str("errmsg") != "listDatabases may only be run against the admin database." {
		t.Errorf("%s", e)
	}
	table := first(c.do(doc{{"listCollections", 1}, {"nameOnly", true}, {"filter", doc{{"name", doc{{"$ne", "feedback"}}}}}}))[0].(doc).str("name")
	l := first(c.do(doc{{"find", table}, {"filter", doc{{"messages.0.role", "user"}}}, {"limit", 5}}))
	if len(l) != 5 || !strings.HasSuffix(l[0].(doc).str("user"), "@"+st.Domain) {
		t.Errorf("sample %v", l)
	}
	if n := first(c.do(doc{{"aggregate", table}, {"pipeline", array{doc{{"$match", doc{}}}, doc{{"$group", doc{{"_id", 1}, {"n", doc{{"$sum", 1}}}}}}}}, {"cursor", doc{}}})); len(n) != 1 || n[0].(doc).get("n").(int32) < 50 {
		t.Errorf("count %v", n)
	}
	if d := c.do(doc{{"dropDatabase", 1}}); d.str("dropped") != chats {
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
	c = client{wiretest.Dial(t, s, "mongodb"), chats}
	want = append([]string{"READ__ME_TO_RECOVER_YOUR_DATA"}, slices.DeleteFunc(want, func(n string) bool { return n == chats })...)
	if got := databases(c.in("admin", doc{{"listDatabases", 1}})); !slices.Equal(got, want) {
		t.Errorf("the next visit sees %v", got)
	}
	c.End()
}

// Each of these is a command and what a real mongod 7.0.50 said to it, one after the other.
func TestLikeTheRealOne(t *testing.T) {
	c := client{wiretest.Dial(t, wiretest.Make(t, New), "mongodb"), "t1"}
	up := func(q, u doc, more ...field) doc {
		return doc{{"update", "c"}, {"updates", array{append(doc{{"q", q}, {"u", u}}, more...)}}}
	}
	werr := func(code int, msg string) string {
		return fmt.Sprintf(`{n: 0, writeErrors: [{index: 0, code: %d, errmsg: %s}], nModified: 0, ok: 1}`, code, strconv.Quote(msg))
	}
	one := func(id int) doc { return doc{{"_id", id}} }
	for _, x := range []struct {
		cmd  doc
		want string
	}{
		{doc{{"insert", "c"}, {"documents", array{doc{{"_id", 1}, {"a", 1}, {"b", doc{{"c", "x"}}}, {"t", array{"p", "q"}}}, doc{{"_id", 2}, {"a", 5}}, doc{{"_id", 3}, {"a", "z"}}}}}, `{n: 3, ok: 1}`},
		{doc{{"insert", "c"}, {"documents", array{one(1), one(9)}}}, `{n: 0, writeErrors: [{index: 0, code: 11000, errmsg: "E11000 duplicate key error collection: t1.c index: _id_ dup key: { _id: 1 }", keyPattern: {_id: 1}, keyValue: {_id: 1}}], ok: 1}`},
		{up(one(1), doc{{"$set", doc{{"a", 1}}}}), `{n: 1, nModified: 0, ok: 1}`},
		{up(one(1), doc{{"$set", doc{{"a", 2}}}}), `{n: 1, nModified: 1, ok: 1}`},
		{up(one(77), doc{{"$set", doc{{"a", 2}}}}, field{"upsert", true}), `{n: 1, upserted: [{index: 0, _id: 77}], nModified: 0, ok: 1}`},
		{up(one(1), doc{{"$foo", doc{{"a", 1}}}}), werr(9, "Unknown modifier: $foo. Expected a valid update modifier or pipeline-style update specified as an array")},
		{up(doc{}, doc{{"b", 1}}, field{"multi", true}), werr(9, "multi update is not supported for replacement-style update")},
		{up(one(3), doc{{"$inc", doc{{"a", 1}}}}), werr(14, "Cannot apply $inc to a value of non-numeric type. {_id: 3} has the field 'a' of non-numeric type string")},
		{up(one(3), doc{{"$push", doc{{"a", 1}}}}), werr(2, "The field 'a' must be an array but is of type string in document {_id: 3}")},
		{up(one(3), doc{{"$set", doc{{"_id", 1}}}}), werr(66, "Performing an update on the path '_id' would modify the immutable field '_id'")},
		{up(one(3), doc{{"$set", doc{{"a", doc{{"b", 1}}}, {"a.b", 2}}}}), werr(40, "Updating the path 'a.b' would create a conflict at 'a'")},
		{up(one(3), doc{{"$set", doc{{"a.b", 2}}}}), werr(28, `Cannot create field 'b' in element {a: "z"}`)},
		{doc{{"findAndModify", "c"}, {"query", one(2)}, {"update", doc{{"$inc", doc{{"a", 1}}}}}, {"new", true}}, `{lastErrorObject: {n: 1, updatedExisting: true}, value: {_id: 2, a: 6}, ok: 1}`},
		{doc{{"findAndModify", "c"}, {"query", one(222)}, {"update", doc{{"$inc", doc{{"a", 1}}}}}}, `{lastErrorObject: {n: 0, updatedExisting: false}, value: null, ok: 1}`},
		{doc{{"findAndModify", "c"}, {"query", one(77)}, {"remove", true}}, `{lastErrorObject: {n: 1}, value: {_id: 77, a: 2}, ok: 1}`},
		{doc{{"distinct", "c"}, {"key", "a"}}, `{values: [2, 6, "z"], ok: 1}`},
		{doc{{"distinct", "c"}, {"key", "t"}}, `{values: ["p", "q"], ok: 1}`},
		{doc{{"find", "c"}, {"filter", doc{{"$foo", 1}}}}, "{ok: 0, errmsg: \"unknown top level operator: $foo. If you have a field name that starts with a '$' symbol, consider using $getField or $setField.\", code: 2, codeName: \"BadValue\"}"},
		{doc{{"find", "c"}, {"filter", doc{{"a", doc{{"$foo", 1}}}}}}, `{ok: 0, errmsg: "unknown operator: $foo", code: 2, codeName: "BadValue"}`},
		{doc{{"find", "c"}, {"filter", doc{{"a", doc{{"$regex", "("}}}}}}, `{ok: 0, errmsg: "Regular expression is invalid: missing closing parenthesis", code: 51091, codeName: "Location51091"}`},
		{doc{{"find", "c"}, {"sort", doc{{"a", -1}}}, {"projection", doc{{"a", 1}}}}, `{cursor: {firstBatch: [{_id: 3, a: "z"}, {_id: 2, a: 6}, {_id: 1, a: 2}], id: 0, ns: "t1.c"}, ok: 1}`},
		{doc{{"find", "c"}, {"filter", doc{{"$where", "this.a==2"}}}, {"projection", doc{{"b.c", 1}, {"_id", 0}}}}, `{cursor: {firstBatch: [{b: {c: "x"}}], id: 0, ns: "t1.c"}, ok: 1}`},
		{doc{{"find", "c"}, {"filter", doc{{"b.c", "x"}, {"t", "q"}, {"a", doc{{"$gt", 1}, {"$lt", 3}}}}}, {"projection", doc{{"t", 0}, {"b", 0}}}}, `{cursor: {firstBatch: [{_id: 1, a: 2}], id: 0, ns: "t1.c"}, ok: 1}`},
		{doc{{"find", "c"}, {"filter", doc{{"a", doc{{"$regex", "^nomatch"}}}}}}, `{cursor: {firstBatch: [], id: 0, ns: "t1.c"}, ok: 1}`},
		{doc{{"find", "c"}, {"projection", doc{{"a", 1}, {"b", 0}}}}, `{ok: 0, errmsg: "Cannot do exclusion on field b in inclusion projection", code: 31254, codeName: "Location31254"}`},
		{doc{{"getMore", int64(12345)}, {"collection", "c"}}, `{ok: 0, errmsg: "cursor id 12345 not found", code: 43, codeName: "CursorNotFound"}`},
		{doc{{"aggregate", "c"}, {"pipeline", array{doc{{"$group", doc{{"_id", nil}, {"n", doc{{"$sum", 1}}}, {"m", doc{{"$avg", "$a"}}}}}}}}, {"cursor", doc{}}}, `{cursor: {firstBatch: [{_id: null, n: 3, m: 4}], id: 0, ns: "t1.c"}, ok: 1}`},
		{doc{{"aggregate", "c"}, {"pipeline", array{doc{{"$out", "c2"}}}}, {"cursor", doc{}}}, `{cursor: {firstBatch: [], id: 0, ns: "t1.c"}, ok: 1}`},
		{doc{{"count", "c2"}}, `{n: 3, ok: 1}`},
		{doc{{"createIndexes", "c"}, {"indexes", array{doc{{"key", doc{{"a", 1}}}, {"name", "a_1"}}}}}, `{numIndexesBefore: 1, numIndexesAfter: 2, createdCollectionAutomatically: false, ok: 1}`},
		{doc{{"listIndexes", "c"}}, `{cursor: {id: 0, ns: "t1.c", firstBatch: [{v: 2, key: {_id: 1}, name: "_id_"}, {v: 2, key: {a: 1}, name: "a_1"}]}, ok: 1}`},
		{doc{{"dropIndexes", "c"}, {"index", "nope"}}, `{ok: 0, errmsg: "index not found with name [nope]", code: 27, codeName: "IndexNotFound"}`},
		{doc{{"delete", "c"}, {"deletes", array{doc{{"q", doc{}}, {"limit", 1}}}}}, `{n: 1, ok: 1}`},
		{doc{{"count", "c"}}, `{n: 2, ok: 1}`},
		{doc{{"drop", "c"}}, `{nIndexesWas: 2, ns: "t1.c", ok: 1}`},
		{doc{{"rolesInfo", "root"}}, `{roles: [{db: "t1", role: "root", roles: [], inheritedRoles: [], isBuiltin: true}], ok: 1}`},
		{doc{{"eval", "1"}}, `{ok: 0, errmsg: "no such command: 'eval'", code: 59, codeName: "CommandNotFound"}`},
	} {
		if got := c.do(x.cmd).String(); got != x.want {
			t.Errorf("%s\n got %s\nwant %s", x.cmd, got, x.want)
		}
	}
	for _, d := range []doc{{{"collStats", "c2"}}, {{"dbStats", 1}}} {
		if d := c.do(d); d.get("ok") != 1.0 {
			t.Errorf("%s", d)
		}
	}
	for _, d := range []doc{{{"top", 1}}, {{"currentOp", 1}}, {{"hostInfo", 1}}, {{"serverStatus", 1}}, {{"getParameter", "*"}}, {{"getLog", "startupWarnings"}}} {
		if d := c.in("admin", d); d.get("ok") != 1.0 || len(d) < 2 {
			t.Errorf("%s", d)
		}
	}
	c.End()
}

func TestCursor(t *testing.T) {
	c := client{wiretest.Dial(t, wiretest.Make(t, New), "mongodb"), "t1"}
	var l array
	for i := range 250 {
		l = append(l, doc{{"_id", i}})
	}
	c.do(doc{{"insert", "c"}, {"documents", l}})
	d := c.do(doc{{"find", "c"}})
	n, id := len(first(d)), d.get("cursor").(doc).get("id").(int64)
	if n != 101 || id == 0 {
		t.Fatalf("%d in the first batch, cursor %d", n, id)
	}
	d = c.do(doc{{"getMore", id}, {"collection", "c"}}).get("cursor").(doc)
	if m := d.get("nextBatch").(array); len(m) != 149 || d.get("id") != int64(0) {
		t.Errorf("%d in the next, cursor %v", len(m), d.get("id"))
	}
	c.End()
}

// A file that came through GridFS is kept in one piece, and what was made is there after a restart.
func TestGridFS(t *testing.T) {
	d, _, stop := testkit.Deps()
	defer stop()
	body := bytes.Repeat([]byte("\x7fELF miner "), 100_000)
	const part = 255 << 10
	s := wiretest.Restart(t, New, d, func(s any) {
		c := client{wiretest.Dial(t, s, "mongodb"), "x"}
		for n := 0; n*part < len(body); n++ {
			if d := c.do(doc{{"insert", "fs.chunks"}, {"documents", array{doc{{"_id", n}, {"files_id", 7}, {"n", n}, {"data", body[n*part : min(len(body), (n+1)*part)]}}}}}); d.get("n") != int32(1) {
				t.Fatalf("%s", d)
			}
		}
		c.do(doc{{"insert", "fs.files"}, {"documents", array{doc{{"_id", 7}, {"filename", "/tmp/kinsing"}, {"length", len(body)}}}}})
		c.in("admin", doc{{"createUser", "backdoor"}, {"pwd", "s3cret!"}, {"roles", array{"root"}}})
		ev := c.End()
		sum := sha256.Sum256(body)
		if e := wiretest.Find(t, ev, "persistence.file", nil); e.SHA256 != hex.EncodeToString(sum[:]) || e.Data["path"] != "/tmp/kinsing" {
			t.Errorf("kept %s of %d bytes: %+v", e.SHA256, e.Size, e.Data)
		}
	})
	c := client{wiretest.Dial(t, s, "mongodb"), "x"}
	if l := first(c.do(doc{{"find", "fs.chunks"}, {"sort", doc{{"n", -1}}}, {"limit", 1}})); len(l) != 1 || l[0].(doc).get("n") != int32(len(body)/part) {
		t.Errorf("after a restart: %d parts", len(l))
	}
	if d := c.in("admin", doc{{"usersInfo", "backdoor"}}); !strings.Contains(d.String(), `role: "root"`) || strings.Contains(d.String(), "s3cret") {
		t.Errorf("%s", d)
	}
	if d := auth(c, "SCRAM-SHA-256", "backdoor", "wrong"); d.get("code") != int32(18) {
		t.Errorf("its own user got in with a wrong password: %s", d)
	}
	if d := auth(c, "SCRAM-SHA-1", "backdoor", "s3cret!"); d.get("ok") != 1.0 {
		t.Errorf("its own user did not get in: %s", d)
	}
	c.End()
}

// A unique index and a view are what they were after a restart.
func TestDefinitionsAreKept(t *testing.T) {
	d, _, stop := testkit.Deps()
	defer stop()
	s := wiretest.Restart(t, New, d, func(s any) {
		c := client{wiretest.Dial(t, s, "mongodb"), "x"}
		c.do(doc{{"insert", "c"}, {"documents", array{doc{{"_id", 1}, {"a", 1}}, doc{{"_id", 2}, {"a", 2}}}}})
		c.do(doc{{"createIndexes", "c"}, {"indexes", array{doc{{"key", doc{{"a", 1}}}, {"name", "a_1"}, {"unique", true}}}}})
		c.do(doc{{"create", "v"}, {"viewOn", "c"}, {"pipeline", array{doc{{"$match", doc{{"a", 2}}}}}}})
		c.do(doc{{"create", "o"}, {"capped", true}, {"size", 4096}})
		c.End()
	})
	c := client{wiretest.Dial(t, s, "mongodb"), "x"}
	for _, x := range []struct {
		cmd  doc
		want string
	}{
		{doc{{"delete", "c"}, {"deletes", array{doc{{"q", doc{{"a", 1}}}, {"limit", 1}}}}}, "{n: 1, ok: 1}"},
		{doc{{"insert", "c"}, {"documents", array{doc{{"_id", 3}, {"a", 1}}, doc{{"_id", 4}, {"a", 2.0}}}}}, `{n: 1, writeErrors: [{index: 1, code: 11000, errmsg: "E11000 duplicate key error collection: x.c index: a_1 dup key: { a: 2 }", keyPattern: {a: 1}, keyValue: {a: 2}}], ok: 1}`},
		{doc{{"find", "v"}}, `{cursor: {firstBatch: [{_id: 2, a: 2}], id: 0, ns: "x.v"}, ok: 1}`},
		{doc{{"dropIndexes", "c"}, {"index", "a_1"}}, "{nIndexesWas: 2, ok: 1}"},
		{doc{{"insert", "c"}, {"documents", array{doc{{"_id", 4}, {"a", 2}}}}}, "{n: 1, ok: 1}"},
	} {
		if got := c.do(x.cmd).String(); got != x.want {
			t.Errorf("%s\n got %s\nwant %s", x.cmd, got, x.want)
		}
	}
	if l := first(c.do(doc{{"listCollections", 1}, {"filter", doc{{"name", "o"}}}})); len(l) != 1 || !strings.Contains(l[0].(doc).String(), "options: {capped: true, size: 4096}") {
		t.Errorf("%v", l)
	}
	c.End()
}

func auth(c client, mech, user, password string) doc {
	c.T.Helper()
	m := &mechanisms[slices.IndexFunc(mechanisms, func(m mechanism) bool { return m.name == mech })]
	start := "n=" + user + ",r=abcdef"
	d := c.do(doc{{"saslStart", 1}, {"mechanism", mech}, {"payload", []byte("n,," + start)}})
	b, _ := d.get("payload").([]byte)
	server := string(b)
	a := attrs(server)
	salt, _ := base64.StdEncoding.DecodeString(a["s"])
	n, _ := strconv.Atoi(a["i"])
	if mech == "SCRAM-SHA-1" {
		password = fmt.Sprintf("%x", md5.Sum([]byte(user+":mongo:"+password)))
	}
	k, _ := pbkdf2.Key(m.new, password, salt, n, m.size)
	last := "c=biws,r=" + a["r"]
	msg := start + "," + server + "," + last
	ck := m.mac(k, "Client Key")
	p := make([]byte, m.size)
	subtle.XORBytes(p, ck, m.mac(m.sum(ck), msg))
	d = c.do(doc{{"saslContinue", 1}, {"conversationId", 1}, {"payload", []byte(last + ",p=" + base64.StdEncoding.EncodeToString(p))}})
	if b, _ := d.get("payload").([]byte); d.get("ok") == 1.0 && string(b) != "v="+base64.StdEncoding.EncodeToString(m.mac(m.mac(k, "Server Key"), msg)) {
		c.T.Errorf("the server's proof is wrong: %s", d)
	}
	return d
}

func TestScram(t *testing.T) {
	for _, mech := range []string{"SCRAM-SHA-256", "SCRAM-SHA-1"} {
		c := client{wiretest.Dial(t, wiretest.Make(t, New), "mongodb"), "admin"}
		if d := auth(c, mech, "root", "not in any list"); d.get("code") != int32(18) {
			t.Errorf("%s", d)
		}
		if d := auth(c, mech, "admin", "123456"); d.get("ok") != 1.0 {
			t.Errorf("%s: a common password was refused: %s", mech, d)
		}
		ev := c.End()
		wiretest.Login(t, ev, "admin", "123456")
		if e := wiretest.Login(t, ev, "root", ""); e.Data["note"] != "sent, not readable" || e.Data["accepted"] != false || !strings.HasPrefix(e.Data["hash"].(string), "$"+strings.ToLower(mech)+"$*") {
			t.Errorf("%+v", e.Data)
		}
	}
}

func TestJunk(t *testing.T) {
	deep := []byte{5, 0, 0, 0, 0}
	for range 200 {
		deep = append(append([]byte{0, 0, 0, 0, 3, 'a', 0}, deep...), 0)
		binary.LittleEndian.PutUint32(deep, uint32(len(deep)))
	}
	wiretest.Junk(t, wiretest.Make(t, New), head(opMsg, append([]byte{0, 0, 0, 0, 0}, deep...)), "\xff\xff\xff\x7f\x00\x00\x00\x00\x00\x00\x00\x00\xdd\x07\x00\x00", head(opMsg, []byte{0, 0, 0, 0, 1, 255, 255, 255, 127}), head(opQuery, []byte{0, 0, 0, 0}), head(opZip, []byte("x")),
		command(doc{{"find", "users"}, {"skip", -1e300}, {"limit", 1e300}, {"$db", "x"}}), command(doc{{"aggregate", 1}, {"$db", "x"}, {"cursor", doc{}}, {"pipeline", array{doc{{"$limit", -5}}, doc{{"$skip", 1e300}}, 3, doc{}}}}))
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
	put := command(doc{{"insert", "c"}, {"documents", array{doc{{"_id", 1}, {"a", 1}, {"l", array{1, "x", doc{{"n", 2}}}}}, doc{{"_id", 2}, {"a", "z"}}}}, {"$db", "y"}})
	for _, d := range []doc{{{"find", "c"}, {"filter", doc{{"$or", array{doc{{"a", 1}}, doc{{"l.n", doc{{"$gt", 1}}}}}}}}, {"projection", doc{{"l.n", 1}}}, {"$db", "y"}}, {{"delete", "c"}, {"deletes", array{doc{{"q", doc{}}, {"limit", 0}}}}, {"$db", "y"}},
		{{"saslStart", 1}, {"mechanism", "PLAIN"}, {"payload", []byte("\x00a\x00b")}, {"$db", "admin"}}, {{"dropDatabase", 1}, {"$db", "y"}}, {{"aggregate", "c"}, {"pipeline", array{doc{{"$unwind", "$l"}}, doc{{"$group", doc{{"_id", "$a"}, {"n", doc{{"$sum", 1}}}}}}, doc{{"$sort", doc{{"n", -1}}}}}}, {"cursor", doc{}}, {"$db", "y"}},
		{{"update", "c"}, {"updates", array{doc{{"q", doc{{"a", doc{{"$ne", 3}}}}}, {"u", doc{{"$push", doc{{"l", 1}}}, {"$set", doc{{"l.0.n", 1}}}}}, {"multi", true}, {"upsert", true}}}}, {"$db", "y"}},
		{{"findAndModify", "c"}, {"query", doc{{"$where", "function(){return this.a > 0}"}}}, {"update", doc{{"$pull", doc{{"l", doc{{"n", doc{{"$gte", 1}}}}}}}}}, {"$db", "y"}}, {{"usersInfo", 1}, {"$db", "admin"}}, {{"serverStatus", 1}, {"$db", "admin"}}} {
		f.Add([]byte(put + command(d)))
	}
	index := command(doc{{"createIndexes", "c"}, {"indexes", array{doc{{"key", doc{{"a", 1}, {"l", -1}}}, {"name", "u"}, {"unique", true}, {"sparse", true}}}}, {"$db", "y"}})
	view := command(doc{{"create", "v"}, {"viewOn", "c"}, {"pipeline", array{doc{{"$project", doc{{"a", doc{{"$toUpper", "$a"}}}}}}}}, {"$db", "y"}})
	for _, d := range []doc{{{"explain", doc{{"find", "v"}, {"filter", doc{{"a", doc{{"$gt", "b"}, {"$ne", 3}}}}}, {"sort", doc{{"a", -1}}}}}, {"$db", "y"}}, {{"update", "c"}, {"updates", array{doc{{"q", doc{}}, {"u", array{doc{{"$set", doc{{"a", doc{{"$cond", array{"$l", doc{{"$slice", array{"$l", -1}}}, doc{{"$dateToString", doc{{"date", "$$NOW"}, {"format", "%Y"}}}}}}}}}}}}}, {"multi", true}}}}, {"$db", "y"}},
		{{"aggregate", "v"}, {"pipeline", array{doc{{"$group", doc{{"_id", doc{{"$substr", array{"$a", 0, 1}}}}, {"m", doc{{"$mergeObjects", "$$ROOT"}}}}}}, doc{{"$merge", "c"}}}}, {"cursor", doc{}}, {"$db", "y"}}, {{"dropIndexes", "c"}, {"index", "*"}, {"$db", "y"}}} {
		f.Add([]byte(put + index + view + command(d)))
	}
	d, _, stop := testkit.Deps()
	f.Cleanup(stop)
	f.Fuzz(func(t *testing.T, b []byte) {
		s, _ := New(d)
		wiretest.Script(t, s.(svc.Service), b)
	})
}

func FuzzLoad(f *testing.F) {
	s := newStore(map[string]database{"a": {"b": {base: true, docs: []doc{{{"_id", 1}}}}}}, new(wire.Quota))
	s.add(s.open("x", "y"), doc{{"_id", 1}})
	f.Add(s.Save())
	f.Fuzz(func(t *testing.T, b []byte) {
		s := newStore(s.base, new(wire.Quota))
		s.Load(b)
		again := newStore(s.base, new(wire.Quota))
		if again.Load(s.Save()); !bytes.Equal(again.Save(), s.Save()) {
			t.Error("not the same after a second round")
		}
	})
}
