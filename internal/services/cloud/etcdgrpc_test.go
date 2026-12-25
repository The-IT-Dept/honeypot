package cloud_test

import (
	"crypto/sha256"
	"encoding/binary"
	"hash/fnv"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/grpc/grpctest"
	"github.com/the-it-dept/honeypot/internal/services/ai/web/webtest"
	"github.com/the-it-dept/honeypot/internal/world"
)

// field is a field of a protocol buffer that holds bytes.
func field(n int, s string) string {
	return string(binary.AppendUvarint([]byte{byte(n<<3 | 2)}, uint64(len(s)))) + s
}

// What etcdctl does, over gRPC: everything can be read, written and deleted, with users too, and a watch goes on.
func TestEtcdctl(t *testing.T) {
	w := webtest.New(t, "etcd")
	call := func(method, in string, headers ...string) (string, string) {
		t.Helper()
		c, done := w.Dial()
		defer done()
		r := grpctest.Call(t, c, "/etcdserverpb."+method, in, 0, headers...)
		return strings.Join(r.Messages, ""), r.Trailer["grpc-message"]
	}
	all := field(1, "\x00") + field(2, "\x00")
	for _, x := range []struct{ method, in, out, err, logged string }{
		{"KV/Range", field(1, "/registry/secrets/") + field(2, "/registry/secrets0"), world.Bait(w.Deps.Machine).S3Secret, "", "range /registry/secrets/"},
		{"KV/Range", "", "", "etcdserver: key is not provided", ""},
		{"KV/Put", field(1, "note") + field(2, "pay up"), "", "", "put note"},
		{"KV/Range", field(1, "note"), "\x20\x01\x2a\x06pay up", "", ""},
		{"KV/Put", field(1, "note") + field(2, "now") + "\x20\x01", "pay up", "", ""}, // with the old value
		{"KV/Txn", field(1, "\x10\x03"+field(3, "note")+field(7, "now")) + field(2, field(2, field(1, "won")+field(2, "yes"))), "\x10\x01", "", "put won"},
		{"KV/Put", field(1, "a") + field(2, strings.Repeat("x", 5000)), "", "", ""},
		{"KV/DeleteRange", all, "", "", "delete \x00"},
		{"KV/Range", all, "", "", ""},
		{"Auth/Authenticate", field(1, "root") + field(2, "pw"), "", "etcdserver: authentication is not enabled", ""},
		{"Auth/AuthEnable", "", "", "etcdserver: root user does not exist", ""},
		{"Auth/UserAdd", field(1, "root") + field(2, "pw"), "", "", "UserAdd root"},
		{"Auth/RoleAdd", field(1, "root"), "", "", ""},
		{"Auth/UserGrantRole", field(1, "root") + field(2, "root"), "", "", ""},
		{"Auth/AuthEnable", "", "", "", "AuthEnable"},
		{"KV/Range", all, "", "etcdserver: user name is empty", ""},
		{"Auth/Authenticate", field(1, "root") + field(2, "no"), "", "etcdserver: authentication failed, invalid user ID or password", ""},
		{"Lease/LeaseGrant", "", "", "etcdserver: user name is empty", ""},
	} {
		out, err := call(x.method, x.in)
		if !strings.Contains(out, x.out) || err != x.err {
			t.Errorf("%s %q: %.200q, %q", x.method, x.in, out, err)
		}
		if e, ok := w.Find(event.Command); x.logged != "" && (!ok || e.Command != x.logged) {
			t.Errorf("%s: logged %q, want %q", x.method, e.Command, x.logged)
		}
		if _, ok := w.Find(event.FileUpload); ok != (len(x.in) > 4096) {
			t.Errorf("%s: a file is recorded: %v", x.method, ok)
		}
	}
	out, _ := call("Auth/Authenticate", field(1, "root")+field(2, "pw"))
	if out, err := call("KV/Range", all, "token", out[len(out)-21:]); err != "" || strings.Contains(out, "\x12") {
		t.Errorf("with a token: %q, %q", out, err)
	}
	if _, err := call("KV/Range", all, "token", "abc"); err != "etcdserver: invalid auth token" {
		t.Error(err)
	}
}

func TestEtcdWatch(t *testing.T) {
	w := webtest.New(t, "etcd")
	for in, want := range map[string]int{field(1, "k") + field(2, "l"): 1, field(1, "k") + "\x18\x01": 2} {
		c, done := w.Dial()
		r := grpctest.Call(t, c, "/etcdserverpb.Watch/Watch", field(1, in), want)
		done()
		if !strings.HasSuffix(r.Messages[0], "\x18\x01") || want == 2 && !strings.Contains(r.Messages[1], "\x20\x01\x28") {
			t.Errorf("%q", r.Messages)
		}
	}
}

// A snapshot is a file of bbolt that etcd can start from. The parts that this checks are the ones that bbolt does; the
// whole was restored with etcdctl 3.5.21.
func TestEtcdSnapshot(t *testing.T) {
	w := webtest.New(t, "etcd")
	c, done := w.Dial()
	r := grpctest.Call(t, c, "/etcdserverpb.Maintenance/Snapshot", "", 0)
	done()
	var db string
	for _, m := range r.Messages {
		_, m, _ = strings.Cut(m, "\x1a") // the header has none
		n, k := binary.Uvarint([]byte(m))
		db += m[k : k+int(n)]
	}
	db, sum := db[:len(db)-32], db[len(db)-32:]
	if h := sha256.Sum256([]byte(db)); string(h[:]) != sum || len(db)%4096 != 0 || len(db) < 3<<20 {
		t.Fatalf("%d bytes, and the hash is wrong", len(db))
	}
	le := binary.LittleEndian
	meta := []byte(db[16 : 16+64])
	h := fnv.New64a()
	_, _ = h.Write(meta[:56])
	if le.Uint64(meta[56:]) != h.Sum64() || int(le.Uint64(meta[40:]))*4096 != len(db) {
		t.Errorf("the description: % x", meta)
	}
	seen := map[uint64]bool{0: true, 1: true}
	take := func(id uint64) []byte {
		p := []byte(db[id*4096:])
		for i := range uint64(le.Uint32(p[12:])) + 1 {
			if seen[id+i] {
				t.Fatalf("page %d is in two places", id+i)
			}
			seen[id+i] = true
		}
		if le.Uint64(p) != id {
			t.Fatalf("page %d says that it is %d", id, le.Uint64(p))
		}
		return p
	}
	names, keys := "", 0
	var walk func(id uint64)
	walk = func(id uint64) {
		p := take(id)
		for i := range int(le.Uint16(p[10:])) {
			e := p[16+16*i:]
			if le.Uint16(p[8:]) == 1 {
				walk(le.Uint64(e[8:]))
				continue
			}
			keys++
			if pos, n := le.Uint32(e[4:]), le.Uint32(e[8:]); le.Uint32(e) == 1 {
				names += string(e[pos:pos+n]) + " "
				walk(le.Uint64(e[pos+n:]))
			}
		}
	}
	walk(le.Uint64(meta[16:]))
	free := take(le.Uint64(meta[32:]))
	for i := range int(le.Uint16(free[10:])) {
		seen[le.Uint64(free[16+8*i:])] = true
	}
	if len(seen)*4096 != len(db) || names != "alarm auth authRoles authUsers cluster key lease members members_removed meta " || keys < 200 {
		t.Errorf("%d of %d pages, buckets %s, %d keys", len(seen), len(db)/4096, names, keys)
	}
}
