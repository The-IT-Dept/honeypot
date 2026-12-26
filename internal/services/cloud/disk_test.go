package cloud

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/services/ai/web/webtest"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/world"
)

// boltOpen reads a file of bbolt: what is in each of its buckets.
func boltOpen(t *testing.T, b []byte) map[string]map[string]string {
	t.Helper()
	le := binary.LittleEndian
	if len(b) < 3*boltPage || le.Uint32(b[16:]) != 0xED0CDAED || int(le.Uint64(b[16+40:]))*boltPage != len(b) {
		t.Fatalf("no file of bbolt, or one of another size than %d", len(b))
	}
	var each func(p []byte, do func(k, v string, bucket bool))
	each = func(p []byte, do func(k, v string, bucket bool)) {
		for i := range int(le.Uint16(p[10:])) {
			e := p[16+16*i:]
			if le.Uint16(p[8:]) == boltBranch {
				each(b[le.Uint64(e[8:])*boltPage:], do)
				continue
			}
			k := e[le.Uint32(e[4:]):]
			n, m := le.Uint32(e[8:]), le.Uint32(e[12:])
			do(string(k[:n]), string(k[n:n+m]), le.Uint32(e) == 1)
		}
	}
	all := map[string]map[string]string{}
	each(b[le.Uint64(b[16+16:])*boltPage:], func(name, v string, bucket bool) {
		m, p := map[string]string{}, []byte(v)[16:]
		if !bucket {
			t.Errorf("%q is no bucket", name)
		}
		if root := le.Uint64([]byte(v)); root > 0 {
			p = b[root*boltPage:]
		}
		each(p, func(k, v string, _ bool) { m[k] = v })
		all[name] = m
	})
	return all
}

func diskOf(i int) *identity.Machine {
	return identity.New(identity.Seed(fmt.Sprint("disk ", i)), "b300", netip.MustParseAddr("203.0.113.10"), time.Date(2026, 3, 9, 4, 0, 0, 0, time.UTC))
}

// Portainer's database says what the service says, with what a source made in it for that source alone.
func TestPortainerFile(t *testing.T) {
	for i := range 6 {
		m := diskOf(i)
		s, _ := world.StoreAt("/opt/portainer/data/portainer.db")
		b := s.Make(m)(m.Boot)
		if int64(len(b)) != s.Size(m) || !bytes.Equal(b, s.Make(m)(m.Boot.Add(time.Hour))) {
			t.Errorf("%d bytes, and there should be %d, and always the same", len(b), s.Size(m))
		}
		all := boltOpen(t, b)
		one := "\x00\x00\x00\x00\x00\x00\x00\x01"
		if len(all) != 28 || !strings.Contains(all["version"]["VERSION"], m.Seed.UUID("portainer")) || !strings.Contains(all["users"][one], `"Username":"admin","Password":"$2a$10$`) || !strings.Contains(all["endpoints"][one], "docker.sock") || !strings.Contains(all["settings"]["SETTINGS"], `"KubeSecretKey":"`) {
			t.Errorf("%d buckets: %v", len(all), all)
		}
	}
	defer world.Expose(world.Ports{TCP: map[uint16]string{9000: "portainer"}})()
	c := webtest.New(t, "portainer")
	bearer := "Authorization: Bearer " + web.Str(c.JSON(200, "POST", "/api/auth", `{"username":"admin","password":"a password"}`), "jwt")
	c.JSON(200, "POST", "/api/stacks/create/standalone/string?endpointId=1", `{"name":"of-mine","stackFileContent":"services:\n  a:\n    image: nginx\n"}`, bearer)
	c.JSON(200, "POST", "/api/users", `{"username":"somebody","password":"long enough 12","role":1}`, bearer)
	const file = "/opt/portainer/data/portainer.db"
	mine, _ := c.Deps.Homes.For(shell.HomeKey(netip.MustParseAddr("127.0.0.1"))).As(0, 0).ReadFile(file)
	his, _ := c.Deps.Homes.For("198.51.100.7").As(0, 0).ReadFile(file)
	if all := boltOpen(t, mine); len(all["stacks"]) != 1 || len(all["users"]) != 2 || len(all["resource_control"]) != 1 {
		t.Errorf("what he made is not in it: %v", all)
	}
	if all := boltOpen(t, his); len(all["stacks"]) != 0 || len(all["users"]) != 1 {
		t.Error("another one sees it")
	}
}

// What etcd leaves on the disk: a database as large as the service says, with the cluster's secrets, a copy of it with its
// sum, a log whose sums are right, and the state of the members.
func TestEtcdFiles(t *testing.T) {
	m := diskOf(1)
	s, _ := world.StoreAt("/var/lib/etcd/member/snap/db")
	b := s.Make(m)(m.Boot.Add(time.Hour))
	if len(b) != int(s.Size(m)) || s.Size(m) != int64(etcdSize(m)) {
		t.Fatalf("%d bytes of %d, and the service says %d", len(b), s.Size(m), etcdSize(m))
	}
	all := boltOpen(t, b)
	secrets := 0
	for _, v := range all["key"] {
		if strings.Contains(v, "/registry/secrets/") && strings.Contains(v, "k8s\x00") {
			secrets++
		}
	}
	if secrets < 3 {
		t.Errorf("%d secrets among %d keys", secrets, len(all["key"]))
	}
	copied := world.Etcd.Backup(m, m.Boot)
	if sum := sha256.Sum256(copied[:len(copied)-32]); int64(len(copied)) != world.Etcd.BackupSize(m) || !bytes.Equal(sum[:], copied[len(copied)-32:]) {
		t.Errorf("the copy has %d bytes, or not their sum", len(copied))
	}
	boltOpen(t, copied[:len(copied)-32])

	for _, last := range []bool{false, true} {
		log, size := world.Etcd.Log(m, 700001, last)
		p := make([]byte, 200<<10)
		log.Fill(p, 0, 0)
		var part [777]byte
		if log.Fill(part[:], 90001, 0); !bytes.Equal(part[:], p[90001:90001+777]) {
			t.Error("the log is another when it is read from the middle")
		}
		if log.Fill(part[:], size-777, 0); bytes.Equal(part[:], make([]byte, 777)) != last {
			t.Errorf("the end of the log, which is the last: %v", last)
		}
		le, crc, records := binary.LittleEndian, uint32(0), 0
		for at := 0; at < 90<<10; records++ {
			n := le.Uint64(p[at:])
			long := int(n & (1<<56 - 1))
			r := p[at+8 : at+8+long]
			var kind, sum uint64
			var data []byte
			if !wire(r, func(n int, v uint64, b []byte) {
				switch n {
				case 1:
					kind = v
				case 2:
					sum = v
				case 3:
					data = b
				}
			}) {
				t.Fatalf("record %d is broken", records)
			}
			if kind == 4 {
				crc = uint32(sum) //nolint:gosec // it is one
			}
			if crc = crc32.Update(crc, crc32.MakeTable(crc32.Castagnoli), data); crc != uint32(sum) { //nolint:gosec // as above
				t.Fatalf("the sum of record %d of kind %d", records, kind)
			}
			at += 8 + long + int(n>>56&7) //nolint:gosec // below 8
		}
		if records < 10 || !bytes.Contains(p, []byte("/registry/")) {
			t.Errorf("%d records", records)
		}
	}
	if b := string(world.Etcd.State(4, 700001)); !strings.Contains(b, `"CurrentVersion":2`) || strings.Count(b, "null") < 900 {
		t.Errorf("the state is %.200q", b)
	}
}
