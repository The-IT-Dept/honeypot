package cloud

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/cluster"
)

// What etcd has on the disk of the control plane is what the cluster began with: the database, which is a file of bbolt
// as in a snapshot, a log of what was written, and the state of the members from time to time.
func init() {
	world.AddStore("snap/db", world.Store{Size: func(m *identity.Machine) int64 { return int64(etcdSize(m.Front())) }, Make: func(m *identity.Machine) func(time.Time) []byte {
		return func(now time.Time) []byte { return etcdDisk(m.Front(), now) }
	}})
	world.Etcd = world.EtcdFiles{
		Backup: func(m *identity.Machine, at time.Time) []byte {
			b := etcdDisk(m.Front(), at)
			sum := sha256.Sum256(b) // etcdctl puts it at the end
			return append(b, sum[:]...)
		},
		BackupSize: func(m *identity.Machine) int64 { return int64(etcdSize(m.Front())) + sha256.Size },
		State:      etcdState,
		Log:        etcdLog,
	}
}

// etcdDisk is the whole database. In its free pages is what was in others before: nobody wipes them.
func etcdDisk(m *identity.Machine, now time.Time) []byte {
	rev, size := cluster.Rev(m, now), etcdSize(m)
	used := etcdFile(etcdBase(cluster.View{Machine: m, Now: now}), rev, compactedAt(m, now))
	b := append(make([]byte, 0, size), boltWhole(used, size, int(rev)/90)...)
	for from := boltPage * m.Seed.Int("etcd/old", len(used)/boltPage); len(b) < size; from = 0 {
		b = append(b, used[from:min(len(used), from+size-len(b))]...)
	}
	return b
}

const (
	etcdPeers  = `["http://localhost:2380"]`
	etcdSelf   = "8e9e05c52164694d"
	etcdNobody = "0001-01-01T00:00:00Z"
)

// etcdState is a file .snap: what etcd's second version kept, which in the third is only about the members.
func etcdState(term, index int64) []byte {
	leaf := func(path string, at int, value string) string {
		return fmt.Sprintf(`{"Path":%q,"CreatedIndex":%d,"ModifiedIndex":%[2]d,"ExpireTime":%q,"Value":%q,"Children":null}`, path, at, etcdNobody, value)
	}
	dir := func(path string, children ...string) string {
		return fmt.Sprintf(`{"Path":%q,"CreatedIndex":0,"ModifiedIndex":0,"ExpireTime":%q,"Value":"","Children":{%s}}`, path, etcdNobody, strings.Join(children, ","))
	}
	const member = "/0/members/" + etcdSelf
	root := dir("/", `"0":`+dir("/0",
		`"members":`+dir("/0/members", `"`+etcdSelf+`":`+dir(member, `"attributes":`+leaf(member+"/attributes", 2, `{"name":"default","clientURLs":["http://0.0.0.0:2379"]}`), `"raftAttributes":`+leaf(member+"/raftAttributes", 1, `{"peerURLs":`+etcdPeers+`}`))),
		`"version":`+leaf("/0/version", 3, "3.5.0")), `"1":`+dir("/1"))
	event := func(action, key, value string, at int) string {
		return fmt.Sprintf(`{"action":%q,"node":{"key":%q,"value":%q,"modifiedIndex":%d,"createdIndex":%[4]d}}`, action, key, value, at)
	}
	events := []string{event("create", member+"/raftAttributes", `{"peerURLs":`+etcdPeers+`}`, 1), event("set", member+"/attributes", `{"name":"default","clientURLs":["http://0.0.0.0:2379"]}`, 2), event("set", "/0/version", "3.5.0", 3)}
	queue := strings.Join(events, ",") + strings.Repeat(",null", 1000-len(events)) // it has room for a thousand
	data := `{"Root":` + root + `,"WatcherHub":{"EventHistory":{"Queue":{"Events":[` + queue + `],"Size":3,"Front":0,"Back":3,"Capacity":1000},"StartIndex":1,"LastIndex":3}},"CurrentIndex":3,"Stats":{"getsSuccess":0,"getsFail":0,"setsSuccess":2,"setsFail":0,"deleteSuccess":0,"deleteFail":0,"updateSuccess":0,"updateFail":0,"createSuccess":3,"createFail":0,"compareAndSwapSuccess":0,"compareAndSwapFail":0,"compareAndDeleteSuccess":0,"compareAndDeleteFail":0,"expireCount":0,"watchers":0},"CurrentVersion":2}`
	id, _ := strconv.ParseUint(etcdSelf, 16, 64)
	snap := pb(1, data) + pb(2, pb(1, pn(1, id)+pn(5, 0))+pn(2, index)+pn(3, term))
	return []byte(pn(1, crc32.Checksum([]byte(snap), castagnoli)) + pb(2, snap))
}

var castagnoli = crc32.MakeTable(crc32.Castagnoli)

// etcdSegment is a file .wal: records of what was written, one after the other, and as many zeros as it has room for. A
// file has 64 MB of them, so after the first of them, which are sound, the same come again and again.
type etcdSegment struct {
	begin []byte
	part  func() []byte
	used  int64
}

func (s etcdSegment) Unmarked() {}

func (s etcdSegment) Fill(b []byte, off int64, _ uint64) {
	clear(b)
	var part []byte
	for i := int64(0); i < int64(len(b)); {
		at := off + i
		switch n := int64(len(s.begin)); {
		case at >= s.used:
			return
		case at < n:
			i += int64(copy(b[i:], s.begin[at:]))
		default:
			if part == nil {
				part = s.part()
			}
			i += int64(copy(b[i:min(int64(len(b)), i+s.used-at)], part[(at-n)%int64(len(part)):]))
		}
	}
}

// etcdLog is the log from the entry with a number on. last says that it is the one that is written to.
func etcdLog(m *identity.Machine, index int64, last bool) (vfs.Maker, int64) {
	m = m.Front()
	const segment = 64_000_000
	id, _ := strconv.ParseUint(etcdSelf, 16, 64)
	about, _ := strconv.ParseUint(etcdCluster, 10, 64)
	const one, entry, state, sum = 1, 2, 3, 4                        // the kinds of records
	begin, crc := etcdRecord(nil, sum, "", uint32(index)*2654435761) //nolint:gosec // the sum of the log before it, of which there is nothing
	begin, crc = etcdRecord(begin, one, pn(1, id)+pn(2, about), crc)
	begin, crc = etcdRecord(begin, state, pn(1, etcdTerm)+pn(2, id)+pn(3, index-1), crc)
	part := sync.OnceValue(func() []byte {
		at := m.Boot
		keys := etcdBase(cluster.View{Machine: m, Now: at})
		slices.SortFunc(keys, func(a, b etcdKey) int { return strings.Compare(b.key, a.key) })
		var out []byte
		c := crc
		for i := 0; len(out) < 96<<10; i++ {
			k := keys[(i*7+int(index%97))%len(keys)]
			// The API server writes a key if it is still as it was, and reads it if it is not.
			txn := pb(1, pn(2, 2)+pb(3, k.key)+pn(6, k.mod)) + pb(2, pb(2, pb(1, k.key)+pb(2, k.value))) + pb(3, pb(1, pb(1, k.key)))
			request := pb(6, txn) + pb(100, pn(1, uint64(index)<<20|uint64(i))) //nolint:gosec // its number
			out, c = etcdRecord(out, entry, "\x08\x00"+pn(2, etcdTerm)+pn(3, index+int64(i))+pb(4, request), c)
		}
		return out
	})
	if last {
		return etcdSegment{begin, part, 9<<20 + int64(m.Seed.Int("etcd/log", 40<<20))}, segment
	}
	size := segment + 8*int64(m.Seed.Int("etcd/log/"+strconv.FormatInt(index, 10), 900))
	return etcdSegment{begin, part, size}, size
}

// etcdRecord adds a record: its length, in whose top byte is what fills it up to eight bytes, and what it is, with the
// sum of all that was written so far.
func etcdRecord(out []byte, kind int, data string, crc uint32) ([]byte, uint32) {
	crc = crc32.Update(crc, castagnoli, []byte(data))
	r := pn(1, kind) + pn(2, crc)
	if data != "" {
		r += pb(3, data)
	}
	n, more := uint64(len(r)), (8-len(r)%8)%8
	if more > 0 {
		n |= uint64(0x80|more) << 56 //nolint:gosec // below 8
	}
	out = append(binary.LittleEndian.AppendUint64(out, n), r...)
	return append(out, make([]byte, more)...), crc
}
