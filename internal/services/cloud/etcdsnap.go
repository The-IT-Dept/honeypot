package cloud

import (
	"cmp"
	"crypto/sha256"
	"encoding/binary"
	"hash/fnv"
	"slices"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
)

// etcd keeps its data in a file of bbolt, and that is what a snapshot is. The one that we give has what the source sees,
// so what is stolen can be opened and searched. A page is 4 KiB: two with the description of the file, a list of the
// pages that are free, and then trees of keys and values, one for each bucket.
const (
	boltPage                                 = 4096
	boltBranch, boltLeaf, boltMeta, boltFree = 1, 2, 4, 16
)

type boltItem struct {
	key, value string
	bucket     bool // the value is where the bucket's tree begins
}

// boltFile is the pages of a file that are in use, those for the description and the free ones left out.
type boltFile struct{ b []byte }

// boltNode is a page with its elements, without its number and what fills it up.
func boltNode(kind int, l []boltItem, to []uint64) []byte {
	le := binary.LittleEndian
	head, data := make([]byte, 16, 16+16*len(l)), []byte(nil)
	for i, x := range l {
		pos := uint32(16*(len(l)-i) + len(data)) //nolint:gosec // less than what a source may keep
		if kind == boltBranch {
			head = le.AppendUint64(le.AppendUint32(le.AppendUint32(head, pos), uint32(len(x.key))), to[i]) //nolint:gosec // as above
			data = append(data, x.key...)
			continue
		}
		flag := uint32(0)
		if x.bucket {
			flag = 1
		}
		head = le.AppendUint32(le.AppendUint32(head, flag), pos)
		head = le.AppendUint32(le.AppendUint32(head, uint32(len(x.key))), uint32(len(x.value))) //nolint:gosec // as above
		data = append(append(data, x.key...), x.value...)
	}
	le.PutUint16(head[8:], uint16(kind))    //nolint:gosec // a flag
	le.PutUint16(head[10:], uint16(len(l))) //nolint:gosec // a page has few
	return append(head, data...)
}

// page adds a page, or several together if its elements need them, and returns its number.
func (f *boltFile) page(kind int, l []boltItem, to []uint64) uint64 {
	id := uint64(len(f.b)/boltPage) + 2
	p := boltNode(kind, l, to)
	n := (len(p) + boltPage - 1) / boltPage
	binary.LittleEndian.PutUint64(p, id)
	binary.LittleEndian.PutUint32(p[12:], uint32(n-1)) //nolint:gosec // as above
	f.b = append(append(f.b, p...), make([]byte, n*boltPage-len(p))...)
	return id
}

// small is a bucket with a counter, which lies whole in the page of its parent if it is small enough.
func (f *boltFile) small(name string, count int, l []boltItem) boltItem {
	head := make([]byte, 16)
	binary.LittleEndian.PutUint64(head[8:], uint64(count)) //nolint:gosec // never below 0
	if p := boltNode(boltLeaf, l, nil); len(p) <= boltPage/4 {
		return boltItem{name, string(append(head, p...)), true}
	}
	binary.LittleEndian.PutUint64(head, f.tree(l))
	return boltItem{name, string(head), true}
}

// tree adds the pages of a bucket, whose items are in order, and returns where it begins.
func (f *boltFile) tree(l []boltItem) uint64 {
	var tops []boltItem
	var to []uint64
	for first := true; first || len(l) > 0; first = false {
		n, size := 0, 16
		for n < len(l) && (n < 2 || size+16+len(l[n].key)+len(l[n].value) <= boltPage) {
			size += 16 + len(l[n].key) + len(l[n].value)
			n++
		}
		if n > 0 {
			tops = append(tops, boltItem{key: l[0].key})
		}
		to = append(to, f.page(boltLeaf, l[:n], nil))
		l = l[n:]
	}
	if len(to) == 1 {
		return to[0]
	}
	return f.page(boltBranch, tops, to)
}

// file is the pages that etcd's data take.
func (n *etcdNotes) file(r *web.Req) []byte { return etcdFile(n.all(r), n.rev(r), compacted(r)) }

func etcdFile(keys []etcdKey, rev, compact int64) []byte {
	be := func(v int64) string { return string(binary.BigEndian.AppendUint64(nil, uint64(v))) } //nolint:gosec // never below 0
	slices.SortStableFunc(keys, func(a, b etcdKey) int { return cmp.Compare(a.mod, b.mod) })
	var kv []boltItem
	sub, last := int64(0), int64(0)
	for _, k := range keys {
		if sub++; k.mod != last {
			sub, last = 0, k.mod
		}
		kv = append(kv, boltItem{key: be(k.mod) + "_" + be(sub), value: k.message(true)})
	}
	member := `{"id":` + etcdMember + `,"peerURLs":["http://localhost:2380"],"name":"default","clientURLs":["http://0.0.0.0:2379"]}`
	f := &boltFile{}
	var top []boltItem
	for _, b := range []struct {
		name string
		l    []boltItem
	}{
		{"alarm", nil}, {"auth", []boltItem{{key: "authEnabled", value: "\x00"}, {key: "authRevision", value: be(1)}}}, {"authRoles", nil}, {"authUsers", nil},
		{"cluster", []boltItem{{key: "clusterVersion", value: "3.5.0"}}}, {"key", kv}, {"lease", nil},
		{"members", []boltItem{{key: "8e9e05c52164694d", value: member}}}, {"members_removed", nil},
		{"meta", []boltItem{
			{key: "confState", value: `{"voters":[` + etcdMember + `],"auto_leave":false}`}, {key: "consistent_index", value: be(rev + 4100)},
			{key: "finishedCompactRev", value: be(compact) + "_" + be(0)}, {key: "scheduledCompactRev", value: be(compact) + "_" + be(0)}, {key: "term", value: be(etcdTerm)},
		}},
	} {
		at := binary.LittleEndian.AppendUint64(nil, f.tree(b.l))
		top = append(top, boltItem{b.name, string(append(at, make([]byte, 8)...)), true})
	}
	f.tree(top)
	return f.b
}

// etcdSize is how large the file is with the pages that are free again, which is most of them where a cluster lives. The
// file is made in one piece when somebody reads it, so it is below 2 MB.
func etcdSize(m *identity.Machine) int { return (330 + m.Seed.Int("etcd/pages", 170)) * boltPage }

// boltAround is what lies before the used pages of a file of a size and after them: its description, twice, and the list
// of the pages that are free. Those are empty, and are the rest of the file.
func boltAround(used, size, changes int) (start, list []byte, all int) {
	le := binary.LittleEndian
	inUse := uint64(used/boltPage) + 2           //nolint:gosec // small
	pages := max(uint64(size/boltPage), inUse+2) //nolint:gosec // small
	list = make([]byte, 16)
	for p := inUse; p < pages; p++ {
		list = le.AppendUint64(list, p)
	}
	// The list lies on the first pages after those in use, so these are not free.
	own := uint64(len(list)+boltPage-1) / boltPage
	list = append(list[:16], list[16+8*own:]...)
	le.PutUint64(list, inUse)
	le.PutUint16(list[8:], boltFree)
	le.PutUint16(list[10:], uint16(pages-inUse-own)) //nolint:gosec // about a thousand
	le.PutUint32(list[12:], uint32(own-1))           //nolint:gosec // a few
	meta := func(id uint64) []byte {
		b := make([]byte, boltPage)
		le.PutUint64(b, id)
		le.PutUint16(b[8:], boltMeta)
		m := b[16:]
		le.PutUint32(m, 0xED0CDAED)
		le.PutUint32(m[4:], 2)
		le.PutUint32(m[8:], boltPage)
		le.PutUint64(m[16:], inUse-1) // the bucket of buckets, which was written last
		le.PutUint64(m[32:], inUse)
		le.PutUint64(m[40:], pages)
		le.PutUint64(m[48:], uint64(changes&^1)+id) //nolint:gosec // counted
		h := fnv.New64a()
		_, _ = h.Write(m[:56])
		le.PutUint64(m[56:], h.Sum64())
		return b
	}
	return append(meta(0), meta(1)...), list, int(pages) * boltPage //nolint:gosec // a few MB
}

// boltWhole is a file up to where the free pages begin.
func boltWhole(used []byte, size, changes int) []byte {
	start, list, _ := boltAround(len(used), size, changes)
	return slices.Concat(start, used, list)
}

// etcdSnapshot gives the messages with the file, whose used pages are used, one after the other. They hold as much as
// etcd reads at once, and the last is the file's hash.
func etcdSnapshot(header string, used []byte, size int) func() []byte {
	start, list, all := boltAround(len(used), size, 2*size/boltPage)
	sum, at := sha256.New(), 0
	return func() []byte {
		if at > all {
			return nil
		}
		if at == all {
			at++
			return []byte(header + pb(3, string(sum.Sum(nil))) + pb(4, etcdVersion))
		}
		b := make([]byte, min(32<<10, all-at))
		for off, part := 0, 0; part < 3; part++ {
			p := [][]byte{start, used, list}[part]
			if from := at - off; from < len(p) && from > -len(b) {
				copy(b[max(0, -from):], p[max(0, from):])
			}
			off += len(p)
		}
		at += len(b)
		_, _ = sum.Write(b)
		return []byte(header + pn(2, all-at) + pb(3, string(b)) + pb(4, etcdVersion))
	}
}
