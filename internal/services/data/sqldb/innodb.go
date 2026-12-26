package sqldb

import (
	bin "encoding/binary"
	"fmt"
	"hash/crc32"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/big"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
)

// The files of a MySQL server, as InnoDB lays them out. Their sizes are those that every new server has.
func init() {
	for name, s := range map[string]space{
		"ibdata1":   {pages: 768, used: 40, flags: 18432, kinds: []uint16{pageSpace, pageBitmap, pageInode, pageSys, pageIndex, pageTrx, pageSys, pageSys}, rest: pageUndo},
		"mysql.ibd": {id: 0xfffffffe, pages: 1600, used: 560, flags: 18432, kinds: []uint16{pageSpace, pageBitmap, pageInode, pageSDI}, rest: pageIndex},
		"undo_001":  {id: 0xffffffef, pages: 1024, used: 230, kinds: []uint16{pageSpace, pageBitmap, pageInode, pageRsegs}, segs: 128, rest: pageUndo},
		"undo_002":  {id: 0xffffffee, pages: 1024, used: 210, kinds: []uint16{pageSpace, pageBitmap, pageInode, pageRsegs}, segs: 128, rest: pageUndo},
	} {
		world.AddStore("mysql/"+name, world.Store{Size: func(*identity.Machine) int64 { return int64(s.pages) * innoPage }, Body: func(m *identity.Machine) vfs.Maker {
			s := s
			s.seed = m.Seed.Rand("innodb/" + name).Uint64()
			s.used += int(s.seed % 60)
			s.rows = sync.OnceValue(func() []string { return innoRows(m) })
			return &s
		}})
	}
	world.AddStore("mysql/ib_buffer_pool", world.Store{Size: func(m *identity.Machine) int64 { return int64(len(bufferPool(m))) }, Make: func(m *identity.Machine) func(time.Time) []byte {
		return func(time.Time) []byte { return []byte(bufferPool(m)) }
	}})
}

const (
	innoPage = 16384

	pageUndo   = 2
	pageInode  = 3
	pageBitmap = 5
	pageSys    = 6
	pageTrx    = 7
	pageSpace  = 8
	pageRsegs  = 21
	pageSDI    = 17853
	pageIndex  = 17855
)

// space is a tablespace. Pages past those in use are zeros, as they are in a real one.
type space struct {
	id, flags   uint32
	pages, used int
	kinds       []uint16 // of the first pages
	segs        int      // how many rollback segments follow
	rest        uint16   // the kind of the others in use
	seed        uint64
	rows        func() []string
}

// Unmarked implements vfs.Unmarked.
func (s *space) Unmarked() {}

// Fill implements vfs.Maker.
func (s *space) Fill(b []byte, off int64, _ uint64) {
	var page [innoPage]byte
	for len(b) > 0 {
		n := int(off / innoPage)
		if n >= s.used {
			clear(b)
			return
		}
		s.page(&page, n)
		k := copy(b, page[off%innoPage:])
		b, off = b[k:], off+int64(k)
	}
}

var castagnoli = crc32.MakeTable(crc32.Castagnoli)

func (s *space) page(p *[innoPage]byte, n int) {
	*p = [innoPage]byte{}
	be := bin.BigEndian
	kind := s.rest
	switch {
	case n < len(s.kinds):
		kind = s.kinds[n]
	case n < len(s.kinds)+s.segs:
		kind = pageSys
	}
	be.PutUint32(p[4:], uint32(n)) //nolint:gosec // there are few pages
	be.PutUint32(p[8:], ^uint32(0))
	be.PutUint32(p[12:], ^uint32(0))
	lsn := 19_000_000 + s.seed%4_000_000 + uint64(n)*2711 //nolint:gosec // as above
	be.PutUint64(p[16:], lsn)
	be.PutUint16(p[24:], kind)
	be.PutUint32(p[34:], s.id)
	body := p[38 : innoPage-8]
	switch kind {
	case pageSpace:
		be.PutUint32(body, s.id)
		be.PutUint32(body[8:], uint32(s.pages))             //nolint:gosec // as above
		be.PutUint32(body[12:], uint32(s.used/64+1)*64)     //nolint:gosec // as above
		be.PutUint32(body[16:], s.flags)                    // of the space
		be.PutUint32(body[20:], uint32(min(s.used%64, 63))) //nolint:gosec // as above
		for i := range 256 {
			x := body[112+40*i:]
			if i*64 >= s.used {
				break
			}
			be.PutUint64(x, uint64(i/3+1)) //nolint:gosec // as above
			for k := range 12 {
				x[8+k] = 0xff
			}
			be.PutUint32(x[20:], 4) // it belongs to a segment
			for k := range 16 {
				x[24+k] = 0xaa
			}
		}
	case pageBitmap:
		for i := range body[:4096] {
			body[i] = 0x33
		}
	case pageInode:
		for i := range 40 {
			x := body[12+192*i:]
			be.PutUint64(x, uint64(i+1)) //nolint:gosec // as above
			be.PutUint32(x[60:], 97937874)
			for k := range 32 {
				slot := ^uint32(0)
				if k < i%7+1 {
					slot = uint32(4 + i*7 + k) //nolint:gosec // as above
				}
				be.PutUint32(x[64+4*k:], slot)
			}
		}
	case pageIndex, pageSDI:
		s.index(p, n)
	default: // records, one behind the other
		rows, at := s.rows(), 56
		for i := n * 31; ; i++ {
			r := rows[i%len(rows)]
			if at+len(r)+14 > len(body) {
				break
			}
			be.PutUint16(body[at:], uint16(at+38+len(r)+12)) //nolint:gosec // it is within a page
			body[at+2] = 14
			be.PutUint64(body[at+3:], big.Mix(s.seed+uint64(n*1000+i))>>20) //nolint:gosec // as above
			copy(body[at+11:], r)
			if at += len(r) + 12; kind == pageSys && at > 900 {
				break
			}
		}
	}
	sum := crc32.Checksum(p[4:26], castagnoli) ^ crc32.Checksum(p[38:innoPage-8], castagnoli)
	be.PutUint32(p[:], sum)
	be.PutUint32(p[innoPage-8:], sum)
	be.PutUint32(p[innoPage-4:], uint32(lsn)) //nolint:gosec // it is the low half
}

// index fills a page of a B-tree with rows in the compact format.
func (s *space) index(p *[innoPage]byte, n int) {
	be := bin.BigEndian
	copy(p[94:], "\x01\x00\x02\x00\x00infimum\x00\x01\x00\x0b\x00\x00supremum")
	rows, at, last, count := s.rows(), 120, 99, 0
	slots := []int{99}
	for i := n * 57; ; i++ {
		r := rows[i%len(rows)]
		if at+len(r)+8 > innoPage-8-2*(len(slots)+3) || count > 400 {
			break
		}
		p[at], p[at+1] = byte(len(r)&0x7f), 0 // a length and which columns are NULL
		rec := at + 7
		be.PutUint16(p[at+3:], uint16(count+2)<<3) //nolint:gosec // it is within a page
		be.PutUint16(p[last-2:], uint16(rec-last)) //nolint:gosec // as above
		copy(p[rec:], r)
		if count++; count%6 == 0 {
			p[at+2] = 6
			slots = append(slots, rec)
		}
		at, last = rec+len(r), rec
	}
	be.PutUint16(p[last-2:], uint16(112-last)&0xffff) //nolint:gosec // it may be backwards
	p[107] = byte(count%6 + 1)
	slots = append(slots, 112)
	for i, x := range slots {
		be.PutUint16(p[innoPage-10-2*i:], uint16(x)) //nolint:gosec // it is within a page
	}
	for i, v := range []int{len(slots), at, 0x8000 | (count + 2), 0, 0, last, 2, count, count} {
		be.PutUint16(p[38+2*i:], uint16(v)) //nolint:gosec // as above
	}
	be.PutUint64(p[66:], uint64(n/9+20)) //nolint:gosec // as above
	be.PutUint32(p[74:], s.id)
}

// innoRows are the rows of the dictionary and of the accounts, as they stand in a page: what is text in them is legible.
func innoRows(m *identity.Machine) (l []string) {
	add := func(cols ...string) { l = append(l, strings.Join(cols, "\x80\x00\x00\x01")) }
	yes := func(v wire.Raw) string { // as an ENUM of N and Y
		if v != "" {
			return "\x02"
		}
		return "\x01"
	}
	for _, u := range Users(m, MySQL) {
		for h := range strings.SplitSeq(string(u.Attr["host"]), ",") {
			add(h, string(u.Name), strings.Repeat(yes(u.Attr["all"]), 29), string(u.Attr["plugin"])+string(u.Hash), yes(u.Attr["locked"]))
		}
	}
	for _, d := range Company(m, MySQL)() {
		add("def", d.Name, "utf8mb4_0900_ai_ci")
		for _, t := range d.Tables {
			add(d.Name, t.Name, "BASE TABLE", "InnoDB", "avg_row_length=0;encrypt_type=N;key_block_size=0;keys_disabled=0;pack_record=1;stats_auto_recalc=0;stats_sample_pages=0;", d.Name+"/"+t.Name)
			for i, c := range t.Cols {
				ty := ""
				if i < len(t.Decl) {
					ty = t.Decl[i].Type
				}
				add(t.Name, c.Name, ty, "interval_count=0;")
			}
			for _, x := range t.indexes(MySQL) {
				add(t.Name, x.Name, "BTREE", "id="+fmt.Sprint(150+len(l))+";root=4;space_id="+fmt.Sprint(2+len(l)/9)+";table_id=1067;trx_id=1809;")
			}
		}
	}
	for t := range strings.FieldsSeq("columns_priv component db default_roles engine_cost func general_log global_grants gtid_executed help_category help_keyword help_relation help_topic innodb_index_stats innodb_table_stats password_history plugin procs_priv proxies_priv replication_asynchronous_connection_failover role_edges server_cost servers slave_master_info slave_relay_log_info slave_worker_info slow_log tables_priv time_zone time_zone_leap_second time_zone_name time_zone_transition time_zone_transition_type user") {
		add("mysql", t, "BASE TABLE", "InnoDB", "row_format=2;stats_persistent=0;", "mysql/"+t)
	}
	for i := range l {
		l[i] = l[i][:min(len(l[i]), 400)]
	}
	return l
}

// bufferPool is what the server writes down when it stops: which pages it held.
func bufferPool(m *identity.Machine) string {
	var b strings.Builder
	r := m.Seed.Rand("innodb/pool")
	for i := range 380 + r.IntN(200) {
		switch {
		case i%9 < 5:
			fmt.Fprintf(&b, "4294967294,%d\n", r.IntN(600))
		case i%9 < 7:
			fmt.Fprintf(&b, "%d,%d\n", 4294967278+r.IntN(2), r.IntN(200))
		default:
			fmt.Fprintf(&b, "%d,%d\n", r.IntN(9), r.IntN(40))
		}
	}
	return b.String()
}
