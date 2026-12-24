package sqldb

import (
	"context"
	bytesof "encoding/binary" // the package has a type of that name
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/the-it-dept/honeypot/internal/services/net/wire"
)

// Large objects are a way to bring a library to the server's disk. They live where the real server keeps them, in the
// rows of pg_largeobject, so that it does not matter whether one was made with lo_* or by writing to that table.

const (
	pageSize = 2048     // of pg_largeobject
	maxLarge = 12 << 20 // of one object
)

func largeTables() [2]*Table {
	data, meta := sheet(Postgres, "pg_catalog", "pg_largeobject"), sheet(Postgres, "pg_catalog", "pg_largeobject_metadata")
	data.Decl = []Decl{{Type: "oid", NotNull: true, Key: true}, {Type: "integer", NotNull: true, Key: true}, {Type: "bytea", NotNull: true}}
	return [2]*Table{data, meta}
}

// descriptor is an open large object.
type descriptor struct {
	oid   string
	at    int
	write bool
	used  bool
}

func (s *Session) noObject(oid string) {
	s.fail(fault(0, "42704", "large object "+oid+" does not exist", ""))
}

func (s *Session) hasObject(oid string) bool {
	return slices.ContainsFunc(s.Store.large[1].Rows, func(r []Value) bool { return r[0].S == oid })
}

// object puts the pages of a large object together.
func (s *Session) object(oid string) string {
	if !s.hasObject(oid) {
		s.noObject(oid)
	}
	type page struct {
		n int
		b string
	}
	var l []page
	for _, r := range s.Store.large[0].Rows {
		if r[0].S == oid {
			if len(r[2].S) > pageSize {
				s.fail(fault(0, "XX001", fmt.Sprintf("pg_largeobject entry for OID %s, page %s has invalid data field size %d", oid, r[1].S, len(r[2].S)), ""))
			}
			l = append(l, page{int(r[1].num()), r[2].S})
		}
	}
	slices.SortFunc(l, func(a, b page) int { return a.n - b.n })
	var b strings.Builder
	for _, p := range l {
		if at := p.n * pageSize; p.n >= 0 && at <= maxLarge && at > b.Len() { // a page nobody wrote is zeros
			b.WriteString(strings.Repeat("\x00", at-b.Len()))
		}
		b.WriteString(p.b)
	}
	if s.bytes += b.Len(); s.bytes > 4*maxBytes {
		s.fail(s.errTimeout())
	}
	return b.String()
}

// write puts data into an object at a place. Only the pages it touches are made anew.
func (s *Session) write(oid string, at int, data string) {
	if at < 0 || at+len(data) > maxLarge {
		s.full(s.Store.large[0])
	}
	if !s.hasObject(oid) {
		s.noObject(oid)
	}
	t := s.Store.large[0]
	rows := slices.Clone(t.Rows)
	where := map[int]int{}
	for i, r := range rows {
		if r[0].S == oid {
			where[int(r[1].num())] = i
		}
	}
	for n := at / pageSize; n*pageSize < at+len(data); n++ {
		from, to := max(at, n*pageSize), min(at+len(data), (n+1)*pageSize)
		i, had := where[n]
		old := ""
		if had {
			old = rows[i][2].S
		}
		b := make([]byte, max(len(old), to-n*pageSize))
		copy(b, old)
		copy(b[from-n*pageSize:], data[from-at:to-at])
		row := []Value{{oid, Int}, integer(n), {string(b), Bytes}}
		if had {
			rows[i] = row
		} else {
			rows = append(rows, row)
		}
	}
	if !s.Store.set(t, rows) {
		s.full(t)
	}
}

// truncate cuts an object at size, or makes it that long.
func (s *Session) truncate(oid string, size int) {
	old := s.object(oid)
	if size > len(old) {
		s.write(oid, size-1, "\x00")
		return
	}
	t := s.Store.large[0]
	s.Store.set(t, slices.DeleteFunc(slices.Clone(t.Rows), func(r []Value) bool { return r[0].S == oid }))
	s.write(oid, 0, old[:size])
}

func (s *Session) newObject(want string) string {
	t := s.Store.large[1]
	oid := want
	if n := int((Value{S: want}).num()); n <= 0 {
		oid = ""
	}
	if oid == "" {
		n := 16400 + s.Deps.Machine.Seed.Int("pg/oid", 9000)
		for _, r := range t.Rows {
			n = max(n, int(r[0].num())+1)
		}
		oid = fmt.Sprint(n)
	}
	if s.hasObject(oid) {
		s.fail(fault(0, "23505", `duplicate key value violates unique constraint "pg_largeobject_metadata_oid_index"`, "Key (oid)=("+oid+") already exists."))
	}
	if len(t.Rows) >= 1000 || !s.Store.insert(t, [][]Value{{{strings.Clone(oid), Int}, integer(10), {}}}) {
		s.full(t)
	}
	return oid
}

// largeFunc runs one of the functions on large objects. ok is false for any other name.
func (s *Session) largeFunc(name string, a []Value) (v Value, ok bool) {
	if !strings.HasPrefix(name, "lo_") && name != "loread" && name != "lowrite" {
		return Value{}, false
	}
	if s.dry {
		return integer(0), true
	}
	arg := func(i int) Value {
		if i < len(a) {
			return a[i]
		}
		return Value{}
	}
	num := func(i int) int { return int(max(-1, min(arg(i).num(), 1<<40))) }
	blob := func(i int) string {
		b, ok := bytea(arg(i))
		if !ok {
			s.fail(fault(0, "22P02", "invalid input syntax for type bytea", ""))
		}
		s.keep(b, "large object "+arg(0).S)
		return b.S
	}
	oid := arg(0).S
	open := func() *descriptor {
		if i := num(0); i >= 0 && i < len(s.open) && s.open[i].used {
			return &s.open[i]
		}
		s.fail(fault(0, "42704", "invalid large-object descriptor: "+oid, ""))
		return nil
	}
	note := func(size int) {
		wire.Note(s.Sess, "db.large_object", "function", name, "oid", oid, "size", size)
	}
	switch name {
	case "lo_creat":
		return Value{s.newObject(""), Int}, true
	case "lo_create":
		oid = s.newObject(oid)
		note(0)
		return Value{oid, Int}, true
	case "lo_from_bytea":
		b := blob(1)
		oid = s.newObject(oid)
		s.write(oid, 0, b)
		note(len(b))
		return Value{oid, Int}, true
	case "lo_import":
		b, read := s.readFile(arg(0).S)
		if !read {
			s.fail(fault(0, "58P01", `could not open server file "`+arg(0).S+`": No such file or directory`, ""))
		}
		oid = s.newObject(arg(1).S)
		s.write(oid, 0, b)
		note(len(b))
		return Value{oid, Int}, true
	case "lo_put":
		b := blob(2)
		s.write(oid, num(1), b)
		note(len(b))
		return Value{"", Text}, true
	case "lo_get":
		b := s.object(oid)
		if len(a) > 2 {
			from := max(0, min(num(1), len(b)))
			b = b[from:min(len(b), from+max(0, num(2)))]
		}
		return Value{b, Bytes}, true
	case "lo_export":
		b := s.object(oid)
		s.Sess.Tag("rce")
		if s.writeFile(arg(1).S, []byte(b), "lo_export") != nil {
			s.fail(fault(0, "58P01", `could not create server file "`+arg(1).S+`": No such file or directory`, ""))
		}
		return integer(1), true
	case "lo_unlink":
		if !s.hasObject(oid) {
			s.noObject(oid)
		}
		for _, t := range s.Store.large {
			s.Store.set(t, slices.DeleteFunc(slices.Clone(t.Rows), func(r []Value) bool { return r[0].S == oid }))
		}
		return integer(1), true
	case "lo_open":
		if !s.hasObject(oid) {
			s.noObject(oid)
		}
		d := descriptor{oid: strings.Clone(oid), write: num(1)&0x20000 != 0, used: true}
		if i := slices.IndexFunc(s.open, func(d descriptor) bool { return !d.used }); i >= 0 {
			s.open[i] = d
			return integer(i), true
		}
		if len(s.open) >= 64 {
			s.fail(fault(0, "53000", "out of large object descriptors", ""))
		}
		s.open = append(s.open, d)
		return integer(len(s.open) - 1), true
	case "lo_close":
		open().used = false
		return integer(0), true
	case "loread":
		d := open()
		b := s.object(d.oid)
		from := min(d.at, len(b))
		d.at = min(len(b), from+max(0, num(1)))
		return Value{b[from:d.at], Bytes}, true
	case "lowrite":
		d := open()
		if !d.write {
			s.fail(fault(0, "55000", "large object descriptor "+oid+" was not opened for writing", ""))
		}
		b := blob(1)
		s.write(d.oid, d.at, b)
		d.at += len(b)
		oid = d.oid
		note(len(b))
		return integer(len(b)), true
	case "lo_lseek", "lo_lseek64":
		d := open()
		at := int(max(-maxLarge, min(arg(1).num(), 1<<40)))
		switch num(2) {
		case 1:
			at += d.at
		case 2:
			at += len(s.object(d.oid))
		}
		if at < 0 || at > maxLarge {
			s.fail(fault(0, "22023", fmt.Sprintf("invalid large object seek target: %d", at), ""))
		}
		d.at = at
		return integer(at), true
	case "lo_tell", "lo_tell64":
		return integer(open().at), true
	case "lo_truncate", "lo_truncate64":
		s.truncate(open().oid, max(0, num(1)))
		return integer(0), true
	}
	return Value{}, false
}

// largeIDs are the numbers of these functions, by which libpq calls them.
var largeIDs = map[uint32]string{715: "lo_create", 764: "lo_import", 765: "lo_export", 767: "lo_import", 952: "lo_open", 953: "lo_close", 954: "loread", 955: "lowrite", 956: "lo_lseek", 957: "lo_creat", 958: "lo_tell", 964: "lo_unlink",
	1004: "lo_truncate", 3170: "lo_lseek64", 3171: "lo_tell64", 3172: "lo_truncate64", 3457: "lo_from_bytea", 3458: "lo_get", 3459: "lo_get", 3460: "lo_put"}

// largeArgs are the types of their arguments: i for a number, b for bytes, t for text.
var largeArgs = map[string]string{"lo_create": "i", "lo_import": "ti", "lo_export": "it", "lo_open": "ii", "lo_close": "i", "loread": "ii", "lowrite": "ib", "lo_lseek": "iii", "lo_creat": "i", "lo_tell": "i", "lo_unlink": "i", "lo_truncate": "ii",
	"lo_lseek64": "iii", "lo_tell64": "i", "lo_truncate64": "ii", "lo_from_bytea": "ib", "lo_get": "iii", "lo_put": "iib"}

// Call runs the function with that number, as clients do by a message of its own for large objects. Numbers in args and
// in what it returns are big endian.
func (s *Session) Call(ctx context.Context, id uint32, args [][]byte) ([]byte, *Error) {
	name, ok := largeIDs[id]
	if !ok {
		return nil, fault(0, "42883", fmt.Sprintf("function with OID %d does not exist", id), "")
	}
	s.Args = nil
	var marks []string
	for i, b := range args {
		var v Value
		kind := byte('i')
		if types := largeArgs[name]; i < len(types) {
			kind = types[i]
		}
		switch {
		case b == nil:
		case kind == 'b':
			v = Value{string(b), Bytes}
		case kind == 't':
			v = text(string(b))
		default:
			var n int64
			for j, c := range b[:min(len(b), 8)] {
				if n = n<<8 | int64(c); j == 0 {
					n = int64(int8(c))
				}
			}
			v = integer(n)
		}
		s.Args = append(s.Args, v)
		marks = append(marks, "$"+strconv.Itoa(i+1))
	}
	r := s.Exec(ctx, "select "+name+"("+strings.Join(marks, ", ")+")")[0]
	if r.Err != nil {
		r.Err.Pos = 0
		return nil, r.Err
	}
	switch v := r.Rows[0][0]; {
	case v.T == Null:
		return nil, nil
	case v.T == Bytes:
		return []byte(v.S), nil
	case strings.HasSuffix(name, "64"):
		return bytesof.BigEndian.AppendUint64(nil, uint64(int64(v.num()))), nil
	default:
		return bytesof.BigEndian.AppendUint32(nil, uint32(int64(v.num()))), nil
	}
}
