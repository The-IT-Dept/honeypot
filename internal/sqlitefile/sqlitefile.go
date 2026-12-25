// Package sqlitefile writes a database as SQLite keeps one, for the files that programs leave about: a tool that finds
// one opens it with the real SQLite. It only writes, once, and only small ones.
package sqlitefile

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"errors"
	"slices"
	"strings"
)

// Table is a table with what is in it. A value is nil, an int, a string or some bytes.
type Table struct {
	Name, SQL string
	Rows      [][]any
	Key       int // which column is INTEGER PRIMARY KEY, counted from one; 0 if none is
	Indexes   []Index
}

// Index is one of a table's. One that SQLite makes by itself for a key has no SQL.
type Index struct {
	Name, SQL string
	Cols      []int
}

const page = 4096

// ErrLarge says that something does not fit in the pages that this package makes.
var ErrLarge = errors.New("sqlitefile: too large")

type writer struct{ pages [][]byte }

// File is the database. more are the views and triggers: their type, name, table and SQL.
func File(userVersion uint32, tables []Table, more ...[4]string) ([]byte, error) {
	w := &writer{pages: make([][]byte, 1)}
	var schema [][]any
	for _, t := range tables {
		var cells [][]byte
		for i, r := range t.Rows {
			id := i + 1
			if t.Key > 0 {
				id, _ = r[t.Key-1].(int)
				r = slices.Clone(r)
				r[t.Key-1] = nil // it is the number of the row
			}
			cells = append(cells, cell(record(r), id))
		}
		root, err := w.table(cells, -1)
		if err != nil {
			return nil, err
		}
		schema = append(schema, []any{"table", t.Name, t.Name, root, t.SQL})
		for _, x := range t.Indexes {
			var keys [][]any
			for i, r := range t.Rows {
				k := make([]any, 0, len(x.Cols)+1)
				for _, c := range x.Cols {
					k = append(k, r[c])
				}
				id := i + 1
				if t.Key > 0 {
					id, _ = r[t.Key-1].(int)
				}
				keys = append(keys, append(k, id))
			}
			slices.SortFunc(keys, func(a, b []any) int { return slices.CompareFunc(a, b, compare) })
			cells = nil
			for _, k := range keys {
				p := record(k)
				cells = append(cells, append(varint(nil, uint64(len(p))), p...))
			}
			b, ok := leaf(0x0a, cells, 0)
			if !ok {
				return nil, ErrLarge
			}
			w.pages = append(w.pages, b)
			var sql any
			if x.SQL != "" {
				sql = x.SQL
			}
			schema = append(schema, []any{"index", x.Name, t.Name, len(w.pages), sql})
		}
	}
	for _, m := range more {
		schema = append(schema, []any{m[0], m[1], m[2], 0, m[3]})
	}
	var cells [][]byte
	for i, r := range schema {
		cells = append(cells, cell(record(r), i+1))
	}
	if _, err := w.table(cells, 0); err != nil {
		return nil, err
	}
	head := append([]byte("SQLite format 3\x00"), page>>8, page&0xff, 1, 1, 0, 64, 32, 32)
	for _, n := range []uint32{2, uint32(len(w.pages)), 0, 0, uint32(len(schema)), 4, 0, 0, 1, userVersion, 0} { //nolint:gosec // small
		head = binary.BigEndian.AppendUint32(head, n)
	}
	head = append(head, make([]byte, 20)...)
	head = binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(head, 2), 3046001)
	copy(w.pages[0], head)
	return bytes.Join(w.pages, nil), nil
}

// table lays out rows, and says on which page they begin. at is a page that is kept for that, or -1.
func (w *writer) table(cells [][]byte, at int) (int, error) {
	start := 0
	if at == 0 {
		start = 100 // for the head of the file
	}
	put := func(b []byte) int {
		if at >= 0 {
			w.pages[at] = b
			return at + 1
		}
		w.pages = append(w.pages, b)
		return len(w.pages)
	}
	if b, ok := leaf(0x0d, cells, start); ok {
		return put(b), nil
	}
	// More than a page: leaves, and one page that says which row is on which.
	var over [][]byte
	last := 0
	for from := 0; from < len(cells); {
		n := from
		for size := 8; n < len(cells) && size+len(cells[n])+2 <= page; n++ {
			size += len(cells[n]) + 2
		}
		b, ok := leaf(0x0d, cells[from:n], 0)
		if !ok || n == from {
			return 0, ErrLarge
		}
		w.pages = append(w.pages, b)
		if last = len(w.pages); n < len(cells) {
			over = append(over, append(binary.BigEndian.AppendUint32(nil, uint32(last)), rowid(cells[n-1])...)) //nolint:gosec // small
		}
		from = n
	}
	b, ok := leaf(0x05, over, start)
	if !ok {
		return 0, ErrLarge
	}
	binary.BigEndian.PutUint32(b[start+8:], uint32(last)) //nolint:gosec // small
	return put(b), nil
}

// leaf is a page of cells: their places from the front, and they themselves from the back.
func leaf(kind byte, cells [][]byte, start int) ([]byte, bool) {
	b, head := make([]byte, page), start+8
	if kind == 0x05 {
		head += 4
	}
	end := page
	for i, c := range cells {
		if end -= len(c); end < head+2*len(cells) {
			return nil, false
		}
		copy(b[end:], c)
		binary.BigEndian.PutUint16(b[head+2*i:], uint16(end)) //nolint:gosec // within a page
	}
	b[start] = kind
	binary.BigEndian.PutUint16(b[start+3:], uint16(len(cells))) //nolint:gosec // within a page
	binary.BigEndian.PutUint16(b[start+5:], uint16(end))        //nolint:gosec // within a page
	return b, true
}

func cell(payload []byte, id int) []byte {
	return append(varint(varint(nil, uint64(len(payload))), uint64(id)), payload...) //nolint:gosec // rows count from one
}

// rowid is the number in a cell, as it is written there.
func rowid(cell []byte) []byte {
	i := 0
	for ; cell[i]&0x80 != 0; i++ {
	}
	i++
	n := i
	for ; cell[n]&0x80 != 0; n++ {
	}
	return cell[i : n+1]
}

func varint(b []byte, v uint64) []byte {
	var l []byte
	for l = append(l, byte(v&0x7f)); v > 0x7f; {
		v >>= 7
		l = append(l, byte(v&0x7f)|0x80)
	}
	slices.Reverse(l)
	return append(b, l...)
}

// record is a row: what each value is, and then the values.
func record(row []any) []byte {
	var kinds, body []byte
	for _, v := range row {
		switch v := v.(type) {
		case int:
			body = binary.BigEndian.AppendUint64(body, uint64(v)) //nolint:gosec // as SQLite has it
			kinds = varint(kinds, 6)
		case string:
			body = append(body, v...)
			kinds = varint(kinds, uint64(13+2*len(v)))
		case []byte:
			body = append(body, v...)
			kinds = varint(kinds, uint64(12+2*len(v)))
		default:
			kinds = varint(kinds, 0)
		}
	}
	n := len(kinds) + 1
	if n > 0x7f {
		n++
	}
	return append(append(varint(nil, uint64(n)), kinds...), body...)
}

// compare puts values in the order that an index has them in.
func compare(a, b any) int {
	class := func(v any) int {
		switch v.(type) {
		case int:
			return 1
		case string:
			return 2
		case []byte:
			return 3
		}
		return 0
	}
	if c := cmp.Compare(class(a), class(b)); c != 0 {
		return c
	}
	switch a := a.(type) {
	case int:
		return cmp.Compare(a, b.(int)) //nolint:forcetypeassert // of the same class
	case string:
		return strings.Compare(a, b.(string)) //nolint:forcetypeassert // of the same class
	case []byte:
		return bytes.Compare(a, b.([]byte)) //nolint:forcetypeassert // of the same class
	}
	return 0
}
