// Package sqlitefile writes a database as SQLite keeps one, for the files that programs leave about: a tool that finds
// one opens it with the real SQLite. It only writes, once, and only small ones.
package sqlitefile

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"errors"
	"math"
	"slices"
	"strings"
)

// Table is a table with what is in it. A value is nil, an int, a float64, a string or some bytes.
type Table struct {
	Name, SQL string
	Rows      [][]any
	Key       int // which column is INTEGER PRIMARY KEY, counted from one; 0 if none is
	Indexes   []Index
	Order     []int // the columns of a table WITHOUT ROWID in the order in which they are kept, those of the key first
	First     int   // how many of them are the key
}

// Index is one of a table's. One that SQLite makes by itself for a key has no SQL.
type Index struct {
	Name, SQL string
	Cols      []int
	Only      func(row []any) bool // the rows that are in it, if it is one with a WHERE
}

const (
	page = 4096
	// maxFile is what a file may be long: they are made in memory.
	maxFile = 16 << 20
)

// ErrLarge says that something does not fit in what this package makes.
var ErrLarge = errors.New("sqlitefile: too large")

type writer struct{ pages [][]byte }

// File is the database. more are the views and triggers: their type, name, table and SQL.
func File(userVersion uint32, tables []Table, more ...[4]string) ([]byte, error) {
	return write(userVersion, 0, tables, more)
}

// write makes the file, with free pages at its end if it has fewer than there are to be.
func write(userVersion uint32, pages int, tables []Table, more [][4]string) ([]byte, error) {
	w := &writer{pages: make([][]byte, 1)}
	var schema [][]any
	for _, t := range tables {
		root, err := w.rows(t)
		if err != nil {
			return nil, err
		}
		schema = append(schema, []any{"table", t.Name, t.Name, root, t.SQL})
		for _, x := range t.Indexes {
			root, err := w.index(t, x)
			if err != nil {
				return nil, err
			}
			var sql any
			if x.SQL != "" {
				sql = x.SQL
			}
			schema = append(schema, []any{"index", x.Name, t.Name, root, sql})
		}
	}
	for _, m := range more {
		schema = append(schema, []any{m[0], m[1], m[2], 0, m[3]})
	}
	var cells []cell
	for i, r := range schema {
		cells = append(cells, w.row(record(r), i+1))
	}
	if _, err := w.tree(cells, true, true); err != nil {
		return nil, err
	}
	free, trunk := w.free(pages)
	if len(w.pages) > maxFile/page {
		return nil, ErrLarge
	}
	head := append([]byte("SQLite format 3\x00"), page>>8, page&0xff, 1, 1, 0, 64, 32, 32)
	for _, n := range []int{2, len(w.pages), trunk, free, len(schema), 4, 0, 0, 1, int(userVersion), 0} {
		head = be32(head, n)
	}
	head = append(head, make([]byte, 24)...)
	head = be32(be32(head, 2), 3046001)
	copy(w.pages[0], head)
	return bytes.Join(w.pages, nil), nil
}

// free adds free pages until there are as many as asked for, and says how many it added and where their list begins.
func (w *writer) free(pages int) (count, trunk int) {
	pages = min(pages, maxFile/page)
	for len(w.pages) < pages {
		// A page of the list names the next one of it, how many pages it lists, and these.
		n := min(pages-len(w.pages)-1, page/4-8)
		b := be32(be32(make([]byte, 0, page), trunk), n)
		trunk = len(w.pages) + 1
		for i := range n {
			b = be32(b, trunk+1+i)
		}
		w.pages = append(w.pages, b[:page])
		for range n {
			w.pages = append(w.pages, make([]byte, page))
		}
		count += n + 1
	}
	return count, trunk
}

// rows writes what is in a table, and says on which page that begins.
func (w *writer) rows(t Table) (int, error) {
	cells := make([]cell, 0, len(t.Rows))
	if t.Order != nil {
		keys := make([][]any, 0, len(t.Rows))
		for _, r := range t.Rows {
			keys = append(keys, choose(r, t.Order))
		}
		return w.keys(keys)
	}
	for i, r := range t.Rows {
		id := i + 1
		if t.Key > 0 {
			id, _ = r[t.Key-1].(int)
			r = slices.Clone(r)
			r[t.Key-1] = nil // it is the number of the row
		}
		cells = append(cells, w.row(record(r), id))
	}
	slices.SortStableFunc(cells, func(a, b cell) int { return cmp.Compare(a.id, b.id) })
	return w.tree(cells, true, false)
}

func (w *writer) index(t Table, x Index) (int, error) {
	var keys [][]any
	for i, r := range t.Rows {
		if x.Only != nil && !x.Only(r) {
			continue
		}
		k := choose(r, x.Cols)
		for _, c := range t.Order[:t.First] { // a row without a number is found by its key
			if !slices.Contains(x.Cols, c) {
				k = append(k, r[c])
			}
		}
		switch {
		case t.Order != nil:
		case t.Key > 0:
			k = append(k, r[t.Key-1])
		default:
			k = append(k, i+1)
		}
		keys = append(keys, k)
	}
	return w.keys(keys)
}

func choose(row []any, cols []int) []any {
	k := make([]any, 0, len(cols)+1)
	for _, c := range cols {
		k = append(k, row[c])
	}
	return k
}

// keys writes the tree of an index, which holds nothing else than its keys.
func (w *writer) keys(keys [][]any) (int, error) {
	slices.SortFunc(keys, func(a, b []any) int { return slices.CompareFunc(a, b, compare) })
	cells := make([]cell, 0, len(keys))
	for _, k := range keys {
		p := record(k)
		cells = append(cells, cell{body: w.spill(varint(nil, uint64(len(p))), p, (page-12)*64/255-23)})
	}
	return w.tree(cells, false, false)
}

// cell is a row or a key as it lies in a page. A row has a number.
type cell struct {
	id   int
	body []byte
}

func (w *writer) row(payload []byte, id int) cell {
	head := varint(varint(nil, uint64(len(payload))), uint64(id)) //nolint:gosec // as SQLite has it
	return cell{id: id, body: w.spill(head, payload, page-35)}
}

// spill puts a payload behind a head, and what is too long for a page, which is more than most bytes, on pages of its own.
func (w *writer) spill(head, payload []byte, most int) []byte {
	if len(payload) <= most {
		return append(head, payload...)
	}
	least := (page-12)*32/255 - 23
	here := least + (len(payload)-least)%(page-4)
	if here > most {
		here = least
	}
	out := be32(append(head, payload[:here]...), len(w.pages)+1)
	for rest := payload[here:]; len(rest) > 0; {
		n := min(len(rest), page-4)
		next := len(w.pages) + 2
		if n == len(rest) {
			next = 0
		}
		w.pages = append(w.pages, append(be32(make([]byte, 0, page), next), rest[:n]...)[:page])
		rest = rest[n:]
	}
	return out
}

// tree lays out cells on pages, with pages over them if there are several, and says which is the one on top. In a tree of
// rows the pages above say which row is the last of each page, in one of keys they hold a key themselves. The tree of
// the schema has the first page, which has the head of the file in it.
func (w *writer) tree(cells []cell, rows, first bool) (int, error) {
	start, leafKind, overKind := 0, byte(0x0a), byte(0x02)
	if rows {
		leafKind, overKind = 0x0d, 0x05
	}
	if first {
		start = 100
	}
	top := func(b []byte) int {
		if first {
			w.pages[0] = b
			return 1
		}
		w.pages = append(w.pages, b)
		return len(w.pages)
	}
	last := 0 // the page after the last cell, of a level above the leaves
	for kind := leafKind; ; kind = overKind {
		if fits(cells, start, kind) == len(cells) {
			return top(layout(kind, cells, start, last)), nil
		}
		var over []cell
		for from := 0; ; {
			n := from + fits(cells[from:], 0, kind)
			if n == from {
				return 0, ErrLarge
			}
			if n == len(cells) {
				w.pages = append(w.pages, layout(kind, cells[from:], 0, last))
				break
			}
			// The cell after a page of keys goes up. There must be one left for the page that follows.
			next, up := n, cells[n-1]
			if !rows || kind == overKind {
				if n == len(cells)-1 {
					n--
				}
				next, up = n+1, cells[n]
			}
			right := 0
			if kind == overKind { // the page under the cell that goes up is the last of this one
				right = int(binary.BigEndian.Uint32(up.body))
				up.body = up.body[4:]
			}
			w.pages = append(w.pages, layout(kind, cells[from:n], 0, right))
			if rows {
				up.body = varint(nil, uint64(up.id)) //nolint:gosec // as SQLite has it
			}
			up.body = append(be32(nil, len(w.pages)), up.body...)
			over = append(over, up)
			from = next
		}
		cells, last = over, len(w.pages)
	}
}

// fits says how many of the cells go on a page.
func fits(cells []cell, start int, kind byte) int {
	size := start + 8
	if kind <= 0x05 {
		size += 4
	}
	for i, c := range cells {
		if size += max(len(c.body), 4) + 2; size > page {
			return i
		}
	}
	return len(cells)
}

// layout is a page of cells: their places from the front, and they themselves from the back.
func layout(kind byte, cells []cell, start, right int) []byte {
	b, head := make([]byte, page), start+8
	if kind <= 0x05 {
		binary.BigEndian.PutUint32(b[head:], uint32(right)) //nolint:gosec // the number of a page
		head += 4
	}
	end := page
	for i, c := range cells {
		end -= max(len(c.body), 4) // no cell is smaller, for it may have to hold the place of a free block
		copy(b[end:], c.body)
		binary.BigEndian.PutUint16(b[head+2*i:], uint16(end)) //nolint:gosec // within a page
	}
	b[start] = kind
	binary.BigEndian.PutUint16(b[start+3:], uint16(len(cells))) //nolint:gosec // within a page
	binary.BigEndian.PutUint16(b[start+5:], uint16(end))        //nolint:gosec // within a page
	return b
}

func be32(b []byte, n int) []byte {
	return binary.BigEndian.AppendUint32(b, uint32(n)) //nolint:gosec // numbers of pages and bytes, which are small
}

func varint(b []byte, v uint64) []byte {
	var l []byte
	if v > 1<<56-1 { // nine bytes, the last of which has all its bits
		l, v = append(l, byte(v)), v>>8
		for range 8 {
			l = append(l, byte(v&0x7f)|0x80)
			v >>= 7
		}
	} else {
		for l = append(l, byte(v&0x7f)); v > 0x7f; {
			v >>= 7
			l = append(l, byte(v&0x7f)|0x80)
		}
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
			kind, n := whole(v)
			kinds = append(kinds, kind)
			for i := n - 1; i >= 0; i-- {
				body = append(body, byte(v>>(8*i)))
			}
		case float64:
			body = binary.BigEndian.AppendUint64(body, math.Float64bits(v))
			kinds = append(kinds, 7)
		case string:
			body = append(body, v...)
			kinds = varint(kinds, uint64(13+2*len(v)))
		case []byte:
			body = append(body, v...)
			kinds = varint(kinds, uint64(12+2*len(v)))
		default:
			kinds = append(kinds, 0)
		}
	}
	n := len(kinds) + 1
	if n > 0x7f {
		n++
	}
	return append(append(varint(nil, uint64(n)), kinds...), body...)
}

// whole is how a number is kept: its kind, and in how many bytes.
func whole(v int) (kind byte, n int) {
	switch v {
	case 0:
		return 8, 0
	case 1:
		return 9, 0
	}
	for i, n := range []int{1, 2, 3, 4, 6} {
		if most := 1 << (8*n - 1); v >= -most && v < most {
			return byte(i + 1), n
		}
	}
	return 6, 8
}

// compare puts values in the order that an index has them in.
func compare(a, b any) int {
	class := func(v any) int {
		switch v.(type) {
		case int, float64:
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
		if b, ok := b.(int); ok {
			return cmp.Compare(a, b)
		}
		return cmp.Compare(float64(a), number(b))
	case float64:
		return cmp.Compare(a, number(b))
	case string:
		return strings.Compare(a, b.(string)) //nolint:forcetypeassert // of the same class
	case []byte:
		return bytes.Compare(a, b.([]byte)) //nolint:forcetypeassert // of the same class
	}
	return 0
}

func number(v any) float64 {
	if n, ok := v.(int); ok {
		return float64(n)
	}
	f, _ := v.(float64)
	return f
}
