// Package pgdump writes and reads the custom format of pg_dump, of the version that PostgreSQL 16 writes: a head, a
// table of contents, and the rows of each table as a zlib stream.
package pgdump

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"io"
	"strconv"
	"strings"
	"time"
)

// The parts that an entry may belong to.
const (
	None = iota + 1
	Pre
	Data
	Post
)

// Entry is a line of the table of contents. Its number is its place, from 1, unless ID says otherwise.
type Entry struct {
	ID, Section     int
	Table, OID      uint32
	Tag, Desc       string
	Def, Drop, Copy string
	Schema, Owner   string
	Method          string // of access to a table
	Needs           []int
	Rows            []byte // what COPY reads, its end with it, of an entry that has data
	has             bool
}

// Archive is a dump of one database.
type Archive struct {
	DB         string
	At         time.Time
	Server, By string // the versions of the server and of pg_dump
	Entries    []Entry

	Version [3]byte // these are of an archive that was read
	Packed  byte    // 0 is not at all, 1 is gzip, 2 LZ4 and 3 zstd
	off     int
}

const magic = "PGDMP"

// ErrShort is of an archive that ends too early.
var ErrShort = errors.New("could not read from input file: end of file")

type writer struct{ bytes.Buffer }

func (w *writer) int(v int) {
	sign := byte(0)
	if v < 0 {
		sign, v = 1, -v
	}
	w.WriteByte(sign)
	w.Write(binary.LittleEndian.AppendUint32(nil, uint32(v))) //nolint:gosec // it is the length of something held, or a small number
}

func (w *writer) str(s string) { w.int(len(s)); w.WriteString(s) }

// maybe writes a string that there need not be.
func (w *writer) maybe(s string) {
	if s == "" {
		w.int(-1)
		return
	}
	w.str(s)
}

// Bytes is the archive as a file.
func (a *Archive) Bytes() []byte {
	w := &writer{}
	w.WriteString(magic + "\x01\x0f\x00\x04\x08\x01\x01") // version 1.15-0, integers of 4 bytes, offsets of 8, custom, gzip
	t := a.At
	for _, v := range []int{t.Second(), t.Minute(), t.Hour(), t.Day(), int(t.Month()) - 1, t.Year() - 1900, 0} {
		w.int(v)
	}
	w.str(a.DB)
	w.str(a.Server)
	w.str(a.By)
	w.int(len(a.Entries))
	offsets := make([]int, len(a.Entries))
	for i, e := range a.Entries {
		w.int(e.id(i))
		w.int(map[bool]int{true: 1}[e.Rows != nil])
		w.str(strconv.FormatUint(uint64(e.Table), 10))
		w.str(strconv.FormatUint(uint64(e.OID), 10))
		w.str(e.Tag)
		w.str(e.Desc)
		w.int(e.Section)
		w.str(e.Def)
		w.str(e.Drop)
		w.maybe(e.Copy)
		w.maybe(e.Schema)
		if e.Method != "" || e.Desc == "CONSTRAINT" {
			w.str("") // the usual tablespace
		} else {
			w.int(-1)
		}
		w.maybe(e.Method)
		w.str(e.Owner)
		w.str("false")
		for _, d := range e.Needs {
			w.str(strconv.Itoa(d))
		}
		w.int(-1)
		offsets[i] = w.Len()
		w.WriteString("\x03\x00\x00\x00\x00\x00\x00\x00\x00") // it has no data
	}
	at := make([]int, len(a.Entries))
	for i, e := range a.Entries {
		if e.Rows == nil {
			continue
		}
		at[i] = w.Len()
		w.WriteByte(1) // rows, not a large object
		w.int(e.id(i))
		var b bytes.Buffer
		z := zlib.NewWriter(&b)
		_, _ = z.Write(e.Rows)
		_ = z.Close()
		for b.Len() > 0 {
			part := b.Next(4096)
			w.int(len(part))
			w.Write(part)
		}
		w.int(0)
	}
	out := w.Bytes()
	for i, n := range at {
		if n > 0 {
			out[offsets[i]] = 2
			binary.LittleEndian.PutUint64(out[offsets[i]+1:], uint64(n)) //nolint:gosec // it is a place in the buffer
		}
	}
	return out
}

func (e Entry) id(i int) int {
	if e.ID != 0 {
		return e.ID
	}
	return i + 1
}

const (
	most      = 4 << 10   // entries of an archive
	longest   = 256 << 10 // of a string
	mostNames = 1 << 20   // of all strings
)

type reader struct {
	r         io.Reader
	size, off int
	left      int
	err       error
}

func (r *reader) bytes(n int) []byte {
	if r.err == nil && (n < 0 || n > longest || n > r.left) {
		r.err = errors.New("found unexpected string length in archive")
	}
	if r.err != nil {
		return make([]byte, min(max(n, 0), 8))
	}
	b := make([]byte, n)
	r.left -= n
	if _, err := io.ReadFull(r.r, b); err != nil {
		r.err = ErrShort
	}
	return b
}

func (r *reader) byte() byte { return r.bytes(1)[0] }

func (r *reader) int() int {
	sign, v := r.byte(), 0
	for i := range r.size {
		if b := r.byte(); i < 4 {
			v |= int(b) << (8 * i)
		}
	}
	if sign != 0 {
		return -v
	}
	return v
}

func (r *reader) str() (string, bool) {
	n := r.int()
	if r.err != nil || n < 0 {
		return "", false
	}
	return string(r.bytes(n)), true
}

// Read reads the head and the table of contents of an archive. The rows are left where they are: see RowsOf.
func Read(in io.Reader) (*Archive, error) {
	r := &reader{r: in, size: 4, off: 8, left: mostNames}
	if string(r.bytes(len(magic))) != magic {
		if r.err != nil {
			return nil, r.err
		}
		return nil, errors.New("input file does not appear to be a valid archive")
	}
	a := &Archive{Version: [3]byte(r.bytes(3))}
	v := int(a.Version[0])<<8 | int(a.Version[1])
	if r.err == nil && (v < 1<<8|12 || v > 1<<8|16) {
		return nil, errors.New("unsupported version (" + a.version() + ") in file header")
	}
	r.size, r.off = int(r.byte()), int(r.byte())
	form := r.byte()
	if r.err == nil && (r.size < 4 || r.size > 8 || r.off < 1 || r.off > 8) {
		return nil, errors.New("sanity check on integer size (" + strconv.Itoa(r.size) + ") failed")
	}
	if r.err == nil && form != 1 {
		return nil, errors.New("expected format (1) differs from format found in file (" + strconv.Itoa(int(form)) + ")")
	}
	a.off = r.off
	if v >= 1<<8|15 {
		a.Packed = r.byte()
	} else if r.int() != 0 {
		a.Packed = 1
	}
	var t [7]int
	for i := range t {
		t[i] = r.int()
	}
	a.At = time.Date(1900+t[5]%10000, time.Month(t[4]%12+1), t[3]%32, t[2]%24, t[1]%60, t[0]%61, 0, time.UTC)
	a.DB, _ = r.str()
	a.Server, _ = r.str()
	a.By, _ = r.str()
	n := r.int()
	if r.err == nil && (n < 0 || n > most) {
		return nil, errors.New("entry ID " + strconv.Itoa(n) + " out of range -- perhaps a corrupt TOC")
	}
	for range n {
		if r.err != nil {
			break
		}
		a.Entries = append(a.Entries, r.entry(v))
	}
	return a, r.err
}

func (r *reader) entry(v int) (e Entry) {
	number := func() uint32 {
		s, _ := r.str()
		n, _ := strconv.ParseUint(s, 10, 32)
		return uint32(n) //nolint:gosec // it was read as 32 bits
	}
	e.ID, e.has = r.int(), r.int() != 0
	e.Table, e.OID = number(), number()
	e.Tag, _ = r.str()
	e.Desc, _ = r.str()
	e.Section = r.int()
	e.Def, _ = r.str()
	e.Drop, _ = r.str()
	e.Copy, _ = r.str()
	e.Schema, _ = r.str()
	_, _ = r.str()
	if v >= 1<<8|14 {
		e.Method, _ = r.str()
	}
	if v >= 1<<8|16 {
		_ = r.int() // what kind of relation it is
	}
	e.Owner, _ = r.str()
	_, _ = r.str()
	for r.err == nil {
		s, ok := r.str()
		if !ok {
			break
		}
		if d, err := strconv.Atoi(s); err == nil && len(e.Needs) < 1000 {
			e.Needs = append(e.Needs, d)
		}
	}
	_ = r.bytes(1 + r.off) // where its rows are
	return e
}

func (a *Archive) version() string {
	return strconv.Itoa(int(a.Version[0])) + "." + strconv.Itoa(int(a.Version[1])) + "-" + strconv.Itoa(int(a.Version[2]))
}

// List is what pg_restore -l says of an archive that was read.
func (a *Archive) List() string {
	var b strings.Builder
	name := func(s string) string { return strings.NewReplacer("\n", " ", "\r", " ").Replace(s) }
	packed := "unknown"
	if l := []string{"none", "gzip", "lz4", "zstd"}; int(a.Packed) < len(l) {
		packed = l[a.Packed]
	}
	b.WriteString(";\n; Archive created at " + a.At.Format("2006-01-02 15:04:05 MST") + "\n;     dbname: " + name(a.DB) + "\n;     TOC Entries: " + strconv.Itoa(len(a.Entries)) + "\n;     Compression: " + packed +
		"\n;     Dump Version: " + a.version() + "\n;     Format: CUSTOM\n;     Integer: 4 bytes\n;     Offset: " + strconv.Itoa(a.off) + " bytes\n;     Dumped from database version: " + a.Server + "\n;     Dumped by pg_dump version: " + a.By + "\n;\n;\n; Selected TOC Entries:\n;\n")
	for _, e := range a.Entries {
		if e.special() {
			continue
		}
		schema := e.Schema
		if schema == "" {
			schema = "-"
		}
		b.WriteString(strconv.Itoa(e.ID) + "; " + strconv.FormatUint(uint64(e.Table), 10) + " " + strconv.FormatUint(uint64(e.OID), 10) + " " + e.Desc + " " + schema + " " + name(e.Tag) + " " + name(e.Owner) + "\n")
	}
	return b.String()
}

// special entries are settings, and the database itself: only -C asks for that.
func (e Entry) special() bool {
	switch e.Desc {
	case "ENCODING", "STDSTRINGS", "SEARCHPATH", "DATABASE", "DATABASE PROPERTIES":
		return true
	}
	return false
}

// Script writes the archive as the statements that pg_restore makes of it. in goes on behind the table of contents;
// the rows are taken in the order in which they lie there, and most is how much of them is unpacked.
func (a *Archive) Script(w io.Writer, in io.Reader, schema, data bool, most int64) error {
	put := func(s string) { _, _ = io.WriteString(w, s) }
	put("--\n-- PostgreSQL database dump\n--\n\n-- Dumped from database version " + a.Server + "\n-- Dumped by pg_dump version " + a.By + "\n\nSET statement_timeout = 0;\nSET lock_timeout = 0;\nSET idle_in_transaction_session_timeout = 0;\n")
	for _, e := range a.Entries {
		switch e.Desc {
		case "ENCODING", "SEARCHPATH":
			put(e.Def)
		case "STDSTRINGS":
			put(strings.ReplaceAll(e.Def, "'", ""))
		}
	}
	put("SET check_function_bodies = false;\nSET xmloption = content;\nSET client_min_messages = warning;\nSET row_security = off;\n\n")
	if schema {
		put("SET default_tablespace = '';\n\nSET default_table_access_method = heap;\n\n")
	}
	head := func(e Entry) {
		kind, of := e.Desc, e.Schema
		if of == "" {
			of = "-"
		}
		pre := ""
		if e.has {
			pre = "Data for "
		}
		put("--\n-- " + pre + "Name: " + e.Tag + "; Type: " + kind + "; Schema: " + of + "; Owner: " + e.Owner + "\n--\n\n")
	}
	r := &reader{r: in, size: 4, off: a.off, left: 1 << 30}
	for _, e := range a.Entries {
		rows := e.has || e.Desc == "SEQUENCE SET"
		if e.special() || rows && !data || !rows && !schema {
			continue
		}
		head(e)
		if !e.has {
			put(e.Def + "\n")
			if e.Owner != "" && (e.Desc == "TABLE" || e.Desc == "SEQUENCE") {
				put("\nALTER " + e.Desc + " " + e.Schema + "." + e.Tag + " OWNER TO " + e.Owner + ";\n\n")
			}
			continue
		}
		put(e.Copy)
		z := &parts{r: r}
		if r.byte() != 1 || r.int() != e.ID {
			if r.err != nil {
				return r.err
			}
			return errors.New("could not find block ID " + strconv.Itoa(e.ID) + " in archive -- possibly corrupt archive")
		}
		var from io.Reader = z
		switch a.Packed {
		case 0:
		case 1:
			u, err := zlib.NewReader(z)
			if err != nil {
				return errors.Join(errors.New("could not uncompress data"), r.err)
			}
			from = u
		default:
			return errors.New("unsupported compression in archive")
		}
		n, err := io.Copy(w, io.LimitReader(from, most))
		if most -= n; err != nil {
			return errors.New("could not uncompress data")
		}
		if _, err := io.Copy(io.Discard, z); err != nil {
			return err
		}
	}
	put("--\n-- PostgreSQL database dump complete\n--\n\n")
	return nil
}

// parts reads the pieces of a stream up to the empty one that ends it.
type parts struct {
	r    *reader
	left []byte
	done bool
}

func (p *parts) Read(b []byte) (int, error) {
	if len(p.left) == 0 && !p.done {
		n := p.r.int()
		if p.done = n == 0; !p.done {
			p.left = p.r.bytes(n)
		}
	}
	if p.r.err != nil {
		return 0, p.r.err
	}
	if p.done {
		return 0, io.EOF
	}
	n := copy(b, p.left)
	p.left = p.left[n:]
	return n, nil
}
