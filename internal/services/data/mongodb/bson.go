package mongodb

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

// doc is a BSON document: its fields, in order.
type doc []field

type field struct {
	k string
	v any
}

// The Go types that stand for BSON's: float64, string, doc, array, []byte, oid, bool, time.Time, nil, int32, int64, and
// raw for the ones that are only passed on.
type (
	array []any
	oid   [12]byte
	raw   struct {
		kind byte
		b    []byte
	}
)

var errBSON = errors.New("mongodb: bad BSON")

const (
	maxDepth   = 32 // of what a visitor sends
	maxNesting = 180
	maxFields  = 200_000 // in one message, counting those of documents inside documents
)

type decoder struct {
	left, deep int
	charge     func(n int) bool // for memory, or nil
}

// decode reads the document at the start of b and returns what follows it.
func decode(b []byte) (doc, []byte, error) {
	return (&decoder{left: maxFields, deep: maxDepth}).doc(b, 0)
}

func (d *decoder) doc(b []byte, depth int) (doc, []byte, error) {
	if len(b) < 5 || depth > d.deep {
		return nil, nil, errBSON
	}
	n := int(int32(binary.LittleEndian.Uint32(b)))
	if n < 5 || n > len(b) || b[n-1] != 0 {
		return nil, nil, errBSON
	}
	rest := b[n:]
	b = b[4 : n-1]
	var out doc
	for len(b) > 0 {
		if d.left--; d.left < 0 || d.left%1024 == 0 && d.charge != nil && !d.charge(100*1024) {
			return nil, nil, errBSON
		}
		kind := b[0]
		i := bytes.IndexByte(b[1:min(len(b), 1025)], 0)
		if i < 0 {
			return nil, nil, errBSON
		}
		k := string(b[1 : 1+i])
		b = b[2+i:]
		v, after, err := d.value(kind, b, depth)
		if err != nil {
			return nil, nil, err
		}
		b = after
		out = append(out, field{k, v})
	}
	return out, rest, nil
}

func (d *decoder) value(kind byte, b []byte, depth int) (any, []byte, error) {
	fixed := map[byte]int{1: 8, 7: 12, 8: 1, 9: 8, 0x10: 4, 0x11: 8, 0x12: 8, 0x13: 16}[kind]
	if len(b) < fixed {
		return nil, nil, errBSON
	}
	le := binary.LittleEndian
	switch kind {
	case 1:
		return math.Float64frombits(le.Uint64(b)), b[8:], nil
	case 2, 0x0d, 0x0e:
		if len(b) < 5 {
			return nil, nil, errBSON
		}
		n := int(int32(le.Uint32(b)))
		if n < 1 || n > len(b)-4 || b[3+n] != 0 {
			return nil, nil, errBSON
		}
		return string(b[4 : 3+n]), b[4+n:], nil
	case 3:
		v, r, err := d.doc(b, depth+1)
		return v, r, err
	case 4:
		v, r, err := d.doc(b, depth+1)
		a := make(array, len(v))
		for i := range v {
			a[i] = v[i].v
		}
		return a, r, err
	case 5:
		if len(b) < 5 {
			return nil, nil, errBSON
		}
		n := int(int32(le.Uint32(b)))
		if n < 0 || n > len(b)-5 {
			return nil, nil, errBSON
		}
		if b[4] != 0 { // a UUID, say
			return raw{kind, append([]byte(nil), b[:5+n]...)}, b[5+n:], nil
		}
		return append([]byte(nil), b[5:5+n]...), b[5+n:], nil
	case 7:
		return oid(b[:12]), b[12:], nil
	case 8:
		return b[0] != 0, b[1:], nil
	case 9:
		return time.UnixMilli(int64(le.Uint64(b))).UTC(), b[8:], nil
	case 6, 0x0a, 0x7f, 0xff:
		return nil, b, nil
	case 0x0b: // a regular expression: two C strings
		p, r, ok := strings.Cut(string(b[:min(len(b), 2048)]), "\x00")
		o, _, ok2 := strings.Cut(r, "\x00")
		if !ok || !ok2 {
			return nil, nil, errBSON
		}
		n := len(p) + len(o) + 2
		return raw{kind, append([]byte(nil), b[:n]...)}, b[n:], nil
	case 0x10:
		return int32(le.Uint32(b)), b[4:], nil
	case 0x11, 0x13:
		return raw{kind, append([]byte(nil), b[:fixed]...)}, b[fixed:], nil
	case 0x12:
		return int64(le.Uint64(b)), b[8:], nil
	}
	return nil, nil, errBSON
}

// size is the length of v, or some length past most, and seen how many fields were looked at to find it. The parts of a
// document may be the same one over and over, so that it is far longer than the memory it takes.
func size(v any, most int) (n, seen int) {
	s := sizer{most: most}
	s.add(v, 0)
	return s.n, s.seen
}

type sizer struct{ n, most, seen int }

func (s *sizer) add(v any, depth int) {
	switch v := v.(type) {
	case doc:
		s.n += 5
		for _, f := range v {
			if s.seen++; s.n > s.most {
				return
			}
			s.n += 2 + len(f.k)
			s.add(f.v, depth+1)
		}
	case array:
		s.n += 5
		for i, x := range v {
			if s.seen++; s.n > s.most {
				return
			}
			s.n += 2 + len(strconv.Itoa(i))
			s.add(x, depth+1)
		}
	case string:
		s.n += 5 + len(v)
	case []byte:
		s.n += 5 + len(v)
	case raw:
		s.n += len(v.b)
	case oid:
		s.n += 12
	case bool:
		s.n++
	case int, int32:
		s.n += 4
	case float64, int64, time.Time:
		s.n += 8
	}
	if depth > maxNesting {
		s.n = max(s.n, s.most+1)
	}
}

func (d doc) append(b []byte) []byte {
	at := len(b)
	b = append(b, 0, 0, 0, 0)
	for _, f := range d {
		b = put(b, f.k, f.v)
	}
	b = append(b, 0)
	binary.LittleEndian.PutUint32(b[at:], uint32(len(b)-at))
	return b
}

func put(b []byte, k string, v any) []byte {
	le := binary.LittleEndian
	head := func(kind byte) { b = append(append(append(b, kind), k...), 0) }
	switch v := v.(type) {
	case float64:
		head(1)
		return le.AppendUint64(b, math.Float64bits(v))
	case string:
		head(2)
		return append(append(le.AppendUint32(b, uint32(len(v)+1)), v...), 0)
	case doc:
		head(3)
		return v.append(b)
	case array:
		head(4)
		at := len(b)
		b = append(b, 0, 0, 0, 0)
		for i := range v {
			b = put(b, strconv.Itoa(i), v[i])
		}
		b = append(b, 0)
		le.PutUint32(b[at:], uint32(len(b)-at))
		return b
	case []byte:
		head(5)
		return append(append(le.AppendUint32(b, uint32(len(v))), 0), v...)
	case oid:
		head(7)
		return append(b, v[:]...)
	case bool:
		if head(8); v {
			return append(b, 1)
		}
		return append(b, 0)
	case time.Time:
		head(9)
		return le.AppendUint64(b, uint64(v.UnixMilli()))
	case int32:
		head(0x10)
		return le.AppendUint32(b, uint32(v))
	case int:
		head(0x10)
		return le.AppendUint32(b, uint32(int32(v)))
	case int64:
		head(0x12)
		return le.AppendUint64(b, uint64(v))
	case raw:
		head(v.kind)
		return append(b, v.b...)
	}
	head(0x0a)
	return b
}

func (d doc) get(k string) any {
	for _, f := range d {
		if f.k == k {
			return f.v
		}
	}
	return nil
}

func (d doc) str(k string) string { s, _ := d.get(k).(string); return s }

// number reads any of the numeric types.
func number(v any) (float64, bool) {
	switch v := v.(type) {
	case float64:
		return v, true
	case int32:
		return float64(v), true
	case int64:
		return float64(v), true
	case int:
		return float64(v), true
	}
	return 0, false
}

// show writes a value as the shell would, stopping soon after limit bytes.
func show(b *strings.Builder, v any, limit int) {
	if b.Len() > limit {
		return
	}
	switch v := v.(type) {
	case doc:
		b.WriteString("{")
		for i, f := range v {
			if i > 0 {
				b.WriteString(", ")
			}
			b.WriteString(f.k[:min(len(f.k), limit)] + ": ")
			if show(b, f.v, limit); b.Len() > limit {
				b.WriteString("…")
				return
			}
		}
		b.WriteString("}")
	case array:
		b.WriteString("[")
		for i, x := range v {
			if i > 0 {
				b.WriteString(", ")
			}
			if show(b, x, limit); b.Len() > limit {
				b.WriteString("…")
				return
			}
		}
		b.WriteString("]")
	case string:
		b.WriteString(strconv.Quote(v[:min(len(v), limit)]))
	case oid:
		b.WriteString("ObjectId('" + hex.EncodeToString(v[:]) + "')")
	case []byte:
		b.WriteString("BinData(0, '" + hex.EncodeToString(v[:min(len(v), 64)]) + "')")
	case time.Time:
		b.WriteString("ISODate('" + v.Format("2006-01-02T15:04:05.000Z") + "')")
	case raw:
		if v.kind == 0x0b {
			p := strings.SplitN(string(v.b), "\x00", 3)
			b.WriteString("/" + p[0] + "/" + p[1])
			return
		}
		if v.kind == 5 && len(v.b) == 21 {
			b.WriteString("UUID('" + hex.EncodeToString(v.b[5:]) + "')")
			return
		}
		fmt.Fprintf(b, "<type %d>", v.kind)
	case nil:
		b.WriteString("null")
	default:
		fmt.Fprint(b, v)
	}
}

func (d doc) String() string {
	var b strings.Builder
	show(&b, d, 6000)
	return b.String()
}
