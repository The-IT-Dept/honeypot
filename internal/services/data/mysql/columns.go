package mysql

import (
	"encoding/binary"
	"math"
	"strconv"
	"strings"

	"github.com/the-it-dept/honeypot/internal/services/data/sqldb"
)

// column describes one of a result's columns.
func (x *conn) column(c sqldb.Column, m sqldb.Meta) []byte {
	id, width := x.sql.Charset()
	if !m.Text {
		id = 63 // bytes, and what is no text
	} else if uint64(m.Size)*uint64(width) < 1<<32 {
		m.Size *= width
	}
	b := []byte{3, 'd', 'e', 'f'}
	for _, v := range []string{m.DB, m.Alias, m.Table, c.Name, m.Name} {
		b = str(b, v[:min(len(v), 256)])
	}
	b = binary.LittleEndian.AppendUint32(append(b, 12, id, 0), m.Size)
	return append(b, m.Code, byte(m.Flags), byte(m.Flags>>8), m.Dec, 0, 0)
}

// The widths of the types that are sent as numbers.
var widths = map[byte]int{1: 1, 2: 2, 13: 2, 3: 4, 9: 4, 8: 8, 4: 4, 5: 8}

// encode makes a row, in the text form or the binary one of a prepared statement.
func encode(row []sqldb.Value, meta []sqldb.Meta, bin bool) []byte {
	var b []byte
	if bin {
		b = make([]byte, 1+(len(row)+9)/8)
	}
	for i, v := range row {
		switch {
		case v.T == sqldb.Null && bin:
			b[1+(i+2)/8] |= 1 << ((i + 2) % 8)
		case v.T == sqldb.Null:
			b = append(b, 0xfb)
		case bin:
			b = cell(b, v.S, meta[i].Code)
		default:
			b = str(b, v.S)
		}
	}
	return b
}

// cell adds a value as its type has it.
func cell(b []byte, v string, code byte) []byte {
	if w := widths[code]; w > 0 {
		var n uint64
		switch f, _ := strconv.ParseFloat(v, 64); code {
		case 4:
			n = uint64(math.Float32bits(float32(f)))
		case 5:
			n = math.Float64bits(f)
		default:
			if i, err := strconv.ParseInt(v, 10, 64); err == nil {
				n = uint64(i)
			} else if n, err = strconv.ParseUint(v, 10, 64); err != nil {
				n = uint64(int64(f))
			}
		}
		return append(b, binary.LittleEndian.AppendUint64(nil, n)[:w]...)
	}
	switch code {
	case 7, 10, 12:
		return moment(b, v)
	case 11:
		return span(b, v)
	}
	return str(b, v)
}

// pieces are the numbers of a date or a time.
func pieces(v string) (n [7]int) {
	v, part, _ := strings.Cut(v, ".")
	for i, w := range strings.FieldsFunc(v, func(r rune) bool { return r < '0' || r > '9' }) {
		if i < 6 {
			n[i], _ = strconv.Atoi(w)
		}
	}
	n[6], _ = strconv.Atoi((part + "000000")[:6])
	return n
}

// moment adds a date, with the time of day unless that is midnight.
func moment(b []byte, v string) []byte {
	n := pieces(v)
	size := 11
	switch {
	case n == [7]int{}:
		return append(b, 0)
	case n[6] != 0:
	case n[3]|n[4]|n[5] != 0:
		size = 7
	default:
		size = 4
	}
	w := binary.LittleEndian.AppendUint32([]byte{byte(n[0]), byte(n[0] >> 8), byte(n[1]), byte(n[2]), byte(n[3]), byte(n[4]), byte(n[5])}, uint32(n[6]))
	return append(append(b, byte(size)), w[:size]...)
}

// span adds a TIME, which can be more than a day and less than nothing.
func span(b []byte, v string) []byte {
	n := pieces(v)
	h, m, s, us := n[0], n[1], n[2], n[6]
	if h|m|s|us == 0 {
		return append(b, 0)
	}
	w := []byte{0}
	if strings.HasPrefix(v, "-") {
		w[0] = 1
	}
	w = binary.LittleEndian.AppendUint32(w, uint32(h/24))
	w = append(w, byte(h%24), byte(m), byte(s))
	if us != 0 {
		w = binary.LittleEndian.AppendUint32(w, uint32(us))
	}
	return append(append(b, byte(len(w))), w...)
}
