package mssql

import (
	"crypto/tls"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/the-it-dept/honeypot/internal/winshell"
)

var collation = []byte{9, 4, 0xd0, 0, 0x34} // SQL_Latin1_General_CP1_CI_AS

// tls12 is for TLS inside TDS packets, where a client counts the messages of an older handshake.
func (x *conn) tls12() *tls.Config {
	c := winshell.TLS(x.d, winshell.SQLServer)
	c.MaxVersion = tls.VersionTLS12
	return c
}

func utf16le(s string, most int) []byte {
	u := utf16.Encode([]rune(s))
	u = u[:min(len(u), most)]
	b := make([]byte, 0, 2*len(u))
	for _, c := range u {
		b = le.AppendUint16(b, c)
	}
	return b
}

// short is a string after its length in a byte.
func short(s string) []byte { b := utf16le(s, 255); return append([]byte{byte(len(b) / 2)}, b...) }

// change says that something about the session is now different.
func change(b []byte, what byte, now, was []byte) []byte {
	b = le.AppendUint16(append(b, 0xe3), uint16(1+len(now)+len(was))) //nolint:gosec // two short strings
	return append(append(append(b, what), now...), was...)
}

func (x *conn) changedDB(b []byte, was string) []byte {
	b = change(b, 1, short(x.db), short(was))
	return x.notice(b, 0xab, problem{5701, 2, 0, "Changed database context to '" + x.db + "'."})
}

// problem is a message of the server's: its number, state, severity and text.
type problem struct {
	number       int
	state, class byte
	text         string
}

func (p *problem) Error() string { return p.text }

// notice adds an error (0xaa) or a message (0xab).
func (x *conn) notice(b []byte, token byte, p problem) []byte {
	t := utf16le(p.text, 2048)
	m := le.AppendUint32(nil, uint32(p.number))                                      //nolint:gosec // positive
	m = append(le.AppendUint16(append(m, p.state, p.class), uint16(len(t)/2)), t...) //nolint:gosec // bounded above
	m = append(append(m, short(x.d.Machine.WinHostname)...), 0)
	if m = le.AppendUint16(m, 1); !x.old() {
		m = append(m, 0, 0)
	}
	return append(le.AppendUint16(append(b, token), uint16(len(m))), m...) //nolint:gosec // bounded above
}

const (
	doneMore  = 1
	doneError = 2
	doneCount = 0x10
)

func (x *conn) appendDone(b []byte, token byte, status, command uint16, rows int) []byte {
	b = le.AppendUint16(le.AppendUint16(append(b, token), status), command)
	if x.old() {
		return le.AppendUint32(b, uint32(rows)) //nolint:gosec // bounded
	}
	return le.AppendUint64(b, uint64(rows)) //nolint:gosec // not negative
}

// value is one of T-SQL's. Its Go type says which: nil, int64, string, []byte or time.Time.
type value any

func text(v value) string {
	switch v := v.(type) {
	case string:
		return v
	case int64:
		return strconv.FormatInt(v, 10)
	case []byte:
		return string(v)
	case time.Time:
		return v.Format("Jan _2 2006  3:04PM")
	}
	return ""
}

func number(v value) (int64, bool) {
	switch v := v.(type) {
	case int64:
		return v, true
	case string:
		n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
		return n, err == nil
	}
	return 0, false
}

// table is a result, or something to select from.
type table struct {
	cols []string
	rows [][]value
	wide int // the most characters of its strings, 4000 if 0
}

// append writes the table as tokens: its columns, then its rows.
func (x *conn) appendTable(b []byte, t table) []byte {
	b = le.AppendUint16(append(b, 0x81), uint16(len(t.cols))) //nolint:gosec // bounded by the parser
	kinds := make([]byte, len(t.cols))
	wide := t.wide
	if wide == 0 {
		wide = 4000
	}
	for i, name := range t.cols {
		kinds[i] = kindOf(t.rows, i)
		if !x.old() {
			b = append(b, 0, 0)
		}
		b = append(b, 0, 0, 9, 0, kinds[i])
		switch kinds[i] {
		case 0x26, 0x6f:
			b = append(b, 8)
		case 0xa5:
			b = le.AppendUint16(b, 8000)
		default:
			b = append(le.AppendUint16(b, uint16(2*wide)), collation...) //nolint:gosec // at most 8000
		}
		b = append(b, short(name)...)
	}
	for _, r := range t.rows {
		b = append(b, 0xd1)
		for i, v := range r {
			switch kinds[i] {
			case 0x26:
				if n, ok := v.(int64); ok {
					b = le.AppendUint64(append(b, 8), uint64(n)) //nolint:gosec // the bits are what is sent
				} else {
					b = append(b, 0)
				}
			case 0x6f:
				if d, ok := v.(time.Time); ok {
					day := d.Unix() / 86400
					b = le.AppendUint32(append(b, 8), uint32(day+25567))                                                  //nolint:gosec // since 1900
					b = le.AppendUint32(b, uint32((d.Unix()-day*86400)*300+int64(d.Nanosecond())*300/int64(time.Second))) //nolint:gosec // less than a day
				} else {
					b = append(b, 0)
				}
			default:
				var s []byte
				switch y := v.(type) {
				case nil:
					b = append(b, 0xff, 0xff)
					continue
				case []byte:
					if s = y[:min(len(y), 8000)]; kinds[i] != 0xa5 {
						s = utf16le(fmt.Sprintf("0x%X", s), wide)
					}
				default:
					s = utf16le(text(v), wide)
				}
				b = append(le.AppendUint16(b, uint16(len(s))), s...) //nolint:gosec // at most 8000
			}
		}
	}
	return b
}

// kindOf picks a type for a column by what is in it.
func kindOf(rows [][]value, i int) byte {
	kind := byte(0)
	for _, r := range rows {
		k := byte(0xe7)
		switch r[i].(type) {
		case nil:
			continue
		case int64:
			k = 0x26
		case []byte:
			k = 0xa5
		case time.Time:
			k = 0x6f
		}
		if kind != 0 && kind != k {
			return 0xe7
		}
		kind = k
	}
	if kind == 0 {
		return 0xe7
	}
	return kind
}
