package postgres

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"math"
	"strconv"

	"github.com/the-it-dept/honeypot/internal/services/data/sqldb"
	"github.com/the-it-dept/honeypot/internal/services/net/wire"
)

// fields takes a message apart. Once something is missing, everything is empty and bad is set.
type fields struct {
	b   []byte
	bad bool
}

func (f *fields) take(n int) []byte {
	if n < 0 || n > len(f.b) {
		f.b, f.bad = nil, true
		return nil
	}
	v := f.b[:n]
	f.b = f.b[n:]
	return v
}

func (f *fields) u8() byte {
	if v := f.take(1); v != nil {
		return v[0]
	}
	return 0
}

func (f *fields) u16() uint16 {
	if v := f.take(2); v != nil {
		return binary.BigEndian.Uint16(v)
	}
	return 0
}

func (f *fields) u32() uint32 {
	if v := f.take(4); v != nil {
		return binary.BigEndian.Uint32(v)
	}
	return 0
}

func (f *fields) text() string {
	i := bytes.IndexByte(f.b, 0)
	if i < 0 {
		f.b, f.bad = nil, true
		return ""
	}
	v := string(f.b[:i])
	f.b = f.b[i+1:]
	return v
}

func (x *conn) bind(f *fields) {
	name, from := f.text(), f.text()
	st, ok := x.stmts[from]
	if !ok {
		x.stop("26000", `prepared statement "`+from+`" does not exist`)
		return
	}
	var formats []uint16
	for range min(int(f.u16()), len(f.b)/2) {
		formats = append(formats, f.u16())
	}
	p := &portal{sql: st.sql}
	for i := range min(int(f.u16()), len(f.b)/4) {
		n := int32(f.u32())
		if n == -1 {
			p.args = append(p.args, sqldb.Value{})
			continue
		}
		v := f.take(int(n))
		bin := len(formats) == 1 && formats[0] == 1 || i < len(formats) && formats[i] == 1
		oid := uint32(0)
		if i < len(st.params) {
			oid = st.params[i]
		}
		p.args = append(p.args, value(v, oid, bin))
	}
	if f.bad || len(x.portals) >= 256 && name != "" {
		x.stop("08P01", "invalid message format")
		return
	}
	if len(p.args) > 0 {
		args := make([]string, 0, len(p.args))
		for _, a := range p.args[:min(len(p.args), 64)] {
			args = append(args, a.S)
		}
		wire.Note(x.c.Sess, "db.bind", "sql", st.sql, "args", args)
	}
	x.portals[name] = p
	x.msg('2', nil)
}

// value reads an argument.
func value(b []byte, oid uint32, bin bool) sqldb.Value {
	number := func(n int64) sqldb.Value { return sqldb.Value{S: strconv.FormatInt(n, 10), T: sqldb.Int} }
	switch {
	case !bin:
		t := sqldb.Text
		if oid == 20 || oid == 21 || oid == 23 {
			t = sqldb.Int
		}
		return sqldb.Value{S: string(b), T: t}
	case (oid == 20 || oid == 21 || oid == 23) && len(b) == 8:
		return number(int64(binary.BigEndian.Uint64(b)))
	case (oid == 20 || oid == 21 || oid == 23) && len(b) == 4:
		return number(int64(int32(binary.BigEndian.Uint32(b))))
	case (oid == 20 || oid == 21 || oid == 23) && len(b) == 2:
		return number(int64(int16(binary.BigEndian.Uint16(b))))
	case oid == 16 && len(b) == 1:
		return sqldb.Value{S: map[bool]string{true: "t", false: "f"}[b[0] != 0], T: sqldb.Bool}
	case oid == 701 && len(b) == 8:
		return sqldb.Value{S: strconv.FormatFloat(math.Float64frombits(binary.BigEndian.Uint64(b)), 'g', -1, 64), T: sqldb.Float}
	case oid == 17:
		return sqldb.Value{S: `\x` + hex.EncodeToString(b), T: sqldb.Text}
	}
	return sqldb.Value{S: string(b), T: sqldb.Text}
}

func (x *conn) describe(ctx context.Context, f *fields) {
	kind, name := f.u8(), f.text()
	if kind == 'S' {
		st, ok := x.stmts[name]
		if !ok {
			x.stop("26000", `prepared statement "`+name+`" does not exist`)
			return
		}
		n := sqldb.Params(st.sql, sqldb.Postgres)
		b := binary.BigEndian.AppendUint16(nil, uint16(n))
		for i := range n {
			oid := uint32(25)
			if i < len(st.params) && st.params[i] != 0 {
				oid = st.params[i]
			}
			b = binary.BigEndian.AppendUint32(b, oid)
		}
		x.msg('t', b)
		x.sql.Args = nil
		x.shape(x.sql.Describe(ctx, st.sql))
		return
	}
	p := x.portals[name]
	if p == nil {
		x.stop("34000", `portal "`+name+`" does not exist`)
		return
	}
	x.sql.Args = p.args
	x.shape(x.sql.Describe(ctx, p.sql))
}

func (x *conn) shape(cols []sqldb.Column) {
	if cols == nil {
		x.msg('n', nil)
		return
	}
	x.columns(cols, true)
}

func (x *conn) execute(ctx context.Context, name string) {
	p := x.portals[name]
	if p == nil {
		x.stop("34000", `portal "`+name+`" does not exist`)
		return
	}
	x.sql.Args = p.args
	res := x.sql.Exec(ctx, p.sql)
	if len(res) == 0 {
		x.msg('I', nil)
		return
	}
	if !x.result(res[0], true) {
		x.broken = true
	}
}
