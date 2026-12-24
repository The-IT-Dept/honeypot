package mssql

import (
	"strings"
	"time"
)

func now() time.Time { return time.Now().UTC() }

// procs are those a client calls by number.
var procs = map[uint16]string{1: "sp_cursor", 2: "sp_cursoropen", 3: "sp_cursorprepare", 4: "sp_cursorexecute", 5: "sp_cursorprepexec", 6: "sp_cursorunprepare", 7: "sp_cursorfetch", 8: "sp_cursoroption",
	9: "sp_cursorclose", 10: "sp_executesql", 11: "sp_prepare", 12: "sp_execute", 13: "sp_prepexec", 14: "sp_prepexecrpc", 15: "sp_unprepare"}

// rpc runs a procedure a client calls directly, which is how drivers send a query with parameters.
func (x *conn) rpc(b []byte) {
	r := &reader{b: b}
	name := ""
	if n := int(r.u16()); n == 0xffff {
		name = procs[r.u16()]
	} else {
		name = decode(r.take(2 * n))
		if i := strings.LastIndexByte(name, '.'); i >= 0 {
			name = name[i+1:]
		}
		name = strings.Trim(name, "[]")
	}
	r.u16() // options
	var a args
	for !r.bad && len(r.b) > 0 && len(a) < 256 {
		n := decode(r.take(2 * int(r.u8())))
		r.u8() // status
		v := r.value()
		if r.bad {
			break
		}
		a = append(a, arg{name: strings.ToLower(n), v: v})
	}
	defer func() {
		if e := recover(); e != nil {
			if _, ok := e.(stop); !ok {
				panic(e)
			}
		}
	}()
	place := func(i int) string {
		if i < len(a) {
			return text(a[i].v)
		}
		return ""
	}
	low := strings.ToLower(name)
	var s string
	switch low {
	case "sp_executesql", "sp_prepare", "sp_cursoropen":
		s = place(0)
		if low != "sp_executesql" {
			s = place(1)
			if low == "sp_prepare" {
				s = place(2)
			}
		}
	case "sp_prepexec":
		s = place(2)
	case "sp_execute":
		if n, ok := number(a.get(0, "")); ok && n > 0 && n <= int64(len(x.prepared)) {
			s = x.prepared[n-1]
		}
	default:
		s = "EXEC " + name
		for i, v := range a {
			if i > 0 {
				s += ","
			}
			if s += " "; v.name != "" {
				s += v.name + "="
			}
			s += "'" + strings.ReplaceAll(clip(text(v.v), 8000), "'", "''") + "'"
		}
	}
	if s != "" {
		x.command(s, low)
	}
	handle := int64(0)
	if low == "sp_prepare" || low == "sp_prepexec" {
		if len(x.prepared) < maxKept && len(s) < 64<<10 {
			x.prepared = append(x.prepared, s)
		}
		handle = int64(len(x.prepared))
	}
	switch low {
	case "sp_prepare", "sp_unprepare", "sp_cursorclose", "sp_cursorunprepare":
	case "sp_prepexec", "sp_execute", "sp_cursoropen":
		skip := map[string]int{"sp_prepexec": 3, "sp_execute": 1, "sp_cursoropen": 5}[low]
		decl := ""
		if low == "sp_prepexec" {
			decl = place(1)
		}
		x.inside++
		x.executeSQL(append(args{{v: s}, {v: decl}}, a[min(skip, len(a)):]...))
		x.inside--
	default:
		x.call(name, a)
		return
	}
	x.out = append(x.out, 0x79, 0, 0, 0, 0)
	if handle > 0 { // its first parameter comes back
		x.out = append(x.out, 0xac, 0, 0, 0, 1, 0, 0)
		if !x.old() {
			x.out = append(x.out, 0, 0)
		}
		x.out = le.AppendUint32(append(x.out, 0, 0, 0x26, 4, 4), uint32(handle)) //nolint:gosec // small
	}
	x.ended(0xfe, 0, 0xe0, 0)
}

// reader takes values from a request. Once one is not there, bad is set and the rest are empty.
type reader struct {
	b   []byte
	bad bool
}

func (r *reader) take(n int) []byte {
	if n < 0 || n > len(r.b) {
		r.b, r.bad = nil, true
		return nil
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v
}

func (r *reader) u8() byte {
	if v := r.take(1); v != nil {
		return v[0]
	}
	return 0
}

func (r *reader) u16() uint16 {
	if v := r.take(2); v != nil {
		return le.Uint16(v)
	}
	return 0
}

func (r *reader) u32() uint32 {
	if v := r.take(4); v != nil {
		return le.Uint32(v)
	}
	return 0
}

// value reads a parameter's type and then its value.
func (r *reader) value() value {
	t := r.u8()
	switch t {
	case 0x30, 0x32: // tinyint, bit
		return int64(r.u8())
	case 0x34:
		return int64(int16(r.u16())) //nolint:gosec // it is signed
	case 0x38:
		return int64(int32(r.u32())) //nolint:gosec // it is signed
	case 0x7f:
		return integer(r.take(8))
	case 0x3e, 0x3d, 0x3c:
		r.take(8)
		return nil
	case 0x3b, 0x3a, 0x7a:
		r.take(4)
		return nil
	case 0x26, 0x68: // integers and bits of any size
		r.u8()
		return integer(r.take(int(r.u8())))
	case 0x24, 0x6d, 0x6e, 0x6f, 0x28, 0x29, 0x2a, 0x2b, 0x6a, 0x6c: // read past, and not used
		switch t {
		case 0x28:
		case 0x6a, 0x6c:
			r.take(3)
		default:
			r.u8()
		}
		r.take(int(r.u8()))
		return nil
	case 0xe7, 0xef, 0xa7, 0xaf, 0xa5, 0xad:
		long := r.u16() == 0xffff
		if t != 0xa5 && t != 0xad {
			r.take(5)
		}
		var b []byte
		if long {
			if b = r.chunks(); b == nil {
				return nil
			}
		} else if n := r.u16(); n != 0xffff {
			b = r.take(int(n))
		} else {
			return nil
		}
		return stringOf(t, b)
	case 0x63, 0x23, 0x22: // the old long types
		r.u32()
		if t != 0x22 {
			r.take(5)
		}
		n := r.u32()
		if n == 0xffffffff {
			return nil
		}
		if n > maxMessage {
			r.bad = true
			return nil
		}
		return stringOf(t, r.take(int(n)))
	}
	r.bad = true
	return nil
}

func stringOf(t byte, b []byte) value {
	switch t {
	case 0xe7, 0xef, 0x63:
		return decode(b)
	case 0xa5, 0xad, 0x22:
		return b
	}
	return narrow(b)
}

func integer(b []byte) value {
	switch len(b) {
	case 1:
		return int64(b[0])
	case 2:
		return int64(int16(le.Uint16(b))) //nolint:gosec // it is signed
	case 4:
		return int64(int32(le.Uint32(b))) //nolint:gosec // it is signed
	case 8:
		return int64(le.Uint64(b)) //nolint:gosec // it is signed
	}
	return nil
}

// chunks reads a value sent in pieces. They are joined where they lie, so it takes no memory of its own to speak of.
func (r *reader) chunks() []byte {
	if n := r.take(8); r.bad || le.Uint64(n) == 1<<64-1 { // NULL, with no pieces
		return nil
	}
	var b []byte
	for {
		n := r.u32()
		if n == 0 || r.bad {
			return b
		}
		if n > maxMessage {
			r.bad = true
			return nil
		}
		b = append(b, r.take(int(n))...)
	}
}
