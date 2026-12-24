package cc

import "strings"

// ctype is a scalar, or a pointer to one: size is that of what it holds, and of what a pointer points at.
type ctype struct {
	size uint8 // 1, 2, 4 or 8; 0 for void
	uns  bool
	flt  bool
	ptr  uint8
}

var (
	tInt    = ctype{size: 4}
	tLong   = ctype{size: 8}
	tULong  = ctype{size: 8, uns: true}
	tDouble = ctype{size: 8, flt: true}
	tText   = ctype{size: 1, ptr: 1}
)

func (t ctype) width() int {
	if t.ptr > 0 {
		return 8
	}
	return max(int(t.size), 1)
}

// to is the type of what a pointer points at.
func (t ctype) to() ctype { t.ptr--; return t }

// mem is an array of cells, one for each element. Reading past its end is what crashes a C program.
type mem struct{ v []val }

type val struct {
	i int64
	f float64
	m *mem // what a pointer points into, at i
	t ctype
}

func (v val) truth() bool { return v.i != 0 || v.f != 0 || v.m != nil }

func (v val) float() float64 {
	if v.t.flt && v.t.ptr == 0 {
		return v.f
	}
	if v.t.uns {
		return float64(uint64(v.i))
	}
	return float64(v.i)
}

// as converts a value as an assignment does.
func (v val) as(t ctype) val {
	switch {
	case t.ptr > 0:
		v.t = t
		return v
	case t.flt:
		f := v.float()
		if t.size == 4 {
			f = float64(float32(f))
		}
		return val{f: f, t: t}
	}
	i := v.i
	if v.t.flt && v.t.ptr == 0 {
		i = int64(v.f)
	}
	return val{i: cut(i, t), t: t}
}

func cut(i int64, t ctype) int64 {
	switch {
	case t.size == 1 && t.uns:
		return int64(uint8(i))
	case t.size == 1:
		return int64(int8(i))
	case t.size == 2 && t.uns:
		return int64(uint16(i))
	case t.size == 2:
		return int64(int16(i))
	case t.size == 4 && t.uns:
		return int64(uint32(i))
	case t.size == 4:
		return int64(int32(i))
	}
	return i
}

func number64(i int64) val { return val{i: i, t: tInt}.as(tLong) }
func integer(i int) val    { return val{i: int64(i), t: tInt} }

func text(s string) val {
	m := &mem{v: make([]val, len(s)+1)}
	for i := range m.v {
		m.v[i].t = ctype{size: 1}
	}
	for i := range len(s) {
		m.v[i].i = int64(int8(s[i]))
	}
	return val{m: m, t: tText}
}

// crash is how a program ends that did something it must not.
type crash struct {
	msg    string
	status int
}

var (
	segv = crash{"Segmentation fault (core dumped)", 139}
	fpe  = crash{"Floating point exception (core dumped)", 136}
)

// cell is the element i further on, read as what the pointer points at.
func (v val) cell(i int64) *val {
	if v.m == nil || v.t.ptr == 0 || v.i+i < 0 || v.i+i >= int64(len(v.m.v)) {
		panic(segv)
	}
	c := &v.m.v[v.i+i]
	if t := v.t.to(); c.t != t {
		*c = c.as(t)
	}
	return c
}

// str reads the text a pointer points at, up to its NUL.
func (v val) str() string {
	var b strings.Builder
	for i := int64(0); ; i++ {
		c := v.cell(i)
		if c.i == 0 {
			return b.String()
		}
		b.WriteByte(byte(c.i))
	}
}

// put writes a text and its NUL.
func (v val) put(s string) {
	for i := range len(s) {
		c := v.cell(int64(i))
		*c = val{i: int64(int8(s[i])), t: ctype{size: 1}}
	}
	*v.cell(int64(len(s))) = val{t: ctype{size: 1}}
}
