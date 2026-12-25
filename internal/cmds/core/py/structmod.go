package py

import (
	"math"
	"math/big"
	"slices"
	"strings"
)

// This file is the modules _struct and array.

var structError = excType("struct.error", ExceptionT)

// packed is a format of struct: how the values of a record lie in bytes.
type packed struct {
	text  string
	items []packItem
	size  int
	n     int // of values
	big   bool
}

type packItem struct {
	c        byte
	at, size int
	n        int // of values, or for s and p the length
}

var packedT = holding("_struct.Struct")

func (*packed) pyType() *Type { return packedT }

var nativeSize = map[byte]int{'x': 1, 'c': 1, 'b': 1, 'B': 1, '?': 1, 'h': 2, 'H': 2, 'i': 4, 'I': 4, 'l': 8, 'L': 8, 'q': 8, 'Q': 8, 'n': 8, 'N': 8, 'e': 2, 'f': 4, 'd': 8, 's': 1, 'p': 1, 'P': 8}

func (t *Thread) packing(v Value) *packed {
	text := ""
	switch x := base(v).(type) {
	case string:
		text = x
	case Bytes:
		text = string(x)
	case *packed:
		return x
	default:
		t.raise(TypeError, "Struct() argument 1 must be a str or bytes object, not %s", t.typeName(v))
	}
	p := &packed{text: text}
	f, native := text, true
	if f != "" && strings.IndexByte("@=<>!", f[0]) >= 0 {
		native = f[0] == '@'
		p.big = f[0] == '>' || f[0] == '!'
		f = f[1:]
	}
	for i := 0; i < len(f); i++ {
		c := f[i]
		if isSpaceB(c) {
			continue
		}
		n, counted := 1, false
		if digit(c) {
			counted = true
			for n = 0; i < len(f) && digit(f[i]); i++ {
				if n = n*10 + int(f[i]-'0'); n > maxText {
					t.raise(structError, "total struct size too long")
				}
			}
			if i == len(f) {
				t.raise(structError, "repeat count given without format specifier")
			}
			c = f[i]
		}
		size := nativeSize[c]
		if size == 0 || !native && strings.IndexByte("nNP", c) >= 0 {
			t.raise(structError, "bad char in struct format")
		}
		if native {
			p.size += -p.size & (size - 1)
		} else if c == 'l' || c == 'L' {
			size = 4
		}
		it := packItem{c: c, at: p.size, size: size, n: n}
		if p.size += size * n; p.size > maxText {
			t.raise(structError, "total struct size too long")
		}
		switch {
		case c == 'x' || n == 0 && c != 's' && c != 'p' && counted:
			continue
		case c == 's' || c == 'p':
			p.n++
		default:
			p.n += n
		}
		p.items = push(t, p.items, it)
	}
	return p
}

func putInt(b []byte, n uint64, big bool) {
	for i := range b {
		if big {
			b[len(b)-1-i] = byte(n)
		} else {
			b[i] = byte(n)
		}
		n >>= 8
	}
}

func getInt(b []byte, big bool) (n uint64) {
	for i := range b {
		if big {
			n = n<<8 | uint64(b[i])
		} else {
			n |= uint64(b[i]) << (8 * i)
		}
	}
	return n
}

// wholeOf is an integer as its bits, in range for the size.
func (t *Thread) wholeOf(v Value, size int, signed bool, tell func(lo, hi string)) uint64 {
	n := t.intOf(v)
	if n == nil {
		t.raise(structError, "required argument is not an integer")
	}
	b := toBig(n)
	hi := new(big.Int).Lsh(big.NewInt(1), uint(size*8))
	lo := new(big.Int)
	if signed {
		hi.Rsh(hi, 1)
		lo.Neg(hi)
	}
	if b.Cmp(lo) < 0 || b.Cmp(hi) >= 0 {
		tell(lo.String(), hi.Sub(hi, big.NewInt(1)).String())
	}
	if b.IsInt64() {
		return uint64(b.Int64())
	}
	return b.Uint64()
}

func (p *packed) put(t *Thread, b []byte, a []Value) {
	if len(a) != p.n {
		t.raise(structError, "pack expected %d items for packing (got %d)", p.n, len(a))
	}
	for _, it := range p.items {
		if it.c == 's' || it.c == 'p' {
			if !t.isBytes(a[0]) {
				t.raise(structError, "argument for '%c' must be a bytes object", it.c)
			}
			s := t.bytesOf(a[0])
			a = a[1:]
			d := b[it.at : it.at+it.n]
			if it.c == 'p' && it.n > 0 {
				d[0] = byte(copy(d[1:], s[:min(len(s), 255)]))
			} else {
				copy(d, s)
			}
			continue
		}
		for i := range it.n {
			p.one(t, it, b[it.at+i*it.size:it.at+(i+1)*it.size], a[0])
			a = a[1:]
		}
	}
}

func (p *packed) one(t *Thread, it packItem, b []byte, v Value) {
	switch it.c {
	case 'c':
		if !t.isBytes(v) || len(t.bytesOf(v)) != 1 {
			t.raise(structError, "char format requires a bytes object of length 1")
		}
		b[0] = t.bytesOf(v)[0]
	case '?':
		if t.truth(v) {
			b[0] = 1
		}
	case 'e', 'f', 'd':
		f := 0.0
		if t.catch(func() { f = t.float(v) }, TypeError) != nil {
			t.raise(structError, "required argument is not a float")
		}
		switch it.c {
		case 'd':
			putInt(b, math.Float64bits(f), p.big)
		case 'f':
			g := float32(f)
			if p.text != "" && strings.IndexByte("=<>!", p.text[0]) >= 0 && math.IsInf(float64(g), 0) && !math.IsInf(f, 0) {
				t.raise(OverflowError, "float too large to pack with f format")
			}
			putInt(b, uint64(math.Float32bits(g)), p.big)
		default:
			h, ok := halfBits(f)
			if !ok {
				t.raise(OverflowError, "float too large to pack with e format")
			}
			putInt(b, uint64(h), p.big)
		}
	default:
		signed := it.c >= 'a'
		putInt(b, t.wholeOf(v, it.size, signed, func(lo, hi string) {
			if it.c == 'P' {
				t.raise(structError, "int too large to convert")
			}
			t.raise(structError, "'%c' format requires %s <= number <= %s", it.c, lo, hi)
		}), p.big)
	}
}

// halfBits is a float of 16 bits, rounded to even.
func halfBits(f float64) (uint16, bool) {
	s := uint16(math.Float64bits(f) >> 48 & 0x8000)
	a := math.Abs(f)
	switch {
	case math.IsNaN(f):
		return s | 0x7e00, true
	case math.IsInf(f, 0):
		return s | 0x7c00, true
	case a >= 65520:
		return 0, false
	case a < 1.0/16384:
		return s | uint16(math.RoundToEven(a*(1<<24))), true
	}
	m, e := math.Frexp(a)
	n := int(math.RoundToEven(m*2048)) + (e+13)<<10
	return s | uint16(n), true
}

func halfFloat(h uint16) float64 {
	e, m := int(h>>10&31), float64(h&1023)
	f := 0.0
	switch e {
	case 0:
		f = math.Ldexp(m, -24)
	case 31:
		if f = math.Inf(1); m != 0 {
			return math.NaN()
		}
	default:
		f = math.Ldexp(m+1024, e-25)
	}
	if h&0x8000 != 0 {
		return -f
	}
	return f
}

func (p *packed) get(t *Thread, b []byte) []Value {
	t.charge(24 * p.n)
	out := t.values(p.n)[:0]
	for _, it := range p.items {
		d := b[it.at:]
		switch it.c {
		case 's':
			out = t.push(out, Bytes(t.copied(d[:it.n])))
			continue
		case 'p':
			if it.n == 0 {
				out = t.push(out, Bytes(""))
				continue
			}
			out = t.push(out, Bytes(t.copied(d[1:1+min(int(d[0]), it.n-1)])))
			continue
		}
		for i := range it.n {
			x := d[i*it.size : (i+1)*it.size]
			n := getInt(x, p.big)
			var v Value
			switch it.c {
			case 'c':
				v = Bytes(t.copied(x))
			case '?':
				v = n != 0
			case 'e':
				v = halfFloat(uint16(n))
			case 'f':
				v = float64(math.Float32frombits(uint32(n)))
			case 'd':
				v = math.Float64frombits(n)
			default:
				if it.c >= 'a' {
					s := 64 - 8*it.size
					v = int64(n<<s) >> s
				} else {
					v = norm(new(big.Int).SetUint64(n))
				}
			}
			out = t.push(out, v)
		}
	}
	return out
}

func (t *Thread) packStruct(f string, a []Value) string {
	p := t.packing(f)
	b := t.zeros(p.size)
	p.put(t, b, a)
	return t.copied(b)
}

func (t *Thread) unpackStruct(f string, b []byte) []Value {
	p := t.packing(f)
	if len(b) < p.size {
		t.raise(structError, "unpack requires a buffer of %d bytes", p.size)
	}
	return p.get(t, b)
}

func init() {
	m := library("_struct", nil)
	m.set("error", structError)
	m.set("Struct", packedT)
	m.set("__doc__", "Functions to convert between Python values and C structs.")
	m.fn("_clearcache", "", func(*Thread, []Value) Value { return None })
	m.fn("calcsize", "format, /", func(t *Thread, a []Value) Value { return int64(t.packing(a[0]).size) })
	packedT.make = func(t *Thread, a []Value, kw *Kw) Value {
		return t.packing(fn("Struct", "cls, format", nil).bind(t, a, kw, 1)[1])
	}
	packedT.attr("format", func(_ *Thread, v Value) Value { return base(v).(*packed).text })
	packedT.attr("size", func(_ *Thread, v Value) Value { return int64(base(v).(*packed).size) })
	both := func(name, par string, f func(t *Thread, p *packed, a []Value) Value) {
		m.fn(name, "format, "+par, func(t *Thread, a []Value) Value { return f(t, t.packing(a[0]), a[1:]) })
		packedT.def(name, par, func(t *Thread, a []Value) Value { return f(t, a[0].(*packed), a[1:]) })
	}
	at := func(t *Thread, p *packed, v Value, n int, what, for1 string) int {
		off := 0
		if v != nil {
			off = int(t.index(v))
		}
		if off < 0 {
			if off+n < 0 {
				t.raise(structError, "offset %d out of range for %d-byte buffer", off, n)
			}
			if off+p.size > 0 {
				if what == "pack_into" {
					t.raise(structError, "no space to pack %d bytes at offset %d", p.size, off)
				}
				t.raise(structError, "not enough data to unpack %d bytes at offset %d", p.size, off)
			}
			off += n
		}
		if n-off < p.size {
			t.raise(structError, "%s requires a buffer of at least %d bytes for %s %d bytes at offset %d (actual buffer size is %d)", what, off+p.size, for1, p.size, off, n)
		}
		return off
	}
	both("pack", "*v", func(t *Thread, p *packed, a []Value) Value {
		t.sized(p.size)
		b := t.zeros(p.size)
		p.put(t, b, a[0].(*Tuple).l)
		return Bytes(t.copied(b))
	})
	both("pack_into", "buffer, offset, *v", func(t *Thread, p *packed, a []Value) Value {
		if _, ok := base(a[0]).(Bytes); ok {
			t.raise(TypeError, "argument must be read-write bytes-like object, not bytes")
		}
		to := t.writable(a[0])
		l := a[2].(*Tuple).l
		if len(l) != p.n {
			t.raise(structError, "pack_into expected %d items for packing (got %d)", p.n, len(l))
		}
		off := at(t, p, a[1], len(to.b), "pack_into", "packing")
		b := t.zeros(p.size)
		p.put(t, b, l)
		to.b = to.b[off:]
		to.put(b)
		return None
	})
	both("unpack", "buffer, /", func(t *Thread, p *packed, a []Value) Value {
		b := t.bytesOf(a[0])
		if len(b) != p.size {
			t.raise(structError, "unpack requires a buffer of %d bytes", p.size)
		}
		return NewTuple(p.get(t, b)...)
	})
	both("unpack_from", "buffer, offset=", func(t *Thread, p *packed, a []Value) Value {
		b := t.bytesOf(a[0])
		return NewTuple(p.get(t, b[at(t, p, a[1], len(b), "unpack_from", "unpacking"):])...)
	})
	both("iter_unpack", "buffer, /", func(t *Thread, p *packed, a []Value) Value {
		b := t.bytesOf(a[0])
		if p.size == 0 {
			t.raise(structError, "cannot iteratively unpack with a struct of length 0")
		}
		if len(b)%p.size != 0 {
			t.raise(structError, "iterative unpacking requires a buffer of a multiple of %d bytes", p.size)
		}
		i := 0
		return newIter(unpackIterT, a[0], func(t *Thread) (Value, bool) {
			if i+p.size > len(b) {
				return nil, false
			}
			i += p.size
			return NewTuple(p.get(t, b[i-p.size:i])...), true
		})
	})
	arrays()
}

var unpackIterT = func() *Type { c := newType("_struct.unpack_iterator"); iterator(c); return c }()

// array is array.array.
type array struct {
	c    byte
	size int
	b    []byte
}

var arrayT = holding("array.array")

func (*array) pyType() *Type               { return arrayT }
func (x *array) weight(*weigher) int       { return cap(x.b) }
func (x *array) buffer() []byte            { return x.b }
func (x *array) len() int                  { return len(x.b) / x.size }
func (x *array) item(c byte) packItem      { return packItem{c: c, size: x.size, n: 1} }
func (x *array) at(t *Thread, i int) Value { return x.one(t, x.b[i*x.size:]) }
func (x *array) make(b []byte) *array      { return &array{c: x.c, size: x.size, b: b} }
func (x *array) slice(t *Thread, s *Slice) *array {
	lo, hi, step := t.bounds(s, x.len())
	out := x.make(nil)
	for i := lo; step > 0 && i < hi || step < 0 && i > hi; i += step {
		out.b = push(t, out.b, x.b[i*x.size:(i+1)*x.size]...)
	}
	return out
}

func (x *array) one(t *Thread, b []byte) Value {
	if x.c == 'u' || x.c == 'w' {
		return chr(rune(getInt(b[:4], false)))
	}
	return (&packed{items: []packItem{x.item(x.c)}, n: 1}).get(t, b)[0]
}

func (x *array) bits(t *Thread, v Value) []byte {
	b := t.zeros(x.size)
	switch x.c {
	case 'u', 'w':
		s, ok := base(v).(string)
		if !ok {
			t.raise(TypeError, "array item must be a unicode character, not %s", t.typeName(v))
		}
		r := t.runes(s)
		if len(r) != 1 {
			t.raise(TypeError, "array item must be a unicode character, not str")
		}
		putInt(b, uint64(r[0]), false)
	case 'f', 'd':
		(&packed{}).one(t, x.item(x.c), b, t.float(v))
	default:
		if t.intOf(v) == nil {
			t.raise(TypeError, "'%s' object cannot be interpreted as an integer", t.typeName(v))
		}
		name := map[byte]string{'b': "signed char", 'B': "unsigned byte integer", 'h': "signed short integer", 'H': "unsigned short", 'i': "signed integer", 'I': "unsigned int"}[x.c]
		n := toBig(t.intOf(v))
		putInt(b, t.wholeOf(v, x.size, x.c >= 'a', func(string, string) {
			switch {
			case name == "" || x.c == 'I' && n.Sign() < 0:
				if n.Sign() < 0 && x.c < 'a' {
					t.raise(OverflowError, "can't convert negative value to unsigned int")
				}
				t.raise(OverflowError, "int too big to convert")
			case n.Sign() < 0:
				t.raise(OverflowError, "%s is less than minimum", name)
			}
			t.raise(OverflowError, "%s is greater than maximum", name)
		}), false)
	}
	return b
}

func (x *array) extend(t *Thread, v Value) {
	if y, ok := base(v).(*array); ok {
		if y.c != x.c {
			t.raise(TypeError, "can only extend with array of same kind")
		}
		t.sized(len(y.b))
		x.b = push(t, x.b, y.b...)
		return
	}
	t.each(v, func(v Value) bool {
		t.charge(x.size)
		x.b = push(t, x.b, x.bits(t, v)...)
		return true
	})
}

func arrays() {
	m := library("array", nil)
	m.set("array", arrayT)
	m.set("ArrayType", arrayT)
	m.set("typecodes", "bBuhHiIlLqQfd")
	m.fn("_array_reconstructor", "arraytype, typecode, mformat_code, items, /", func(t *Thread, a []Value) Value {
		return t.call(a[0], []Value{a[1], a[3]}, nil)
	})
	c := arrayT
	c.dict.SetStr("__hash__", None)
	of := func(v Value) *array { return base(v).(*array) }
	c.make = func(t *Thread, a []Value, kw *Kw) Value {
		b := fn("array", "cls, typecode, initializer=, /", nil).bind(t, a, kw, 1)
		s, ok := base(b[1]).(string)
		if !ok || len(s) != 1 {
			t.raise(TypeError, "array() argument 1 must be a unicode character, not %s", t.typeName(b[1]))
		}
		if strings.IndexByte("bBuhHiIlLqQfd", s[0]) < 0 {
			t.raise(ValueError, "bad typecode (must be b, B, u, h, H, i, I, l, L, q, Q, f or d)")
		}
		x := &array{c: s[0], size: nativeSize[s[0]]}
		if s[0] == 'u' {
			x.size = 4
		}
		switch y := base(b[2]).(type) {
		case nil:
		case Bytes, *ByteArray:
			raw := t.bytesOf(y)
			if len(raw)%x.size != 0 {
				t.raise(ValueError, "bytes length not a multiple of item size")
			}
			t.sized(len(raw))
			x.b = t.together(raw)
		case string:
			if x.c != 'u' {
				t.raise(TypeError, "cannot use a str to initialize an array with typecode '%c'", x.c)
			}
			x.extend(t, y)
		case *array:
			for i := range y.len() {
				x.b = push(t, x.b, x.bits(t, y.at(t, i))...)
			}
		default:
			x.extend(t, b[2])
		}
		return x
	}
	c.attr("typecode", func(_ *Thread, v Value) Value { return string(rune(of(v).c)) })
	c.attr("itemsize", func(_ *Thread, v Value) Value { return int64(of(v).size) })
	c.def("__len__", "", func(_ *Thread, a []Value) Value { return int64(of(a[0]).len()) })
	c.def("__repr__", "", func(t *Thread, a []Value) Value {
		x := of(a[0])
		if x.len() == 0 {
			return t.sprintf("array('%c')", x.c)
		}
		if x.c == 'u' {
			return t.cat("array('u', ", t.repr(t.method(x, "tounicode")), ")")
		}
		return t.sprintf("array('%c', %s)", x.c, t.repr(t.method(x, "tolist")))
	})
	c.def("__iter__", "", func(_ *Thread, a []Value) Value {
		x, i := of(a[0]), 0
		return newIter(arrayIterT, x, func(t *Thread) (Value, bool) {
			if i >= x.len() {
				return nil, false
			}
			i++
			return x.at(t, i-1), true
		})
	})
	c.def("__getitem__", "key, /", func(t *Thread, a []Value) Value {
		x := of(a[0])
		if s, ok := a[1].(*Slice); ok {
			return x.slice(t, s)
		}
		return x.at(t, t.place(a[1], x.len(), "array"))
	})
	c.def("__setitem__", "key, value, /", func(t *Thread, a []Value) Value {
		x := of(a[0])
		if s, ok := a[1].(*Slice); ok {
			y, ok := base(a[2]).(*array)
			if !ok {
				t.raise(TypeError, "can only assign array (not \"%s\") to array slice", t.typeName(a[2]))
			}
			lo, hi, step := t.bounds(s, x.len())
			if step == 1 {
				hi = max(lo, hi)
				x.b = t.together(x.b[:lo*x.size], y.b, x.b[hi*x.size:])
				return None
			}
			if n := sliceLen(lo, hi, step); n != y.len() {
				t.raise(ValueError, "attempt to assign array of size %d to extended slice of size %d", y.len(), n)
			}
			for i := range y.len() {
				copy(x.b[(lo+i*step)*x.size:], y.b[i*x.size:(i+1)*x.size])
			}
			return None
		}
		i := t.place(a[1], x.len(), "array assignment")
		copy(x.b[i*x.size:], x.bits(t, a[2]))
		return None
	})
	c.def("__delitem__", "key, /", func(t *Thread, a []Value) Value {
		x := of(a[0])
		if s, ok := a[1].(*Slice); ok {
			lo, hi, step := t.bounds(s, x.len())
			gone := map[int]bool{}
			for i := lo; step > 0 && i < hi || step < 0 && i > hi; i += step {
				gone[i] = true
			}
			var b []byte
			for i := range x.len() {
				if !gone[i] {
					b = push(t, b, x.b[i*x.size:(i+1)*x.size]...)
				}
			}
			x.b = b
			return None
		}
		i := t.place(a[1], x.len(), "array assignment")
		x.b = slices.Delete(x.b, i*x.size, (i+1)*x.size)
		return None
	})
	c.def("__add__", "other, /", func(t *Thread, a []Value) Value {
		x := of(a[0])
		y, ok := base(a[1]).(*array)
		if !ok {
			t.raise(TypeError, "can only append array (not \"%s\") to array", t.typeName(a[1]))
		}
		if x.c != y.c {
			t.raise(TypeError, "bad argument type for built-in operation")
		}
		t.sized(len(x.b) + len(y.b))
		return x.make(t.together(x.b, y.b))
	})
	c.def("__iadd__", "other, /", func(t *Thread, a []Value) Value { of(a[0]).extend(t, a[1]); return a[0] }).whole = true
	for _, s := range []string{"__mul__", "__rmul__"} {
		c.def(s, "n, /", func(t *Thread, a []Value) Value {
			x, n := of(a[0]), int(max(t.index(a[1]), 0))
			if len(x.b) > 0 && n > maxText/len(x.b) {
				t.raise(MemoryError, "")
			}
			b := t.zeros(len(x.b) * n)
			for i := 0; i < len(b); i += len(x.b) {
				copy(b[i:], x.b)
				t.step(len(x.b) / 512)
			}
			return x.make(b)
		})
	}
	for _, s := range []string{"__eq__", "__lt__", "__le__", "__gt__", "__ge__", "__ne__"} {
		c.def(s, "other, /", func(t *Thread, a []Value) Value {
			y, ok := base(a[1]).(*array)
			if !ok {
				return NotImplemented
			}
			return t.method(t.method(of(a[0]), "tolist"), s, t.method(y, "tolist"))
		})
	}
	c.def("append", "v, /", func(t *Thread, a []Value) Value {
		t.charge(of(a[0]).size)
		of(a[0]).b = push(t, of(a[0]).b, of(a[0]).bits(t, a[1])...)
		return None
	})
	c.def("extend", "bb, /", func(t *Thread, a []Value) Value { of(a[0]).extend(t, a[1]); return None })
	c.def("insert", "i, v, /", func(t *Thread, a []Value) Value {
		x, i := of(a[0]), int(t.index(a[1]))
		if i < 0 {
			i = max(0, i+x.len())
		}
		at := min(i, x.len()) * x.size
		x.b = push(t, x.b, x.bits(t, a[2])...)
		t.step(len(x.b) / 2048)
		copy(x.b[at+x.size:], x.b[at:])
		copy(x.b[at:], x.bits(t, a[2]))
		return None
	})
	c.def("pop", "i=, /", func(t *Thread, a []Value) Value {
		x := of(a[0])
		if x.len() == 0 {
			t.raise(IndexError, "pop from empty array")
		}
		i := t.place(t.orElse(a[1], int64(-1)), x.len(), "pop")
		v := x.at(t, i)
		x.b = slices.Delete(x.b, i*x.size, (i+1)*x.size)
		return v
	})
	seek := func(t *Thread, x *array, v Value) int {
		for i := range x.len() {
			t.step(1)
			if t.eq(x.at(t, i), v) {
				return i
			}
		}
		return -1
	}
	c.def("index", "v, /", func(t *Thread, a []Value) Value {
		i := seek(t, of(a[0]), a[1])
		if i < 0 {
			t.raise(ValueError, "array.index(x): x not in array")
		}
		return int64(i)
	})
	c.def("remove", "v, /", func(t *Thread, a []Value) Value {
		x := of(a[0])
		i := seek(t, x, a[1])
		if i < 0 {
			t.raise(ValueError, "array.remove(x): x not in array")
		}
		x.b = slices.Delete(x.b, i*x.size, (i+1)*x.size)
		return None
	})
	c.def("count", "v, /", func(t *Thread, a []Value) Value {
		n := int64(0)
		for i := range of(a[0]).len() {
			t.step(1)
			if t.eq(of(a[0]).at(t, i), a[1]) {
				n++
			}
		}
		return n
	})
	c.def("reverse", "", func(t *Thread, a []Value) Value {
		x := of(a[0])
		t.step(len(x.b) / 128)
		for i, j := 0, x.len()-1; i < j; i, j = i+1, j-1 {
			for k := range x.size {
				x.b[i*x.size+k], x.b[j*x.size+k] = x.b[j*x.size+k], x.b[i*x.size+k]
			}
		}
		return None
	})
	c.def("byteswap", "", func(t *Thread, a []Value) Value {
		x := of(a[0])
		t.step(len(x.b) / 128)
		for i := 0; i < len(x.b); i += x.size {
			slices.Reverse(x.b[i : i+x.size])
		}
		return None
	})
	c.def("buffer_info", "", func(t *Thread, a []Value) Value { return NewTuple(t.address(a[0]), int64(of(a[0]).len())) })
	c.def("tolist", "", func(t *Thread, a []Value) Value {
		x := of(a[0])
		t.charge(x.len() * 8)
		out := t.values(x.len())
		for i := range out {
			out[i] = x.at(t, i)
		}
		return &List{l: out}
	})
	c.def("fromlist", "list, /", func(t *Thread, a []Value) Value {
		if _, ok := base(a[1]).(*List); !ok {
			t.raise(TypeError, "arg must be list")
		}
		of(a[0]).extend(t, a[1])
		return None
	})
	c.def("tobytes", "", func(t *Thread, a []Value) Value { t.sized(len(of(a[0]).b)); return Bytes(t.copied(of(a[0]).b)) })
	c.def("frombytes", "buffer, /", func(t *Thread, a []Value) Value {
		b := t.bytesOf(a[1])
		if len(b)%of(a[0]).size != 0 {
			t.raise(ValueError, "bytes length not a multiple of item size")
		}
		t.sized(len(b))
		of(a[0]).b = push(t, of(a[0]).b, b...)
		return None
	})
	c.def("tounicode", "", func(t *Thread, a []Value) Value {
		b := t.text()
		for i := range of(a[0]).len() {
			b.add(t.str(of(a[0]).at(t, i)))
		}
		return b.String()
	})
	c.def("fromunicode", "ustr, /", func(t *Thread, a []Value) Value { of(a[0]).extend(t, a[1]); return None })
	c.def("tofile", "f, /", func(t *Thread, a []Value) Value { t.method(a[1], "write", Bytes(t.copied(of(a[0]).b))); return None })
	c.def("fromfile", "f, n, /", func(t *Thread, a []Value) Value {
		x, n := of(a[0]), int(t.index(a[2]))
		b := t.bytesOf(t.method(a[1], "read", int64(n*x.size)))
		x.b = push(t, x.b, b[:len(b)-len(b)%x.size]...)
		if len(b) < n*x.size {
			t.raise(EOFError, "read() didn't return enough bytes")
		}
		return None
	})
	c.def("__copy__", "", func(t *Thread, a []Value) Value { return of(a[0]).make(t.together(of(a[0]).b)) })
	c.def("__deepcopy__", "memo, /", func(t *Thread, a []Value) Value { return of(a[0]).make(t.together(of(a[0]).b)) })
	c.def("__reduce_ex__", "protocol, /", func(t *Thread, a []Value) Value {
		return NewTuple(t.typeOf(a[0]), NewTuple(string(rune(of(a[0]).c)), t.method(of(a[0]), "tolist")), None)
	})
}

var arrayIterT = func() *Type { c := newType("array.arrayiterator"); iterator(c); return c }()
