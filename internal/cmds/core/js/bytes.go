package js

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"math"
	"math/big"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// abuf is the memory of an ArrayBuffer.
type abuf struct {
	b  []byte
	at uint32
}

// The kinds of views.
const (
	vInt8 = iota
	vUint8
	vClamped
	vInt16
	vUint16
	vInt32
	vUint32
	vFloat32
	vFloat64
	vBigInt64
	vBigUint64
	viewKinds
)

var viewNames = [viewKinds]string{"Int8Array", "Uint8Array", "Uint8ClampedArray", "Int16Array", "Uint16Array", "Int32Array", "Uint32Array", "Float32Array", "Float64Array", "BigInt64Array", "BigUint64Array"}

var viewSizes = [viewKinds]int{1, 1, 1, 2, 2, 4, 4, 4, 8, 8, 8}

// view is a typed array, or with kind -1 a DataView.
type view struct {
	buf  *abuf
	of   *Object // the ArrayBuffer, once somebody asked for it
	kind int
	off  int
	n    int
}

func (v *view) bytes() []byte {
	if v.kind < 0 {
		return v.buf.b[v.off : v.off+v.n]
	}
	return v.buf.b[v.off : v.off+v.n*viewSizes[v.kind]]
}

func (v *view) get(i int) any {
	return load(v.kind, v.buf.b[v.off+i*viewSizes[v.kind]:], binary.LittleEndian)
}

func load(kind int, b []byte, o binary.ByteOrder) any {
	switch kind {
	case vInt8:
		return float64(int8(b[0])) //nolint:gosec // as it is
	case vUint8, vClamped:
		return float64(b[0])
	case vInt16:
		return float64(int16(o.Uint16(b))) //nolint:gosec // as it is
	case vUint16:
		return float64(o.Uint16(b))
	case vInt32:
		return float64(int32(o.Uint32(b))) //nolint:gosec // as it is
	case vUint32:
		return float64(o.Uint32(b))
	case vFloat32:
		return float64(math.Float32frombits(o.Uint32(b)))
	case vFloat64:
		return math.Float64frombits(o.Uint64(b))
	case vBigInt64:
		return big.NewInt(int64(o.Uint64(b))) //nolint:gosec // as it is
	}
	return new(big.Int).SetUint64(o.Uint64(b))
}

func (v *view) set(i int, x any) {
	store(v.kind, v.buf.b[v.off+i*viewSizes[v.kind]:], x, binary.LittleEndian)
}

func store(kind int, b []byte, x any, o binary.ByteOrder) {
	if y, ok := x.(*big.Int); ok {
		o.PutUint64(b, new(big.Int).And(y, new(big.Int).SetUint64(math.MaxUint64)).Uint64())
		return
	}
	f, _ := x.(float64)
	switch kind {
	case vInt8, vUint8:
		b[0] = byte(uint32Of(f))
	case vClamped:
		b[0] = byte(math.RoundToEven(max(0, min(255, f))))
		if f != f {
			b[0] = 0
		}
	case vInt16, vUint16:
		o.PutUint16(b, uint16(uint32Of(f))) //nolint:gosec // as the language has it
	case vInt32, vUint32:
		o.PutUint32(b, uint32Of(f))
	case vFloat32:
		o.PutUint32(b, math.Float32bits(float32(f)))
	case vFloat64:
		o.PutUint64(b, math.Float64bits(f))
	}
}

// numeric is x as the elements of w are.
func (in *Interp) numeric(w *view, x any) any {
	if w.kind >= vBigInt64 {
		switch y := in.prim(x, "number").(type) {
		case *big.Int:
			return y
		default:
			panic(in.typeError("Cannot convert " + plain(y) + " to a BigInt"))
		}
	}
	return in.num(x)
}

const maxBuffer = 64 << 20

func (in *Interp) memory(n int) *abuf {
	if n > maxBuffer {
		panic(in.rangeError("Array buffer allocation failed"))
	}
	in.charge(n + 64)
	return &abuf{b: make([]byte, n)}
}

func (in *Interp) viewOn(kind int, buf *abuf, off, n int) *Object {
	in.charge(240)
	return &Object{class: viewNames[kind], proto: in.p.views[kind], in: &view{buf: buf, kind: kind, off: off, n: n}}
}

// buffer is a Buffer that has b, which nobody else is to keep.
func (in *Interp) buffer(b []byte) *Object {
	in.charge(240 + cap(b))
	o := &Object{class: "Uint8Array", proto: in.p.buffer, in: &view{buf: &abuf{b: b}, kind: vUint8, n: len(b)}}
	return o
}

// bytesOf are the bytes of a view, or of an ArrayBuffer.
func bytesOf(v any) ([]byte, bool) {
	if o, ok := v.(*Object); ok {
		switch x := o.in.(type) {
		case *view:
			return x.bytes(), true
		case *abuf:
			return x.b, true
		}
	}
	return nil, false
}

// data is v as bytes: a text in an encoding, or what has some.
func (in *Interp) data(v any, how, name string) []byte {
	if b, ok := bytesOf(v); ok {
		return b
	}
	s, ok := v.(string)
	if !ok {
		panic(in.argType(name, "of type string or an instance of Buffer, TypedArray, or DataView", v))
	}
	return in.encode(s, how)
}

func encoding(v any) (string, bool) {
	s, ok := v.(string)
	if !ok || s == "" {
		return "utf8", true
	}
	if len(s) > 12 {
		return s, false
	}
	switch s = strings.ToLower(s); s {
	case "utf8", "utf-8", "hex", "base64", "base64url", "ascii":
		return strings.Replace(s, "utf-8", "utf8", 1), true
	case "latin1", "binary":
		return "latin1", true
	case "ucs2", "ucs-2", "utf16le", "utf-16le":
		return "utf16le", true
	}
	return s, false
}

func (in *Interp) encodingOf(v any) string {
	s, ok := encoding(v)
	if !ok {
		panic(in.coded(in.p.typeError, "ERR_UNKNOWN_ENCODING", "Unknown encoding: "+in.str(v)))
	}
	return s
}

func (in *Interp) encode(s, how string) []byte {
	in.sized(len(s) + 16)
	switch how {
	case "hex":
		n := 0
		for n+1 < len(s) && digit(s[n]) < 16 && digit(s[n+1]) < 16 {
			n += 2
		}
		b, _ := hex.DecodeString(s[:n])
		return b
	case "base64", "base64url":
		return unbase64(s)
	case "latin1", "ascii", "utf16le":
		in.sized(4 * len(s))
		u := units(s)
		b := make([]byte, 0, 2*len(u))
		for _, c := range u {
			if b = append(b, byte(c)); how == "utf16le" { //nolint:gosec // the low half
				b = append(b, byte(c>>8))
			}
		}
		return b
	}
	return []byte(clean(s))
}

func unbase64(s string) []byte {
	b := make([]byte, 0, len(s)*3/4+3)
	var acc, n uint
	for i := range len(s) {
		c := s[i]
		var v uint
		switch {
		case c >= 'A' && c <= 'Z':
			v = uint(c - 'A')
		case c >= 'a' && c <= 'z':
			v = uint(c-'a') + 26
		case c >= '0' && c <= '9':
			v = uint(c-'0') + 52
		case c == '+' || c == '-':
			v = 62
		case c == '/' || c == '_':
			v = 63
		case c == '=':
			return b
		default:
			continue
		}
		acc = acc<<6 | v
		if n += 6; n >= 8 {
			n -= 8
			b = append(b, byte(acc>>n))
		}
	}
	return b
}

func (in *Interp) decoded(b []byte, how string) string {
	switch how {
	case "hex":
		in.sized(2 * len(b))
		return hex.EncodeToString(b)
	case "base64":
		in.sized(len(b)*4/3 + 4)
		return base64.StdEncoding.EncodeToString(b)
	case "base64url":
		in.sized(len(b)*4/3 + 4)
		return base64.RawURLEncoding.EncodeToString(b)
	case "latin1", "ascii":
		in.sized(2 * len(b))
		r := make([]byte, 0, len(b)+len(b)/4)
		for _, c := range b {
			if how == "ascii" {
				c &= 0x7f
			}
			r = utf8.AppendRune(r, rune(c))
		}
		return string(r)
	case "utf16le":
		in.sized(2 * len(b))
		r := make([]byte, 0, len(b))
		for i := 0; i+1 < len(b); i += 2 {
			r = putUnit(r, uint16(b[i])|uint16(b[i+1])<<8)
		}
		return string(r)
	}
	in.sized(len(b))
	if utf8.Valid(b) {
		return string(b)
	}
	in.sized(3 * len(b))
	r := make([]byte, 0, len(b)+16)
	for len(b) > 0 {
		c, n := utf8.DecodeRune(b)
		if c == utf8.RuneError && n <= 1 {
			for n = 1; n < min(4, len(b)) && !utf8.RuneStart(b[n]) && part(b[:n+1]); n++ {
			}
		}
		r = utf8.AppendRune(r, c)
		b = b[n:]
	}
	return string(r)
}

// part reports whether b may be the beginning of a character.
func part(b []byte) bool {
	var q [4]byte
	copy(q[:], b)
	for i := len(b); i < 4; i++ {
		q[i] = 0x80
	}
	for n := len(b) + 1; n <= 4; n++ {
		if utf8.Valid(q[:n]) {
			return true
		}
	}
	return false
}

func (in *Interp) viewOf(this any) *view {
	if o, ok := this.(*Object); ok {
		if v, ok := o.in.(*view); ok {
			return v
		}
	}
	panic(in.typeError("this is not a typed array."))
}

func (in *Interp) bytes() {
	p := &in.p
	p.arrayBuffer = in.proto(p.object, "Object")
	c := in.class("ArrayBuffer", 1, p.arrayBuffer, func(a []any, _ *Object) any {
		n := in.int(arg(a, 0), 0)
		if n < 0 {
			panic(in.rangeError("Array buffer allocation failed"))
		}
		return in.arrayBufferOf(in.memory(n))
	}, nil)
	in.methods(c, "ArrayBuffer", m{"isView", 1, func(_ any, a []any) any {
		o, ok := arg(a, 0).(*Object)
		if ok {
			_, ok = o.in.(*view)
		}
		return ok
	}})
	in.getter(p.arrayBuffer, "byteLength", func(this any, _ []any) any { b, _ := bytesOf(this); return float64(len(b)) })
	in.methods(p.arrayBuffer, "ArrayBuffer", m{"slice", 2, func(this any, a []any) any {
		b, _ := bytesOf(this)
		i, j := in.from(arg(a, 0), len(b), 0), in.from(arg(a, 1), len(b), len(b))
		m := in.memory(max(0, j-i))
		copy(m.b, b[min(i, max(i, j)):])
		return in.arrayBufferOf(m)
	}})
	p.arrayBuffer.put(key{y: p.tag}, "ArrayBuffer", fConf)

	p.typed = in.proto(p.object, "Object")
	base := in.func_("TypedArray", 0, nil)
	base.put(k("prototype"), p.typed, 0)
	in.typedMethods()
	for kind := range int(viewKinds) {
		size := viewSizes[kind]
		proto := in.proto(p.typed, "Object")
		p.views[kind] = proto
		c := in.class(viewNames[kind], 3, proto, func(a []any, _ *Object) any {
			switch x := arg(a, 0).(type) {
			case *Object:
				if m, ok := x.in.(*abuf); ok {
					off := in.int(arg(a, 1), 0)
					if len(m.b)%size != 0 && arg(a, 2) == nil {
						panic(in.rangeError("byte length of " + viewNames[kind] + " should be a multiple of " + strconv.Itoa(size)))
					}
					n := (len(m.b) - off) / size
					if off%size != 0 {
						panic(in.rangeError("start offset of " + viewNames[kind] + " should be a multiple of " + strconv.Itoa(size)))
					}
					if arg(a, 2) != nil {
						n = in.int(a[2], 0)
					}
					if off < 0 || n < 0 || off > len(m.b) || n > (len(m.b)-off)/size {
						panic(in.rangeError("Invalid typed array length: " + strconv.Itoa(n)))
					}
					o := in.viewOn(kind, m, off, n)
					o.in.(*view).of = x
					return o
				}
				l := x
				if _, ok := x.in.(*view); !ok && !x.isArray() && !nullish(in.member(x, p.iterator)) {
					l = in.array(nil)
					in.hold(l)
					in.each(x, "", func(v any) bool { in.append(l, v); return true })
					in.release(1)
				}
				var items []any
				n := 0
				w, isView := l.in.(*view)
				if isView {
					n = w.n
				} else {
					items = in.items(l)
					n = len(items)
				}
				o := in.viewOn(kind, in.memory(n*size), 0, n)
				v := o.in.(*view)
				in.step(n)
				for i := range n {
					if isView {
						v.set(i, in.numeric(v, w.get(i)))
					} else {
						v.set(i, in.numeric(v, items[i]))
					}
				}
				return o
			default:
				n := in.num(x)
				if x == nil {
					n = 0
				}
				if n < 0 || n > maxBuffer {
					panic(in.rangeError("Invalid typed array length: " + number(n)))
				}
				return in.viewOn(kind, in.memory(int(n)*size), 0, int(n))
			}
		}, nil)
		c.proto = base
		c.put(k("BYTES_PER_ELEMENT"), float64(size), 0)
		proto.put(k("BYTES_PER_ELEMENT"), float64(size), 0)
		in.methods(c, "Function",
			m{"from", 1, func(_ any, a []any) any {
				l := in.array(nil)
				in.hold(l)
				in.each(in.call(in.get(in.get(in.global, k("Array")), k("from")), nil, a...), "", func(v any) bool { in.append(l, v); return true })
				in.release(1)
				return in.construct(c, []any{l}, c)
			}},
			m{"of", 0, func(_ any, a []any) any { return in.construct(c, []any{in.array(slices.Clone(a))}, c) }})
	}
	in.dataViews()
	in.buffers()
	in.coders()
}

func (in *Interp) arrayBufferOf(m *abuf) *Object {
	o := in.object()
	o.class, o.proto, o.in = "ArrayBuffer", in.p.arrayBuffer, m
	return o
}

func (in *Interp) typedMethods() {
	p := &in.p
	get := func(name string, f func(v *view) any) {
		in.getter(p.typed, name, func(this any, _ []any) any { return f(in.viewOf(this)) })
	}
	get("length", func(v *view) any { return float64(v.n) })
	get("byteLength", func(v *view) any { return float64(len(v.bytes())) })
	get("byteOffset", func(v *view) any { return float64(v.off) })
	get("buffer", func(v *view) any {
		if v.of == nil {
			v.of = in.arrayBufferOf(v.buf)
		}
		return v.of
	})
	in.access(p.typed, key{y: p.tag}, in.func_("get [Symbol.toStringTag]", 0, func(this any, _ []any) any {
		if o, ok := this.(*Object); ok {
			if v, ok := o.in.(*view); ok && v.kind >= 0 {
				return viewNames[v.kind]
			}
		}
		return nil
	}), 'g', fConf)
	// Most methods are those of arrays, which take what looks like one.
	for _, s := range []string{"at", "indexOf", "lastIndexOf", "includes", "join", "forEach", "some", "every", "find", "findIndex", "findLast", "findLastIndex", "reduce", "reduceRight", "keys", "values", "entries"} {
		p.typed.put(k(s), in.get(p.array, k(s)), fHid)
	}
	p.typed.put(key{y: p.iterator}, in.get(p.array, k("values")), fHid)
	like := func(this any, l []any) any {
		v := in.viewOf(this)
		o := in.viewOn(v.kind, in.memory(len(l)*viewSizes[v.kind]), 0, len(l))
		for i, x := range l {
			o.in.(*view).set(i, in.numeric(v, x))
		}
		if v.kind == vUint8 {
			o.proto = this.(*Object).proto
		}
		return o
	}
	through := func(s string) m {
		f := in.get(p.array, k(s))
		return m{s, 1, func(this any, a []any) any {
			l := in.items(this)
			if s != "map" && s != "filter" { // a list of the same length
				in.charge(16 * len(l))
			}
			o := in.array(l)
			in.hold(o)
			r := in.call(f, o, a...).(*Object)
			in.release(1)
			return like(this, r.arr)
		}}
	}
	in.methods(p.typed, "TypedArray", through("map"), through("filter"), through("toReversed"), through("toSorted"), through("with"),
		m{"set", 1, func(this any, a []any) any {
			v, off := in.viewOf(this), in.int(arg(a, 1), 0)
			b, ok := bytesOf(arg(a, 0))
			if ok && viewSizes[v.kind] == 1 {
				if off < 0 || off+len(b) > v.n {
					panic(in.rangeError("offset is out of bounds"))
				}
				in.step(len(b) / 256)
				copy(v.bytes()[off:], b)
				return nil
			}
			l := in.items(arg(a, 0))
			if off < 0 || off+len(l) > v.n {
				panic(in.rangeError("offset is out of bounds"))
			}
			for i, x := range l {
				in.step(1)
				v.set(off+i, in.numeric(v, x))
			}
			return nil
		}},
		m{"subarray", 2, func(this any, a []any) any { return in.part(this, a) }},
		m{"slice", 2, func(this any, a []any) any {
			o := in.part(this, a)
			v := o.in.(*view)
			b := in.memory(len(v.bytes()))
			copy(b.b, v.bytes())
			v.buf, v.off, v.of = b, 0, nil
			return o
		}},
		m{"fill", 1, func(this any, a []any) any {
			v := in.viewOf(this)
			x := in.numeric(v, arg(a, 0))
			i, j := in.from(arg(a, 1), v.n, 0), in.from(arg(a, 2), v.n, v.n)
			in.step(max(0, j-i) / 16)
			for ; i < j; i++ {
				v.set(i, x)
			}
			return this
		}},
		m{"reverse", 0, func(this any, _ []any) any {
			v := in.viewOf(this)
			in.step(v.n / 16)
			for i, j := 0, v.n-1; i < j; i, j = i+1, j-1 {
				x, y := v.get(i), v.get(j)
				v.set(i, y)
				v.set(j, x)
			}
			return this
		}},
		m{"sort", 1, func(this any, a []any) any {
			v := in.viewOf(this)
			l := in.array(in.items(this)) // which are new
			in.hold(l)
			if arg(a, 0) != nil {
				in.call(in.get(p.array, k("sort")), l, a...)
			} else {
				slices.SortFunc(l.arr, func(x, y any) int {
					in.step(1)
					if less, _ := in.less(x, y); less {
						return -1
					}
					if same(x, y) {
						return 0
					}
					return 1
				})
			}
			in.release(1)
			for i, x := range l.arr {
				v.set(i, x)
			}
			return this
		}},
		m{"copyWithin", 2, func(this any, a []any) any {
			v := in.viewOf(this)
			to, i, j := in.from(arg(a, 0), v.n, 0), in.from(arg(a, 1), v.n, 0), in.from(arg(a, 2), v.n, v.n)
			if s := viewSizes[v.kind]; i < j {
				in.step(v.n / 64)
				copy(v.bytes()[to*s:], v.bytes()[i*s:j*s])
			}
			return this
		}},
		m{"toString", 0, func(this any, _ []any) any { return in.joined(this.(*Object), ",") }},
	)
}

// part is a view on some of the elements of another.
func (in *Interp) part(this any, a []any) *Object {
	v := in.viewOf(this)
	i, j := in.from(arg(a, 0), v.n, 0), in.from(arg(a, 1), v.n, v.n)
	o := in.viewOn(max(0, v.kind), v.buf, v.off+i*viewSizes[max(0, v.kind)], max(0, j-i))
	o.proto = this.(*Object).proto
	o.in.(*view).of = v.of
	return o
}

func (in *Interp) dataViews() {
	proto := in.proto(in.p.object, "Object")
	in.p.dataView = proto
	in.class("DataView", 1, proto, func(a []any, _ *Object) any {
		o, _ := arg(a, 0).(*Object)
		var m *abuf
		if o != nil {
			m, _ = o.in.(*abuf)
		}
		if m == nil {
			panic(in.typeError("First argument to DataView constructor must be an ArrayBuffer"))
		}
		off := in.int(arg(a, 1), 0)
		if off < 0 || off > len(m.b) {
			panic(in.rangeError("Start offset " + strconv.Itoa(off) + " is outside the bounds of the buffer"))
		}
		n := in.int(arg(a, 2), len(m.b)-off)
		if n < 0 || n > len(m.b)-off {
			panic(in.rangeError("Invalid DataView length " + strconv.Itoa(n)))
		}
		x := in.object()
		x.class, x.proto, x.in = "DataView", proto, &view{buf: m, of: o, kind: -1, off: off, n: n}
		return x
	}, nil)
	in.getter(proto, "byteLength", func(this any, _ []any) any { return float64(in.viewOf(this).n) })
	in.getter(proto, "byteOffset", func(this any, _ []any) any { return float64(in.viewOf(this).off) })
	in.getter(proto, "buffer", func(this any, _ []any) any { return in.viewOf(this).of })
	for kind, name := range viewNames {
		if kind == vClamped {
			continue
		}
		name = strings.TrimSuffix(name, "Array")
		at := func(v *view, a []any) []byte {
			i := in.int(arg(a, 0), 0)
			if i < 0 || i+viewSizes[kind] > v.n {
				panic(in.rangeError("Offset is outside the bounds of the DataView"))
			}
			return v.bytes()[i:]
		}
		order := func(v any) binary.ByteOrder {
			if truth(v) {
				return binary.LittleEndian
			}
			return binary.BigEndian
		}
		in.methods(proto, "DataView",
			m{"get" + name, 1, func(this any, a []any) any { return load(kind, at(in.viewOf(this), a), order(arg(a, 1))) }},
			m{"set" + name, 2, func(this any, a []any) any {
				store(kind, at(in.viewOf(this), a), in.numeric(&view{kind: kind}, arg(a, 1)), order(arg(a, 2)))
				return nil
			}})
	}
}

func (in *Interp) buffers() {
	p := &in.p
	p.buffer = in.proto(p.views[vUint8], "Object")
	from := func(a []any) any {
		v := arg(a, 0)
		if s, ok := v.(string); ok {
			return in.buffer(in.encode(s, in.encodingOf(arg(a, 1))))
		}
		o, ok := v.(*Object)
		if !ok {
			panic(in.coded(p.typeError, "ERR_INVALID_ARG_TYPE", "The first argument must be of type string or an instance of Buffer, ArrayBuffer, or Array or an Array-like Object."+in.received(v)))
		}
		switch x := o.in.(type) {
		case *abuf:
			off := max(0, min(len(x.b), in.int(arg(a, 1), 0)))
			r := in.viewOn(vUint8, x, off, max(0, min(len(x.b)-off, in.int(arg(a, 2), len(x.b)-off))))
			r.proto, r.in.(*view).of = p.buffer, o
			return r
		case *view:
			if x.kind == vUint8 {
				in.charge(x.n)
				return in.buffer(slices.Clone(x.bytes()))
			}
		case string:
			return in.buffer(in.encode(x, in.encodingOf(arg(a, 1))))
		}
		if in.get(o, k("type")) == "Buffer" && isObject(in.get(o, k("data"))) {
			o = in.get(o, k("data")).(*Object)
		}
		l := in.items(o)
		in.charge(len(l))
		b := make([]byte, len(l))
		for i, x := range l {
			b[i] = byte(uint32Of(in.num(x)))
		}
		return in.buffer(b)
	}
	size := func(v any) int {
		n, ok := v.(float64)
		if !ok {
			panic(in.argType(`"size"`, "of type number", v))
		}
		if n < 0 || n != n || n > 1<<53 {
			panic(in.coded(p.rangeError, "ERR_OUT_OF_RANGE", `The value of "size" is out of range. It must be >= 0 && <= 9007199254740991. Received `+number(n)))
		}
		return int(n)
	}
	alloc := func(a []any) any {
		m := in.memory(size(arg(a, 0)))
		o := in.buffer(nil)
		o.in = &view{buf: m, kind: vUint8, n: len(m.b)}
		if arg(a, 1) != nil {
			fill(in, m.b, a[1], in.encodingOf(arg(a, 2)))
		}
		return o
	}
	build := func(a []any) any {
		if _, ok := arg(a, 0).(float64); ok {
			return alloc(a[:1])
		}
		return from(a)
	}
	c := in.class("Buffer", 2, p.buffer, func(a []any, _ *Object) any { return build(a) }, func(_ any, a []any) any { return build(a) })
	c.proto = in.get(in.global, k("Uint8Array")).(*Object)
	c.put(k("poolSize"), 8192.0, fAll)
	in.methods(c, "Function",
		m{"from", 3, func(_ any, a []any) any { return from(a) }},
		m{"alloc", 3, func(_ any, a []any) any { return alloc(a) }},
		m{"allocUnsafe", 1, func(_ any, a []any) any { return alloc(a[:min(1, len(a))]) }},
		m{"allocUnsafeSlow", 1, func(_ any, a []any) any { return alloc(a[:min(1, len(a))]) }},
		m{"isBuffer", 1, func(_ any, a []any) any { return in.isBuffer(arg(a, 0)) }},
		m{"isEncoding", 1, func(_ any, a []any) any {
			_, ok := encoding(arg(a, 0))
			return ok && isText(arg(a, 0)) && a[0] != ""
		}},
		m{"byteLength", 2, func(_ any, a []any) any {
			return float64(len(in.data(arg(a, 0), in.encodingOf(arg(a, 1)), `"string"`)))
		}},
		m{"compare", 2, func(_ any, a []any) any {
			x, ok := bytesOf(arg(a, 0))
			if !ok {
				panic(in.argType(`"buf1"`, "an instance of Buffer or Uint8Array", arg(a, 0)))
			}
			y, ok := bytesOf(arg(a, 1))
			if !ok {
				panic(in.argType(`"buf2"`, "an instance of Buffer or Uint8Array", arg(a, 1)))
			}
			return float64(bytes.Compare(x, y))
		}},
		m{"concat", 2, func(_ any, a []any) any {
			o, _ := arg(a, 0).(*Object)
			if o == nil || !o.isArray() {
				panic(in.argType(`"list"`, "an instance of Array", arg(a, 0)))
			}
			n := 0
			for i, x := range o.arr {
				b, ok := bytesOf(x)
				if !ok {
					panic(in.argType(`"list[`+strconv.Itoa(i)+`]"`, "an instance of Buffer or Uint8Array", x))
				}
				n += len(b)
			}
			if arg(a, 1) != nil {
				n = in.int(a[1], 0)
			}
			m := in.memory(max(0, n))
			at := 0
			for _, x := range o.arr {
				b, _ := bytesOf(x)
				at += copy(m.b[min(at, len(m.b)):], b)
			}
			r := in.buffer(nil)
			r.in = &view{buf: m, kind: vUint8, n: len(m.b)}
			return r
		}},
	)
	self := func(this any) []byte {
		b, ok := bytesOf(this)
		if !ok {
			panic(in.argType(`"buf"`, "an instance of Buffer", this))
		}
		return b
	}
	index := func(last bool) func(any, []any) any {
		return func(this any, a []any) any {
			b := self(this)
			var w []byte
			if f, ok := arg(a, 0).(float64); ok {
				w = []byte{byte(uint32Of(f))}
			} else {
				how, _ := encoding(arg(a, 2))
				if s, ok := arg(a, 1).(string); ok {
					how, _ = encoding(s)
				}
				w = in.data(a[0], how, `"value"`)
			}
			in.step(len(b) / 64)
			if last {
				return float64(bytes.LastIndex(b, w))
			}
			at := 0
			if f, ok := arg(a, 1).(float64); ok {
				at = in.from(f, len(b), 0)
			}
			if i := bytes.Index(b[at:], w); i >= 0 {
				return float64(at + i)
			}
			return -1.0
		}
	}
	in.methods(p.buffer, "Buffer",
		m{"toString", 3, func(this any, a []any) any {
			b := self(this)
			i, j := max(0, min(len(b), in.int(arg(a, 1), 0))), max(0, min(len(b), in.int(arg(a, 2), len(b))))
			return in.decoded(b[min(i, j):j], in.encodingOf(arg(a, 0)))
		}},
		m{"toJSON", 0, func(this any, _ []any) any {
			o := in.object()
			o.put(k("type"), "Buffer", fAll)
			o.put(k("data"), in.array(in.items(this)), fAll)
			return o
		}},
		m{"equals", 1, func(this any, a []any) any {
			b, ok := bytesOf(arg(a, 0))
			if !ok {
				panic(in.argType(`"otherBuffer"`, "an instance of Buffer or Uint8Array", arg(a, 0)))
			}
			return bytes.Equal(self(this), b)
		}},
		m{"compare", 1, func(this any, a []any) any { b, _ := bytesOf(arg(a, 0)); return float64(bytes.Compare(self(this), b)) }},
		m{"indexOf", 3, index(false)}, m{"lastIndexOf", 3, index(true)},
		m{"includes", 3, func(this any, a []any) any { return index(false)(this, a) != -1.0 }},
		m{"slice", 2, func(this any, a []any) any { return in.part(this, a) }},
		m{"subarray", 2, func(this any, a []any) any { return in.part(this, a) }},
		m{"fill", 1, func(this any, a []any) any {
			b := self(this)
			how := arg(a, 1)
			i, j := 0, len(b)
			if _, ok := how.(string); !ok {
				i, j = in.from(how, len(b), 0), in.from(arg(a, 2), len(b), len(b))
				how = arg(a, 3)
			}
			if i < j {
				fill(in, b[i:j], arg(a, 0), in.encodingOf(how))
			}
			return this
		}},
		m{"write", 4, func(this any, a []any) any {
			b := self(this)
			s := in.str(arg(a, 0))
			at := 0
			how := arg(a, len(a)-1)
			if _, ok := how.(string); !ok || len(a) == 1 {
				how = nil
			}
			if f, ok := arg(a, 1).(float64); ok {
				at = in.from(f, len(b), 0)
			}
			e := in.encode(s, in.encodingOf(how))
			if f, ok := arg(a, 2).(float64); ok {
				e = e[:max(0, min(len(e), int(f)))]
			}
			return float64(copy(b[at:], e))
		}},
		m{"copy", 4, func(this any, a []any) any {
			b := self(this)
			to, _ := bytesOf(arg(a, 0))
			at := in.from(arg(a, 1), len(to), 0)
			i, j := in.from(arg(a, 2), len(b), 0), in.from(arg(a, 3), len(b), len(b))
			if i >= j {
				return 0.0
			}
			in.step((j - i) / 64)
			return float64(copy(to[at:], b[i:j]))
		}},
		m{"swap16", 0, func(this any, _ []any) any {
			b := self(this)
			for i := 0; i+1 < len(b); i += 2 {
				b[i], b[i+1] = b[i+1], b[i]
			}
			return this
		}},
	)
	for _, end := range []string{"LE", "BE", ""} {
		order := binary.ByteOrder(binary.LittleEndian)
		if end == "BE" {
			order = binary.BigEndian
		}
		for kind, name := range map[int]string{vInt8: "Int8", vUint8: "UInt8", vInt16: "Int16", vUint16: "UInt16", vInt32: "Int32", vUint32: "UInt32", vFloat32: "Float", vFloat64: "Double", vBigInt64: "BigInt64", vBigUint64: "BigUInt64"} {
			n := viewSizes[kind]
			if (n == 1) != (end == "") {
				continue
			}
			at := func(this any, v any) []byte {
				b := self(this)
				i := in.int(v, 0)
				if i < 0 || i+n > len(b) {
					if len(b) < n {
						panic(in.coded(p.rangeError, "ERR_BUFFER_OUT_OF_BOUNDS", "Attempt to access memory outside buffer bounds"))
					}
					panic(in.coded(p.rangeError, "ERR_OUT_OF_RANGE", `The value of "offset" is out of range. It must be >= 0 and <= `+strconv.Itoa(len(b)-n)+". Received "+strconv.Itoa(i)))
				}
				return b[i:]
			}
			names := []string{name + end}
			if u := strings.Replace(name, "UInt", "Uint", 1); u != name {
				names = append(names, u+end)
			}
			for _, s := range names {
				in.methods(p.buffer, "Buffer",
					m{"read" + s, 1, func(this any, a []any) any { return load(kind, at(this, arg(a, 0)), order) }},
					m{"write" + s, 2, func(this any, a []any) any {
						x := in.numeric(&view{kind: kind}, arg(a, 0))
						if f, ok := x.(float64); ok && kind < vFloat32 {
							lo, hi := 0.0, math.Pow(2, float64(8*n))-1
							if kind == vInt8 || kind == vInt16 || kind == vInt32 {
								lo, hi = -(hi+1)/2, (hi-1)/2
							}
							if f < lo || f > hi {
								panic(in.coded(p.rangeError, "ERR_OUT_OF_RANGE", `The value of "value" is out of range. It must be >= `+number(lo)+" and <= "+number(hi)+". Received "+number(f)))
							}
						}
						store(kind, at(this, arg(a, 1)), x, order)
						return float64(in.int(arg(a, 1), 0) + n)
					}})
			}
		}
	}
	// readUIntBE and its like, of up to six bytes.
	wide := func(name string, signed, big bool) m {
		return m{name, 2, func(this any, a []any) any {
			b, i, n := self(this), in.int(arg(a, 0), 0), in.int(arg(a, 1), 0)
			if n < 1 || n > 6 || i < 0 || i+n > len(b) {
				panic(in.coded(p.rangeError, "ERR_OUT_OF_RANGE", `The value of "offset" is out of range. It must be >= 0 and <= `+strconv.Itoa(len(b)-n)+". Received "+strconv.Itoa(i)))
			}
			var v uint64
			for j := range n {
				if big {
					v = v<<8 | uint64(b[i+j])
				} else {
					v |= uint64(b[i+j]) << (8 * j)
				}
			}
			if signed && v>>(8*n-1) == 1 {
				return float64(v) - math.Pow(2, float64(8*n))
			}
			return float64(v)
		}}
	}
	in.methods(p.buffer, "Buffer", wide("readUIntBE", false, true), wide("readUIntLE", false, false), wide("readIntBE", true, true), wide("readIntLE", true, false))
}

func (in *Interp) isBuffer(v any) bool {
	o, _ := v.(*Object)
	for n := 0; o != nil && n < 20; n++ {
		if o = o.proto; o == in.p.buffer {
			return true
		}
	}
	return false
}

func fill(in *Interp, b []byte, v any, how string) {
	w := []byte{0}
	if f, ok := v.(float64); ok {
		w[0] = byte(uint32Of(f))
	} else if w = in.data(v, how, `"value"`); len(w) == 0 {
		w = []byte{0}
	}
	in.step(len(b) / 64)
	for n := copy(b, w); n < len(b); n *= 2 {
		copy(b[n:], b[:n])
	}
}

func (in *Interp) coders() {
	enc := in.proto(in.p.object, "Object")
	in.class("TextEncoder", 0, enc, func([]any, *Object) any { o := in.object(); o.proto = enc; return o }, nil)
	in.getter(enc, "encoding", func(any, []any) any { return "utf-8" })
	in.methods(enc, "TextEncoder", m{"encode", 0, func(_ any, a []any) any {
		s := ""
		if arg(a, 0) != nil {
			s = in.str(a[0])
		}
		b := in.encode(s, "utf8")
		return in.viewOn(vUint8, &abuf{b: b}, 0, len(b))
	}})
	dec := in.proto(in.p.object, "Object")
	in.class("TextDecoder", 0, dec, func(a []any, _ *Object) any {
		o := in.object()
		how := "utf-8"
		if arg(a, 0) != nil {
			if how = in.str(a[0]); len(how) < 40 {
				how = strings.ToLower(how)
			}
		}
		if _, ok := encoding(how); !ok {
			panic(in.coded(in.p.rangeError, "ERR_ENCODING_NOT_SUPPORTED", `The "`+how+`" encoding is not supported`))
		}
		o.proto = dec
		o.put(k("encoding"), strings.Replace(how, "utf8", "utf-8", 1), fHid)
		opt, _ := arg(a, 1).(*Object)
		o.put(k("fatal"), opt != nil && in.get(opt, k("fatal")) == true, fHid)
		return o
	}, nil)
	in.methods(dec, "TextDecoder", m{"decode", 0, func(this any, a []any) any {
		b, _ := bytesOf(arg(a, 0))
		how, _ := encoding(in.get(this, k("encoding")))
		if in.get(this, k("fatal")) == true && how == "utf8" && !utf8.Valid(b) {
			panic(in.coded(in.p.typeError, "ERR_ENCODING_INVALID_ENCODED_DATA", "The encoded data was not valid for encoding utf-8"))
		}
		return strings.TrimPrefix(in.decoded(b, how), "\ufeff")
	}})
	in.methods(in.global, "",
		m{"btoa", 1, func(_ any, a []any) any {
			if len(a) == 0 {
				panic(in.coded(in.p.typeError, "ERR_MISSING_ARGS", `The "input" argument must be specified`))
			}
			s := in.str(arg(a, 0))
			for _, r := range s {
				if r > 255 {
					panic(in.dom("Invalid character", "InvalidCharacterError"))
				}
			}
			return in.decoded(in.encode(s, "latin1"), "base64")
		}},
		m{"atob", 1, func(_ any, a []any) any {
			if len(a) == 0 {
				panic(in.coded(in.p.typeError, "ERR_MISSING_ARGS", `The "input" argument must be specified`))
			}
			s := in.str(arg(a, 0))
			for i := range len(s) {
				if c := s[i]; digit(c) > 36 && c != '+' && c != '/' && c != '=' && strings.IndexByte(" \n\r\t\f", c) < 0 {
					panic(in.dom("Invalid character", "InvalidCharacterError"))
				}
			}
			return in.decoded(in.encode(s, "base64"), "latin1")
		}},
		m{"encodeURIComponent", 1, func(_ any, a []any) any { return in.escapeURI(in.str(arg(a, 0)), "-_.!~*'()") }},
		m{"encodeURI", 1, func(_ any, a []any) any { return in.escapeURI(in.str(arg(a, 0)), "-_.!~*'();/?:@&=+$,#") }},
		m{"decodeURIComponent", 1, func(_ any, a []any) any { return in.unescapeURI(in.str(arg(a, 0)), "") }},
		m{"decodeURI", 1, func(_ any, a []any) any { return in.unescapeURI(in.str(arg(a, 0)), ";/?:@&=+$,#") }},
		m{"escape", 1, func(_ any, a []any) any {
			b := in.build()
			in.sized(2 * len(in.str(arg(a, 0))))
			for _, c := range units(in.str(arg(a, 0))) {
				switch {
				case c < 128 && (digit(byte(c)) < 36 || strings.IndexByte("@*_+-./", byte(c)) >= 0):
					_ = b.WriteByte(byte(c))
				case c < 256:
					_, _ = b.WriteString("%" + strings.ToUpper(strconv.FormatInt(int64(c)+0x100, 16)[1:]))
				default:
					_, _ = b.WriteString("%u" + strings.ToUpper(strconv.FormatInt(int64(c)+0x10000, 16)[1:]))
				}
			}
			return in.built(b)
		}},
		m{"unescape", 1, func(_ any, a []any) any {
			s := in.str(arg(a, 0))
			in.sized(len(s))
			b := make([]byte, 0, len(s))
			for i := 0; i < len(s); i++ {
				if s[i] == '%' {
					if f := digits(s[min(len(s), i+1):min(len(s), i+3)], 16); f == f && i+3 <= len(s) {
						b = putUnit(b, uint16(f))
						i += 2
						continue
					}
					if i+6 <= len(s) && s[i+1] == 'u' {
						if f := digits(s[i+2:i+6], 16); f == f {
							b = putUnit(b, uint16(f))
							i += 5
							continue
						}
					}
				}
				b = append(b, s[i])
			}
			return string(b)
		}},
	)
}

func (in *Interp) escapeURI(s, keep string) string {
	if clean(s) != s {
		panic(in.fail(in.p.uriE, "URI malformed"))
	}
	in.sized(3 * len(s))
	b := make([]byte, 0, len(s)+len(s)/4)
	for i := range len(s) {
		if c := s[i]; digit(c) < 36 || strings.IndexByte(keep, c) >= 0 {
			b = append(b, c)
		} else {
			b = append(b, '%', "0123456789ABCDEF"[c>>4], "0123456789ABCDEF"[c&15])
		}
	}
	return string(b)
}

func (in *Interp) unescapeURI(s, keep string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	in.sized(len(s))
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] != '%' {
			b = append(b, s[i])
			continue
		}
		if i+3 > len(s) || digit(s[i+1]) > 15 || digit(s[i+2]) > 15 {
			panic(in.fail(in.p.uriE, "URI malformed"))
		}
		c := byte(digit(s[i+1])<<4 | digit(s[i+2])) //nolint:gosec // two digits
		if strings.IndexByte(keep, c) >= 0 {
			b = append(b, s[i:i+3]...)
		} else {
			b = append(b, c)
		}
		i += 2
	}
	if !utf8.Valid(b) {
		panic(in.fail(in.p.uriE, "URI malformed"))
	}
	return string(b)
}
