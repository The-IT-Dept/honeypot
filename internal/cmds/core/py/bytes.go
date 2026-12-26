package py

import (
	"bytes"
	"slices"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

// buffer is what else holds bytes: an array, a map of a file.
type buffer interface{ buffer() []byte }

func (t *Thread) isBytes(v Value) bool {
	switch x := v.(type) {
	case Bytes, *ByteArray, *memView, *mapping, buffer:
		return true
	case *Object:
		return x.val != nil && t.isBytes(x.val)
	}
	return false
}

// view is what bytesOf gives, as a string.
func (t *Thread) view(v Value) string {
	if x, ok := base(v).(Bytes); ok {
		return string(x)
	}
	return t.copied(t.bytesOf(v))
}

// apart is b, or a copy if other processes change it meanwhile, which hold common.
func (t *Thread) apart(common *sync.Mutex, b []byte) []byte {
	if common == nil {
		return b
	}
	c := t.zeros(len(b))
	common.Lock()
	defer common.Unlock()
	copy(c, b)
	return c
}

// store puts from into b, as apart takes it out.
func store(common *sync.Mutex, b, from []byte) int {
	if common != nil {
		common.Lock()
		defer common.Unlock()
	}
	return copy(b, from)
}

// room is what t.writable gives to put something into.
type room struct {
	b      []byte
	common *sync.Mutex
}

func (r room) put(from []byte) int { return store(r.common, r.b, from) }

// bytesOf are the bytes of something, which the caller does not change.
func (t *Thread) bytesOf(v Value) []byte {
	switch x := v.(type) {
	case Bytes:
		return t.octets(string(x))
	case *ByteArray:
		return x.b
	case *memView:
		if x.freed {
			t.raise(ValueError, "operation forbidden on released memoryview object")
		}
		return t.apart(x.common, x.b)
	case *mapping:
		if x.far > 0 {
			t.raise(MemoryError, "")
		}
		return t.apart(x.common, x.b)
	case buffer:
		return x.buffer()
	case *Object:
		if x.val != nil {
			return t.bytesOf(x.val)
		}
	}
	t.raise(TypeError, "a bytes-like object is required, not '%s'", t.typeName(v))
	return nil
}

// byteRepr is repr() of bytes.
func (t *Thread) byteRepr(s string) string {
	q := quoteOf(s)
	const digits = "0123456789abcdef"
	b := t.text()
	b.put('b')
	b.put(q)
	for i := range len(s) {
		switch c := s[i]; {
		case c == q || c == '\\':
			b.put('\\')
			b.put(c)
		case c == '\n':
			b.add(`\n`)
		case c == '\r':
			b.add(`\r`)
		case c == '\t':
			b.add(`\t`)
		case c < 0x20 || c >= 0x7f:
			b.add(`\x`)
			b.put(digits[c>>4])
			b.put(digits[c&15])
		default:
			b.put(c)
		}
	}
	b.put(q)
	return b.String()
}

// makeBytes is what bytes(...) and bytearray(...) hold.
func (t *Thread) makeBytes(name string, a []Value, kw *Kw) []byte {
	var v, enc, errs Value
	for i, p := range []*Value{&v, &enc, &errs} {
		if len(a) > i {
			*p = a[i]
		}
	}
	for i := range kw.len() {
		switch kw.k[i] {
		case "source":
			v = kw.v[i]
		case "encoding":
			enc = kw.v[i]
		case "errors":
			errs = kw.v[i]
		default:
			t.raise(TypeError, "'%s' is an invalid keyword argument for %s()", kw.k[i], name)
		}
	}
	if v == nil {
		return nil
	}
	if s, ok := base(v).(string); ok {
		if enc == nil {
			t.raise(TypeError, "string argument without an encoding")
		}
		return t.octets(t.encode(s, t.optStr(enc, "utf-8"), t.optStr(errs, "strict")))
	}
	if enc != nil {
		t.raise(TypeError, "encoding without a string argument")
	}
	if t.isBytes(v) {
		return t.together(t.bytesOf(v))
	}
	if f := t.special(v, "__bytes__"); f != nil && name == "bytes" {
		r := t.callSpecial(f, v)
		if _, ok := base(r).(Bytes); !ok {
			t.raise(TypeError, "__bytes__ returned non-bytes (type %s)", t.typeName(r))
		}
		return t.bytesOf(r)
	}
	if n := t.intOf(v); n != nil {
		k, ok := n.(int64)
		if !ok {
			t.raise(OverflowError, "cannot fit 'int' into an index-sized integer")
		}
		if k < 0 {
			t.raise(ValueError, "negative count")
		}
		return t.zeros(int(min(k, maxOne+1)))
	}
	if t.special(v, "__iter__") == nil && t.special(v, "__getitem__") == nil {
		t.raise(TypeError, "cannot convert '%s' object to %s", t.typeName(v), name)
	}
	var b []byte
	t.each(v, func(x Value) bool {
		if len(b) == cap(b) { // it is not a value yet, so that no count sees it
			t.keep(max(len(b)/2, 64))
		}
		b = push(t, b, t.byteOf(x, name))
		return true
	})
	return b
}

func (t *Thread) byteOf(x Value, name string) byte {
	n := t.intOf(x)
	if n == nil {
		t.raise(TypeError, "'%s' object cannot be interpreted as an integer", t.typeName(x))
	}
	k, ok := n.(int64)
	if !ok || k < 0 || k > 255 {
		if name == "bytes" {
			t.raise(ValueError, "bytes must be in range(0, 256)")
		}
		t.raise(ValueError, "byte must be in range(0, 256)")
	}
	return byte(k)
}

func (t *Thread) byteList(l []string, like Value) *List {
	out := t.values(len(l))
	for i, b := range l {
		if out[i] = t.likeBytes(like, b); i&255 == 255 {
			t.step(64)
		}
	}
	t.charge(24 * len(l))
	return &List{l: out}
}

// likeBytes makes b what like is.
func (t *Thread) likeBytes(like Value, b string) Value {
	if _, ok := like.(*ByteArray); ok {
		return &ByteArray{b: t.octets(b)}
	}
	return Bytes(b)
}

func isUpperB(c byte) bool { return c >= 'A' && c <= 'Z' }
func isLowerB(c byte) bool { return c >= 'a' && c <= 'z' }
func isSpaceB(c byte) bool { return c == ' ' || c >= 9 && c <= 13 }

func (t *Thread) needle(v Value) string {
	if n := t.intOf(v); n != nil {
		b := [1]byte{t.byteOf(n, "")}
		return string(b[:])
	}
	if !t.isBytes(v) {
		t.raise(TypeError, "argument should be integer or bytes-like object, not '%s'", t.typeName(v))
	}
	return t.view(v)
}

// where is the place of a[0] in v, between a[1] and a[2] if given, or -1. Nothing is copied, and what counts is how far it
// had to look: a program may ask for each place of one byte in a large file.
func (t *Thread) where(v Value, a []Value, last bool) int {
	var b []byte
	var common *sync.Mutex
	switch x := base(v).(type) {
	case *ByteArray:
		b = x.b
	case *mapping:
		b, common = x.b, x.common
	default:
		s, sub := t.view(v), t.needle(a[0])
		lo, hi := t.span(a[1], a[2], len(s))
		if lo > hi {
			return -1
		}
		find := strings.Index
		if last {
			find = strings.LastIndex
		}
		return t.found(find(s[lo:hi], sub), lo, hi, last)
	}
	x := t.octets(t.needle(a[0]))
	lo, hi := t.span(a[1], a[2], len(b))
	if lo > hi {
		return -1
	}
	find := bytes.Index
	if last {
		find = bytes.LastIndex
	}
	if common != nil {
		common.Lock()
	}
	i := find(b[lo:hi], x)
	if common != nil {
		common.Unlock()
	}
	return t.found(i, lo, hi, last)
}

// found is where i, counted from lo, is in the whole. It counts how far that was.
func (t *Thread) found(i, lo, hi int, last bool) int {
	n := hi - lo
	switch {
	case i >= 0 && last:
		n -= i
	case i >= 0:
		n = i
	}
	t.step(n / 1024)
	if i < 0 {
		return -1
	}
	return lo + i
}

func bytesMethods(c *Type) {
	find := func(what string, last, must bool) {
		c.def(what, "sub, start=, end=, /", func(t *Thread, a []Value) Value {
			i := t.where(a[0], a[1:], last)
			if i < 0 {
				if must {
					t.raise(ValueError, "subsection not found")
				}
				return int64(-1)
			}
			return int64(i)
		})
	}
	find("find", false, false)
	find("rfind", true, false)
	find("index", false, true)
	find("rindex", true, true)
	c.def("count", "sub, start=, end=, /", func(t *Thread, a []Value) Value {
		s, x := t.view(a[0]), t.needle(a[1])
		lo, hi := t.span(a[2], a[3], len(s))
		if lo > hi {
			return int64(0)
		}
		if len(x) == 0 {
			return int64(hi - lo + 1)
		}
		return int64(t.countOf(s[lo:hi], x))
	})
	ends := func(what string, test func(s, x string) bool) {
		c.def(what, "prefix, start=, end=, /", func(t *Thread, a []Value) Value {
			s := t.view(a[0])
			lo, hi := t.span(a[2], a[3], len(s))
			if lo > hi {
				return false
			}
			one := func(v Value) bool {
				if !t.isBytes(v) {
					t.raise(TypeError, "%s first arg must be bytes or a tuple of bytes, not %s", what, t.typeName(v))
				}
				x := t.view(v)
				t.step(1 + min(len(x), len(s))/1024)
				return test(s[lo:hi], x)
			}
			if l, ok := a[1].(*Tuple); ok {
				return slices.ContainsFunc(l.l, one)
			}
			return one(a[1])
		})
	}
	ends("startswith", strings.HasPrefix)
	ends("endswith", strings.HasSuffix)
	c.def("removeprefix", "prefix, /", func(t *Thread, a []Value) Value {
		return t.likeBytes(a[0], strings.TrimPrefix(t.view(a[0]), t.view(a[1])))
	})
	c.def("removesuffix", "suffix, /", func(t *Thread, a []Value) Value {
		return t.likeBytes(a[0], strings.TrimSuffix(t.view(a[0]), t.view(a[1])))
	})
	const space = " \t\n\r\v\f"
	split := func(what string, right bool) {
		c.def(what, "sep=, maxsplit=", func(t *Thread, a []Value) Value {
			s, n := t.view(a[0]), t.limitOf(a[2])
			if a[1] != nil && a[1] != None {
				sep := t.view(a[1])
				if len(sep) == 0 {
					t.raise(ValueError, "empty separator")
				}
				return t.byteList(t.split2(s, sep, n, right), a[0])
			}
			var l []string
			for rest := s; ; t.step(0) {
				if right {
					rest = strings.TrimRight(rest, space)
				} else {
					rest = strings.TrimLeft(rest, space)
				}
				if len(rest) == 0 {
					break
				}
				if n >= 0 && len(l) == n {
					l = push(t, l, rest)
					break
				}
				if right {
					i := strings.LastIndexAny(rest, space)
					l, rest = push(t, l, rest[i+1:]), rest[:i+1]
					continue
				}
				i := strings.IndexAny(rest, space)
				if i < 0 {
					i = len(rest)
				}
				l, rest = push(t, l, rest[:i]), rest[i:]
			}
			if right {
				slices.Reverse(l)
			}
			return t.byteList(l, a[0])
		})
	}
	split("split", false)
	split("rsplit", true)
	c.def("splitlines", "keepends=", func(t *Thread, a []Value) Value {
		return t.byteList(t.splitLines(t.view(a[0]), a[1] != nil && t.truth(a[1]), true), a[0])
	})
	part := func(what string, last bool) {
		c.def(what, "sep, /", func(t *Thread, a []Value) Value {
			s, sep := t.view(a[0]), t.view(a[1])
			if len(sep) == 0 {
				t.raise(ValueError, "empty separator")
			}
			i := 0
			if last {
				i = strings.LastIndex(s, sep)
			} else {
				i = strings.Index(s, sep)
			}
			l := func(x string) Value { return t.likeBytes(a[0], x) }
			if i < 0 {
				if last {
					return NewTuple(l(""), l(""), l(s))
				}
				return NewTuple(l(s), l(""), l(""))
			}
			return NewTuple(l(s[:i]), l(sep), l(s[i+len(sep):]))
		})
	}
	part("partition", false)
	part("rpartition", true)
	c.def("replace", "old, new, count=, /", func(t *Thread, a []Value) Value {
		return t.likeBytes(a[0], t.replacedBytes(t.view(a[0]), t.view(a[1]), t.view(a[2]), t.limitOf(a[3])))
	})
	c.def("join", "iterable_of_bytes, /", func(t *Thread, a []Value) Value {
		l := t.list(a[1])
		parts := some[string](t, len(l))
		for i, v := range l {
			if !t.isBytes(v) {
				t.raise(TypeError, "sequence item %d: expected a bytes-like object, %s found", i, t.typeName(v))
			}
			parts[i] = t.view(v)
		}
		return t.likeBytes(a[0], t.joinedBy(parts, t.view(a[0])))
	})
	strip := func(what string, left, right bool) {
		c.def(what, "bytes=, /", func(t *Thread, a []Value) Value {
			s, set := t.view(a[0]), space
			if a[1] != nil && a[1] != None {
				set = t.view(a[1])
			}
			var cut [256]bool
			for i := range len(set) {
				cut[set[i]] = true
			}
			for left && len(s) > 0 && cut[s[0]] {
				s = s[1:]
			}
			for right && len(s) > 0 && cut[s[len(s)-1]] {
				s = s[:len(s)-1]
			}
			t.step(len(set) / 1024)
			return t.likeBytes(a[0], s)
		})
	}
	strip("strip", true, true)
	strip("lstrip", true, false)
	strip("rstrip", false, true)
	just := func(what string, align byte) {
		c.def(what, "width, fillchar=, /", func(t *Thread, a []Value) Value {
			s, fill := t.view(a[0]), " "
			if a[2] != nil {
				if fill = t.view(a[2]); len(fill) != 1 {
					t.raise(TypeError, "%s() argument 2 must be a byte string of length 1, not %s", what, t.typeName(a[2]))
				}
			}
			w := int(max(0, min(t.index(a[1]), maxField)))
			n := w - len(s)
			if n <= 0 {
				return t.likeBytes(a[0], s)
			}
			left := 0
			switch align {
			case '>':
				left = n
			case '^':
				left = n/2 + n&w&1
			}
			b := t.text()
			b.room(w)
			b.repeat(fill, left)
			b.add(s)
			b.repeat(fill, n-left)
			return t.likeBytes(a[0], b.String())
		})
	}
	just("ljust", '<')
	just("rjust", '>')
	just("center", '^')
	c.def("zfill", "width, /", func(t *Thread, a []Value) Value {
		s := t.pad(fspec{fill: "0", align: '=', width: int(max(0, min(t.index(a[1]), maxField)))}, "", t.view(a[0]), '=')
		return t.likeBytes(a[0], s)
	})
	change := func(what string, f func(c byte) byte) {
		c.def(what, "", func(t *Thread, a []Value) Value { return t.likeBytes(a[0], t.eachByte(t.view(a[0]), f)) })
	}
	up := func(c byte) byte {
		if isLowerB(c) {
			c -= 32
		}
		return c
	}
	low := func(c byte) byte {
		if isUpperB(c) {
			c += 32
		}
		return c
	}
	change("upper", up)
	change("lower", low)
	change("swapcase", func(c byte) byte {
		if isUpperB(c) {
			return low(c)
		}
		return up(c)
	})
	c.def("capitalize", "", func(t *Thread, a []Value) Value {
		first := true
		return t.likeBytes(a[0], t.eachByte(t.view(a[0]), func(c byte) byte {
			if first {
				first = false
				return up(c)
			}
			return low(c)
		}))
	})
	c.def("title", "", func(t *Thread, a []Value) Value {
		in := false
		return t.likeBytes(a[0], t.eachByte(t.view(a[0]), func(c byte) byte {
			r := up(c)
			if in {
				r = low(c)
			}
			in = isUpperB(c) || isLowerB(c)
			return r
		}))
	})
	// test sees each byte until it has its answer. f says whether to go on, and ok decides at the end.
	test := func(what string, f func(c byte, seen *bool) bool) {
		c.def(what, "", func(t *Thread, a []Value) Value {
			seen := false
			for p := range t.chunks(t.view(a[0])) {
				for i := range len(p) {
					if !f(p[i], &seen) {
						return false
					}
				}
			}
			return seen
		})
	}
	all := func(what string, ok func(c byte) bool) {
		test(what, func(c byte, seen *bool) bool { *seen = true; return ok(c) })
	}
	all("isalpha", func(c byte) bool { return isUpperB(c) || isLowerB(c) })
	all("isdigit", digit)
	all("isalnum", func(c byte) bool { return digit(c) || isUpperB(c) || isLowerB(c) })
	all("isspace", isSpaceB)
	c.def("isascii", "", func(t *Thread, a []Value) Value { return isASCII(t.view(a[0])) })
	test("isupper", func(c byte, seen *bool) bool { *seen = *seen || isUpperB(c); return !isLowerB(c) })
	test("islower", func(c byte, seen *bool) bool { *seen = *seen || isLowerB(c); return !isUpperB(c) })
	c.def("istitle", "", func(t *Thread, a []Value) Value {
		cased, any := false, false
		for p := range t.chunks(t.view(a[0])) {
			for i := range len(p) {
				x := p[i]
				if isUpperB(x) && cased || isLowerB(x) && !cased {
					return false
				}
				cased = isUpperB(x) || isLowerB(x)
				any = any || cased
			}
		}
		return any
	})
	c.def("decode", "encoding=, errors=", func(t *Thread, a []Value) Value {
		return t.decode(t.view(a[0]), t.optStr(a[1], "utf-8"), t.optStr(a[2], "strict"))
	})
	c.def("hex", "sep=, bytes_per_sep=", func(t *Thread, a []Value) Value {
		return t.hexOf(t.view(a[0]), a[1], a[2])
	})
	c.class("fromhex", "string, /", func(t *Thread, a []Value) Value {
		s := t.wantStr(a[1], "fromhex", 0)
		out := t.text()
		for i := 0; i < len(s); {
			if isSpaceB(s[i]) {
				if i++; i&1023 == 0 {
					t.step(16)
				}
				continue
			}
			if i+1 >= len(s) {
				t.raise(ValueError, "non-hexadecimal number found in fromhex() arg at position %d", t.long(s[:i])+1)
			}
			x, y := hexDigit(s[i]), hexDigit(s[i+1])
			if x < 0 || y < 0 {
				if x >= 0 {
					i++
				}
				t.raise(ValueError, "non-hexadecimal number found in fromhex() arg at position %d", i)
			}
			out.put(byte(x<<4 | y))
			i += 2
		}
		if a[0] == Value(bytesT) {
			return Bytes(out.String())
		}
		return t.call1(a[0], Bytes(out.String()))
	})
	c.static("maketrans", "frm, to, /", func(t *Thread, a []Value) Value {
		x, y := t.view(a[0]), t.view(a[1])
		if len(x) != len(y) {
			t.raise(ValueError, "maketrans arguments must have same length")
		}
		var m [256]byte
		for i := range m {
			m[i] = byte(i)
		}
		for i := range len(x) {
			m[x[i]] = y[i]
		}
		return Bytes(t.copied(m[:]))
	})
	c.def("translate", "table, /, delete=", func(t *Thread, a []Value) Value {
		var gone [256]bool
		if a[2] != nil {
			x := t.view(a[2])
			for i := range len(x) {
				gone[x[i]] = true
			}
		}
		m := ""
		if a[1] != None {
			if m = t.view(a[1]); len(m) != 256 {
				t.raise(ValueError, "translation table must be 256 characters long")
			}
		}
		out := t.text()
		for s, i := t.view(a[0]), 0; i < len(s); i++ {
			switch c := s[i]; {
			case gone[c]:
			case m != "":
				out.put(m[c])
			default:
				out.put(c)
			}
		}
		return t.likeBytes(a[0], out.String())
	})
	c.def("expandtabs", "tabsize=", func(t *Thread, a []Value) Value {
		return t.likeBytes(a[0], t.replaced(t.view(a[0]), "\t", "        ", -1))
	})
	arithmetic(c, opAdd, opMul, opMod)
	c.def("__rmul__", "value, /", func(t *Thread, a []Value) Value { return t.native(opMul, a[0], base(a[1])) })
	c.def("__getnewargs__", "", func(_ *Thread, a []Value) Value { return NewTuple(a[0]) })
}

func hexDigit(c byte) int {
	switch {
	case digit(c):
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	}
	return -1
}

func (t *Thread) split2(s, sep string, n int, right bool) []string {
	var most Value
	if n >= 0 {
		most = int64(n)
	}
	return t.split(s, sep, most, right)
}

func (t *Thread) hexOf(b string, sep, every Value) Value {
	const digits = "0123456789abcdef"
	between := ""
	if sep != nil {
		if between = t.view1(sep); len(between) != 1 {
			t.raise(ValueError, "sep must be length 1.")
		}
	}
	n := int64(1)
	if every != nil {
		n = t.index(every)
	}
	size := int(min(max(n, -n), 1<<30))
	if between == "" || size == 0 {
		size = 1 << 30
	}
	x := t.text()
	x.room(2*len(b) + len(between)*len(b)/size)
	next := size // where the first separator goes: those of a positive number are counted from the end
	if n > 0 {
		if next = len(b) % size; next == 0 {
			next = size
		}
	}
	var some [512]byte
	for i := 0; i < len(b); {
		if i == next {
			x.add(between)
			next += size
		}
		n := 0
		for ; n+1 < len(some) && i < min(len(b), next); i++ {
			some[n], some[n+1] = digits[b[i]>>4], digits[b[i]&15] //nolint:gosec // see the line above
			n += 2
		}
		x.add(string(some[:n]))
	}
	return x.String()
}

// view1 is a str or bytes as the text of a separator.
func (t *Thread) view1(v Value) string {
	if t.isBytes(v) {
		return t.view(v)
	}
	return t.str(base(v))
}

func init() {
	bytesT.make = func(t *Thread, a []Value, kw *Kw) Value {
		if len(a) == 2 && kw == nil {
			switch v := a[1].(type) {
			case Bytes:
				return v
			case int64:
				if v >= 0 {
					return Bytes(t.times("\x00", int(min(v, maxOne+1)))) // without a copy to change first
				}
			}
		}
		if len(a) == 2 && kw == nil && t.isBytes(a[1]) {
			return Bytes(t.view(a[1]))
		}
		return Bytes(t.copied(t.makeBytes("bytes", a[1:], kw)))
	}
	byteArrT.make = func(*Thread, []Value, *Kw) Value { return &ByteArray{} }
	byteArrT.defRaw("__init__", func(t *Thread, a []Value, kw *Kw) Value {
		a[0].(*ByteArray).b = t.makeBytes("bytearray", a[1:], kw)
		return None
	})
	bytesMethods(bytesT)
	bytesMethods(byteArrT)
	bytesT.def("__bytes__", "", func(_ *Thread, a []Value) Value { return a[0] })
	c := byteArrT
	c.def("append", "item, /", func(t *Thread, a []Value) Value {
		x := a[0].(*ByteArray)
		x.b = push(t, x.b, t.byteOf(a[1], ""))
		return None
	})
	c.def("extend", "iterable_of_ints, /", func(t *Thread, a []Value) Value {
		x := a[0].(*ByteArray)
		if _, ok := a[1].(string); ok {
			t.raise(TypeError, "expected iterable of integers; got: 'str'")
		}
		b := t.makeBytes("bytearray", a[1:], nil)
		x.b = push(t, x.b, b...)
		return None
	})
	c.def("insert", "index, item, /", func(t *Thread, a []Value) Value {
		x := a[0].(*ByteArray)
		i, _ := t.span(a[1], nil, len(x.b))
		c := t.byteOf(a[2], "")
		x.b = push(t, x.b, 0)
		i = min(i, len(x.b)-1)
		copy(x.b[i+1:], x.b[i:])
		x.b[i] = c
		t.step(len(x.b) / 4096)
		return None
	})
	c.def("pop", "index=, /", func(t *Thread, a []Value) Value {
		x := a[0].(*ByteArray)
		if len(x.b) == 0 {
			t.raise(IndexError, "pop from empty bytearray")
		}
		i := int64(-1)
		if a[1] != nil {
			i = t.index(a[1])
		}
		if i < 0 {
			i += int64(len(x.b))
		}
		if i < 0 || i >= int64(len(x.b)) {
			t.raise(IndexError, "pop index out of range")
		}
		v := int64(x.b[i])
		x.b = slices.Delete(x.b, int(i), int(i)+1)
		t.step(len(x.b) / 4096)
		return v
	})
	c.def("remove", "value, /", func(t *Thread, a []Value) Value {
		x := a[0].(*ByteArray)
		i := bytes.IndexByte(x.b, t.byteOf(a[1], ""))
		if i < 0 {
			t.raise(ValueError, "value not found in bytearray")
		}
		x.b = slices.Delete(x.b, i, i+1)
		return None
	})
	c.def("reverse", "", func(_ *Thread, a []Value) Value { slices.Reverse(a[0].(*ByteArray).b); return None })
	c.def("clear", "", func(_ *Thread, a []Value) Value { a[0].(*ByteArray).b = nil; return None })
	c.def("copy", "", func(t *Thread, a []Value) Value { return &ByteArray{b: t.together(a[0].(*ByteArray).b)} })
	c.def("__iadd__", "value, /", func(t *Thread, a []Value) Value {
		x := a[0].(*ByteArray)
		x.b = push(t, x.b, t.bytesOf(a[1])...)
		return x
	})
	c.def("__iter__", "", func(_ *Thread, a []Value) Value {
		x, i := a[0].(*ByteArray), 0
		return &Iter{typ: byteArrIterT, at: x, next: func(*Thread) (Value, bool) {
			if i >= len(x.b) {
				return nil, false
			}
			i++
			return int64(x.b[i-1]), true
		}}
	})

	m := memViewT
	m.make = func(t *Thread, a []Value, _ *Kw) Value {
		if len(a) != 2 {
			t.raise(TypeError, "memoryview() missing required argument 'object' (pos 1)")
		}
		if x, ok := a[1].(*memView); ok {
			y := *x
			return &y
		}
		if !t.isBytes(a[1]) {
			t.raise(TypeError, "memoryview: a bytes-like object is required, not '%s'", t.typeName(a[1]))
		}
		var b []byte
		var common *sync.Mutex
		if x, ok := base(a[1]).(*mapping); ok && x.far == 0 {
			b, common = x.b, x.common
		} else {
			b = t.bytesOf(a[1])
		}
		_, fixed := base(a[1]).(Bytes)
		v := &memView{of: a[1], b: b, all: &ByteArray{b: b}, format: "B", size: 1, fixed: fixed, common: common}
		if x, ok := base(a[1]).(interface{ item() (string, int) }); ok {
			v.format, v.size = x.item()
		}
		return v
	}
	m.def("tobytes", "order=", func(t *Thread, a []Value) Value { return Bytes(t.view(a[0])) })
	m.def("__len__", "", func(t *Thread, a []Value) Value { return int64(t.length(a[0])) })
	m.def("tolist", "", func(t *Thread, a []Value) Value { return &List{l: t.list(a[0])} })
	m.def("hex", "sep=, bytes_per_sep=", func(t *Thread, a []Value) Value { return t.hexOf(t.view(a[0]), a[1], a[2]) })
	m.def("release", "", func(_ *Thread, a []Value) Value { a[0].(*memView).freed = true; return None })
	m.def("__enter__", "", func(_ *Thread, a []Value) Value { return a[0] })
	m.defRaw("__exit__", func(_ *Thread, a []Value, _ *Kw) Value { a[0].(*memView).freed = true; return None })
	m.def("toreadonly", "", func(_ *Thread, a []Value) Value { x := *a[0].(*memView); x.fixed = true; return &x })
	m.def("cast", "format, shape=", func(t *Thread, a []Value) Value {
		x := *a[0].(*memView)
		f := strings.TrimLeft(t.wantStr(a[1], "cast", 1), "@")
		n, ok := map[string]int{"B": 1, "b": 1, "c": 1, "h": 2, "H": 2, "i": 4, "I": 4, "l": 8, "L": 8, "q": 8, "Q": 8, "f": 4, "d": 8, "?": 1}[f]
		if !ok {
			t.raise(ValueError, "memoryview: destination format must be a native single character format prefixed with an optional '@'")
		}
		if len(x.b)%n != 0 {
			t.raise(TypeError, "memoryview: length is not a multiple of itemsize")
		}
		x.format, x.size = f, n
		return &x
	})
	m.def("__getitem__", "key, /", func(t *Thread, a []Value) Value {
		x := a[0].(*memView)
		if x.freed {
			t.bytesOf(x)
		}
		if s, ok := a[1].(*Slice); ok {
			lo, hi, step := t.bounds(s, len(x.b)/x.size)
			y := *x
			if step == 1 {
				y.b = x.b[lo*x.size : hi*x.size]
			} else {
				y.b, y.fixed, y.of, y.common = t.zeros(sliceLen(lo, hi, step)*x.size), true, Bytes(""), nil
				b := t.apart(x.common, x.b)
				for i := range len(y.b) / x.size {
					copy(y.b[i*x.size:], b[(lo+i*step)*x.size:][:x.size])
				}
				y.all = &ByteArray{b: y.b}
			}
			return &y
		}
		i := t.index(a[1])
		n := int64(len(x.b) / x.size)
		if i < 0 {
			i += n
		}
		if i < 0 || i >= n {
			t.raise(IndexError, "index out of bounds on dimension 1")
		}
		b := t.apart(x.common, x.b[int(i)*x.size:int(i+1)*x.size])
		if x.format == "B" {
			return int64(b[0])
		}
		return t.unpackStruct(t.cat("=", x.format), b)[0]
	})
	m.def("__setitem__", "key, value, /", func(t *Thread, a []Value) Value {
		x := a[0].(*memView)
		if x.fixed {
			t.raise(TypeError, "cannot modify read-only memory")
		}
		if s, ok := a[1].(*Slice); ok {
			lo, hi, step := t.bounds(s, len(x.b)/x.size)
			b := t.bytesOf(a[2])
			if len(b) != sliceLen(lo, hi, step)*x.size {
				t.raise(ValueError, "memoryview assignment: lvalue and rvalue have different structures")
			}
			for i, at := 0, lo; i*x.size < len(b); i, at = i+1, at+step {
				store(x.common, x.b[at*x.size:(at+1)*x.size], b[i*x.size:])
			}
			return None
		}
		i := t.place(a[1], len(x.b)/x.size, "memoryview")
		store(x.common, x.b[i*x.size:], t.octets(t.packStruct(t.cat("=", x.format), []Value{a[2]})))
		return None
	})
	m.def("__iter__", "", func(t *Thread, a []Value) Value {
		x, i := a[0].(*memView), 0
		get := memViewT.find("__getitem__")
		return &Iter{typ: memIterT, at: x, next: func(t *Thread) (Value, bool) {
			if i >= len(x.b)/x.size {
				return nil, false
			}
			i++
			return t.call(get, []Value{x, int64(i - 1)}, nil), true
		}}
	})
	for k, f := range map[string]func(x *memView) Value{
		"nbytes": func(x *memView) Value { return int64(len(x.b)) }, "itemsize": func(x *memView) Value { return int64(x.size) },
		"format": func(x *memView) Value { return x.format }, "readonly": func(x *memView) Value { return x.fixed }, "obj": func(x *memView) Value { return x.of },
		"ndim": func(*memView) Value { return int64(1) }, "contiguous": func(*memView) Value { return true }, "c_contiguous": func(*memView) Value { return true },
		"shape":   func(x *memView) Value { return NewTuple(int64(len(x.b) / x.size)) },
		"strides": func(x *memView) Value { return NewTuple(int64(x.size)) },
	} {
		m.attr(k, func(_ *Thread, v Value) Value { return f(v.(*memView)) })
	}
}

var (
	byteArrIterT = newType("bytearray_iterator")
	memIterT     = newType("memory_iterator")
)

// codecName brings the names of an encoding together.
func codecName(s string) string {
	if len(s) > 100 {
		return s
	}
	s = strings.Map(func(r rune) rune {
		if r == '-' || r == ' ' {
			return '_'
		}
		return unicode.ToLower(r)
	}, s)
	switch s {
	case "utf8", "u8", "utf", "cp65001", "utf_8":
		return "utf_8"
	case "us_ascii", "646", "ansi_x3.4_1968", "ascii":
		return "ascii"
	case "latin1", "latin", "l1", "iso8859_1", "iso_8859_1", "8859", "cp819", "latin_1":
		return "latin_1"
	}
	return s
}

func (t *Thread) unicodeError(c *Type, enc string, object Value, from, to int, why string) {
	t.throw(newExc(c, enc, object, int64(from), int64(to), why))
}

// codeError asks the handler named errs what to put where s could not be converted, and where to go on.
func (t *Thread) codeError(c *Type, errs, enc string, object Value, from, to int, why string) (string, int) {
	h, ok := t.in.errHandlers[errs]
	if !ok {
		t.throw(newExc(LookupError, t.cat("unknown error handler name '", errs, "'")))
	}
	r, ok := t.call1(h, newExc(c, enc, object, int64(from), int64(to), why)).(*Tuple)
	if !ok || len(r.l) != 2 {
		t.raise(TypeError, "%s error handler must return (str/bytes, int) tuple", map[bool]string{true: "decoding", false: "encoding"}[c == UnicodeDecodeError])
	}
	at := int(t.index(r.l[1]))
	if at < 0 {
		at += t.length(object)
	}
	if t.isBytes(r.l[0]) {
		return t.cat("\x00", t.view(r.l[0])), at
	}
	return t.str(r.l[0]), at
}

func (t *Thread) encode(s, enc, errs string) string {
	t.step(len(s) / 1024)
	name := codecName(enc)
	top := rune(0)
	switch name {
	case "utf_8":
		if utf8.ValidString(s) {
			return s
		}
		top = 0xd7ff
	case "ascii":
		if isASCII(s) {
			return s
		}
		top = 0x7f
	case "latin_1":
		if isASCII(s) {
			return s
		}
		top = 0xff
	default:
		return t.encodeOther(s, enc, name, errs)
	}
	l := t.runes(s)
	b := t.text()
	shown := map[string]string{"utf_8": "utf-8", "ascii": "ascii", "latin_1": "latin-1"}[name]
	bad := func(r rune) bool { return r > top && (name != "utf_8" || r < 0xe000) }
	for i := 0; i < len(l); {
		r := l[i]
		if !bad(r) {
			if name == "utf_8" {
				b.char(r)
			} else {
				b.put(byte(r))
			}
			i++
			continue
		}
		to := i + 1
		for to < len(l) && bad(l[to]) {
			to++
		}
		why := t.sprintf("ordinal not in range(%d)", top+1)
		if name == "utf_8" {
			why = "surrogates not allowed"
		}
		switch errs {
		case "strict":
			t.unicodeError(UnicodeEncodeError, shown, s, i, to, why)
		case "ignore":
		case "replace":
			b.repeat("?", to-i)
		case "surrogateescape":
			for k := i; k < to; k++ {
				if l[k] < 0xdc80 || l[k] > 0xdcff {
					t.unicodeError(UnicodeEncodeError, shown, s, i, to, why)
				}
				b.put(byte(l[k] - 0xdc00))
			}
		case "surrogatepass":
			for k := i; k < to; k++ {
				b.char(l[k])
			}
		case "backslashreplace":
			for k := i; k < to; k++ {
				b.add(t.ascii(chr(l[k])))
			}
		case "xmlcharrefreplace":
			for k := i; k < to; k++ {
				b.add(t.cat("&#", formatInt(int64(l[k])), ";"))
			}
		default:
			r, at := t.codeError(UnicodeEncodeError, errs, shown, s, i, to, why)
			b.add(strings.TrimPrefix(r, "\x00"))
			to = at
		}
		i = to
	}
	return b.String()
}

// encodeOther uses the codecs of the library.
func (t *Thread) encodeOther(s, enc, name, errs string) string {
	switch name {
	case "idna", "punycode":
		if isASCII(s) && name == "idna" {
			return s
		}
	case "mbcs", "oem":
		t.throw(newExc(LookupError, t.cat("unknown encoding: ", enc)))
	}
	r, ok := t.item(t.call(t.item(t.lookupCodec(enc), int64(0)), []Value{s, errs}, nil), int64(0)).(Bytes)
	if !ok {
		t.raise(TypeError, "'%s' is not a text encoding; use codecs.encode() to handle arbitrary codecs", enc)
	}
	return string(r)
}

func (t *Thread) lookupCodec(enc string) Value {
	return t.call1(t.getattr(t.module("codecs"), "lookup"), enc)
}

func (t *Thread) decode(s, enc, errs string) string {
	r, _ := t.decodeSome(s, enc, errs, true)
	return r
}

// decodeSome stops at a character that is not all there, unless that is the end. n is how much it read.
func (t *Thread) decodeSome(s, enc, errs string, final bool) (r string, n int) {
	t.step(len(s) / 1024)
	name := codecName(enc)
	switch name {
	case "utf_8":
		if utf8.ValidString(s) {
			return s, len(s)
		}
	case "ascii":
		if isASCII(s) {
			return s, len(s)
		}
	case "latin_1":
		if isASCII(s) {
			return s, len(s)
		}
		b := t.text()
		for i := range len(s) {
			b.char(rune(s[i]))
		}
		return b.String(), len(s)
	default:
		l, ok := t.call(t.item(t.lookupCodec(enc), int64(1)), []Value{Bytes(s), errs}, nil).(*Tuple)
		if !ok || len(l.l) != 2 {
			t.raise(TypeError, "decoder must return a tuple (object,integer)")
		}
		r, ok := l.l[0].(string)
		if !ok {
			t.raise(TypeError, "'%s' is not a text encoding; use codecs.decode() to handle arbitrary codecs", enc)
		}
		return r, int(t.index(l.l[1]))
	}
	shown := map[string]string{"utf_8": "utf-8", "ascii": "ascii"}[name]
	b := t.text()
	for i := 0; i < len(s); {
		if s[i] < 0x80 {
			b.put(s[i])
			i++
			continue
		}
		w, why := 1, "ordinal not in range(128)"
		if name == "utf_8" {
			if _, k := utf8.DecodeRuneInString(s[i:]); k > 1 {
				b.add(s[i : i+k])
				i += k
				continue
			}
			var short bool
			if w, why, short = badUTF8(s[i:]); short && !final {
				return b.String(), i
			}
		}
		switch errs {
		case "strict":
			t.unicodeError(UnicodeDecodeError, shown, Bytes(s), i, i+w, why)
		case "ignore":
		case "replace":
			b.char(0xfffd)
		case "surrogateescape":
			for k := range w {
				b.char(0xdc00 + rune(s[i+k]))
			}
		case "backslashreplace":
			for k := range w {
				b.add("\\x")
				b.put("0123456789abcdef"[s[i+k]>>4])
				b.put("0123456789abcdef"[s[i+k]&15])
			}
		case "surrogatepass":
			r, k := firstRune(s[i:])
			if k != 3 || r < 0xd800 || r > 0xdfff {
				t.unicodeError(UnicodeDecodeError, shown, Bytes(s), i, i+w, why)
			}
			b.add(s[i : i+3])
			w = 3
		default:
			r, at := t.codeError(UnicodeDecodeError, errs, shown, Bytes(s), i, i+w, why)
			b.add(r)
			w = at - i
		}
		i += w
	}
	return b.String(), len(s)
}

// badUTF8 says how many bytes at the start of s are wrong, why, and whether there might only be some missing.
func badUTF8(s string) (int, string, bool) {
	c := s[0]
	need := 0
	lo, hi := byte(0x80), byte(0xbf)
	switch {
	case c >= 0xc2 && c <= 0xdf:
		need = 1
	case c >= 0xe0 && c <= 0xef:
		need = 2
		switch c {
		case 0xe0:
			lo = 0xa0
		case 0xed:
			hi = 0x9f
		}
	case c >= 0xf0 && c <= 0xf4:
		need = 3
		switch c {
		case 0xf0:
			lo = 0x90
		case 0xf4:
			hi = 0x8f
		}
	default:
		return 1, "invalid start byte", false
	}
	for i := 1; i <= need; i++ {
		if i >= len(s) {
			return i, "unexpected end of data", true
		}
		if s[i] < lo || s[i] > hi {
			return i, "invalid continuation byte", false
		}
		lo, hi = 0x80, 0xbf
	}
	return 1, "invalid start byte", false
}

// stray reports whether v shows an array that its object does not have: a copy, or what was there before it grew.
func (v *memView) stray() bool {
	var now []byte
	switch x := base(v.of).(type) {
	case *ByteArray:
		now = x.b
	case *bytesIO:
		now = x.b
	}
	n, k := cap(v.b), cap(now)
	return n > 0 && (k == 0 || &v.b[:n][n-1] != &now[:k][k-1])
}
