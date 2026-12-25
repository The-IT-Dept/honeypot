package py

import (
	"iter"
	"math/big"
	"reflect"
	"strings"
	"unicode"
)

// This file makes what is as large as a program wants it: strings, slices and numbers. Nothing else in this package does,
// which make_test.go looks after. All of it is charged before it is there, ends at a limit of its own, and looks now and
// then whether the program is to end.

// text is a string in the making.
type text struct {
	t     *Thread
	b     strings.Builder
	has   int // bytes that are charged, once it has more than a pocket
	since int // bytes since the last step
}

const pocket = 4 << 10 // bytes that a text may have before it asks: most have fewer

func (t *Thread) text() text { return text{t: t} }

// room makes sure that n more bytes fit.
func (x *text) room(n int) {
	l := x.b.Len()
	if n < 0 || n > maxOne-l {
		x.t.raise(MemoryError, "")
	}
	if x.since += n; x.since > 1<<14 {
		x.t.step(x.since / 64)
		x.since = 0
	}
	if l+n <= max(x.has, pocket) {
		return
	}
	size := min(max(2*x.has, l+n), maxOne)
	x.t.keep(size)
	old := x.b.String()
	x.b.Reset()
	x.b.Grow(size)
	x.b.WriteString(old)
	x.t.keep(-x.has)
	x.has = size
}

// add writes s.
func (x *text) add(s string) {
	x.room(len(s))
	x.b.WriteString(s)
}

// put writes one byte.
func (x *text) put(c byte) {
	if l := x.b.Len(); (l < pocket || l < x.has) && x.since < 1<<14 {
		x.since++
	} else {
		x.room(1)
	}
	x.b.WriteByte(c)
}

// char writes a character, which may be half of a pair.
func (x *text) char(r rune) {
	if r < 0x80 {
		x.room(1)
		x.b.WriteByte(byte(r))
		return
	}
	x.add(chr(r))
}

// repeat writes s n times.
func (x *text) repeat(s string, n int) {
	if n <= 0 || s == "" {
		return
	}
	if n > maxOne/len(s) {
		x.t.raise(MemoryError, "")
	}
	x.room(n * len(s))
	from, left := x.b.Len(), n*len(s)
	x.b.WriteString(s)
	for left -= len(s); left > 0; { // twice as much each time, of what is there already
		k := min(left, x.b.Len()-from, len(s)*(1+(1<<17)/len(s)))
		x.b.WriteString(x.b.String()[from:][:k])
		left -= k
		x.t.step(k / 128)
	}
}

func (x *text) Len() int { return x.b.Len() }

// String is what was written, and the end of it.
func (x *text) String() string {
	s := x.b.String()
	if x.has > len(s)+len(s)/4 {
		x.t.keep(len(s))
		s = strings.Clone(s)
		x.t.keep(-len(s))
	}
	if x.t.keep(-x.has); x.has == 0 {
		x.t.charge(len(s))
	} else {
		x.t.making += int64(len(s))
	}
	*x = text{t: x.t}
	return s
}

// sized checks the size of a string before it is made.
func (t *Thread) sized(n int) {
	if n < 0 || n > maxOne {
		t.raise(MemoryError, "")
	}
	t.charge(n)
	t.step(n / 512)
}

// copied is a string of its own with the bytes of b.
func (t *Thread) copied(b []byte) string {
	t.sized(len(b))
	return string(b)
}

// octets are the bytes of s, to change.
func (t *Thread) octets(s string) []byte {
	t.sized(len(s))
	return []byte(s)
}

// together is all of these in one.
func (t *Thread) together(ls ...[]byte) []byte {
	n := 0
	for _, l := range ls {
		n += len(l)
	}
	c := t.zeros(n)[:0]
	for _, l := range ls {
		c = append(c, l...)
	}
	return c
}

// zeros are n bytes.
func (t *Thread) zeros(n int) []byte {
	t.sized(n)
	return make([]byte, n)
}

// header is what the list or the tuple takes that these places are for.
const header = 48

// pair is NewTuple for the iterators, which nobody else charges for.
func (t *Thread) pair(l ...Value) *Tuple {
	t.charge(16*len(l) + header)
	return NewTuple(l...)
}

// values are n places for values.
func (t *Thread) values(n int) []Value {
	if n < 0 || n > maxSlots {
		t.raise(MemoryError, "")
	}
	t.charge(16*n + header)
	t.step(n / 64)
	return make([]Value, n)
}

func (t *Thread) clone(l []Value) []Value {
	c := t.values(len(l))
	copy(c, l)
	return c
}

// joined is all of these slices in one.
func (t *Thread) joined(ls ...[]Value) []Value {
	n := 0
	for _, l := range ls {
		n += len(l)
	}
	c := t.values(n)[:0]
	for _, l := range ls {
		c = append(c, l...)
	}
	return c
}

// some are n of anything else.
func some[T any](t *Thread, n int) []T {
	size := int(reflect.TypeFor[T]().Size())
	if n < 0 || n > 2*maxOne/size {
		t.raise(MemoryError, "")
	}
	t.charge(n * size)
	t.step(n * size / 1024)
	return make([]T, n)
}

// clone is a copy of any other slice.
func clone[T any](t *Thread, l []T) []T {
	c := some[T](t, len(l))
	copy(c, l)
	return c
}

// push appends to a slice that only a function of Go's knows.
func push[T any](t *Thread, l []T, x ...T) []T {
	if len(l)+len(x) > cap(l) {
		each := int(reflect.TypeFor[T]().Size())
		n := max(len(l)+len(x), cap(l)+cap(l)/2, 4)
		if n > 2*maxOne/each {
			t.raise(MemoryError, "")
		}
		t.charge(n * each)
		t.making -= int64(cap(l) * each) // which is garbage now, or was never counted
		l = append(make([]T, 0, n), l...)
	}
	return append(l, x...)
}

// write appends a string to bytes, as push does.
func (t *Thread) write(b []byte, s string) []byte {
	if len(b)+len(s) > cap(b) {
		b = push(t, b, []byte(s)...)
		return b
	}
	return append(b, s...)
}

func (t *Thread) push(l []Value, x ...Value) []Value { return push(t, l, x...) }

// put appends to a slice that count can see, that of a value the program has or a root.
func (t *Thread) put(l []Value, x ...Value) []Value {
	if len(l)+len(x) > cap(l) {
		n := max(len(l)+len(x), cap(l)+cap(l)/2, 4)
		if n > maxSlots {
			if n = len(l) + len(x); n > maxSlots {
				t.raise(MemoryError, "")
			}
		}
		size := 16 * n
		if l == nil {
			size += header
		}
		t.charge(size)
		t.making -= int64(size) - 1
		l = append(make([]Value, 0, n), l...)
	}
	return append(l, x...)
}

// chars are the characters of s.
func (t *Thread) chars(s string) iter.Seq[rune] {
	return func(yield func(rune) bool) {
		for i := 0; i < len(s); {
			next := min(len(s), i+1<<14)
			for i < next {
				r, n := rune(s[i]), 1
				if r >= 0x80 {
					r, n = firstRune(s[i:])
				}
				if i += n; !yield(r) {
					return
				}
			}
			t.step(256)
		}
	}
}

// runes are the same as a slice.
func (t *Thread) runes(s string) []rune {
	n := t.long(s)
	t.sized(n)
	t.charge(3 * n)
	out := make([]rune, 0, n)
	for r := range t.chars(s) {
		out = append(out, r)
	}
	return out
}

// long is the length of a string.
func (t *Thread) long(s string) int {
	n := 0
	for ; len(s) > 1<<16; t.step(64) {
		i := cutAt(s, 1<<16)
		n += count(s[:i])
		s = s[i:]
	}
	return n + count(s)
}

// cutAt is where the character begins that byte i of s belongs to.
func cutAt(s string, i int) int {
	for k := i; k > i-4 && k > 0; k-- {
		if s[k]&0xc0 != 0x80 {
			return k
		}
	}
	return i
}

// chunks are the parts of s, whole characters each, that a function which cannot be stopped goes through in a moment.
func (t *Thread) chunks(s string) iter.Seq[string] {
	return func(yield func(string) bool) {
		for len(s) > 1<<16 {
			i := cutAt(s, 1<<16)
			if !yield(s[:i]) {
				return
			}
			s = s[i:]
			t.step(512)
		}
		if s != "" {
			yield(s)
		}
	}
}

// quote is repr() of a string.
func (t *Thread) quote(s string) string {
	if len(s) <= pocket {
		s = quote(s)
		t.charge(len(s))
		return s
	}
	q := quoteOf(s)
	x := t.text()
	x.put(q)
	for p := range t.chunks(s) {
		x.add(string(quoted(nil, p, q)))
	}
	x.put(q)
	return x.String()
}

// sprintf is fmt's.
func (t *Thread) sprintf(format string, a ...any) string {
	n := len(format)
	for _, v := range a {
		switch x := v.(type) {
		case string:
			n += len(x)
		case Bytes:
			n += len(x)
		}
	}
	if n > maxOne {
		t.raise(MemoryError, "")
	}
	t.charge(n)
	return sprintf(format, a...)
}

// ascii is s with escapes for what is not ASCII.
func (t *Thread) ascii(s string) string {
	if isASCII(s) {
		return s
	}
	return t.changed(s, ascii)
}

// changed is s after f changed each part of it.
func (t *Thread) changed(s string, f func(string) string) string {
	if len(s) <= pocket {
		s = f(s)
		t.sized(len(s))
		return s
	}
	x := t.text()
	x.room(len(s))
	for p := range t.chunks(s) {
		x.add(f(p))
	}
	return x.String()
}

// mapped is s with each character changed; f gives -1 for those that go.
func (t *Thread) mapped(s string, f func(rune) rune) string {
	return t.changed(s, func(s string) string { return strings.Map(f, s) })
}

// times is s n times.
func (t *Thread) times(s string, n int) string {
	x := t.text()
	x.repeat(s, n)
	return x.String()
}

// joinedBy is strings.Join.
func (t *Thread) joinedBy(l []string, sep string) string {
	switch len(l) {
	case 0:
		return ""
	case 1:
		return l[0]
	}
	n := len(sep) * (len(l) - 1)
	for i, s := range l {
		if n += len(s); i&1023 == 1023 {
			t.step(16)
		}
	}
	if n < 0 || n > maxOne || len(sep) > maxOne/len(l) {
		t.raise(MemoryError, "")
	}
	x := t.text()
	x.room(n)
	for i, s := range l {
		if i > 0 {
			x.add(sep)
		}
		x.add(s)
	}
	return x.String()
}

// cat is all of these strings in one.
func (t *Thread) cat(l ...string) string {
	n, only, some := 0, "", 0
	for _, s := range l {
		if n += min(len(s), 4096); s != "" {
			only = s
			some++
		}
	}
	if some < 2 {
		return only
	}
	if n < 4096 {
		t.charge(n)
		return strings.Join(l, "")
	}
	return t.joinedBy(l, "")
}

// replaced is s with old replaced by to, n times or, if that is negative, everywhere.
func (t *Thread) replaced(s, old, to string, n int) string {
	if old == to || n == 0 {
		return s
	}
	x := t.text()
	if old == "" {
		for r := range t.chars(s) {
			if n != 0 {
				x.add(to)
				n--
			}
			x.char(r)
		}
		if n != 0 {
			x.add(to)
		}
		return x.String()
	}
	for whole := s; ; n-- {
		i := -1
		if n != 0 {
			i = strings.Index(s, old)
		}
		if i < 0 {
			if len(s) == len(whole) {
				return whole
			}
			break
		}
		if x.Len() == 0 && len(to) <= len(old) {
			x.room(len(s))
		}
		x.add(s[:i])
		x.add(to)
		s = s[i+len(old):]
		t.step(0)
	}
	x.add(s)
	return x.String()
}

// replacedBytes is replaced for bytes, where nothing between two of them stands for a place between characters.
func (t *Thread) replacedBytes(s, old, to string, n int) string {
	if old != "" || n == 0 {
		return t.replaced(s, old, to, n)
	}
	x := t.text()
	for i := range len(s) {
		if n != 0 {
			x.add(to)
			n--
		}
		x.put(s[i])
	}
	if n != 0 {
		x.add(to)
	}
	return x.String()
}

// eachByte is s with each byte changed.
func (t *Thread) eachByte(s string, f func(c byte) byte) string {
	x := t.text()
	x.room(len(s))
	for i := range len(s) {
		if x.b.WriteByte(f(s[i])); i&(1<<14-1) == 1<<14-1 {
			t.step(256)
		}
	}
	return x.String()
}

// countOf is strings.Count.
func (t *Thread) countOf(s, x string) int {
	if len(x) == 0 {
		return t.long(s) + 1
	}
	if t.step(len(s) / 2048); len(x) == 1 {
		return strings.Count(s, x)
	}
	n := 0
	for i := strings.Index(s, x); i >= 0; i = strings.Index(s, x) {
		s = s[i+len(x):]
		if n++; n&255 == 0 {
			t.step(16)
		}
	}
	return n
}

// parts is s cut at sep, n parts at most if that is not negative.
func (t *Thread) parts(s, sep string, n int) []string {
	var out []string
	for n < 0 || len(out) < n-1 {
		i := strings.Index(s, sep)
		if i < 0 {
			break
		}
		out = push(t, out, s[:i])
		s = s[i+len(sep):]
		t.step(0)
	}
	return push(t, out, s)
}

// fields is strings.Fields.
func (t *Thread) fields(s string) []string {
	var out []string
	for {
		s = strings.TrimLeftFunc(s, unicode.IsSpace)
		if s == "" {
			return out
		}
		i := strings.IndexFunc(s, unicode.IsSpace)
		if i < 0 {
			return push(t, out, s)
		}
		out = push(t, out, s[:i])
		s = s[i:]
		t.step(0)
	}
}

// own is a copy of s, which does not hold on to the larger string that s is a part of.
func (t *Thread) own(s string) string {
	t.sized(len(s))
	return strings.Clone(s)
}

// bits makes room for a number that has so many of them.
func (t *Thread) bits(n int) *big.Int {
	if n < 0 || n > 8*maxOne {
		t.raise(MemoryError, "")
	}
	t.charge(n/8 + 32)
	t.step(n / 4096)
	return new(big.Int)
}
