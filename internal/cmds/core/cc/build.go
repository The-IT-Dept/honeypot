package cc

import (
	"bytes"
	"strconv"
	"unicode/utf8"
)

// build is a text that one call of the library makes. What it takes is lent until the call is over, so it is not kept.
type build struct {
	m *memory
	b []byte
}

func (m *memory) build() *build { return &build{m: m} }

// room makes sure of n bytes more and one for a zero.
func (w *build) room(n int) {
	n += len(w.b) + 1
	if n <= cap(w.b) {
		return
	}
	if n > maxPrint+1 {
		panic(outOfMemory{})
	}
	size := min(max(2*cap(w.b), n, 256), maxPrint+1)
	w.m.lend(size)
	b := make([]byte, len(w.b), size)
	w.m.work(copy(b, w.b))
	if old := cap(w.b); old > pageSize {
		w.m.settleTo(w.m.lent - old)
	}
	w.b = b
}

func (w *build) add(s string) *build {
	w.room(len(s))
	w.b = append(w.b, s...)
	w.m.work(len(s))
	return w
}

func (w *build) bytes(s []byte) *build {
	w.room(len(s))
	w.b = append(w.b, s...)
	w.m.work(len(s))
	return w
}

func (w *build) byte(c byte) {
	w.room(1)
	w.b = append(w.b, c)
}

// pad adds a character as often as is said, if it is said.
func (w *build) pad(c byte, n int) {
	if n <= 0 {
		return
	}
	w.room(min(n, maxPrint+1))
	at := len(w.b)
	w.b = w.b[:at+n]
	for i := range w.b[at:] {
		w.b[at+i] = c
	}
	w.m.work(n)
}

// from adds n bytes of the program's memory.
func (w *build) from(p, n uint64) *build {
	w.room(int(min(n, maxPrint+1)))
	w.m.each(p, n, false, func(b []byte) bool { w.b = append(w.b, b...); return true })
	return w
}

func (w *build) str() string {
	w.m.lend(len(w.b))
	return string(w.b)
}

// table is which bytes a set of strspn and its like has.
func (m *memory) table(p uint64) (set [256]bool) {
	m.each(p, m.length(p, all), false, func(b []byte) bool {
		for _, c := range b {
			set[c] = true
		}
		return true
	})
	return set
}

// lastOf is where the last c in n bytes is, or false.
func (m *memory) lastOf(a, n uint64, c byte) (uint64, bool) {
	for n > 0 {
		k := (a + n) & (pageSize - 1)
		if k == 0 {
			k = pageSize
		}
		k = min(k, n)
		m.trod()
		if i := bytes.LastIndexByte(m.slab(a+n-k, k), c); i >= 0 {
			return a + n - k + uint64(i), true
		}
		n -= k
	}
	return 0, false
}

// find looks for the k bytes at p in the n at a. It goes over them in windows, for they may be more than there is memory.
func (m *memory) find(a, n, p, k uint64, fold bool) (uint64, bool) {
	if k == 0 {
		return a, true
	}
	if k > n {
		return 0, false
	}
	low := func(b []byte) []byte {
		if fold {
			for i, c := range b {
				b[i] = lower(c)
			}
		}
		return b
	}
	what := low(m.read(p, k))
	was := m.lent
	for at := uint64(0); at+k <= n; {
		size := min(max(2*k, 32<<10), n-at, maxOnce)
		b := low(m.read(a+at, size))
		m.work(4 * len(b))
		if i := bytes.Index(b, what); i >= 0 {
			return a + at + uint64(i), true
		}
		at += size - k + 1
		m.settleTo(was)
	}
	return 0, false
}

// printed is what printf has of one value: the sign, zeros, the digits or the text, zeros again and an exponent. The
// zeros are only counted, for a program can ask for millions.
type printed struct {
	sign, s     string
	zeros, more int
	end         string
	p, n        uint64 // of a text in the program's memory
}

func (v *printed) len() int { // none of these is more than maxPrint by much
	return len(v.sign) + v.zeros + len(v.s) + v.more + len(v.end) + int(min(v.n, maxPrint+1))
}

func (w *build) convert(v *printed, width int, left, zero bool) {
	fill := width - v.len()
	w.room(min(max(width, v.len()), maxPrint+1))
	if fill > 0 && !left && !zero {
		w.pad(' ', fill)
	}
	w.b = append(w.b, v.sign...)
	if fill > 0 && zero && !left {
		w.pad('0', fill)
	}
	if v.zeros > 0 {
		w.pad('0', v.zeros)
	}
	w.b = append(w.b, v.s...)
	if v.n > 0 {
		w.from(v.p, v.n)
	}
	if v.more > 0 {
		w.pad('0', v.more)
	}
	w.b = append(w.b, v.end...)
	if fill > 0 && left {
		w.pad(' ', fill)
	}
}

// wide is a text of wchar_t, as printf writes it: at most prec bytes of it, if that is not negative.
func (m *memory) wide(p uint64, prec int) string {
	w := m.build()
	for k := uint64(0); prec < 0 || len(w.b) < prec; k += 4 {
		r := rune(m.load(p+k, 4))
		if r == 0 {
			break
		}
		w.room(utf8.UTFMax)
		w.b = utf8.AppendRune(w.b, r)
		m.work(64)
	}
	if prec >= 0 && len(w.b) > prec {
		w.b = w.b[:prec]
	}
	return w.str()
}

// digits is a number as scanf reads it. What is too large is the largest.
func digits(w []byte, base int) int64 {
	s := bytes.TrimLeft(bytes.TrimLeft(w, "+-"), "0")
	u, _ := strconv.ParseUint(string(s[:min(len(s), 70)]), base, 64)
	if len(w) > 0 && w[0] == '-' {
		return -int64(u)
	}
	return int64(u)
}
