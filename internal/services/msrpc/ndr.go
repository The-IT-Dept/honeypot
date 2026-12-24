package msrpc

import (
	"encoding/binary"
	"strings"
	"unicode/utf16"
)

var le = binary.LittleEndian

// reader takes a call's arguments apart. Past the end everything is zero.
type reader struct {
	b  []byte
	at int
}

func (r *reader) align(n int) { r.at = (r.at + n - 1) &^ (n - 1) }

func (r *reader) take(n int) []byte {
	if n < 0 || r.at < 0 || r.at > len(r.b) || n > len(r.b)-r.at {
		r.at = len(r.b)
		return make([]byte, min(max(n, 0), 1<<10))
	}
	r.at += n
	return r.b[r.at-n : r.at]
}

func (r *reader) left() int   { return len(r.b) - r.at }
func (r *reader) u16() uint16 { r.align(2); return le.Uint16(r.take(2)) }
func (r *reader) u32() uint32 { r.align(4); return le.Uint32(r.take(4)) }

func (r *reader) handle() handle { r.align(4); return handle(r.take(20)) }

// count is a number that comes before that many things of a size, and no more than can be there.
func (r *reader) count(size int) int { return int(min(r.u32(), uint32(max(0, r.left()/size)))) } //nolint:gosec // a call is short

// str is a string that is there: its size, offset and length come before it.
func (r *reader) str() string {
	r.u32()
	r.u32()
	return strings.TrimRight(text(r.take(2*r.count(2))), "\x00")
}

// ptr is a string that may not be there.
func (r *reader) ptr() string {
	if r.u32() == 0 {
		return ""
	}
	return r.str()
}

// handleIf is a handle, if there is one.
func (r *reader) handleIf(there bool) (h handle) {
	if there {
		h = r.handle()
	}
	return h
}

// astr and aptr are the same for strings of bytes.
func (r *reader) astr() string {
	r.u32()
	r.u32()
	return strings.ToValidUTF8(strings.TrimRight(string(r.take(r.count(1))), "\x00"), "\uFFFD")
}

func (r *reader) aptr() string {
	if r.u32() == 0 {
		return ""
	}
	return r.astr()
}

// optional skips n bytes that may not be there.
func (r *reader) optional(n int) {
	if r.u32() != 0 {
		r.take(n)
	}
}

// ustr is an RPC_UNICODE_STRING given by reference: two lengths, and the text after.
func (r *reader) ustr() string {
	r.u32()
	return r.ptr()
}

// blob is an array of bytes given with its size.
func (r *reader) blob() []byte {
	n := r.count(1)
	b := r.take(n)
	return b
}

// writer puts an answer together.
type writer struct {
	b     []byte
	refs  uint32
	later []func()
}

func (w *writer) align(n int) *writer {
	for len(w.b)%n != 0 {
		w.b = append(w.b, 0)
	}
	return w
}

func (w *writer) raw(b []byte) *writer { w.b = append(w.b, b...); return w }
func (w *writer) u8(v ...byte) *writer { w.b = append(w.b, v...); return w }
func (w *writer) u16(v ...uint16) *writer {
	w.align(2)
	for _, x := range v {
		w.b = le.AppendUint16(w.b, x)
	}
	return w
}
func (w *writer) u32(v ...uint32) *writer {
	w.align(4)
	for _, x := range v {
		w.b = le.AppendUint32(w.b, x)
	}
	return w
}
func (w *writer) u64(v ...uint64) *writer {
	w.align(8)
	for _, x := range v {
		w.b = le.AppendUint64(w.b, x)
	}
	return w
}

// n is a length of something of ours.
func (w *writer) n(n int) *writer { return w.u32(uint32(n)) } //nolint:gosec // short

// ref is a pointer to something that will come; what writes it is run by flush.
func (w *writer) ref(then func()) *writer {
	w.refs++
	w.u32(0x20000 + 4*w.refs)
	if then != nil {
		w.later = append(w.later, then)
	}
	return w
}

// flush writes what the pointers point to. What a thing points to itself comes right after it, before the next.
func (w *writer) flush() *writer {
	todo := w.later
	w.later = nil
	for _, f := range todo {
		f()
		w.flush()
	}
	return w
}

// str is a string with its NUL.
func (w *writer) str(s string) *writer {
	v := append(wide(s), 0, 0)
	return w.n(len(v) / 2).u32(0).n(len(v) / 2).raw(v).align(4)
}

// ptr points to a string.
func (w *writer) ptr(s string) *writer { return w.ref(func() { w.str(s) }) }

// ustr is an RPC_UNICODE_STRING, whose text has no NUL.
func (w *writer) ustr(s string) *writer {
	v := wide(s)
	w.u16(uint16(len(v)), uint16(len(v))) //nolint:gosec // names
	if s == "" {
		return w.u32(0)
	}
	return w.ref(func() { w.n(len(v) / 2).u32(0).n(len(v) / 2).raw(v).align(4) })
}

// zstr is an RPC_UNICODE_STRING whose text ends in a NUL that counts, as those of the registry do.
func (w *writer) zstr(s string) *writer { return w.ustr(s + "\x00") }

// array is a pointer to n things that each writes, after their number. Without any it is null.
func (w *writer) array(n int, each func(i int)) *writer {
	if n == 0 {
		return w.u32(0)
	}
	return w.ref(func() {
		w.n(n)
		for i := range n {
			each(i)
		}
	})
}

// psid points to an identifier.
func (w *writer) psid(s string) *writer { return w.ref(func() { w.sid(s) }) }

// handle names something that is open on a connection.
type handle [20]byte

func text(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = le.Uint16(b[2*i:])
	}
	return string(utf16.Decode(u))
}

func wide(s string) []byte {
	var b []byte
	for _, u := range utf16.Encode([]rune(s)) {
		b = le.AppendUint16(b, u)
	}
	return b
}

// A security identifier in its two forms.

func packSID(s string) []byte {
	f := strings.Split(s, "-")
	if len(f) < 3 {
		return []byte{1, 0, 0, 0, 0, 0, 0, 0}
	}
	b := []byte{1, byte(len(f) - 3), 0, 0, 0, 0, 0, byte(number(f[2]))} //nolint:gosec // a SID has at most 15 parts
	for _, x := range f[3:] {
		b = le.AppendUint32(b, number(x))
	}
	return b
}

// sid reads an RPC_SID, before which the number of its parts stands.
func (r *reader) sid() string {
	r.u32()
	b := r.take(8)
	s := "S-1-" + decimal(uint32(b[7])|uint32(b[6])<<8|uint32(b[5])<<16|uint32(b[4])<<24)
	for range min(int(b[1]), 15) {
		s += "-" + decimal(r.u32())
	}
	return s
}

func number(s string) (n uint32) {
	for _, c := range []byte(s) {
		if c < '0' || c > '9' {
			return 0
		}
		n = n*10 + uint32(c-'0')
	}
	return n
}

// sid writes an RPC_SID.
func (w *writer) sid(s string) *writer {
	b := packSID(s)
	return w.u32(uint32(b[1])).raw(b)
}
