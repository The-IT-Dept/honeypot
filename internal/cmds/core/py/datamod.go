package py

import (
	"bytes"
	"compress/bzip2"
	"compress/flate"
	"context"
	"crypto/hmac"
	"crypto/md5"  //nolint:gosec // what hashlib has
	"crypto/sha1" //nolint:gosec // so
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"hash"
	"hash/adler32"
	"hash/crc32"
	"io"
	"iter"
	"slices"
	"strings"
	"unicode"

	"golang.org/x/crypto/blake2b"
	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/ripemd160" //nolint:gosec,staticcheck // so
	"golang.org/x/text/unicode/bidi"
	norms "golang.org/x/text/unicode/norm"
	"golang.org/x/text/unicode/runenames"
	"golang.org/x/text/width"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/cmds/core/pack"
)

// This file is the modules about bytes: binascii, zlib, _bz2, _lzma, those of hashlib, and unicodedata.

var (
	binError  = excType("binascii.Error", ValueError)
	zlibError = excType("zlib.error", ExceptionT)
	lzmaError = excType("_lzma.LZMAError", ExceptionT)
)

func (t *Thread) asciiBytes(v Value) []byte {
	if s, ok := base(v).(string); ok {
		if !isASCII(s) {
			t.raise(ValueError, "string argument should contain only ASCII characters")
		}
		return t.octets(s)
	}
	return t.bytesOf(v)
}

func init() {
	m := library("binascii", nil)
	m.set("Error", binError)
	m.set("Incomplete", excType("binascii.Incomplete", ExceptionT))
	for _, s := range []string{"hexlify", "b2a_hex"} {
		m.fn(s, "data, sep=, bytes_per_sep=", func(t *Thread, a []Value) Value {
			return Bytes(t.str(t.hexOf(t.view(a[0]), a[1], a[2])))
		})
	}
	for _, s := range []string{"unhexlify", "a2b_hex"} {
		m.fn(s, "hexstr, /", func(t *Thread, a []Value) Value {
			b := t.asciiBytes(a[0])
			if len(b)%2 != 0 {
				t.raise(binError, "Odd-length string")
			}
			t.sized(len(b) / 2)
			out := t.zeros(len(b) / 2)
			if _, err := hex.Decode(out, b); err != nil {
				t.raise(binError, "Non-hexadecimal digit found")
			}
			return Bytes(t.copied(out))
		})
	}
	m.fn("b2a_base64", "data, /, *, newline=", func(t *Thread, a []Value) Value {
		b := t.bytesOf(a[0])
		t.sized(len(b) * 4 / 3)
		s := base64.StdEncoding.EncodeToString(b)
		if a[1] == nil || t.truth(a[1]) {
			s += "\n"
		}
		return Bytes(s)
	})
	m.fn("a2b_base64", "data, /, *, strict_mode=", func(t *Thread, a []Value) Value {
		b := t.asciiBytes(a[0])
		strict := a[1] != nil && t.truth(a[1])
		t.sized(len(b) * 3 / 4)
		out := t.zeros(len(b) * 3 / 4)[:0]
		n, bits, pads := 0, uint32(0), 0
		t.step(len(b) / 64)
		if strict && len(b) > 0 && b[0] == '=' {
			t.raise(binError, "Leading padding not allowed")
		}
		for i, c := range b {
			if c == '=' {
				if n%4 >= 2 {
					if pads++; n%4+pads >= 4 {
						if strict && i+1 < len(b) {
							t.raise(binError, "Excess data after padding")
						}
						return Bytes(t.copied(out))
					}
				} else if strict {
					t.raise(binError, "Discontinuous padding not allowed")
				}
				continue
			}
			x := strings.IndexByte("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/", c)
			if x < 0 {
				if strict {
					t.raise(binError, "Only base64 data is allowed")
				}
				continue
			}
			if pads > 0 && strict {
				t.raise(binError, "Discontinuous padding not allowed")
			}
			pads = 0
			bits = bits<<6 | uint32(x)
			if n++; n%4 == 2 {
				out = push(t, out, byte(bits>>4))
			} else if n%4 == 3 {
				out = push(t, out, byte(bits>>2))
			} else if n%4 == 0 {
				out = push(t, out, byte(bits))
			}
			if n&(1<<14-1) == 0 {
				t.step(1024)
			}
		}
		if n%4 == 1 {
			t.raise(binError, "Invalid base64-encoded string: number of data characters (%d) cannot be 1 more than a multiple of 4", n)
		}
		if n%4 != 0 {
			t.raise(binError, "Incorrect padding")
		}
		return Bytes(t.copied(out))
	})
	m.fn("b2a_uu", "data, /, *, backtick=", func(t *Thread, a []Value) Value {
		b := t.bytesOf(a[0])
		if len(b) > 45 {
			t.raise(binError, "At most 45 bytes at once")
		}
		enc := func(x byte) byte {
			if x == 0 && a[1] != nil && t.truth(a[1]) {
				return '`'
			}
			return x + 32
		}
		out := []byte{enc(byte(len(b)))}
		for i := 0; i < len(b); i += 3 {
			var x [3]byte
			copy(x[:], b[i:])
			out = push(t, out, enc(x[0]>>2), enc(x[0]<<4&63|x[1]>>4), enc(x[1]<<2&63|x[2]>>6), enc(x[2]&63))
		}
		return Bytes(t.copied(push(t, out, '\n')))
	})
	m.fn("a2b_uu", "data, /", func(t *Thread, a []Value) Value {
		b := bytes.TrimRight(t.asciiBytes(a[0]), "\r\n")
		if len(b) == 0 {
			return Bytes("")
		}
		n := int(b[0]-32) & 63
		var out []byte
		for i := 1; len(out) < n; i += 4 {
			var x [4]byte
			for j := range x {
				if i+j < len(b) {
					if b[i+j] < 32 || b[i+j] > 96 {
						t.raise(binError, "Illegal char")
					}
					x[j] = (b[i+j] - 32) & 63
				}
			}
			out = push(t, out, x[0]<<2|x[1]>>4, x[1]<<4|x[2]>>2, x[2]<<6|x[3])
		}
		return Bytes(t.copied(out[:n]))
	})
	m.fn("crc_hqx", "data, crc, /", func(t *Thread, a []Value) Value {
		c := uint16(t.index(a[1]))
		for i, x := range t.bytesOf(a[0]) {
			if i&(1<<12-1) == 0 {
				t.step(1024)
			}
			c ^= uint16(x) << 8
			for range 8 {
				c = c<<1 ^ -(c>>15)&0x1021
			}
		}
		return int64(c)
	})
	crc := func(t *Thread, a []Value) Value {
		n := uint32(0)
		if a[1] != nil {
			n = uint32(t.index(a[1]))
		}
		for p := range t.pieces(a[0]) {
			n = crc32.Update(n, crc32.IEEETable, p)
		}
		return int64(n)
	}
	m.fn("crc32", "data, crc=, /", crc)
	m.fn("a2b_qp", "data, header=", func(t *Thread, a []Value) Value {
		b, head := t.asciiBytes(a[0]), a[1] != nil && t.truth(a[1])
		var out []byte
		for i := 0; i < len(b); i++ {
			if i&(1<<14-1) == 0 {
				t.step(1024)
			}
			switch c := b[i]; {
			case c == '=' && i+1 < len(b) && (b[i+1] == '\n' || b[i+1] == '\r'):
				for i+1 < len(b) && b[i+1] != '\n' {
					i++
				}
				i++
			case c == '=' && i+2 < len(b) && digitOf(rune(b[i+1])) < 16 && digitOf(rune(b[i+2])) < 16:
				out = push(t, out, byte(digitOf(rune(b[i+1]))<<4|digitOf(rune(b[i+2]))))
				i += 2
			case c == '_' && head:
				out = push(t, out, ' ')
			default:
				out = push(t, out, c)
			}
		}
		return Bytes(t.copied(out))
	})
	m.fn("b2a_qp", "data, quotetabs=, istext=, header=", func(t *Thread, a []Value) Value {
		on := func(v Value, def bool) bool {
			if v == nil {
				return def
			}
			return t.truth(v)
		}
		b, tabs, text, head := t.bytesOf(a[0]), on(a[1], false), on(a[2], true), on(a[3], false)
		var out []byte
		line := 0
		put := func(s string) {
			if line+len(s) >= 76 {
				out = t.write(out, "=\n")
				line = 0
			}
			out = t.write(out, s)
			line += len(s)
		}
		for i, c := range b {
			if i&(1<<12-1) == 0 {
				t.step(1024)
			}
			eol := i+1 == len(b) || b[i+1] == '\n'
			switch {
			case text && c == '\n':
				out = push(t, out, '\n')
				line = 0
			case text && c == '\r' && i+1 < len(b) && b[i+1] == '\n':
				out = push(t, out, '\r')
			case c == ' ' && head:
				put("_")
			case c > 126 || c == '=' || head && c == '_' || c < 32 && c != '\t' || (c == ' ' || c == '\t') && (tabs || eol):
				put(t.sprintf("=%02X", c))
			default:
				put(string(rune(c)))
			}
		}
		return Bytes(t.copied(out))
	})
	zlibModule(crc)
	hashModules()
	unicodeModule()
}

// inflater unpacks a stream piece by piece. The Go reader runs in a coroutine, which rests when it wants more input.
type inflater struct {
	next func() (string, bool)
	stop func()
	in   []byte
	eof  bool // no more input will come
	done bool
	err  error
	left []byte // unpacked, but not wanted yet
	rest []byte // what followed the stream
}

type feeder struct {
	f     *inflater
	yield func(string) bool
}

var errStopped = errors.New("stopped")

func (r *feeder) ReadByte() (byte, error) {
	for len(r.f.in) == 0 {
		if r.f.eof {
			return 0, io.ErrUnexpectedEOF
		}
		if !r.yield("") {
			return 0, errStopped
		}
	}
	c := r.f.in[0]
	r.f.in = r.f.in[1:]
	return c, nil
}

func (r *feeder) Read(p []byte) (int, error) {
	c, err := r.ReadByte()
	if err != nil {
		return 0, err
	}
	p[0] = c
	n := copy(p[1:], r.f.in)
	r.f.in = r.f.in[n:]
	return n + 1, nil
}

type opener = func(in *feeder) (io.Reader, func() error)

// begin starts it with a function that turns the packed stream into the unpacked one, with a check at its end. Whoever
// calls it has to call stop. Nothing in the coroutine may give the lock of the program away: another thread that called
// next or stop then would switch to a coroutine that runs already.
func (f *inflater) begin(open opener) {
	f.next, f.stop = iter.Pull(func(yield func(string) bool) {
		in := &feeder{f, yield}
		r, end := open(in)
		if r == nil {
			f.err = end()
			return
		}
		b := make([]byte, 32<<10)
		for {
			n, err := r.Read(b)
			if n > 0 && !yield(string(b[:n])) {
				return
			}
			if errors.Is(err, io.EOF) {
				if err = end(); err == nil {
					f.done = true
				}
				f.err = err
				return
			}
			if err != nil {
				f.err = err
				return
			}
		}
	})
}

// inflating is what a decompressor weighs besides what it holds: its window, tables and stack.
var inflating = map[*Type]int{decompressT: 128 << 10, zlibDecompT: 128 << 10, bz2DecompT: 5 << 20}

// lend makes the value of the program that d is. Its coroutine ends with the program, or once nobody has d any more, so
// it begins when nothing can go wrong any more before the program knows of it.
func (t *Thread) lend(d *decompressor) *decompressor {
	d.inflater = &inflater{stop: func() {}}
	t.charge(inflating[d.typ])
	t.root(d)
	t.in.lent = push(t, t.in.lent, d)
	d.begin(d.open)
	return d
}

// again takes a decompressor that came through a fork to where it was: it unpacks what it was given once more.
func (d *decompressor) again(t *Thread) {
	if !d.halted {
		return
	}
	if d.given > len(d.copy) {
		t.unknown("os.fork with a long stream half unpacked")
		t.raise(MemoryError, "")
	}
	b, skip := d.copy, d.got
	d.halted, d.copy, d.given, d.got = false, nil, 0, 0
	t.lend(d)
	for part := b; skip > 0; part = nil {
		k := len(d.feed(t, part, min(skip, 1<<16)))
		if b = nil; k == 0 {
			return
		}
		skip -= k
	}
	if b != nil {
		d.keep(t, b)
		d.in = push(t, d.in, b...)
	}
}

// maxKept is how much of a stream is kept, for a copy.
const maxKept = 1 << 20

func (d *decompressor) keep(t *Thread, b []byte) {
	if d.given += len(b); d.given <= maxKept {
		d.copy = push(t, d.copy, b...)
	}
}

// feed gives it more, and returns up to most bytes of what comes out, or all with 0.
func (d *decompressor) feed(t *Thread, b []byte, most int) []byte {
	d.again(t)
	d.keep(t, b)
	out := d.inflater.feed(t, b, most)
	d.got += len(out)
	return out
}

// regain stops the decompressors that the walk did not come to.
func (in *Interp) regain(walk uint32) {
	in.lent = without(in.lent, func(d *decompressor) bool {
		if d.seen(walk) {
			return false
		}
		d.stop()
		return true
	})
}

func (f *inflater) feed(t *Thread, b []byte, most int) []byte {
	if f.done {
		f.rest = push(t, f.rest, b...)
		return f.take(most)
	}
	f.in = push(t, f.in, b...)
	for (most <= 0 || len(f.left) < most) && f.err == nil {
		s, ok := f.next()
		if !ok || s == "" && len(f.in) == 0 {
			break
		}
		if len(f.left)+len(s) > maxText {
			t.raise(MemoryError, "")
		}
		t.sized(len(s))
		t.step(len(s) / 128)
		f.left = t.write(f.left, s)
	}
	if f.done {
		f.rest, f.in = push(t, f.rest, f.in...), nil
	}
	return f.take(most)
}

func (f *inflater) take(most int) []byte {
	n := len(f.left)
	if most > 0 {
		n = min(n, most)
	}
	b := f.left[:n:n]
	f.left = f.left[n:]
	return b
}

var errHeader = errors.New("incorrect header check")

// openZlib reads what wbits says: zlib, gzip, either, or bare deflate.
func openZlib(wbits int, dict []byte) func(in *feeder) (io.Reader, func() error) {
	return func(in *feeder) (io.Reader, func() error) {
		fail := func(err error) (io.Reader, func() error) { return nil, func() error { return err } }
		kind := "zlib"
		var h hash.Hash = adler32.New()
		if wbits < 0 {
			kind, h = "raw", nil
		} else {
			a, err := in.ReadByte()
			if err != nil {
				return fail(err)
			}
			b, err := in.ReadByte()
			if err != nil {
				return fail(err)
			}
			switch {
			case wbits > 15 && a == 0x1f && b == 0x8b:
				kind, h = "gzip", crc32.NewIEEE()
				var head [8]byte
				if _, err := io.ReadFull(in, head[:]); err != nil {
					return fail(err)
				}
				skip := func(n int) error { _, err := io.CopyN(io.Discard, in, int64(n)); return err }
				if head[1]&4 != 0 {
					var n [2]byte
					if _, err := io.ReadFull(in, n[:]); err != nil {
						return fail(err)
					}
					if err := skip(int(binary.LittleEndian.Uint16(n[:]))); err != nil {
						return fail(err)
					}
				}
				for _, bit := range []byte{8, 16} {
					for head[1]&bit != 0 {
						c, err := in.ReadByte()
						if err != nil {
							return fail(err)
						}
						if c == 0 {
							break
						}
					}
				}
				if head[1]&2 != 0 {
					if err := skip(2); err != nil {
						return fail(err)
					}
				}
			case wbits > 15 && wbits < 32 || (int(a)<<8|int(b))%31 != 0:
				return fail(errHeader)
			case a&15 != 8:
				return fail(errors.New("unknown compression method"))
			case a>>4 > 7:
				return fail(errors.New("invalid window size"))
			case b&32 != 0:
				if err := func() error { _, err := io.CopyN(io.Discard, in, 4); return err }(); err != nil {
					return fail(err)
				}
			}
		}
		z := flate.NewReaderDict(in, dict)
		r := io.Reader(z)
		n := uint32(0)
		if h != nil {
			r = io.TeeReader(z, writerFunc(func(p []byte) (int, error) { n += uint32(len(p)); return h.Write(p) }))
		}
		return r, func() error {
			var sum [4]byte
			switch kind {
			case "zlib":
				if _, err := io.ReadFull(in, sum[:]); err != nil {
					return err
				}
				if !bytes.Equal(sum[:], h.Sum(nil)) {
					return errors.New("incorrect data check")
				}
			case "gzip":
				if _, err := io.ReadFull(in, sum[:]); err != nil {
					return err
				}
				if binary.LittleEndian.Uint32(sum[:]) != h.(hash.Hash32).Sum32() {
					return errors.New("incorrect data check")
				}
				if _, err := io.ReadFull(in, sum[:]); err != nil {
					return err
				}
				if binary.LittleEndian.Uint32(sum[:]) != n {
					return errors.New("incorrect length check")
				}
			}
			return nil
		}
	}
}

func (t *Thread) zlibFail(err error) {
	if err == nil || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) {
		return
	}
	why := err.Error()
	if _, ok := errors.AsType[flate.CorruptInputError](err); ok {
		why = "invalid block type"
	}
	t.raise(zlibError, "Error -3 while decompressing data: %s", why)
}

type (
	compressor struct {
		level, wbits int
		b            []byte
		kind         string // zlib, bz2 or lzma
		done         bool
	}
	decompressor struct {
		*inflater
		typ  *Type
		open opener
		tail []byte
		copy []byte // all that was given, unless that is more than maxKept
		dict []byte
		given,
		got int // bytes that went in, and that came out
		halted bool // see again
		mark
	}
)

var (
	compressT   = newType("zlib.Compress")
	decompressT = newType("zlib.Decompress")
	zlibDecompT = newType("zlib._ZlibDecompressor")
	bz2CompT    = newType("_bz2.BZ2Compressor")
	bz2DecompT  = newType("_bz2.BZ2Decompressor")
	lzmaCompT   = newType("_lzma.LZMACompressor")
	lzmaDecompT = newType("_lzma.LZMADecompressor")
)

func (c *compressor) pyType() *Type {
	return map[string]*Type{"zlib": compressT, "bz2": bz2CompT, "xz": lzmaCompT, "alone": lzmaCompT}[c.kind]
}
func (c *compressor) weight(*weigher) int { return cap(c.b) + 64 }
func (d *decompressor) pyType() *Type     { return d.typ }
func (d *decompressor) weight(*weigher) int {
	return cap(d.left) + cap(d.in) + cap(d.rest) + cap(d.copy) + cap(d.dict) + inflating[d.typ]
}

// packing is the context for package pack, which asks it for an error every so often: that is a rest.
type packing struct {
	context.Context
}

func (p packing) Err() error { return budget.Rest(p.Context) }

// packed compresses b, for which each kind needs memory of its own.
func (t *Thread) packed(kind string, b []byte, level int) []byte {
	ctx := packing{t.in.os.Ctx}
	t.sized(len(b)) // for what comes out
	var out []byte
	switch kind {
	case "zlib":
		t.charge(1 << 20)
		out = pack.Deflate(ctx, b, level)
	case "bz2":
		t.charge(24 * min(len(b)+len(b)/4, level*100_000))
		out = pack.Bzip2(ctx, b, level)
	case "xz":
		t.charge(4*len(b) + 1<<20)
		out = pack.XZ(ctx, b)
	default:
		t.charge(4*len(b) + 1<<20)
		out = pack.LZMA(ctx, b)
	}
	t.stopped()
	return out
}

// unpackedXZ is what an xz stream holds. How much that is shows only when it is unpacked, so it begins with a guess.
func (t *Thread) unpackedXZ(b []byte) ([]byte, error) {
	for most := max(1<<18, 8*len(b)); ; most *= 4 {
		most = min(most, maxText)
		t.charge(2 * most)
		out, err := pack.UnXZ(packing{t.in.os.Ctx}, b, most)
		t.stopped()
		if !errors.Is(err, pack.ErrTooMuch) || most == maxText {
			return out, err
		}
	}
}

// deflated wraps a compressed stream as wbits says.
func (t *Thread) deflated(b []byte, level, wbits int) []byte {
	t.step(len(b) / 16)
	if level < 0 {
		level = 6
	}
	var body []byte
	if level == 0 {
		for rest := b; ; {
			n := min(len(rest), 65535)
			last := byte(0)
			if n == len(rest) {
				last = 1
			}
			body = push(t, body, last, byte(n), byte(n>>8), ^byte(n), ^byte(n>>8))
			body = push(t, body, rest[:n]...)
			if rest = rest[n:]; last == 1 {
				break
			}
		}
	} else {
		body = t.packed("zlib", b, level)
	}
	switch {
	case wbits < 0:
		return body
	case wbits > 15:
		x := map[int]byte{9: 2, 1: 4}[level]
		out := push(t, []byte{0x1f, 0x8b, 8, 0, 0, 0, 0, 0, x, 3}, body...)
		out = binary.LittleEndian.AppendUint32(out, crc32.ChecksumIEEE(b))
		return binary.LittleEndian.AppendUint32(out, uint32(len(b)))
	}
	head := []byte{0x78, map[int]byte{0: 1, 1: 1, 2: 0x5e, 3: 0x5e, 4: 0x5e, 5: 0x5e, 6: 0x9c}[level]}
	if level > 6 {
		head[1] = 0xda
	}
	return binary.BigEndian.AppendUint32(push(t, head, body...), adler32.Checksum(b))
}

func openBzip2(in *feeder) (io.Reader, func() error) {
	return bzip2.NewReader(&bzip2End{in: in}), func() error { return nil }
}

// bzip2End ends with the first stream, after which Go's reader would wait for another. Such a stream ends with a mark of
// 48 bits, 32 more, and what fills the last byte.
type bzip2End struct {
	in   io.ByteReader
	last [2]uint64 // the bits that came last
}

func (e *bzip2End) ReadByte() (byte, error) {
	for fill := range 8 {
		n := fill + 32
		if (e.last[1]>>n|e.last[0]<<(64-n))&(1<<48-1) == 0x177245385090 {
			return 0, io.EOF
		}
	}
	b, err := e.in.ReadByte()
	if err == nil {
		e.last[0], e.last[1] = e.last[0]<<8|e.last[1]>>56, e.last[1]<<8|uint64(b)
	}
	return b, err
}

func (e *bzip2End) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	c, err := e.ReadByte()
	if err != nil {
		return 0, err
	}
	b[0] = c
	return 1, nil
}

func zlibModule(crc func(t *Thread, a []Value) Value) {
	m := library("zlib", nil)
	m.constants("zlib")
	m.set("error", zlibError)
	m.set("ZLIB_VERSION", "1.3")
	m.set("ZLIB_RUNTIME_VERSION", "1.3")
	m.fn("crc32", "data, value=, /", crc)
	m.fn("adler32", "data, value=, /", func(t *Thread, a []Value) Value {
		n := uint32(1)
		if a[1] != nil {
			n = uint32(t.index(a[1]))
		}
		x, y := n&0xffff, n>>16
		for p := range t.pieces(a[0]) {
			for _, c := range p {
				x = (x + uint32(c)) % 65521
				y = (y + x) % 65521
			}
		}
		return int64(y<<16 | x)
	})
	num := func(t *Thread, v Value, def int64) int {
		if v == nil {
			return int(def)
		}
		return int(t.index(v))
	}
	level := func(t *Thread, v Value) int {
		n := num(t, v, -1)
		if n < -1 || n > 9 {
			t.raise(zlibError, "Bad compression level")
		}
		return n
	}
	m.fn("compress", "data, /, level=, wbits=", func(t *Thread, a []Value) Value {
		b := t.bytesOf(a[0])
		t.sized(len(b))
		return Bytes(t.copied(t.deflated(b, level(t, a[1]), num(t, a[2], 15))))
	})
	m.fn("decompress", "data, /, wbits=, bufsize=", func(t *Thread, a []Value) Value {
		f := &inflater{}
		f.begin(openZlib(num(t, a[1], 15), nil))
		defer f.stop()
		b := t.bytesOf(a[0])
		f.eof = true
		out := f.feed(t, b, 0)
		t.zlibFail(f.err)
		if !f.done {
			t.raise(zlibError, "Error -5 while decompressing data: incomplete or truncated stream")
		}
		return Bytes(t.copied(out))
	})
	m.fn("compressobj", "level=, method=, wbits=, memLevel=, strategy=, zdict=", func(t *Thread, a []Value) Value {
		return &compressor{level: level(t, a[0]), wbits: num(t, a[2], 15), kind: "zlib"}
	})
	m.fn("decompressobj", "wbits=, zdict=", func(t *Thread, a []Value) Value {
		var dict []byte
		if a[1] != nil {
			dict = t.bytesOf(a[1])
		}
		w := num(t, a[0], 15)
		return t.lend(&decompressor{open: openZlib(w, dict), typ: decompressT, dict: dict})
	})
	m.set("_ZlibDecompressor", zlibDecompT)
	zlibDecompT.make = func(t *Thread, a []Value, kw *Kw) Value {
		b := fn("_ZlibDecompressor", "cls, wbits=, zdict=", nil).bind(t, a, kw, 1)
		return t.lend(&decompressor{open: openZlib(num(t, b[1], 15), nil), typ: zlibDecompT})
	}
	add := func(t *Thread, a []Value) Value {
		c := a[0].(*compressor)
		b := t.bytesOf(a[1])
		if c.done {
			if c.kind == "zlib" {
				t.raise(zlibError, "Error -2 while compressing data: inconsistent stream state")
			}
			t.raise(ValueError, "Compressor has been flushed")
		}
		if len(c.b)+len(b) > maxOne {
			t.raise(MemoryError, "")
		}
		c.b = push(t, c.b, b...)
		return Bytes("")
	}
	flush := func(t *Thread, a []Value) Value {
		c := a[0].(*compressor)
		if len(a) > 1 && a[1] != nil {
			if n := t.index(a[1]); n != 4 { // the rest of it comes at the end
				return Bytes("")
			}
		}
		if c.done {
			if c.kind == "zlib" {
				t.raise(zlibError, "Error -2 while flushing: inconsistent stream state")
			}
			t.raise(ValueError, "Repeated call to flush()")
		}
		c.done = true
		var out []byte
		if c.kind == "zlib" {
			out = t.deflated(c.b, c.level, c.wbits)
		} else {
			out = t.packed(c.kind, c.b, c.level)
		}
		c.b = nil
		return Bytes(t.copied(out))
	}
	for _, c := range []*Type{compressT, bz2CompT, lzmaCompT} {
		c.def("compress", "data, /", add)
		if c == compressT {
			c.def("flush", "mode=, /", flush)
			c.def("copy", "", func(t *Thread, a []Value) Value {
				x := *a[0].(*compressor)
				x.b = t.together(x.b)
				return &x
			})
		} else {
			c.def("flush", "", flush)
		}
	}
	bz2CompT.make = func(t *Thread, a []Value, kw *Kw) Value {
		b := fn("BZ2Compressor", "cls, compresslevel=, /", nil).bind(t, a, kw, 1)
		n := num(t, b[1], 9)
		if n < 1 || n > 9 {
			t.raise(ValueError, "compresslevel must be between 1 and 9")
		}
		return &compressor{level: n, kind: "bz2"}
	}
	d := decompressT
	d.def("decompress", "data, /, max_length=", func(t *Thread, a []Value) Value {
		x, b := a[0].(*decompressor), t.bytesOf(a[1])
		most := num(t, a[2], 0)
		if most < 0 {
			t.raise(ValueError, "max_length must be non-negative")
		}
		x.tail = nil
		out := x.feed(t, b, most)
		t.zlibFail(x.err)
		if len(x.left) > 0 { // zlib gives back the input that it had no room for; what it holds is unpacked already
			x.tail = []byte{0}
		}
		return Bytes(t.copied(out))
	})
	d.def("flush", "length=, /", func(t *Thread, a []Value) Value { return Bytes(t.copied(a[0].(*decompressor).feed(t, nil, 0))) })
	d.def("copy", "", func(t *Thread, a []Value) Value {
		x := a[0].(*decompressor)
		y := t.lend(&decompressor{open: x.open, typ: x.typ, dict: x.dict})
		y.feed(t, x.copy, 0)
		return y
	})
	d.attr("eof", func(_ *Thread, v Value) Value { return v.(*decompressor).done && len(v.(*decompressor).left) == 0 })
	d.attr("unused_data", func(t *Thread, v Value) Value { return Bytes(t.copied(v.(*decompressor).rest)) })
	d.attr("unconsumed_tail", func(t *Thread, v Value) Value {
		if len(v.(*decompressor).tail) > 0 {
			return emptyChunk
		}
		return Bytes("")
	})
	whole := func(c *Type, what string) {
		c.def("decompress", "data, max_length=", func(t *Thread, a []Value) Value {
			x, b := a[0].(*decompressor), t.bytesOf(a[1])
			if x.done && len(x.left) == 0 {
				t.raise(EOFError, "End of stream already reached")
			}
			most := num(t, a[2], -1)
			if most == 0 {
				x.again(t)
				x.keep(t, b)
				x.in = push(t, x.in, b...)
				return Bytes("")
			}
			out := x.feed(t, b, most)
			if x.err != nil && !errors.Is(x.err, io.ErrUnexpectedEOF) {
				if what == "zlib" {
					t.zlibFail(x.err)
				}
				t.raise(OSError, "Invalid data stream")
			}
			return Bytes(t.copied(out))
		})
		c.attr("eof", func(_ *Thread, v Value) Value { return v.(*decompressor).done && len(v.(*decompressor).left) == 0 })
		c.attr("unused_data", func(t *Thread, v Value) Value { return Bytes(t.copied(v.(*decompressor).rest)) })
		c.attr("needs_input", func(_ *Thread, v Value) Value {
			x := v.(*decompressor)
			return !x.done && len(x.left) == 0
		})
	}
	whole(zlibDecompT, "zlib")
	whole(bz2DecompT, "bz2")
	bz2DecompT.make = func(t *Thread, _ []Value, _ *Kw) Value {
		return t.lend(&decompressor{open: openBzip2, typ: bz2DecompT})
	}
	m = library("_bz2", nil)
	m.set("BZ2Compressor", bz2CompT)
	m.set("BZ2Decompressor", bz2DecompT)

	m = library("_lzma", nil)
	m.set("LZMACompressor", lzmaCompT)
	m.set("LZMADecompressor", lzmaDecompT)
	m.set("LZMAError", lzmaError)
	m.ints(map[string]int64{"CHECK_CRC32": 1, "CHECK_CRC64": 4, "CHECK_ID_MAX": 15, "CHECK_NONE": 0, "CHECK_SHA256": 10, "CHECK_UNKNOWN": 16, "FILTER_ARM": 7, "FILTER_ARMTHUMB": 8, "FILTER_DELTA": 3, "FILTER_IA64": 6, "FILTER_LZMA2": 33, "FILTER_POWERPC": 5, "FILTER_SPARC": 9, "FILTER_X86": 4,
		"FORMAT_ALONE": 2, "FORMAT_AUTO": 0, "FORMAT_RAW": 3, "FORMAT_XZ": 1, "MF_BT2": 18, "MF_BT3": 19, "MF_BT4": 20, "MF_HC3": 3, "MF_HC4": 4, "MODE_FAST": 1, "MODE_NORMAL": 2, "PRESET_DEFAULT": 6, "PRESET_EXTREME": 1 << 31, "FILTER_LZMA1": 0x4000000000000001})
	m.fn("is_check_supported", "check_id, /", func(t *Thread, a []Value) Value { return slices.Contains([]int64{0, 1, 4, 10}, t.index(a[0])) })
	for _, s := range []string{"_encode_filter_properties", "_decode_filter_properties"} {
		m.raw(s, func(t *Thread, _ []Value, _ *Kw) Value {
			t.unknown(t.cat("lzma.", s))
			t.raise(lzmaError, "Unsupported filter chain")
			return nil
		})
	}
	lzmaCompT.make = func(t *Thread, a []Value, kw *Kw) Value {
		b := fn("LZMACompressor", "cls, format=, check=, preset=, filters=", nil).bind(t, a, kw, 1)
		switch num(t, b[1], 1) {
		case 1:
			return &compressor{kind: "xz"}
		case 2:
			return &compressor{kind: "alone"}
		}
		t.unknown("lzma format raw")
		t.raise(ValueError, "Must specify filters for FORMAT_RAW")
		return nil
	}
	lzmaDecompT.make = func(*Thread, []Value, *Kw) Value { return &unxz{} }
	x := lzmaDecompT
	x.def("decompress", "data, max_length=", func(t *Thread, a []Value) Value {
		u, b := a[0].(*unxz), t.bytesOf(a[1])
		if u.done && len(u.out) == 0 {
			t.raise(EOFError, "Already at end of stream")
		}
		if len(u.in)+len(b) > maxOne {
			t.raise(MemoryError, "")
		}
		u.in = push(t, u.in, b...)
		if !u.done {
			t.step(len(u.in) / 16)
			out, err := t.unpackedXZ(u.in)
			switch {
			case err == nil:
				u.done, u.out, u.in = true, out, nil
			case errors.Is(err, pack.ErrTooMuch):
				t.raise(MemoryError, "")
			case !errors.Is(err, pack.ErrShort) || len(b) == 0:
				t.raise(lzmaError, "%s", map[bool]string{true: "Input format not supported by decoder", false: "Corrupt input data"}[errors.Is(err, pack.ErrFormat)])
			}
		}
		n := len(u.out)
		if most := num(t, a[2], -1); most >= 0 {
			n = min(n, most)
		}
		r := u.out[:n:n]
		u.out = u.out[n:]
		return Bytes(t.copied(r))
	})
	x.attr("eof", func(_ *Thread, v Value) Value { return v.(*unxz).done && len(v.(*unxz).out) == 0 })
	x.attr("needs_input", func(_ *Thread, v Value) Value { return !v.(*unxz).done })
	x.attr("unused_data", func(*Thread, Value) Value { return Bytes("") })
	x.attr("check", func(*Thread, Value) Value { return int64(4) })
}

// emptyChunk stands for what zlib still holds. Whoever gives it back gets the rest.
const emptyChunk = Bytes("")

// unxz gathers a stream until it is whole.
type unxz struct {
	in, out []byte
	done    bool
}

func (*unxz) pyType() *Type         { return lzmaDecompT }
func (u *unxz) weight(*weigher) int { return cap(u.in) + cap(u.out) + 64 }

// hasher is an object of hashlib. h is made again from b for a digest of another state.
type hasher struct {
	name string
	new  func() hash.Hash
	h    hash.Hash
	xof  *sha3.SHAKE
	typ  *Type
	key  int // bytes of it
}

var (
	hashT    = newType("_hashlib.HASH")
	hashXofT = newType("_hashlib.HASHXOF", hashT)
	hmacT    = newType("_hashlib.HMAC")
	blakeBT  = newType("_blake2.blake2b")
	blakeST  = newType("_blake2.blake2s")
	badHashT = excType("_hashlib.UnsupportedDigestmodError", ValueError)
)

func (h *hasher) pyType() *Type       { return h.typ }
func (h *hasher) weight(*weigher) int { return hashing + h.key }

// hashing is about what the state of a hash takes.
const hashing = 500

// pieces are the bytes of v, so many at a time that hashing them takes a moment.
func (t *Thread) pieces(v Value) iter.Seq[[]byte] {
	return func(yield func([]byte) bool) {
		s, ok := base(v).(Bytes)
		if !ok {
			for b := range slices.Chunk(t.bytesOf(v), 1<<15) {
				if t.step(1024); !yield(b) {
					return
				}
			}
			return
		}
		var some [4 << 10]byte
		for len(s) > 0 {
			n := copy(some[:], s)
			if s = s[n:]; !yield(some[:n]) {
				return
			}
			t.step(n / 32)
		}
	}
}

// fed gives h the bytes of v.
func (t *Thread) fed(h io.Writer, v Value) {
	for b := range t.pieces(v) {
		_, _ = h.Write(b)
	}
}

var hashes = map[string]func() hash.Hash{
	"md5": md5.New, "sha1": sha1.New, "sha224": sha256.New224, "sha256": sha256.New, "sha384": sha512.New384, "sha512": sha512.New, "sha512_224": sha512.New512_224, "sha512_256": sha512.New512_256, "ripemd160": ripemd160.New,
	"sha3_224": func() hash.Hash { return sha3.New224() }, "sha3_256": func() hash.Hash { return sha3.New256() }, "sha3_384": func() hash.Hash { return sha3.New384() }, "sha3_512": func() hash.Hash { return sha3.New512() },
	"blake2b": func() hash.Hash { h, _ := blake2b.New512(nil); return h }, "blake2s": func() hash.Hash { h, _ := blake2s.New256(nil); return h },
	"md5-sha1": func() hash.Hash { return &pairHash{md5.New(), sha1.New()} }, //nolint:gosec // so
}

type pairHash struct{ a, b hash.Hash }

func (p *pairHash) Write(b []byte) (int, error) { _, _ = p.a.Write(b); return p.b.Write(b) }
func (p *pairHash) Sum(b []byte) []byte         { return p.b.Sum(p.a.Sum(b)) }
func (p *pairHash) Reset()                      { p.a.Reset(); p.b.Reset() }
func (p *pairHash) Size() int                   { return 36 }
func (p *pairHash) BlockSize() int              { return 64 }
func (p *pairHash) Clone() (hash.Cloner, error) {
	a, err := p.a.(hash.Cloner).Clone()
	if err != nil {
		return nil, err
	}
	b, err := p.b.(hash.Cloner).Clone()
	return &pairHash{a, b}, err
}

func hashName(s string) string {
	if len(s) > 32 {
		return s
	}
	s = strings.ToLower(s)
	switch s {
	case "sha-1", "ssl3-sha1", "rsa-sha1":
		return "sha1"
	case "sha3-224", "sha3-256", "sha3-384", "sha3-512", "sha512-256", "sha512-224", "sha512/256", "sha512/224":
		return strings.NewReplacer("-", "_", "/", "_").Replace(s)
	case "sha2-224", "sha2-256", "sha2-384", "sha2-512":
		return "sha" + s[5:]
	case "sha-224", "sha-256", "sha-384", "sha-512":
		return "sha" + s[4:]
	case "rmd160", "ripemd", "ripemd-160":
		return "ripemd160"
	case "blake2b512", "blake2b-512":
		return "blake2b"
	case "blake2s256", "blake2s-256":
		return "blake2s"
	case "shake128", "shake-128":
		return "shake_128"
	case "shake256", "shake-256":
		return "shake_256"
	}
	return s
}

func (t *Thread) newHash(name string, data Value) *hasher {
	t.charge(hashing)
	h := &hasher{name: name, typ: hashT}
	switch name {
	case "shake_128":
		h.xof, h.typ = sha3.NewSHAKE128(), hashXofT
	case "shake_256":
		h.xof, h.typ = sha3.NewSHAKE256(), hashXofT
	default:
		h.new = hashes[name]
		if h.new == nil {
			t.raise(ValueError, "unsupported hash type %s", name)
		}
		h.h = h.new()
	}
	h.update(t, data)
	return h
}

func (h *hasher) update(t *Thread, v Value) {
	if v == nil {
		return
	}
	if _, ok := base(v).(string); ok {
		t.raise(TypeError, "Strings must be encoded before hashing")
	}
	if !t.isBytes(v) {
		t.raise(TypeError, "object supporting the buffer API required")
	}
	if h.xof != nil {
		t.fed(h.xof, v)
		return
	}
	t.fed(h.h, v)
}

func (h *hasher) digest(t *Thread, a []Value) []byte {
	if h.xof == nil {
		return h.h.Sum(nil)
	}
	n := 0
	if len(a) < 2 || a[1] == nil {
		t.raise(TypeError, "digest() missing required argument 'length' (pos 1)")
	}
	if n = int(t.index(a[1])); n < 0 {
		t.raise(ValueError, "value must be positive")
	}
	t.sized(n)
	b, _ := h.xof.MarshalBinary()
	x := sha3.NewSHAKE128()
	if h.name == "shake_256" {
		x = sha3.NewSHAKE256()
	}
	_ = x.UnmarshalBinary(b)
	out := t.zeros(n)
	for p := range slices.Chunk(out, 1<<15) {
		_, _ = x.Read(p)
		t.step(1024)
	}
	return out
}

func (h *hasher) clone(t *Thread) *hasher {
	t.charge(hashing)
	c := h.twin()
	if c == nil {
		t.unknown(t.cat(h.name, ".copy"))
		t.raise(ValueError, "copying a %s object is not supported", h.name)
	}
	return c
}

// twin is another in the same state, or nil if this kind of hash does not tell of its own.
func (h *hasher) twin() *hasher {
	c := *h
	if h.xof != nil {
		b, _ := h.xof.MarshalBinary()
		c.xof = sha3.NewSHAKE128()
		if h.name == "shake_256" {
			c.xof = sha3.NewSHAKE256()
		}
		_ = c.xof.UnmarshalBinary(b)
		return &c
	}
	if x, ok := h.h.(hash.Cloner); ok {
		if y, err := x.Clone(); err == nil {
			c.h = y
			return &c
		}
	}
	if x, ok := h.h.(interface{ MarshalBinary() ([]byte, error) }); ok {
		c.h = h.new()
		if b, err := x.MarshalBinary(); err == nil {
			if u, ok := c.h.(interface{ UnmarshalBinary(b []byte) error }); ok && u.UnmarshalBinary(b) == nil {
				return &c
			}
		}
	}
	return nil
}

func hashModules() {
	m := library("_hashlib", nil)
	m.set("HASH", hashT)
	m.set("HASHXOF", hashXofT)
	m.set("HMAC", hmacT)
	m.set("UnsupportedDigestmodError", badHashT)
	names := &Set{d: *NewDict(), frozen: true}
	for _, s := range []string{"blake2b", "blake2s", "md5", "md5-sha1", "ripemd160", "sha1", "sha224", "sha256", "sha384", "sha3_224", "sha3_256", "sha3_384", "sha3_512", "sha512", "sha512_224", "sha512_256", "shake_128", "shake_256", "sm3"} {
		names.d.SetStr(s, None)
	}
	m.set("openssl_md_meth_names", names)
	constructors := NewDict()
	for _, s := range []string{"md5", "sha1", "sha224", "sha256", "sha384", "sha512", "sha3_224", "sha3_256", "sha3_384", "sha3_512", "shake_128", "shake_256"} {
		f := fn("openssl_"+s, "string=, *, usedforsecurity=", func(t *Thread, a []Value) Value { return t.newHash(s, a[0]) })
		m.set("openssl_"+s, f)
		constructors.put(f, f, s)
	}
	m.set("_constructors", &mapProxy{d: constructors})
	m.fn("new", "name, string=, *, usedforsecurity=", func(t *Thread, a []Value) Value {
		s, ok := base(a[0]).(string)
		if !ok {
			t.raise(TypeError, "name must be a string")
		}
		if n := hashName(s); hashes[n] != nil || strings.HasPrefix(n, "shake_") {
			return t.newHash(n, a[1])
		}
		t.raise(ValueError, "unsupported hash type %s", s)
		return nil
	})
	m.fn("get_fips_mode", "", func(*Thread, []Value) Value { return int64(0) })
	same := func(t *Thread, a []Value) Value {
		x, ok := base(a[0]).(string)
		y, ok2 := base(a[1]).(string)
		if ok && ok2 {
			if !isASCII(x) || !isASCII(y) {
				t.raise(TypeError, "comparing strings with non-ASCII characters is not supported")
			}
			return x == y
		}
		if !t.isBytes(a[0]) || !t.isBytes(a[1]) {
			t.raise(TypeError, "unsupported operand types(s) or combination of types: '%s' and '%s'", t.typeName(a[0]), t.typeName(a[1]))
		}
		return bytes.Equal(t.bytesOf(a[0]), t.bytesOf(a[1]))
	}
	m.fn("compare_digest", "a, b, /", same)
	library("_operator", nil).fn("_compare_digest", "a, b, /", same)
	mode := func(t *Thread, v Value) string {
		if s, ok := base(v).(string); ok {
			if n := hashName(s); hashes[n] != nil {
				return n
			}
			t.raise(badHashT, "Unsupported digestmod %s", s)
		}
		if t.callable(v) {
			if s, ok := t.get(constructors, v); ok {
				return s.(string)
			}
		}
		if v == nil || v == None {
			t.raise(TypeError, "Missing required parameter 'digestmod'.")
		}
		t.raise(badHashT, "Unsupported digestmod %s", t.repr(v))
		return ""
	}
	m.fn("hmac_new", "key, msg=, digestmod=", func(t *Thread, a []Value) Value {
		name := mode(t, a[2])
		h := &hasher{name: t.cat("hmac-", name), typ: hmacT}
		k := t.shortKey(name, a[0])
		h.key = len(k)
		t.charge(hashing)
		h.h = hmac.New(hashes[name], k)
		h.new = func() hash.Hash { return hmac.New(hashes[name], k) }
		if a[1] != None {
			h.update(t, a[1])
		}
		return h
	})
	m.fn("hmac_digest", "key, msg, digest", func(t *Thread, a []Value) Value {
		name := mode(t, a[2])
		h := hmac.New(hashes[name], t.shortKey(name, a[0]))
		t.fed(h, a[1])
		return Bytes(t.copied(h.Sum(nil)))
	})
	m.fn("pbkdf2_hmac", "hash_name, password, salt, iterations, dklen=", func(t *Thread, a []Value) Value {
		h := hashes[hashName(t.str(a[0]))]
		if h == nil {
			t.raise(ValueError, "unsupported hash type %s", t.str(a[0]))
		}
		n, size := t.index(a[3]), h().Size()
		if n < 1 {
			t.raise(ValueError, "iteration value must be great than 0.")
		}
		if a[4] != nil && a[4] != None {
			size = int(t.index(a[4]))
		}
		if size < 1 || size > 1<<20 {
			t.raise(ValueError, "key length must be greater than 0.")
		}
		return Bytes(t.copied(t.pbkdf2(h, t.shortKey(hashName(t.str(a[0])), a[1]), t.bytesOf(a[2]), int(min(n, 1<<40)), size)))
	})
	m.fn("scrypt", "password, *, salt=, n=, r=, p=, maxmem=, dklen=", func(t *Thread, a []Value) Value {
		if a[1] == nil {
			t.raise(TypeError, "salt is required")
		}
		get := func(v Value, name string) int {
			if v == nil {
				t.raise(TypeError, "%s is required and must be an unsigned int", name)
			}
			return int(t.index(v))
		}
		n, r, p, size, limit := get(a[2], "n"), get(a[3], "r"), get(a[4], "p"), 64, 32<<20
		if a[5] != nil && t.index(a[5]) > 0 {
			limit = int(min(t.index(a[5]), 64<<20))
		}
		if a[6] != nil {
			size = get(a[6], "dklen")
		}
		if n < 2 || n&(n-1) != 0 {
			t.raise(ValueError, "n must be a power of 2.")
		}
		if r < 1 || p < 1 || p > 64 || r > 1<<16 || size < 1 || size > 1<<20 || n > limit/(128*r) {
			t.raise(ValueError, "Invalid parameter combination for n, r, p, maxmem.")
		}
		return Bytes(t.copied(t.scrypt(t.shortKey("sha256", a[0]), t.bytesOf(a[1]), n, r, p, size)))
	})
	for _, c := range []*Type{hashT, hmacT, blakeBT, blakeST} {
		c.def("update", "data, /", func(t *Thread, a []Value) Value { a[0].(*hasher).update(t, a[1]); return None })
		c.def("digest", "length=, /", func(t *Thread, a []Value) Value { return Bytes(t.copied(a[0].(*hasher).digest(t, a))) })
		c.def("hexdigest", "length=, /", func(t *Thread, a []Value) Value { return t.hexOf(t.copied(a[0].(*hasher).digest(t, a)), nil, nil) })
		c.def("copy", "", func(t *Thread, a []Value) Value { return a[0].(*hasher).clone(t) })
		c.attr("name", func(_ *Thread, v Value) Value { return v.(*hasher).name })
		c.attr("digest_size", func(_ *Thread, v Value) Value {
			if h := v.(*hasher); h.h != nil {
				return int64(h.h.Size())
			}
			return int64(0)
		})
		c.attr("block_size", func(_ *Thread, v Value) Value {
			if h := v.(*hasher); h.h != nil {
				return int64(h.h.BlockSize())
			}
			return int64(v.(*hasher).xof.BlockSize())
		})
		c.final = true
	}
	for _, c := range []*Type{hashT, hmacT} {
		c.def("__repr__", "", func(t *Thread, a []Value) Value {
			h := a[0].(*hasher)
			return t.cat("<", h.name, " _hashlib.", h.typ.name, " object @ ", t.at0x(h), ">")
		})
	}

	b2 := library("_blake2", nil)
	for _, c := range []*Type{blakeBT, blakeST} {
		most, block := 64, 128
		if c == blakeST {
			most, block = 32, 64
		}
		b2.set(c.name, c)
		c.dict.SetStr("MAX_DIGEST_SIZE", int64(most))
		c.dict.SetStr("MAX_KEY_SIZE", int64(most))
		c.dict.SetStr("SALT_SIZE", int64(most/4))
		c.dict.SetStr("PERSON_SIZE", int64(most/4))
		_ = block
		c.make = func(t *Thread, a []Value, kw *Kw) Value {
			b := fn(c.name, "cls, data=, /, *, digest_size=, key=, salt=, person=, fanout=, depth=, leaf_size=, node_offset=, node_depth=, inner_size=, last_node=, usedforsecurity=", nil).bind(t, a, kw, 1)
			size := most
			if b[2] != nil {
				if size = int(t.index(b[2])); size < 1 || size > most {
					t.raise(ValueError, "digest_size for %s must be between 1 and %d bytes, here it is %d", t.cat(t.changed(c.name[:1], strings.ToUpper), c.name[1:]), most, size)
				}
			}
			var key []byte
			if b[3] != nil {
				if key = t.bytesOf(b[3]); len(key) > most {
					t.raise(ValueError, "maximum key length is %d bytes", most)
				}
			}
			for i, s := range []string{"salt", "person", "fanout", "depth", "leaf_size", "node_offset", "node_depth", "inner_size"} {
				if b[4+i] != nil {
					t.unknown(t.cat(c.name, " ", s))
					t.raise(ValueError, "%s is not supported", s)
				}
			}
			h := &hasher{name: c.name, typ: c}
			h.new = func() hash.Hash {
				if c == blakeST {
					if size == 32 {
						x, _ := blake2s.New256(key)
						return x
					}
					if size == 16 && key != nil {
						x, _ := blake2s.New128(key)
						return x
					}
					return nil
				}
				x, _ := blake2b.New(size, key)
				return x
			}
			if h.h = h.new(); h.h == nil {
				t.unknown(t.cat(c.name, " digest_size"))
				t.raise(ValueError, "digest_size for Blake2s must be between 1 and 32 bytes, here it is %d", size)
			}
			h.update(t, b[1])
			return h
		}
	}
	for mod, l := range map[string][]string{"_md5": {"md5"}, "_sha1": {"sha1"}, "_sha2": {"sha224", "sha256", "sha384", "sha512"}, "_sha3": {"sha3_224", "sha3_256", "sha3_384", "sha3_512", "shake_128", "shake_256"}} {
		m := library(mod, nil)
		for _, s := range l {
			m.fn(s, "string=, *, usedforsecurity=", func(t *Thread, a []Value) Value { return t.newHash(s, a[0]) })
		}
	}
}

// normalParts cuts s where what comes before has nothing to do with what comes after.
func (t *Thread) normalParts(f norms.Form, s string) iter.Seq[string] {
	return func(yield func(string) bool) {
		for s != "" {
			n := len(s)
			if n > 1<<14 {
				at := cutAt(s, 1<<14)
				if n = f.NextBoundaryInString(s[at:], true); n < 0 {
					n = len(s) - at
				}
				n += at
			}
			if t.step(256); !yield(s[:n]) {
				return
			}
			s = s[n:]
		}
	}
}

func (t *Thread) oneRune(v Value, f string) rune {
	s, ok := base(v).(string)
	if !ok {
		t.raise(TypeError, "%s() argument 1 must be a unicode character, not %s", f, t.typeName(v))
	}
	r, n := firstRune(s)
	if n != len(s) || n == 0 {
		t.raise(TypeError, "%s() argument 1 must be a unicode character, not str", f)
	}
	return r
}

// categoryOf is the general category of a character.
func categoryOf(r rune) string {
	for _, k := range []string{"Lu", "Ll", "Lt", "Lm", "Lo", "Mn", "Mc", "Me", "Nd", "Nl", "No", "Pc", "Pd", "Ps", "Pe", "Pi", "Pf", "Po", "Sm", "Sc", "Sk", "So", "Zs", "Zl", "Zp", "Cc", "Cf", "Co", "Cs"} {
		if unicode.Is(unicode.Categories[k], r) {
			return k
		}
	}
	return "Cn"
}

func unicodeModule() {
	m := library("unicodedata", nil)
	m.set("unidata_version", "15.0.0")
	m.fn("category", "chr, /", func(t *Thread, a []Value) Value { return categoryOf(t.oneRune(a[0], "category")) })
	m.fn("name", "chr, default=, /", func(t *Thread, a []Value) Value {
		r := t.oneRune(a[0], "name")
		n := runenames.Name(r)
		switch {
		case unicode.Is(unicode.Han, r) && (n == "" || strings.HasPrefix(n, "<")):
			n = t.sprintf("CJK UNIFIED IDEOGRAPH-%X", r)
		case r >= 0xac00 && r <= 0xd7a3:
			n = t.cat("HANGUL SYLLABLE ", hangul(r))
		}
		if n != "" && n[0] != '<' {
			return n
		}
		if a[1] != nil {
			return a[1]
		}
		t.raise(ValueError, "no such name")
		return nil
	})
	m.fn("lookup", "name, /", func(t *Thread, a []Value) Value {
		s := t.str(a[0])
		t.step(20000)
		if r, ok := runeNamed(s); ok {
			return chr(r)
		}
		t.throw(newExc(KeyError, t.cat("undefined character name ", t.quote(s))))
		return nil
	})
	forms := map[string]norms.Form{"NFC": norms.NFC, "NFD": norms.NFD, "NFKC": norms.NFKC, "NFKD": norms.NFKD}
	form := func(t *Thread, v Value) norms.Form {
		f, ok := forms[t.str(v)]
		if !ok {
			t.raise(ValueError, "invalid normalization form")
		}
		return f
	}
	m.fn("normalize", "form, unistr, /", func(t *Thread, a []Value) Value {
		s := t.wantStr(a[1], "normalize", 2)
		f, b := form(t, a[0]), t.text()
		for p := range t.normalParts(f, s) {
			b.add(f.String(p))
		}
		return b.String()
	})
	m.fn("is_normalized", "form, unistr, /", func(t *Thread, a []Value) Value {
		f := form(t, a[0])
		for p := range t.normalParts(f, t.wantStr(a[1], "is_normalized", 2)) {
			if !f.IsNormalString(p) {
				return false
			}
		}
		return true
	})
	m.fn("combining", "chr, /", func(t *Thread, a []Value) Value {
		return int64(norms.NFD.PropertiesString(chr(t.oneRune(a[0], "combining"))).CCC())
	})
	m.fn("bidirectional", "chr, /", func(t *Thread, a []Value) Value {
		p, _ := bidi.LookupRune(t.oneRune(a[0], "bidirectional"))
		names := []string{"L", "R", "EN", "ES", "ET", "AN", "CS", "B", "S", "WS", "ON", "BN", "NSM", "AL", "", "", "LRO", "RLO", "LRE", "RLE", "PDF", "LRI", "RLI", "FSI", "PDI"}
		if c := int(p.Class()); c < len(names) {
			return names[c]
		}
		return ""
	})
	m.fn("east_asian_width", "chr, /", func(t *Thread, a []Value) Value {
		switch width.LookupRune(t.oneRune(a[0], "east_asian_width")).Kind() {
		case width.EastAsianAmbiguous:
			return "A"
		case width.EastAsianWide:
			return "W"
		case width.EastAsianNarrow:
			return "Na"
		case width.EastAsianFullwidth:
			return "F"
		case width.EastAsianHalfwidth:
			return "H"
		}
		return "N"
	})
	m.fn("mirrored", "chr, /", func(t *Thread, a []Value) Value {
		if p, _ := bidi.LookupRune(t.oneRune(a[0], "mirrored")); p.IsBracket() || strings.ContainsRune("<>«»", t.oneRune(a[0], "mirrored")) {
			return int64(1)
		}
		return int64(0)
	})
	m.fn("decomposition", "chr, /", func(t *Thread, a []Value) Value {
		r := t.oneRune(a[0], "decomposition")
		for _, kind := range []norms.Form{norms.NFD, norms.NFKD} {
			if d := kind.PropertiesString(chr(r)).Decomposition(); len(d) > 0 {
				var l []string
				if kind == norms.NFKD {
					l = push(t, l, "<compat>")
				}
				for _, x := range string(d) {
					l = push(t, l, t.sprintf("%04X", x))
				}
				return t.joinedBy(l, " ")
			}
		}
		return ""
	})
	for _, s := range []string{"decimal", "digit", "numeric"} {
		m.fn(s, "chr, default=, /", func(t *Thread, a []Value) Value {
			r := t.oneRune(a[0], s)
			n := -1.0
			if unicode.IsDigit(r) {
				z := r
				for unicode.IsDigit(z-1) && r-z < 9 {
					z--
				}
				n = float64((r - z) % 10)
			} else if s != "decimal" {
				if i := strings.IndexRune("⁰¹²³⁴⁵⁶⁷⁸⁹", r); i >= 0 {
					n = float64(strings.Count("⁰¹²³⁴⁵⁶⁷⁸⁹"[:i], "") - 1)
				} else if s == "numeric" {
					if f, ok := map[rune]float64{'½': .5, '¼': .25, '¾': .75, '⅓': 1.0 / 3, '⅔': 2.0 / 3, '⅛': .125}[r]; ok {
						n = f
					} else if d := norms.NFKD.String(chr(r)); len(d) == 1 && digit(d[0]) {
						n = float64(d[0] - '0')
					}
				}
			}
			if n < 0 {
				if a[1] != nil {
					return a[1]
				}
				t.raise(ValueError, "%s", map[string]string{"decimal": "not a decimal", "digit": "not a digit", "numeric": "not a numeric character"}[s])
			}
			if s == "numeric" {
				return n
			}
			return int64(n)
		})
	}
	old := &Dict{} // what the names of hosts are checked with
	for _, e := range m.d.ents {
		old.put(e.n, e.k, e.v)
	}
	old.SetStr("unidata_version", "3.2.0")
	m.set("ucd_3_2_0", &Module{d: old})
}

// The parts of a Hangul syllable.
var (
	hangulL = [...]string{"G", "GG", "N", "D", "DD", "R", "M", "B", "BB", "S", "SS", "", "J", "JJ", "C", "K", "T", "P", "H"}
	hangulV = [...]string{"A", "AE", "YA", "YAE", "EO", "E", "YEO", "YE", "O", "WA", "WAE", "OE", "YO", "U", "WEO", "WE", "WI", "YU", "EU", "YI", "I"}
	hangulT = [...]string{"", "G", "GG", "GS", "N", "NJ", "NH", "D", "L", "LG", "LM", "LB", "LS", "LT", "LP", "LH", "M", "B", "BS", "S", "SS", "NG", "J", "C", "K", "T", "P", "H"}
)

func hangul(r rune) string {
	n := int(r - 0xac00)
	return hangulL[n/588] + hangulV[n%588/28] + hangulT[n%28]
}
