package py

import (
	"bytes"
	"encoding/binary"
	"math"
	"math/big"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/the-it-dept/honeypot/internal/cmds/core/unix"
)

// This file is the modules at the edge of the system: fcntl, termios, mmap, readline, and marshal.

func (t *Thread) ioctl(fd int, op int64, arg []byte) []byte {
	f, err := t.in.os.File(fd)
	t.check(err)
	_ = f
	name := func() string { return t.copied(arg[:max(0, min(16, len(arg)))]) }
	switch op {
	case 0x5413: // TIOCGWINSZ
		if !t.in.os.Isatty(fd) {
			t.throw(osError(int64(syscall.ENOTTY)))
		}
		cols, rows := t.in.os.Sh.Size()
		if c, r, ok := t.in.os.Window(fd, false, 0, 0); ok {
			cols, rows = int(c), int(r)
		}
		out := t.zeros(max(8, len(arg)))
		binary.LittleEndian.PutUint16(out, uint16(rows))
		binary.LittleEndian.PutUint16(out[2:], uint16(cols))
		return out
	case 0x5414, 0x540e: // TIOCSWINSZ, TIOCSCTTY
		if op == 0x5414 && len(arg) >= 4 {
			t.in.os.Window(fd, true, binary.LittleEndian.Uint16(arg[2:]), binary.LittleEndian.Uint16(arg))
		}
		return arg
	case 0x541b: // FIONREAD
		return []byte{0, 0, 0, 0}
	case 0x5412: // TIOCSTI: what it types would go to the shell
		t.throw(osError(int64(syscall.EIO)))
	case 0x8915, 0x8927, 0x8919, 0x891b, 0x8913, 0x8921: // SIOCGIF…
		if _, _, ok := t.in.os.IsSocket(fd); !ok || len(arg) < 16 {
			t.throw(osError(int64(syscall.EINVAL)))
		}
		dev, _, _ := strings.Cut(name(), "\x00")
		mac, ok := t.fileText(t.cat("/sys/class/net/", dev, "/address"))
		if !ok || dev == "" {
			t.throw(osError(int64(syscall.ENODEV)))
		}
		out := t.zeros(max(40, len(arg)))
		copy(out, dev)
		me := t.in.os.Self(netip.MustParseAddr("8.8.8.8"))
		mask := [4]byte{255, 255, 255, 0}
		if dev == "lo" {
			me, mask = netip.MustParseAddr("127.0.0.1"), [4]byte{255, 0, 0, 0}
		}
		ip := me.Unmap().As4()
		switch out[16] = 2; op {
		case 0x8915:
			copy(out[20:], ip[:])
		case 0x891b:
			copy(out[20:], mask[:])
		case 0x8919:
			for i := range ip {
				ip[i] |= ^mask[i]
			}
			copy(out[20:], ip[:])
		case 0x8927:
			out[16] = 1
			for i, h := range t.parts(strings.TrimSpace(mac), ":", -1) {
				if i < 6 {
					out[18+i] = byte(digitOf(rune(h[0]))<<4 | digitOf(rune(h[1])))
				}
			}
		case 0x8913:
			binary.LittleEndian.PutUint16(out[16:], 0x1043)
		case 0x8921:
			binary.LittleEndian.PutUint32(out[16:], 1500)
		}
		return out[:max(len(arg), 32)]
	}
	t.unknown(t.sprintf("ioctl 0x%x", op))
	t.throw(osError(int64(syscall.ENOTTY)))
	return nil
}

func init() {
	m := library("fcntl", nil)
	m.constants("fcntl")
	m.fn("ioctl", "fd, request, arg=, mutate_flag=, /", func(t *Thread, a []Value) Value {
		fd, op := t.fdOf(a[0]), t.index(a[1])&0xffffffff
		if a[2] == nil || t.intOf(a[2]) != nil {
			t.ioctl(fd, op, nil)
			return int64(0)
		}
		if s, ok := base(a[2]).(string); ok {
			return Bytes(t.copied(t.ioctl(fd, op, t.octets(s))))
		}
		b := t.bytesOf(a[2])
		out := t.ioctl(fd, op, b)
		if _, ok := base(a[2]).(Bytes); ok {
			return Bytes(t.copied(out[:len(b)]))
		}
		copy(b, out)
		return int64(0)
	})
	m.fn("fcntl", "fd, cmd, arg=, /", func(t *Thread, a []Value) Value {
		fd, arg := t.fdOf(a[0]), int64(0)
		f, err := t.in.os.File(fd)
		t.check(err)
		if a[2] != nil && t.intOf(a[2]) != nil {
			arg = t.index(a[2])
		}
		switch t.index(a[1]) {
		case 0, 1030: // F_DUPFD
			n, err := t.in.os.Dup(fd, 0)
			t.check(err)
			t.in.os.Keep(n, t.index(a[1]) == 0)
			return int64(n)
		case 1:
			if t.in.os.Kept(fd) {
				return int64(0)
			}
			return int64(1)
		case 2:
			t.in.os.Keep(fd, arg&1 == 0)
		case 3:
			return int64(f.Mode()) | 0x8000
		case 4:
			f.Reflag(int(arg))
			t.check(t.in.os.Block(fd, arg&0o4000 == 0))
		case 5, 6, 7:
			if a[2] != nil && t.isBytes(a[2]) {
				return Bytes(t.copied(t.bytesOf(a[2])))
			}
		}
		return int64(0)
	})
	for _, s := range []string{"flock", "lockf"} {
		m.fn(s, "fd, operation, len=, start=, whence=, /", func(t *Thread, a []Value) Value {
			_, err := t.in.os.File(t.fdOf(a[0]))
			t.check(err)
			if s == "flock" {
				t.flock(t.fdOf(a[0]), t.index(a[1]))
			}
			return None
		})
	}

	tm := library("termios", nil)
	tm.constants("termios")
	failed := excType("termios.error", ExceptionT)
	tm.set("error", failed)
	tty := func(t *Thread, v Value) {
		if fd := t.fdOf(v); !t.in.os.Isatty(fd) {
			t.throw(newExc(failed, int64(25), "Inappropriate ioctl for device"))
		}
	}
	tm.fn("tcgetattr", "fd, /", func(t *Thread, a []Value) Value {
		tty(t, a[0])
		flags := t.in.lflag
		if !t.in.tty {
			flags = 0x8a3b
		}
		in, out, local, pty := t.in.os.Modes(t.fdOf(a[0]), nil)
		if !pty && t.in.tty {
			in, out = uint32(t.in.iflag), uint32(t.in.oflag)
		} else if !pty {
			in, out = 0x4500, 5
		} else {
			flags = int64(local)
		}
		cc := &List{}
		for i, c := range "\x03\x1c\x7f\x15\x04\x00\x01\x00\x11\x13\x1a\x00\x12\x0f\x17\x16\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00" {
			if (i == 5 || i == 6) && flags&2 == 0 {
				cc.l = t.push(cc.l, int64(c))
				continue
			}
			cc.l = t.push(cc.l, Bytes(c))
		}
		return NewList(int64(in), int64(out), int64(0xbf), flags, int64(15), int64(15), cc)
	})
	tm.fn("tcsetattr", "fd, when, attributes, /", func(t *Thread, a []Value) Value {
		tty(t, a[0])
		l := t.list(a[2])
		if len(l) != 7 {
			t.raise(TypeError, "tcsetattr, arg 3: must be 7 element list")
		}
		n := t.index(l[3])
		if _, _, _, pty := t.in.os.Modes(t.fdOf(a[0]), func(in, out, local *uint32) {
			*in, *out, *local = uint32(t.index(l[0])), uint32(t.index(l[1])), uint32(n)
		}); pty {
			return None
		}
		if t.in.untty != nil {
			t.in.untty()
			t.in.untty = nil
		}
		t.in.tty, t.in.iflag, t.in.oflag, t.in.lflag = true, t.index(l[0]), t.index(l[1]), n
		t.in.untty = t.in.os.Sh.Discipline(unix.Discipline(uint32(t.in.iflag), uint32(t.in.oflag), uint32(n)))
		return None
	})
	for _, s := range []string{"tcdrain", "tcflow", "tcflush", "tcsendbreak"} {
		tm.fn(s, "fd, arg=, /", func(t *Thread, a []Value) Value { tty(t, a[0]); return None })
	}
	tm.fn("tcgetwinsize", "fd, /", func(t *Thread, a []Value) Value {
		b := t.ioctl(t.fdOf(a[0]), 0x5413, nil)
		return NewTuple(int64(b[0])|int64(b[1])<<8, int64(b[2])|int64(b[3])<<8)
	})
	tm.fn("tcsetwinsize", "fd, winsize, /", func(t *Thread, a []Value) Value { tty(t, a[0]); return None })

	r := library("readline", nil)
	for _, s := range []string{"parse_and_bind", "read_init_file", "read_history_file", "write_history_file", "append_history_file", "set_history_length", "clear_history", "remove_history_item", "replace_history_item", "add_history", "set_auto_history", "set_startup_hook", "set_pre_input_hook", "set_completer", "set_completer_delims", "set_completion_display_matches_hook", "insert_text", "redisplay", "get_completer", "get_history_item"} {
		r.raw(s, func(*Thread, []Value, *Kw) Value { return None })
	}
	for _, s := range []string{"get_history_length", "get_current_history_length", "get_begidx", "get_endidx", "get_completion_type"} {
		r.raw(s, func(*Thread, []Value, *Kw) Value { return int64(0) })
	}
	for _, s := range []string{"get_line_buffer", "get_completer_delims"} {
		r.raw(s, func(*Thread, []Value, *Kw) Value { return "" })
	}
	shm := library("_posixshmem", nil)
	shm.fn("shm_open", "path, flags, mode=", func(t *Thread, a []Value) Value {
		n := int64(0o777)
		if a[2] != nil {
			n = t.index(a[2])
		}
		fd, err := t.in.os.Open(t.cat("/dev/shm/", strings.TrimPrefix(t.str(a[0]), "/")), int(t.index(a[1])), unix.FileMode(n))
		t.check(err, a[0])
		return int64(fd)
	})
	shm.fn("shm_unlink", "path", func(t *Thread, a []Value) Value {
		return t.call1(t.getattr(t.module("os"), "unlink"), t.cat("/dev/shm/", strings.TrimPrefix(t.str(a[0]), "/")))
	})
	marshals()
	mmaps()
}

// flock waits for the lock of a file, unless it is told not to.
func (t *Thread) flock(fd int, op int64) {
	for {
		err := t.in.os.Flock(fd, op&2 != 0, op&8 != 0)
		if err == nil || op&4 != 0 {
			t.check(err)
			return
		}
		t.away(func() { t.in.os.Sleep(20 * time.Millisecond) })
		t.tick()
	}
}

// marshals is the module marshal, for values. There is no machine here for the code that a real CPython compiled.
func marshals() {
	m := library("marshal", nil)
	m.set("version", int64(4))
	dumps := func(t *Thread, v Value) []byte {
		var b []byte
		n32 := func(n int) { b = binary.LittleEndian.AppendUint32(b, uint32(n)) }
		room := func(n int) {
			if cap(b)-len(b) < n {
				b = push(t, b, t.zeros(n)...)[:len(b)]
			}
		}
		var put func(v Value)
		put = func(v Value) {
			t.nest("")
			defer func() { t.depth -= nested }()
			t.step(1)
			if len(b) > maxText {
				t.raise(MemoryError, "")
			}
			room(32)
			switch x := v.(type) {
			case noneT:
				b = append(b, 'N')
			case bool:
				b = append(b, map[bool]byte{true: 'T', false: 'F'}[x])
			case ellipsis:
				b = append(b, '.')
			case int64, *big.Int:
				n := toBig(x)
				if s, ok := x.(int64); ok && s >= math.MinInt32 && s <= math.MaxInt32 {
					b = append(b, 'i')
					n32(int(s))
					return
				}
				mag := t.zeros((n.BitLen() + 7) / 8)
				n.FillBytes(mag)
				digits := (n.BitLen() + 14) / 15
				b = append(b, 'l')
				n32(digits * n.Sign())
				room(2 * digits)
				acc, bits := uint32(0), 0 // what is left of the bytes before
				for i := range mag {
					if acc |= uint32(mag[len(mag)-1-i]) << bits; i&1023 == 0 {
						t.step(16)
					}
					if bits += 8; bits >= 15 {
						b = binary.LittleEndian.AppendUint16(b, uint16(acc&0x7fff))
						acc, bits = acc>>15, bits-15
					}
				}
				if acc > 0 {
					b = binary.LittleEndian.AppendUint16(b, uint16(acc))
				}
			case float64:
				b = binary.LittleEndian.AppendUint64(append(b, 'g'), math.Float64bits(x))
			case complex128:
				b = binary.LittleEndian.AppendUint64(append(b, 'y'), math.Float64bits(real(x)))
				b = binary.LittleEndian.AppendUint64(b, math.Float64bits(imag(x)))
			case string:
				b = append(b, 'u')
				n32(len(x))
				b = t.write(b, x)
			case Bytes:
				b = append(b, 's')
				n32(len(x))
				b = t.write(b, string(x))
			case *Tuple:
				b = append(b, '(')
				n32(len(x.l))
				for _, y := range x.l {
					put(y)
				}
			case *List:
				b = append(b, '[')
				n32(len(x.l))
				for _, y := range x.l {
					put(y)
				}
			case *Set:
				b = append(b, map[bool]byte{true: '>', false: '<'}[x.frozen])
				n32(x.d.Len())
				for _, y := range t.members(x) {
					put(y)
				}
			case *Dict:
				b = append(b, '{')
				t.eachItem(x, func(k, y Value) { put(k); put(y) })
				b = append(b, '0')
			case *Code: // its source, for loads
				b = append(b, 'c')
				n32(0)
				put(x.src.name)
				put(x.src.text)
			default:
				t.raise(ValueError, "unmarshallable object")
			}
		}
		put(v)
		return b
	}
	loads := func(t *Thread, b []byte) (Value, int) {
		var refs []Value
		i := 0
		need := func(n int) []byte {
			if n < 0 || i+n > len(b) {
				t.raise(EOFError, "marshal data too short")
			}
			i += n
			return b[i-n : i]
		}
		n32 := func() int { return int(int32(binary.LittleEndian.Uint32(need(4)))) }
		var get func() Value
		get = func() Value {
			t.nest("")
			defer func() { t.depth -= nested }()
			t.step(1)
			t.charge(24)
			c := need(1)[0]
			at := -1
			if c&0x80 != 0 {
				c &= 0x7f
				at = len(refs)
				refs = append(refs, None)
			}
			list := func(n int) []Value {
				if n < 0 || n > len(b) {
					t.raise(ValueError, "bad marshal data (size out of range)")
				}
				l := t.values(n)
				for i := range l {
					l[i] = get()
				}
				return l
			}
			var v Value
			switch c {
			case 'N':
				v = None
			case 'T':
				v = true
			case 'F':
				v = false
			case '.':
				v = Ellipsis
			case 'S':
				v = newExc(StopIteration).cls
			case 'i':
				v = int64(n32())
			case 'l':
				n := n32()
				k := n
				if n < 0 {
					k = -n
				}
				l := need(k * 2)
				if k > 8*maxOne/15 {
					t.raise(MemoryError, "")
				}
				mag := t.zeros((k*15 + 7) / 8)
				acc, bits, at := uint32(0), 0, len(mag)
				for j := range k {
					if acc |= uint32(binary.LittleEndian.Uint16(l[2*j:])&0x7fff) << bits; j&1023 == 0 {
						t.step(16)
					}
					for bits += 15; bits >= 8 || j == k-1 && bits > 0; bits -= 8 {
						at--
						mag[at] = byte(acc)
						acc >>= 8
					}
				}
				x := new(big.Int).SetBytes(mag)
				if n < 0 {
					x.Neg(x)
				}
				v = norm(x)
			case 'g':
				v = math.Float64frombits(binary.LittleEndian.Uint64(need(8)))
			case 'y':
				re := math.Float64frombits(binary.LittleEndian.Uint64(need(8)))
				v = complex(re, math.Float64frombits(binary.LittleEndian.Uint64(need(8))))
			case 'u', 't', 'a', 'A':
				v = t.copied(need(n32()))
			case 'z', 'Z':
				v = t.copied(need(int(need(1)[0])))
			case 's':
				v = Bytes(t.copied(need(n32())))
			case '(':
				v = &Tuple{l: list(n32())}
			case ')':
				v = &Tuple{l: list(int(need(1)[0]))}
			case '[':
				v = &List{l: list(n32())}
			case '<', '>':
				s := &Set{d: *NewDict()}
				for _, x := range list(n32()) {
					t.add(s, x)
				}
				s.frozen = c == '>'
				v = s
			case '{':
				d := NewDict()
				for i < len(b) && b[i] != '0' {
					k := get()
					t.set(d, k, get())
				}
				need(1)
				v = d
			case 'r':
				n := n32()
				if n < 0 || n >= len(refs) {
					t.raise(ValueError, "bad marshal data (invalid reference)")
				}
				return refs[n]
			case 'c':
				if n32() == 0 && i < len(b) && b[i] == 'u' {
					name := t.str(get())
					v = t.compileText(t.str(get()), name, "exec")
					break
				}
				t.unknown("marshal: a program compiled by CPython")
				t.raise(ValueError, "bad marshal data (unknown type code)")
			default:
				t.raise(ValueError, "bad marshal data (unknown type code)")
			}
			if at >= 0 {
				refs[at] = v
			}
			return v
		}
		v := get()
		return v, i
	}
	m.fn("dumps", "value, version=, /", func(t *Thread, a []Value) Value { return Bytes(t.copied(dumps(t, a[0]))) })
	m.fn("loads", "bytes, /", func(t *Thread, a []Value) Value { v, _ := loads(t, t.bytesOf(a[0])); return v })
	m.fn("dump", "value, file, version=, /", func(t *Thread, a []Value) Value {
		return t.method(a[1], "write", Bytes(t.copied(dumps(t, a[0]))))
	})
	m.fn("load", "file, /", func(t *Thread, a []Value) Value {
		v, _ := loads(t, t.bytesOf(t.method(a[0], "read")))
		return v
	})
}

// mapping is an mmap.mmap: bytes of memory, or of a file, which are written back.
type mapping struct {
	b      []byte
	pos    int
	fd     int
	off    int64
	ro     bool
	shared bool
	closed bool
	far    int64       // how much there is, if that is too much to hold: then what is asked for is read from the file
	common *sync.Mutex // if it is shared, over the bytes, which every process has in a mapping of its own
}

var mmapT = newType("mmap.mmap")

func (*mapping) pyType() *Type         { return mmapT }
func (m *mapping) weight(*weigher) int { return cap(m.b) }
func (m *mapping) size() int           { return max(len(m.b), int(m.far)) }

// part is some of what is mapped.
func (m *mapping) part(t *Thread, lo, hi int) []byte {
	if m.far == 0 {
		return t.apart(m.common, m.b[lo:hi])
	}
	os := t.in.os
	at, err := os.Seek(m.fd, 0, 1)
	t.check(err)
	defer func() { _, _ = os.Seek(m.fd, at, 0) }()
	_, err = os.Seek(m.fd, m.off+int64(lo), 0)
	t.check(err)
	b := t.zeros(hi - lo)[:0]
	for len(b) < hi-lo {
		more, err := os.Read(m.fd, hi-lo-len(b))
		t.check(err)
		if len(more) == 0 {
			t.raise(SystemError, "") // the file was cut meanwhile
		}
		b = push(t, b, more...)
		t.step(1)
	}
	return b
}

// seek finds x between lo and hi in what is too much to hold, a piece at a time. The first is small, for who asks for the
// next of many.
func (m *mapping) seek(t *Thread, x []byte, lo, hi int, last bool) int {
	for n := max(4096, 2*len(x)); hi-lo >= len(x) && lo >= 0; n = min(2*n, max(1<<20, 2*len(x))) {
		making, roots := t.making, len(t.roots)
		from, to := lo, min(hi, lo+n)
		if last {
			from, to = max(lo, hi-n), hi
		}
		b := m.part(t, from, to)
		t.step(len(b) / 1024)
		i := bytes.Index(b, x)
		if last {
			i = bytes.LastIndex(b, x)
		}
		switch t.round(making, roots); {
		case i >= 0:
			return from + i
		case to-from == hi-lo:
			return -1
		case last:
			hi = from + len(x) - 1
		default:
			lo = to - len(x) + 1
		}
	}
	return -1
}

func (m *mapping) put(at int, b []byte) { store(m.common, m.b[at:], b) }

func (m *mapping) save(t *Thread) {
	if m.fd < 0 || m.ro || !m.shared {
		return
	}
	os := t.in.os
	at, err := os.Seek(m.fd, 0, 1)
	t.check(err)
	_, err = os.Seek(m.fd, m.off, 0)
	t.check(err)
	_, err = os.Write(m.fd, t.apart(m.common, m.b))
	t.check(err)
	_, err = os.Seek(m.fd, at, 0)
	t.check(err)
}

func mmaps() {
	m := library("mmap", nil)
	m.constants("mmap")
	m.set("mmap", mmapT)
	m.set("error", OSError)
	of := func(t *Thread, v Value) *mapping {
		x := v.(*mapping)
		if x.closed {
			t.raise(ValueError, "mmap closed or invalid")
		}
		return x
	}
	c := mmapT
	c.make = func(t *Thread, a []Value, kw *Kw) Value {
		b := fn("mmap", "cls, fileno, length, flags=, prot=, access=, offset=", nil).bind(t, a, kw, 1)
		fd, n := int(t.index(b[1])), t.index(b[2])
		if n < 0 {
			t.raise(OverflowError, "memory mapped length must be positive")
		}
		x := &mapping{fd: -1, shared: true, common: new(sync.Mutex)}
		if b[3] != nil && t.index(b[3])&1 == 0 || b[5] != nil && t.index(b[5]) == 3 {
			x.shared, x.common = false, nil
		}
		x.ro = b[5] != nil && t.index(b[5]) == 1 || b[4] != nil && t.index(b[4])&2 == 0
		if b[4] != nil && t.index(b[4])&4 != 0 {
			t.unknown("mmap with PROT_EXEC")
		}
		if b[6] != nil {
			x.off = t.index(b[6])
		}
		if fd < 0 {
			if n == 0 {
				t.throw(osError(int64(syscall.EINVAL)))
			}
			t.sized(int(min(n, maxText+1)))
			x.b = t.zeros(int(min(n, maxOne+1)))
			return x
		}
		os := t.in.os
		i, err := os.Stat(fd)
		t.check(err)
		size := i.Len()
		if n == 0 {
			if n = size - x.off; size == 0 {
				t.raise(ValueError, "cannot mmap an empty file")
			}
		}
		if x.off+n > size {
			t.raise(ValueError, "mmap length is greater than file size")
		}
		if n > maxText && (x.ro || !x.shared) {
			x.fd, err = os.Dup(fd, 0)
			t.check(err)
			x.far = n
			return x
		}
		t.sized(int(min(n, maxText+1)))
		x.fd, err = os.Dup(fd, 0)
		t.check(err)
		at, _ := os.Seek(fd, 0, 1)
		_, err = os.Seek(fd, x.off, 0)
		t.check(err)
		for int64(len(x.b)) < n {
			b, err := os.Read(fd, int(n)-len(x.b))
			t.check(err)
			if len(b) == 0 {
				break
			}
			x.b = push(t, x.b, b...)
		}
		_, _ = os.Seek(fd, at, 0)
		return x
	}
	write := func(t *Thread, x *mapping) {
		if x.ro {
			t.raise(TypeError, "mmap can't modify a readonly memory map.")
		}
		if x.far > 0 {
			t.raise(MemoryError, "")
		}
	}
	c.def("__len__", "", func(t *Thread, a []Value) Value { return int64(of(t, a[0]).size()) })
	c.def("size", "", func(t *Thread, a []Value) Value { return int64(of(t, a[0]).size()) })
	c.def("__getitem__", "key, /", func(t *Thread, a []Value) Value {
		x := of(t, a[0])
		s, ok := a[1].(*Slice)
		if !ok {
			at := t.place(a[1], x.size(), "mmap")
			return int64(x.part(t, at, at+1)[0])
		}
		lo, hi, step := t.bounds(s, x.size())
		if step != 1 && x.far == 0 {
			return t.item(Bytes(t.copied(t.bytesOf(x))), a[1])
		} else if step != 1 {
			t.raise(MemoryError, "")
		}
		return Bytes(t.copied(x.part(t, lo, max(lo, hi))))
	})
	c.def("__setitem__", "key, value, /", func(t *Thread, a []Value) Value {
		x := of(t, a[0])
		write(t, x)
		n := len(x.b)
		was := t.together(t.bytesOf(x))
		y := &ByteArray{b: t.together(was)}
		t.setItem(y, a[1], a[2])
		if len(y.b) != n {
			t.raise(IndexError, "mmap slice assignment is wrong size")
		}
		lo, hi := 0, n
		for ; lo < hi && was[lo] == y.b[lo]; lo++ { // only what is new, as others write beside it
		}
		for ; hi > lo && was[hi-1] == y.b[hi-1]; hi-- {
		}
		x.put(lo, y.b[lo:hi])
		x.save(t)
		return None
	})
	c.def("read", "n=, /", func(t *Thread, a []Value) Value {
		x := of(t, a[0])
		n := x.size() - x.pos
		if a[1] != nil && a[1] != None && t.index(a[1]) >= 0 {
			n = min(n, int(t.index(a[1])))
		}
		x.pos += n
		return Bytes(t.copied(x.part(t, x.pos-n, x.pos)))
	})
	c.def("read_byte", "", func(t *Thread, a []Value) Value {
		x := of(t, a[0])
		if x.pos >= x.size() {
			t.raise(ValueError, "read byte out of range")
		}
		x.pos++
		return int64(x.part(t, x.pos-1, x.pos)[0])
	})
	c.def("readline", "", func(t *Thread, a []Value) Value {
		x := of(t, a[0])
		end := x.size()
		if x.far > 0 {
			end = min(end, x.pos+1<<20)
		}
		l := x.part(t, x.pos, end)
		if i := slices.Index(l, '\n'); i >= 0 {
			l = l[:i+1]
		}
		x.pos += len(l)
		return Bytes(t.copied(l))
	})
	c.def("write", "bytes, /", func(t *Thread, a []Value) Value {
		x, b := of(t, a[0]), t.bytesOf(a[1])
		write(t, x)
		if x.pos+len(b) > len(x.b) {
			t.raise(ValueError, "data out of range")
		}
		x.put(x.pos, b)
		x.pos += len(b)
		x.save(t)
		return int64(len(b))
	})
	c.def("write_byte", "byte, /", func(t *Thread, a []Value) Value {
		x := of(t, a[0])
		write(t, x)
		if x.pos >= len(x.b) {
			t.raise(ValueError, "write byte out of range")
		}
		x.put(x.pos, []byte{byte(t.index(a[1]))})
		x.pos++
		x.save(t)
		return None
	})
	c.def("seek", "pos, whence=, /", func(t *Thread, a []Value) Value {
		x, n := of(t, a[0]), t.index(a[1])
		if a[2] != nil {
			n += map[int64]int64{1: int64(x.pos), 2: int64(x.size())}[t.index(a[2])]
		}
		if n < 0 || n > int64(x.size()) {
			t.raise(ValueError, "seek out of range")
		}
		x.pos = int(n)
		return None
	})
	c.def("tell", "", func(t *Thread, a []Value) Value { return int64(of(t, a[0]).pos) })
	for _, s := range []string{"find", "rfind"} {
		c.def(s, "sub, start=, end=, /", func(t *Thread, a []Value) Value {
			x := of(t, a[0])
			if a[2] == nil && s == "find" {
				a = t.clone(a)
				a[2] = int64(x.pos)
			}
			if x.far == 0 {
				return int64(t.where(x, a[1:], s == "rfind"))
			}
			lo, hi := t.span(a[2], a[3], x.size())
			return int64(x.seek(t, t.octets(t.needle(a[1])), lo, hi, s == "rfind"))
		})
	}
	c.def("flush", "offset=, size=, /", func(t *Thread, a []Value) Value { of(t, a[0]).save(t); return None })
	c.def("madvise", "option, start=, length=, /", func(*Thread, []Value) Value { return None })
	c.def("resize", "newsize, /", func(t *Thread, a []Value) Value {
		x, n := of(t, a[0]), int(t.index(a[1]))
		t.sized(n)
		b := t.zeros(n)
		copy(b, t.bytesOf(x))
		x.b = b
		return None
	})
	c.def("move", "dest, src, count, /", func(t *Thread, a []Value) Value {
		x, to, from, n := of(t, a[0]), int(t.index(a[1])), int(t.index(a[2])), int(t.index(a[3]))
		if to < 0 || from < 0 || n < 0 || to+n > len(x.b) || from+n > len(x.b) {
			t.raise(ValueError, "source, destination, or count out of range")
		}
		x.put(to, t.apart(x.common, x.b[from:from+n]))
		x.save(t)
		return None
	})
	closing := func(t *Thread, x *mapping) {
		if !x.closed {
			if x.closed = true; x.fd >= 0 {
				_ = t.in.os.Close(x.fd)
			}
			x.b, x.far = nil, 0
		}
	}
	c.def("close", "", func(t *Thread, a []Value) Value { closing(t, a[0].(*mapping)); return None })
	c.def("__enter__", "", func(_ *Thread, a []Value) Value { return a[0] })
	c.def("__exit__", "*args", func(t *Thread, a []Value) Value { closing(t, a[0].(*mapping)); return None })
	c.attr("closed", func(_ *Thread, v Value) Value { return v.(*mapping).closed })
}
