package cc

import (
	"bytes"
	"errors"
	"io/fs"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/the-it-dept/honeypot/internal/cmds/core/unix"
)

// stream is a FILE.
type stream struct {
	fd        int
	out       []byte
	in        []byte
	mode      byte // of the buffer: f for full, l for lines, n for none, 0 when it is not known yet
	size      int
	eof, bad  bool
	r, w      bool
	pid       int // of popen
	mem       uint64
	memo      []byte // of fmemopen and open_memstream
	at        int
	full      int  // of fmemopen: how much there is room for
	direct    bool // it is read, and perhaps written, where the program has it, of which size bytes count
	bufp, len uint64
}

const (
	streamSize = 512
	piece      = 64 << 10 // of what is printed at once
)

func (t *thread) stream(p int64) *stream {
	s := t.m.streams[ptr(p)]
	if s == nil {
		panic(fault{ptr(p)})
	}
	return s
}

func (t *thread) newStream(s *stream) int64 {
	t.m.purse.take(streamSize)
	p := t.m.alloc(552)
	t.m.s64(p, 0xfbad2488)
	t.m.streams[p] = s
	return int64(p)
}

// dropStream forgets one.
func (t *thread) dropStream(p uint64) {
	if s := t.m.streams[p]; s != nil {
		t.m.less(s.memo)
		t.m.less(s.out)
		t.m.purse.give(streamSize)
		s.memo, s.out = nil, nil
		delete(t.m.streams, p)
	}
}

func (t *thread) put(s *stream, b []byte) int64 {
	n := len(b)
	for ok := true; ok; ok = len(b) > 0 {
		k := min(len(b), piece)
		if t.putPiece(s, b[:k]) < 0 {
			return -1
		}
		b = b[k:]
	}
	return int64(n)
}

// putFrom prints n bytes of the program's memory, and then what is behind them.
func (t *thread) putFrom(s *stream, p, n uint64, end string) int64 {
	was := t.m.lent
	for n > piece {
		if t.putPiece(s, t.m.read(p, piece)) < 0 {
			return -1
		}
		p, n = p+piece, n-piece
		t.m.settleTo(was)
	}
	return t.put(s, t.m.build().from(p, n).add(end).b)
}

func (t *thread) putPiece(s *stream, b []byte) int64 {
	m := t.m
	if s.direct {
		k := min(len(b), max(0, s.size-s.at))
		m.write(s.mem+uint64(s.at), b[:k])
		s.at += k
		s.size = s.at
		return int64(len(b))
	}
	if s.memo != nil || s.fd < 0 {
		s.memo = m.more(s.memo[:min(s.at, len(s.memo))], b)
		s.at = len(s.memo)
		return int64(len(b))
	}
	if !s.w {
		s.bad = true
		return t.fail(syscall.EBADF)
	}
	if s.mode == 0 {
		if s.mode, s.size = 'f', 4096; m.os.Isatty(s.fd) {
			s.mode, s.size = 'l', 1024
		}
	}
	if s.mode == 'n' {
		return t.send(s, b)
	}
	s.out = m.more(s.out, b)
	if s.mode == 'l' {
		if i := bytes.LastIndexByte(b, '\n'); i >= 0 && t.pass(s, len(s.out)-len(b)+i+1) < 0 {
			return -1
		}
	}
	if n := len(s.out); n >= s.size {
		if s.mode == 'f' {
			n -= n % s.size
		}
		if t.pass(s, n) < 0 {
			return -1
		}
	}
	return int64(len(b))
}

// pass sends the first n bytes of what s holds back. It takes them out first, as another thread may print meanwhile, and
// what that prints comes after the rest.
func (t *thread) pass(s *stream, n int) int64 {
	b := s.out
	s.out = nil
	if n < len(b) {
		s.out = t.m.more(nil, b[n:])
	}
	r := t.send(s, b[:n])
	if s.out == nil && r >= 0 {
		s.out = b[:0]
		return r
	}
	t.m.less(b)
	return r
}

// send writes what is there, all of it.
func (t *thread) send(s *stream, b []byte) int64 {
	n := len(b)
	for len(b) > 0 {
		l := append([]byte(nil), b[:min(len(b), piece)]...) // another thread may print meanwhile
		b = b[len(l):]
		for len(l) > 0 {
			k, err := 0, error(nil)
			t.away(func() { k, err = t.m.os.Write(s.fd, l) })
			if errors.Is(err, syscall.EINTR) {
				t.signals()
				continue
			}
			if err != nil {
				s.bad = true
				s.out = s.out[:0]
				return t.check(0, err)
			}
			l = l[k:]
		}
	}
	return int64(n)
}

func (t *thread) flush(s *stream) int64 {
	if s.memo != nil || s.fd < 0 {
		if !s.direct {
			t.memorise(s)
		} else if s.w && s.size < s.full { // something was written
			t.m.store(s.mem+uint64(s.size), 1, 0)
		}
		return 0
	}
	if len(s.out) == 0 {
		return 0
	}
	b := s.out
	s.out = nil
	r := t.send(s, b)
	t.m.less(b)
	return min(r, 0)
}

// memorise gives the program what it wrote to an open_memstream.
func (t *thread) memorise(s *stream) {
	m := t.m
	if s.bufp == 0 {
		if s.mem != 0 && s.w {
			n := min(len(s.memo), s.size)
			m.write(s.mem, s.memo[:n])
			if n < s.size {
				m.store(s.mem+uint64(n), 1, 0)
			}
		}
		return
	}
	p := m.alloc(uint64(len(s.memo)) + 1)
	m.write(p, s.memo)
	m.store(p+uint64(len(s.memo)), 1, 0)
	if old := m.l64(s.bufp); old != 0 {
		m.free(old)
	}
	m.s64(s.bufp, p)
	m.s64(s.len, uint64(len(s.memo)))
}

func (m *machine) flushAll() {
	var t *thread
	for _, x := range m.threads {
		if t == nil || x.id < t.id {
			t = x
		}
	}
	if t == nil {
		return
	}
	t.flushEach()
}

func (t *thread) flushEach() {
	for _, p := range t.m.order() {
		if s := t.m.streams[p]; s != nil && s.w && s.fd >= 0 { // another thread may close it meanwhile
			t.flush(s)
		}
	}
}

// order is the streams in the order in which they were made, as near as their addresses tell.
func (m *machine) order() []uint64 {
	l := make([]uint64, 0, len(m.streams))
	for p := range m.streams {
		l = append(l, p)
	}
	slices.Sort(l)
	return l
}

// more reads on. It is false at the end.
func (t *thread) more(s *stream) bool {
	t.m.work(4 * pageSize)
	if s.direct && s.at < s.size {
		s.in = append(s.in[:len(s.in):len(s.in)], t.m.read(s.mem+uint64(s.at), uint64(min(pageSize, s.size-s.at)))...)
		s.at += min(pageSize, s.size-s.at)
		return true
	}
	if s.eof && s.fd != 0 || s.memo != nil || s.direct || !s.r {
		if s.memo != nil && s.at < len(s.memo) {
			s.in = s.memo[s.at:len(s.memo):len(s.memo)]
			s.at = len(s.memo)
			return true
		}
		if !s.r && s.memo == nil && !s.direct {
			s.bad = true
			t.fail(syscall.EBADF)
			return false
		}
		s.eof = true
		return false
	}
	if out := t.m.standard(1); s.fd == 0 && out != nil && out.mode == 'l' {
		t.flush(out)
	}
	for {
		var b []byte
		var err error
		t.away(func() { b, err = t.m.os.Read(s.fd, 4096) })
		if errors.Is(err, syscall.EINTR) {
			t.signals()
			continue
		}
		if err != nil {
			s.bad = true
			t.check(0, err)
			return false
		}
		if len(b) == 0 {
			s.eof = true
			return false
		}
		s.in = append(s.in, b...)
		return true
	}
}

func (m *machine) standard(fd int) *stream {
	return m.streams[m.std[fd]]
}

func (t *thread) getc(s *stream) int64 {
	if len(s.in) == 0 && !t.more(s) {
		return -1
	}
	c := s.in[0]
	s.in = s.in[1:]
	return int64(c)
}

// upTo reads through c, and at most n bytes, for the rest of the call. There is room for a zero behind them.
func (t *thread) upTo(s *stream, c byte, n int) []byte {
	out := t.m.build()
	for len(out.b) < n {
		if len(s.in) == 0 && !t.more(s) {
			break
		}
		k := min(len(s.in), n-len(out.b))
		if i := bytes.IndexByte(s.in[:k], c); i >= 0 {
			out.bytes(s.in[:i+1])
			s.in = s.in[i+1:]
			break
		}
		out.bytes(s.in[:k])
		s.in = s.in[k:]
	}
	out.room(0)
	return out.b
}

func openFlags(mode string) (flags int, ok bool) {
	if mode == "" || strings.IndexByte("rwa", mode[0]) < 0 {
		return 0, false
	}
	plus := strings.Contains(mode, "+")
	switch mode[0] {
	case 'r':
		flags = pick(plus, unix.ORdwr, unix.ORdonly)
	case 'w':
		flags = unix.OCreat | unix.OTrunc | pick(plus, unix.ORdwr, unix.OWronly)
	default:
		flags = unix.OCreat | unix.OAppend | pick(plus, unix.ORdwr, unix.OWronly)
	}
	if strings.Contains(mode, "x") {
		flags |= unix.OExcl
	}
	if strings.Contains(mode, "e") {
		flags |= unix.OCloexec
	}
	return flags, true
}

func (t *thread) fopen(name, mode string) *stream {
	flags, ok := openFlags(mode)
	if !ok {
		t.fail(syscall.EINVAL)
		return nil
	}
	var fd int
	var err error
	t.away(func() { fd, err = t.m.os.Open(name, flags, 0o666) })
	if t.kept(fd, pick[int64](strings.Contains(mode, "e"), unix.OCloexec, 0), err) < 0 {
		return nil
	}
	return &stream{fd: fd, r: flags&3 != unix.OWronly, w: flags&3 != unix.ORdonly}
}

func init() {
	printTo := func(t *thread, s *stream, f, args int64) int64 { return t.put(s, t.format(f, ptr(args))) }
	// each of printf's has one that takes a va_list, which is where the rest are
	both := func(name string, fixed int, f func(t *thread, a []int64, args int64) int64) {
		if nativeAt[name] == 0 {
			defs(name, fixed, "", func(t *thread, a []int64) int64 { return f(t, a, a[fixed]) })
		}
		v := "v" + name
		if strings.HasPrefix(name, "__isoc") {
			return
		}
		def(v, func(t *thread, a []int64) int64 { return f(t, a, int64(t.m.l64(ptr(a[fixed])))) })
	}
	// gcc has puts and fputs do the simplest, and those have no word for a null pointer
	plain := func(t *thread, f, args int64, simple string) {
		if t.m.text(ptr(f), t.m.length(ptr(f), 8)) == simple && t.m.l64(ptr(args)) == 0 {
			panic(fault{0})
		}
	}
	defs("printf", 1, "", func(t *thread, a []int64) int64 {
		plain(t, a[0], a[1], "%s\n")
		return printTo(t, t.stream(int64(t.m.stdNow(1))), a[0], a[1])
	})
	defs("fprintf", 2, "", func(t *thread, a []int64) int64 {
		plain(t, a[1], a[2], "%s")
		return printTo(t, t.stream(a[0]), a[1], a[2])
	})
	both("printf", 1, func(t *thread, a []int64, v int64) int64 { return printTo(t, t.stream(int64(t.m.stdNow(1))), a[0], v) })
	both("fprintf", 2, func(t *thread, a []int64, v int64) int64 { return printTo(t, t.stream(a[0]), a[1], v) })
	both("dprintf", 2, func(t *thread, a []int64, v int64) int64 {
		return t.send(&stream{fd: int(int32(a[0]))}, t.format(a[1], ptr(v)))
	})
	both("sprintf", 2, func(t *thread, a []int64, v int64) int64 {
		b := t.format(a[1], ptr(v))
		t.m.write(ptr(a[0]), append(b, 0))
		return int64(len(b))
	})
	both("snprintf", 3, func(t *thread, a []int64, v int64) int64 {
		b := t.format(a[2], ptr(v))
		n := int64(len(b))
		if a[1] > 0 {
			t.m.write(ptr(a[0]), append(b[:min(n, a[1]-1)], 0))
		}
		return n
	})
	both("asprintf", 2, func(t *thread, a []int64, v int64) int64 {
		b := t.format(a[1], ptr(v))
		p := t.m.alloc(uint64(len(b)) + 1)
		t.m.write(p, append(b, 0))
		t.m.s64(ptr(a[0]), p)
		return int64(len(b))
	})
	both("scanf", 1, func(t *thread, a []int64, v int64) int64 { return t.scan(t.stream(int64(t.m.stdNow(0))), a[0], v) })
	both("fscanf", 2, func(t *thread, a []int64, v int64) int64 { return t.scan(t.stream(a[0]), a[1], v) })
	both("sscanf", 2, func(t *thread, a []int64, v int64) int64 {
		return t.scan(&stream{fd: -1, direct: true, r: true, mem: ptr(a[0]), size: int(t.m.length(ptr(a[0]), all))}, a[1], v)
	})
	both("syslog", 2, func(t *thread, a []int64, v int64) int64 { t.format(a[1], ptr(v)); return 0 })
	def("openlog closelog setlogmask", func(*thread, []int64) int64 { return 0 })

	say := func(t *thread, bare bool, a []int64, v int64) {
		w := t.m.build().add(t.m.short() + ": ")
		if a[0] != 0 {
			w.bytes(t.format(a[0], ptr(v)))
			if !bare {
				w.add(": ")
			}
		}
		if !bare {
			w.add(errorText(t.m.l32(t.errno)))
		}
		t.put(t.m.standard(2), w.add("\n").b)
	}
	both("warn", 1, func(t *thread, a []int64, v int64) int64 { say(t, false, a, v); return 0 })
	both("warnx", 1, func(t *thread, a []int64, v int64) int64 { say(t, true, a, v); return 0 })
	both("err", 2, func(t *thread, a []int64, v int64) int64 { say(t, false, a[1:], v); return t.leave(a[0]) })
	both("errx", 2, func(t *thread, a []int64, v int64) int64 { say(t, true, a[1:], v); return t.leave(a[0]) })
	defs("error", 3, "", func(t *thread, a []int64) int64 {
		w := t.m.build().add(t.m.arg0() + ": ")
		if w.bytes(t.format(a[2], ptr(a[3]))); a[1] != 0 {
			w.add(": " + errorText(a[1]))
		}
		t.flush(t.m.standard(1))
		if t.put(t.m.standard(2), w.add("\n").b); a[0] != 0 {
			return t.leave(a[0])
		}
		return 0
	})
	def("perror", func(t *thread, a []int64) int64 {
		s, w := errorText(t.m.l32(t.errno))+"\n", t.m.build()
		if a[0] != 0 {
			if n := t.m.length(ptr(a[0]), all); n > 0 {
				w.from(ptr(a[0]), n).add(": ")
			}
		}
		t.put(t.m.standard(2), w.add(s).b)
		return 0
	})
	def("puts", func(t *thread, a []int64) int64 {
		return t.putFrom(t.stream(int64(t.m.stdNow(1))), ptr(a[0]), t.m.length(ptr(a[0]), all), "\n")
	})
	def("fputs fputs_unlocked", func(t *thread, a []int64) int64 {
		return t.putFrom(t.stream(a[1]), ptr(a[0]), t.m.length(ptr(a[0]), all), "")
	})
	def("putchar putchar_unlocked", func(t *thread, a []int64) int64 {
		if t.put(t.stream(int64(t.m.stdNow(1))), []byte{byte(a[0])}) < 0 {
			return -1
		}
		return a[0] & 255
	})
	def("fputc putc putc_unlocked", func(t *thread, a []int64) int64 {
		if t.put(t.stream(a[1]), []byte{byte(a[0])}) < 0 {
			return -1
		}
		return a[0] & 255
	})
	def("fwrite fwrite_unlocked", func(t *thread, a []int64) int64 {
		if a[1] <= 0 || a[2] <= 0 {
			return 0
		}
		if a[1] > 1<<47/a[2] {
			panic(fault{ptr(a[0])})
		}
		if t.putFrom(t.stream(a[3]), ptr(a[0]), ptr(a[1]*a[2]), "") < 0 {
			return 0
		}
		return a[2]
	})
	def("fread fread_unlocked", func(t *thread, a []int64) int64 {
		s, n, got := t.stream(a[3]), a[1]*a[2], int64(0)
		for got < n {
			if len(s.in) == 0 && !t.more(s) {
				break
			}
			k := min(int64(len(s.in)), n-got)
			t.m.write(ptr(a[0]+got), s.in[:k])
			s.in = s.in[k:]
			got += k
		}
		if a[1] == 0 {
			return 0
		}
		return got / a[1]
	})
	def("getchar getchar_unlocked", func(t *thread, _ []int64) int64 { return t.getc(t.stream(int64(t.m.stdNow(0)))) })
	def("fgetc getc getc_unlocked", func(t *thread, a []int64) int64 { return t.getc(t.stream(a[0])) })
	def("ungetc", func(t *thread, a []int64) int64 {
		s := t.stream(a[1])
		switch {
		case a[0] < 0:
			return a[0]
		case len(s.in) <= 2*pageSize:
			s.in = append([]byte{byte(a[0])}, s.in...)
		case s.memo != nil:
			s.at -= len(s.in)
			s.in = []byte{byte(a[0])}
		default:
			return -1
		}
		s.eof = false
		return a[0]
	})
	def("fgets fgets_unlocked", func(t *thread, a []int64) int64 {
		b := t.upTo(t.stream(a[2]), '\n', int(int32(a[1]))-1)
		if len(b) == 0 && a[1] != 1 {
			return 0
		}
		t.m.write(ptr(a[0]), append(b, 0))
		return a[0]
	})
	def("gets", func(t *thread, a []int64) int64 {
		b := t.upTo(t.stream(int64(t.m.stdNow(0))), '\n', maxPrint)
		if len(b) == 0 {
			return 0
		}
		t.m.write(ptr(a[0]), append(bytes.TrimSuffix(b, []byte("\n")), 0))
		return a[0]
	})
	line := func(t *thread, a []int64, c byte, f int64) int64 {
		b := t.upTo(t.stream(f), c, maxPrint)
		if len(b) == 0 {
			return -1
		}
		p, n := t.m.l64(ptr(a[0])), t.m.l64(ptr(a[1]))
		if need := uint64(len(b)) + 1; p == 0 || n < need {
			need = max(need, 120)
			p = t.m.realloc(p, need)
			t.m.s64(ptr(a[0]), p)
			t.m.s64(ptr(a[1]), need)
		}
		t.m.write(p, append(b, 0))
		return int64(len(b))
	}
	def("getline", func(t *thread, a []int64) int64 { return line(t, a, '\n', a[2]) })
	def("getdelim __getdelim", func(t *thread, a []int64) int64 { return line(t, a, byte(a[2]), a[3]) })
	def("fopen fopen64", func(t *thread, a []int64) int64 {
		s := t.fopen(t.m.name(ptr(a[0])), t.m.name(ptr(a[1])))
		if s == nil {
			return 0
		}
		return t.newStream(s)
	})
	def("fdopen", func(t *thread, a []int64) int64 {
		flags, ok := openFlags(t.m.name(ptr(a[1])))
		if _, err := t.m.os.File(int(int32(a[0]))); err != nil || !ok {
			t.fail(pick(ok, syscall.EBADF, syscall.EINVAL))
			return 0
		}
		return t.newStream(&stream{fd: int(int32(a[0])), r: flags&3 != unix.OWronly, w: flags&3 != unix.ORdonly})
	})
	def("freopen", func(t *thread, a []int64) int64 {
		old := t.stream(a[2])
		t.flush(old)
		if a[0] == 0 {
			return a[2]
		}
		s := t.fopen(t.m.name(ptr(a[0])), t.m.name(ptr(a[1])))
		if s == nil {
			return 0
		}
		_ = t.m.os.Dup2(s.fd, old.fd, true)
		_ = t.m.os.Close(s.fd)
		s.fd = old.fd
		*old = *s
		return a[2]
	})
	def("tmpfile", func(t *thread, _ []int64) int64 {
		name := "/tmp/tmpf" + strconv.FormatUint(t.m.seed.Uint64(), 36)[:6]
		s := t.fopen(name, "w+")
		if s == nil {
			return 0
		}
		_ = t.m.os.FS().Remove(name)
		return t.newStream(s)
	})
	def("fmemopen", func(t *thread, a []int64) int64 {
		mode := t.m.name(ptr(a[2]))
		s := &stream{fd: -1, memo: []byte{}, mem: ptr(a[0]), size: int(min(ptr(a[1]), 1<<47)), r: true, w: !strings.HasPrefix(mode, "r") || strings.Contains(mode, "+")}
		if a[0] != 0 && strings.HasPrefix(mode, "r") {
			s.memo, s.direct, s.full = nil, true, s.size
		}
		return t.newStream(s)
	})
	def("open_memstream", func(t *thread, a []int64) int64 {
		s := &stream{fd: -1, memo: []byte{}, w: true, bufp: ptr(a[0]), len: ptr(a[1])}
		t.m.s64(s.bufp, 0)
		t.memorise(s)
		return t.newStream(s)
	})
	def("fclose", func(t *thread, a []int64) int64 {
		s := t.stream(a[0])
		r := t.flush(s)
		t.dropStream(ptr(a[0]))
		if t.m.std[0] != ptr(a[0]) && t.m.std[1] != ptr(a[0]) && t.m.std[2] != ptr(a[0]) {
			t.m.free(ptr(a[0]))
		}
		if s.fd >= 0 {
			if t.check(0, t.m.os.Close(s.fd)) < 0 {
				return -1
			}
		}
		return r
	})
	def("fflush fflush_unlocked", func(t *thread, a []int64) int64 {
		if a[0] == 0 {
			t.flushEach()
			return 0
		}
		return t.flush(t.stream(a[0]))
	})
	def("feof feof_unlocked", func(t *thread, a []int64) int64 { s := t.stream(a[0]); return b2(s.eof && len(s.in) == 0) })
	def("ferror ferror_unlocked", func(t *thread, a []int64) int64 { return b2(t.stream(a[0]).bad) })
	def("clearerr", func(t *thread, a []int64) int64 { s := t.stream(a[0]); s.eof, s.bad = false, false; return 0 })
	def("fileno fileno_unlocked", func(t *thread, a []int64) int64 { return int64(t.stream(a[0]).fd) })
	def("setvbuf", func(t *thread, a []int64) int64 {
		s := t.stream(a[0])
		if s.mode = "fln"[a[2]&3%3]; a[3] > 0 {
			s.size = int(min(a[3], 1<<20))
		} else {
			s.size = 4096
		}
		return 0
	})
	def("setbuf", func(t *thread, a []int64) int64 {
		if s := t.stream(a[0]); a[1] == 0 {
			s.mode = 'n'
		}
		return 0
	})
	def("setlinebuf", func(t *thread, a []int64) int64 { s := t.stream(a[0]); s.mode, s.size = 'l', 1024; return 0 })
	seek := func(t *thread, a []int64) int64 {
		s := t.stream(a[0])
		t.flush(s)
		off, how := a[1], int(int32(a[2]))
		if s.eof = false; s.memo != nil || s.direct {
			end := pick(s.direct, s.size, len(s.memo))
			at := int(off) + pick(how == 1, s.at-len(s.in), pick(how == 2, end, 0))
			s.at, s.in = max(0, min(at, end)), nil
			return 0
		}
		if how == 1 {
			off -= int64(len(s.in))
		}
		s.in = nil
		_, err := t.m.os.Seek(s.fd, off, how)
		return t.check(0, err)
	}
	def("fseek fseeko", seek)
	def("rewind", func(t *thread, a []int64) int64 { seek(t, []int64{a[0], 0, 0}); t.stream(a[0]).bad = false; return 0 })
	def("ftell ftello", func(t *thread, a []int64) int64 {
		s := t.stream(a[0])
		if s.memo != nil || s.direct {
			return int64(s.at - len(s.in))
		}
		n, err := t.m.os.Seek(s.fd, 0, 1)
		return t.check(n-int64(len(s.in))+int64(len(s.out)), err)
	})
	def("fgetpos", func(t *thread, a []int64) int64 {
		s := t.stream(a[0])
		n, err := t.m.os.Seek(s.fd, 0, 1)
		if t.check(0, err) < 0 {
			return -1
		}
		t.m.s64(ptr(a[1]), uint64(n-int64(len(s.in))+int64(len(s.out))))
		return 0
	})
	def("fsetpos", func(t *thread, a []int64) int64 {
		return seek(t, []int64{a[0], int64(t.m.l64(ptr(a[1]))), 0})
	})
	def("flockfile funlockfile", func(*thread, []int64) int64 { return 0 })
	def("popen", func(t *thread, a []int64) int64 {
		m := t.m
		mode := m.name(ptr(a[1]))
		what, env := m.arg(ptr(a[0])), m.environ()
		if tooMany(env, []string{what}) {
			t.fail(syscall.E2BIG)
			return 0
		}
		r, w, err := m.os.Pipe()
		if t.check(0, err) < 0 {
			return 0
		}
		ours, theirs, fd := r, w, 1
		if strings.HasPrefix(mode, "w") {
			ours, theirs, fd = w, r, 0
		}
		fds := map[int]int{0: 0, 1: 1, 2: 2, fd: theirs}
		pid, err := m.os.Start(unix.Program{File: "/bin/sh", Argv: []string{"sh", "-c", what}, Env: env, Fds: fds})
		_ = m.os.Close(theirs)
		if err != nil {
			_ = m.os.Close(ours)
			t.check(0, err)
			return 0
		}
		return t.newStream(&stream{fd: ours, r: fd == 1, w: fd == 0, pid: pid})
	})
	def("pclose", func(t *thread, a []int64) int64 {
		s := t.stream(a[0])
		t.flush(s)
		t.dropStream(ptr(a[0]))
		_ = t.m.os.Close(s.fd)
		var st, sig int
		var err error
		t.away(func() { _, st, sig, err = t.m.os.Wait(s.pid, false) })
		if t.check(0, err) < 0 {
			return -1
		}
		return int64(st)<<8 | int64(sig)
	})
	def("remove", func(t *thread, a []int64) int64 { return t.check(0, t.m.os.FS().Remove(t.path(a[0]))) })
	def("__std", func(t *thread, a []int64) int64 {
		m := t.m
		p := m.alloc(552)
		m.streams[p] = &stream{fd: int(a[0]), r: a[0] == 0, w: a[0] > 0, mode: pick[byte](a[0] == 2, 'n', 0)}
		m.std[a[0]] = p
		return int64(p)
	})
	def("__std_at", func(t *thread, a []int64) int64 { t.m.stdVar[a[0]] = ptr(a[1]); return 0 })
}

// stdNow is what stdin, stdout or stderr is at the moment: programs may put another in its place.
func (m *machine) stdNow(fd int) uint64 { return m.l64(m.stdVar[fd]) }

// path is a file name of the program as the file system takes it.
func (t *thread) path(p int64) string {
	s := t.m.name(ptr(p))
	if s == "" {
		return "/proc/self/nothing\x00"
	}
	return t.m.os.Path(s)
}

func isLink(i fs.FileMode) bool { return i&fs.ModeSymlink != 0 }

// scan is what scanf does.
func (t *thread) scan(s *stream, format, args int64) int64 {
	m := t.m
	f := m.str(ptr(format))
	at := ptr(args)
	next := func() uint64 { v := m.l64(at); at += 8; return v }
	peek := func() int {
		if len(s.in) == 0 && !t.more(s) {
			return -1
		}
		return int(s.in[0])
	}
	read := 0
	take := func() byte {
		if read++; read%pageSize == 0 {
			m.work(4 * pageSize)
		}
		c := s.in[0]
		s.in = s.in[1:]
		return c
	}
	blank := func(c int) bool { return c == ' ' || c >= 9 && c <= 13 }
	skip := func() {
		for blank(peek()) {
			take()
		}
	}
	done := int64(0)
	end := func() int64 {
		if done == 0 && peek() < 0 {
			return -1
		}
		return done
	}
	for i := 0; i < len(f); i++ {
		if blank(int(f[i])) {
			skip()
			continue
		}
		if f[i] != '%' {
			if peek() != int(f[i]) {
				return end()
			}
			take()
			continue
		}
		if i++; i >= len(f) {
			break
		}
		drop := f[i] == '*'
		if drop {
			i++
		}
		width := 0
		for ; i < len(f) && digit(f[i]); i++ {
			width = min(width*10+int(f[i]-'0'), 1<<24)
		}
		from := i
		for ; i < len(f) && strings.IndexByte("hlLqjztm", f[i]) >= 0; i++ {
		}
		if i >= len(f) {
			break
		}
		c, size := f[i], f[from:i]
		if c != 'c' && c != '[' && c != 'n' {
			skip()
		}
		most := width
		if most == 0 {
			most = 1 << 24
		}
		m.work(256)
		w := m.build()
		word := func(ok func(c byte) bool) {
			for len(w.b) < most {
				p := peek()
				if p < 0 || !ok(byte(p)) {
					break
				}
				w.byte(take())
			}
		}
		text := func(z bool) {
			if drop {
				return
			}
			p := next()
			if strings.Contains(size, "m") {
				q := m.alloc(uint64(len(w.b)) + 1)
				m.s64(p, q)
				p = q
			}
			if z {
				w.byte(0)
			}
			m.write(p, w.b)
			done++
		}
		switch c {
		case '%':
			if peek() != '%' {
				return end()
			}
			take()
		case 'n':
			if !drop {
				m.store(next(), 4, uint64(read))
			}
		case 'c':
			if most = max(width, 1); true {
				word(func(byte) bool { return true })
			}
			if len(w.b) < most {
				return end()
			}
			text(false)
		case 's':
			word(func(c byte) bool { return !blank(int(c)) })
			if len(w.b) == 0 {
				return end()
			}
			text(true)
		case '[':
			i++
			not := i < len(f) && f[i] == '^'
			if not {
				i++
			}
			j := i
			if j < len(f) && f[j] == ']' {
				j++
			}
			for j < len(f) && f[j] != ']' {
				j++
			}
			set := [256]bool{}
			for k := i; k < j; k++ {
				if k+2 < j && f[k+1] == '-' {
					for c := int(f[k]); c <= int(f[k+2]); c++ {
						set[c] = true
					}
					k += 2
				} else {
					set[f[k]] = true
				}
			}
			i = j
			word(func(c byte) bool { return set[c] != not })
			if len(w.b) == 0 {
				return end()
			}
			text(true)
		case 'd', 'i', 'u', 'x', 'X', 'o', 'p':
			base := map[byte]int{'d': 10, 'u': 10, 'i': 0, 'x': 16, 'X': 16, 'p': 16, 'o': 8}[c]
			if p := peek(); p == '-' || p == '+' {
				w.byte(take())
			}
			n := 0
			if peek() == '0' && (base == 0 || base == 16) && len(w.b) < most {
				w.byte(take())
				if n = 1; peek()|0x20 == 'x' && len(w.b) < most {
					take()
					if base, n = 16, 0; true {
						w.b = w.b[:len(w.b)-1]
					}
				} else if base == 0 {
					base = 8
				}
			}
			if base == 0 {
				base = 10
			}
			k := len(w.b)
			word(func(c byte) bool {
				d := strings.IndexByte("0123456789abcdef", lower(c))
				return d >= 0 && d < base
			})
			if len(w.b) == k && n == 0 {
				return end()
			}
			v := digits(w.b, base)
			if !drop {
				k := map[string]uint64{"": 4, "h": 2, "hh": 1}[size]
				if k == 0 || c == 'p' {
					k = 8
				}
				m.store(next(), k, uint64(v))
				done++
			}
		case 'f', 'e', 'g', 'E', 'G', 'F', 'a':
			seen := false
			word(func(c byte) bool {
				if len(w.b) == 0 && (c == '-' || c == '+') || digit(c) || c == '.' {
					return true
				}
				if lower(c) == 'e' && !seen && len(w.b) > 0 {
					seen = true
					return true
				}
				if (c == '-' || c == '+') && lower(w.b[len(w.b)-1]) == 'e' {
					return true
				}
				return strings.IndexByte("infaty", lower(c)) >= 0 && !seen && (len(w.b) == 0 || !digit(w.b[len(w.b)-1]) && w.b[len(w.b)-1] != '.')
			})
			v, n := realAt(w.str())
			if n == 0 {
				return end()
			}
			if !drop {
				if p := next(); strings.Contains(size, "l") || size == "L" {
					m.s64(p, uint64(realBits(v, doubleT)))
				} else {
					m.store(p, 4, uint64(realBits(v, floatT)))
				}
				done++
			}
		default:
			return done
		}
	}
	return done
}
