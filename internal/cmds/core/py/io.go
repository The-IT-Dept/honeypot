package py

import (
	"bytes"
	"runtime"
	"strings"
	"syscall"

	"github.com/the-it-dept/honeypot/internal/cmds/core/unix"
)

// This file is the module _io: files as raw descriptors, with a buffer, and as text.

const (
	bufSize = 8192
	blkSize = 4096 // of a file or a pipe, as stat has it: what open buffers
)

type (
	fileIO struct {
		fd       int
		name     Value
		r, w     bool
		app      bool
		made     bool // mode x
		keep     bool // the descriptor stays open
		plain    bool // it is a file on disk, or looks like one
		closed   bool
		seekable int8 // 0 is not known yet
		mind     runtime.Cleanup
	}
	buffered struct {
		late   int // how much at the end of out a text stream above has not let go of yet
		typ    *Type
		raw    Value
		file   *fileIO // raw, if it is one
		r, w   bool
		in     []byte
		out    []byte
		size   int
		closed bool
		freed  bool
	}
	bytesIO struct {
		b      []byte
		at     int
		closed bool
	}
	stringIO struct {
		s      []rune
		at     int
		nl     Value
		closed bool
	}
	textIO struct {
		buf     Value
		b       *buffered
		enc     string
		errs    string
		nl      Value // None, "", "\n", "\r" or "\r\n"
		line    bool
		through bool
		mode    Value
		in      string // read, but not handed out yet
		raw     string // bytes that are not a whole character yet
		eof     bool
		freed   bool
		cr      bool // the last chunk ended with \r
		seen    int8
	}
	newlines struct { // IncrementalNewlineDecoder
		dec  Value
		all  bool
		cr   bool
		seen int8
	}
)

var (
	ioBaseT  = newType("_io._IOBase")
	rawBaseT = newType("_io._RawIOBase", ioBaseT)
	bufBaseT = newType("_io._BufferedIOBase", ioBaseT)
	txtBaseT = newType("_io._TextIOBase", ioBaseT)
	fileIOT  = holding("_io.FileIO", rawBaseT)
	bufRT    = holding("_io.BufferedReader", bufBaseT)
	bufWT    = holding("_io.BufferedWriter", bufBaseT)
	bufXT    = holding("_io.BufferedRandom", bufBaseT)
	bufPairT = newType("_io.BufferedRWPair", bufBaseT)
	bytesIOT = holding("_io.BytesIO", bufBaseT)
	strIOT   = holding("_io.StringIO", txtBaseT)
	textIOT  = holding("_io.TextIOWrapper", txtBaseT)
	nlDecT   = holding("_io.IncrementalNewlineDecoder")
	// UnsupportedOperation is io.UnsupportedOperation.
	UnsupportedOperation = func() *Type {
		c := newType("io.UnsupportedOperation", OSError)
		c.bases = append(c.bases, ValueError)
		c.mro = append(append([]*Type{c}, OSError), ValueError, ExceptionT, BaseException, objectT)
		return c
	}()
)

func (*fileIO) pyType() *Type     { return fileIOT }
func (b *buffered) pyType() *Type { return b.typ }
func (*bytesIO) pyType() *Type    { return bytesIOT }
func (*stringIO) pyType() *Type   { return strIOT }
func (*textIO) pyType() *Type     { return textIOT }
func (*newlines) pyType() *Type   { return nlDecT }

func (b *buffered) weight(w *weigher) int { w.add(b.raw); return cap(b.in) + cap(b.out) + 64 }
func (b *bytesIO) weight(*weigher) int    { return cap(b.b) + 64 }
func (s *stringIO) weight(*weigher) int   { return 4*cap(s.s) + 64 }
func (x *textIO) weight(w *weigher) int   { w.add(x.buf); return len(x.in) + len(x.raw) + 160 }

// fsText is the text of a path: a str, bytes, or what has __fspath__.
func (t *Thread) fsText(v Value) string {
	switch x := base(v).(type) {
	case string:
		return x
	case Bytes:
		return t.decode(string(x), "utf-8", "surrogateescape")
	}
	f := t.special(v, "__fspath__")
	if f == nil {
		t.raise(TypeError, "expected str, bytes or os.PathLike object, not %s", t.typeName(v))
	}
	r := t.callSpecial(f, v)
	switch x := base(r).(type) {
	case string:
		return x
	case Bytes:
		return t.decode(string(x), "utf-8", "surrogateescape")
	}
	t.raise(TypeError, "expected %s.__fspath__() to return str or bytes, not %s", t.typeName(v), t.typeName(r))
	return ""
}

// diskPath is the name of a file. The kernel takes none that is longer, so nobody need clean and split megabytes.
func (t *Thread) diskPath(v Value) string {
	s := t.osText(v)
	if len(s) > 4095 {
		t.throw(osError(36, v))
	}
	return s
}

// osText is fsText as the machine has it: names that are not UTF-8 are bytes.
func (t *Thread) osText(v Value) string {
	s := t.fsText(v)
	if strings.IndexByte(s, 0) >= 0 {
		t.raise(ValueError, "embedded null byte")
	}
	return t.encode(s, "utf-8", "surrogateescape")
}

func (t *Thread) closedFile() { t.raise(ValueError, "I/O operation on closed file.") }

func (t *Thread) unsupported(what string) { t.raise(UnsupportedOperation, "%s", what) }

// openMode reads what the second argument of open says.
func (t *Thread) fileMode(mode string) (f *fileIO, flags int) {
	f = &fileIO{keep: false}
	n, plus := 0, false
	for _, c := range mode {
		switch c {
		case 'r':
			n++
			f.r = true
		case 'w':
			n++
			f.w = true
			flags |= unix.OCreat | unix.OTrunc
		case 'a':
			n++
			f.w, f.app = true, true
			flags |= unix.OCreat | unix.OAppend
		case 'x':
			n++
			f.w, f.made = true, true
			flags |= unix.OCreat | unix.OExcl
		case '+':
			if plus {
				n = 9
			}
			plus = true
		case 'b':
		default:
			t.raise(ValueError, "invalid mode: %s", mode)
		}
		if t.quiet(); n > 1 {
			break
		}
	}
	if n != 1 {
		t.raise(ValueError, "Must have exactly one of create/read/write/append mode and at most one plus")
	}
	if plus {
		f.r, f.w = true, true
	}
	switch {
	case f.r && f.w:
		flags |= unix.ORdwr
	case f.w:
		flags |= unix.OWronly
	}
	return f, flags
}

func (t *Thread) openFile(name Value, mode string, closefd bool, opener Value) *fileIO {
	f, flags := t.fileMode(mode)
	f.name, f.keep = name, !closefd
	defer func() {
		if !f.keep && f.fd > 2 {
			f.mind = loose(t.in.os, f, f.fd)
		}
	}()
	os := t.in.os
	if n := t.intOf(name); n != nil && !t.isA(name, boolT) {
		f.fd = int(t.index(name))
		if f.fd < 0 {
			t.raise(ValueError, "negative file descriptor")
		}
		i, err := os.Stat(f.fd)
		t.check(err, name)
		if i.Mode.IsDir() {
			t.throw(osError(21, name))
		}
		f.plain = i.Mode.IsRegular()
		return f
	}
	if !closefd {
		t.raise(ValueError, "Cannot use closefd=False with file name")
	}
	if opener != nil && opener != None {
		fd := t.call(opener, []Value{name, int64(flags | unix.OCloexec)}, nil)
		if f.fd = int(t.index(fd)); f.fd < 0 {
			t.raise(ValueError, "opener returned %d", f.fd)
		}
		return f
	}
	p := t.diskPath(name)
	t.spare()
	var err error
	t.away(func() { f.fd, err = os.Open(p, flags, 0o666) })
	t.check(err, name)
	i, err := os.Stat(f.fd)
	if err == nil && i.Mode.IsDir() {
		_ = os.Close(f.fd)
		f.keep = true
		t.throw(osError(21, name))
	}
	if f.plain = err == nil && i.Mode.IsRegular(); f.plain && f.app {
		_, _ = os.Seek(f.fd, 0, 2)
	}
	return f
}

func (f *fileIO) open(t *Thread) {
	if f.closed {
		t.closedFile()
	}
}

func (f *fileIO) read(t *Thread, n int) []byte {
	f.open(t)
	if !f.r {
		t.unsupported("File not open for reading")
	}
	n = min(n, 1<<20)
	t.charge(n)
	var b []byte
	var err error
	fd := f.fd // which another thread may close meanwhile
	for {
		if f.plain {
			b, err = t.in.os.Read(fd, n)
		} else {
			t.away(func() { b, err = t.in.os.Read(fd, n) })
		}
		if err != syscall.EINTR { //nolint:errorlint // of unix, which does not wrap
			break
		}
		t.runSignals()
	}
	if err == syscall.EAGAIN { //nolint:errorlint // the same
		return nil
	}
	t.check(err)
	if b == nil {
		b = []byte{}
	}
	return b
}

// inPieces has write send b, of which another thread may change what is still to come: it gets a copy, a piece at a time. No
// datagram is as long as a piece, and so none is cut.
func (t *Thread) inPieces(b []byte, write func(p []byte) (int, error)) (n int, err error) {
	p := t.together(b[:min(len(b), 1<<18)])
	for {
		k, err := write(p)
		if n, b = n+k, b[k:]; err != nil && n == 0 {
			return 0, err
		} else if err != nil || k < len(p) || len(b) == 0 {
			return n, nil //nolint:nilerr // the next write tells of it
		}
		p = p[:copy(p, b)]
	}
}

func (f *fileIO) write(t *Thread, b []byte) int {
	f.open(t)
	if !f.w {
		t.unsupported("File not open for writing")
	}
	var n int
	var err error
	if f.plain {
		n, err = t.in.os.Write(f.fd, b)
	} else {
		fd := f.fd // which another thread may close meanwhile
		n, err = t.inPieces(b, func(p []byte) (k int, err error) {
			t.away(func() { k, err = t.in.os.Write(fd, p) })
			return k, err
		})
	}
	t.check(err)
	return n
}

func (f *fileIO) seek(t *Thread, off int64, whence int) int64 {
	f.open(t)
	n, err := t.in.os.Seek(f.fd, off, whence)
	t.check(err)
	return n
}

func (f *fileIO) canSeek(t *Thread) bool {
	if f.seekable == 0 {
		f.seekable = 1
		if _, err := t.in.os.Seek(f.fd, 0, 1); err != nil {
			f.seekable = -1
		}
	}
	return f.seekable > 0
}

func (f *fileIO) close(t *Thread) {
	if f.closed {
		return
	}
	f.closed = true
	if !f.keep {
		f.mind.Stop()
		t.check(t.in.os.Close(f.fd))
	}
}

func (f *fileIO) mode() string {
	switch {
	case f.made && f.r:
		return "xb+"
	case f.made:
		return "xb"
	case f.app && f.r:
		return "ab+"
	case f.app:
		return "ab"
	case f.r && f.w:
		return "rb+"
	case f.r:
		return "rb"
	}
	return "wb"
}

// readRaw reads once from what is below a buffer. nil is for nothing yet, empty for the end.
func (b *buffered) readRaw(t *Thread, n int) []byte {
	if b.file != nil {
		return b.file.read(t, n)
	}
	a := &ByteArray{b: t.zeros(n)}
	v := t.method(b.raw, "readinto", a)
	if v == None {
		return nil
	}
	k := int(t.index(v))
	if k < 0 || k > n {
		t.raise(OSError, "raw readinto() returned invalid length %d (should have been between 0 and %d)", k, n)
	}
	return a.b[:k]
}

func (b *buffered) check(t *Thread) {
	if b.freed {
		t.raise(ValueError, "raw stream has been detached")
	}
	if b.isClosed(t) {
		t.closedFile()
	}
}

func (b *buffered) isClosed(t *Thread) bool {
	if b.file != nil {
		return b.file.closed
	}
	return b.closed || t.truth(t.getattr(b.raw, "closed"))
}

func (b *buffered) flush(t *Thread) {
	for len(b.out) > 0 {
		var n int
		if b.file != nil {
			n = b.file.write(t, b.out)
		} else {
			v := t.method(b.raw, "write", Bytes(t.copied(b.out)))
			if v == None {
				t.throw(newExc(BlockingIOError, int64(11), "write could not complete without blocking", int64(0)))
			}
			n = int(t.index(v))
		}
		if n <= 0 {
			break
		}
		b.out = b.out[min(n, len(b.out)):]
	}
	b.out, b.late = nil, 0
	delete(t.in.dirty, b)
}

func (b *buffered) write(t *Thread, p []byte) {
	if !b.w {
		t.unsupported("write")
	}
	if len(b.in) > 0 { // the place in the file is where the program thinks it is
		b.rawSeek(t, -int64(len(b.in)), 1)
		b.in = nil
	}
	late := t.together(b.out[len(b.out)-min(b.late, len(b.out)):]) // it may have been written meanwhile
	b.out = b.out[:len(b.out)-len(late)]
	b.put(t, p)
	b.out, b.late = push(t, b.out, late...), len(late)
	if b.file != nil && b.file.plain {
		t.in.dirty[b] = true
	}
}

// put adds to what is to be written. As in CPython, what does not fit any more has what was there written first.
func (b *buffered) put(t *Thread, p []byte) {
	b.late = 0
	if len(b.out)+len(p) > b.size {
		b.flush(t)
		if len(p) > b.size {
			b.out = p
			b.flush(t)
			return
		}
	}
	b.out = push(t, b.out, p...)
}

// text adds what was printed, of which the text stream above keeps up to a buffer's length to itself: a program whose
// output goes into a pipe has it cut at these places.
func (b *buffered) text(t *Thread, p []byte) {
	n := b.late + len(p)
	b.out = push(t, b.out, p...)
	if b.late = n; n >= bufSize {
		b.settle(t)
	}
	if b.file != nil && b.file.plain {
		t.in.dirty[b] = true
	}
}

func (b *buffered) settle(t *Thread) {
	if b.late > 0 {
		p := t.together(b.out[len(b.out)-b.late:])
		b.out = b.out[:len(b.out)-b.late]
		b.put(t, p)
	}
}

func (b *buffered) rawSeek(t *Thread, off int64, whence int) int64 {
	if b.file != nil {
		return b.file.seek(t, off, whence)
	}
	return t.index(t.method(b.raw, "seek", off, int64(whence)))
}

// read reads n bytes, or all with a negative n. nil is for nothing yet.
func (b *buffered) read(t *Thread, n int) []byte {
	if !b.r {
		t.unsupported("read")
	}
	if len(b.out) > 0 {
		b.flush(t)
	}
	if n >= 0 && n <= len(b.in) {
		r := b.in[:n:n]
		b.in = b.in[n:]
		return r
	}
	out := t.together(b.in)
	b.in = nil
	some := len(out) > 0
	for n < 0 || len(out) < n {
		want := 64 << 10
		if n >= 0 {
			want = max(n-len(out), b.size)
		}
		want = min(want, 1<<20)
		if b.file == nil {
			want = min(want, 64<<10) // a connection gives a little at a time, however much is asked for
		}
		p := b.readRaw(t, want)
		if p == nil && !some {
			return nil
		}
		if len(p) == 0 {
			break
		}
		some = true
		if len(out)+len(p) > maxText {
			t.raise(MemoryError, "")
		}
		if out = push(t, out, p...); b.file != nil {
			t.dropped(want) // a pipe gives 64 KB for each megabyte asked for
		}
	}
	if n >= 0 && len(out) > n {
		b.in = t.together(out[n:])
		out = out[:n]
	}
	if out == nil {
		out = []byte{}
	}
	return out
}

// read1 reads at most n bytes with one call at most.
func (b *buffered) read1(t *Thread, n int) []byte {
	if !b.r {
		t.unsupported("read")
	}
	if len(b.out) > 0 {
		b.flush(t)
	}
	if n < 0 {
		n = b.size
	}
	if len(b.in) == 0 && n > 0 {
		b.in = b.readRaw(t, max(b.size, min(n, 1<<20)))
	}
	n = min(n, len(b.in))
	r := b.in[:n:n]
	b.in = b.in[n:]
	return r
}

func (b *buffered) readLine(t *Thread, limit int) []byte {
	if !b.r {
		t.unsupported("read")
	}
	if len(b.out) > 0 {
		b.flush(t)
	}
	var out []byte
	for {
		i := bytes.IndexByte(b.in, '\n') + 1
		if i == 0 {
			i = len(b.in)
		}
		if limit >= 0 {
			i = min(i, limit-len(out))
		}
		out = push(t, out, b.in[:i]...)
		b.in = b.in[i:]
		if limit >= 0 && len(out) >= limit || len(out) > 0 && out[len(out)-1] == '\n' {
			return out
		}
		if b.in = b.readRaw(t, b.size); len(b.in) == 0 {
			return out
		}
		if len(out) > maxText {
			t.raise(MemoryError, "")
		}
	}
}

func (b *buffered) seek(t *Thread, off int64, whence int) int64 {
	b.flush(t)
	if whence == 1 {
		off -= int64(len(b.in))
	}
	b.in = nil
	return b.rawSeek(t, off, whence)
}

func (b *buffered) tell(t *Thread) int64 {
	return b.rawSeek(t, 0, 1) - int64(len(b.in)) + int64(len(b.out))
}

func (b *buffered) close(t *Thread) {
	if b.raw == nil || b.isClosed(t) {
		return
	}
	defer func() {
		b.closed = true
		delete(t.in.dirty, b)
		if b.file != nil {
			b.file.close(t)
		} else {
			t.method(b.raw, "close")
		}
	}()
	b.flush(t)
}

// sync writes out what files still hold. A program that lets go of a file without closing it finds it whole at once
// where objects are counted, so anything that might look does this first.
func (t *Thread) sync() {
	for b := range t.in.dirty {
		b.flush(t)
	}
}

func (t *Thread) buffer(raw Value, r, w bool, size int) *buffered {
	b := &buffered{raw: raw, r: r, w: w, size: size}
	b.file, _ = raw.(*fileIO)
	switch b.typ = bufXT; {
	case !w:
		b.typ = bufRT
	case !r:
		b.typ = bufWT
	}
	return b
}

func (x *textIO) isClosed(t *Thread) bool {
	if x.b != nil {
		return x.b.isClosed(t)
	}
	return t.truth(t.getattr(x.buf, "closed"))
}

func (x *textIO) check(t *Thread) {
	if x.freed {
		t.raise(ValueError, "underlying buffer has been detached")
	}
	if x.isClosed(t) {
		t.closedFile()
	}
}

func (x *textIO) write(t *Thread, s string) {
	x.check(t)
	if x.b != nil && !x.b.w {
		t.unsupported("not writable")
	}
	if nl, ok := x.nl.(string); ok && nl != "" && nl != "\n" {
		s = t.replaced(s, "\n", nl, -1)
	}
	b := []byte(nil)
	if codecName(x.enc) == "utf_8" && !strings.Contains(s, "\xed") {
		b = t.octets(s)
	} else {
		b = t.octets(t.encode(s, x.enc, x.errs))
	}
	x.in, x.raw = "", ""
	if x.b == nil {
		t.method(x.buf, "write", Bytes(t.copied(b)))
		if x.line && strings.ContainsAny(s, "\n\r") {
			t.method(x.buf, "flush")
		}
		return
	}
	if len(x.b.in) > 0 {
		x.b.write(t, b)
	} else {
		x.b.text(t, b)
	}
	if x.through || x.line && strings.ContainsAny(s, "\n\r") {
		x.b.flush(t)
	}
}

func (x *textIO) flush(t *Thread) {
	x.check(t)
	if x.b != nil {
		x.b.check(t)
		x.b.flush(t)
		return
	}
	t.method(x.buf, "flush")
}

// newlinesOf turns the ends of lines into \n and remembers what they were.
func (t *Thread) newlinesOf(s string, seen *int8) string {
	if strings.IndexByte(s, '\r') < 0 {
		if strings.IndexByte(s, '\n') >= 0 {
			*seen |= 2
		}
		return s
	}
	n := t.countOf(s, "\r\n")
	if n > 0 {
		*seen |= 4
		if strings.Count(s, "\n") > n {
			*seen |= 2
		}
		s = t.replaced(s, "\r\n", "\n", -1)
	} else if strings.IndexByte(s, '\n') >= 0 {
		*seen |= 2
	}
	if strings.IndexByte(s, '\r') >= 0 {
		*seen |= 1
		s = t.replaced(s, "\r", "\n", -1)
	}
	return s
}

func seenLines(n int8) Value {
	l := make([]Value, 0, 3)
	for i, s := range []string{"\r", "\n", "\r\n"} {
		if n&(1<<i) != 0 {
			l = append(l, s)
		}
	}
	switch len(l) {
	case 0:
		return None
	case 1:
		return l[0]
	}
	return &Tuple{l: l}
}

// more reads another chunk. It reports whether there was any.
func (x *textIO) more(t *Thread, all bool) bool {
	if x.eof && !all {
		x.eof = false // the terminal, or a file that grows, may have more
	}
	some := max(bufSize, min(len(x.in)/2, 1<<20)) // more of a long line, which is looked at again each time
	var p []byte
	switch {
	case x.b != nil:
		p = x.b.read1(t, some)
	case all:
		v := t.method(x.buf, "read")
		if v != None {
			p = t.bytesOf(v)
		}
	default:
		name := "read1"
		if t.attr(x.buf, name) == nil {
			name = "read"
		}
		v := t.method(x.buf, name, int64(some))
		if !t.isBytes(v) {
			t.raise(TypeError, "underlying %s() should have returned a bytes-like object, not '%s'", name, t.typeName(v))
		}
		p = t.bytesOf(v)
	}
	x.in = t.cat(x.in, x.decoded(t, t.copied(p), all || len(p) == 0))
	return len(p) > 0
}

// rest reads all that is left. It does so in pieces, so that nothing has to hold it three times over.
func (x *textIO) rest(t *Thread) string {
	if x.b == nil {
		x.more(t, true)
		s := x.in
		x.in = ""
		return s
	}
	const piece = 64 << 10
	all := &List{}
	t.root(all)
	making, roots := t.making, len(t.roots)
	for size, n := 0, piece; n == piece; {
		p := x.b.read(t, piece)
		if n = len(p); size+n > maxText {
			t.raise(MemoryError, "")
		}
		size += n
		all.l = t.push(all.l, t.copied(p))
		t.round(making, roots)
	}
	var parts []string
	for _, p := range all.l {
		parts = push(t, parts, p.(string))
	}
	src := t.cat(parts...)
	all.l = nil // before the text is made of it
	t.round(making, roots)
	t.charge(len(src))
	s := t.cat(x.in, x.decoded(t, src, true))
	x.in = ""
	return s
}

// decoded is src as text, but for what may be the start of something.
func (x *textIO) decoded(t *Thread, src string, final bool) string {
	src = t.cat(x.raw, src)
	s, n := t.decodeSome(src, x.enc, x.errs, final)
	x.raw = src[n:]
	if x.nl == None {
		if x.cr {
			s, x.cr = t.cat("\r", s), false
		}
		if !final && strings.HasSuffix(s, "\r") {
			s, x.cr = s[:len(s)-1], true
		}
		s = t.newlinesOf(s, &x.seen)
	}
	return s
}

func (x *textIO) readable(t *Thread) {
	x.check(t)
	if x.b != nil && !x.b.r {
		t.unsupported("not readable")
	}
	if x.b != nil && len(x.b.out) > 0 {
		x.b.flush(t)
	}
}

func (x *textIO) read(t *Thread, n int) string {
	x.readable(t)
	if n < 0 {
		return x.rest(t)
	}
	i, whole := t.first(x.in, n)
	for !whole && x.more(t, false) {
		i, whole = t.first(x.in, n)
	}
	s := x.in[:i]
	x.in = x.in[i:]
	return s
}

// first is where the first n characters of s end, and whether there are as many.
func (t *Thread) first(s string, n int) (int, bool) {
	i := 0
	for ; n > 0 && i < len(s); n-- {
		if s[i] < 0x80 {
			i++
		} else {
			_, w := firstRune(s[i:])
			i += w
		}
		if n&4095 == 0 {
			t.step(64)
		}
	}
	return i, n <= 0
}

// lineEnd finds the end of the first line, or -1.
func lineEnd(s string, nl Value) int {
	switch nl {
	case None, "\n":
		return strings.IndexByte(s, '\n') + 1
	case "":
		i := strings.IndexAny(s, "\r\n") + 1
		if i > 0 && s[i-1] == '\r' {
			if i == len(s) {
				return 0 // there may be a \n
			}
			if s[i] == '\n' {
				i++
			}
		}
		return i
	}
	end := nl.(string)
	if i := strings.Index(s, end); i >= 0 {
		return i + len(end)
	}
	return 0
}

func (x *textIO) readLine(t *Thread, limit int) string {
	x.readable(t)
	i := lineEnd(x.in, x.nl)
	for i == 0 {
		if limit >= 0 {
			if _, enough := t.first(x.in, limit); enough {
				break
			}
		}
		if !x.more(t, false) {
			if i = lineEnd(x.in, x.nl); i == 0 { // that was the last, also if it ends with a \r
				i = len(x.in)
			}
			break
		}
		i = lineEnd(x.in, x.nl)
	}
	if i == 0 || i > len(x.in) {
		i = len(x.in)
	}
	if limit >= 0 {
		i, _ = t.first(x.in[:i], limit)
	}
	s := x.in[:i]
	x.in = x.in[i:]
	return s
}

// sizeArg is a size that may be None or left out, which are -1.
func (t *Thread) sizeArg(v Value) int {
	if v == nil || v == None {
		return -1
	}
	if t.intOf(v) == nil {
		t.raise(TypeError, "argument should be integer or None, not '%s'", t.typeName(v))
	}
	return int(max(min(t.index(v), 1<<40), -1))
}

func (t *Thread) orBytes(b []byte) Value {
	if b == nil {
		return None
	}
	return Bytes(t.copied(b))
}

func (t *Thread) openText(name Value, mode string, buffering int, enc, errs, nl Value, closefd bool, opener Value) Value {
	text, binary := strings.Contains(mode, "t"), strings.Contains(mode, "b")
	for i, c := range mode {
		if !strings.ContainsRune("rwaxbt+U", c) || strings.ContainsRune(mode[:i], c) {
			t.raise(ValueError, "invalid mode: '%s'", mode)
		}
	}
	switch {
	case strings.Contains(mode, "U"):
		t.raise(ValueError, "invalid mode: '%s'", mode)
	case text && binary:
		t.raise(ValueError, "can't have text and binary mode at once")
	case strings.Count(mode, "r")+strings.Count(mode, "w")+strings.Count(mode, "a")+strings.Count(mode, "x") != 1:
		t.raise(ValueError, "must have exactly one of create/read/write/append mode")
	case binary && enc != nil && enc != None:
		t.raise(ValueError, "binary mode doesn't take an encoding argument")
	case binary && errs != nil && errs != None:
		t.raise(ValueError, "binary mode doesn't take an errors argument")
	case binary && nl != nil && nl != None:
		t.raise(ValueError, "binary mode doesn't take a newline argument")
	}
	raw := t.replaced(t.replaced(mode, "b", "", -1), "t", "", -1)
	f := t.openFile(name, raw, closefd, opener)
	line := buffering == 1
	if !binary && buffering < 0 && t.in.os.Isatty(f.fd) {
		line = true
	}
	if buffering == 0 {
		if !binary {
			t.raise(ValueError, "can't have unbuffered text I/O")
		}
		return f
	}
	size := buffering
	if size <= 1 {
		size = blkSize
	}
	b := t.buffer(f, f.r, f.w, size)
	if binary {
		return b
	}
	x := t.wrapText(b, enc, errs, nl)
	x.line = line
	x.mode = mode
	return x
}

func (t *Thread) wrapText(buf, enc, errs, nl Value) *textIO {
	x := &textIO{buf: buf, enc: "UTF-8", errs: "strict", nl: orNone(nl), mode: nil}
	x.b, _ = base(buf).(*buffered)
	if enc != nil && enc != None {
		x.enc = t.wantStr(enc, "TextIOWrapper", 2)
		if x.enc == "locale" {
			x.enc = "UTF-8"
		} else if !isNativeCodec(codecName(x.enc)) {
			t.lookupCodec(x.enc)
		}
	}
	if errs != nil && errs != None {
		x.errs = t.wantStr(errs, "TextIOWrapper", 3)
	}
	if s, ok := x.nl.(string); x.nl != None && (!ok || s != "" && s != "\n" && s != "\r" && s != "\r\n") {
		t.raise(ValueError, "illegal newline value: %s", t.repr(x.nl))
	}
	return x
}

func isNativeCodec(s string) bool { return s == "utf_8" || s == "ascii" || s == "latin_1" }

func init() {
	stub := func(c *Type, names string) {
		for s := range strings.FieldsSeq(names) {
			c.defRaw(s, func(t *Thread, _ []Value, _ *Kw) Value { t.unsupported(s); return nil }).whole = true
		}
	}
	c := ioBaseT
	c.make = func(t *Thread, a []Value, _ *Kw) Value { return t.alloc(a[0].(*Type), nil) }
	stub(c, "seek truncate fileno detach")
	for _, s := range []string{"readable", "writable", "seekable", "isatty"} {
		c.def(s, "", func(t *Thread, a []Value) Value { t.openIO(a[0]); return false }).whole = true
	}
	c.attr("closed", func(_ *Thread, v Value) Value {
		if o, ok := v.(*Object); ok && o.dict != nil {
			_, ok := o.dict.Str("__IOBase_closed")
			return ok
		}
		return false
	})
	c.def("flush", "", func(t *Thread, a []Value) Value { t.openIO(a[0]); return None }).whole = true
	c.def("close", "", func(t *Thread, a []Value) Value {
		if t.truth(t.getattr(a[0], "closed")) {
			return None
		}
		if o, ok := a[0].(*Object); ok && o.dict != nil {
			defer o.dict.SetStr("__IOBase_closed", true)
		}
		t.method(a[0], "flush")
		return None
	}).whole = true
	c.def("tell", "", func(t *Thread, a []Value) Value { return t.method(a[0], "seek", int64(0), int64(1)) }).whole = true
	c.def("__enter__", "", func(t *Thread, a []Value) Value { t.openIO(a[0]); return a[0] }).whole = true
	c.def("__exit__", "*args", func(t *Thread, a []Value) Value { t.method(a[0], "close"); return None }).whole = true
	c.def("__iter__", "", func(t *Thread, a []Value) Value { t.openIO(a[0]); return a[0] }).whole = true
	c.def("__next__", "", func(t *Thread, a []Value) Value {
		v := t.method(a[0], "readline")
		if !t.truth(v) {
			t.throw(newExc(StopIteration))
		}
		return v
	}).whole = true
	for name, what := range map[string]string{"_checkClosed": "", "_checkReadable": "readable", "_checkWritable": "writable", "_checkSeekable": "seekable"} {
		c.def(name, "msg=", func(t *Thread, a []Value) Value {
			if what == "" {
				t.openIO(a[0])
			} else if !t.truth(t.method(a[0], what)) {
				t.unsupported(t.cat("File or stream is not ", what, "."))
			}
			return None
		}).whole = true
	}
	c.def("readline", "size=, /", func(t *Thread, a []Value) Value {
		n := t.sizeArg(a[1])
		h := t.holder(&ByteArray{})
		for x := h[0].(*ByteArray); ; {
			if n >= 0 && len(x.b) >= n {
				return Bytes(t.copied(x.b))
			}
			b := t.bytesOf(t.method(a[0], "read", int64(1)))
			if len(b) == 0 {
				return Bytes(t.copied(x.b))
			}
			if x.b = push(t, x.b, b...); b[len(b)-1] == '\n' {
				return Bytes(t.copied(x.b))
			}
		}
	}).whole = true
	c.def("readlines", "hint=, /", func(t *Thread, a []Value) Value {
		n, got := t.sizeArg(a[1]), 0
		out := &List{}
		t.root(out)
		t.each(a[0], func(v Value) bool {
			out.l = t.put(out.l, v)
			got += t.length(v)
			return n <= 0 || got < n
		})
		return out
	}).whole = true
	c.def("writelines", "lines, /", func(t *Thread, a []Value) Value {
		t.openIO(a[0])
		t.each(a[1], func(v Value) bool { t.method(a[0], "write", v); return true })
		return None
	}).whole = true

	c = rawBaseT
	stub(c, "readinto write")
	c.def("read", "size=, /", func(t *Thread, a []Value) Value {
		n := t.sizeArg(a[1])
		if n < 0 {
			return t.method(a[0], "readall")
		}
		b := &ByteArray{b: t.zeros(min(n, 1<<20))}
		v := t.method(a[0], "readinto", b)
		if v == None {
			return None
		}
		return Bytes(t.copied(b.b[:max(0, min(int(t.index(v)), len(b.b)))]))
	}).whole = true
	c.def("readall", "", func(t *Thread, a []Value) Value {
		var out []byte
		for {
			v := t.method(a[0], "read", int64(bufSize))
			if v == None && out == nil {
				return None
			}
			b := t.bytesOf(v)
			if len(b) == 0 {
				return Bytes(t.copied(out))
			}
			if len(out)+len(b) > maxText {
				t.raise(MemoryError, "")
			}
			out = push(t, out, b...)
		}
	}).whole = true

	c = bufBaseT
	stub(c, "read read1 write")
	for name, from := range map[string]string{"readinto": "read", "readinto1": "read1"} {
		c.def(name, "buffer, /", func(t *Thread, a []Value) Value {
			to := t.writable(a[1])
			v := t.method(a[0], from, int64(len(to.b)))
			if v == None {
				return None
			}
			return int64(to.put(t.bytesOf(v)))
		}).whole = true
	}
	stub(txtBaseT, "read readline write")
	for _, s := range []string{"encoding", "errors", "newlines"} {
		txtBaseT.attr(s, func(*Thread, Value) Value { return None })
	}

	fileMethods()
	bufferMethods()
	memoryMethods()
	textMethods()

	m := library("_io", nil)
	for _, c := range []*Type{ioBaseT, rawBaseT, bufBaseT, txtBaseT, fileIOT, bufRT, bufWT, bufXT, bufPairT, bytesIOT, strIOT, textIOT, nlDecT} {
		m.set(c.name, c)
	}
	m.set("UnsupportedOperation", UnsupportedOperation)
	m.set("BlockingIOError", BlockingIOError)
	m.set("DEFAULT_BUFFER_SIZE", int64(bufSize))
	m.fn("open", "file, mode=, buffering=, encoding=, errors=, newline=, closefd=, opener=", func(t *Thread, a []Value) Value {
		n := -1
		if a[2] != nil {
			n = int(t.index(a[2]))
		}
		if a[1] != nil {
			t.wantStr(a[1], "open", 2)
		}
		if t.intOf(a[0]) == nil {
			t.fsText(a[0])
		}
		t.sync()
		return t.openText(a[0], t.optStr(a[1], "r"), n, a[3], a[4], a[5], a[6] == nil || t.truth(a[6]), a[7])
	})
	m.fn("open_code", "path, /", func(t *Thread, a []Value) Value {
		return t.openText(a[0], "rb", -1, nil, nil, nil, true, nil)
	})
	m.fn("text_encoding", "encoding, stacklevel=, /", func(_ *Thread, a []Value) Value {
		if a[0] == None {
			return "locale"
		}
		return a[0]
	})
}

// openIO raises an exception if a file is closed.
func (t *Thread) openIO(v Value) {
	if t.truth(t.getattr(v, "closed")) {
		t.closedFile()
	}
}

// writable is what a buffer holds, to be written to.
func (t *Thread) writable(v Value) room {
	switch x := base(v).(type) {
	case *ByteArray:
		return room{b: x.b}
	case *memView:
		if !x.fixed {
			return room{x.b, x.common}
		}
	case *mapping:
		if x.far > 0 {
			t.raise(MemoryError, "")
		}
		return room{x.b, x.common}
	case buffer:
		return room{b: x.buffer()}
	}
	t.raise(TypeError, "argument must be read-write bytes-like object, not %s", t.typeName(v))
	return room{}
}

func fileMethods() {
	c := fileIOT
	c.make = func(t *Thread, a []Value, kw *Kw) Value {
		b := fn("FileIO", "cls, file, mode=, closefd=, opener=", nil).bind(t, a, kw, 1)
		return t.openFile(b[1], t.replaced(t.optStr(b[2], "r"), "b", "", -1), b[3] == nil || t.truth(b[3]), b[4])
	}
	self := func(t *Thread, v Value) *fileIO { f := v.(*fileIO); f.open(t); return f }
	c.def("read", "size=, /", func(t *Thread, a []Value) Value {
		f := self(t, a[0])
		if n := t.sizeArg(a[1]); n >= 0 {
			return t.orBytes(f.read(t, n))
		}
		return t.method(f, "readall")
	})
	c.def("readall", "", func(t *Thread, a []Value) Value {
		b := t.buffer(self(t, a[0]), true, false, bufSize)
		return t.orBytes(b.read(t, -1))
	})
	c.def("readinto", "buffer, /", func(t *Thread, a []Value) Value {
		to := t.writable(a[1])
		b := self(t, a[0]).read(t, len(to.b))
		if b == nil {
			return None
		}
		return int64(to.put(b))
	})
	c.def("write", "b, /", func(t *Thread, a []Value) Value { return int64(self(t, a[0]).write(t, t.bytesOf(a[1]))) })
	c.def("seek", "pos, whence=, /", func(t *Thread, a []Value) Value {
		w := 0
		if a[2] != nil {
			w = int(t.index(a[2]))
		}
		return self(t, a[0]).seek(t, t.index(a[1]), w)
	})
	c.def("tell", "", func(t *Thread, a []Value) Value { return self(t, a[0]).seek(t, 0, 1) })
	c.def("truncate", "size=, /", func(t *Thread, a []Value) Value {
		f := self(t, a[0])
		if a[1] == nil || a[1] == None {
			a[1] = f.seek(t, 0, 1)
		}
		t.check(t.in.os.Truncate(f.fd, t.index(a[1])))
		return a[1]
	})
	c.def("close", "", func(t *Thread, a []Value) Value { a[0].(*fileIO).close(t); return None })
	c.def("fileno", "", func(t *Thread, a []Value) Value { return int64(self(t, a[0]).fd) })
	c.def("isatty", "", func(t *Thread, a []Value) Value { return t.in.os.Isatty(self(t, a[0]).fd) })
	c.def("readable", "", func(t *Thread, a []Value) Value { return self(t, a[0]).r })
	c.def("writable", "", func(t *Thread, a []Value) Value { return self(t, a[0]).w })
	c.def("seekable", "", func(t *Thread, a []Value) Value { return self(t, a[0]).canSeek(t) })
	c.attr("closed", func(_ *Thread, v Value) Value { return v.(*fileIO).closed })
	c.attr("closefd", func(_ *Thread, v Value) Value { return !v.(*fileIO).keep })
	c.attr("mode", func(_ *Thread, v Value) Value { return v.(*fileIO).mode() })
	c.attr("name", func(_ *Thread, v Value) Value { return v.(*fileIO).name }).set = func(_ *Thread, o, v Value) { o.(*fileIO).name = v }
	c.def("__repr__", "", func(t *Thread, a []Value) Value {
		f := a[0].(*fileIO)
		if f.closed {
			return "<_io.FileIO [closed]>"
		}
		return t.cat("<_io.FileIO name=", t.repr(f.name), " mode='", f.mode(), "' closefd=", t.repr(!f.keep), ">")
	})
}

func bufferMethods() {
	mk := func(c *Type, name string, r, w bool) {
		c.make = func(*Thread, []Value, *Kw) Value { return &buffered{typ: c, freed: true} } // a class of the program's own may take other arguments
		c.def("__init__", "raw, buffer_size=", func(t *Thread, b []Value) Value {
			size := bufSize
			if b[2] != nil {
				if size = int(t.index(b[2])); size <= 0 {
					t.raise(ValueError, "buffer size must be strictly positive")
				}
			}
			if r && !w && !t.truth(t.method(b[1], "readable")) {
				t.unsupported("File or stream is not readable.")
			}
			if w && !r && !t.truth(t.method(b[1], "writable")) {
				t.unsupported("File or stream is not writable.")
			}
			*b[0].(*buffered) = *t.buffer(b[1], r, w, min(size, 1<<20))
			return None
		})
		self := func(t *Thread, v Value) *buffered { b := v.(*buffered); b.check(t); return b }
		c.def("read", "size=, /", func(t *Thread, a []Value) Value {
			n := t.sizeArg(a[1])
			return t.orBytes(self(t, a[0]).read(t, n))
		})
		c.def("read1", "size=, /", func(t *Thread, a []Value) Value {
			b := self(t, a[0]).read1(t, t.sizeArg(a[1]))
			return Bytes(t.copied(b))
		})
		c.def("peek", "size=, /", func(t *Thread, a []Value) Value {
			b := self(t, a[0])
			if len(b.in) == 0 {
				b.in = b.readRaw(t, b.size)
			}
			return Bytes(t.copied(b.in))
		})
		for _, s := range []string{"readinto", "readinto1"} {
			c.def(s, "buffer, /", func(t *Thread, a []Value) Value {
				to := t.writable(a[1])
				b := self(t, a[0])
				var p []byte
				if s == "readinto" {
					if p = b.read(t, len(to.b)); p == nil {
						return None
					}
				} else {
					p = b.read1(t, len(to.b))
				}
				return int64(to.put(p))
			})
		}
		c.def("readline", "size=, /", func(t *Thread, a []Value) Value {
			return Bytes(t.copied(self(t, a[0]).readLine(t, t.sizeArg(a[1]))))
		})
		c.def("__next__", "", func(t *Thread, a []Value) Value {
			b := self(t, a[0]).readLine(t, -1)
			if len(b) == 0 {
				t.throw(newExc(StopIteration))
			}
			return Bytes(t.copied(b))
		})
		c.def("write", "buffer, /", func(t *Thread, a []Value) Value {
			if _, ok := a[1].(string); ok {
				t.raise(TypeError, "a bytes-like object is required, not 'str'")
			}
			p := t.bytesOf(a[1])
			self(t, a[0]).write(t, p)
			return int64(len(p))
		})
		c.def("flush", "", func(t *Thread, a []Value) Value {
			b := self(t, a[0])
			if b.w {
				b.flush(t)
			}
			return None
		})
		c.def("seek", "target, whence=, /", func(t *Thread, a []Value) Value {
			n := 0
			if a[2] != nil {
				n = int(t.index(a[2]))
			}
			return self(t, a[0]).seek(t, t.index(a[1]), n)
		})
		c.def("tell", "", func(t *Thread, a []Value) Value { return self(t, a[0]).tell(t) })
		c.def("truncate", "pos=, /", func(t *Thread, a []Value) Value {
			b := self(t, a[0])
			b.flush(t)
			if a[1] == nil || a[1] == None {
				a[1] = b.tell(t)
			}
			return t.method(b.raw, "truncate", a[1])
		})
		c.def("close", "", func(t *Thread, a []Value) Value { a[0].(*buffered).close(t); return None })
		c.def("detach", "", func(t *Thread, a []Value) Value {
			b := self(t, a[0])
			b.flush(t)
			b.freed = true
			return b.raw
		})
		for _, s := range []string{"fileno", "isatty", "seekable", "readable", "writable"} {
			c.def(s, "", func(t *Thread, a []Value) Value {
				b := self(t, a[0])
				if s == "readable" && !b.r || s == "writable" && !b.w {
					return false
				}
				return t.method(b.raw, s)
			})
		}
		for _, s := range []string{"name", "mode"} {
			c.attr(s, func(t *Thread, v Value) Value { return t.getattr(v.(*buffered).raw, s) })
		}
		c.attr("raw", func(_ *Thread, v Value) Value { return v.(*buffered).raw })
		c.attr("closed", func(t *Thread, v Value) Value { return v.(*buffered).isClosed(t) })
		c.def("__repr__", "", func(t *Thread, a []Value) Value {
			if n := t.maybe(func() Value { return t.attr(a[0], "name") }); n != nil {
				return t.cat("<_io.", name, " name=", t.repr(n), ">")
			}
			return t.cat("<_io.", name, ">")
		})
	}
	mk(bufRT, "BufferedReader", true, false)
	mk(bufWT, "BufferedWriter", false, true)
	mk(bufXT, "BufferedRandom", true, true)

	c := bufPairT
	c.make = func(t *Thread, a []Value, _ *Kw) Value {
		if len(a) < 3 {
			t.raise(TypeError, "BufferedRWPair expected at least 2 arguments, got %d", len(a)-1)
		}
		o := t.alloc(a[0].(*Type), nil)
		o.dict.SetStr("reader", t.call(bufRT, a[1:2], nil))
		o.dict.SetStr("writer", t.call(bufWT, a[2:3], nil))
		return o
	}
	for _, s := range []string{"read", "read1", "readinto", "readline", "peek", "readable"} {
		c.defRaw(s, func(t *Thread, a []Value, kw *Kw) Value {
			return t.call(t.getattr(t.getattr(a[0], "reader"), s), a[1:], kw)
		}).whole = true
	}
	for _, s := range []string{"write", "flush", "writable"} {
		c.defRaw(s, func(t *Thread, a []Value, kw *Kw) Value {
			return t.call(t.getattr(t.getattr(a[0], "writer"), s), a[1:], kw)
		}).whole = true
	}
	c.def("close", "", func(t *Thread, a []Value) Value {
		t.method(t.getattr(a[0], "writer"), "close")
		t.method(t.getattr(a[0], "reader"), "close")
		return None
	}).whole = true
}

func memoryMethods() {
	c := bytesIOT
	c.make = func(*Thread, []Value, *Kw) Value { return &bytesIO{} }
	c.def("__init__", "initial_bytes=", func(t *Thread, a []Value) Value {
		x := a[0].(*bytesIO)
		x.b, x.at = nil, 0
		if a[1] != nil && a[1] != None {
			x.b = t.together(t.bytesOf(a[1]))
			t.charge(len(x.b))
		}
		return None
	})
	self := func(t *Thread, v Value) *bytesIO {
		x := v.(*bytesIO)
		if x.closed {
			t.closedFile()
		}
		return x
	}
	take := func(x *bytesIO, n int) []byte {
		rest := x.b[min(x.at, len(x.b)):]
		if n < 0 || n > len(rest) {
			n = len(rest)
		}
		x.at += n
		return rest[:n]
	}
	for _, s := range []string{"read", "read1"} {
		c.def(s, "size=, /", func(t *Thread, a []Value) Value { return Bytes(t.copied(take(self(t, a[0]), t.sizeArg(a[1])))) })
	}
	c.def("readinto", "buffer, /", func(t *Thread, a []Value) Value {
		to := t.writable(a[1])
		return int64(to.put(take(self(t, a[0]), len(to.b))))
	})
	line := func(x *bytesIO, n int) []byte {
		rest := x.b[min(x.at, len(x.b)):]
		if i := bytes.IndexByte(rest, '\n') + 1; i > 0 && (n < 0 || i < n) {
			n = i
		}
		return take(x, n)
	}
	c.def("readline", "size=, /", func(t *Thread, a []Value) Value { return Bytes(t.copied(line(self(t, a[0]), t.sizeArg(a[1])))) })
	c.def("__next__", "", func(t *Thread, a []Value) Value {
		b := line(self(t, a[0]), -1)
		if len(b) == 0 {
			t.throw(newExc(StopIteration))
		}
		return Bytes(t.copied(b))
	})
	c.def("write", "b, /", func(t *Thread, a []Value) Value {
		x := self(t, a[0])
		if _, ok := a[1].(string); ok {
			t.raise(TypeError, "a bytes-like object is required, not 'str'")
		}
		p := t.bytesOf(a[1])
		if len(p) == 0 {
			return int64(0)
		}
		if n := x.at + len(p); n > len(x.b) {
			if n > maxText {
				t.raise(MemoryError, "")
			}
			x.b = push(t, x.b, t.zeros(n-len(x.b))...)
		}
		copy(x.b[x.at:], p)
		x.at += len(p)
		return int64(len(p))
	})
	c.def("seek", "pos, whence=, /", func(t *Thread, a []Value) Value {
		x := self(t, a[0])
		n, w := t.index(a[1]), int64(0)
		if a[2] != nil {
			w = t.index(a[2])
		}
		switch w {
		case 0:
			if n < 0 {
				t.raise(ValueError, "negative seek value %d", n)
			}
		case 1:
			n += int64(x.at)
		case 2:
			n += int64(len(x.b))
		default:
			t.raise(ValueError, "invalid whence (%d, should be 0, 1 or 2)", w)
		}
		x.at = int(min(max(n, 0), maxText))
		return int64(x.at)
	})
	c.def("tell", "", func(t *Thread, a []Value) Value { return int64(self(t, a[0]).at) })
	c.def("truncate", "size=, /", func(t *Thread, a []Value) Value {
		x := self(t, a[0])
		n := x.at
		if a[1] != nil && a[1] != None {
			n = int(t.index(a[1]))
		}
		if n < 0 {
			t.raise(ValueError, "negative size value %d", n)
		}
		x.b = x.b[:min(n, len(x.b))]
		return int64(n)
	})
	c.def("getvalue", "", func(t *Thread, a []Value) Value { return Bytes(t.copied(self(t, a[0]).b)) })
	c.def("getbuffer", "", func(t *Thread, a []Value) Value {
		x := self(t, a[0])
		return &memView{of: x, b: x.b, all: &ByteArray{b: x.b}, format: "B", size: 1}
	})
	c.def("close", "", func(_ *Thread, a []Value) Value { x := a[0].(*bytesIO); x.closed, x.b = true, nil; return None })
	c.attr("closed", func(_ *Thread, v Value) Value { return v.(*bytesIO).closed })
	for _, s := range []string{"readable", "writable", "seekable"} {
		c.def(s, "", func(t *Thread, a []Value) Value { self(t, a[0]); return true })
	}

	c = strIOT
	c.make = func(*Thread, []Value, *Kw) Value { return &stringIO{nl: "\n"} }
	text := func(t *Thread, v Value) *stringIO {
		x := v.(*stringIO)
		if x.closed {
			t.closedFile()
		}
		return x
	}
	put := func(t *Thread, x *stringIO, s string) {
		switch x.nl {
		case None:
			var seen int8
			s = t.newlinesOf(s, &seen)
		case "\r", "\r\n":
			s = t.replaced(s, "\n", x.nl.(string), -1)
		}
		r := t.runes(s)
		if n := x.at + len(r); n > len(x.s) {
			if n > maxText/4 {
				t.raise(MemoryError, "")
			}
			x.s = push(t, x.s, some[rune](t, n-len(x.s))...)
		}
		copy(x.s[x.at:], r)
		x.at += len(r)
	}
	c.def("__init__", "initial_value=, newline=", func(t *Thread, a []Value) Value {
		x := a[0].(*stringIO)
		x.s, x.at = nil, 0
		if a[2] != nil {
			x.nl = a[2]
		}
		if a[1] != nil && a[1] != None {
			s, ok := base(a[1]).(string)
			if !ok {
				t.raise(TypeError, "initial_value must be str or None, not %s", t.typeName(a[1]))
			}
			put(t, x, s)
			x.at = 0
		}
		return None
	})
	rest := func(t *Thread, x *stringIO, n int) string {
		r := x.s[min(x.at, len(x.s)):]
		if n < 0 || n > len(r) {
			n = len(r)
		}
		x.at += n
		return t.textOf(r[:n])
	}
	c.def("read", "size=, /", func(t *Thread, a []Value) Value { return rest(t, text(t, a[0]), t.sizeArg(a[1])) })
	lineS := func(t *Thread, x *stringIO, n int) string {
		r := x.s[min(x.at, len(x.s)):]
		for i, c := range r {
			end := i + 1
			if c == '\r' && x.nl != "\n" && x.nl != None {
				if x.nl == "\r\n" || x.nl == "" && end < len(r) && r[end] == '\n' {
					if x.nl == "\r\n" && (end >= len(r) || r[end] != '\n') {
						continue
					}
					end++
				}
			} else if c != '\n' || x.nl == "\r" || x.nl == "\r\n" {
				continue
			}
			if n < 0 || end < n {
				n = end
			}
			break
		}
		return rest(t, x, n)
	}
	c.def("readline", "size=, /", func(t *Thread, a []Value) Value { return lineS(t, text(t, a[0]), t.sizeArg(a[1])) })
	c.def("__next__", "", func(t *Thread, a []Value) Value {
		s := lineS(t, text(t, a[0]), -1)
		if s == "" {
			t.throw(newExc(StopIteration))
		}
		return s
	})
	c.def("write", "s, /", func(t *Thread, a []Value) Value {
		x := text(t, a[0])
		s, ok := base(a[1]).(string)
		if !ok {
			t.raise(TypeError, "string argument expected, got '%s'", t.typeName(a[1]))
		}
		put(t, x, s)
		return int64(t.long(s))
	})
	c.def("getvalue", "", func(t *Thread, a []Value) Value { return t.textOf(text(t, a[0]).s) })
	c.def("tell", "", func(t *Thread, a []Value) Value { return int64(text(t, a[0]).at) })
	c.def("seek", "pos, whence=, /", func(t *Thread, a []Value) Value {
		x := text(t, a[0])
		n, w := t.index(a[1]), int64(0)
		if a[2] != nil {
			w = t.index(a[2])
		}
		switch {
		case w < 0 || w > 2:
			t.raise(ValueError, "Invalid whence (%d, should be 0, 1 or 2)", w)
		case w == 0 && n < 0:
			t.raise(ValueError, "Negative seek position %d", n)
		case w > 0 && n != 0:
			t.raise(OSError, "Can't do nonzero cur-relative seeks")
		case w == 1:
			n = int64(x.at)
		case w == 2:
			n = int64(len(x.s))
		}
		x.at = int(min(n, maxText))
		return int64(x.at)
	})
	c.def("truncate", "pos=, /", func(t *Thread, a []Value) Value {
		x := text(t, a[0])
		n := x.at
		if a[1] != nil && a[1] != None {
			n = int(t.index(a[1]))
		}
		if n < 0 {
			t.raise(ValueError, "Negative size value %d", n)
		}
		x.s = x.s[:min(n, len(x.s))]
		return int64(n)
	})
	c.def("close", "", func(_ *Thread, a []Value) Value { x := a[0].(*stringIO); x.closed, x.s = true, nil; return None })
	c.attr("closed", func(_ *Thread, v Value) Value { return v.(*stringIO).closed })
	c.attr("line_buffering", func(*Thread, Value) Value { return false })
	for _, s := range []string{"readable", "writable", "seekable"} {
		c.def(s, "", func(t *Thread, a []Value) Value { text(t, a[0]); return true })
	}
}

func (t *Thread) textOf(r []rune) string {
	b := t.text()
	for _, c := range r {
		b.char(c)
	}
	return b.String()
}

func textMethods() {
	c := textIOT
	c.make = func(*Thread, []Value, *Kw) Value { return &textIO{freed: true} }
	c.def("__init__", "buffer, encoding=, errors=, newline=, line_buffering=, write_through=", func(t *Thread, b []Value) Value {
		x := t.wrapText(b[1], b[2], b[3], b[4])
		x.line = b[5] != nil && t.truth(b[5])
		x.through = b[6] != nil && t.truth(b[6])
		*b[0].(*textIO) = *x
		return None
	})
	c.def("read", "size=, /", func(t *Thread, a []Value) Value { return a[0].(*textIO).read(t, t.sizeArg(a[1])) })
	c.def("readline", "size=, /", func(t *Thread, a []Value) Value { return a[0].(*textIO).readLine(t, t.sizeArg(a[1])) })
	c.def("__next__", "", func(t *Thread, a []Value) Value {
		s := a[0].(*textIO).readLine(t, -1)
		if s == "" {
			t.throw(newExc(StopIteration))
		}
		return s
	})
	c.def("write", "text, /", func(t *Thread, a []Value) Value {
		s, ok := base(a[1]).(string)
		if !ok {
			t.raise(TypeError, "write() argument must be str, not %s", t.typeName(a[1]))
		}
		a[0].(*textIO).write(t, s)
		return int64(t.long(s))
	})
	c.def("flush", "", func(t *Thread, a []Value) Value { a[0].(*textIO).flush(t); return None })
	c.def("close", "", func(t *Thread, a []Value) Value {
		x := a[0].(*textIO)
		if x.freed || x.isClosed(t) {
			return None
		}
		if x.b != nil {
			x.b.close(t)
		} else {
			t.method(x.buf, "flush")
			t.method(x.buf, "close")
		}
		return None
	})
	c.def("detach", "", func(t *Thread, a []Value) Value {
		x := a[0].(*textIO)
		x.flush(t)
		x.freed = true
		return x.buf
	})
	c.def("tell", "", func(t *Thread, a []Value) Value {
		x := a[0].(*textIO)
		x.check(t)
		x.flush(t)
		return t.index(t.method(x.buf, "tell")) - int64(len(t.encode(x.in, x.enc, x.errs))+len(x.raw))
	})
	c.def("seek", "cookie, whence=, /", func(t *Thread, a []Value) Value {
		x := a[0].(*textIO)
		x.check(t)
		n, w := t.index(a[1]), int64(0)
		if a[2] != nil {
			w = t.index(a[2])
		}
		switch {
		case w == 1 && n != 0:
			t.unsupported("can't do nonzero cur-relative seeks")
		case w == 2 && n != 0:
			t.unsupported("can't do nonzero end-relative seeks")
		case w == 1:
			return t.method(x, "tell")
		case w == 0 && n < 0:
			t.raise(ValueError, "negative seek position %d", n)
		case w < 0 || w > 2:
			t.raise(ValueError, "invalid whence (%d, should be 0, 1 or 2)", w)
		}
		x.in, x.raw, x.cr, x.eof = "", "", false, false
		x.flush(t)
		return t.method(x.buf, "seek", n, w)
	})
	c.def("truncate", "pos=, /", func(t *Thread, a []Value) Value {
		x := a[0].(*textIO)
		x.flush(t)
		if a[1] == nil || a[1] == None {
			a[1] = t.method(x, "tell")
		}
		return t.method(x.buf, "truncate", a[1])
	})
	c.def("reconfigure", "*, encoding=, errors=, newline=, line_buffering=, write_through=", func(t *Thread, a []Value) Value {
		x := a[0].(*textIO)
		if x.b == nil || x.b.w {
			x.flush(t)
		}
		if a[1] != nil && a[1] != None {
			x.enc = t.str(a[1])
			x.errs = "strict"
		}
		if a[2] != nil && a[2] != None {
			x.errs = t.str(a[2])
		}
		if a[3] != nil {
			x.nl = a[3]
		}
		if a[4] != nil && a[4] != None {
			x.line = t.truth(a[4])
		}
		if a[5] != nil && a[5] != None {
			x.through = t.truth(a[5])
		}
		return None
	})
	for _, s := range []string{"fileno", "isatty", "seekable", "readable", "writable"} {
		c.def(s, "", func(t *Thread, a []Value) Value {
			x := a[0].(*textIO)
			if x.freed {
				x.check(t)
			}
			return t.method(x.buf, s)
		})
	}
	c.attr("buffer", func(_ *Thread, v Value) Value { return v.(*textIO).buf })
	c.attr("encoding", func(_ *Thread, v Value) Value { return v.(*textIO).enc })
	c.attr("errors", func(_ *Thread, v Value) Value { return v.(*textIO).errs })
	c.attr("newlines", func(_ *Thread, v Value) Value { return seenLines(v.(*textIO).seen) })
	c.attr("line_buffering", func(_ *Thread, v Value) Value { return v.(*textIO).line })
	c.attr("write_through", func(_ *Thread, v Value) Value { return v.(*textIO).through })
	c.attr("closed", func(t *Thread, v Value) Value { return v.(*textIO).isClosed(t) })
	c.attr("name", func(t *Thread, v Value) Value { return t.getattr(v.(*textIO).buf, "name") })
	g := c.attr("mode", func(t *Thread, v Value) Value {
		if m := v.(*textIO).mode; m != nil {
			return m
		}
		t.raise(AttributeError, "'_io.TextIOWrapper' object has no attribute 'mode'")
		return nil
	})
	g.set = func(_ *Thread, o, v Value) { o.(*textIO).mode = v }
	c.def("__repr__", "", func(t *Thread, a []Value) Value {
		x := a[0].(*textIO)
		s := "<_io.TextIOWrapper"
		if n := t.maybe(func() Value { return t.attr(x.buf, "name") }); n != nil {
			s += t.cat(" name=", t.repr(n))
		}
		if x.mode != nil {
			s += t.cat(" mode=", t.repr(x.mode))
		}
		return t.cat(s, " encoding=", t.repr(x.enc), ">")
	})

	c = nlDecT
	c.make = func(t *Thread, a []Value, kw *Kw) Value {
		b := fn("IncrementalNewlineDecoder", "cls, decoder, translate, errors=", nil).bind(t, a, kw, 1)
		return &newlines{dec: b[1], all: t.truth(b[2])}
	}
	c.def("decode", "input, final=", func(t *Thread, a []Value) Value {
		x := a[0].(*newlines)
		final := a[2] != nil && t.truth(a[2])
		v := a[1]
		if x.dec != None {
			v = t.method(x.dec, "decode", v, final)
		}
		s := t.str(v)
		if x.cr {
			s, x.cr = t.cat("\r", s), false
		}
		if strings.HasSuffix(s, "\r") && !final {
			s, x.cr = s[:len(s)-1], true
		}
		r := t.newlinesOf(s, &x.seen)
		if !x.all {
			return s
		}
		return r
	})
	c.def("getstate", "", func(_ *Thread, _ []Value) Value { return NewTuple(Bytes(""), int64(0)) })
	c.def("setstate", "state, /", func(*Thread, []Value) Value { return None })
	c.def("reset", "", func(_ *Thread, a []Value) Value { x := a[0].(*newlines); x.cr, x.seen = false, 0; return None })
	c.attr("newlines", func(_ *Thread, v Value) Value { return seenLines(v.(*newlines).seen) })
}
