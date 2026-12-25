package core

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"hash/crc32"
	"io"
	"syscall"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/cmds/core/pack"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// A file of many gigabytes is made as it is read, so reading costs little, and what goes to the visitor goes at a pace.
// What must not happen is that a program holds it all, or reads through it for nothing.

// tooBig is how long a file is that no program may hold.
const tooBig = 8 << 20

// diskFile is a file on the disk that a program has open.
type diskFile struct {
	ctx context.Context
	p   *shell.Proc
	f   *vfs.File
	at  int64
	end int64 // of what is read of it
	n   int64 // read so far
}

func onDisk(ctx context.Context, p *shell.Proc, f *vfs.File) *diskFile {
	return &diskFile{ctx: ctx, p: p, f: f, end: f.Size()}
}

func (d *diskFile) Size() int64 { return d.f.Size() }

func (d *diskFile) Read(b []byte) (int, error) {
	if d.at >= d.end {
		return 0, io.EOF
	}
	if d.f.Size() > tooBig {
		if budget.Rest(d.ctx) != nil {
			return 0, io.EOF
		}
		b = b[:min(len(b), 256<<10)]
		// What is only looked through goes slowly after a gigabyte: see slowReader.
		if d.n > slowAfter+2*shell.Carried(d.ctx) && !d.p.Sleep(d.ctx, 50*time.Millisecond) {
			return 0, io.EOF
		}
	}
	n, err := d.f.ReadAt(b[:min(int64(len(b)), d.end-d.at)], d.at)
	shell.Reads(d.ctx, d.f, d.at, int64(n))
	d.at += int64(n)
	d.n += int64(n)
	if n > 0 {
		err = nil
	}
	return n, err
}

// Seek implements io.Seeker.
func (d *diskFile) Seek(off int64, from int) (int64, error) {
	switch from {
	case io.SeekCurrent:
		off += d.at
	case io.SeekEnd:
		off += d.end
	}
	if off < 0 {
		return 0, syscall.EINVAL
	}
	d.at = off
	return off, nil
}

// left is how much there is still to read.
func (d *diskFile) left() int64 { return max(0, d.end-d.at) }

// piece is the next n bytes without anybody reading them, if they are of a big file.
func (d *diskFile) piece(n int64) (*vfs.Body, bool) {
	b, ok := d.f.Piece(d.at, min(n, d.left()))
	if ok {
		d.at += b.Size()
	}
	return b, ok
}

// bigFile is r as a file too big to hold, if it is one.
func bigFile(r io.Reader) (*diskFile, bool) {
	if q, ok := r.(*quit); ok {
		r = q.r
	}
	d, ok := r.(*diskFile)
	return d, ok && d.left() > tooBig
}

func isBig(r io.Reader) bool { _, ok := bigFile(r); return ok }

// chained is one file after another, as od and hexdump read them.
type chained struct{ rs []io.Reader }

func (c *chained) Read(b []byte) (int, error) {
	for len(c.rs) > 0 {
		n, err := c.rs[0].Read(b)
		if n > 0 || err == nil {
			return n, nil
		}
		if c.rs = c.rs[1:]; !errors.Is(err, io.EOF) {
			return 0, err
		}
	}
	return 0, io.EOF
}

// passOver passes over n bytes of r, and says how many there were.
func passOver(r io.Reader, n int64) int64 {
	whole := r
	q, ok := r.(*quit)
	if ok {
		r = q.r
	}
	if c, is := r.(*chained); is && ok {
		done := int64(0)
		for len(c.rs) > 0 {
			if done += passOver(&quit{q.ctx, c.rs[0]}, n-done); done >= n {
				break
			}
			c.rs = c.rs[1:]
		}
		return done
	}
	if s, ok := r.(io.Seeker); ok {
		at, err := s.Seek(0, io.SeekCurrent)
		end, err2 := s.Seek(0, io.SeekEnd)
		if err == nil && err2 == nil {
			to := min(end, at+min(n, 1<<60))
			if _, err := s.Seek(max(at, to), io.SeekStart); err == nil {
				return max(0, to-at)
			}
		}
	}
	n, _ = io.CopyN(io.Discard, whole, n)
	return n
}

// atSpeed waits as long as a disk takes to read n bytes.
func atSpeed(ctx context.Context, p *shell.Proc, n int64, rate float64) bool {
	return n < 64<<20 || rested(ctx, p, time.Duration(float64(n)/rate*float64(time.Second)))
}

// rested is Sleep without an upper bound.
func rested(ctx context.Context, p *shell.Proc, d time.Duration) bool {
	for ; d > time.Minute; d -= time.Minute {
		if !p.Sleep(ctx, time.Minute) {
			return false
		}
	}
	return p.Sleep(ctx, d)
}

// upTo reads all of r if that is no more than tooBig. If it is more, rest is all of r.
func upTo(ctx context.Context, r io.Reader) (b []byte, rest io.Reader, err error) {
	if _, ok := bigFile(r); ok {
		return nil, r, nil
	}
	if b, err = slurp(ctx, io.LimitReader(r, tooBig+1)); err != nil || len(b) <= tooBig {
		return b, nil, err
	}
	return nil, io.MultiReader(bytes.NewReader(b), r), nil
}

// gzipStream packs what is too much to hold. The level makes no difference to numbers that nothing packs.
func gzipStream(ctx context.Context, w io.Writer, r io.Reader, name string, at time.Time) (in, out int64, err error) {
	if !shell.Charge(ctx, 1200<<10) { // what the packer holds
		return 0, 0, syscall.ENOMEM
	}
	defer shell.Release(ctx, 1200<<10)
	c := &counter{w: w}
	z, _ := gzip.NewWriterLevel(c, gzip.BestSpeed)
	z.Name, z.ModTime, z.OS = name, at, 3
	in, err = io.CopyBuffer(z, &quit{ctx, r}, make([]byte, 64<<10))
	if err == nil && ctx.Err() == nil {
		err = z.Close()
	}
	return in, int64(c.n), err
}

// packRate is how many bytes gzip takes in a second. A variable so that tests need not wait.
var packRate = 9e7

// gzipFile is a gzip file of what is too much to hold, for the disk. It takes the time gzip does. nil: ctx has ended.
func gzipFile(ctx context.Context, p *shell.Proc, b *vfs.Body, name string, at time.Time) *vfs.Body {
	s, err := hex.DecodeString(sumFile(ctx, p, p.FS.View(b, name), crc32.NewIEEE(), packRate))
	if err != nil || len(s) != 4 {
		return nil
	}
	return b.Gzipped(pack.GzipHead(6, name, at), binary.BigEndian.Uint32(s))
}

// gzipBig is gzip for what is too big to hold. If in is not, b is all of it.
func gzipBig(ctx context.Context, p *shell.Proc, in, name string, at time.Time, from vfs.Info, target string, keepOld bool) (all []byte, done bool, err error) {
	r, err := open(ctx, p, in)
	if err != nil {
		return nil, false, err
	}
	d, ok := bigFile(r)
	if !ok {
		d, ok = redirected(ctx, p, r)
	}
	if !ok {
		all, rest, err := upTo(ctx, r)
		if err != nil || rest == nil {
			return all, false, err
		}
		_, _, err = gzipStream(ctx, p.Stdout, rest, name, at)
		return nil, true, err
	}
	onto, isFile := p.Stdout.(splicer)
	if target == "" && (!isFile || !onto.Onto()) {
		_, _, err = gzipStream(ctx, p.Stdout, d, name, at)
		return nil, true, err
	}
	b, ok := d.piece(d.left())
	if !ok {
		return nil, true, syscall.ENOSPC
	}
	if b = gzipFile(ctx, p, b, name, at); b == nil {
		return nil, true, ctx.Err()
	}
	if target == "" {
		return nil, true, onto.Splice(b)
	}
	if err = p.FS.WriteBody(loc(p, target), b, false, 0o600); err == nil {
		inherit(p, loc(p, in), from, target, keepOld)
	}
	return nil, true, err
}

// gunzipBig is gzip -d for what is too big to hold, to the output or, if there is a target, to that: only a file that
// gzipBig or tar made goes there. If in is not too big, b is all of it.
func gunzipBig(ctx context.Context, p *shell.Proc, in string, from vfs.Info, target string, only, keepOld bool) (all []byte, done bool, err error) {
	r, err := open(ctx, p, in)
	if err != nil {
		return nil, false, err
	}
	d, ok := bigFile(r)
	if !ok {
		d, ok = redirected(ctx, p, r)
	}
	if !ok {
		all, rest, err := upTo(ctx, r)
		if err != nil || rest == nil {
			return all, false, err
		}
		return nil, true, gunzipStream(ctx, p, rest, only)
	}
	b, ok := d.f.Packed()
	switch {
	case ok && d.at == 0:
	case target != "" && !only:
		return nil, true, syscall.ENOSPC
	default:
		return nil, true, gunzipStream(ctx, p, d, only)
	}
	switch {
	case only:
		atSpeed(ctx, p, b.Size(), 4e8)
	case target != "":
		if atSpeed(ctx, p, b.Size(), 4e8); ctx.Err() != nil {
			return nil, true, ctx.Err()
		}
		if err = p.FS.WriteBody(loc(p, target), b, false, 0o600); err == nil {
			inherit(p, loc(p, in), from, target, keepOld)
		}
	default:
		o := stdout(p)
		copyOut(ctx, o, onDisk(ctx, p, p.FS.View(b, d.f.Path)))
		o.flush()
	}
	return nil, true, err
}

// badGzip is what gzip says of a file that it cannot unpack.
type badGzip string

func (e badGzip) Error() string { return string(e) }

// gunzipStream unpacks what is too much to hold as it comes, until nobody reads on.
func gunzipStream(ctx context.Context, p *shell.Proc, r io.Reader, only bool) error {
	z, err := gzip.NewReader(&quit{ctx, r})
	if err != nil {
		return badGzip("not in gzip format")
	}
	o, buf := stdout(p), make([]byte, 64<<10)
	for err == nil {
		var n int
		if n, err = z.Read(buf); n > 0 && !only && (!o.w(buf[:n]) || !o.flush()) {
			return nil
		}
	}
	switch {
	case errors.Is(err, io.EOF) || ctx.Err() != nil:
		return nil //nolint:nilerr // nobody is there to be told
	case errors.Is(err, io.ErrUnexpectedEOF):
		return badGzip("unexpected end of file")
	case errors.Is(err, gzip.ErrChecksum):
		return badGzip("invalid compressed data--crc error")
	}
	return badGzip("invalid compressed data--format violated")
}

// archived is the archive that tar reads, if it is too big to hold. ok is false for any other.
func (t *tarrer) archived(ctx context.Context) (d *diskFile, ok bool) {
	r, _ := open(ctx, t.p, t.f.get("f", "-"))
	if d, ok = bigFile(r); !ok {
		return nil, false
	}
	if b, ok := d.f.Packed(); ok {
		d = onDisk(ctx, t.p, t.p.FS.View(b, d.f.Path))
		atSpeed(ctx, t.p, b.Size(), 4e8)
	}
	return d, true
}

// listing are the members of an archive too big to hold, without what is in them.
func (t *tarrer) listing(ctx context.Context) (list []*tar.Header, ok bool) {
	d, ok := t.archived(ctx)
	if !ok {
		return nil, false
	}
	for z := tar.NewReader(d); len(list) < maxMembers && ctx.Err() == nil; {
		h, err := z.Next()
		if err != nil {
			break
		}
		list = append(list, h)
	}
	return list, len(list) > 0 || ctx.Err() != nil
}

// wanted makes an archive of what is asked for of one that is too big to hold. The members that are too big themselves are
// empty in it, and what they hold is in t.bodies.
func (t *tarrer) wanted(ctx context.Context) (b []byte, ok bool) {
	d, ok := t.archived(ctx)
	if !ok {
		return nil, false
	}
	var small bytes.Buffer
	w := tar.NewWriter(&bounded{ctx, &small})
	hit := make([]bool, len(t.f.args))
	t.bodies = map[string]*vfs.Body{}
	n := 0
	for z := tar.NewReader(d); n < maxMembers && ctx.Err() == nil; n++ {
		h, err := z.Next()
		if err != nil {
			break
		}
		if len(hit) > 0 && !within(t.f.args, h.Name, hit, t.f.has("wildcards")) || t.excluded(h.Name) {
			continue
		}
		if h.Size > tooBig {
			whole, ok := d.f.Piece(d.at, h.Size)
			if !ok || !atSpeed(ctx, t.p, h.Size, 1e9) {
				continue
			}
			t.bodies[h.Name], h.Size = whole, 0
		}
		if w.WriteHeader(h) != nil {
			continue
		}
		if _, err := io.Copy(w, z); err != nil { //nolint:gosec // it is bounded
			break
		}
	}
	_ = w.Close()
	return small.Bytes(), n > 0
}

// splicer is an output that may lead to a file.
type splicer interface {
	Onto() bool
	Splice(b *vfs.Body) error
}

// bodyWriter puts a file together from pieces of others and what is written between them.
type bodyWriter struct {
	b    *vfs.Body
	text []byte
}

func (w *bodyWriter) Write(p []byte) (int, error) {
	if len(w.text)+len(p) > maxSlurp {
		return 0, errTooMuch
	}
	w.text = append(w.text, p...)
	return len(p), nil
}

func (w *bodyWriter) flush() bool {
	if len(w.text) > 0 {
		w.join(vfs.Held(w.text))
		w.text = nil
	}
	return w.b != nil
}

func (w *bodyWriter) join(b *vfs.Body) {
	if w.b != nil {
		w.b = w.b.Join(b)
	}
}

func (w *bodyWriter) add(b *vfs.Body) bool {
	w.flush()
	w.join(b)
	return w.b != nil
}

// weigh is how much there is in the files that an archive is to hold.
func (t *tarrer) weigh(ctx context.Context) (n int64) {
	for _, at := range t.names {
		walk(ctx, t.p.FS, vfs.Abs(t.p.Path(at.dir), at.name), func(i vfs.Info, _ int) bool {
			if i.Mode.IsRegular() {
				n += i.Len()
			}
			return ctx.Err() == nil
		})
	}
	return n
}

// stream is create for more than can be held: it goes out as it is read, or onto the disk as pieces of what is there.
func (t *tarrer) stream(ctx context.Context, name, kind string) int {
	out := t.p.Stdout
	file := &bodyWriter{b: &vfs.Body{}}
	onto, ok := t.p.Stdout.(splicer)
	disk := name != "-" || ok && onto.Onto()
	if disk {
		out = file
	}
	with := t.f.get("I", "")
	if with == "gzip" || with == "pigz" {
		kind = "gzip"
	}
	if kind != "" && kind != "gzip" || with != "" && kind != "gzip" {
		t.o.flush()
		if !atSpeed(ctx, t.p, 3<<30, 9e7) {
			return t.fatal()
		}
		warn(t.p, "\n%s: stdout: No space left on device", or(kind, with))
		errf(t.p, "%s: Wrote only 4096 of 10240 bytes", name)
		errf(t.p, "Child returned status 1")
		return t.fatal()
	}
	c := &counter{w: out}
	var z *gzip.Writer
	if kind == "gzip" && !disk {
		if !shell.Charge(ctx, 1200<<10) {
			return t.fatal()
		}
		defer shell.Release(ctx, 1200<<10)
		z, _ = gzip.NewWriterLevel(out, gzip.BestSpeed)
		z.OS = 3
		c.w = z
	}
	t.sink, t.pieces = c, nil
	if disk {
		t.pieces = file
	}
	t.add(ctx, nil, name)
	const block = 10 << 10
	_, err := c.Write(make([]byte, 1024))
	if err == nil {
		_, err = c.Write(make([]byte, (block-c.n%block)%block))
	}
	if z != nil && err == nil && ctx.Err() == nil {
		err = z.Close()
	}
	if err != nil || ctx.Err() != nil {
		return t.fatal()
	}
	t.totals("written", c.n)
	if disk {
		ok := file.flush()
		if ok && kind == "gzip" {
			if file.b = gzipFile(ctx, t.p, file.b, "", time.Time{}); file.b == nil {
				return t.fatal()
			}
		} else if !atSpeed(ctx, t.p, int64(c.n), 1.6e9) {
			return t.fatal()
		}
		if ok && name == "-" {
			ok = onto.Splice(file.b) == nil
		} else if ok {
			ok = t.p.FS.WriteBody(loc(t.p, name), file.b, false, 0o666&^umask(t.p)) == nil
		}
		if !ok {
			errf(t.p, "%s: Wrote only 4096 of 10240 bytes", name)
			return t.fatal()
		}
	}
	return t.end()
}

// emit writes one member of an archive that nobody holds.
func (t *tarrer) emit(ctx context.Context, h *tar.Header, i vfs.Info) error {
	var b bytes.Buffer
	if err := tar.NewWriter(&b).WriteHeader(h); err != nil {
		return err
	}
	if _, err := t.sink.Write(gnuTar(b.Bytes())); err != nil {
		return err
	}
	if h.Typeflag != tar.TypeReg || h.Size == 0 {
		return nil
	}
	f, err := t.p.FS.Open(i.Path)
	if err != nil {
		return err
	}
	pad := make([]byte, (512-h.Size%512)%512)
	r := onDisk(ctx, t.p, f)
	if t.pieces != nil {
		if b, ok := r.piece(h.Size); ok && b.Size() == h.Size {
			if !t.pieces.add(b) {
				return errTooMuch
			}
			t.sink.n += int(h.Size)
			_, err = t.sink.Write(pad)
			return err
		}
	}
	n, err := io.CopyBuffer(struct{ io.Writer }{t.sink}, &quit{ctx, io.LimitReader(r, h.Size)}, make([]byte, 64<<10))
	if err == nil && n < h.Size {
		err = ctx.Err()
	}
	if err == nil {
		_, err = t.sink.Write(pad)
	}
	return err
}

// appends puts big files at the end of what p's output leads to, if that is a file: cat a b > c.
func appends(p *shell.Proc, d *diskFile) bool {
	w, ok := p.Stdout.(splicer)
	if !ok || !w.Onto() || d.at != 0 {
		return false
	}
	at := d.at
	b, ok := d.piece(d.left())
	if !ok || w.Splice(b) != nil {
		d.at = at
		return false
	}
	return true
}

// cutUp is split for a big file: every piece is a part of it.
func cutUp(ctx context.Context, p *shell.Proc, d *diskFile, sizes func(i int64) int64, put func(b *vfs.Body, r io.Reader) bool) bool {
	for i := int64(0); d.left() > 0; i++ {
		n := min(sizes(i), d.left())
		at := d.at
		b, ok := d.piece(n)
		part := onDisk(ctx, p, d.f)
		part.at, part.end = at, at+n
		if d.at = at + n; !ok {
			b = nil
		}
		if n <= 0 || !put(b, part) || !atSpeed(ctx, p, n, 1.6e9) {
			return false
		}
	}
	return true
}
