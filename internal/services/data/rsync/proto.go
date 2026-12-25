package rsync

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
	"math/bits"
	"path"
	"slices"
	"strings"
	"time"
)

// What is spoken once both sides are past the greeting. It is protocol 31 without what the server may leave out:
// recursion in steps, and a choice of checksums and compressors.

const (
	done       = -1 // an index that says that a phase is over
	deleted    = -3 // one that comes before the numbers of what was removed
	transfer   = 1 << 15
	hasBasis   = 1 << 11
	hasName    = 1 << 12
	maxFiles   = 20_000
	maxPath    = 4096
	chunk      = 32 << 10
	hasXattrs  = 1 << 8
	msgXfer    = 1 // an error that ends in "some files were not transferred"
	msgError   = 3
	msgExit    = 86
	msgNoSend  = 102
	tagData    = 7
	modeDir    = 0o040000
	modeFile   = 0o100000
	modeLink   = 0o120000
	modeFormat = 0o170000
)

var errProtocol = errors.New("rsync: not the protocol")

// in reads the client's side. Its data comes in frames, with messages between them, which are skipped.
type in struct {
	r    io.Reader
	left int
	prev int32 // the last index
	err  error
}

func (r *in) Read(p []byte) (int, error) {
	for r.left == 0 {
		var h [4]byte
		if _, err := io.ReadFull(r.r, h[:]); err != nil {
			return 0, err
		}
		v := binary.LittleEndian.Uint32(h[:])
		n := int(v & 0xffffff)
		if v>>24 == tagData {
			r.left = n
			continue
		}
		if v>>24 < tagData {
			return 0, errProtocol
		}
		if _, err := io.CopyN(io.Discard, r.r, int64(n)); err != nil {
			return 0, err
		}
	}
	n, err := r.r.Read(p[:min(len(p), r.left)])
	r.left -= n
	return n, err
}

// bytes reads n of them. After an error everything is zero, and the error stays.
func (r *in) bytes(n int) []byte {
	b := make([]byte, n)
	if r.err == nil {
		if _, r.err = io.ReadFull(r, b); r.err != nil {
			clear(b)
		}
	}
	return b
}

func (r *in) byte() byte   { return r.bytes(1)[0] }
func (r *in) int32() int32 { return int32(binary.LittleEndian.Uint32(r.bytes(4))) }

// varlong reads a number of at least so many bytes: the first says in its leading ones how many more there are.
func (r *in) varlong(least int) int64 {
	b := r.bytes(least)
	extra := min(bits.LeadingZeros8(^b[0]), 6)
	var v [16]byte
	copy(v[:], b[1:])
	copy(v[least-1:], r.bytes(extra))
	v[least-1+extra] = b[0] & (1<<(8-extra) - 1)
	return int64(binary.LittleEndian.Uint64(v[:8]))
}

func (r *in) varint() int { return int(int32(r.varlong(1))) }

func (r *in) text(n int) string {
	if n < 0 || n > maxPath {
		r.err = errProtocol
		return ""
	}
	return string(r.bytes(n))
}

// index reads the number of a file.
func (r *in) index() int32 {
	b := r.byte()
	switch {
	case r.err != nil || b == 0:
		return done
	case b == 0xff:
		if r.byte() == 2 { // the only other one below zero that comes: 2 less than the one before the first
			return deleted
		}
		r.err = errProtocol
		return done
	case b != 0xfe:
		r.prev += int32(b)
		return r.prev
	}
	d := r.bytes(2)
	if d[0]&0x80 == 0 {
		r.prev += int32(d[0])<<8 | int32(d[1])
		return r.prev
	}
	e := r.bytes(2)
	r.prev = int32(d[0]&0x7f)<<24 | int32(e[1])<<16 | int32(e[0])<<8 | int32(d[1])
	return r.prev
}

// out writes ours, as frames.
type out struct {
	w     *bufio.Writer
	b     []byte
	prev  int32
	err   error
	begun bool // a stream of zstd
}

func (w *out) message(tag int, p []byte) {
	w.flush()
	var h [4]byte
	binary.LittleEndian.PutUint32(h[:], uint32(tagData+tag)<<24|uint32(len(p)))
	_, _ = w.w.Write(h[:])
	if _, err := w.w.Write(p); w.err == nil {
		w.err = err
	}
}

func (w *out) flush() {
	if b := w.b; len(b) > 0 {
		w.b = nil
		w.message(0, b)
		w.b = b[:0]
	}
}

// send writes what there is to the network.
func (w *out) send() {
	w.flush()
	if err := w.w.Flush(); w.err == nil {
		w.err = err
	}
}

func (w *out) add(b ...byte) {
	if w.b = append(w.b, b...); len(w.b) >= chunk {
		w.flush()
	}
}

func (w *out) int32(n int32)  { w.add(binary.LittleEndian.AppendUint32(nil, uint32(n))...) }
func (w *out) int16(n uint16) { w.add(byte(n), byte(n>>8)) }
func (w *out) varint(n int)   { w.varlong(int64(uint32(n)), 1) }
func (w *out) text(s string)  { w.add([]byte(s)...) }
func (w *out) exit(code int32) {
	w.message(msgExit, binary.LittleEndian.AppendUint32(nil, uint32(code)))
}

func (w *out) varlong(n int64, least int) {
	b := binary.LittleEndian.AppendUint64([]byte{0}, uint64(n))
	c := 8
	for c > least && b[c] == 0 {
		c--
	}
	bit := byte(1) << (7 - c + least)
	switch {
	case b[c] >= bit:
		c++
		b[0] = ^(bit - 1)
	case c > least:
		b[0] = b[c] | ^(bit*2 - 1)
	default:
		b[0] = b[c]
	}
	w.add(b[:c]...)
}

func (w *out) index(n int32) {
	switch n {
	case done:
		w.add(0)
		return
	case deleted:
		w.add(0xff, 2)
		return
	}
	d := n - w.prev
	w.prev = n
	switch {
	case d > 0 && d < 0xfe:
		w.add(byte(d))
	case d < 0 || d > 0x7fff:
		w.add(0xfe, byte(n>>24)|0x80, byte(n), byte(n>>8), byte(n>>16))
	default:
		w.add(0xfe, byte(d>>8), byte(d))
	}
}

// file is an entry of a list.
type file struct {
	name     string
	size     int64
	at       time.Time
	mode     uint32
	uid, gid int
	link     string
	from     string // where it is, for one of ours
	sum      []byte // of all of it, for -c
}

func (f *file) dir() bool { return f.mode&modeFormat == modeDir }

// flags are the options that change what a list looks like.
type flags struct {
	owner, group, links, devices, hard, sums, zip, ids bool
	dry                                                bool   // only say what would be done
	relative, dirs, nulls                              bool   // -R, and what comes with --files-from
	from                                               bool   // the client sends the names of the files
	parents                                            bool   // of the names of -R, in the list too
	add                                                int    // --append, and twice for --append-verify
	unread                                             bool   // one that is not understood here
	acls, xattrs, atimes                               bool   // which are sent, but not taken
	protected                                          bool   // -s: the names come before anything else, and not with the command
	pack                                               string // how files are packed: zstd, lz4, or nothing for deflate
}

func options(args []string) (f flags, sender bool) {
	f.ids, f.parents = true, true
	for _, a := range args {
		if a == "." {
			break
		}
		switch a {
		case "--sender":
			sender = true
		case "--numeric-ids":
			f.ids = false
		case "--append":
			f.add++
		case "--files-from=-":
			f.from = true
		case "--from0":
			f.nulls = true
		case "--no-implied-dirs":
			f.parents = false
		case "--relative":
			f.relative = true
		case "--new-compress", "--old-compress":
			f.zip = true
		case "--dirs":
			f.dirs = true
		}
		if how, ok := strings.CutPrefix(a, "--compress-choice="); ok {
			switch f.zip = how != "none"; how {
			case "zstd", "lz4":
				f.pack = how
			}
		}
		if how, ok := strings.CutPrefix(a, "--checksum-choice="); ok && how != "md5" && how != "auto" {
			f.unread = true
		}
		if !strings.HasPrefix(a, "-") || strings.HasPrefix(a, "--") {
			continue
		}
		a, _, _ = strings.Cut(a[1:], "e") // what follows says what the client can do
		f.owner, f.group = f.owner || strings.Contains(a, "o"), f.group || strings.Contains(a, "g")
		f.links, f.devices = f.links || strings.Contains(a, "l"), f.devices || strings.Contains(a, "D")
		f.hard, f.sums, f.zip = f.hard || strings.Contains(a, "H"), f.sums || strings.Contains(a, "c"), f.zip || strings.Contains(a, "z")
		f.dry, f.relative, f.dirs = f.dry || strings.Contains(a, "n"), f.relative || strings.Contains(a, "R"), f.dirs || strings.Contains(a, "d")
		f.acls, f.xattrs, f.atimes = f.acls || strings.Contains(a, "A"), f.xattrs || strings.Contains(a, "X"), f.atimes || strings.Contains(a, "U")
		f.protected, f.unread = f.protected || strings.Contains(a, "s"), f.unread || strings.Contains(a, "N")
	}
	f.unread = f.unread || !sender && (f.acls || f.xattrs || f.atimes || f.pack != "")
	return f, sender
}

// The flags of an entry.
const (
	sameMode = 1 << 1
	extended = 1 << 2
	sameUID  = 1 << 3
	sameGID  = 1 << 4
	sameName = 1 << 5
	longName = 1 << 6
	sameTime = 1 << 7
	hlinked  = 1 << 9 // also the same major number, for a device
	hasUser  = 1 << 10
	hasGroup = 1 << 11
	hlink1   = 1 << 12
	hasNsec  = 1 << 13
)

// list reads what a client is about to send.
func (r *in) list(o flags) (l []file) {
	var last file
	for r.err == nil {
		x := int(r.byte())
		if x&extended != 0 {
			x |= int(r.byte()) << 8
		}
		if x == 0 || r.err != nil {
			break
		}
		f := last
		had := 0
		if x&sameName != 0 {
			had = int(r.byte())
		}
		n := 0
		if x&longName != 0 {
			n = r.varint()
		} else {
			n = int(r.byte())
		}
		if had > len(last.name) || len(l) >= maxFiles || had+n > maxPath {
			r.err = errProtocol
			break
		}
		f.name = last.name[:had] + r.text(n)
		if o.hard && x&hlinked != 0 && x&hlink1 == 0 {
			r.varint()
		}
		f.size = r.varlong(3)
		if x&sameTime == 0 {
			f.at = time.Unix(r.varlong(4), 0)
		}
		if x&hasNsec != 0 {
			r.varint()
		}
		if x&sameMode == 0 {
			f.mode = uint32(r.int32())
		}
		if o.owner && x&sameUID == 0 {
			if f.uid = r.varint(); x&hasUser != 0 {
				r.text(int(r.byte()))
			}
		}
		if o.group && x&sameGID == 0 {
			if f.gid = r.varint(); x&hasGroup != 0 {
				r.text(int(r.byte()))
			}
		}
		kind := f.mode & modeFormat
		if f.link = ""; kind != modeFile && kind != modeDir && kind != modeLink && o.devices {
			r.err = errProtocol // a device: nobody has a use for one
			break
		}
		if o.links && kind == modeLink {
			f.link = r.text(r.varint())
		}
		if o.sums && kind == modeFile {
			r.bytes(16)
		}
		last = f
		l = append(l, f)
	}
	for _, want := range []bool{o.owner, o.group} {
		for n := 0; want && o.ids && r.err == nil && n < maxFiles; n++ {
			if r.varint() == 0 {
				break
			}
			r.text(int(r.byte()))
		}
	}
	arrange(l)
	return l
}

// list writes ours, which is in order.
func (w *out) list(l []file, o flags) {
	first := map[string]bool{}
	none := func(what string, b ...byte) { // of the first there is what is in it, and of others its number
		if first[what] {
			b = []byte{1}
		}
		first[what] = true
		w.add(b...)
	}
	for _, f := range l {
		x := 0
		if len(f.name) > 255 {
			x |= longName
		}
		if x == 0 && !f.dir() {
			x = 1 // means nothing for a file
		}
		if x&0xff00 != 0 || x == 0 {
			w.int16(uint16(x | extended))
		} else {
			w.add(byte(x))
		}
		if x&longName != 0 {
			w.varint(len(f.name))
		} else {
			w.add(byte(len(f.name)))
		}
		w.text(f.name)
		w.varlong(f.size, 3)
		w.varlong(f.at.Unix(), 4)
		w.int32(int32(f.mode))
		if o.atimes && !f.dir() {
			w.varlong(f.at.Unix(), 4)
		}
		if o.owner {
			w.varint(f.uid)
		}
		if o.group {
			w.varint(f.gid)
		}
		if o.links && f.mode&modeFormat == modeLink {
			w.varint(len(f.link))
			w.text(f.link)
		}
		if o.sums && f.mode&modeFormat == modeFile {
			w.add(append(f.sum, make([]byte, 16)...)[:16]...)
		}
		if o.acls && f.mode&modeFormat != modeLink { // no more than the mode says
			if none("acl", 0, 0); f.dir() {
				none("default", 0, 0)
			}
		}
		if o.xattrs {
			none("xattr", 0, 0)
		}
	}
	w.add(0)
	for _, want := range []bool{o.owner, o.group} { // the names of the owners, which are the same as in the numbers
		if want && o.ids {
			w.varint(0)
		}
	}
}

// arrange puts a list in the order in which both sides number it: in each directory first the files, then the
// directories with what is in them, whose names count with a slash at the end.
func arrange(l []file) {
	slices.SortStableFunc(l, func(a, b file) int {
		if a.name == "." || b.name == "." {
			return strings.Compare(map[bool]string{false: "1"}[a.name == "."], map[bool]string{false: "1"}[b.name == "."])
		}
		x, y := a.name, b.name
		for {
			p, q := strings.IndexByte(x, '/'), strings.IndexByte(y, '/')
			fileA, fileB := p < 0 && !a.dir(), q < 0 && !b.dir()
			if fileA != fileB {
				if fileA {
					return -1
				}
				return 1
			}
			i, j := x, y
			if p >= 0 {
				i = x[:p]
			}
			if q >= 0 {
				j = y[:q]
			}
			if i != j {
				if !fileA {
					i, j = i+"/", j+"/"
				}
				return strings.Compare(i, j)
			}
			if p < 0 || q < 0 {
				return len(x) - len(y)
			}
			x, y = x[p+1:], y[q+1:]
		}
	})
}

// inside is a name from a client below dir, whatever it says.
func inside(dir, name string) string { return path.Join(dir, path.Clean("/"+name)) }
