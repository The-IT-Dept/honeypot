package rsync

import (
	"compress/flate"
	"context"
	"crypto/md5" //nolint:gosec // the protocol says so
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"path"
	"slices"
	"strings"

	"github.com/the-it-dept/honeypot/internal/longsum"
	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/services/ssh/capture"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
)

// session is a client that has named its files.
type session struct {
	*service
	sess  *svc.Session
	m     world.Share
	o     flags
	args  []string
	paths []string
	r     *in
	w     *out
	fs    *vfs.FS
	rules []rule
	bad   bool // some of it failed
	ctx   context.Context
	seed  uint32 // of the sums of blocks
	// carried hears how much has gone, if somebody counts what the program costs
	carried func(int64)
}

// fail says what went wrong with one file. The client carries on.
func (x *session) fail(who, what, name string, err error) {
	x.bad = true
	x.w.message(msgXfer, fmt.Appendf(nil, "rsync: [%s] %s \"%s\"%s failed: %s (%d)\n", who, what, wire.OneLine(name, 200), x.in(), vfs.Errno(err), numbers[vfs.Errno(err)]))
}

// in names the module, where there is one.
func (x *session) in() string {
	if x.m.Name == "" {
		return ""
	}
	return " (in " + x.m.Name + ")"
}

// numbers are what comes after the words of an error.
var numbers = map[string]int{"Operation not permitted": 1, "No such file or directory": 2, "Permission denied": 13, "File exists": 17, "Not a directory": 20, "Is a directory": 21, "No space left on device": 28, "Read-only file system": 30, "Too many levels of symbolic links": 40}

// filters reads what the client would leave out.
func (x *session) filters() {
	for range maxRules {
		n := int(x.r.int32())
		if n == 0 || x.r.err != nil {
			return
		}
		s := x.r.text(n)
		if wire.Note(x.sess, "rsync.filter", "rule", s); s == "!" {
			x.rules = nil
		} else if r, ok := ruleOf(s); ok {
			x.rules = append(x.rules, r)
		}
	}
	x.r.err = errProtocol
}

// files lists what the client asked for.
func (x *session) files() (l []file) {
	deep := slices.ContainsFunc(x.args, func(a string) bool {
		a, _, _ = strings.Cut(a, "e")
		return strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.Contains(a, "r")
	})
	var walk func(p, name string, depth int, i vfs.Info)
	walk = func(p, name string, depth int, i vfs.Info) {
		if len(l) >= maxFiles || x.ctx.Err() != nil || name != "." && leaves(x.rules, name, i.Mode.IsDir()) {
			return
		}
		f := file{name: name, size: i.Len(), at: i.MTime, mode: uint32(i.Mode.Perm()), uid: i.UID, gid: i.GID, from: p}
		switch {
		case i.Mode.IsDir():
			f.mode, f.size = f.mode|modeDir, 4096
			if i.Mode&fs.ModeSticky != 0 {
				f.mode |= 0o1000
			}
		case i.Mode&fs.ModeSymlink != 0:
			if !x.o.links {
				return
			}
			f.mode, f.link, f.size = f.mode|modeLink, i.Target, int64(len(i.Target))
		case i.Mode.IsRegular():
			f.mode |= modeFile
		default:
			return
		}
		l = append(l, f)
		if !i.Mode.IsDir() || depth > 0 && !deep || depth > 32 {
			return
		}
		in, _ := x.fs.ReadDir(p)
		for _, k := range in {
			n := k.Name
			if name != "." {
				n = name + "/" + n
			}
			walk(path.Join(p, k.Name), n, depth+1, k)
		}
	}
	paths := x.paths
	if x.o.from {
		paths = x.wanted()
	}
	had := map[string]bool{}
	for _, a := range paths {
		if len(l) >= maxFiles || x.ctx.Err() != nil {
			break
		}
		base, rest := "", a
		if x.o.relative { // what the path is from is not in the names
			if i := strings.Index(a, "/./"); i >= 0 {
				base, rest = a[:i], a[i+3:]
			}
		}
		p := inside(x.m.Dir, path.Join(base, rest))
		i, err := x.fs.Lstat(p)
		if err != nil {
			x.fail("sender", "link_stat", path.Clean("/"+a), err)
			continue
		}
		name := path.Base(p)
		if a == "" || a == "." || strings.HasSuffix(a, "/") || strings.HasSuffix(a, "/.") || p == x.m.Dir {
			name = "."
		}
		if rest = strings.Trim(path.Clean("/"+rest), "/"); x.o.relative && rest != "" {
			name = rest
			for i := range name {
				if up := name[:i]; name[i] == '/' && x.o.parents && !had[up] {
					had[up] = true
					if d, err := x.fs.Stat(inside(x.m.Dir, path.Join(base, up))); err == nil {
						l = append(l, file{name: up, size: 4096, at: d.MTime, mode: uint32(d.Mode.Perm()) | modeDir, uid: d.UID, gid: d.GID})
					}
				}
			}
			if had[name] {
				continue
			}
			had[name] = true
		}
		depth := 0
		if name != "." && !deep {
			depth = 1 // the directory, and not what is in it
		}
		walk(p, name, depth, i)
	}
	arrange(l)
	if x.o.sums {
		for i := range l {
			if f, err := x.fs.Open(l[i].from); err == nil && l[i].mode&modeFormat == modeFile {
				l[i].sum, _ = hex.DecodeString(longsum.Of(x.ctx, f, md5.New(), nil)) //nolint:gosec // the protocol says so
			}
		}
	}
	return l
}

// wanted reads the names that a client has in a file of its own, or makes up.
func (x *session) wanted() (l []string) {
	base := "/"
	if len(x.paths) > 0 {
		base = x.paths[0]
	}
	for {
		n, err := x.r.name()
		if err != nil || n == "" || len(l) == maxFiles {
			return l
		}
		l = append(l, strings.TrimSuffix(base, "/")+"/./"+strings.TrimPrefix(n, "/"))
	}
}

// attributes reads what comes with an index.
func (x *session) attributes() int {
	n := int(x.r.byte()) | int(x.r.byte())<<8
	if n&hasBasis != 0 {
		x.r.byte()
	}
	if n&hasName != 0 {
		k := int(x.r.byte())
		if k&0x80 != 0 {
			k = (k&0x7f)<<8 | int(x.r.byte())
		}
		x.r.text(k)
	}
	return n
}

// give sends files.
func (x *session) give() {
	x.filters()
	l := x.files()
	x.w.list(l, x.o)
	if len(l) == 0 {
		return
	}
	x.w.send()
	total, sent := int64(0), int64(0)
	for _, f := range l {
		total += f.size
	}
	for phase := 0; ; {
		n := x.next()
		if x.r.err != nil || x.w.err != nil {
			return
		}
		if n == done {
			if phase++; phase > 2 {
				break
			}
			x.w.index(done)
			x.w.send()
			continue
		}
		a := x.attributes()
		if int(n) >= len(l) || n < 0 {
			x.r.err = errProtocol
			return
		}
		asked := x.o.xattrs && a&hasXattrs != 0 // for long ones, of which there are none
		for k := 0; asked && x.r.varint() != 0 && x.r.err == nil; k++ {
			if k == 1000 {
				x.r.err = errProtocol
			}
		}
		echo := func() {
			x.w.index(n)
			if x.w.int16(uint16(a &^ (hasBasis | hasName))); asked {
				x.w.add(0)
			}
		}
		if a&transfer == 0 || x.o.dry {
			echo()
			continue
		}
		var head [4]int32 // blocks the client has, their length, that of a hash, and what is left at the end
		for i := range head {
			head[i] = x.r.int32()
		}
		if head[0] < 0 || head[0] > 1<<20 || head[2] < 0 || head[2] > 64 {
			x.r.err = errProtocol
			return
		}
		f := l[n]
		d, err := x.fs.Open(f.from)
		if err == nil && d.Size() != f.size {
			err = fs.ErrPermission
		}
		have := int64(head[0]) * int64(head[1]) // what the client has of it
		if head[3] > 0 && head[0] > 0 {
			have -= int64(head[1] - head[3])
		}
		add := 0
		if phase == 0 { // what went wrong is sent in the ordinary way
			add = x.o.add
		}
		if have < 0 || head[1] < 0 || add > 0 && err == nil && have > f.size {
			x.r.err = errProtocol
			return
		}
		same := []int32(nil) // blocks that are the same here
		if add == 0 && head[0] > 0 {
			if same = x.compare(d, err == nil && !x.o.zip, head); x.r.err != nil {
				return
			}
		}
		wire.Command(x.sess, "rsync get "+f.from)
		if err != nil {
			x.bad = true
			x.w.message(msgXfer, []byte("rsync: [sender] send_files failed to open \""+wire.OneLine(strings.TrimPrefix(f.from, x.m.Dir), 200)+"\""+x.in()+": Permission denied (13)\n"))
			x.w.message(msgNoSend, binary.LittleEndian.AppendUint32(nil, uint32(n)))
			x.w.send()
			continue
		}
		echo()
		for _, h := range head {
			x.w.int32(h)
		}
		s := &sending{session: x, f: d, sum: md5.New(), buf: make([]byte, chunk)} //nolint:gosec // the protocol says so
		if add > 0 {
			if s.at = have; add > 1 && !s.pass(have) {
				return
			}
		}
		switch {
		case x.o.pack != "":
			s.asIs(x.o.pack)
		case x.o.zip:
			s.packed()
		default:
			s.plain(same, head)
		}
		sent += s.sent
		x.w.add(s.sum.Sum(nil)...)
		x.w.send()
	}
	x.w.index(done)
	for _, n := range []int64{int64(len(l)) * 24, sent + int64(len(l))*40, total, 1, 0} {
		x.w.varlong(n, 3)
	}
	x.w.send()
	if x.next() == done && x.r.err == nil {
		x.w.index(done)
		x.w.send()
		x.next()
	}
}

// next is the index that a client who takes files sends. It may tell between them how many of each kind it has removed,
// and wants to hear that back.
func (x *session) next() int32 {
	n := x.r.index()
	for n == deleted && x.r.err == nil {
		x.w.index(deleted)
		for range 5 {
			x.w.varint(x.r.varint())
		}
		n = x.r.index()
	}
	return n
}

// take receives files.
func (x *session) take(ctx context.Context) {
	if slices.ContainsFunc(x.args, func(a string) bool { return strings.HasPrefix(a, "--delete") || a == "--prune-empty-dirs" }) {
		x.filters()
	}
	l := x.r.list(x.o)
	if x.r.err != nil {
		wire.Note(x.sess, "rsync.unread", "files", len(l))
		return
	}
	to := ""
	if len(x.paths) > 0 {
		to = x.paths[len(x.paths)-1]
	}
	dir := inside(x.m.Dir, to)
	place := func(f file) string { return inside(dir, f.name) }
	if i, err := x.fs.Stat(dir); len(l) == 1 && !l[0].dir() && !strings.HasSuffix(to, "/") && (err != nil || !i.Mode.IsDir()) {
		place = func(file) string { return dir }
	} else if err != nil && !x.o.dry {
		if err := x.fs.MkdirAll(dir, 0o755); err != nil {
			x.fail("Receiver", "mkdir", strings.TrimPrefix(dir, x.m.Dir), err)
			x.w.exit(11)
			return
		}
	}
	if !x.o.dry && slices.ContainsFunc(x.args, func(a string) bool { return strings.HasPrefix(a, "--delete") }) {
		x.clear(l, place)
	}
	for i, f := range l {
		switch f.mode & modeFormat {
		case modeDir:
			if x.o.dry {
				continue
			}
			if err := x.fs.MkdirAll(place(f), fs.FileMode(f.mode&0o777)); err != nil {
				x.fail("generator", "recv_generator: mkdir", strings.TrimPrefix(place(f), x.m.Dir), err)
			}
		case modeLink:
			if x.o.links && !x.o.dry {
				_ = x.fs.Remove(place(f))
				_ = x.fs.Symlink(f.link, place(f))
				wire.Command(x.sess, "rsync link "+place(f)+" -> "+f.link)
			}
		case modeFile:
			x.w.index(int32(i))
			x.w.int16(transfer | 1<<13) // it is new
			for range 4 {
				x.w.int32(0)
			}
		}
	}
	for range 5 { // the three phases, and the goodbyes
		x.w.index(done)
	}
	x.w.send()
	watch := capture.Start(x.d, x.sess)
	for ends := 0; ends < 4 && x.r.err == nil; {
		n := x.r.index()
		if n == done {
			ends++
			continue
		}
		if a := x.attributes(); a&transfer == 0 || x.o.dry {
			continue
		}
		if int(n) >= len(l) || n < 0 {
			return
		}
		x.r.bytes(16)
		b := capture.NewBuffer(ctx)
		x.content(b)
		x.r.bytes(md5.Size)
		p := place(l[n])
		if err := watch.Uploaded(x.fs, p, b, fs.FileMode(l[n].mode&0o777), "rsync"); err != nil {
			x.fail("receiver", "mkstemp", strings.TrimPrefix(p, x.m.Dir), err)
		}
		_ = x.fs.Chtimes(p, l[n].at)
		b.Close()
	}
}

// clear removes what is not in a list from the directories that are, which is how a disk is wiped with rsync.
func (x *session) clear(l []file, place func(file) string) {
	keep := map[string]bool{}
	for _, f := range l {
		keep[place(f)] = true
	}
	for _, f := range l {
		if !f.dir() {
			continue
		}
		in, _ := x.fs.ReadDir(place(f))
		for _, i := range in {
			if p := path.Join(place(f), i.Name); !keep[p] {
				wire.Command(x.sess, "rsync delete "+p)
				_ = x.fs.RemoveAll(p)
			}
		}
	}
}

// content reads a file's content.
func (x *session) content(to io.Writer) {
	if !x.o.zip {
		for x.r.err == nil {
			n := x.r.int32()
			if n <= 0 { // below zero is a block we have, but we said we have none
				return
			}
			if _, err := io.CopyN(to, x.r, int64(n)); err != nil {
				x.r.err = err
			}
		}
		return
	}
	d := &packed{r: x.r}
	z := flate.NewReader(d)
	_, _ = io.Copy(to, io.LimitReader(z, 1<<30)) // it ends where the pieces do, which looks cut short
	_, _ = io.Copy(io.Discard, d)
}

// packed is the pieces of a deflated file.
type packed struct {
	r    *in
	left []byte
	end  int
}

func (p *packed) Read(b []byte) (int, error) {
	for len(p.left) == 0 {
		if p.end > 0 || p.r.err != nil {
			return 0, io.EOF
		}
		switch f := p.r.byte(); {
		case f&0xc0 == 0x40:
			p.left = p.r.bytes(int(f&0x3f)<<8 | int(p.r.byte()))
		case f == 0 && p.r.err == nil:
			p.end, p.left = 1, []byte{0, 0, 0xff, 0xff}
		default:
			p.r.err = errProtocol
		}
	}
	n := copy(b, p.left)
	p.left = p.left[n:]
	return n, nil
}
