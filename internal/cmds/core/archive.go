package core

import (
	"archive/tar"
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/cmds/core/pack"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

func init() {
	bin(tarCmd, "tar")
}

const (
	maxUnpack  = 32 << 20 // all that one archive may turn into, about what the file system would take
	maxMembers = 4096
)

// ration stops a reader once maxUnpack bytes have come out of it, whatever the archive says of itself.
type ration struct {
	ctx  context.Context
	r    io.Reader
	left *int64
}

func newRation(ctx context.Context, r io.Reader) *ration {
	n := int64(maxUnpack)
	return &ration{ctx, r, &n}
}

func (r *ration) Read(b []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	if *r.left <= 0 {
		return 0, errTooMuch
	}
	n, err := r.r.Read(b[:min(int64(len(b)), *r.left)])
	*r.left -= int64(n)
	return n, err
}

// packed names the compression a file starts with.
func packed(b []byte) string {
	for _, m := range [][2]string{{"\x1f\x8b", "gzip"}, {"BZh", "bzip2"}, {"\xfd7zXZ\x00", "xz"}, {"\x28\xb5\x2f\xfd", "zstd"}} {
		if bytes.HasPrefix(b, []byte(m[0])) {
			return m[1]
		}
	}
	return ""
}

func tarCmd(ctx context.Context, p *shell.Proc) int {
	args, lacks := tarArgs(p.Args)
	if lacks != "" {
		errf(p, "Old option '%s' requires an argument.", lacks)
		mistake(p, 2)
		return 2
	}
	f, st := parseArgs(p, tarSpec, 2, args)
	if f == nil {
		return st
	}
	if f.has("usage") {
		_, _ = io.WriteString(p.Stdout, "Usage: tar [-AcdrtuxGnSkUWOmpsMBiajJzZhPlRvwo?] [-g FILE] [-C DIR] [-T FILE]\n            [-X FILE] [-f ARCHIVE] [-F NAME] [-L NUMBER] [-b BLOCKS]\n            [-H FORMAT] [-V TEXT] [-I PROG] [-K MEMBER-NAME] [-N DATE] [FILE]...\n")
		return 0
	}
	t := &tarrer{p: p, f: f, o: stdout(p)}
	defer t.o.flush()
	if !t.sorts() {
		return 2
	}
	if !t.actions() || !t.operands(ctx) || !t.changes(ctx) {
		return t.fatal()
	}
	switch f.last("c", "x", "t", "r", "u", "d", "A", "delete") {
	case "c":
		return t.create(ctx)
	case "x", "t":
		return t.extract(ctx)
	case "d":
		return t.compare(ctx)
	case "delete":
		return t.update(ctx)
	case "r", "u", "A":
		if name := f.get("f", "-"); !exists(p, name) {
			return t.create(ctx)
		}
		return t.update(ctx)
	}
	errf(p, "You must specify one of the '-Acdtrux', '--delete' or '--test-label' options")
	warn(p, "Try '%s --help' or '%s --usage' for more information.", p.Name, p.Name)
	return 2
}

type tarrer struct {
	p      *shell.Proc
	f      *flags
	o      *out
	dir    string
	status int
	n      int // members
	size   int
	wide   int             // of the columns with the owner and size
	cut    string          // why the archive ends early
	child  string          // what the decompressor said of it
	said   map[string]bool // notes about leading slashes, given once each
	links  map[uint64]string
	names  []tarName
	format tar.Format // 0 for GNU
	except []string   // --exclude and -X
	change changes
	packed []string             // the files that went in, for --remove-files
	have   map[string]time.Time // the times of what is in the archive, for -u
	sink   *counter             // where members go at once, when there is too much of them to hold
	pieces *bodyWriter          // and if that is a file, what it is put together from
	bodies map[string]*vfs.Body // what members hold that are too big to unpack
	hinted bool                 // that patterns need --wildcards has been said
}

func (t *tarrer) fatal() int {
	t.o.flush()
	errf(t.p, "Error is not recoverable: exiting now")
	return 2
}

func (t *tarrer) fail(format string, a ...any) {
	t.o.flush()
	errf(t.p, format, a...)
	t.status = 2
}

// last says what the decompressor would have, once its output has run out.
func (t *tarrer) last() {
	if t.child != "" {
		t.o.flush()
		warn(t.p, "%s", t.child)
	}
}

func (t *tarrer) end() int {
	t.o.flush()
	if t.status != 0 {
		errf(t.p, "Exiting with failure status due to previous errors")
	}
	return t.status
}

// strip takes the leading slashes and anything up to a ".." off a name.
func (t *tarrer) strip(n, what string) string {
	if t.f.has("P") {
		return n
	}
	s := n
	if i := strings.LastIndex("/"+s+"/", "/../"); i >= 0 {
		s = s[min(len(s), i+3):]
	}
	s = strings.TrimLeft(s, "/")
	if cut := n[:len(n)-len(s)]; cut != "" && !t.said[what] {
		if t.said == nil {
			t.said = map[string]bool{}
		}
		t.said[what] = true
		t.o.flush()
		errf(t.p, "Removing leading `%s' from %s", cut, what)
	}
	return s
}

// long is a line of tar -tv.
func (t *tarrer) long(h *tar.Header) {
	who := func(s string, id int) string {
		if s == "" || t.f.has("numeric-owner") {
			return strconv.Itoa(id)
		}
		return s
	}
	owner := who(h.Uname, h.Uid) + "/" + who(h.Gname, h.Gid)
	kind := map[byte]string{tar.TypeDir: "d", tar.TypeSymlink: "l", tar.TypeLink: "h", tar.TypeChar: "c", tar.TypeBlock: "b", tar.TypeFifo: "p"}[h.Typeflag]
	if kind == "" {
		kind = "-"
	}
	mode := modeString(fromOctal(uint32(h.Mode & 0o7777)))
	size := strconv.FormatInt(h.Size, 10)
	if kind == "c" || kind == "b" {
		size = fmt.Sprintf("%d,%d", h.Devmajor, h.Devminor)
	}
	at := "2006-01-02 15:04"
	if t.f.has("full-time") {
		at += ":05"
	}
	t.wide = max(t.wide, 19, len(owner)+1+len(size)) // it widens as it goes
	t.o.f("%s%s %s %*s %s %s", kind, mode[1:10], owner, t.wide-len(owner)-1, size, h.ModTime.In(now(t.p).Location()).Format(at), h.Name)
	switch h.Typeflag {
	case tar.TypeSymlink:
		t.o.s(" -> ", h.Linkname)
	case tar.TypeLink:
		t.o.s(" link to ", h.Linkname)
	}
	t.o.s("\n")
}

// source opens the archive to read, decompressed.
func (t *tarrer) source(ctx context.Context) ([]byte, bool) {
	name := t.f.get("f", "-")
	if name == "-" && t.p.IsTTY(0) {
		errf(t.p, "Refusing to read archive contents from terminal (missing -f option?)")
		return nil, false
	}
	b, err := slurpFile(ctx, t.p, name)
	if err != nil {
		child := t.p.Name
		if t.f.has("z", "j", "J", "zstd") {
			child += " (child)"
			warn(t.p, "%s: %s: Cannot open: %s\n%s: Error is not recoverable: exiting now", child, name, errno(err), child)
			errf(t.p, "Child returned status 2")
			return nil, false
		}
		errf(t.p, "%s: Cannot open: %s", name, errno(err))
		return nil, false
	}
	return t.unpack(ctx, b)
}

// tarBlock is what an archive is made of.
const tarBlock = 512

// zeroed reports whether an archive with no members is one, two blocks of zeros, rather than nothing at all.
func zeroed(b []byte) bool { return len(b) >= 512 && len(bytes.Trim(b[:512], "\x00")) == 0 }

// unpack undoes the compression, which the options name or the first bytes tell.
func (t *tarrer) unpack(ctx context.Context, b []byte) ([]byte, bool) {
	if prog := t.f.get("I", ""); prog != "" {
		var res bytes.Buffer
		if st := with(t.p, bytes.NewReader(b), &capture{&res, maxUnpack}, nil).Script(ctx, prog+" -d"); st != 0 {
			errf(t.p, "Child returned status %d", st)
			return nil, false
		}
		return res.Bytes(), true
	}
	kind := packed(b)
	if want := tarPacker(t.f, ""); want != "" {
		if kind != want {
			status := 1
			switch want {
			case "gzip":
				warn(t.p, "\ngzip: stdin: not in gzip format")
			case "bzip2":
				warn(t.p, "bzip2: (stdin) is not a bzip2 file.")
				status = 2
			case "zstd":
				warn(t.p, "zstd: /*stdin*\\: unsupported format")
			default:
				warn(t.p, "xz: (stdin): File format not recognized")
			}
			errf(t.p, "Child returned status %d", status)
			return nil, false
		}
	}
	var res bytes.Buffer
	var err error
	switch kind {
	case "gzip":
		var z *gzip.Reader
		if z, err = gzip.NewReader(bytes.NewReader(b)); err == nil {
			_, err = io.Copy(&res, newRation(ctx, z))
		}
	case "bzip2":
		_, err = io.Copy(&res, newRation(ctx, bzip2.NewReader(bytes.NewReader(b))))
	case "xz":
		var data []byte
		data, err = pack.UnXZ(ctx, b, maxUnpack)
		res.Write(data)
	case "zstd":
		warn(t.p, "%s (child): zstd: Cannot exec: No such file or directory\n%s (child): Error is not recoverable: exiting now", t.p.Name, t.p.Name)
		errf(t.p, "Child returned status 2")
		return nil, false
	default:
		return b, true
	}
	switch {
	case err == nil:
	case errors.Is(err, errTooMuch), errors.Is(err, pack.ErrTooMuch):
		t.cut = "Cannot write: No space left on device"
	default: // what there was is unpacked first, and then these two lines come
		if t.cut = "Unexpected EOF in archive"; kind == "bzip2" && res.Len() == 0 {
			warn(t.p, "\nbzip2: Compressed file ends unexpectedly;\n\tperhaps it is corrupted?  *Possible* reason follows.\nbzip2: Inappropriate ioctl for device\n\tInput file = (stdin), output file = (stdout)\n%s", bzip2Corrupt)
			errf(t.p, "Child returned status 2")
			return nil, false
		}
		switch kind {
		case "gzip":
			t.child = "\ngzip: stdin: unexpected end of file\ntar: Unexpected EOF in archive"
		default:
			t.child = "xz: (stdin): " + err.Error()
		}
	}
	return res.Bytes(), true
}

// tarPacker names the program that -z, -j, -J or --zstd ask for, or with -a the name of the archive.
func tarPacker(f *flags, name string) string {
	if k := f.last("z", "j", "J", "zstd"); k != "" {
		return map[string]string{"z": "gzip", "j": "bzip2", "J": "xz", "zstd": "zstd"}[k]
	}
	if name != "" && f.has("a") {
		switch {
		case hasAny(name, "gz", ".taz"):
			return "gzip"
		case hasAny(name, ".bz2", ".tbz", ".tbz2", ".tz2"):
			return "bzip2"
		case hasAny(name, ".xz", ".txz"):
			return "xz"
		case hasAny(name, ".zst", ".tzst"):
			return "zstd"
		}
	}
	return ""
}

func (t *tarrer) extract(ctx context.Context) int {
	p := t.p
	list := t.f.last("x", "t") == "t"
	if list {
		if l, ok := t.listing(ctx); ok {
			hit := make([]bool, len(t.f.args))
			for _, h := range l {
				if len(hit) > 0 && !within(t.f.args, h.Name, hit, t.f.has("wildcards")) || t.excluded(h.Name) {
					continue
				}
				if t.f.has("v") {
					t.long(h)
				} else {
					t.o.s(h.Name, "\n")
				}
			}
			t.missing(hit)
			return t.end()
		}
	}
	b, ok := []byte(nil), false
	if !list {
		b, ok = t.wanted(ctx)
	}
	if !ok {
		b, ok = t.source(ctx)
	}
	if !ok {
		return t.fatal()
	}
	skip, _ := strconv.Atoi(t.f.get("strip-components", "0"))
	hit := make([]bool, len(t.f.args))
	want := func(n string) bool {
		return len(hit) == 0 || within(t.f.args, n, hit, t.f.has("wildcards"))
	}
	type late struct {
		full string
		at   time.Time
		mode fs.FileMode
	}
	var dirs []late // times and modes of directories, set once they are full
	if t.cut == "" && len(b) >= tarBlock {
		b = b[:len(b)/tarBlock*tarBlock] // the start of a block is not looked at
	}
	r, after := bytes.NewReader(b), 0 // after the last member
	z := tar.NewReader(r)
	for t.o.ok {
		h, err := z.Next()
		short := false // of the data its header promises
		if err == nil {
			at := len(b) - r.Len()
			if after = at; h.Typeflag == tar.TypeReg && h.Size <= math.MaxInt64-tarBlock && h.PAXRecords == nil {
				after = at + int(min((h.Size+tarBlock-1)/tarBlock*tarBlock, math.MaxInt32))
				short = t.cut == "" && after > len(b)
			}
		}
		if errors.Is(err, io.EOF) && t.cut != "" {
			err = io.ErrUnexpectedEOF
		} else if errors.Is(err, io.EOF) {
			if t.n == 0 && !zeroed(b) {
				t.fail("This does not look like a tar archive")
			} else if len(b)-after == tarBlock {
				t.o.flush()
				errf(p, "A lone zero block at %d", len(b)/tarBlock)
			}
			break
		}
		if err != nil {
			if t.n == 0 && t.cut == "" && (errors.Is(err, tar.ErrHeader) || errors.Is(err, io.ErrUnexpectedEOF)) {
				if t.fail("This does not look like a tar archive"); len(b) >= 512 {
					t.fail("Skipping to next header")
				}
				break
			}
			switch {
			case t.cut != "" && t.child == "":
				t.fail("%s", t.cut)
			case errors.Is(err, io.ErrUnexpectedEOF):
				t.last()
				t.fail("Unexpected EOF in archive")
				return t.fatal()
			case errors.Is(err, tar.ErrHeader):
				t.fail("Skipping to next header")
			default:
				t.fail("Read error in archive: Input/output error")
				return t.fatal()
			}
			break
		}
		if t.n++; t.n > maxMembers {
			t.fail("Cannot mkdir: No space left on device")
			break
		}
		whole := t.bodies[h.Name]
		if whole != nil {
			h.Size = whole.Size()
		}
		t.strip(h.Name, "member names")
		if h.Typeflag == tar.TypeLink {
			h.Linkname = t.strip(h.Linkname, "hard link targets")
		}
		if !want(h.Name) || t.excluded(h.Name) {
			if short {
				t.fail("Unexpected EOF in archive")
				return t.fatal()
			}
			continue
		}
		if list {
			if t.change.shown {
				h.Name = t.renamed(ctx, h.Name)
			}
			if t.f.has("v") {
				t.long(h)
			} else {
				t.o.s(h.Name, "\n")
			}
			if short {
				t.fail("Unexpected EOF in archive")
				return t.fatal()
			}
			continue
		}
		cutPath := func(n string) string {
			parts := strings.Split(strings.Trim(n, "/"), "/")
			return strings.Join(parts[min(max(skip, 0), len(parts)):], "/")
		}
		name := t.renamed(ctx, h.Name)
		if h.Linkname != "" {
			h.Linkname = t.renamed(ctx, h.Linkname)
		}
		if t.change.shown {
			h.Name = name
		}
		if skip > 0 {
			if name = cutPath(name); name == "" {
				continue
			}
			if h.Typeflag == tar.TypeLink {
				h.Linkname = cutPath(h.Linkname)
			}
		}
		if t.f.has("v") {
			switch {
			case t.f.has("O"): // what it unpacks has standard output to itself
				t.o.flush()
				warn(p, "%s", h.Name)
			case len(t.f.all("v")) > 1:
				t.long(h)
			default:
				t.o.s(h.Name, "\n")
			}
		}
		if name = t.strip(name, "member names"); name == "" {
			continue
		}
		if t.f.has("to-command") {
			if h.Typeflag == tar.TypeReg {
				t.command(ctx, h, z)
			}
			continue
		}
		if t.f.has("O") {
			if whole != nil {
				copyOut(ctx, t.o, onDisk(ctx, p, p.FS.View(whole, h.Name)))
			} else if h.Typeflag == tar.TypeReg {
				_, _ = io.Copy(t.o.b, z) //nolint:gosec // rationed before
			}
			continue
		}
		full := vfs.Abs(p.Path(t.dir), name)
		if d := path.Dir(full); !exists(p, d) {
			_ = p.FS.MkdirAll(d, 0o755)
		}
		if t.f.has("k", "skip-old-files") && h.Typeflag != tar.TypeDir && exists(p, full) {
			if t.f.has("k") {
				t.taken(h, name)
			}
			continue
		}
		mode := fromOctal(uint32(h.Mode & 0o7777))
		if p.User.UID != 0 && !t.f.has("p") {
			mode &^= 0o022
		}
		at := h.ModTime
		if t.f.has("m") {
			at = p.Now()
		}
		switch h.Typeflag {
		case tar.TypeDir:
			if !isDir(p, full) {
				err = p.FS.Mkdir(full, 0o755)
			}
			if err != nil {
				t.fail("%s: Cannot mkdir: %s", name, errno(err))
				continue
			}
			dirs = append(dirs, late{full, at, mode})
		case tar.TypeSymlink:
			_ = p.FS.Remove(full)
			if err := p.FS.Symlink(h.Linkname, full); err != nil {
				t.fail("%s: Cannot create symlink to %s: %s", name, curly(h.Linkname), errno(err))
			} else {
				_ = p.FS.SetTimes(full, at, at, false)
			}
			continue
		case tar.TypeLink:
			_ = p.FS.Remove(full)
			if err := p.FS.Link(vfs.Abs(p.Path(t.dir), h.Linkname), full); err != nil {
				t.fail("%s: Cannot hard link to %s: %s", name, curly(h.Linkname), errno(err))
				continue
			}
		case tar.TypeReg:
			var b bytes.Buffer
			_, err := io.Copy(&bounded{ctx, &b}, z) //nolint:gosec // rationed before
			if err == nil || b.Len() > 0 {
				var werr error
				if i, e := p.FS.Lstat(full); e == nil && !i.Mode.IsDir() && !t.f.has("overwrite") {
					werr = p.FS.Remove(full) // tar replaces a file rather than writing through a link
				}
				if werr == nil && whole != nil {
					werr = p.FS.WriteBody(full, whole, false, mode)
				} else if werr == nil {
					werr = drop(p, full, b.Bytes(), mode)
				}
				if werr != nil {
					t.fail("%s: Cannot open: %s", name, errno(werr))
				}
			}
			shell.Release(ctx, int64(b.Len())) // the file system counts it from here
			if errors.Is(err, errTooMuch) {
				t.fail("%s: Cannot write: No space left on device", name)
			} else if err != nil {
				t.last()
				t.fail("Unexpected EOF in archive")
				if short {
					t.fail("Unexpected EOF in archive") // once for the file and once for what follows it
				}
				return t.fatal()
			}
		default: // devices need more than a container has
			t.fail("%s: Cannot mknod: Operation not permitted", name)
			continue
		}
		if p.User.UID == 0 && !t.f.has("o") {
			_ = p.FS.Chown(full, h.Uid, h.Gid)
		}
		if h.Typeflag != tar.TypeDir {
			_ = p.FS.Chmod(full, mode)
			_ = p.FS.Chtimes(full, at)
		}
	}
	for i := len(dirs) - 1; i >= 0; i-- {
		_ = p.FS.Chmod(dirs[i].full, dirs[i].mode)
		_ = p.FS.Chtimes(dirs[i].full, dirs[i].at)
	}
	t.missing(hit)
	t.checkpoints(ctx, "Read", len(b))
	t.totals("read", len(b))
	return t.end()
}

func (t *tarrer) create(ctx context.Context) int {
	if len(t.names) == 0 && !t.f.has("T") {
		errf(t.p, "Cowardly refusing to create an empty archive")
		warn(t.p, "Try '%s --help' or '%s --usage' for more information.", t.p.Name, t.p.Name)
		return 2
	}
	name := t.f.get("f", "-")
	if name == "-" && t.p.IsTTY(1) {
		errf(t.p, "Refusing to write archive contents to terminal (missing -f option?)")
		return t.fatal()
	}
	kind := tarPacker(t.f, name)
	if kind == "zstd" {
		warn(t.p, "%s (child): zstd: Cannot exec: No such file or directory\n%s (child): Error is not recoverable: exiting now", t.p.Name, t.p.Name)
		errf(t.p, "Child returned status 2")
		return t.fatal()
	}
	if name != "-" { // it is opened first: a directory that is not there is told before a member that is not
		if err := save(t.p, name, nil, umasked, false); err != nil {
			errf(t.p, "%s: Cannot open: %s", name, errno(err))
			return t.fatal()
		}
	}
	var b bytes.Buffer
	c := &counter{w: &bounded{ctx, &b}}
	switch t.f.get("format", map[bool]string{true: "pax"}[t.f.has("posix")]) {
	case "ustar", "v7":
		t.format = tar.FormatUSTAR
	case "posix", "pax":
		t.format = tar.FormatPAX
	case "gnu", "oldgnu", "":
	default:
		errf(t.p, "%s: Invalid archive format", t.f.get("format", ""))
		return t.fatal()
	}
	if t.weigh(ctx) > tooBig {
		return t.stream(ctx, name, kind)
	}
	a := tar.NewWriter(c)
	t.add(ctx, a, name)
	_ = a.Close()
	const block = 10 << 10 // tar writes whole ones
	_, _ = c.w.Write(make([]byte, (block-c.n%block)%block))
	data := gnuTar(b.Bytes())
	if prog := t.f.get("I", ""); prog != "" {
		var res bytes.Buffer
		if st := with(t.p, bytes.NewReader(data), &capture{&res, maxUnpack}, nil).Script(ctx, prog); st != 0 {
			errf(t.p, "Child returned status %d", st)
			return t.fatal()
		}
		data = res.Bytes()
	} else if kind != "" {
		data = squeeze(ctx, kind, data)
	}
	t.checkpoints(ctx, "Write", b.Len())
	t.totals("written", b.Len())
	st := t.store(name, data)
	if t.f.has("remove-files") {
		t.remove()
	}
	return st
}

type counter struct {
	w io.Writer
	n int
}

func (c *counter) Write(b []byte) (int, error) { c.n += len(b); return c.w.Write(b) }

// members reads the whole of an archive for the operations that write it again. It gives up its place on failure.
func (t *tarrer) members(ctx context.Context) (list []*tar.Header, data [][]byte, ok bool) {
	b, ok := t.source(ctx)
	if !ok {
		return nil, nil, false
	}
	if list, data = tarMembers(b); list == nil && len(b) > 0 && !zeroed(b) {
		t.fail("This does not look like a tar archive")
		return nil, nil, false
	}
	return list, data, true
}

func tarMembers(b []byte) (list []*tar.Header, data [][]byte) {
	total := int64(0)
	for z := tar.NewReader(bytes.NewReader(b)); len(list) < maxMembers; {
		h, err := z.Next()
		if err != nil {
			break
		}
		var d bytes.Buffer
		if _, err := io.Copy(&d, io.LimitReader(z, maxSlurp-total)); err != nil { // a file with holes may be any size
			break
		}
		total += int64(d.Len())
		list, data = append(list, h), append(data, d.Bytes())
	}
	return list, data
}

// update adds to an archive that exists, or with --delete takes away.
func (t *tarrer) update(ctx context.Context) int {
	if t.f.has("z", "j", "J") {
		errf(t.p, "Cannot update compressed archives")
		warn(t.p, "Try '%s --help' or '%s --usage' for more information.", t.p.Name, t.p.Name)
		return 2
	}
	if b, err := slurpFile(ctx, t.p, t.f.get("f", "-")); err == nil && packed(b) != "" {
		errf(t.p, "Cannot update compressed archives")
		return t.fatal()
	}
	list, data, ok := t.members(ctx)
	if !ok {
		return t.fatal()
	}
	var b bytes.Buffer
	a := tar.NewWriter(&bounded{ctx, &b})
	hit := make([]bool, len(t.f.args))
	t.have = map[string]time.Time{}
	for i, h := range list {
		t.have[strings.TrimSuffix(h.Name, "/")] = h.ModTime
		if t.f.last("r", "u", "delete") == "delete" && within(t.f.args, h.Name, hit, false) {
			continue
		}
		if a.WriteHeader(h) != nil {
			break
		}
		_, _ = a.Write(data[i])
	}
	name := t.f.get("f", "-")
	switch t.f.last("r", "u", "A", "delete") {
	case "delete":
		t.missing(hit)
	case "A":
		for _, n := range t.f.args {
			more, err := slurpFile(ctx, t.p, n)
			if err != nil {
				errf(t.p, "%s: Cannot open: %s", n, errno(err))
				return t.fatal()
			}
			list, data := tarMembers(more)
			for i, h := range list {
				if a.WriteHeader(h) == nil {
					_, _ = a.Write(data[i])
				}
			}
		}
	default:
		t.add(ctx, a, name)
	}
	_ = a.Close()
	const block = 10 << 10
	b.Write(make([]byte, (block-b.Len()%block)%block))
	return t.store(name, gnuTar(b.Bytes()))
}

// gnuTar takes the device numbers, which archive/tar writes for every member, out of those that are no devices, as
// GNU tar leaves them.
func gnuTar(b []byte) []byte {
	for at := 0; at+512 <= len(b); {
		h := b[at : at+512]
		if string(h[257:265]) != "ustar  \x00" {
			break
		}
		if h[156] != tar.TypeChar && h[156] != tar.TypeBlock {
			clear(h[329:345])
			copy(h[148:156], "        ")
			sum := 0
			for _, c := range h {
				sum += int(c)
			}
			copy(h[148:156], fmt.Sprintf("%06o\x00 ", sum))
		}
		size, err := strconv.ParseInt(strings.Trim(string(h[124:135]), "\x00 "), 8, 64)
		if err != nil || size < 0 {
			break
		}
		at += 512 + int(size+511)/512*512
	}
	return b
}

// within reports whether a member is one of those named, or below one.
func within(names []string, n string, hit []bool, wildcards bool) bool {
	n = strings.TrimSuffix(n, "/")
	for i, a := range names {
		a = strings.TrimSuffix(a, "/")
		if a == n || strings.HasPrefix(n, a+"/") || wildcards && fnmatch(a, n, false) {
			hit[i] = true
			return true
		}
	}
	return false
}

// compare is tar -d: what is different on the disk.
func (t *tarrer) compare(ctx context.Context) int {
	list, data, ok := t.members(ctx)
	if !ok {
		return t.fatal()
	}
	hit := make([]bool, len(t.f.args))
	differ := func(format string, a ...any) { t.o.f(format+"\n", a...); t.status = max(t.status, 1) }
	for i, h := range list {
		if len(hit) > 0 && !within(t.f.args, h.Name, hit, false) {
			continue
		}
		if t.f.has("v") {
			t.o.s(h.Name, "\n")
		}
		f, err := t.p.FS.Lstat(vfs.Abs(t.p.Path(t.dir), h.Name))
		if err != nil {
			t.o.flush()
			warn(t.p, "%s: %s: Warning: Cannot stat: %s", t.p.Name, h.Name, errno(err))
			t.status = max(t.status, 1)
			continue
		}
		if h.Typeflag == tar.TypeLink {
			continue
		}
		if octal(f.Mode) != uint32(h.Mode&0o7777) && h.Typeflag != tar.TypeSymlink { //nolint:gosec // masked
			differ("%s: Mode differs", h.Name)
		}
		if f.UID != h.Uid {
			differ("%s: Uid differs", h.Name)
		}
		if f.GID != h.Gid {
			differ("%s: Gid differs", h.Name)
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		if !f.MTime.Truncate(time.Second).Equal(h.ModTime) {
			differ("%s: Mod time differs", h.Name)
		}
		if f.Len() != h.Size {
			differ("%s: Size differs", h.Name)
		} else if b, err := t.p.FS.ReadFile(f.Path); err == nil && !bytes.Equal(b, data[i]) {
			differ("%s: Contents differ", h.Name)
		}
	}
	t.o.flush()
	return t.status
}

func (t *tarrer) store(name string, b []byte) int {
	if name == "-" {
		t.o.w(b)
	} else if err := save(t.p, name, b, umasked, false); err != nil {
		errf(t.p, "%s: Cannot open: %s", name, errno(err))
		return t.fatal()
	}
	return t.end()
}

func (t *tarrer) add(ctx context.Context, a *tar.Writer, archive string) {
	p := t.p
	ids := loadIDs(p)
	for _, at := range t.names {
		n, full := at.name, vfs.Abs(p.Path(at.dir), at.name)
		if _, err := p.FS.Lstat(full); err != nil {
			t.fail("%s: Cannot stat: %s", n, errno(err))
			continue
		}
		walk(ctx, p.FS, full, func(i vfs.Info, depth int) bool {
			if depth > 0 && t.f.last("recursion", "no-recursion") == "no-recursion" {
				return false
			}
			name := strings.TrimSuffix(n, "/") + strings.TrimPrefix(i.Path, full)
			if full == "/" {
				name = i.Path
			}
			if t.excluded(name) {
				return false
			}
			if archive != "-" && i.Path == loc(p, archive) {
				t.o.flush()
				errf(p, "%s: archive cannot contain itself; not dumped", name)
				return true
			}
			if t.n++; t.n > maxMembers || !t.o.ok {
				return false
			}
			if t.f.has("u") && !t.newer(t.strip(name, "member names"), i) {
				return true
			}
			h := &tar.Header{Name: name, Mode: int64(octal(i.Mode)), Uid: i.UID, Gid: i.GID, Uname: ids.user(i.UID), Gname: ids.group(i.GID), ModTime: i.MTime.Truncate(time.Second), Typeflag: tar.TypeReg, Format: t.format | tar.FormatGNU*tar.Format(b2i(t.format == 0))}
			var data []byte
			switch {
			case i.Mode.IsDir():
				h.Typeflag = tar.TypeDir
				h.Name += "/"
			case i.Mode&fs.ModeSymlink != 0:
				h.Typeflag, h.Linkname = tar.TypeSymlink, i.Target
			case !i.Mode.IsRegular():
				if h.Typeflag = tar.TypeFifo; i.Mode&fs.ModeSocket != 0 {
					t.o.flush()
					errf(p, "%s: socket ignored", name)
					return true
				}
				if major, minor, ok := i.Device(); ok {
					h.Devmajor, h.Devminor = int64(major), int64(minor)
					h.Typeflag = map[bool]byte{true: tar.TypeChar, false: tar.TypeBlock}[i.Mode&fs.ModeCharDevice != 0]
				}
			case t.links[i.Ino] != "":
				h.Typeflag, h.Linkname = tar.TypeLink, t.links[i.Ino]
			case t.sink != nil:
				h.Size = i.Len()
			default:
				if t.size += int(min(i.Len(), maxSlurp)); t.size > maxSlurp {
					t.fail("%s: Wrote only 4096 of 10240 bytes", archive)
					t.o.ok = false
					return false
				}
				b, err := p.FS.ReadFile(i.Path)
				if err != nil {
					t.fail("%s: Cannot open: %s", name, errno(err))
					return true
				}
				data, h.Size = b, int64(len(b))
			}
			if h.Name = t.strip(h.Name, "member names"); h.Name == "" {
				h.Name = "./"
			}
			if h.Typeflag == tar.TypeReg && p.FS.Links(i) > 1 {
				if t.links == nil {
					t.links = map[uint64]string{}
				}
				t.links[i.Ino] = t.strip(name, "hard link targets")
			}
			was := *h
			if t.alter(ctx, h); t.change.shown {
				was.Name, name = h.Name, strings.TrimSuffix(h.Name, "/")
			}
			if t.f.has("v") {
				show := name + map[bool]string{true: "/"}[i.Mode.IsDir() && !strings.HasSuffix(name, "/")]
				if archive == "-" {
					warn(p, "%s", show)
				} else if len(t.f.all("v")) > 1 {
					was.Name = show
					t.long(&was)
				} else {
					t.o.s(show, "\n")
				}
			}
			if t.sink != nil {
				if err := t.emit(ctx, h, i); err != nil {
					t.o.ok = false
					return false
				}
				t.packed = append(t.packed, i.Path)
				return true
			}
			if a.WriteHeader(h) == nil {
				_, _ = a.Write(data)
				t.packed = append(t.packed, i.Path)
			}
			return true
		})
	}
}
