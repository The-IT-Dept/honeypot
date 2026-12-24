package core

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

func init() {
	bin(tarCmd, "tar")
	each(gzipCmd, "gzip", "gunzip", "zcat")
	each(bzip2Cmd, "bzip2", "bunzip2", "bzcat")
	bin(unzip, "unzip")
	bin(zipCmd, "zip")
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

// oldStyle turns tar's bundle without a dash ("xzf a.tgz") into ordinary options.
func oldStyle(args []string) []string {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return args
	}
	rest := args[1:]
	var l []string
	for _, c := range args[0] {
		l = append(l, "-"+string(c))
		if strings.ContainsRune("fCTXbg", c) && len(rest) > 0 {
			l = append(l, rest[0])
			rest = rest[1:]
		}
	}
	return append(l, rest...)
}

func tarCmd(ctx context.Context, p *shell.Proc) int {
	f, st := parseArgs(p, "c,create x,extract,get t,list r,append u,update v,verbose z,gzip,gunzip,ungzip j,bzip2 J,xz a,auto-compress f:,file C:,directory "+
		"k,keep-old-files p,preserve-permissions,same-permissions P,absolute-names m,touch o,no-same-owner O,to-stdout h,dereference S,sparse T:,files-from X:,exclude-from "+
		"b: B ,strip-components: ,exclude: ,wildcards ,overwrite ,same-owner ,numeric-owner ,owner: ,group: ,mode: ,mtime: ,no-same-permissions ,zstd ,totals "+
		",checkpoint? ,checkpoint-action: ,ignore-failed-read ,warning: ,sort: ,one-file-system ,force-local ,no-recursion ,format: ,transform: ,skip-old-files ,exclude-vcs", 2, oldStyle(p.Args))
	if f == nil {
		return st
	}
	t := &tarrer{p: p, f: f, o: stdout(p)}
	defer t.o.flush()
	for _, d := range f.all("C") {
		if t.dir = vfs.Abs(p.Path(t.dir), d); !isDir(p, t.dir) {
			errf(p, "%s: Cannot open: %s", d, map[bool]string{true: "Not a directory", false: "No such file or directory"}[exists(p, t.dir)])
			return t.fatal()
		}
	}
	switch f.last("c", "x", "t", "r", "u") {
	case "c":
		return t.create(ctx)
	case "x", "t":
		return t.extract(ctx)
	case "r", "u":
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
	slash  bool // the note about leading slashes has been given
	n      int  // members
	size   int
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
	if cut := n[:len(n)-len(s)]; cut != "" && !t.slash {
		t.slash = true
		t.o.flush()
		errf(t.p, "Removing leading `%s' from %s", cut, what)
	}
	return s
}

func (t *tarrer) excluded(n string) bool {
	for _, g := range t.f.all("exclude") {
		for s := strings.TrimSuffix(n, "/"); s != "" && s != "." && s != "/"; s = path.Dir(s) {
			if ok, _ := path.Match(g, s); ok {
				return true
			}
			if ok, _ := path.Match(g, path.Base(s)); ok {
				return true
			}
			if strings.TrimSuffix(g, "/") == s {
				return true
			}
		}
	}
	return false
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
	t.o.f("%s%s %s %*d %s %s", kind, mode[1:10], owner, max(18-len(owner), 1), h.Size, h.ModTime.UTC().Format("2006-01-02 15:04"), h.Name)
	switch h.Typeflag {
	case tar.TypeSymlink:
		t.o.s(" -> ", h.Linkname)
	case tar.TypeLink:
		t.o.s(" link to ", h.Linkname)
	}
	t.o.s("\n")
}

// source opens the archive to read, decompressed.
func (t *tarrer) source(ctx context.Context) (io.Reader, bool) {
	name := t.f.get("f", "-")
	if name == "-" && t.p.IsTTY(0) {
		errf(t.p, "Refusing to read archive contents from terminal (missing -f option?)")
		return nil, false
	}
	b, err := slurpFile(ctx, t.p, name)
	if err != nil {
		child := t.p.Name
		if t.f.has("z", "j", "J") {
			child += " (child)"
			warn(t.p, "%s: %s: Cannot open: %s\n%s: Error is not recoverable: exiting now", child, name, errno(err), child)
			errf(t.p, "Child returned status 2")
			return nil, false
		}
		errf(t.p, "%s: Cannot open: %s", name, errno(err))
		return nil, false
	}
	kind := packed(b)
	want := map[string]string{"z": "gzip", "j": "bzip2", "J": "xz"}[t.f.last("z", "j", "J")]
	if want != "" && kind != want {
		switch want {
		case "gzip":
			warn(t.p, "\ngzip: stdin: not in gzip format")
		case "bzip2":
			warn(t.p, "bzip2: (stdin) is not a bzip2 file.")
			errf(t.p, "Child returned status 2")
			return nil, false
		default:
			warn(t.p, "xz: (stdin): File format not recognized")
		}
		errf(t.p, "Child returned status 1")
		return nil, false
	}
	r := newRation(ctx, bytes.NewReader(b))
	switch kind {
	case "gzip":
		z, err := gzip.NewReader(bytes.NewReader(b))
		if err != nil {
			warn(t.p, "\ngzip: stdin: unexpected end of file")
			errf(t.p, "Child returned status 1")
			return nil, false
		}
		r.r = z
	case "bzip2":
		r.r = bzip2.NewReader(bytes.NewReader(b))
	case "xz", "zstd":
		warn(t.p, "%s (child): %s: Cannot exec: No such file or directory\n%s (child): Error is not recoverable: exiting now", t.p.Name, kind, t.p.Name)
		errf(t.p, "Child returned status 2")
		return nil, false
	}
	return r, true
}

func (t *tarrer) extract(ctx context.Context) int {
	p := t.p
	r, ok := t.source(ctx)
	if !ok {
		return t.fatal()
	}
	list := t.f.last("x", "t") == "t"
	skip, _ := strconv.Atoi(t.f.get("strip-components", "0"))
	hit := make([]bool, len(t.f.args))
	want := func(n string) bool {
		if len(hit) == 0 {
			return true
		}
		n = strings.TrimSuffix(n, "/")
		for i, a := range t.f.args {
			a = strings.TrimSuffix(a, "/")
			ok := a == n || strings.HasPrefix(n, a+"/")
			if !ok && t.f.has("wildcards") {
				ok, _ = path.Match(a, n)
			}
			if ok {
				hit[i] = true
				return true
			}
		}
		return false
	}
	type late struct {
		full string
		at   time.Time
		mode fs.FileMode
	}
	var dirs []late // times and modes of directories, set once they are full
	z := tar.NewReader(r)
	for t.o.ok {
		h, err := z.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			if t.n == 0 && errors.Is(err, tar.ErrHeader) {
				t.fail("This does not look like a tar archive")
				break
			}
			switch {
			case errors.Is(err, errTooMuch):
				t.fail("Cannot write: No space left on device")
			case errors.Is(err, io.ErrUnexpectedEOF):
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
		if !want(h.Name) || t.excluded(h.Name) {
			continue
		}
		if list {
			if t.f.has("v") {
				t.long(h)
			} else {
				t.o.s(h.Name, "\n")
			}
			continue
		}
		name := h.Name
		if skip > 0 {
			parts := strings.Split(strings.Trim(name, "/"), "/")
			if len(parts) <= skip {
				continue
			}
			name = strings.Join(parts[skip:], "/")
		}
		if t.f.has("v") {
			if len(t.f.all("v")) > 1 {
				t.long(h)
			} else {
				t.o.s(h.Name, "\n")
			}
		}
		if name = t.strip(name, "member names"); name == "" {
			continue
		}
		if t.f.has("O") {
			if h.Typeflag == tar.TypeReg {
				_, _ = io.Copy(t.o.b, z) //nolint:gosec // rationed at the source
			}
			continue
		}
		full := vfs.Abs(p.Path(t.dir), name)
		if d := path.Dir(full); !exists(p, d) {
			_ = p.FS.MkdirAll(d, 0o755)
		}
		if t.f.has("k", "skip-old-files") && h.Typeflag != tar.TypeDir && exists(p, full) {
			if t.f.has("k") {
				t.fail("%s: Cannot open: File exists", name)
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
				err = makeDir(p, full, 0o755)
			}
			if err != nil {
				t.fail("%s: Cannot mkdir: %s", name, errno(err))
				continue
			}
			dirs = append(dirs, late{full, at, mode})
		case tar.TypeSymlink:
			if exists(p, full) || mayUnlink(p, full) == nil {
				_ = p.FS.Remove(full)
			}
			if err := p.FS.Symlink(h.Linkname, full); err != nil {
				t.fail("%s: Cannot create symlink to %s: %s", name, curlyBack(h.Linkname), errno(err))
			}
			continue
		case tar.TypeLink:
			b, err := p.FS.ReadFile(vfs.Abs(p.Path(t.dir), t.strip(h.Linkname, "hard link targets")))
			if err == nil {
				err = save(p, full, b, mode, false)
			}
			if err != nil {
				t.fail("%s: Cannot hard link to %s: %s", name, curlyBack(h.Linkname), errno(err))
				continue
			}
		case tar.TypeReg:
			var b bytes.Buffer
			_, err := io.Copy(&bounded{&b}, z) //nolint:gosec // rationed at the source
			if err == nil || b.Len() > 0 {
				werr := mayUnlink(p, full)
				if werr == nil || !exists(p, full) {
					if i, e := p.FS.Lstat(full); e == nil && !i.Mode.IsDir() {
						_ = p.FS.Remove(full) // tar replaces a file rather than writing through a link
					}
					werr = drop(p, full, b.Bytes(), mode)
				}
				if werr != nil {
					t.fail("%s: Cannot open: %s", name, errno(werr))
				}
			}
			if errors.Is(err, errTooMuch) {
				t.fail("%s: Cannot write: No space left on device", name)
			} else if err != nil {
				t.fail("Unexpected EOF in archive")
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
	for i, a := range t.f.args {
		if !hit[i] {
			t.fail("%s: Not found in archive", a)
		}
	}
	return t.end()
}

func curlyBack(s string) string { return "'" + s + "'" }

func (t *tarrer) create(ctx context.Context) int {
	if len(t.f.args) == 0 && !t.f.has("T") {
		errf(t.p, "Cowardly refusing to create an empty archive")
		warn(t.p, "Try '%s --help' or '%s --usage' for more information.", t.p.Name, t.p.Name)
		return 2
	}
	name := t.f.get("f", "-")
	if name == "-" && t.p.IsTTY(1) {
		errf(t.p, "Refusing to write archive contents to terminal (missing -f option?)")
		return t.fatal()
	}
	if t.f.has("j", "J", "zstd") {
		kind := map[string]string{"j": "bzip2", "J": "xz", "zstd": "zstd"}[t.f.last("j", "J", "zstd")]
		warn(t.p, "%s (child): %s: Cannot exec: No such file or directory\n%s (child): Error is not recoverable: exiting now", t.p.Name, kind, t.p.Name)
		errf(t.p, "Child returned status 2")
		return t.fatal()
	}
	var b bytes.Buffer
	var w io.Writer = &bounded{&b}
	var z *gzip.Writer
	if t.f.has("z") || t.f.has("a") && (strings.HasSuffix(name, "gz")) {
		z = gzip.NewWriter(w)
		w = z
	}
	c := &counter{w: w}
	a := tar.NewWriter(c)
	t.add(ctx, a)
	_ = a.Close()
	const block = 10 << 10 // tar writes whole ones
	_, _ = w.Write(make([]byte, (block-c.n%block)%block))
	if z != nil {
		_ = z.Close()
	}
	return t.store(name, b.Bytes())
}

type counter struct {
	w io.Writer
	n int
}

func (c *counter) Write(b []byte) (int, error) { c.n += len(b); return c.w.Write(b) }

// update adds to an archive that exists.
func (t *tarrer) update(ctx context.Context) int {
	r, ok := t.source(ctx)
	if !ok {
		return t.fatal()
	}
	var b bytes.Buffer
	a := tar.NewWriter(&bounded{&b})
	for z := tar.NewReader(r); t.n < maxMembers; t.n++ {
		h, err := z.Next()
		if err != nil {
			break
		}
		if a.WriteHeader(h) != nil {
			break
		}
		if _, err := io.Copy(a, z); err != nil { //nolint:gosec // rationed at the source
			break
		}
	}
	t.add(ctx, a)
	_ = a.Close()
	return t.store(t.f.get("f", "-"), b.Bytes())
}

func (t *tarrer) store(name string, b []byte) int {
	if name == "-" {
		t.o.w(b)
	} else if err := save(t.p, name, b, 0o644, false); err != nil {
		errf(t.p, "%s: Cannot open: %s", name, errno(err))
		return t.fatal()
	}
	return t.end()
}

func (t *tarrer) add(ctx context.Context, a *tar.Writer) {
	p := t.p
	names := t.f.args
	for _, l := range t.f.all("T") {
		b, err := slurpFile(ctx, p, l)
		if err != nil {
			t.fail("%s: Cannot open: %s", l, errno(err))
		}
		names = append(names, strings.Fields(string(b))...)
	}
	ids := loadIDs(p)
	for _, n := range names {
		full := vfs.Abs(p.Path(t.dir), n)
		if _, err := p.FS.Lstat(full); err != nil {
			t.fail("%s: Cannot stat: %s", n, errno(err))
			continue
		}
		walk(ctx, p.FS, full, func(i vfs.Info, _ int) bool {
			name := strings.TrimSuffix(n, "/") + strings.TrimPrefix(i.Path, full)
			if full == "/" {
				name = i.Path
			}
			if t.excluded(name) {
				return false
			}
			if t.n++; t.n > maxMembers || !t.o.ok {
				return false
			}
			h := &tar.Header{Name: name, Mode: int64(octal(i.Mode)), Uid: i.UID, Gid: i.GID, Uname: ids.user(i.UID), Gname: ids.group(i.GID), ModTime: i.MTime.Truncate(time.Second), Typeflag: tar.TypeReg}
			var data []byte
			switch {
			case i.Mode.IsDir():
				h.Typeflag = tar.TypeDir
				h.Name += "/"
			case i.Mode&fs.ModeSymlink != 0:
				h.Typeflag, h.Linkname = tar.TypeSymlink, i.Target
			case !i.Mode.IsRegular():
				return true
			default:
				if t.size += int(min(i.Len(), maxSlurp)); t.size > maxSlurp {
					t.fail("%s: Wrote only 4096 of 10240 bytes", t.f.get("f", "-"))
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
			if t.f.has("v") {
				if t.f.get("f", "-") == "-" {
					warn(p, "%s", name)
				} else {
					t.o.s(name, map[bool]string{true: "/"}[i.Mode.IsDir()], "\n")
				}
			}
			if a.WriteHeader(h) == nil {
				_, _ = a.Write(data)
			}
			return true
		})
	}
}

func gzipCmd(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "c,stdout,to-stdout d,decompress,uncompress k,keep f,force l,list t,test n,no-name N,name v,verbose q,quiet r,recursive S:,suffix 1,fast 2 3 4 5 6 7 8 9,best a h V ,rsyncable", 1)
	if f == nil {
		return st
	}
	un := f.has("d", "t", "l") || base(p) == "gunzip" || base(p) == "zcat"
	pipe := f.has("c") || base(p) == "zcat"
	names := f.args
	if len(names) == 0 {
		names, pipe = []string{"-"}, true
	}
	suffix := f.get("S", ".gz")
	level := gzip.DefaultCompression
	if k := f.last("1", "2", "3", "4", "5", "6", "7", "8", "9"); k != "" {
		level = int(k[0] - '0')
	}
	if !un && pipe && p.IsTTY(1) && !f.has("f") {
		errf(p, "compressed data not written to a terminal. Use -f to force compression.")
		warn(p, "For help, type: %s -h", p.Name)
		return 1
	}
	if un && names[0] == "-" && p.IsTTY(0) && !f.has("f") {
		errf(p, "compressed data not read from a terminal. Use -f to force decompression.")
		warn(p, "For help, type: %s -h", p.Name)
		return 1
	}
	status := 0
	fail := func(st int, format string, a ...any) { warn(p, "gzip: "+format, a...); status = max(status, st) } // gunzip and zcat are scripts that run gzip
	if f.has("l") {
		_, _ = io.WriteString(p.Stdout, "         compressed        uncompressed  ratio uncompressed_name\n")
	}
	for _, n := range names {
		shown := n
		if n == "-" {
			shown = "stdin"
		} else if isDir(p, n) {
			fail(2, "%s is a directory -- ignored", n)
			continue
		} else if un && !exists(p, n) && exists(p, n+suffix) {
			n += suffix
			shown = n
		}
		if n != "-" && !pipe && un != hasAny(n, suffix, ".tgz", ".Z") && !f.has("t", "l") {
			if un {
				fail(2, "%s: unknown suffix -- ignored", n)
			} else {
				fail(2, "%s already has %s suffix -- unchanged", n, suffix)
			}
			continue
		}
		b, err := slurpFile(ctx, p, n)
		if err != nil {
			fail(1, "%s: %s", shown, errno(err))
			continue
		}
		var res bytes.Buffer
		if un {
			if !bytes.HasPrefix(b, []byte("\x1f\x8b")) {
				if pipe && f.has("f") {
					_, _ = p.Stdout.Write(b)
					continue
				}
				if len(b) == 0 && n == "-" {
					fail(1, "%s: unexpected end of file", shown)
				} else {
					fail(1, "%s: not in gzip format", shown)
				}
				continue
			}
			z, err := gzip.NewReader(bytes.NewReader(b))
			if err == nil {
				_, err = io.Copy(&res, newRation(ctx, z))
			}
			if err != nil {
				if pipe && !f.has("t", "l") {
					_, _ = p.Stdout.Write(res.Bytes())
				}
				switch {
				case errors.Is(err, errTooMuch):
					fail(1, "%s: No space left on device", shown)
				case errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF):
					fail(1, "%s: unexpected end of file", shown)
				case errors.Is(err, gzip.ErrChecksum):
					fail(1, "%s: invalid compressed data--crc error", shown)
				default:
					fail(1, "%s: invalid compressed data--format violated", shown)
				}
				continue
			}
		} else {
			z, _ := gzip.NewWriterLevel(&res, level)
			z.OS = 3
			if i, err := p.FS.Stat(p.Path(n)); err == nil && n != "-" && !f.has("n") {
				z.ModTime = i.MTime
				if isLatin(path.Base(n)) {
					z.Name = path.Base(n)
				}
			}
			_, _ = z.Write(b)
			_ = z.Close()
		}
		small, big := len(res.Bytes()), len(b)
		if un {
			small, big = big, small
		}
		ratio := 0.0
		if big > 0 {
			ratio = 100 * (1 - float64(small)/float64(big))
		}
		target := n + suffix
		if un {
			if target = strings.TrimSuffix(n, suffix); target == n {
				target = strings.TrimSuffix(strings.TrimSuffix(n, ".Z"), ".tgz")
				if strings.HasSuffix(n, ".tgz") {
					target += ".tar"
				}
			}
		}
		switch {
		case f.has("t"):
			if f.has("v") {
				warn(p, "%s:\t OK", n)
			}
		case f.has("l"):
			_, _ = fmt.Fprintf(p.Stdout, "%19d %19d %5.1f%% %s\n", small, big, ratio, target)
		case pipe:
			if _, err := p.Stdout.Write(res.Bytes()); err != nil {
				return 1
			}
		default:
			if exists(p, target) && !f.has("f") {
				if !p.IsTTY(0) {
					fail(2, "%s already exists;\tnot overwritten", target)
					continue
				}
				if !confirm(p, "%s: %s already exists; do you wish to overwrite (y or n)? ", p.Name, target) {
					warn(p, "\tnot overwritten")
					status = 2
					continue
				}
			}
			i, _ := p.FS.Stat(p.Path(n))
			write := save
			if un {
				write = func(p *shell.Proc, n string, b []byte, m fs.FileMode, _ bool) error { return drop(p, n, b, m) }
			}
			if err := write(p, target, res.Bytes(), 0o644, false); err != nil {
				fail(1, "%s: %s", target, errno(err))
				continue
			}
			if i.Node != nil {
				_ = p.FS.Chmod(p.Path(target), i.Mode)
				_ = p.FS.Chtimes(p.Path(target), i.MTime)
			}
			if f.has("v") {
				verb := "replaced with"
				if f.has("k") {
					verb = "created"
				}
				warn(p, "%s:\t%5.1f%% -- %s %s", n, ratio, verb, target)
			}
			if !f.has("k") && mayUnlink(p, p.Path(n)) == nil {
				_ = p.FS.Remove(p.Path(n))
			}
		}
	}
	return status
}

func hasAny(s string, suffixes ...string) bool {
	for _, x := range suffixes {
		if strings.HasSuffix(s, x) {
			return true
		}
	}
	return false
}

func isLatin(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool { return r == 0 || r > 126 })
}

func bzip2Cmd(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "c,stdout d,decompress z,compress k,keep f,force t,test q,quiet v,verbose s,small 1,fast 2 3 4 5 6 7 8 9,best", 1)
	if f == nil {
		return st
	}
	un := f.has("d", "t") || base(p) != "bzip2"
	pipe := f.has("c") || base(p) == "bzcat"
	names := f.args
	if len(names) == 0 {
		names, pipe = []string{"-"}, true
	}
	status := 0
	for _, n := range names {
		in := n
		if n == "-" {
			in = "(stdin)"
		}
		b, err := slurpFile(ctx, p, n)
		if err != nil {
			status = errf(p, "Can't open input file %s: %s.", in, errno(err))
			continue
		}
		if !un { // there is no compressor here
			return errf(p, "couldn't allocate enough memory\n\tInput file = %s, output file = %s", in, map[bool]string{true: "(stdout)", false: n + ".bz2"}[pipe])
		}
		if !bytes.HasPrefix(b, []byte("BZh")) {
			errf(p, "%s is not a bzip2 file.", in)
			status = 2
			continue
		}
		var res bytes.Buffer
		if _, err := io.Copy(&res, newRation(ctx, bzip2.NewReader(bytes.NewReader(b)))); err != nil {
			if errors.Is(err, errTooMuch) {
				return errf(p, "I/O or other error, bailing out.  Possible reason follows.\nbzip2: No space left on device\n\tInput file = %s, output file = %s", in, "(stdout)")
			}
			errf(p, "Data integrity error when decompressing.\n\tInput file = %s, output file = %s", in, "(stdout)")
			return 2
		}
		if f.has("t") {
			continue
		}
		if pipe {
			_, _ = p.Stdout.Write(res.Bytes())
			continue
		}
		target := strings.TrimSuffix(n, ".bz2")
		if target == n {
			if target = strings.TrimSuffix(n, ".tbz2"); target != n {
				target += ".tar"
			} else {
				target += ".out"
				errf(p, "Can't guess original name for %s -- using %s", n, target)
			}
		}
		if exists(p, target) && !f.has("f") {
			status = errf(p, "Output file %s already exists.", target)
			continue
		}
		if err := drop(p, target, res.Bytes(), 0o644); err != nil {
			status = errf(p, "Can't create output file %s: %s.", target, errno(err))
			continue
		}
		if !f.has("k") && mayUnlink(p, p.Path(n)) == nil {
			_ = p.FS.Remove(p.Path(n))
		}
	}
	return status
}

func unzip(ctx context.Context, p *shell.Proc) int {
	// Options may follow the archive (-d does), and -P takes its value glued on or not.
	f, st := parse(p, "l v p c o n q d: x j t u f a b C L X P: K Z :", 10)
	if f == nil {
		return st
	}
	if len(f.args) == 0 {
		_, _ = io.WriteString(p.Stdout, unzipUsage)
		return 0
	}
	name := f.args[0]
	var b []byte
	var err error
	for _, x := range []string{"", ".zip", ".ZIP"} {
		if b, err = slurpFile(ctx, p, name+x); err == nil && !isDir(p, name+x) {
			name += x
			break
		}
	}
	if err != nil {
		warn(p, "unzip:  cannot find or open %s, %s.zip or %s.ZIP.", name, name, name)
		return 9
	}
	o := stdout(p)
	defer o.flush()
	quiet := f.has("q", "p", "c")
	if !quiet {
		o.s("Archive:  ", name, "\n")
	}
	z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		o.flush()
		warn(p, "%s", "  End-of-central-directory signature not found.  Either this file is not\n  a zipfile, or it constitutes one disk of a multi-part archive.  In the\n"+
			"  latter case the central directory and zipfile comment will be found on\n  the last disk(s) of this archive.")
		warn(p, "unzip:  cannot find zipfile directory in one of %s or\n        %s.zip, and cannot find %s.ZIP, period.", name, name, name)
		return 9
	}
	want := func(n string) bool {
		if len(f.args) == 1 {
			return true
		}
		for _, g := range f.args[1:] {
			if ok, _ := path.Match(g, n); ok || g == n {
				return !f.has("x")
			}
		}
		return f.has("x")
	}
	if f.has("l", "v", "Z") {
		if !f.has("q") {
			o.s("  Length      Date    Time    Name\n---------  ---------- -----   ----\n")
		}
		var total uint64
		n := 0
		for _, e := range z.File[:min(len(z.File), maxMembers)] {
			if want(e.Name) {
				n++
				total += e.UncompressedSize64
				o.f("%9d  %s   %s\n", e.UncompressedSize64, e.Modified.UTC().Format("2006-01-02 15:04"), printableName(e.Name))
			}
		}
		if !f.has("q") {
			o.f("---------                     -------\n%9d                     %d file%s\n", total, n, map[bool]string{false: "s"}[n == 1])
		}
		return 0
	}
	dir := p.Path(f.get("d", "."))
	status := 0
	all := newRation(ctx, nil)
	replace := f.has("o")
	var buf bytes.Buffer
	for n, e := range z.File {
		if !o.ok || ctx.Err() != nil {
			break
		}
		if n >= maxMembers {
			o.flush()
			warn(p, "%s:  write error (disk full?).  Continue? (y/n/^C) ", name)
			return 50
		}
		if !want(e.Name) {
			continue
		}
		clean := e.Name
		if f.has("j") {
			clean = path.Base(clean)
		}
		if strings.HasPrefix(clean, "/") {
			o.flush()
			warn(p, "warning:  stripped absolute path spec from %s", clean)
			clean = strings.TrimLeft(clean, "/")
		}
		if strings.Contains("/"+clean+"/", "/../") {
			o.flush()
			warn(p, "warning:  skipped \"../\" path component(s) in %s", clean)
			clean = strings.TrimPrefix(path.Clean("/"+clean), "/")
			status = max(status, 1)
		}
		if clean == "" {
			continue
		}
		show := path.Join(f.get("d", ""), clean) //nolint:gosec // only shown, and the files are pretend
		full := vfs.Abs(dir, clean)
		if strings.HasSuffix(e.Name, "/") {
			if f.has("p", "c", "t") || exists(p, full) {
				continue
			}
			if !quiet {
				o.s("   creating: ", printableName(show), "/\n")
			}
			if err := p.FS.MkdirAll(full, 0o755); err != nil {
				o.flush()
				warn(p, "checkdir error:  cannot create %s\n                 %s\n                 unable to process %s.", show, errno(err), e.Name)
				status = max(status, 2)
			}
			continue
		}
		if e.Flags&1 != 0 {
			o.flush()
			why := "unable to get password"
			if f.has("P") {
				why = "incorrect password"
			}
			warn(p, "   skipping: %-22s  %s", e.Name, why)
			status = max(status, 5)
			continue
		}
		if !f.has("p", "c", "t") && exists(p, full) && !replace {
			if f.has("n") {
				continue
			}
			o.flush()
			_, _ = fmt.Fprintf(p.Stderr, "replace %s? [y]es, [n]o, [A]ll, [N]one, [r]ename: ", show)
			answer, err := p.ReadLine()
			if err != nil {
				warn(p, " NULL\n(EOF or read error, treating as \"[N]one\" ...)")
				break
			}
			if answer = strings.TrimSpace(answer); answer == "A" {
				replace = true
			} else if answer == "N" {
				break
			} else if !strings.HasPrefix(answer, "y") {
				continue
			}
		}
		r, err := e.Open()
		if err != nil {
			o.flush()
			warn(p, "   skipping: %-22s  unsupported compression method %d", e.Name, e.Method)
			status = max(status, 81)
			continue
		}
		all.r = r
		buf.Reset()
		_, err = io.Copy(&bounded{&buf}, all)
		_ = r.Close()
		data := buf.Bytes()
		verb := "  inflating: "
		if e.Method == zip.Store {
			verb = " extracting: "
		}
		switch {
		case errors.Is(err, errTooMuch):
			o.flush()
			warn(p, "%s:  write error (disk full?).  Continue? (y/n/^C) ", show)
			return 50
		case f.has("p", "c"):
			o.w(data)
			if err != nil {
				status = max(status, 2)
			}
			continue
		case f.has("t"):
			o.f("    testing: %-23s  %s\n", printableName(e.Name), map[bool]string{true: "OK", false: "bad CRC"}[err == nil])
			continue
		}
		if !quiet {
			o.s(verb, printableName(show), "  \n")
		}
		if err != nil {
			o.flush()
			warn(p, "  error:  invalid compressed data to inflate %s", show)
			status = max(status, 2)
			if len(data) == 0 {
				continue
			}
		}
		_ = p.FS.MkdirAll(path.Dir(full), 0o755)
		if err := drop(p, full, data, 0o644); err != nil {
			o.flush()
			warn(p, "error:  cannot create %s\n        %s", show, errno(err))
			status = max(status, 50)
			continue
		}
		if m := e.Mode().Perm(); m != 0 {
			_ = p.FS.Chmod(full, m)
		}
		_ = p.FS.Chtimes(full, e.Modified)
	}
	return status
}

// printableName shows control characters in a member's name as unzip does, ^A.
func printableName(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if c := s[i]; c < 32 {
			b.WriteByte('^')
			b.WriteByte(c + 64)
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

const unzipUsage = `UnZip 6.00 of 20 April 2009, by Debian. Original by Info-ZIP.

Usage: unzip [-Z] [-opts[modifiers]] file[.zip] [list] [-x xlist] [-d exdir]
  Default action is to extract files in list, except those in xlist, to exdir;
  file[.zip] may be a wildcard.  -Z => ZipInfo mode ("unzip -Z" for usage).

  -p  extract files to pipe, no messages     -l  list files (short format)
  -f  freshen existing files, create none    -t  test compressed archive data
  -u  update files, create if necessary      -z  display archive comment only
  -v  list verbosely/show version info       -T  timestamp archive to latest
  -x  exclude files that follow (in xlist)   -d  extract files into exdir
modifiers:
  -n  never overwrite existing files         -q  quiet mode (-qq => quieter)
  -o  overwrite files WITHOUT prompting      -a  auto-convert any text files
  -j  junk paths (do not make directories)   -aa treat ALL files as text
  -U  use escapes for all non-ASCII Unicode  -UU ignore any Unicode fields
  -C  match filenames case-insensitively     -L  make (some) names lowercase
  -X  restore UID/GID info                   -V  retain VMS version numbers
  -K  keep setuid/setgid/tacky permissions   -M  pipe through "more" pager
See "unzip -hh" or unzip.txt for more help.  Examples:
  unzip data1 -x joe   => extract all files except joe from zipfile data1.zip
  unzip -p foo | more  => send contents of foo.zip via pipe into program more
  unzip -fo foo ReadMe => quietly replace existing ReadMe if archive file newer
`

func zipCmd(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "r,recurse-paths q,quiet j,junk-paths 0 1 2 3 4 5 6 7 8 9 m,move u,update d,delete v,verbose y,symlinks e,encrypt P:,password x: i: T X @", 16)
	if f == nil {
		return st
	}
	if len(f.args) == 0 {
		errf(p, "error: Nothing to do!")
		return 12
	}
	name := f.args[0]
	if path.Ext(name) == "" && name != "-" {
		name += ".zip"
	}
	o := stdout(p)
	defer o.flush()
	var b bytes.Buffer
	z := zip.NewWriter(&bounded{&b})
	n, size := 0, 0
	add := func(i vfs.Info, member string) bool {
		if n++; n > maxMembers {
			return false
		}
		if f.has("j") {
			if i.Mode.IsDir() {
				return true
			}
			member = path.Base(member)
		}
		member = strings.TrimLeft(member, "/")
		h := &zip.FileHeader{Name: member, Modified: i.MTime, Method: zip.Deflate}
		h.SetMode(i.Mode)
		var data []byte
		if i.Mode.IsDir() {
			h.Name += "/"
			h.Method = zip.Store
		} else {
			if !i.Mode.IsRegular() {
				return true
			}
			var err error
			if data, err = p.FS.ReadFile(i.Path); err != nil {
				o.flush()
				warn(p, "\tzip warning: could not open for reading: %s", member)
				return true
			}
		}
		if size += len(data); size > maxSlurp {
			return false
		}
		if len(data) < 64 || f.has("0") {
			h.Method = zip.Store
		}
		w, err := z.CreateHeader(h)
		if err == nil {
			_, _ = w.Write(data)
		}
		if !f.has("q") {
			how := "stored 0%"
			if h.Method == zip.Deflate {
				var c bytes.Buffer
				g, _ := gzip.NewWriterLevel(&c, gzip.DefaultCompression)
				_, _ = g.Write(data)
				_ = g.Close()
				how = fmt.Sprintf("deflated %.0f%%", max(0, 100*(1-float64(c.Len()-18)/float64(len(data)))))
			}
			o.f("  adding: %s (%s)\n", printableName(h.Name), how)
		}
		return true
	}
	var done []string
	for _, a := range f.args[1:] {
		full := p.Path(a)
		i, err := p.FS.Stat(full)
		if err != nil {
			o.flush()
			warn(p, "\tzip warning: name not matched: %s", a)
			continue
		}
		done = append(done, full)
		if !i.Mode.IsDir() || !f.has("r") {
			add(i, strings.TrimSuffix(a, "/"))
			continue
		}
		walk(ctx, p.FS, full, func(i vfs.Info, _ int) bool {
			m := path.Clean(strings.TrimSuffix(a, "/") + strings.TrimPrefix(i.Path, full))
			return m == "." || add(i, m)
		})
	}
	_ = z.Close()
	if n == 0 {
		o.flush()
		warn(p, "\nzip error: Nothing to do! (%s)", name)
		return 12
	}
	if size > maxSlurp || n > maxMembers {
		o.flush()
		warn(p, "\nzip error: Output file write failure (write error on zip file)")
		return 14
	}
	if name == "-" {
		o.w(b.Bytes())
		return 0
	}
	if err := save(p, name, b.Bytes(), 0o644, false); err != nil {
		o.flush()
		warn(p, "zip I/O error: %s\nzip error: Could not create output file (%s)", errno(err), name)
		return 15
	}
	if f.has("m") {
		for _, d := range done {
			_ = p.FS.RemoveAll(d)
		}
	}
	return 0
}
