package core

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"io/fs"
	"math"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/the-it-dept/honeypot/internal/cmds/core/pack"
	"github.com/the-it-dept/honeypot/internal/longsum"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

func init() {
	bin(unzip, "unzip", "zipinfo")
	bin(zipCmd, "zip")
}

// zipKeys is the cipher zip has always had. It is weak, but droppers use it to get past scanners.
type zipKeys [3]uint32

func newZipKeys(password string) *zipKeys {
	k := &zipKeys{0x12345678, 0x23456789, 0x34567890}
	for i := range len(password) {
		k.feed(password[i])
	}
	return k
}

func (k *zipKeys) feed(c byte) {
	step := func(crc uint32, b byte) uint32 { return crc32.IEEETable[byte(crc)^b] ^ crc>>8 }
	k[0] = step(k[0], c)
	k[1] = (k[1]+k[0]&0xff)*134775813 + 1
	k[2] = step(k[2], byte(k[1]>>24))
}

// code runs b through the cipher; the keys follow the plain text, which is what goes in or what comes out.
func (k *zipKeys) code(b []byte, encrypt bool) []byte {
	out := make([]byte, len(b))
	for i, c := range b {
		t := uint32(uint16(k[2] | 2)) //nolint:gosec // the cipher uses 16 bits
		out[i] = c ^ byte(t*(t^1)>>8)
		if encrypt {
			k.feed(c)
		} else {
			k.feed(out[i])
		}
	}
	return out
}

var errZipPassword = errors.New("incorrect password")

// openMember reads a member, deciphered if it needs to be.
func openMember(ctx context.Context, e *zip.File, password string) (io.ReadCloser, error) {
	if e.Flags&1 == 0 {
		return e.Open()
	}
	raw, err := e.OpenRaw()
	if err != nil {
		return nil, err
	}
	b, err := slurp(ctx, raw)
	if err != nil || len(b) < 12 {
		return nil, zip.ErrFormat
	}
	b = newZipKeys(password).code(b, false)
	if b[11] != byte(e.CRC32>>24) && b[11] != byte(e.ModifiedTime>>8) { //nolint:staticcheck // the check is made of this field
		return nil, errZipPassword
	}
	switch e.Method {
	case zip.Store:
		return io.NopCloser(bytes.NewReader(b[12:])), nil
	case zip.Deflate:
		return flate.NewReader(bytes.NewReader(b[12:])), nil
	}
	return nil, zip.ErrAlgorithm
}

// zipPercent is how much smaller deflating made something, which is less than nothing for what it made bigger.
func zipPercent(small, big uint64) int {
	if big == 0 {
		return 0
	}
	n, m := int64(big), int64(small) //nolint:gosec // both of what is in memory
	return int((200*(n-m)/n + 1) / 2)
}

func plural(n int, word string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, word)
	}
	return fmt.Sprintf("%d %ss", n, word)
}

func unzip(ctx context.Context, p *shell.Proc) int {
	info := base(p) == "zipinfo"
	args := p.Args
	var listed []string // what follows -x, up to the next option
	for i, a := range args {
		if a != "-x" || i == 0 || strings.HasPrefix(args[0], "-") && i == 1 {
			continue
		}
		n := i + 1
		for n < len(args) && !strings.HasPrefix(args[n], "-") {
			n++
		}
		listed = args[i+1 : n]
		args = append(append([]string(nil), args[:i]...), args[n:]...)
		break
	}
	f, st := parseUnzip(p, args)
	if f == nil {
		return st
	}
	if len(f.args) == 0 {
		_, _ = io.WriteString(p.Stdout, usageText(p))
		return 0
	}
	given := f.args[0]
	name := given
	var b []byte
	var whole *vfs.File // in place of b, when it is too big to hold
	var err = fs.ErrNotExist
	if _, ok := stdinFile(p); !ok && (name == "/dev/stdin" || name == "/proc/self/fd/0") {
		err = nil // it needs to seek, which a pipe cannot
	}
	for _, x := range []string{"", ".zip", ".ZIP"} {
		if err == nil {
			break
		}
		if i, e := p.FS.Stat(loc(p, name+x)); e == nil && i.Mode.IsRegular() {
			if name += x; i.Len() > tooBig {
				whole, err = p.FS.Open(loc(p, name))
			} else {
				b, err = slurpFile(ctx, p, name)
			}
		}
	}
	if err != nil {
		warn(p, "%s:  cannot find or open %s, %s.zip or %s.ZIP.", p.Name, name, name, name)
		return 9
	}
	info = info || f.has("Z")
	who := map[bool]string{false: "unzip", true: "zipinfo"}[info]
	o := stdout(p)
	defer o.flush()
	quiet := len(f.all("q"))
	bare := info && (f.has("1") || f.has("2"))
	if bare = bare || info && len(f.args) > 1; quiet == 0 && !f.has("p") && !bare {
		o.s("Archive:  ", name, "\n")
	}
	in, long := io.ReaderAt(bytes.NewReader(b)), int64(len(b))
	if whole != nil {
		in, long = whole, whole.Size()
	}
	z, err := zip.NewReader(in, long)
	if err != nil {
		o.flush()
		head := "[" + name + "]\n"
		if quiet == 0 && !f.has("p") && !bare {
			head = ""
		}
		warn(p, "%s", head+"  End-of-central-directory signature not found.  Either this file is not\n  a zipfile, or it constitutes one disk of a multi-part archive.  In the\n"+
			"  latter case the central directory and zipfile comment will be found on\n  the last disk(s) of this archive.")
		if !f.has("p") {
			warn(p, "%s:  cannot find zipfile directory in one of %s or\n%*s%s.zip, and cannot find %s.ZIP, period.", who, given, len(who)+3, "", given, given)
		}
		return 9
	}
	if len(z.File) == 0 {
		o.flush()
		warn(p, "warning [%s]:  zipfile is empty", name)
		return 1
	}
	hit := make([]bool, len(f.args))
	want := func(n string) bool {
		for _, g := range listed {
			if fnmatch(g, n, false) {
				return false
			}
		}
		if len(f.args) == 1 {
			return true
		}
		for i, g := range f.args[1:] {
			if fnmatch(g, n, false) {
				hit[i+1] = true
				return true
			}
		}
		return false
	}
	missed := func(st int) int {
		o.flush()
		for i, g := range f.args {
			if i > 0 && !hit[i] {
				if !info && !f.has("l", "v") {
					warn(p, "caution: filename not matched:  %s", g)
				}
				st = max(st, 11)
			}
		}
		return st
	}
	files := z.File[:min(len(z.File), maxMembers)]
	switch {
	case info:
		return missed(zipInfo(o, f, files, want, long, bare))
	case f.has("z"):
		if z.Comment != "" {
			o.s(z.Comment, "\n")
		}
		return 0
	case f.has("l", "v"):
		return missed(zipList(o, f, files, want, quiet > 0))
	}
	st = unzipFiles(ctx, p, f, o, name, files, want, quiet, whole)
	if st < 0 { // it did not get as far as looking
		return -st
	}
	return missed(st)
}

func parseUnzip(p *shell.Proc, args []string) (*flags, int) {
	if len(args) > 0 && (args[0] == "--help" || args[0] == "-h") || len(args) == 1 && args[0] == "-hh" {
		_, _ = io.WriteString(p.Stdout, usageText(p))
		return nil, 0
	}
	for _, a := range args {
		bad := a == "-" || strings.HasPrefix(a, "--")
		if strings.HasPrefix(a, "-") && !bad {
			for _, c := range a[1:] {
				if c == 'd' || c == 'P' || c == 'O' || c == 'I' {
					break
				}
				bad = bad || !strings.ContainsRune("lvpconqxjtufabCLXKZTzUVM:W^12hms", c)
			}
		}
		if bad {
			_, _ = io.WriteString(p.Stderr, usageText(p))
			return nil, 10
		}
	}
	return parseArgs(p, "l v p c o n q d: x j t u f a b C L X P: K Z : 1 2 T z U V M W ^ h m s O: I:", 10, args)
}

func zipList(o *out, f *flags, files []*zip.File, want func(string) bool, quiet bool) int {
	long := f.has("v")
	if !quiet {
		if long {
			o.s(" Length   Method    Size  Cmpr    Date    Time   CRC-32   Name\n--------  ------  ------- ---- ---------- ----- --------  ----\n")
		} else {
			o.s("  Length      Date    Time    Name\n---------  ---------- -----   ----\n")
		}
	}
	var total, packed uint64
	n := 0
	for _, e := range files {
		if !want(e.Name) {
			continue
		}
		n++
		at, size := e.Modified.UTC().Format("2006-01-02 15:04"), e.CompressedSize64
		if e.Flags&1 != 0 && size >= 12 {
			size -= 12
		}
		total, packed = total+e.UncompressedSize64, packed+size
		if long {
			o.f("%8d  %s  %7d %3d%% %s %08x  %s\n", e.UncompressedSize64, map[bool]string{true: "Stored", false: "Defl:N"}[e.Method == zip.Store], size, zipPercent(size, e.UncompressedSize64), at, e.CRC32, printableName(e.Name))
		} else {
			o.f("%9d  %s   %s\n", e.UncompressedSize64, at, printableName(e.Name))
		}
	}
	switch {
	case quiet:
	case long:
		o.f("--------          -------  ---                            -------\n%8d          %7d %3d%%                            %s\n", total, packed, zipPercent(packed, total), plural(n, "file"))
	default:
		o.f("---------                     -------\n%9d                     %s\n", total, plural(n, "file"))
	}
	return 0
}

func zipInfo(o *out, f *flags, files []*zip.File, want func(string) bool, size int64, bare bool) int {
	if !bare {
		o.f("Zip file size: %d bytes, number of entries: %d\n", size, len(files))
	}
	var total, packed uint64
	n := 0
	for _, e := range files {
		if !want(e.Name) {
			continue
		}
		if n++; bare && f.has("1", "2") {
			o.s(printableName(e.Name), "\n")
			continue
		}
		total, packed = total+e.UncompressedSize64, packed+e.CompressedSize64
		kind, method := "tx", "defN"
		if e.Method == zip.Store {
			method = "stor"
		}
		if e.Mode().IsDir() || e.UncompressedSize64 == 0 {
			kind = "bx"
		}
		if e.Flags&1 != 0 {
			kind = strings.ToUpper(kind)
		}
		o.f("%s  %d.%d unx %8d %s %s %s %s\n", modeString(e.Mode()), e.CreatorVersion&0xff/10, e.CreatorVersion&0xff%10, e.UncompressedSize64, kind, method, e.Modified.UTC().Format("06-Jan-02 15:04"), printableName(e.Name))
	}
	if !bare {
		o.f("%s, %d bytes uncompressed, %d bytes compressed:  %.1f%%\n", plural(n, "file"), total, packed, 100*(1-float64(packed)/float64(max(total, 1))))
	}
	return 0
}

func unzipFiles(ctx context.Context, p *shell.Proc, f *flags, o *out, name string, files []*zip.File, want func(string) bool, quiet int, whole *vfs.File) int {
	status, bad := 0, 0
	say := func(st int, format string, a ...any) { o.flush(); warn(p, format, a...); status = max(status, st) }
	into := f.get("d", "")
	dir := loc(p, or(into, "."))
	writes := !f.has("p", "c", "t")
	if into != "" && writes && !isDir(p, dir) {
		if err := p.FS.Mkdir(dir, 0o755); err != nil {
			say(2, "checkdir:  cannot create extraction directory: %s\n           %s", into, errno(err))
			return -status
		}
	}
	type link struct{ show, target string }
	var links []link
	all := newRation(ctx, nil)
	replace, never := f.has("o"), f.has("n")
	password, asked := f.get("P", ""), f.has("P")
	skipped, done := 0, 0
	var buf bytes.Buffer
	for _, e := range files {
		if !o.ok || ctx.Err() != nil {
			break
		}
		if !want(e.Name) {
			continue
		}
		clean := e.Name
		if f.has("j") {
			if strings.HasSuffix(clean, "/") {
				continue
			}
			clean = path.Base(clean)
		}
		if strings.HasPrefix(clean, "/") {
			say(1, "warning:  stripped absolute path spec from %s", clean)
			clean = strings.TrimLeft(clean, "/")
		}
		if strings.Contains("/"+clean+"/", "/../") {
			say(1, "warning:  skipped \"../\" path component(s) in %s", clean)
			clean = strings.TrimPrefix(path.Clean("/"+clean), "/")
		}
		if clean == "" {
			continue
		}
		show := path.Join(into, clean) //nolint:gosec // only shown, and the files are pretend
		full := vfs.Abs(dir, clean)
		if strings.HasSuffix(e.Name, "/") {
			if done++; f.has("t") && quiet == 0 {
				o.f("    testing: %-23s  OK\n", printableName(e.Name))
			}
			if !writes || exists(p, full) {
				continue
			}
			if quiet == 0 {
				o.s("   creating: ", printableName(show), "/\n")
			}
			if err := p.FS.MkdirAll(full, 0o755); err != nil {
				say(2, "checkdir error:  cannot create %s\n                 %s\n                 unable to process %s.", show, errno(err), e.Name)
			}
			continue
		}
		if e.Flags&1 != 0 && !asked && p.IsTTY(0) {
			o.flush()
			password, _ = ask(p, fmt.Sprintf("[%s] %s password: ", name, e.Name))
			asked = true
		}
		if e.Flags&1 != 0 && !asked {
			say(5, "   skipping: %-22s  unable to get password", e.Name)
			continue
		}
		if _, err := p.FS.Lstat(full); writes && err == nil && !replace {
			if never {
				continue
			}
			o.flush()
			_, _ = fmt.Fprintf(p.Stderr, "replace %s? [y]es, [n]o, [A]ll, [N]one, [r]ename: ", show)
			answer, err := p.ReadLine()
			if err != nil {
				warn(p, " NULL\n(EOF or read error, treating as \"[N]one\" ...)")
				status = max(status, 1)
				break
			}
			switch answer = strings.TrimSpace(answer); {
			case answer == "A":
				replace = true
			case answer == "N":
				never = true
				continue
			case strings.HasPrefix(answer, "r"):
				_, _ = io.WriteString(p.Stderr, "new name: ")
				if clean, err = p.ReadLine(); err != nil || strings.TrimSpace(clean) == "" {
					continue
				}
				clean = strings.TrimSpace(clean)
				show, full = clean, vfs.Abs(dir, clean)
			case !strings.HasPrefix(answer, "y"):
				continue
			}
		}
		if whole != nil && e.Method == zip.Store && e.Flags&1 == 0 && e.Mode().IsRegular() && e.UncompressedSize64 > 4096 {
			done++
			var st int
			switch {
			case f.has("t"):
				if st = unzipTest(ctx, p, o, whole.Size(), e, quiet > 0); st == 2 {
					bad, status, st = bad+1, max(status, 2), 0
				}
			default:
				st = unzipBig(ctx, p, o, whole, e, show, full, f, quiet > 0)
			}
			if st > 0 {
				return st
			}
			continue
		}
		r, err := openMember(ctx, e, password)
		if errors.Is(err, errZipPassword) {
			if !f.has("p") {
				say(0, "   skipping: %-22s  incorrect password", e.Name)
			}
			skipped++
			continue
		}
		if err != nil {
			say(81, "   skipping: %-22s  unsupported compression method %d", e.Name, e.Method)
			continue
		}
		all.r = r
		shell.Release(ctx, int64(buf.Len()))
		buf.Reset()
		_, err = io.Copy(&bounded{ctx, &buf}, all)
		_ = r.Close()
		data := buf.Bytes()
		verb := "  inflating: "
		if e.Method == zip.Store {
			verb = " extracting: "
		}
		done++
		symlink := e.Mode()&fs.ModeSymlink != 0 && writes
		switch {
		case errors.Is(err, errTooMuch):
			say(50, "%s:  write error (disk full?).  Continue? (y/n/^C) ", show)
			return status
		case f.has("t"):
			ok := "OK"
			if err != nil {
				ok, bad = "bad CRC", bad+1
				status = max(status, 2)
			}
			if quiet == 0 {
				o.f("    testing: %-23s  %s\n", printableName(e.Name), ok)
			}
			continue
		case f.has("p"):
			o.w(data)
		case f.has("c"):
			o.f("%s%-22s  \n", verb, printableName(show))
			o.w(data)
			o.s("\n")
		case quiet > 0:
		case symlink:
			o.f("    linking: %-22s  -> %s \n", printableName(show), printableName(string(data)))
		case f.has("a"):
			o.f("%s%-22s  [%s]  \n", verb, printableName(show), map[bool]string{true: "binary", false: "text"}[bytes.IndexByte(data, 0) >= 0])
		default:
			o.f("%s%-22s  \n", verb, printableName(show))
		}
		if err != nil {
			say(2, "  error:  invalid compressed data to inflate %s", show)
			if len(data) == 0 {
				continue
			}
		}
		if !writes {
			continue
		}
		_ = p.FS.MkdirAll(path.Dir(full), 0o755)
		if replace || symlink {
			_ = p.FS.Remove(full)
		}
		if symlink {
			if p.FS.Symlink(string(data), full) == nil {
				links = append(links, link{show, string(data)})
			}
			continue
		}
		if err := drop(p, full, data, umasked); err != nil {
			say(50, "error:  cannot create %s\n        %s", show, errno(err))
			continue
		}
		if m := e.Mode().Perm(); m != 0 {
			_ = p.FS.Chmod(full, m)
		}
		_ = p.FS.Chtimes(full, e.Modified)
	}
	if len(links) > 0 && quiet == 0 {
		o.s("finishing deferred symbolic links:\n")
		for _, l := range links {
			o.f("  %-22s -> %s\n", printableName(l.show), printableName(l.target))
		}
	}
	if f.has("t") && quiet < 2 {
		switch {
		case bad > 0:
			o.s("At least one error was detected in ", name, ".\n")
		case done == 0:
			o.s("Caution:  zero files tested in ", name, ".\n")
		case skipped > 0 || len(f.args) > 1 || f.has("x"):
			o.f("No errors detected in %s for the %s tested.\n", name, plural(done, "file"))
		default:
			o.s("No errors detected in compressed data of ", name, ".\n")
		}
		if skipped > 0 {
			o.f("%s skipped because of incorrect password.\n", plural(skipped, "file"))
		}
	}
	if skipped > 0 {
		status = max(status, 1)
		if done == 0 {
			status = 82
		}
	}
	return status
}

// unzipTest checks a member of an archive that is too big to hold. One that is itself too big is as its maker left it,
// and only takes the time.
func unzipTest(ctx context.Context, p *shell.Proc, o *out, size int64, e *zip.File, quiet bool) int {
	n := int64(min(e.UncompressedSize64, math.MaxInt64))
	st, said := 0, "OK"
	switch {
	case n > size:
		st, said = 2, "bad CRC"
	case n > tooBig:
		if !atSpeed(ctx, p, n, 4e8) {
			return 80
		}
	default:
		var err error
		idle := shell.Idle(ctx)
		if _, ok := longsum.Turn(ctx, func() {
			var r io.ReadCloser
			if r, err = e.Open(); err == nil {
				_, err = io.CopyN(io.Discard, r, n+1) // which checks its sum at the end
				_ = r.Close()
			}
		}, false); !ok {
			idle()
			return 80
		}
		idle()
		if !errors.Is(err, io.EOF) {
			st, said = 2, "bad CRC"
		}
	}
	if !quiet {
		o.f("    testing: %-23s  %s\n", printableName(e.Name), said)
	}
	return st
}

// unzipBig takes a member out of an archive that is too big to hold, to the output or to the file at full.
func unzipBig(ctx context.Context, p *shell.Proc, o *out, whole *vfs.File, e *zip.File, show, full string, f *flags, quiet bool) int {
	at, err := e.DataOffset()
	n := int64(e.UncompressedSize64) //nolint:gosec // it has been found in a file of this machine
	if err != nil || n < 0 || n > whole.Size()-at {
		return 3
	}
	if f.has("c") {
		o.f(" extracting: %-22s  \n", printableName(show))
	}
	o.flush()
	if f.has("p", "c") {
		d := onDisk(ctx, p, whole)
		d.at, d.end = at, at+n
		if _, err := io.Copy(p.Stdout, d); err != nil {
			return 50
		}
		if f.has("c") {
			o.s("\n")
		}
		return 0
	}
	if !quiet {
		o.f(" extracting: %-22s  \n", printableName(show))
		o.flush()
	}
	b, ok := whole.Piece(at, n)
	if ok = ok && atSpeed(ctx, p, n, 4e8); ok {
		_ = p.FS.MkdirAll(path.Dir(full), 0o755)
		_ = p.FS.Remove(full)
		ok = p.FS.WriteBody(full, b, false, 0o644) == nil
	}
	if !ok {
		warn(p, "%s:  write error (disk full?).  Continue? (y/n/^C) ", show)
		return 50
	}
	if m := e.Mode().Perm(); m != 0 {
		_ = p.FS.Chmod(full, m)
	}
	_ = p.FS.Chtimes(full, e.Modified)
	return 0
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
  -O CHARSET  specify a character encoding for DOS, Windows and OS/2 archives
  -I CHARSET  specify a character encoding for UNIX and other archives

See "unzip -hh" or unzip.txt for more help.  Examples:
  unzip data1 -x joe   => extract all files except joe from zipfile data1.zip
  unzip -p foo | more  => send contents of foo.zip via pipe into program more
  unzip -fo foo ReadMe => quietly replace existing ReadMe if archive file newer
`

// entry is a member of the archive zip is making: one kept from the old archive, or new.
type entry struct {
	h    *zip.FileHeader
	raw  []byte    // as it is stored
	big  *vfs.File // in place of that, if it is too big to hold
	size int       // before that
	verb string    // "", or what to say of it
	read uint32    // the time it was last read, which only goes before the data
	text bool
}

// zipText reports whether zip would take data for text: no control characters but those that move the paper.
func zipText(b []byte) bool {
	return !bytes.ContainsFunc(b, func(r rune) bool { return r < 7 || r > 13 && r < 32 && r != 27 && r != 26 })
}

// zipFile is an archive as Info-ZIP writes one. In a stream the sizes come after the data. archive/zip leaves out what is text and has the times but once.
func zipFile(list []entry, stream bool) (b []byte) {
	zipPack(list, stream, func(p []byte) bool { b = append(b, p...); return true }, nil)
	return b
}

// zipPack hands the pieces of an archive to put, and the members that are too big to hold to big. It reports whether
// both have taken all of it.
func zipPack(list []entry, stream bool, put func([]byte) bool, big func(e entry) bool) bool {
	const most = 1<<32 - 1
	le := binary.LittleEndian
	var dir []byte
	n := int64(0)
	for _, e := range list {
		h := e.h
		after := stream && h.Method == zip.Deflate
		at, size, packed := n, int64(h.UncompressedSize64), int64(len(e.raw)) //nolint:gosec // of a file of this machine
		if e.big != nil {
			packed = size
		}
		long := size >= most
		head := le.AppendUint16(nil, h.ReaderVersion)
		head = le.AppendUint16(head, h.Flags&^8|uint16(8*b2i(after))) //nolint:gosec // 0 or 8
		head = le.AppendUint16(head, h.Method)
		head = le.AppendUint16(head, h.ModifiedTime) //nolint:staticcheck // these are the fields that count
		head = le.AppendUint16(head, h.ModifiedDate) //nolint:staticcheck // and this
		head = le.AppendUint32(head, h.CRC32)
		head = le.AppendUint32(head, uint32(min(packed, most))) //nolint:gosec // bounded
		head = le.AppendUint32(head, uint32(min(size, most)))   //nolint:gosec // bounded
		head = le.AppendUint16(head, uint16(len(h.Name)))       //nolint:gosec // a path
		local := h.Extra
		if e.read != 0 && len(h.Extra) > 9 {
			local = append([]byte{'U', 'T', 9, 0}, h.Extra[4:9]...)
			local = append(le.AppendUint32(local, e.read), h.Extra[9:]...)
		}
		if long {
			local = append(slices.Clip(local), 1, 0, 16, 0)
			local = le.AppendUint64(le.AppendUint64(local, uint64(size)), uint64(packed)) //nolint:gosec // not negative
		}
		b := append([]byte("PK\x03\x04"), head...)
		if after {
			clear(b[len(b)-14 : len(b)-2])
		}
		b = append(append(le.AppendUint16(b, uint16(len(local))), h.Name...), local...) //nolint:gosec // short
		n += int64(len(b)) + packed
		if !put(b) || e.big != nil && !big(e) || e.big == nil && !put(e.raw) {
			return false
		}
		if after {
			n += 16
			if !put(append([]byte("PK\x07\x08"), head[10:22]...)) {
				return false
			}
		}
		extra := h.Extra
		if long || at >= most {
			x := []byte{1, 0, 0, 0}
			if long {
				x = le.AppendUint64(le.AppendUint64(x, uint64(size)), uint64(packed)) //nolint:gosec // not negative
			}
			if at >= most {
				x = le.AppendUint64(x, uint64(at)) //nolint:gosec // not negative
			}
			x[2] = byte(len(x) - 4)
			extra = append(slices.Clip(extra), x...)
		}
		dir = le.AppendUint16(append(dir, "PK\x01\x02"...), h.CreatorVersion)
		dir = le.AppendUint16(append(dir, head...), uint16(len(extra))) //nolint:gosec // short
		dir = le.AppendUint32(dir, 0)                                   // comment, disk
		dir = le.AppendUint16(dir, uint16(b2i(e.text)))                 //nolint:gosec // 0 or 1
		dir = le.AppendUint32(dir, h.ExternalAttrs)
		dir = append(append(le.AppendUint32(dir, uint32(min(at, most))), h.Name...), extra...) //nolint:gosec // bounded
	}
	if n >= most {
		x := le.AppendUint64([]byte("PK\x06\x06"), 44)
		x = le.AppendUint32(append(x, 45, 3, 45, 0, 0, 0, 0, 0), 0)
		for _, v := range []int64{int64(len(list)), int64(len(list)), int64(len(dir)), n} {
			x = le.AppendUint64(x, uint64(v)) //nolint:gosec // not negative
		}
		x = le.AppendUint64(append(x, "PK\x06\x07\x00\x00\x00\x00"...), uint64(n+int64(len(dir)))) //nolint:gosec // not negative
		dir = append(dir, le.AppendUint32(x, 1)...)
	}
	end := append([]byte("PK\x05\x06\x00\x00\x00\x00"), le.AppendUint16(le.AppendUint16(nil, uint16(len(list))), uint16(len(list)))...) //nolint:gosec // few
	size := len(dir)
	if n >= most {
		size -= 76 // of the records before it
	}
	end = le.AppendUint32(le.AppendUint32(end, uint32(size)), uint32(min(n, most))) //nolint:gosec // bounded
	return put(append(dir, append(end, 0, 0)...))
}

// zipArgs gives each of the names after -x and -i an option of its own.
func zipArgs(args []string) []string {
	var out []string
	in := ""
	for _, a := range args {
		switch {
		case a == "-sf":
			a, in = "--show-files", ""
		case a == "-x" || a == "-i":
			in = a
			continue
		case a == "@" && in != "":
			in = ""
			continue
		case strings.HasPrefix(a, "-") && len(a) > 1:
			in = ""
		}
		if in != "" {
			out = append(out, in+a)
			continue
		}
		out = append(out, a)
	}
	return out
}

func zipCmd(ctx context.Context, p *shell.Proc) int {
	// It talks on standard output, complaints included, unless that is where the archive goes.
	talk := p.Stdout
	mesg := func(format string, a ...any) { _, _ = fmt.Fprintf(talk, format+"\n", a...) }
	if len(p.Args) == 1 && (p.Args[0] == "--version" || p.Args[0] == "-v" && p.IsTTY(0)) {
		_, _ = io.WriteString(p.Stdout, "Copyright (c) 1990-2008 Info-ZIP - Type 'zip \"-L\"' for software license.\nThis is Zip 3.0 (July 5th 2008), by Info-ZIP.\nCurrently maintained by E. Gordon.  Please send bug reports to\n"+
			"the authors using the web page at www.info-zip.org; see README for details.\n\nLatest sources and executables are at ftp://ftp.info-zip.org/pub/infozip,\nas of above date; see http://www.info-zip.org/ for other sites.\n\nCompiled with gcc 13.3.0 for Unix (Linux ELF).\n\n")
		return 0
	}
	for _, a := range p.Args {
		if n, ok := strings.CutPrefix(a, "--"); ok && n != "" && !hasPrefixIn(n, zipLong) {
			mesg("\nzip error: Invalid command arguments (long option '%s' not supported)", n)
			return 16
		} else if !ok && len(a) > 1 && a[0] == '-' {
			for _, c := range a[1:] {
				if strings.ContainsRune("Pxibtns", c) || a == "-sf" {
					break
				}
				if !strings.ContainsRune("rqj0123456789mudvyeTX@DfghlLoczASFJR$w", c) {
					mesg("\nzip error: Invalid command arguments (short option '%c' not supported)", c)
					return 16
				}
			}
		}
	}
	f, st := parseArgs(p, "r,recurse-paths R q,quiet j,junk-paths 0 1 2 3 4 5 6 7 8 9 m,move u,update f,freshen d,delete v,verbose y,symlinks e,encrypt P:,password x: i: T,test X @ D,no-dir-entries g h,help l L o c z A S F J b: t: n: s: ,show-files", 16, zipArgs(p.Args))
	if f == nil {
		return st
	}
	o := stdout(p)
	defer o.flush()
	if f.has("h", "L") {
		o.s(usageText(p))
		return 0
	}
	fail := func(st int, format string, a ...any) int {
		o.flush()
		mesg("\nzip error: "+format, a...)
		return st
	}
	args := f.args
	if len(args) == 0 {
		if p.IsTTY(0) || p.IsTTY(1) {
			o.s(usageText(p))
			return 0
		}
		args = []string{"-", "-"}
	}
	name, args := args[0], args[1:]
	if path.Ext(name) == "" && name != "-" {
		name += ".zip"
	}
	if name == "-" {
		talk = p.Stderr
	}
	if name == "-" && p.IsTTY(1) {
		return fail(16, "Invalid command arguments (cannot write zip file to terminal)")
	}
	if f.has("@") {
		b, _ := slurp(ctx, p.Stdin)
		for _, l := range strings.Split(string(b), "\n") {
			if l != "" && len(args) < maxMembers {
				args = append(args, l)
			}
		}
	}
	password := f.get("P", "")
	if f.has("e") && password == "" {
		if !p.IsTTY(2) {
			return fail(16, "Invalid command arguments (stderr is not a tty)")
		}
		first, err := ask(p, "Enter password: ")
		again, _ := ask(p, "Verify password: ")
		if err != nil || first == "" {
			return fail(16, "Invalid command arguments (zero length password not allowed)")
		}
		if first != again {
			return fail(16, "Invalid command arguments (password verification failed)")
		}
		password = first
	}
	var list []entry
	at := map[string]int{}
	size, changed := 0, 0
	if name != "-" && exists(p, name) {
		b, err := slurpFile(ctx, p, name)
		if err != nil {
			return fail(15, "Could not create output file (%s)", name)
		}
		z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
		if err != nil {
			o.flush()
			mesg("\tzip warning: missing end signature--probably not a zip file (did you\n\tzip warning: remember to use binary mode when you transferred it?)\n\tzip warning: (if you are trying to read a damaged archive try -F)")
			return fail(3, "Zip file structure invalid (%s)", name)
		}
		for _, e := range z.File[:min(len(z.File), maxMembers)] {
			r, err := e.OpenRaw()
			if err != nil {
				return fail(3, "Zip file structure invalid (%s)", name)
			}
			raw, err := slurp(ctx, r)
			if size += len(raw); err != nil || size > maxSlurp {
				return fail(3, "Zip file structure invalid (%s)", name)
			}
			h := e.FileHeader
			at[h.Name] = len(list)
			list = append(list, entry{h: &h, raw: raw})
		}
	}
	if f.has("d") {
		kept := list[:0]
		gone := make([]bool, len(args))
		for _, e := range list {
			drop := false
			for i, a := range args {
				if fnmatch(a, e.h.Name, false) {
					drop, gone[i] = true, true
				}
			}
			if drop {
				changed++
				if !f.has("q") {
					o.s("deleting: ", printableName(e.h.Name), "\n")
				}
				continue
			}
			kept = append(kept, e)
		}
		o.flush()
		for i, a := range args {
			if !gone[i] {
				mesg("\tzip warning: name not matched: %s", a)
			}
		}
		if list = kept; changed == 0 {
			return fail(12, "Nothing to do! (%s)", name)
		}
		if len(list) == 0 {
			mesg("\tzip warning: zip file empty")
			_ = p.FS.Remove(loc(p, name))
			return 0
		}
	}
	if f.has("f", "u") && len(args) == 0 {
		for _, e := range list {
			if exists(p, e.h.Name) {
				args = append(args, e.h.Name)
			}
		}
	}
	seen, full, huge := 0, false, false
	add := func(i vfs.Info, member string, data []byte, big *vfs.File, sum uint32) {
		if f.has("j") {
			if i.Mode.IsDir() {
				return
			}
			member = path.Base(member)
		}
		member = strings.TrimLeft(member, "/")
		if i.Mode.IsDir() {
			member += "/"
		}
		if x := f.all("x"); len(x) > 0 && anyWild(x, member) {
			return
		}
		if x := f.all("i"); len(x) > 0 && !anyWild(x, member) {
			return
		}
		if i.Mode.IsDir() && f.has("D") {
			return
		}
		seen++
		old, have := at[member]
		if have && f.has("u", "f") && !i.MTime.Truncate(2e9).After(list[old].h.Modified) || !have && f.has("f") {
			return
		}
		if len(list) >= maxMembers || size+len(data) > maxSlurp {
			full = true
			return
		}
		size += len(data)
		h := &zip.FileHeader{Name: member, Modified: i.MTime, Method: zip.Deflate, CreatorVersion: 3<<8 | 30, ReaderVersion: 20, CRC32: crc32.ChecksumIEEE(data), UncompressedSize64: uint64(len(data))}
		if h.SetModTime(i.MTime); i.MTime.Year() < 1980 { //nolint:staticcheck // these are the fields that count
			h.ModifiedDate, h.ModifiedTime = 0x21, 0 //nolint:staticcheck // as far back as they go
		}
		h.Extra = binary.LittleEndian.AppendUint32([]byte{'U', 'T', 5, 0, 3}, uint32(i.MTime.Unix())) //nolint:gosec // good until 2106
		h.Extra = binary.LittleEndian.AppendUint32(append(h.Extra, 'u', 'x', 11, 0, 1, 4), uint32(i.UID))
		h.Extra = binary.LittleEndian.AppendUint32(append(h.Extra, 4), uint32(i.GID))
		if f.has("X") {
			h.Extra = nil
		}
		h.SetMode(i.Mode)
		// It cannot go back in a stream to say that it stored what would not get smaller.
		var raw []byte
		if big != nil {
			h.CRC32, h.UncompressedSize64 = sum, uint64(big.Size()) //nolint:gosec // not negative
		} else {
			raw = deflated(ctx, data, f.last("0", "1", "2", "3", "4", "5", "6", "7", "8", "9"), name == "-" && !i.Mode.IsDir())
		}
		if raw == nil {
			raw, h.Method, h.ReaderVersion = data, zip.Store, 10
		}
		if h.UncompressedSize64 >= 1<<32-1 {
			h.ReaderVersion = 45
		}
		if password != "" && !i.Mode.IsDir() {
			h.Flags |= 1
			head := make([]byte, 12)
			_, _ = io.ReadFull(noise(), head)
			head[11] = byte(h.CRC32 >> 24)
			raw = newZipKeys(password).code(append(head, raw...), true)
		}
		h.CompressedSize64 = uint64(len(raw))
		if big != nil {
			h.CompressedSize64 = h.UncompressedSize64
		}
		changed++
		huge = huge || big != nil
		e := entry{h: h, raw: raw, big: big, size: len(data), verb: "  adding", read: uint32(i.Accessed().Unix()), text: i.Mode&fs.ModeSymlink == 0 && len(data) > 0 && zipText(data)} //nolint:gosec // good until 2106
		if have {
			e.verb = "updating"
			list[old] = e
			return
		}
		at[member] = len(list)
		list = append(list, e)
	}
	member := func(i vfs.Info, m string) {
		var data []byte
		switch {
		case i.Mode.IsDir():
		case i.Mode&fs.ModeSymlink != 0 && f.has("y"):
			data = []byte(i.Target)
		default:
			var err error
			if i.Mode&fs.ModeSymlink != 0 {
				if i, err = p.FS.Stat(i.Path); err != nil || i.Mode.IsDir() {
					return
				}
			}
			if !i.Mode.IsRegular() {
				return
			}
			if i.Len() > tooBig {
				f, err := p.FS.Open(i.Path)
				if err != nil || password != "" {
					full = true
					return
				}
				sum, err := strconv.ParseUint(sumFile(ctx, p, f, crc32.NewIEEE(), packRate), 16, 32)
				if err != nil { // it was stopped
					full = true
					return
				}
				add(i, m, nil, f, uint32(sum))
				return
			}
			if data, err = p.FS.ReadFile(i.Path); err != nil {
				o.flush()
				mesg("\tzip warning: could not open for reading: %s", m)
				return
			}
		}
		add(i, m, data, nil, 0)
	}
	var done []string
	if !f.has("d") {
		for _, a := range args {
			if a == "-" {
				b, err := slurp(ctx, p.Stdin)
				if err != nil {
					return fail(14, "Output file write failure (write error on zip file)")
				}
				add(vfs.Info{Name: "-", Node: &vfs.Node{Mode: fs.ModeNamedPipe | 0o600, MTime: p.Now()}}, "-", b, nil, 0)
				continue
			}
			path0 := loc(p, a)
			i, err := p.FS.Stat(path0)
			if f.has("y") && err == nil {
				i, err = p.FS.Lstat(path0)
			}
			if err != nil {
				o.flush()
				mesg("\tzip warning: name not matched: %s", a)
				continue
			}
			if done = append(done, path0); !i.Mode.IsDir() || !f.has("r") {
				member(i, strings.TrimPrefix(path.Clean(a), "/"))
				continue
			}
			walk(ctx, p.FS, path0, func(i vfs.Info, _ int) bool {
				if m := path.Clean(strings.TrimSuffix(a, "/") + strings.TrimPrefix(i.Path, path0)); m != "." && m != ".." {
					member(i, strings.TrimPrefix(m, "../"))
				}
				return !full
			})
		}
	}
	if full {
		return fail(14, "Output file write failure (write error on zip file)")
	}
	if f.has("show-files") {
		what, sum := "Archive contains:", uint64(0)
		if len(args) > 0 {
			what = "Would Add/Update:"
		}
		o.s(what, "\n")
		n := 0
		for _, e := range list {
			if len(args) > 0 && e.verb == "" {
				continue
			}
			n, sum = n+1, sum+e.h.UncompressedSize64
			o.s("  ", printableName(e.h.Name), "\n")
		}
		o.f("Total %d entries (%d bytes)\n", n, sum)
		return 0
	}
	if f.has("T") && len(args) == 0 && len(list) > 0 {
		o.s("test of ", name, " OK\n")
		return 0
	}
	if changed == 0 {
		if seen > 0 {
			return 12 // all up to date, which it says nothing of
		}
		return fail(12, "Nothing to do! (%s)", name)
	}
	var total, packed uint64
	say := func(format string, a ...any) { o.f(format, a...) }
	if name == "-" {
		say = func(format string, a ...any) { _, _ = fmt.Fprintf(p.Stderr, format, a...) }
	}
	for _, how := range []string{"", "updating", "  adding"} { // old members keep their places and are spoken of first
		for _, e := range list {
			if e.verb != how || how == "" || f.has("q") {
				continue
			}
			small := e.h.CompressedSize64
			if e.h.Flags&1 != 0 {
				small -= 12
			}
			did := map[bool]string{true: "stored", false: "deflated"}[e.h.Method == zip.Store]
			total, packed = total+e.h.UncompressedSize64, packed+small
			if f.has("v") {
				say("%s: %s\t(in=%d) (out=%d) (%s %d%%)\n", how, printableName(e.h.Name), e.h.UncompressedSize64, small, did, zipPercent(small, e.h.UncompressedSize64))
			} else {
				say("%s: %s (%s %d%%)\n", how, printableName(e.h.Name), did, zipPercent(small, e.h.UncompressedSize64))
			}
		}
	}
	var made []byte
	if !huge {
		made = zipFile(list, name == "-")
	}
	if len(made) > maxSlurp {
		return fail(14, "Output file write failure (write error on zip file)")
	}
	if f.has("v") && !f.has("q") {
		say("total bytes=%d, compressed=%d -> %d%% savings\n", total, packed, zipPercent(packed, total))
	}
	if huge {
		o.flush()
		if !zipHuge(ctx, p, list, name) {
			return fail(14, "Output file write failure (write error on zip file)")
		}
	} else if name == "-" {
		o.w(made)
	} else if err := save(p, name, made, umasked, false); err != nil {
		o.flush()
		warn(p, "zip I/O error: %s", errno(err))
		return fail(15, "Could not create output file (%s)", name)
	}
	if name == "-" {
		return 0
	}
	if f.has("T") {
		o.s("test of ", name, " OK\n")
	}
	if f.has("m") {
		for _, d := range done {
			_ = p.FS.RemoveAll(d)
		}
	}
	return 0
}

// zipHuge writes an archive with members that are too big to hold: to the output as they are read, or to the disk as
// pieces of what is there.
func zipHuge(ctx context.Context, p *shell.Proc, list []entry, name string) bool {
	if name == "-" {
		return zipPack(list, true, func(b []byte) bool { _, err := p.Stdout.Write(b); return err == nil }, func(e entry) bool {
			_, err := io.Copy(p.Stdout, onDisk(ctx, p, e.big))
			return err == nil
		})
	}
	w := &bodyWriter{b: &vfs.Body{}}
	return zipPack(list, false, func(b []byte) bool { _, err := w.Write(b); return err == nil }, func(e entry) bool {
		b, ok := e.big.Piece(0, e.big.Size())
		return ok && w.add(b)
	}) && w.flush() && p.FS.WriteBody(loc(p, name), w.b, false, 0o644) == nil
}

// deflated is data compressed, or nil if that would not make it smaller, unless it must be all the same.
func deflated(ctx context.Context, data []byte, level string, must bool) []byte {
	n := 6
	if level != "" {
		n = int(level[0] - '0')
	}
	if n == 0 || len(data) == 0 && !must {
		return nil
	}
	b := pack.Deflate(ctx, data, n)
	if len(b) >= len(data) && !must {
		return nil
	}
	return b
}

func anyWild(globs []string, name string) bool {
	for _, g := range globs {
		if fnmatch(g, name, false) {
			return true
		}
	}
	return false
}

func hasPrefixIn(s string, l []string) bool {
	for _, x := range l {
		if strings.HasPrefix(x, s) {
			return true
		}
	}
	return false
}

var zipLong = []string{"recurse-paths", "quiet", "junk-paths", "move", "update", "freshen", "delete", "verbose", "symlinks", "encrypt", "password", "test", "help", "version", "no-dir-entries", "show-files"}

func zipReader(b []byte) (*zip.Reader, error) {
	return zip.NewReader(bytes.NewReader(b), int64(len(b)))
}
