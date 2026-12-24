package core

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"io/fs"
	"math"
	"path"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/the-it-dept/honeypot/internal/cmds/core/cfmt"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

func init() {
	bin(stat, "stat")
	bin(fileCmd, "file")
	bin(du, "du")
	bin(dd, "dd")
}

const statTime = "2006-01-02 15:04:05.000000000 -0700"

func stat(_ context.Context, p *shell.Proc) int {
	f, st := parse(p, "L,dereference f,file-system c:,format t,terse ,printf: ,cached:", 1)
	if f == nil {
		return st
	}
	if !operands(p, f, 1, -1) {
		return 1
	}
	format, end := f.get("c", ""), "\n"
	if f.has("printf") {
		format, end = f.get("printf", ""), ""
	}
	names := loadIDs(p)
	o := stdout(p)
	defer o.flush()
	status := 0
	for _, n := range f.args {
		get := p.FS.Lstat
		if f.has("L", "f") {
			get = p.FS.Stat
		}
		i, err := get(p.Path(n))
		if err != nil {
			o.flush()
			if f.has("f") {
				status = errf(p, "cannot read file system information for %s: %s", quote(n), errno(err))
			} else {
				status = errf(p, "cannot statx %s: %s", quote(n), errno(err))
			}
			continue
		}
		if f.has("f") {
			seed := p.Deps.Machine.Seed
			kind, total := "ext2/ext3", int64(460_000_000+seed.Int("rootfs/blocks", 8_000_000))
			if pseudo(i.Path) {
				kind, total = "proc", 0
			} else if strings.HasPrefix(i.Path, "/dev") || strings.HasPrefix(i.Path, "/run") {
				kind, total = "tmpfs", 264_000_000
			}
			if format != "" {
				o.s(strings.NewReplacer("%T", kind, "%n", n, "%s", "4096", "%S", "4096", "%b", strconv.FormatInt(total, 10), "%f", strconv.FormatInt(total*7/10, 10),
					"%a", strconv.FormatInt(total*65/100, 10), "%l", "255").Replace(format), end)
				continue
			}
			o.f("  File: \"%s\"\n    ID: %s Namelen: 255     Type: %s\nBlock size: 4096       Fundamental block size: 4096\nBlocks: Total: %-10d Free: %-10d Available: %d\nInodes: Total: %-10d Free: %d\n",
				n, seed.Hex("fsid"+kind, 16), kind, total, total*7/10, total*65/100, total/4, total/4*98/100)
			continue
		}
		if f.has("t") {
			format = "%n %s %b %f %u %g %D %i %h %t %T %X %Y %Z %W %o"
		}
		if format != "" {
			o.s(statFormat(p, format, end == "", i, n, names), end)
			continue
		}
		show := n
		if i.Mode&fs.ModeSymlink != 0 {
			show += " -> " + i.Target
		}
		dev := ""
		if i.Mode&fs.ModeDevice != 0 {
			a, b := device(i)
			dev = fmt.Sprintf("     Device type: %d,%d", a, b)
		}
		at := i.MTime.In(now(p).Location()).Format(statTime)
		birth := at
		if pseudo(i.Path) {
			birth = "-"
		}
		o.f("  File: %s\n  Size: %-10d\tBlocks: %-10d IO Block: %-6d %s\nDevice: %s\tInode: %-11d Links: %d%s\n", show, statSize(i), blocks(i)*2, ioBlock(i), describe(i),
			statDev(i), inode(i), links(p, i), dev)
		o.f("Access: (%04o/%s)  Uid: (%5d/%8s)   Gid: (%5d/%8s)\n", octal(i.Mode), modeString(i.Mode), i.UID, names.user(i.UID), i.GID, names.group(i.GID))
		o.f("Access: %s\nModify: %s\nChange: %s\n Birth: %s\n", at, at, at, birth)
	}
	return status
}

func statSize(i vfs.Info) int64 {
	if i.Mode&fs.ModeDevice != 0 || i.Gen != nil && pseudo(i.Path) {
		return 0
	}
	return i.Len()
}

func ioBlock(i vfs.Info) int {
	if pseudo(i.Path) {
		return 1024
	}
	return 4096
}

func statDev(i vfs.Info) string {
	switch {
	case strings.HasPrefix(i.Path, "/proc"):
		return "0,22"
	case strings.HasPrefix(i.Path, "/sys"):
		return "0,21"
	case strings.HasPrefix(i.Path, "/dev/shm"):
		return "0,26"
	case strings.HasPrefix(i.Path, "/dev"):
		return "0,5"
	case strings.HasPrefix(i.Path, "/run"):
		return "0,25"
	case strings.HasPrefix(i.Path, "/raid"):
		return "9,1"
	}
	return "9,0"
}

func statFormat(p *shell.Proc, f string, escapes bool, i vfs.Info, name string, names *ids) string {
	var b strings.Builder
	major, minor := 0, 0
	if i.Mode&fs.ModeDevice != 0 {
		major, minor = device(i)
	}
	for n := 0; n < len(f); n++ {
		if escapes && f[n] == '\\' && n+1 < len(f) {
			c, k := trChar(f[n:])
			b.WriteByte(c)
			n += k - 1
			continue
		}
		if f[n] != '%' || n+1 == len(f) {
			b.WriteByte(f[n])
			continue
		}
		k := n + 1 // cfmt would take the h of %h for C's short
		for k < len(f) && strings.IndexByte("-+ #0123456789.'", f[k]) >= 0 {
			k++
		}
		if k == len(f) {
			b.WriteByte('%')
			continue
		}
		spec, _ := cfmt.Parse(f[n+1:k] + "s")
		spec.Verb = f[k]
		n = k
		at := i.MTime.In(now(p).Location())
		v := ""
		switch spec.Verb {
		case '%':
			v = "%"
		case 'a':
			v = strconv.FormatUint(uint64(octal(i.Mode)), 8)
		case 'A':
			v = modeString(i.Mode)
		case 'b':
			v = strconv.FormatInt(blocks(i)*2, 10)
		case 'B':
			v = "512"
		case 'C':
			v = "?"
		case 'd':
			v = strconv.Itoa(2304)
		case 'D':
			v = "900"
		case 'f':
			kind := map[byte]uint32{'d': 0o040000, 'l': 0o120000, 'c': 0o020000, 'b': 0o060000, 'p': 0o010000, 's': 0o140000, '-': 0o100000}[modeString(i.Mode)[0]]
			v = strconv.FormatUint(uint64(kind|octal(i.Mode)), 16)
		case 'F':
			v = describe(i)
		case 'g':
			v = strconv.Itoa(i.GID)
		case 'G':
			v = names.group(i.GID)
		case 'h':
			v = strconv.Itoa(links(p, i))
		case 'i':
			v = strconv.FormatUint(inode(i), 10)
		case 'm':
			v = "/"
		case 'n':
			v = name
		case 'N':
			if v = quote(name); i.Mode&fs.ModeSymlink != 0 {
				v += " -> " + quote(i.Target)
			}
		case 'o':
			v = strconv.Itoa(ioBlock(i))
		case 's':
			v = strconv.FormatInt(statSize(i), 10)
		case 't':
			v = strconv.FormatInt(int64(major), 16)
		case 'T':
			v = strconv.FormatInt(int64(minor), 16)
		case 'u':
			v = strconv.Itoa(i.UID)
		case 'U':
			v = names.user(i.UID)
		case 'w', 'x', 'y', 'z':
			v = at.Format(statTime)
		case 'W', 'X', 'Y', 'Z':
			v = strconv.FormatInt(at.Unix(), 10)
		default:
			v = "?"
		}
		b.WriteString(spec.Str(v))
	}
	return b.String()
}

func fileCmd(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "b,brief i,mime L,dereference h,no-dereference k,keep-going z,uncompress s,special-files r,raw N,no-pad F:,separator f:,files-from ,mime-type ,mime-encoding", 1)
	if f == nil {
		return st
	}
	if len(f.args) == 0 {
		warn(p, "Usage: file [-bcCdEhikLlNnprsSvzZ0] [--apple] [--extension] [--mime-encoding]\n            [--mime-type] [-e <testname>] [-F <separator>]  [-f <namefile>]\n            [-m <magicfiles>] [-P <parameter=value>] [--exclude-quiet]\n            <file> ...\n       file -C [-m <magicfiles>]\n       file [--help]")
		return 1
	}
	w := 0
	for _, n := range f.args {
		w = max(w, utf8.RuneCountInString(n))
	}
	o := stdout(p)
	defer o.flush()
	for _, n := range f.args {
		text, mime := "", ""
		get := p.FS.Lstat
		if f.has("L") {
			get = p.FS.Stat
		}
		i, err := get(p.Path(n))
		switch {
		case n == "-":
			b, _ := io.ReadAll(io.LimitReader(p.Stdin, 1<<20))
			text, mime = identify(b)
			n = "/dev/stdin"
		case err != nil:
			text = fmt.Sprintf("cannot open `%s' (%s)", n, errno(err))
			mime = text
		case i.Mode.IsDir():
			text, mime = "directory", "inode/directory; charset=binary"
			if i.Mode&fs.ModeSticky != 0 {
				text = "sticky, directory"
			}
		case i.Mode&fs.ModeSymlink != 0:
			text, mime = "symbolic link to "+i.Target, "inode/symlink; charset=binary"
			if _, err := p.FS.Stat(p.Path(n)); err != nil {
				text = "broken " + text
			}
		case i.Mode&fs.ModeDevice != 0:
			a, b := device(i)
			text, mime = fmt.Sprintf("%s (%d/%d)", strings.TrimSuffix(describe(i), " file"), a, b), "inode/chardevice; charset=binary"
		default:
			b, err := p.FS.ReadFile(p.Path(n))
			if err != nil {
				text = "regular file, no read permission"
				break
			}
			text, mime = identify(b)
			if i.Mode&fs.ModeSetuid != 0 {
				text = "setuid " + text
			}
			if ctx.Err() != nil {
				return 1
			}
		}
		if f.has("i", "mime-type", "mime-encoding") {
			text = mime
			kind, enc, _ := strings.Cut(mime, "; charset=")
			if f.has("mime-type") {
				text = kind
			} else if f.has("mime-encoding") {
				text = enc
			}
		}
		if !f.has("b") {
			o.s(n, f.get("F", ":"), " ")
			if !f.has("N") {
				o.s(strings.Repeat(" ", max(0, w-utf8.RuneCountInString(n))))
			}
		}
		o.s(text, "\n")
	}
	return 0
}

var magics = []struct{ magic, text, mime string }{
	{"PK\x03\x04", "Zip archive data, at least v2.0 to extract, compression method=deflate", "application/zip"},
	{"BZh", "bzip2 compressed data, block size = 900k", "application/x-bzip2"},
	{"\xfd7zXZ\x00", "XZ compressed data, checksum CRC64", "application/x-xz"},
	{"\x28\xb5\x2f\xfd", "Zstandard compressed data (v0.8+), Dictionary ID: None", "application/zstd"},
	{"%PDF-", "PDF document, version 1.7", "application/pdf"},
	{"\x89PNG\r\n\x1a\n", "PNG image data", "image/png"},
	{"\xff\xd8\xff", "JPEG image data", "image/jpeg"},
	{"GIF8", "GIF image data", "image/gif"},
	{"MZ", "PE32+ executable (console) x86-64, for MS Windows, 6 sections", "application/vnd.microsoft.portable-executable"},
	{"\xca\xfe\xba\xbe", "compiled Java class data", "application/x-java-applet"},
	{"SQLite format 3\x00", "SQLite 3.x database", "application/vnd.sqlite3"},
	{"-----BEGIN OPENSSH PRIVATE KEY-----", "OpenSSH private key", "text/plain"},
	{"-----BEGIN RSA PRIVATE KEY-----", "PEM RSA private key", "text/plain"},
	{"-----BEGIN CERTIFICATE-----", "PEM certificate", "text/plain"},
	{"ssh-rsa ", "OpenSSH RSA public key", "text/plain"},
	{"ssh-ed25519 ", "OpenSSH ED25519 public key", "text/plain"},
}

// identify is what file(1) says of some content.
func identify(b []byte) (text, mime string) {
	if len(b) == 0 {
		return "empty", "inode/x-empty; charset=binary"
	}
	if bytes.HasPrefix(b, []byte("\x7fELF")) {
		return identifyELF(b)
	}
	if bytes.HasPrefix(b, []byte("\x1f\x8b")) && len(b) > 18 {
		n := binary.LittleEndian.Uint32(b[len(b)-4:])
		return fmt.Sprintf("gzip compressed data, from Unix, original size modulo 2^32 %d", n), "application/gzip; charset=binary"
	}
	if len(b) > 262 && string(b[257:262]) == "ustar" {
		if b[262] == ' ' {
			return "POSIX tar archive (GNU)", "application/x-tar; charset=binary"
		}
		return "POSIX tar archive", "application/x-tar; charset=binary"
	}
	for _, m := range magics {
		if bytes.HasPrefix(b, []byte(m.magic)) {
			if strings.HasPrefix(m.mime, "text") {
				return m.text, m.mime + "; charset=us-ascii"
			}
			return m.text, m.mime + "; charset=binary"
		}
	}
	head := b[:min(len(b), 1<<20)]
	ascii, printable := true, true
	for _, c := range head {
		ascii = ascii && c < 0x80
		if c < 32 && (c < 7 || c > 13) && c != 27 {
			printable = false
			break
		}
	}
	if !printable {
		return "data", "application/octet-stream; charset=binary"
	}
	kind, cs := "ASCII text", "us-ascii"
	if !ascii {
		if kind, cs = "Unicode text, UTF-8 text", "utf-8"; !utf8.Valid(head) && len(head) == len(b) {
			kind, cs = "ISO-8859 text", "iso-8859-1"
		}
	}
	mime = "text/plain; charset=" + cs
	if bytes.HasPrefix(b, []byte("#!")) {
		line, _, _ := bytes.Cut(b[2:min(len(b), 200)], []byte("\n"))
		w := strings.Fields(string(line))
		if len(w) > 0 {
			sh := path.Base(w[0])
			if sh == "env" && len(w) > 1 {
				sh = w[1]
			}
			name := map[string]string{"bash": "Bourne-Again shell script", "sh": "POSIX shell script", "dash": "a /bin/dash script", "python3": "Python script",
				"python": "Python script", "perl": "Perl script text"}[sh]
			if name == "" {
				name = "a " + strings.Join(w, " ") + " script"
			}
			kind = name + ", " + kind + " executable"
			mime = "text/x-shellscript; charset=" + cs
			if strings.HasPrefix(sh, "python") {
				mime = "text/x-script.python; charset=" + cs
			}
		}
	} else if t := bytes.TrimSpace(head); len(t) > 1 && len(head) == len(b) && (t[0] == '{' && t[len(t)-1] == '}' && bytes.ContainsRune(t, ':')) {
		return "JSON text data", "application/json; charset=" + cs
	}
	longest, at := 0, 0
	for i, c := range head {
		if c == '\n' {
			longest = max(longest, i-at)
			at = i + 1
		}
	}
	if longest = max(longest, len(head)-at); longest >= 300 {
		kind += fmt.Sprintf(", with very long lines (%d)", longest)
	}
	if !bytes.ContainsRune(b, '\n') {
		kind += ", with no line terminators"
	} else if bytes.Contains(head, []byte("\r\n")) {
		kind += ", with CRLF line terminators"
	}
	return kind, mime
}

func identifyELF(b []byte) (string, string) {
	const mime = "application/x-pie-executable; charset=binary"
	if len(b) < 64 {
		return "ELF", "application/octet-stream; charset=binary"
	}
	bits, order, end := "32-bit", binary.ByteOrder(binary.LittleEndian), "LSB"
	if b[4] == 2 {
		bits = "64-bit"
	}
	if b[5] == 2 {
		order, end = binary.BigEndian, "MSB"
	}
	kind := map[uint16]string{1: "relocatable", 2: "executable", 3: "pie executable", 4: "core file"}[order.Uint16(b[16:])]
	arch := map[uint16]string{3: "Intel 80386", 62: "x86-64", 40: "ARM, EABI5", 183: "ARM aarch64", 8: "MIPS, MIPS-I", 20: "PowerPC or cisco 4500", 2: "SPARC",
		42: "Renesas SH", 4: "Motorola m68k, 68020", 243: "UCB RISC-V"}[order.Uint16(b[18:])]
	if arch == "" {
		arch = "*unknown arch*"
	}
	link := "statically linked"
	if bytes.Contains(b[:min(len(b), 8192)], []byte("/lib64/ld-linux-x86-64.so.2\x00")) {
		link = "dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, for GNU/Linux 3.2.0"
	} else if kind == "pie executable" {
		link = "dynamically linked"
	}
	return fmt.Sprintf("ELF %s %s %s, %s, version 1 (SYSV), %s, stripped", bits, end, kind, arch, link), mime
}

func du(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "a,all b,bytes c,total h,human-readable k m s,summarize S,separate-dirs x,one-file-system d:,max-depth L,dereference D H l,count-links 0,null B:,block-size ,si ,apparent-size ,exclude: t:,threshold ,time?", 1)
	if f == nil {
		return st
	}
	depth := 1 << 30
	if v := f.get("d", ""); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			errf(p, "invalid maximum depth %s", curly(v))
			warn(p, "Try '%s --help' for more information.", p.Name)
			return 1
		}
		depth = n
	}
	if f.has("s") {
		if f.has("a") {
			errf(p, "cannot both summarize and show all entries")
			return 1
		}
		depth = 0
	}
	unit := int64(1024)
	if f.has("b") {
		unit = 1
	} else if f.has("m") {
		unit = 1 << 20
	} else if v := f.get("B", ""); v != "" {
		if u, ok := size(v); ok && u > 0 {
			unit = u
		}
	}
	o := stdout(p)
	defer o.flush()
	show := func(n int64, name string) {
		s := strconv.FormatInt((n+unit-1)/unit, 10)
		if f.has("h", "si") {
			s = human(n)
		}
		o.s(s, "\t", name, "\n")
	}
	weigh := func(i vfs.Info) int64 {
		if f.has("b", "apparent-size") {
			return i.Len()
		}
		return blocks(i) * 1024
	}
	names := f.args
	if len(names) == 0 {
		names = []string{"."}
	}
	status := 0
	var total int64
	left := maxWalk
	var visit func(i vfs.Info, name string, d int) int64
	visit = func(i vfs.Info, name string, d int) int64 {
		if left--; left < 0 || ctx.Err() != nil || !o.ok || d > 256 {
			return 0
		}
		n := weigh(i)
		if i.Mode.IsDir() {
			l, err := p.FS.ReadDir(i.Path)
			if err != nil {
				o.flush()
				status = errf(p, "cannot read directory %s: %s", quote(name), errno(err))
			}
			for _, k := range l {
				if !anyMatch(f.all("exclude"), k.Name) {
					n += visit(k, strings.TrimSuffix(name, "/")+"/"+k.Name, d+1)
				}
			}
		}
		if d == 0 || (i.Mode.IsDir() || f.has("a")) && d <= depth {
			show(n, name)
		}
		return n
	}
	for _, n := range names {
		i, err := p.FS.Lstat(p.Path(n))
		if err != nil {
			o.flush()
			status = errf(p, "cannot access %s: %s", quote(n), errno(err))
			continue
		}
		total += visit(i, n, 0)
	}
	if f.has("c") {
		show(total, "total")
	}
	return status
}

type busyKey struct{}

// isBusybox reports whether the command runs as a busybox applet, whose messages differ.
func isBusybox(ctx context.Context) bool { return ctx.Value(busyKey{}) != nil }

func dd(ctx context.Context, p *shell.Proc) int {
	if len(p.Args) > 0 && (p.Args[0] == "--help" || p.Args[0] == "--version") {
		_, st := parse(p, "", 1)
		return st
	}
	in, out := "", ""
	ibs, obs, count := int64(512), int64(512), int64(-1)
	var skip, seek int64
	quiet := ""
	notrunc := false
	appendTo := false
	for _, a := range p.Args {
		k, v, ok := strings.Cut(a, "=")
		if !ok {
			errf(p, "unrecognized operand %s", curly(a))
			warn(p, "Try '%s --help' for more information.", p.Name)
			return 1
		}
		var dst *int64
		switch k {
		case "if":
			in = v
			continue
		case "of":
			out = v
			continue
		case "bs", "ibs":
			dst = &ibs
		case "obs":
			dst = &obs
		case "count":
			dst = &count
		case "skip", "iseek":
			dst = &skip
		case "seek", "oseek":
			dst = &seek
		case "cbs":
			continue
		case "status":
			quiet = v
			continue
		case "conv", "iflag", "oflag":
			notrunc = notrunc || strings.Contains(v, "notrunc")
			appendTo = appendTo || strings.Contains(v, "append")
			continue
		default:
			errf(p, "unrecognized operand %s", curly(a))
			warn(p, "Try '%s --help' for more information.", p.Name)
			return 1
		}
		n := int64(1)
		good := v != ""
		for _, x := range strings.Split(v, "x") { // 2x1024
			m, ok := size(strings.TrimSuffix(x, "B"))
			good = good && ok
			if m > 0 && n > math.MaxInt64/m {
				n = math.MaxInt64
			} else {
				n *= m
			}
		}
		if !good || n == 0 && strings.HasSuffix(k, "bs") {
			return errf(p, "invalid number: %s", curly(v))
		}
		if *dst = n; k == "bs" {
			obs = n
		}
	}
	if ibs > 1<<31 || obs > 1<<31 {
		return errf(p, "memory exhausted by input buffer of size %d bytes (%s)", ibs, human(ibs)+"iB")
	}
	start := time.Now()
	busy := isBusybox(ctx)
	report := func(n int64, took float64) int {
		if quiet != "none" {
			rec := func(bs int64) string { return fmt.Sprintf("%d+%d", n/bs, min(1, n%bs)) }
			warn(p, "%s records in\n%s records out", rec(ibs), rec(obs))
			if quiet != "noxfer" {
				warn(p, "%s", ddStats(n, took, busy))
			}
		}
		return 0
	}
	outFull := p.Path(out)
	sink := out != "" && outFull != "/dev/stdout"
	// Filling a file or /dev/null from an endless device is a disk or memory test: it takes the time it should,
	// without moving the bytes.
	if src := p.Path(in); in != "" && sink && (src == "/dev/zero" || src == "/dev/urandom" || src == "/dev/random") {
		total := int64(math.MaxInt64)
		if count >= 0 && (count == 0 || ibs <= math.MaxInt64/count) {
			total = ibs * count
		}
		rate := 2.1e9
		if src != "/dev/zero" {
			rate = 4.1e8
		} else if outFull == "/dev/null" {
			rate = 1.9e10
		}
		rate *= 0.9 + float64(p.Now().UnixNano()%1000)/5000
		if outFull != "/dev/null" {
			b := make([]byte, min(total, 4<<20))
			if src != "/dev/zero" {
				_, _ = noise().Read(b)
			}
			if err := save(p, out, b, 0o644, false); err != nil {
				return errf(p, "failed to open %s: %s", quote(out), errno(err))
			}
		}
		const disk = 1_600_000_000_000
		wait := time.Duration(min(float64(total), disk)/rate*float64(time.Second)) + 80*time.Microsecond
		for wait > 0 {
			if !p.Sleep(ctx, wait) {
				return 130
			}
			wait -= time.Minute
		}
		if total > disk && outFull != "/dev/null" {
			errf(p, "error writing %s: No space left on device", quote(out))
			report(disk, disk/rate)
			return 1
		}
		return report(total, float64(total)/rate+80e-6)
	}
	r := p.Stdin
	if in != "" {
		var err error
		if r, err = openFile(ctx, p, in); err != nil {
			if busy {
				return errf(p, "can't open '%s': %s", in, errno(err))
			}
			return errf(p, "failed to open %s: %s", quote(in), errno(err))
		}
	}
	if skip > 0 {
		if skip > math.MaxInt64/ibs {
			skip = math.MaxInt64 / ibs
		}
		_, _ = io.CopyN(io.Discard, &quit{ctx, r}, skip*ibs)
	}
	r = &quit{ctx, r}
	if count >= 0 && count < math.MaxInt64/ibs {
		r = io.LimitReader(r, count*ibs)
	}
	if !sink {
		n, err := io.Copy(p.Stdout, r)
		if err != nil && ctx.Err() == nil {
			return 1
		}
		return report(n, time.Since(start).Seconds())
	}
	b, err := slurp(ctx, r)
	if err != nil {
		errf(p, "error writing %s: %s", quote(out), errno(err))
		return 1
	}
	data := b
	if old, err := p.FS.ReadFile(outFull); err == nil && (seek > 0 || notrunc || appendTo) && !strings.HasPrefix(outFull, "/dev/") {
		at := min(seek, maxSlurp/obs) * obs
		if appendTo {
			at = int64(len(old))
		}
		data = make([]byte, max(at+int64(len(b)), int64(len(old))))
		if at+int64(len(b)) > maxSlurp {
			return errf(p, "error writing %s: No space left on device", quote(out))
		}
		copy(data, old)
		copy(data[at:], b)
		if !notrunc && !appendTo {
			data = data[:at+int64(len(b))]
		}
	}
	if err := drop(p, out, data, 0o644); err != nil {
		return errf(p, "failed to open %s: %s", quote(out), errno(err))
	}
	return report(int64(len(b)), time.Since(start).Seconds())
}

// quit ends a stream when ctx does.
type quit struct {
	ctx context.Context
	r   io.Reader
}

func (q *quit) Read(b []byte) (int, error) {
	if q.ctx.Err() != nil {
		return 0, io.EOF
	}
	return q.r.Read(b)
}

// ddStats is dd's last line. GNU: "1048576 bytes (1.0 MB, 1.0 MiB) copied, 0.00052 s, 2.0 GB/s".
func ddStats(n int64, took float64, busy bool) string {
	took = max(took, 1e-6)
	rate := float64(n) / took
	if busy {
		h := func(f float64) string {
			u := 0
			for f >= 1024 && u < 6 {
				f /= 1024
				u++
			}
			if u == 0 {
				return fmt.Sprintf("%dB", int64(f))
			}
			return fmt.Sprintf("%.1f%cB", f, "KMGTPE"[u-1])
		}
		return fmt.Sprintf("%d bytes (%s) copied, %f seconds, %s/s", n, h(float64(n)), took, h(rate))
	}
	unit := func(f, k float64, suffix string, tenths float64) string {
		u := 0
		for f >= k && u < 6 {
			f /= k
			u++
		}
		if u == 0 {
			return fmt.Sprintf("%.0f B", f)
		}
		p := "kMGTPE"[u-1 : u]
		if suffix != "B" {
			p = strings.ToUpper(p)
		}
		if f < tenths {
			return fmt.Sprintf("%.1f %s%s", f, p, suffix)
		}
		return fmt.Sprintf("%.0f %s%s", f, p, suffix)
	}
	s := fmt.Sprintf("%d bytes", n)
	if n == 1 {
		s = "1 byte"
	}
	if n >= 1000 {
		s += " (" + unit(float64(n), 1000, "B", 9.95)
		if n >= 1024 {
			s += ", " + unit(float64(n), 1024, "iB", 9.95)
		} else {
			s += fmt.Sprintf(", %d B", n)
		}
		s += ")"
	}
	return s + " copied, " + cfmt.Spec{Prec: 6, Verb: 'g'}.Float(took) + " s, " + unit(rate, 1000, "B", 99.95) + "/s"
}
