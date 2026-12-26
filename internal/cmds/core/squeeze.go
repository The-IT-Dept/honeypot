package core

import (
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"io/fs"
	"path"
	"strings"
	"syscall"
	"time"

	"github.com/the-it-dept/honeypot/internal/cmds/core/pack"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

func init() {
	each(gzipCmd, "gzip", "gunzip", "zcat")
	each(bzip2Cmd, "bzip2", "bunzip2", "bzcat")
	each(xzCmd, "xz", "unxz", "xzcat", "lzma", "unlzma", "lzcat")
}

// squeeze compresses data the way kind does.
func squeeze(ctx context.Context, kind string, data []byte) []byte {
	switch kind {
	case "bzip2":
		return pack.Bzip2(ctx, data, 9)
	case "xz":
		return pack.XZ(ctx, data)
	}
	return pack.Gzip(ctx, data, 6, "", time.Time{})
}

// gunzip undoes gzip, however many files were joined end to end. junk is that something else came after them.
func gunzip(ctx context.Context, b []byte) (res *bytes.Buffer, junk bool, err error) {
	res = &bytes.Buffer{}
	in := bytes.NewReader(b)
	z, err := gzip.NewReader(in)
	if err != nil {
		return res, false, err
	}
	out := newRation(ctx, z)
	for {
		z.Multistream(false)
		if _, err = io.Copy(res, out); err != nil {
			return res, false, err
		}
		rest := b[len(b)-in.Len():]
		if len(bytes.TrimLeft(rest, "\x00")) == 0 {
			return res, false, nil
		}
		if !bytes.HasPrefix(rest, []byte("\x1f\x8b")) {
			return res, true, nil
		}
		if err = z.Reset(in); err != nil {
			return res, false, err
		}
	}
}

// gzipHead is what gzip leaves out of its ratios: the header, with the name in it, and the trailer.
func gzipHead(b []byte) int {
	n := 18
	if len(b) > 10 && b[3]&8 != 0 {
		n += bytes.IndexByte(b[10:], 0) + 1
	}
	return n
}

// replaces puts what came out of a compressor where its input was: the same mode and times, and the input gone.
func replaces(p *shell.Proc, name string, from vfs.Info, target string, data []byte, unpacked, keepOld bool) error {
	write := save
	if unpacked {
		write = func(p *shell.Proc, n string, b []byte, m fs.FileMode, _ bool) error { return drop(p, n, b, m) }
	}
	if err := write(p, target, data, 0o600, false); err != nil {
		return err
	}
	inherit(p, name, from, target, keepOld)
	return nil
}

func inherit(p *shell.Proc, name string, from vfs.Info, target string, keepOld bool) {
	_ = p.FS.Chmod(loc(p, target), from.Mode)
	_ = p.FS.Chtimes(loc(p, target), from.MTime)
	if !keepOld {
		_ = p.FS.Remove(name)
	}
}

// unpacked is the name of what gzip makes of a file.
func unpacked(n, suffix string) string {
	for _, x := range [][2]string{{suffix, ""}, {".tgz", ".tar"}, {".taz", ".tar"}, {".Z", ""}, {"-gz", ""}, {"-z", ""}, {".z", ""}} {
		if t, ok := strings.CutSuffix(n, x[0]); ok {
			return t + x[1]
		}
	}
	return n
}

func gzipCmd(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "c,stdout,to-stdout d,decompress,uncompress k,keep f,force l,list t,test n,no-name N,name v,verbose q,quiet r,recursive S:,suffix 1,fast 2 3 4 5 6 7 8 9,best a h V ,rsyncable ,synchronous", 1)
	if f == nil {
		return st
	}
	if f.has("h") {
		return help(p)
	}
	if f.has("V") {
		return version(p)
	}
	un := f.has("d", "t", "l") || base(p) == "gunzip" || base(p) == "zcat"
	pipe := f.has("c") || base(p) == "zcat"
	suffix := f.get("S", ".gz")
	level := 6
	if k := f.last("1", "2", "3", "4", "5", "6", "7", "8", "9"); k != "" {
		level = int(k[0] - '0')
	}
	status := 0
	fail := func(st int, format string, a ...any) { // gunzip and zcat are scripts that run gzip
		s := "gzip: " + fmt.Sprintf(format, a...)
		if rest, ok := strings.CutPrefix(s, "gzip: \n"); ok { // it starts a new line for trouble with the data
			s = "\ngzip: " + rest
		}
		if st < 2 || !f.has("q") {
			warn(p, "%s", s)
		}
		if status != 1 {
			status = st
		}
	}
	names := f.args
	if f.has("r") {
		names = nil
		for _, n := range f.args {
			full := loc(p, n)
			if !isDir(p, n) {
				names = append(names, n)
				continue
			}
			walk(ctx, p.FS, full, func(i vfs.Info, _ int) bool {
				if i.Mode.IsRegular() {
					names = append(names, strings.TrimSuffix(n, "/")+strings.TrimPrefix(i.Path, full))
				}
				return true
			})
		}
		if len(names) == 0 {
			return 0
		}
	}
	if len(names) == 0 {
		names, pipe = []string{"-"}, true
	}
	if !un && pipe && p.IsTTY(1) && !f.has("f") {
		warn(p, "gzip: compressed data not written to a terminal. Use -f to force compression.\nFor help, type: gzip -h")
		return 1
	}
	if un && names[0] == "-" && p.IsTTY(0) && !f.has("f") {
		warn(p, "gzip: compressed data not read from a terminal. Use -f to force decompression.\nFor help, type: gzip -h")
		return 1
	}
	listed, small, large, overall := 0, 0, 0, 0.0
	for _, n := range names {
		pipe := pipe || n == "-"
		shown := n
		if n == "-" {
			shown = "stdin"
		} else if _, err := p.FS.Lstat(loc(p, n)); un && err != nil && !hasAny(n, suffix) {
			n += suffix
			shown = n
		}
		i, err := p.FS.Lstat(loc(p, n))
		inPlace := !pipe && !f.has("t", "l")
		if n != "-" {
			if err == nil && i.Mode&fs.ModeSymlink != 0 {
				if inPlace && !f.has("f") {
					err = &fs.PathError{Op: "open", Path: n, Err: syscall.ELOOP}
				} else {
					i, err = p.FS.Stat(loc(p, n))
				}
			}
			switch {
			case err != nil:
				fail(1, "%s: %s", n, errno(err))
				continue
			case i.Mode.IsDir():
				fail(2, "%s is a directory -- ignored", n)
				continue
			case !i.Mode.IsRegular() && inPlace:
				fail(2, "%s is not a directory or a regular file - ignored", n)
				continue
			case un && inPlace && !hasAny(n, suffix, ".tgz", ".taz", ".Z", "-gz", "-z", ".z"):
				if !f.has("r") {
					fail(2, "%s: unknown suffix -- ignored", n)
				}
				continue
			case !un && inPlace && hasAny(n, suffix, ".tgz", ".taz", ".Z", "-gz", "-z", ".z"):
				if !f.has("r") && !f.has("q") {
					warn(p, "gzip: %s already has %s suffix -- unchanged", n, n[max(strings.LastIndexAny(n, ".-"), 0):])
				}
				continue
			}
		}
		name, at := "", time.Time{}
		if in, ok := stdinFile(p); ok && n == "-" && !f.has("n") {
			at = in.MTime
		}
		if n != "-" && !f.has("n") {
			at = i.MTime
			if isLatin(path.Base(n)) {
				name = path.Base(n)
			}
		}
		to, b, done := n+suffix, []byte(nil), false
		if un {
			to = unpacked(n, suffix)
		}
		if pipe {
			to = ""
		}
		switch {
		case !un:
			b, done, err = gzipBig(ctx, p, n, name, at, i, to, f.has("k"))
		case !f.has("l"):
			b, done, err = gunzipBig(ctx, p, n, i, to, f.has("t"), f.has("k"))
		}
		if done {
			if bad := badGzip(""); errors.As(err, &bad) {
				fail(1, "%s: %s", "\n"+shown, string(bad))
			} else if err != nil {
				fail(1, "%s: %s", shown, errno(err))
			}
			continue
		}
		if un && f.has("l") {
			b, err = slurpFile(ctx, p, n)
		}
		if err != nil {
			fail(1, "%s: %s", shown, errno(err))
			continue
		}
		var res bytes.Buffer
		if un {
			if !bytes.HasPrefix(b, []byte("\x1f\x8b")) {
				if pipe && f.has("f") {
					_, _ = p.Stdout.Write(b)
				} else if len(b) == 0 {
					fail(1, "%s: unexpected end of file", "\n"+shown)
				} else {
					fail(1, "%s: not in gzip format", "\n"+shown)
				}
				continue
			}
			out, junk, err := gunzip(ctx, b)
			if res = *out; junk {
				fail(2, "%s: decompression OK, trailing garbage ignored", "\n"+shown)
				if f.has("l") {
					continue
				}
			}
			if err != nil {
				if pipe && !f.has("t", "l") {
					_, _ = p.Stdout.Write(res.Bytes())
				}
				shown = "\n" + shown
				switch {
				case errors.Is(err, errTooMuch):
					fail(1, "%s: No space left on device", shown[1:])
				case errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF):
					fail(1, "%s: unexpected end of file", shown)
				case errors.Is(err, gzip.ErrChecksum):
					sum, size := binary.LittleEndian.Uint32(b[len(b)-8:]), binary.LittleEndian.Uint32(b[len(b)-4:])
					if sum != crc32.ChecksumIEEE(res.Bytes()) {
						fail(1, "%s: invalid compressed data--crc error", shown)
					}
					if size != uint32(res.Len()) { //nolint:gosec // rationed
						fail(1, "%s: invalid compressed data--length error", shown)
					}
				default:
					fail(1, "%s: invalid compressed data--format violated", shown)
				}
				continue
			}
		} else {
			res.Write(pack.Gzip(ctx, b, level, name, at))
		}
		packed, plain, head := res.Len(), len(b), gzipHead(res.Bytes())
		if un {
			packed, plain, head = plain, packed, gzipHead(b)
		}
		saved := func(packed, plain int) float64 {
			return 100 * float64(plain-packed+head) / float64(max(plain, 1))
		}
		ratio := saved(packed, plain)
		overall = saved(small+packed, large+plain) // which takes away only the last header
		target := n + suffix
		if un {
			target = unpacked(n, suffix)
		}
		switch {
		case f.has("t"):
			if f.has("v") {
				warn(p, "%s:\t OK", n)
			}
		case f.has("l"):
			if listed++; listed == 1 && !f.has("q") {
				_, _ = io.WriteString(p.Stdout, map[bool]string{true: "method  crc     date  time  "}[f.has("v")]+"         compressed        uncompressed  ratio uncompressed_name\n")
			}
			if n == "-" {
				target = "stdout"
			}
			if small, large = small+packed, large+plain; f.has("v") {
				stamp := p.Now()
				if i.Node != nil {
					stamp = i.MTime
				}
				_, _ = fmt.Fprintf(p.Stdout, "defla %02x%02x%02x%02x %s ", b[len(b)-5], b[len(b)-6], b[len(b)-7], b[len(b)-8], stamp.Format("Jan _2 15:04"))
			}
			_, _ = fmt.Fprintf(p.Stdout, "%19d %19d %5.1f%% %s\n", packed, plain, ratio, target)
		case pipe:
			if _, err := p.Stdout.Write(res.Bytes()); err != nil {
				return 1
			}
			if f.has("v") && n != "-" {
				warn(p, "%s:\t%5.1f%% -- replaced with stdout", n, ratio)
			}
		default:
			if exists(p, target) && !f.has("f") {
				if !p.IsTTY(0) {
					fail(2, "%s already exists;\tnot overwritten", target)
					continue
				}
				if !confirm(p, "%s: %s already exists; do you wish to overwrite (y or n)? ", "gzip", target) {
					warn(p, "\tnot overwritten")
					status = 2
					continue
				}
			}
			if err := replaces(p, loc(p, n), i, target, res.Bytes(), un, f.has("k")); err != nil {
				fail(1, "%s: %s", target, errno(err))
				continue
			}
			if f.has("v") {
				warn(p, "%s:\t%5.1f%% -- %s %s", n, ratio, map[bool]string{true: "created", false: "replaced with"}[f.has("k")], target)
			}
		}
	}
	if listed > 1 && !f.has("q") {
		_, _ = fmt.Fprintf(p.Stdout, "%s%19d %19d %5.1f%% (totals)\n", map[bool]string{true: "                            "}[f.has("v")], small, large, overall)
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

const bzip2Corrupt = `
It is possible that the compressed file(s) have become corrupted.
You can use the -tvv option to test integrity of such files.

You can use the ` + "`bzip2recover'" + ` program to attempt to recover
data from undamaged sections of corrupted files.
`

func bzip2Cmd(ctx context.Context, p *shell.Proc) int {
	var bad string
	args := make([]string, 0, len(p.Args))
	files := false
	for _, a := range p.Args { // its parser is its own: whatever starts with a dash is an option, wherever it is
		switch {
		case files || a == "-" || !strings.HasPrefix(a, "-"):
		case a == "--":
			files = true
		case strings.HasPrefix(a, "--"):
			switch a[2:] {
			case "stdout", "decompress", "compress", "force", "test", "keep", "small", "quiet", "verbose", "fast", "best", "repetitive-fast", "repetitive-best":
			case "help", "license", "version":
				_, _ = io.WriteString(p.Stderr, bzip2Version+map[bool]string{true: usageText(p)}[a == "--help"])
				return 0
			default:
				bad = a
			}
			if strings.HasPrefix(a, "--rep") {
				continue
			}
		default:
			for _, c := range a[1:] {
				switch {
				case c == 'h' || c == 'V' || c == 'L':
					_, _ = io.WriteString(p.Stderr, bzip2Version+map[bool]string{true: usageText(p)}[c == 'h'])
					return 0
				case !strings.ContainsRune("cdzkftqvs123456789", c):
					bad = a
				}
			}
		}
		if bad != "" {
			errf(p, "Bad flag `%s'", bad)
			_, _ = io.WriteString(p.Stderr, bzip2Version+usageText(p))
			return 1
		}
		args = append(args, a)
	}
	f, st := parseArgs(p, "c,stdout d,decompress z,compress k,keep f,force t,test q,quiet v,verbose s,small 1,fast 2 3 4 5 6 7 8 9,best", 1, args)
	if f == nil {
		return st
	}
	un := f.last("d", "t", "z") != "z" && (f.has("d", "t") || base(p) != "bzip2")
	pipe := f.has("c") || base(p) == "bzcat"
	level := 9
	if k := f.last("1", "2", "3", "4", "5", "6", "7", "8", "9"); k != "" {
		level = int(k[0] - '0')
	}
	names := f.args
	if len(names) == 0 {
		names, pipe = []string{"-"}, true
	}
	wide := 7
	for _, n := range names {
		wide = max(wide, len(n))
	}
	status := 0
	fail := func(st int, format string, a ...any) { errf(p, format, a...); status = max(status, st) }
	toStdout := pipe || f.has("t")
	for _, n := range names {
		pipe, toStdout := pipe || n == "-", toStdout || n == "-"
		in := n
		if n == "-" {
			in = "(stdin)"
			if !un && p.IsTTY(1) {
				errf(p, "I won't write compressed data to a terminal.\n%[1]s: For help, type: `%[1]s --help'.", p.Name)
				return 1
			}
			if un && p.IsTTY(0) {
				errf(p, "I won't read compressed data from a terminal.\n%[1]s: For help, type: `%[1]s --help'.", p.Name)
				return 1
			}
		}
		i, err := p.FS.Stat(loc(p, n))
		target := n + ".bz2"
		if un {
			target = n + ".out"
			guessed := false
			for _, x := range [][2]string{{".bz2", ""}, {".bz", ""}, {".tbz2", ".tar"}, {".tbz", ".tar"}} {
				if t, ok := strings.CutSuffix(n, x[0]); ok && !guessed {
					target, guessed = t+x[1], true
				}
			}
			if !guessed && err == nil && !i.Mode.IsDir() && !toStdout {
				errf(p, "Can't guess original name for %s -- using %s", n, target)
			}
		}
		if n != "-" {
			switch l, _ := p.FS.Lstat(loc(p, n)); {
			case err != nil:
				fail(1, "Can't open input file %s: %s.", in, errno(err))
				continue
			case i.Mode.IsDir():
				fail(1, "Input file %s is a directory.", in)
				continue
			case !un && hasAny(n, ".bz2", ".bz", ".tbz2", ".tbz"):
				fail(1, "Input file %s already has %s suffix.", in, n[strings.LastIndexByte(n, '.'):])
				continue
			case !toStdout && !f.has("f") && (l.Node == nil || !l.Mode.IsRegular()):
				fail(1, "Input file %s is not a normal file.", in)
				continue
			case !toStdout && !f.has("f") && exists(p, target):
				fail(1, "Output file %s already exists.", target)
				continue
			}
		}
		b, err := slurpFile(ctx, p, n)
		if err != nil {
			fail(1, "Can't open input file %s: %s.", in, errno(err))
			continue
		}
		label := fmt.Sprintf("  %-*s ", wide+1, in+":")
		var res []byte
		if un {
			if !bytes.HasPrefix(b, []byte("BZh")) && len(b) > 0 {
				if f.has("t") {
					i := strings.LastIndex(bzip2Corrupt[:len(bzip2Corrupt)-2], "\n\n")
					warn(p, "%s: %s: bad magic number (file not created by bzip2)\n\n%s", p.Name, in, strings.TrimLeft(bzip2Corrupt[i:], "\n"))
					status = 2
					continue
				}
				if f.has("f") && pipe {
					_, _ = p.Stdout.Write(b)
				} else {
					fail(2, "%s is not a bzip2 file.", in)
				}
				continue
			}
			var o bytes.Buffer
			_, err := io.Copy(&o, newRation(ctx, bzip2.NewReader(bytes.NewReader(b))))
			if res = o.Bytes(); err != nil {
				where, last := target, "No such file or directory"
				if pipe {
					_, _ = p.Stdout.Write(res)
					where, last = "(stdout)", "Success"
					if len(b) == 0 && !p.IsTTY(1) {
						last = "Inappropriate ioctl for device"
					}
				}
				switch {
				case errors.Is(err, errTooMuch):
					errf(p, "I/O or other error, bailing out.  Possible reason follows.\n%s: No space left on device\n\tInput file = %s, output file = %s", p.Name, in, where)
					return 1
				case f.has("t"):
					why := "data integrity (CRC) error in data"
					if errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) {
						why = "file ends unexpectedly"
					}
					if !f.has("v") {
						_, _ = fmt.Fprintf(p.Stderr, "%s: %s: ", p.Name, in)
					} else {
						_, _ = io.WriteString(p.Stderr, label)
					}
					warn(p, "%s", why)
					status = 2
					continue
				case errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, io.EOF):
					warn(p, "\n%[1]s: Compressed file ends unexpectedly;\n\tperhaps it is corrupted?  *Possible* reason follows.\n%[1]s: %[4]s\n\tInput file = %[2]s, output file = %[3]s\n%[5]s", p.Name, in, where, last, bzip2Corrupt[:len(bzip2Corrupt)-1])
				default:
					warn(p, "\n%s: Data integrity error when decompressing.\n\tInput file = %s, output file = %s\n%s", p.Name, in, where, bzip2Corrupt[:len(bzip2Corrupt)-1])
				}
				if !pipe {
					warn(p, "\n%s: Deleting output file %s, if it exists.", p.Name, where)
				} else {
					warn(p, "")
				}
				return 2
			}
		} else {
			res = pack.Bzip2(ctx, b, level)
		}
		if !f.has("t") {
			if pipe {
				if _, err := p.Stdout.Write(res); err != nil {
					return 1
				}
			} else if err := replaces(p, loc(p, n), i, target, res, un, f.has("k")); err != nil {
				fail(1, "Can't create output file %s: %s.", target, errno(err))
				continue
			}
		}
		if f.has("v") {
			switch {
			case f.has("t"):
				warn(p, "%sok", label)
			case un:
				warn(p, "%sdone", label)
			case len(b) == 0:
				warn(p, "%s no data compressed.", label)
			default:
				k := float64(len(res)) / float64(len(b))
				warn(p, "%s%6.3f:1, %6.3f bits/byte, %5.2f%% saved, %d in, %d out.", label, 1/k, 8*k, 100*(1-k), len(b), len(res))
			}
		}
	}
	return status
}

const bzip2Version = "bzip2, a block-sorting file compressor.  Version 1.0.8, 13-Jul-2019.\n"

// nice is a size as xz writes it.
func nice(n int) string {
	if n < 10000 {
		return fmt.Sprintf("%d B", n)
	}
	v, u := float64(n), 0
	for v > 9999.9 || u == 0 {
		v /= 1024
		u++
	}
	s := fmt.Sprintf("%.1f", v)
	return s + " " + []string{"B", "KiB", "MiB", "GiB"}[u]
}

func xzCmd(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "z,compress d,decompress,uncompress t,test l,list k,keep f,force c,stdout,to-stdout S:,suffix q,quiet v,verbose Q,no-warn 0 1 2 3 4 5 6 7 8 9 "+
		"e,extreme T:,threads F:,format C:,check M:,memlimit,memory h H V ,fast ,best ,single-stream ,no-sparse ,robot ,memlimit-compress: ,memlimit-decompress: ,block-size: ,lzma1? ,lzma2? ,x86? ,arm? ,arm64? ,delta? ,ignore-check", 1)
	if f == nil {
		return st
	}
	if f.has("h", "H") {
		return help(p)
	}
	if f.has("V") {
		return version(p)
	}
	name := base(p)
	un := name != "xz" && name != "lzma"
	if k := f.last("z", "d", "t", "l"); k != "" {
		un = k != "z"
	}
	pipe := f.has("c") || hasAny(name, "cat")
	old := f.get("F", map[bool]string{true: "lzma"}[strings.Contains(name, "lz")]) == "lzma"
	suffix := map[bool]string{true: ".lzma", false: ".xz"}[old]
	if s := f.get("S", ""); s != "" {
		suffix = s
	}
	names := f.args
	if len(names) == 0 {
		names, pipe = []string{"-"}, true
	}
	status := 0
	fail := func(st int, format string, a ...any) {
		if !f.has("q") {
			errf(p, format, a...)
		}
		if status != 1 {
			status = st
		}
	}
	listed := false
	for _, n := range names {
		pipe := pipe || n == "-"
		shown := n
		if n == "-" {
			shown = "(stdin)"
			if !un && p.IsTTY(1) {
				fail(1, "Compressed data cannot be written to a terminal")
				continue
			}
			if un && p.IsTTY(0) {
				fail(1, "Compressed data cannot be read from a terminal")
				continue
			}
		}
		inPlace := !pipe && !f.has("t", "l")
		i, err := p.FS.Lstat(loc(p, n))
		target := n + suffix
		if un {
			target = ""
			for _, x := range [][2]string{{suffix, ""}, {".xz", ""}, {".lzma", ""}, {".txz", ".tar"}, {".tlz", ".tar"}} {
				if t, ok := strings.CutSuffix(n, x[0]); ok && t != "" && !strings.HasSuffix(t, "/") {
					target = t + x[1]
					break
				}
			}
		}
		if n != "-" {
			if err == nil && i.Mode&fs.ModeSymlink != 0 {
				if inPlace && !f.has("f") {
					fail(2, "%s: Is a symbolic link, skipping", n)
					continue
				}
				i, err = p.FS.Stat(loc(p, n))
			}
			switch {
			case err != nil:
				fail(1, "%s: %s", n, errno(err))
				continue
			case i.Mode.IsDir():
				fail(2, "%s: Is a directory, skipping", n)
				continue
			case inPlace && !i.Mode.IsRegular():
				fail(2, "%s: Not a regular file, skipping", n)
				continue
			case inPlace && !un && hasAny(n, suffix, ".txz"):
				fail(2, "%s: File already has `%s' suffix, skipping", n, n[strings.LastIndexByte(n, '.'):])
				continue
			}
		}
		b, err := slurpFile(ctx, p, n)
		if err != nil {
			fail(1, "%s: %s", shown, errno(err))
			continue
		}
		if f.has("l") && len(b) < 32 {
			fail(1, "%s: Too small to be a valid .xz file", shown)
			continue
		}
		var res []byte
		switch {
		case !un && old:
			res = pack.LZMA(ctx, b)
		case !un:
			res = pack.XZ(ctx, b)
		default:
			if res, err = pack.UnXZ(ctx, b, maxUnpack); errors.Is(err, pack.ErrTooMuch) {
				err = &fs.PathError{Op: "write", Path: n, Err: syscall.ENOSPC}
			}
			if errors.Is(err, pack.ErrFormat) && f.has("f") && pipe {
				res, err = b, nil
			}
			if err != nil {
				if pipe && !f.has("t", "l") {
					_, _ = p.Stdout.Write(res)
				}
				var pe *fs.PathError
				if errors.As(err, &pe) {
					err = errors.New(errno(err))
				}
				fail(1, "%s: %s", shown, err)
				continue
			}
		}
		if inPlace && target == "" {
			fail(2, "%s: Filename has an unknown suffix, skipping", n)
			continue
		}
		small, big := len(res), len(b)
		if un {
			small, big = big, small
		}
		ratio := "---"
		if big > 0 && float64(small)/float64(big) <= 9.999 {
			ratio = fmt.Sprintf("%.3f", float64(small)/float64(big))
		}
		switch {
		case f.has("l"):
			if !listed {
				listed = true
				_, _ = io.WriteString(p.Stdout, "Strms  Blocks   Compressed Uncompressed  Ratio  Check   Filename\n")
			}
			check := map[byte]string{0: "None", 1: "CRC32", 4: "CRC64", 10: "SHA-256"}[b[7]]
			_, _ = fmt.Fprintf(p.Stdout, "%5d %7d %12s %12s  %5s  %-7s %s\n", 1, min(big, 1), nice(small), nice(big), ratio, check, n)
			continue
		case f.has("t"):
		case pipe:
			if _, err := p.Stdout.Write(res); err != nil {
				return 1
			}
		default:
			if _, err := p.FS.Lstat(loc(p, target)); err == nil && !f.has("f") {
				fail(1, "%s: File exists", target)
				continue
			}
			if err := replaces(p, loc(p, n), i, target, res, un, f.has("k")); err != nil {
				fail(1, "%s: %s", target, errno(err))
				continue
			}
		}
		if f.has("v") {
			warn(p, "%s: %s / %s = %s", shown, nice(small), nice(big), ratio)
		}
	}
	return status
}
