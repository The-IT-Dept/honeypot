package core

import (
	"bytes"
	"context"
	"debug/elf"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/the-it-dept/honeypot/internal/elfsize"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

func init() { bin(fileCmd, "file") }

func fileCmd(ctx context.Context, p *shell.Proc) int {
	const usage = "Usage: file [-bcCdEhikLlNnprsSvzZ0] [--apple] [--extension] [--mime-encoding]\n            [--mime-type] [-e <testname>] [-F <separator>]  [-f <namefile>]\n            [-m <magicfiles>] [-P <parameter=value>] [--exclude-quiet]\n            <file> ...\n       file -C [-m <magicfiles>]\n       file [--help]"
	f, st := parse(p, "b,brief i,mime L,dereference h,no-dereference k,keep-going z,uncompress Z,uncompress-noreport s,special-files r,raw N,no-pad n,no-buffer p,preserve-date 0,print0 v,version c,checking-printout C,compile d,debug E l,list S,no-sandbox "+
		"m:,magic-file e:,exclude F:,separator f:,files-from P:,parameter ,mime-type ,mime-encoding ,extension ,apple ,exclude-quiet:", 1)
	if f == nil {
		return st
	}
	if f.has("v") {
		_, _ = io.WriteString(p.Stdout, "file-5.45\nmagic file from /etc/magic:/usr/share/misc/magic\n")
		return 0
	}
	names := []string{}
	for _, l := range f.all("f") {
		b, err := slurpFile(ctx, p, l)
		if err != nil {
			errf(p, "Cannot open `%s' (%s)", l, errno(err))
			return 1
		}
		names = append(names, strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")...)
	}
	groups := [][]string{names, f.args} // each with columns of its own
	if len(names)+len(f.args) == 0 {
		warn(p, usage)
		return 1
	}
	o := stdout(p)
	defer o.flush()
	for _, names := range groups {
		w := 0
		for _, n := range names {
			w = max(w, utf8.RuneCountInString(fileName(n)))
		}
		for _, n := range names {
			text, mime, err := describeFile(ctx, p, f, n)
			if ctx.Err() != nil {
				return 1
			}
			if err != nil && f.has("E") {
				o.flush()
				warn(p, "%s: ERROR: cannot stat `%s' (%s)", n, n, errno(err))
				return 1
			}
			if n == "-" {
				n = "/dev/stdin"
			}
			kind, enc, _ := strings.Cut(mime, "; charset=")
			switch {
			case err != nil:
			case f.has("mime-type"):
				text = kind
			case f.has("mime-encoding"):
				text = or(enc, "binary")
			case f.has("extension"):
				text = "???"
			case f.has("i"):
				text = mime
			}
			if !f.has("b") {
				if o.s(fileName(n)); f.has("0") {
					o.s("\x00")
				}
				if o.s(f.get("F", ":"), " "); !f.has("N") {
					o.s(strings.Repeat(" ", max(0, w-utf8.RuneCountInString(fileName(n)))))
				}
			}
			if o.s(text); len(f.all("0")) > 1 {
				o.s("\x00")
			} else {
				o.s("\n")
			}
		}
	}
	return 0
}

// fileName shows a name with what cannot be printed in octal.
func fileName(n string) string {
	var b strings.Builder
	for _, r := range n {
		if r < 32 || r == 127 {
			fmt.Fprintf(&b, `\%03o`, r)
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// describeFile is the text and the MIME type file gives for a name.
func describeFile(ctx context.Context, p *shell.Proc, f *flags, n string) (text, mime string, err error) {
	if n == "-" {
		b, _ := io.ReadAll(io.LimitReader(p.Stdin, 1<<20))
		// It cannot look for the size at the end of a pipe.
		if text, mime = identify(ctx, b); strings.HasPrefix(text, "gzip") {
			if _, ok := stdinFile(p); !ok {
				text, _, _ = strings.Cut(text, ", original size")
			}
		}
		return text, mime, nil
	}
	get := p.FS.Lstat
	if f.last("L", "h") == "L" || p.Getenv("POSIXLY_CORRECT") != "" {
		get = p.FS.Stat
	}
	full := loc(p, n)
	i, err := get(full)
	if err != nil {
		text = fmt.Sprintf("cannot open `%s' (%s)", n, errno(err))
		return text, text, err
	}
	bits := ""
	for _, x := range []struct {
		m    fs.FileMode
		name string
	}{{fs.ModeSetuid, "setuid "}, {fs.ModeSetgid, "setgid "}, {fs.ModeSticky, "sticky "}} {
		if i.Mode&x.m != 0 && i.Mode&fs.ModeSymlink == 0 {
			bits += x.name
		}
	}
	switch {
	case i.Mode.IsDir():
		if text = "directory"; bits != "" {
			text = strings.TrimSpace(strings.ReplaceAll(bits, " ", ", ")) + " directory"
		}
		return text, "inode/directory; charset=binary", nil
	case i.Mode&fs.ModeSymlink != 0:
		if _, err := p.FS.Stat(full); err != nil {
			return "broken symbolic link to " + i.Target, "inode/symlink", nil //nolint:nilerr // that it leads nowhere is the answer
		}
		return "symbolic link to " + i.Target, "inode/symlink; charset=binary", nil
	case i.Mode&fs.ModeDevice != 0:
		if f.has("s") && i.Name == "null" {
			return "empty", "inode/x-empty; charset=binary", nil
		}
		a, b := device(i)
		kind, mime := "block", "inode/blockdevice"
		if i.Mode&fs.ModeCharDevice != 0 {
			kind, mime = "character", "inode/chardevice"
		}
		return fmt.Sprintf("%s special (%d/%d)", kind, a, b), mime + "; charset=binary", nil
	case i.Mode&fs.ModeNamedPipe != 0:
		return "fifo (named pipe)", "inode/fifo; charset=binary", nil
	case i.Mode&fs.ModeSocket != 0:
		return "socket", "inode/socket; charset=binary", nil
	case pseudo(full) && !f.has("s"): // the kernel's files say they have no size
		return bits + "empty", "inode/x-empty; charset=binary", nil
	}
	b, err := p.FS.ReadFile(full)
	if err != nil {
		what := "no read permission"
		if i.Mode&0o111 != 0 {
			what = "executable, " + what
		} else {
			what = "regular file, " + what
		}
		return what, "application/octet-stream; charset=binary", nil
	}
	text, mime = identify(ctx, b)
	if bytes.HasPrefix(b, []byte("\x7fELF")) {
		text, mime = identifyELF(ctx, b, i, p.Deps.Machine.Seed.Hex("buildid"+i.Path, 40))
		mime += "; charset=binary"
	}
	if f.has("z", "Z") {
		kind := packed(b)
		if kind == "" && strings.HasPrefix(text, "Zip") {
			kind = "zip"
		}
		if in := inside(ctx, b, kind); in != nil {
			inner, innerMime := identify(ctx, in)
			outer, _, _ := strings.Cut(text, ", original size")
			if mime = innerMime; f.has("Z") {
				text = inner
			} else {
				text = inner + " (" + outer + ")"
			}
		}
	}
	if bits != "" && plainText.MatchString(text) { // the bits are all it knows of the file, and the encoding comes after
		bits += ", "
	}
	return bits + text, mime, nil
}

var plainText = regexp.MustCompile(`^(ASCII|ISO-8859|Non-ISO|Unicode) `)

// inside is what a compressed file holds, or nil.
func inside(ctx context.Context, b []byte, kind string) []byte {
	switch kind {
	case "gzip":
		if r, _, err := gunzip(ctx, b); err == nil {
			return r.Bytes()
		}
	case "zip":
		if l := zipFirst(ctx, b); l != nil {
			return l
		}
	}
	return nil
}

// fileMagic is the files known by how they start. A file must have least bytes of it.
var fileMagic = []struct{ magic, text, mime string }{
	{"BZh", "bzip2 compressed data", "application/x-bzip2"},
	{"\x28\xb5\x2f\xfd", "Zstandard compressed data (v0.8+), Dictionary ID: None", "application/zstd"},
	{"\x04\x22\x4d\x18", "LZ4 compressed data (v1.4+)", "application/x-lz4"},
	{"\x1f\x9d", "compress'd data 16 bits", "application/x-compress"},
	{"Rar!\x1a\x07\x01", "RAR archive data, v5", "application/x-rar"},
	{"Rar!\x1a\x07", "RAR archive data", "application/x-rar"},
	{"!<arch>\ndebian", "Debian binary package", "application/vnd.debian.binary-package"},
	{"!<arch>\n", "current ar archive", "application/x-archive"},
	{"\xed\xab\xee\xdb", "RPM", "application/x-rpm"},
	{"ID3", "Audio file with ID3 version 2.3.0", "application/octet-stream"},
	{"OggS", "Ogg data", "application/ogg"},
	{"fLaC", "FLAC audio bitstream data", "audio/flac"},
	{"\x1aE\xdf\xa3", "EBML file", "application/octet-stream"},
	{"\x00asm\x01\x00\x00\x00", "WebAssembly (wasm) binary module version 0x1 (MVP)", "application/wasm"},
	{"\xcf\xfa\xed\xfe\x07", "Mach-O 64-bit x86_64 executable", "application/x-mach-binary"},
	{"\xcf\xfa\xed\xfe\x0c", "Mach-O 64-bit arm64 executable", "application/x-mach-binary"},
	{"-----BEGIN OPENSSH PRIVATE KEY-----", "OpenSSH private key", "text/plain"},
	{"-----BEGIN PRIVATE KEY-----", "OpenSSH private key (no password)", "text/plain"},
	{"-----BEGIN ENCRYPTED PRIVATE KEY-----", "OpenSSH private key (with password)", "text/plain"},
	{"-----BEGIN RSA PRIVATE KEY-----", "PEM RSA private key", "text/plain"},
	{"-----BEGIN DSA PRIVATE KEY-----", "PEM DSA private key", "text/plain"},
	{"-----BEGIN EC PRIVATE KEY-----", "PEM EC private key", "text/plain"},
	{"-----BEGIN CERTIFICATE REQUEST-----", "PEM certificate request", "text/plain"},
	{"-----BEGIN CERTIFICATE-----", "PEM certificate", "text/plain"},
	{"-----BEGIN PGP PUBLIC KEY BLOCK-", "PGP public key block", "application/pgp-keys"},
	{"-----BEGIN PGP PRIVATE KEY BLOCK-", "PGP private key block", "application/pgp-keys"},
	{"-----BEGIN PGP MESSAGE-", "PGP message", "application/pgp-encrypted"},
	{"ssh-rsa ", "OpenSSH RSA public key", "text/plain"},
	{"ssh-dss ", "OpenSSH DSA public key", "text/plain"},
	{"ssh-ed25519 ", "OpenSSH ED25519 public key", "text/plain"},
	{"ecdsa-sha2-nistp", "OpenSSH ECDSA public key", "text/plain"},
	{"%!PS", "PostScript document text", "application/postscript"},
	{`{\rtf1`, "Rich Text Format data, version 1", "text/rtf"},
	{"REGEDIT4", "Windows Registry text (Win95 or above)", "text/x-ms-regedit"},
}

// fileShells is what the programs after a #! are called, and their MIME types.
var fileShells = map[string][2]string{
	"/bin/sh": {"POSIX shell script", "text/x-shellscript"}, "sh": {"a sh script", "text/plain"}, "bash": {"Bourne-Again shell script", "text/x-shellscript"},
	"ksh": {"Korn shell script", "text/x-shellscript"}, "csh": {"C shell script", "text/x-shellscript"}, "tcsh": {"Tenex C shell script", "text/x-shellscript"},
	"zsh": {"Paul Falstad's zsh script", "text/x-shellscript"}, "/bin/ash": {"Neil Brown's ash script", "text/x-shellscript"}, "fish": {"fish shell script", "text/x-shellscript"},
	"awk": {"awk script", "text/x-awk"}, "gawk": {"GNU awk script", "text/x-gawk"}, "nawk": {"new awk script", "text/x-nawk"}, "ruby": {"Ruby script", "text/x-ruby"},
	"lua": {"Lua script", "text/x-lua"}, "/usr/bin/php": {"PHP script", "text/x-php"}, "tclsh": {"Tcl/Tk script", "text/x-tcl"},
}

// fileSources is how the languages it knows look, in the order it tries them. Those with run are called executable.
var fileSources = []struct {
	re         *regexp.Regexp
	name, mime string
	run        bool
}{
	{regexp.MustCompile(`(?i)^\s*<(!doctype html|head|title|html|script|style|table|a href=)[ >]?`), "HTML document", "text/html", false},
	{regexp.MustCompile(`^<\?php`), "PHP script", "text/x-php", false},
	{regexp.MustCompile(`(?m)^diff --git |^diff -`), "diff output", "text/x-diff", false},
	{regexp.MustCompile(`(?m)\A--- .*\n\+\+\+ .*\n@@`), "unified diff output", "text/x-diff", false},
	{regexp.MustCompile(`(?m)^\s*using namespace |^template\s*<|^class .*\{`), "C++ source", "text/x-c++", false},
	{regexp.MustCompile(`(?m)^#include|^#ifndef|^(static|extern|struct|union) .*[;{]\s*$|^(int|void|char) \w+\(.*\)\s*\{?\s*$`), "C source", "text/x-c", false},
	{regexp.MustCompile(`(?m)^import java`), "Java source", "text/x-java", false},
	{regexp.MustCompile(`(?m)^package [\w:]+;`), "Perl5 module source", "text/plain", false},
	{regexp.MustCompile(`(?m)^(from [\w.]+ import |class \w+(\(.*\))?:|\s*def \w+\([\w, *]*\):|try:$)|\A"""`), "Python script", "text/x-script.python", true},
	{regexp.MustCompile(`(?m)^(const|let|var) \w+ ?= ?require\(|^module\.exports|^export default |^"use strict"`), "JavaScript source", "application/javascript", false},
	{regexp.MustCompile(`(?m)^[\w.%-]+:.*\n\t`), "makefile script", "text/x-makefile", false},
	{regexp.MustCompile(`(?i)^@echo off`), "DOS batch file", "text/x-msdos-batch", false},
}

// identify is what file(1) says of some content.
func identify(ctx context.Context, b []byte) (text, mime string) {
	const binaryType = "; charset=binary"
	if len(b) == 0 {
		return "empty", "inode/x-empty" + binaryType
	}
	if len(b) == 1 {
		return "very short file (no magic)", "application/octet-stream" + binaryType
	}
	enc, charset, tail := encoding(b[:min(len(b), 64<<10)])
	if charset == "" {
		charset = "binary"
	}
	if s, m := structured(ctx, b); s != "" {
		return s, m + "; charset=" + charset
	}
	for _, m := range fileMagic {
		if bytes.HasPrefix(b, []byte(m.magic)) {
			return m.text + bzipBlock(b), m.mime + "; charset=" + charset
		}
	}
	if enc != "" && charset != "utf-16le" && charset != "utf-16be" {
		if s, m := structuredText(b); s != "" {
			return s, m + "; charset=" + charset
		}
	}
	text, mime, run := language(b)
	if enc == "" {
		if text != "" {
			return text + " executable (binary data)", mime + binaryType
		}
		return "data", "application/octet-stream" + binaryType
	}
	if mime == "" {
		mime = "text/plain"
	}
	switch mime {
	case "text/x-perl":
		return "Perl script text executable", mime + "; charset=" + charset
	case "application/javascript":
		if run {
			return "Node.js script executable, " + enc + tail, mime + "; charset=" + charset
		}
	case "text/csv":
		return "CSV " + enc + tail, mime + "; charset=" + charset
	}
	if text != "" {
		text += ", "
	}
	if text += enc; run {
		text += " executable"
	}
	return text + tail, mime + "; charset=" + charset
}

func bzipBlock(b []byte) string {
	if len(b) > 3 && string(b[:3]) == "BZh" {
		return ", block size = " + string(b[3]) + "00k"
	}
	return ""
}

// language is a program's language, by its first line or by its look.
func language(b []byte) (name, mime string, run bool) {
	b = bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))
	head := b[:min(len(b), 8192)]
	if line, ok := bytes.CutPrefix(head, []byte("#!")); ok {
		line, rest, ended := bytes.Cut(line, []byte("\n"))
		w := strings.Fields(string(line[:min(len(line), 80)]))
		whole := strings.Join(w, " ")
		if len(w) == 0 {
			return "a  script", "text/plain", true
		}
		sh := w[0]
		if path.Base(sh) == "env" && len(w) > 1 {
			w = w[1:]
			sh, whole = w[0], strings.Join(w, " ")
		}
		switch n := path.Base(sh); {
		case strings.HasPrefix(n, "python"):
			return "Python script", "text/x-script.python", true
		case n == "perl":
			return "Perl script", "text/x-perl", true
		case n == "node":
			return "Node.js script", "application/javascript", true
		case !ended && len(rest) == 0: // the name must end for it to be known
		case fileShells[sh][0] != "":
			return fileShells[sh][0], fileShells[sh][1], true
		case n != "sh" && fileShells[n][0] != "":
			return fileShells[n][0], fileShells[n][1], true
		}
		return "a " + whole + " script", "text/plain", true
	}
	if isCSV(head) {
		return "CSV", "text/csv", false
	}
	for _, s := range fileSources {
		if s.re.Match(head) {
			return s.name, s.mime, s.run
		}
	}
	return "", "", false
}

// isCSV wants two lines or more, with as many commas in each.
func isCSV(b []byte) bool {
	want, lines, n := 0, 0, 0
	quoted := false
	for _, c := range b {
		switch {
		case c == '"':
			quoted = !quoted
		case quoted:
		case c == ',':
			n++
		case c == '\n':
			if n == 0 || lines > 0 && n != want {
				return false
			}
			if want, n = n, 0; lines > 8 {
				return true
			}
			lines++
		}
	}
	return lines > 1
}

// structuredText is JSON and XML.
func structuredText(b []byte) (text, mime string) {
	switch t := bytes.TrimLeft(b, " \t\r\n"); {
	case len(t) > 0 && (t[0] == '{' || t[0] == '['):
		d := json.NewDecoder(bytes.NewReader(t[:min(len(t), 1<<20)]))
		for n := 0; ; n++ {
			var v json.RawMessage
			switch err := d.Decode(&v); {
			case errors.Is(err, io.EOF) && n == 1:
				return "JSON text data", "application/json"
			case errors.Is(err, io.EOF) && n > 1:
				return "New Line Delimited JSON text data", "application/x-ndjson"
			case err != nil || v[0] != '{' && v[0] != '[':
				return "", ""
			}
		}
	case bytes.HasPrefix(t, []byte("<?xml")), bytes.HasPrefix(t, []byte("<svg")):
		if bytes.Contains(t[:min(len(t), 4096)], []byte("<svg")) {
			return "SVG Scalable Vector Graphics image", "image/svg+xml"
		}
		enc, _, tail := encoding(b[:min(len(b), 64<<10)])
		return "XML 1.0 document, " + enc + tail, "text/xml"
	}
	return "", ""
}

// encoding is how a text is written, and what else is to be said of it. There is nothing for what is no text.
func encoding(b []byte) (name, charset, tail string) {
	name, charset = "ASCII text", "us-ascii"
	order := binary.ByteOrder(binary.LittleEndian)
	wide := ""
	switch {
	case bytes.HasPrefix(b, []byte("\xff\xfe")):
		wide, charset = "little", "utf-16le"
	case bytes.HasPrefix(b, []byte("\xfe\xff")):
		wide, charset, order = "big", "utf-16be", binary.BigEndian
	}
	if wide != "" {
		var t []byte
		for i := 2; i+1 < len(b); i += 2 {
			r := order.Uint16(b[i:])
			if r == 0 {
				return "", "", ""
			}
			t = utf8.AppendRune(t, rune(r))
		}
		return "Unicode text, UTF-16, " + wide + "-endian text", charset, lineTail(t)
	}
	high, odd := false, false // above ASCII, and the control characters above it
	for _, c := range b {
		switch {
		case c < 7, c > 13 && c < 27, c > 27 && c < 32, c == 127:
			return "", "", ""
		case c > 127:
			high = true
			odd = odd || c < 0xa0 && c != 0x85
		}
	}
	switch {
	case !high:
	case bytes.HasPrefix(b, []byte("\xef\xbb\xbf")) && utf8.Valid(trimRune(b)):
		name, charset = "Unicode text, UTF-8 (with BOM) text", "utf-8"
	case utf8.Valid(trimRune(b)):
		name, charset = "Unicode text, UTF-8 text", "utf-8"
	case odd:
		name, charset = "Non-ISO extended-ASCII text", "unknown-8bit"
	case bytes.Contains(b, []byte{0x85}) && !bytes.ContainsFunc(bytes.ReplaceAll(b, []byte{0x85}, nil), func(r rune) bool { return r > 127 }):
		name = "ASCII text"
	default:
		name, charset = "ISO-8859 text", "iso-8859-1"
	}
	return name, charset, lineTail(b)
}

// trimRune leaves out a character that the end of the buffer has cut in two.
func trimRune(b []byte) []byte {
	if len(b) < 64<<10 {
		return b
	}
	for i := 1; i < utf8.UTFMax; i++ {
		if c := b[len(b)-i]; utf8.RuneStart(c) {
			if c >= 0xc0 {
				return b[:len(b)-i]
			}
			break
		}
	}
	return b
}

// lineTail is the end of a text's description: its long lines, what ends them, and characters that move the cursor.
func lineTail(b []byte) string {
	var lf, crlf, cr, nel, longest, from int
	for i, c := range b {
		if c == '\n' || c == '\r' || c == 0x85 && !utf8.Valid(b) {
			longest = max(longest, i-from)
			from = i + 1
		}
		switch {
		case c == '\n' && i > 0 && b[i-1] == '\r':
			crlf++
			cr--
		case c == '\n':
			lf++
		case c == '\r':
			cr++
		case c == 0x85 && !utf8.Valid(b[max(0, i-1):i+1]):
			nel++
		}
	}
	s := ""
	if longest = max(longest, len(b)-from); longest >= 300 {
		s += fmt.Sprintf(", with very long lines (%d)", longest)
	}
	var ends []string
	for _, e := range []struct {
		n    int
		name string
	}{{crlf, "CRLF"}, {cr, "CR"}, {lf, "LF"}, {nel, "NEL"}} {
		if e.n > 0 {
			ends = append(ends, e.name)
		}
	}
	if l := strings.Join(ends, ", "); l == "" {
		s += ", with no line terminators"
	} else if l != "LF" {
		s += ", with " + l + " line terminators"
	}
	if bytes.IndexByte(b, 27) >= 0 {
		s += ", with escape sequences"
	}
	if bytes.IndexByte(b, 8) >= 0 {
		s += ", with overstriking"
	}
	return s
}

// structured is the kinds of file whose headers it reads.
func structured(ctx context.Context, b []byte) (text, mime string) {
	le, be := binary.LittleEndian, binary.BigEndian
	has := func(magic string, least int) bool { return len(b) >= least && bytes.HasPrefix(b, []byte(magic)) }
	switch {
	case has("\x7fELF", 5):
		return identifyELF(ctx, b, vfs.Info{}, "")
	case has("\x1f\x8b", 10):
		return identifyGzip(b), "application/gzip"
	case has("\xfd7zXZ\x00", 6):
		check := ""
		if len(b) > 7 {
			check = map[byte]string{0: ", checksum NONE", 1: ", checksum CRC32", 4: ", checksum CRC64", 10: ", checksum SHA-256"}[b[7]]
		}
		return "XZ compressed data" + check, "application/x-xz"
	case has("7z\xbc\xaf\x27\x1c", 8):
		return fmt.Sprintf("7-zip archive data, version %d.%d", b[6], b[7]), "application/x-7z-compressed"
	case has("PK\x05\x06", 22):
		return "Zip archive data (empty)", "application/zip"
	case has("PK\x03\x04", 30):
		return identifyZip(b)
	case len(b) > 262 && string(b[257:262]) == "ustar":
		if b[262] == ' ' {
			return "POSIX tar archive (GNU)", "application/x-tar"
		}
		return "POSIX tar archive", "application/x-tar"
	case has("%PDF-", 5):
		s := "PDF document"
		if len(b) > 7 {
			s += ", version " + string(b[5:8])
		}
		if m := pdfPages.FindSubmatch(b[:min(len(b), 1<<20)]); m != nil {
			s += ", " + string(m[1]) + " page(s)"
		}
		return s, "application/pdf"
	case has("\x89PNG\r\n\x1a\n", 29) && string(b[12:16]) == "IHDR":
		colour := map[byte]string{0: " grayscale", 2: "/color RGB", 3: " colormap", 4: " gray+alpha", 6: "/color RGBA"}[b[25]]
		lace := ", non-interlaced"
		if b[28] == 1 {
			lace = ", interlaced"
		}
		return fmt.Sprintf("PNG image data, %d x %d, %d-bit%s%s", be.Uint32(b[16:]), be.Uint32(b[20:]), b[24], colour, lace), "image/png"
	case has("GIF8", 4):
		if len(b) < 10 {
			return "GIF image data", "image/gif"
		}
		return fmt.Sprintf("GIF image data, version %s, %d x %d", b[3:6], le.Uint16(b[6:]), le.Uint16(b[8:])), "image/gif"
	case has("\xff\xd8\xff", 3):
		return identifyJPEG(b), "image/jpeg"
	case has("\xca\xfe\xba\xbe", 8):
		if v := be.Uint16(b[6:]); v >= 45 && v < 90 {
			java := strconv.Itoa(int(v) - 44)
			if v < 53 {
				java = "1." + java
			}
			return fmt.Sprintf("compiled Java class data, version %d.%d (Java %s)", v, be.Uint16(b[4:]), java), "application/x-java-applet"
		}
		return fmt.Sprintf("Mach-O universal binary with %d architectures", be.Uint32(b[4:])), "application/x-mach-binary"
	case has("SQLite format 3\x00", 100):
		return fmt.Sprintf("SQLite 3.x database, last written using SQLite version %d, file counter %d, database pages %d, cookie %#x, schema %d, UTF-8, version-valid-for %d",
			be.Uint32(b[96:]), be.Uint32(b[24:]), be.Uint32(b[28:]), be.Uint32(b[40:]), be.Uint32(b[44:]), be.Uint32(b[92:])), "application/vnd.sqlite3"
	case has("BM", 38) && le.Uint32(b[14:]) >= 40 && le.Uint32(b[14:]) < 200:
		return fmt.Sprintf("PC bitmap, Windows 3.x format, %d x %d x %d, image size %d, cbSize %d, bits offset %d", le.Uint32(b[18:]), int32(le.Uint32(b[22:])), le.Uint16(b[28:]), le.Uint32(b[34:]), le.Uint32(b[2:]), le.Uint32(b[10:])), "image/bmp" //nolint:gosec // it may be upside down
	case has("II*\x00", 8):
		return "TIFF image data, little-endian, direntries=" + entries(le, b), "image/tiff"
	case has("MM\x00*", 8):
		return "TIFF image data, big-endian, direntries=" + entries(be, b), "image/tiff"
	case has("MZ", 64) && (bytes.IndexByte(b[:min(len(b), 512)], 0) >= 0):
		return identifyPE(b)
	case has("RIFF", 12):
		if string(b[8:12]) == "WAVE" {
			return "RIFF (little-endian) data, WAVE audio", "audio/x-wav"
		}
		if string(b[8:12]) == "WEBP" {
			return "RIFF (little-endian) data, Web/P image", "image/webp"
		}
		return "RIFF (little-endian) data", "application/octet-stream"
	case len(b) > 11 && string(b[4:8]) == "ftyp":
		return "ISO Media, MP4 v2 [ISO 14496-14]", "video/mp4"
	}
	return "", ""
}

// entries is how many a TIFF directory has.
func entries(o binary.ByteOrder, b []byte) string {
	if at := int64(o.Uint32(b[4:])); at+2 <= int64(len(b)) {
		return strconv.Itoa(int(o.Uint16(b[at:])))
	}
	return "0"
}

var pdfPages = regexp.MustCompile(`/Type ?/Pages\b[^>]{0,200}?/Count (\d{1,6})`)

func identifyGzip(b []byte) string {
	s := "gzip compressed data"
	at := 10
	if b[3]&4 != 0 && len(b) > 12 {
		at += 2 + int(binary.LittleEndian.Uint16(b[10:]))
	}
	if b[3]&8 != 0 && at < len(b) {
		name, _, _ := bytes.Cut(b[at:min(len(b), at+256)], []byte{0})
		s += `, was "` + printableName(string(name)) + `"`
	}
	if b[3]&4 != 0 {
		s += ", extra field"
	}
	if t := binary.LittleEndian.Uint32(b[4:]); t != 0 {
		s += ", last modified: " + time.Unix(int64(t), 0).UTC().Format("Mon Jan _2 15:04:05 2006")
	}
	switch b[8] {
	case 2:
		s += ", max compression"
	case 4:
		s += ", max speed"
	}
	switch b[9] {
	case 0:
		s += ", from FAT filesystem (MS-DOS, OS/2, NT)"
	case 3:
		s += ", from Unix"
	case 7:
		s += ", from Macintosh"
	case 11:
		s += ", from NTFS filesystem (NT)"
	}
	return s + fmt.Sprintf(", original size modulo 2^32 %d", binary.LittleEndian.Uint32(b[len(b)-4:]))
}

func identifyZip(b []byte) (text, mime string) {
	n := int(binary.LittleEndian.Uint16(b[26:]))
	name := string(b[30:min(len(b), 30+n)])
	switch {
	case name == "AndroidManifest.xml":
		return "Android package (APK), with AndroidManifest.xml", "application/vnd.android.package-archive"
	case strings.HasPrefix(name, "META-INF/") && binary.LittleEndian.Uint16(b[28:]) == 4:
		return "Java archive data (JAR)", "application/java-archive"
	case name == "mimetype" && bytes.HasPrefix(b[min(len(b), 30+n+int(binary.LittleEndian.Uint16(b[28:]))):], []byte("application/epub+zip")):
		return "EPUB document", "application/epub+zip"
	}
	v := b[4]
	method := map[uint16]string{0: "store", 8: "deflate", 9: "deflate64", 12: "bzip2", 14: "lzma", 99: "AES Encrypted"}[binary.LittleEndian.Uint16(b[8:])]
	return fmt.Sprintf("Zip archive data, at least v%d.%d to extract, compression method=%s", v/10, v%10, or(method, "[0]")), "application/zip"
}

// zipFirst is what is in the first member of an archive.
func zipFirst(ctx context.Context, b []byte) []byte {
	z, err := zipReader(b)
	if err != nil || len(z.File) == 0 {
		return nil
	}
	r, err := z.File[0].Open()
	if err != nil {
		return nil
	}
	defer func() { _ = r.Close() }()
	d, _ := io.ReadAll(io.LimitReader(newRation(ctx, r), 1<<20))
	return d
}

func identifyJPEG(b []byte) string {
	s := "JPEG image data"
	if len(b) >= 20 && string(b[6:11]) == "JFIF\x00" {
		unit := map[byte]string{0: "aspect ratio", 1: "resolution (DPI)", 2: "resolution (DPCM)"}[b[13]]
		s += fmt.Sprintf(", JFIF standard %d.%02d, %s, density %dx%d, segment length %d", b[11], b[12], unit, binary.BigEndian.Uint16(b[14:]), binary.BigEndian.Uint16(b[16:]), binary.BigEndian.Uint16(b[4:]))
	} else if len(b) >= 11 && string(b[6:10]) == "Exif" {
		s += ", Exif standard: [TIFF image data, little-endian, direntries=0]"
	}
	for at := 2; at+9 < len(b) && b[at] == 0xff; at += 2 + int(binary.BigEndian.Uint16(b[at+2:])) {
		if m := b[at+1]; m >= 0xc0 && m <= 0xc2 {
			kind := []string{"baseline", "extended sequential", "progressive"}[m-0xc0]
			return s + fmt.Sprintf(", %s, precision %d, %dx%d, components %d", kind, b[at+4], binary.BigEndian.Uint16(b[at+7:]), binary.BigEndian.Uint16(b[at+5:]), b[at+9])
		}
	}
	return s
}

// identifyPE reads a program for Windows as far as file says anything of it.
func identifyPE(b []byte) (text, mime string) {
	le := binary.LittleEndian
	const mimePE = "application/vnd.microsoft.portable-executable"
	at := int(le.Uint32(b[60:]))
	if at < 64 || at > len(b)-26 || string(b[at:at+4]) != "PE\x00\x00" {
		return "MS-DOS executable", "application/x-dosexec"
	}
	machine, sections, attrs, magic := le.Uint16(b[at+4:]), le.Uint16(b[at+6:]), le.Uint16(b[at+22:]), le.Uint16(b[at+24:])
	kind, net := "PE32", at+24+96+14*8
	if magic == 0x20b {
		kind, net = "PE32+", net+16
	}
	what := "executable "
	if attrs&0x2000 != 0 {
		what = "executable (DLL) "
	}
	if at+24+70 <= len(b) {
		what += map[uint16]string{1: "(native) ", 2: "(GUI) ", 3: "(console) ", 10: "(EFI application) "}[le.Uint16(b[at+24+68:])]
	}
	arch := map[uint16]string{0x14c: "Intel 80386", 0x8664: "x86-64", 0xaa64: "Aarch64", 0x1c0: "ARM", 0x1c4: "ARMv7 Thumb"}[machine]
	mono := ""
	if net+4 <= len(b) && le.Uint32(b[net:]) != 0 {
		mono = " Mono/.Net assembly"
	}
	if bytes.Contains(b[:min(len(b), 4096)], []byte("UPX0")) {
		mono += " (stripped to external PDB), UPX compressed"
	}
	return fmt.Sprintf("%s %s%s%s, for MS Windows, %d sections", kind, what, arch, mono, sections), mimePE
}

// identifyELF describes a program for Linux. build is the build ID of a program of the machine's own.
func identifyELF(ctx context.Context, b []byte, i vfs.Info, build string) (text, mime string) {
	if len(b) < 7 {
		return "ELF", "application/octet-stream"
	}
	word, order := binary.ByteOrder(binary.LittleEndian), "LSB"
	bits := map[byte]string{1: "32-bit", 2: "64-bit"}[b[4]]
	if b[5] == 2 {
		word, order = binary.BigEndian, "MSB"
	}
	s := "ELF " + bits + " " + order
	if len(b) < 24 {
		return s, "application/octet-stream"
	}
	kind := word.Uint16(b[16:])
	names := map[uint16][2]string{1: {"relocatable", "application/x-object"}, 2: {"executable", "application/x-executable"}, 3: {"shared object", "application/x-sharedlib"}, 4: {"core file", "application/x-coredump"}}[kind]
	arch := map[uint16]string{3: "Intel 80386", 62: "x86-64", 40: "ARM", 183: "ARM aarch64", 8: "MIPS", 20: "PowerPC or cisco 4500", 21: "64-bit PowerPC or cisco 7500", 2: "SPARC",
		22: "IBM S/390", 42: "Renesas SH", 4: "Motorola m68k", 243: "UCB RISC-V", 6: "Intel 80486", 93: "ARC Cores Tangent-A5", 195: "ARC", 258: "LoongArch"}[word.Uint16(b[18:])]
	if arch == "" {
		arch = fmt.Sprintf("*unknown arch %#x*", word.Uint16(b[18:]))
	}
	switch word.Uint16(b[18:]) {
	case 40:
		if len(b) > 40 {
			arch += fmt.Sprintf(", EABI%d", word.Uint32(b[36:])>>24)
		}
	case 8:
		if len(b) > 40 {
			arch += ", " + []string{"MIPS-I", "MIPS-II", "MIPS-III", "MIPS-IV", "MIPS-V", "MIPS32", "MIPS64", "MIPS32 rel2", "MIPS64 rel2", "MIPS32 rel6", "MIPS64 rel6", "MIPS-I", "MIPS-I", "MIPS-I", "MIPS-I", "MIPS-I"}[word.Uint32(b[36:])>>28]
		}
	}
	system := map[byte]string{0: "SYSV", 3: "GNU/Linux", 97: "ARM", 9: "FreeBSD"}[b[7]]
	sep := ","
	if strings.Contains(arch, "EABI") || strings.Contains(arch, "MIPS-") || strings.Contains(arch, "MIPS3") || strings.Contains(arch, "MIPS6") {
		sep = "" // those details are not followed by one
	}
	tail := fmt.Sprintf(", %s%s version 1 (%s)", arch, sep, or(system, "SYSV"))
	x, err := elfsize.Open(ctx, bytes.NewReader(b))
	if err != nil {
		if kind == 3 {
			names[0] = "pie executable"
		}
		return s + " " + names[0] + tail, or(names[1], "application/octet-stream")
	}
	interp, abi, id, dynamic, pie := "", "", "", false, false
	for _, h := range x.Progs {
		switch {
		case h.Type == elf.PT_INTERP && h.Filesz < 4096:
			d := make([]byte, h.Filesz)
			_, _ = h.ReadAt(d, 0)
			interp = printableName(strings.TrimRight(string(d), "\x00"))
		case h.Type == elf.PT_DYNAMIC:
			dynamic = true
			d := make([]byte, min(h.Filesz, 16<<10))
			_, _ = h.ReadAt(d, 0)
			for ; b[4] == 2 && len(d) >= 16; d = d[16:] {
				pie = pie || word.Uint64(d) == uint64(elf.DT_FLAGS_1) && word.Uint64(d[8:])&uint64(elf.DF_1_PIE) != 0
			}
		case h.Type == elf.PT_NOTE:
			d := make([]byte, min(h.Filesz, 4096))
			_, _ = h.ReadAt(d, 0)
			for len(d) >= 12 {
				n, m, t := int(min(word.Uint32(d), 4096)), int(min(word.Uint32(d[4:]), 4096)), word.Uint32(d[8:])
				at := 12 + (n+3)/4*4
				if at+m > len(d) || n == 0 {
					break
				}
				switch owner, desc := strings.TrimRight(string(d[12:12+n]), "\x00"), d[at:at+m]; {
				case owner == "GNU" && t == 3:
					id = fmt.Sprintf(", BuildID[sha1]=%x", desc)
				case owner == "GNU" && t == 1 && m == 16:
					abi = fmt.Sprintf(", for GNU/Linux %d.%d.%d", word.Uint32(desc[4:]), word.Uint32(desc[8:]), word.Uint32(desc[12:]))
				case owner == "Go" && t == 4:
					id = ", Go BuildID=" + printableName(string(desc))
				}
				d = d[min(len(d), at+(m+3)/4*4):]
			}
		}
	}
	own := len(x.Sections) == 0 && interp != "" && build != "" // the machine's programs have headers, and no more
	if own {
		pie = !strings.Contains(i.Name, ".so")
		id, abi = ", BuildID[sha1]="+build, or(abi, ", for GNU/Linux 3.2.0")
	}
	if kind == 3 && pie {
		names = [2]string{"pie executable", "application/x-pie-executable"}
	}
	s += " " + names[0] + tail
	switch {
	case kind == 1:
	case interp != "" || dynamic && !pie:
		if s += ", dynamically linked"; interp != "" {
			s += ", interpreter " + interp
		}
	case dynamic:
		s += ", static-pie linked"
	default:
		s += ", statically linked"
	}
	s += id + abi
	switch {
	case own:
		s += ", stripped"
	case len(x.Sections) == 0 && kind != 1:
		s += ", no section header"
	default:
		if x.Section(".debug_info") != nil || x.Section(".zdebug_info") != nil {
			s += ", with debug_info"
		}
		if x.Section(".symtab") != nil {
			s += ", not stripped"
		} else {
			s += ", stripped"
		}
	}
	return s, names[1]
}
