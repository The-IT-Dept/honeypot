// Package core holds the everyday Unix commands: coreutils, grep, sed, awk, find, tar, the editors and pagers, and the
// tools that change accounts and cron tables. They work on the pretend file system and on their own streams, follow
// GNU's output closely, and cost no more than a fixed amount whatever they are asked to do.
package core

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"math/rand/v2"
	"path"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/cmds/core/helptext"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// The limits every command keeps to.
const (
	maxLine  = 256 << 10 // longer lines are handled in pieces
	maxSlurp = 16 << 20  // for commands that need all of their input
	lineCost = 40        // what one line of it takes besides its text
	maxWalk  = 200_000   // files one ls -R, find or du visits
)

// bin installs a command in /usr/bin.
func bin(run shell.Command, names ...string) {
	shell.Register("/usr/bin/"+names[0], helptext.Wrap(run), names[1:]...)
}

// each installs commands in /usr/bin that are not links to each other.
func each(run shell.Command, names ...string) {
	for _, n := range names {
		shell.Register("/usr/bin/"+n, helptext.Wrap(run))
	}
}

// sbin installs commands in /usr/sbin.
func sbin(run shell.Command, names ...string) {
	for _, n := range names {
		shell.Register("/usr/sbin/"+n, helptext.Wrap(run))
	}
}

// out is a command's buffered output. Its methods report whether the reader still wants more.
type out struct {
	b  *bufio.Writer
	ok bool
}

func stdout(p *shell.Proc) *out {
	o := &out{bufio.NewWriterSize(p.Stdout, 16<<10), true}
	e := p.Stderr
	if a, ok := e.(*afterOut); ok {
		e = a.Writer
	}
	p.Stderr = &afterOut{e, o}
	return o
}

// afterOut is a standard error whose complaints come after the output that is waiting, as with GNU's error().
type afterOut struct {
	io.Writer
	o *out
}

func (o *out) w(b []byte) bool {
	if o.ok {
		_, err := o.b.Write(b)
		o.ok = err == nil
	}
	return o.ok
}

func (o *out) s(s ...string) bool {
	for _, x := range s {
		if o.ok {
			_, err := o.b.WriteString(x)
			o.ok = err == nil
		}
	}
	return o.ok
}

func (o *out) f(format string, a ...any) bool { return o.s(fmt.Sprintf(format, a...)) }

func (o *out) flush() bool {
	if o.ok {
		o.ok = o.b.Flush() == nil
	}
	return o.ok
}

// child is p as another program is to have it, without that.
func child(p *shell.Proc) *shell.Proc {
	if e, ok := p.Stderr.(*afterOut); ok {
		e.o.flush()
		q := *p
		q.Stderr = e.Writer
		return &q
	}
	return p
}

// errf prints "name: message" and returns 1, the usual failure.
func errf(p *shell.Proc, format string, a ...any) int {
	if e, ok := p.Stderr.(*afterOut); ok {
		e.o.flush()
	}
	_, _ = io.WriteString(p.Stderr, p.Name+": "+plain(p, fmt.Sprintf(format, a...))+"\n")
	return 1
}

// warn prints a line to stderr as it is.
func warn(p *shell.Proc, format string, a ...any) {
	_, _ = io.WriteString(p.Stderr, plain(p, fmt.Sprintf(format, a...))+"\n")
}

func base(p *shell.Proc) string { return path.Base(p.Name) }

var ascii = strings.NewReplacer("‘", "'", "’", "'")

// plain puts a message in the user's character set: without UTF-8 the quotes are the typewriter's.
func plain(p *shell.Proc, s string) string {
	if unicodeLocale(p) {
		return s
	}
	return ascii.Replace(s)
}

// unicodeLocale reports whether the locale, one of those installed, has UTF-8 for its characters.
func unicodeLocale(p *shell.Proc) bool {
	lang, set, _ := strings.Cut(strings.ToLower(or(p.Getenv("LC_ALL"), or(p.Getenv("LC_CTYPE"), p.Getenv("LANG")))), ".")
	return (lang == "c" || lang == "en_us") && (set == "utf-8" || set == "utf8")
}

// errno is the text for an error from the file system.
func errno(err error) string {
	if errors.Is(err, errTooMuch) {
		return "No space left on device"
	}
	var e syscall.Errno
	if errors.As(err, &e) {
		switch e {
		case syscall.EXDEV:
			return "Invalid cross-device link"
		case syscall.ENXIO:
			return "No such device or address"
		}
	}
	return vfsErrno(err)
}

var errTooMuch = errors.New("too much input")

// open reads a file as a command would: "-" is standard input, and the devices behave as devices.
func open(ctx context.Context, p *shell.Proc, name string) (io.Reader, error) {
	if name == "-" {
		return p.Stdin, nil
	}
	return openFile(ctx, p, name)
}

// openFile is open without the special meaning of "-".
func openFile(ctx context.Context, p *shell.Proc, name string) (io.Reader, error) {
	if name == "" {
		return nil, &fs.PathError{Op: "open", Path: name, Err: syscall.ENOENT}
	}
	full := loc(p, name)
	switch full {
	case "/dev/stdin", "/dev/fd/0", "/proc/self/fd/0":
		return p.Stdin, nil
	case "/dev/zero":
		return slow(ctx, p, zeros{}), nil
	case "/dev/urandom", "/dev/random", "/dev/hwrng":
		return slow(ctx, p, noise()), nil
	}
	if full == "/dev/tty" || full == "/dev/full" || strings.HasPrefix(full, "/dev/fd/") || strings.HasPrefix(full, "/proc/self/fd/") || isFIFO(p, full) {
		return p.Open(ctx, name)
	}
	if full == "/proc/self/exe" && (p.FS.Live == nil || isBusybox(ctx)) {
		if full = selfExe(p); isBusybox(ctx) || !exists(p, full) { // a device has nothing else
			full = "/bin/busybox"
		}
	}
	if b, ok := procSelf(p, full); ok {
		return bytes.NewReader(b), nil
	}
	f, err := p.FS.Open(full)
	if err != nil {
		return nil, err
	}
	return onDisk(ctx, p, f), nil
}

// procSelf answers for /proc/self, which is whichever command reads it.
func procSelf(p *shell.Proc, full string) ([]byte, bool) {
	rest, ok := strings.CutPrefix(full, "/proc/self/")
	if !ok || p.FS.Live != nil {
		return nil, false
	}
	switch rest {
	case "comm":
		return []byte(base(p)[:min(15, len(base(p)))] + "\n"), true
	case "cmdline":
		return []byte(p.Name + "\x00" + strings.Join(append(append([]string(nil), p.Args...), ""), "\x00")), true
	case "environ":
		return []byte(strings.Join(append(p.Environ(), ""), "\x00")), true
	}
	return nil, false
}

// selfExe is the binary of the running command.
func selfExe(p *shell.Proc) string {
	if e, ok := shell.Lookup(base(p)); ok && e.Path != "" {
		return e.Path
	}
	return "/usr/bin/" + base(p)
}

type zeros struct{}

func (zeros) Read(b []byte) (int, error) { clear(b); return len(b), nil }

type rng struct{ r *rand.Rand }

func (r rng) Read(b []byte) (int, error) {
	for i := 0; i < len(b); i += 8 {
		v := r.r.Uint64()
		for j := i; j < min(i+8, len(b)); j++ {
			b[j] = byte(v)
			v >>= 8
		}
	}
	return len(b), nil
}

func noise() io.Reader {
	return rng{rand.New(rand.NewPCG(rand.Uint64(), rand.Uint64()))} //nolint:gosec // nothing depends on it being secret
}

// slowReader lets the first gigabyte through at full speed, which is what people hash to see how fast a processor or
// disk is, and then trickles, so endless input costs little. Others have their turns meanwhile.
type slowReader struct {
	ctx context.Context
	p   *shell.Proc
	r   io.Reader
	n   int64
}

const slowAfter = 1 << 30

func slow(ctx context.Context, p *shell.Proc, r io.Reader) io.Reader {
	return &slowReader{ctx: ctx, p: p, r: r}
}

func (s *slowReader) Read(b []byte) (int, error) {
	if budget.Rest(s.ctx) != nil {
		return 0, io.EOF
	}
	b = b[:min(len(b), 64<<10)]
	if s.n > slowAfter && !s.p.Sleep(s.ctx, 50*time.Millisecond) {
		return 0, io.EOF
	}
	n, err := s.r.Read(b)
	s.n += int64(n)
	return n, err
}

// lines reads a stream a line at a time.
type lines struct {
	ctx   context.Context
	r     *bufio.Reader
	delim byte
	out   *out // flushed before a read that may wait
	held  bool // the buffer is on the bill
}

func newLines(ctx context.Context, r io.Reader, o *out) *lines {
	held := shell.Charge(ctx, maxLine) // or ctx ends, and there is no next
	b, _ := spare.Get().(*bufio.Reader)
	if b == nil {
		b = bufio.NewReaderSize(r, maxLine)
	} else {
		b.Reset(r)
	}
	return &lines{ctx: ctx, r: b, delim: '\n', out: o, held: held}
}

// spare has the buffers of files that somebody is through with. Without it a search of a thousand small files clears
// 256 MB of memory for them.
var spare sync.Pool

// free is done for a command that has no more use for the last line either: the next file gets its buffer.
func (l *lines) free() {
	l.done()
	l.r.Reset(nil)
	spare.Put(l.r)
	l.r = nil
}

// done takes the buffer off the bill, for a command that goes on to the next of a thousand files.
func (l *lines) done() {
	if l.held {
		l.held = false
		budget.From(l.ctx).Release(maxLine)
	}
}

// next returns a line without its delimiter. ended is false for a last line that has none, and for a piece of a line
// too long to hold. The slice is good until the next call. ok is false at the end.
func (l *lines) next() (line []byte, ended, ok bool) {
	if l.ctx.Err() != nil || l.out != nil && !l.out.ok {
		return nil, false, false
	}
	if l.out != nil {
		if b, _ := l.r.Peek(l.r.Buffered()); bytes.IndexByte(b, l.delim) < 0 {
			l.out.flush()
		}
	}
	b, err := l.r.ReadSlice(l.delim)
	if n := len(b); n > 0 && b[n-1] == l.delim {
		return b[:n-1], true, true
	} else if n > 0 {
		return b, false, true
	}
	if err != nil {
		l.done()
	}
	return nil, false, err == nil
}

// slurp reads all of r, up to maxSlurp. It charges the command for that and for the work the text may make: a slice for
// each line, and a copy. A command that is killed for it gets an error.
func slurp(ctx context.Context, r io.Reader) ([]byte, error) {
	var b bytes.Buffer
	var chunk [32 << 10]byte
	for ctx.Err() == nil {
		n, err := r.Read(chunk[:])
		if b.Len()+n > maxSlurp {
			return b.Bytes(), errTooMuch
		}
		if !shell.Charge(ctx, int64(2*n+lineCost*bytes.Count(chunk[:n], []byte("\n")))) {
			return nil, syscall.ENOMEM
		}
		b.Write(chunk[:n])
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return b.Bytes(), err
		}
	}
	return b.Bytes(), nil
}

// newBounded buffers writes to b, failing once it holds maxSlurp or what the command may have.
func newBounded(ctx context.Context, b *bytes.Buffer) *bufio.Writer {
	return bufio.NewWriterSize(&bounded{ctx, b}, 16<<10)
}

type bounded struct {
	ctx context.Context
	b   *bytes.Buffer
}

func (w *bounded) Write(p []byte) (int, error) {
	if w.b.Len()+len(p) > maxSlurp {
		return 0, errTooMuch
	}
	if !shell.Charge(w.ctx, int64(len(p))) {
		return 0, syscall.ENOMEM
	}
	return w.b.Write(p)
}

// slurpFile reads a whole file, or standard input for "-".
func slurpFile(ctx context.Context, p *shell.Proc, name string) ([]byte, error) {
	r, err := open(ctx, p, name)
	if err != nil {
		return nil, err
	}
	return slurp(ctx, r)
}

// inputs calls f with each file, or with standard input when there are none, printing the usual complaint for one
// that cannot be read. It returns the exit status.
func inputs(ctx context.Context, p *shell.Proc, names []string, f func(name string, r io.Reader) bool) int {
	if len(names) == 0 {
		names = []string{"-"}
	}
	status := 0
	for _, n := range names {
		r, err := open(ctx, p, n)
		if err != nil {
			status = errf(p, "%s: %s", quoteName(n), errno(err))
			continue
		}
		if !f(n, r) {
			break
		}
	}
	return status
}

// quoteName shows a name in a message, quoted only when it has to be.
func quoteName(s string) string {
	return shellQuote(s, true, strings.Contains(s, ":"), true)
}

// quote is GNU's shell-escape-always quoting: 'name', with odd characters as $'\n'.
func quote(s string) string { return shellQuote(s, true, true, true) }

// shellQuote quotes a name the way ls does for a terminal: for the shell to read back, with $” round what cannot be
// printed if escape is set. Unless always is set, names the shell takes as they are stay as they are.
func shellQuote(s string, escape, always, utf bool) string {
	safe := s != "" && !strings.ContainsAny(s, " \t\n\r'\"$&;|<>()*?[`\\!^=\v\f") && s[0] != '#' && s[0] != '~' && s != "{" && s != "}"
	plain := printable(s, utf)
	switch {
	case safe && (plain || !escape) && !always:
		return s
	case (plain || !escape) && !strings.Contains(s, "'"):
		return "'" + s + "'"
	case (plain || !escape) && !strings.ContainsAny(s, "\"$`\\!"):
		return `"` + s + `"`
	}
	var b strings.Builder
	b.WriteByte('\'')
	in := false // $'
	for i := 0; i < len(s); {
		n := 1
		if utf {
			_, n = utf8.DecodeRuneInString(s[i:])
		}
		switch c := s[i : i+n]; {
		case escape && !printable(c, utf):
			if !in {
				b.WriteString("'$'")
				in = true
			}
			b.WriteString(cEscape(c, utf))
		default:
			if in {
				b.WriteString("''")
				in = false
			}
			if c == "'" {
				c = `'\''`
			}
			b.WriteString(c)
		}
		i += n
	}
	b.WriteByte('\'')
	return b.String()
}

// printable reports whether a locale can show all of a text.
func printable(s string, utf bool) bool {
	for i := 0; i < len(s); {
		r, n := rune(s[i]), 1
		if utf {
			r, n = utf8.DecodeRuneInString(s[i:])
		}
		if r < ' ' || r == 0x7f || !utf && r > 0x7f || r == utf8.RuneError && n == 1 || r > 0x7f && !unicode.IsPrint(r) && !unicode.In(r, unicode.Zs, unicode.Cf, unicode.Co) {
			return false
		}
		i += n
	}
	return true
}

// cEscape writes one character that cannot be printed as C would.
func cEscape(c string, utf bool) string {
	if i := strings.IndexByte("\a\b\t\n\v\f\r", c[0]); i >= 0 {
		return `\` + `abtnvfr`[i:i+1]
	}
	if r, n := utf8.DecodeRuneInString(c); utf && n > 1 && r > 0xffff {
		return fmt.Sprintf(`\U%08X`, r)
	} else if utf && n > 1 {
		return fmt.Sprintf(`\u%04X`, r)
	}
	s := ""
	for i := 0; i < len(c); i++ {
		s += fmt.Sprintf(`\%03o`, c[i])
	}
	return s
}

// cQuote is the inside of a C string that ends in end.
func cQuote(s, end string, utf bool) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		n := 1
		if utf {
			_, n = utf8.DecodeRuneInString(s[i:])
		}
		switch c := s[i : i+n]; {
		case !printable(c, utf):
			b.WriteString(cEscape(c, utf))
		case c == end || c == `\`:
			b.WriteString(`\` + c)
		default:
			b.WriteString(c)
		}
		i += n
	}
	return b.String()
}

// textWidth is the columns a text takes on the terminal.
func textWidth(s string) int {
	w := 0
	for _, r := range s {
		switch {
		case r < ' ' || r == 0x7f || unicode.Is(unicode.Mn, r) || r == 0x200b:
		case r >= 0x1100 && r <= 0x115f || r >= 0x2e80 && r <= 0xa4cf || r >= 0xac00 && r <= 0xd7a3 || r >= 0xf900 && r <= 0xfaff || r >= 0xfe30 && r <= 0xfe6f || r >= 0xff00 && r <= 0xff60 || r >= 0xffe0 && r <= 0xffe6 || r >= 0x1f300 && r <= 0x1faff || r >= 0x20000 && r <= 0x3fffd:
			w += 2
		default:
			w++
		}
	}
	return w
}

// lookPath finds a command to run, or says what the shell would.
func lookPath(p *shell.Proc, name string) (problem string, status int) {
	if p.Has(name) {
		return "", 0
	}
	if strings.Contains(name, "/") {
		if _, err := p.FS.Stat(loc(p, name)); err == nil {
			return "Permission denied", 126
		}
	}
	return "No such file or directory", 127
}

// size reads a number with GNU's suffixes: 10, 4k, 2M, 1MB, 3GiB. It saturates instead of overflowing.
func size(s string) (int64, bool) {
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	n, err := strconv.ParseInt(s[:i], 10, 64)
	if errors.Is(err, strconv.ErrRange) {
		n, err = 1<<63-1, nil
	}
	if i == 0 && len(s) > 0 && strings.IndexByte("kKMGTPE", s[0]) >= 0 {
		n, err = 1, nil
	}
	if err != nil {
		return 0, false
	}
	mul := int64(1)
	switch u := s[i:]; u {
	case "", "c":
	case "w":
		mul = 2
	case "b":
		mul = 512
	default:
		e := strings.IndexByte("KMGTPEZYRQ", u[0]&^0x20)
		if e < 0 {
			return 0, false
		}
		unit := int64(1024)
		switch u[1:] {
		case "", "iB":
		case "B":
			unit = 1000
		default:
			return 0, false
		}
		for ; e >= 0; e-- {
			if mul > 1<<62/unit {
				return 1<<63 - 1, err == nil && n >= 0
			}
			mul *= unit
		}
	}
	if n > (1<<63-1)/mul {
		return 1<<63 - 1, true
	}
	return n * mul, true
}

// human is a size as ls -h prints it: 4.0K, 139K, 1.8T.
func human(n int64) string {
	if n < 1024 {
		return strconv.FormatInt(n, 10)
	}
	f, u := float64(n), 0
	for f >= 1024 && u < 7 {
		f /= 1024
		u++
	}
	if t := int64(math.Ceil(f * 10)); t < 100 { // always rounded up
		return fmt.Sprintf("%d.%d%c", t/10, t%10, "KMGTPE"[u-1])
	}
	c := int64(math.Ceil(f))
	if c >= 1024 && u < 6 {
		return "1.0" + "KMGTPE"[u:u+1]
	}
	return strconv.FormatInt(c, 10) + "KMGTPE"[u-1:u]
}

// note records something worth counting in reports.
func note(p *shell.Proc, e event.Event) {
	if p.Sess == nil {
		return
	}
	p.Sess.Log(e)
}

func tag(p *shell.Proc, t string) {
	if p.Sess != nil {
		p.Sess.Tag(t)
	}
}

// stdinFile is the file that standard input was redirected from, if it was.
func stdinFile(p *shell.Proc) (vfs.Info, bool) {
	l, err := p.FS.Lstat("/proc/self/fd/0")
	if err != nil || !strings.HasPrefix(l.Target, "/") {
		return vfs.Info{}, false
	}
	i, err := p.FS.Stat(l.Target)
	return i, err == nil && i.Mode.IsRegular()
}

// loc is the path of an argument. Joining an empty name to the directory, or dropping the slash after the name of a
// file or a ".." after what is no directory, would make a good path of a bad one, so these become paths which fail in
// the way the kernel says.
func loc(p *shell.Proc, arg string) string {
	const nowhere = "/\x00/\x00"
	if arg == "" {
		return nowhere
	}
	s := p.Path(arg)
	if len(arg) < 4096 && (strings.Contains(arg, "/..") || strings.HasPrefix(arg, "../")) {
		at := p.Dir
		if arg[0] == '/' {
			at = "/"
		}
		for _, c := range strings.Split(arg, "/") {
			if c == "" || c == "." {
				continue
			}
			if c != ".." {
				at = vfs.Abs(at, c)
				continue
			}
			t, err := p.FS.Resolve(at)
			if err != nil {
				return nowhere
			}
			if !isDir(p, t) {
				return t + "/\x00"
			}
			at = path.Dir(t)
		}
		s = at
	}
	if arg[len(arg)-1] != '/' || s == "/" {
		return s
	}
	if l, err := p.FS.Lstat(s); err == nil {
		switch i, err := p.FS.Stat(s); {
		case err != nil:
			return nowhere
		case !i.Mode.IsDir():
			return s + "/\x00"
		case l.Mode&fs.ModeSymlink != 0:
			if t, err := p.FS.Resolve(s); err == nil {
				return t
			}
		}
	}
	return s
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}
