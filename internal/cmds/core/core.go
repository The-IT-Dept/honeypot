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
	"syscall"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/shell"
)

// The limits every command keeps to.
const (
	maxLine  = 256 << 10 // longer lines are handled in pieces
	maxSlurp = 16 << 20  // for commands that need all of their input
	maxWalk  = 200_000   // files one ls -R, find or du visits
)

// bin installs a command in /usr/bin.
func bin(run shell.Command, names ...string) { shell.Register("/usr/bin/"+names[0], run, names[1:]...) }

// each installs commands in /usr/bin that are not links to each other.
func each(run shell.Command, names ...string) {
	for _, n := range names {
		shell.Register("/usr/bin/"+n, run)
	}
}

// sbin installs commands in /usr/sbin.
func sbin(run shell.Command, names ...string) {
	for _, n := range names {
		shell.Register("/usr/sbin/"+n, run)
	}
}

// out is a command's buffered output. Its methods report whether the reader still wants more.
type out struct {
	b  *bufio.Writer
	ok bool
}

func stdout(p *shell.Proc) *out { return &out{bufio.NewWriterSize(p.Stdout, 16<<10), true} }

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

// errf prints "name: message" and returns 1, the usual failure.
func errf(p *shell.Proc, format string, a ...any) int {
	_, _ = io.WriteString(p.Stderr, p.Name+": "+fmt.Sprintf(format, a...)+"\n")
	return 1
}

// warn prints a line to stderr as it is.
func warn(p *shell.Proc, format string, a ...any) {
	_, _ = fmt.Fprintf(p.Stderr, format+"\n", a...)
}

func base(p *shell.Proc) string { return path.Base(p.Name) }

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
	full := p.Path(name)
	switch full {
	case "/dev/stdin", "/dev/fd/0", "/proc/self/fd/0":
		return p.Stdin, nil
	case "/dev/zero":
		return slow(ctx, p, zeros{}), nil
	case "/dev/urandom", "/dev/random", "/dev/hwrng":
		return slow(ctx, p, noise()), nil
	}
	if full == "/dev/tty" || full == "/dev/full" || strings.HasPrefix(full, "/dev/fd/") || strings.HasPrefix(full, "/proc/self/fd/") {
		return p.Open(ctx, name)
	}
	if full == "/proc/self/exe" {
		if full = selfExe(p); isBusybox(ctx) {
			full = "/usr/bin/busybox"
		}
	}
	if b, ok := procSelf(p, full); ok {
		return bytes.NewReader(b), nil
	}
	b, err := p.FS.ReadFile(full)
	if err != nil {
		return nil, err
	}
	if i, err := p.FS.Stat(full); err == nil && i.Size > int64(len(b)) {
		rest := rand.New(rand.NewPCG(uint64(i.Size), uint64(i.MTime.Unix()))) //nolint:gosec // filler for a pretend file
		return slow(ctx, p, io.LimitReader(io.MultiReader(bytes.NewReader(b), rng{rest}), i.Size)), nil
	}
	return bytes.NewReader(b), nil
}

// procSelf answers for /proc/self, which is whichever command reads it.
func procSelf(p *shell.Proc, full string) ([]byte, bool) {
	rest, ok := strings.CutPrefix(full, "/proc/self/")
	if !ok {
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

// slowReader lets the first megabytes through at full speed and then trickles, so endless input costs little.
type slowReader struct {
	ctx context.Context
	p   *shell.Proc
	r   io.Reader
	n   int64
}

const slowAfter = 64 << 20

func slow(ctx context.Context, p *shell.Proc, r io.Reader) io.Reader {
	return &slowReader{ctx: ctx, p: p, r: r}
}

func (s *slowReader) Read(b []byte) (int, error) {
	if s.ctx.Err() != nil {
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
}

func newLines(ctx context.Context, r io.Reader, o *out) *lines {
	return &lines{ctx: ctx, r: bufio.NewReaderSize(r, maxLine), delim: '\n', out: o}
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
	return nil, false, err == nil
}

// slurp reads all of r, up to maxSlurp.
func slurp(ctx context.Context, r io.Reader) ([]byte, error) {
	var b bytes.Buffer
	var chunk [32 << 10]byte
	for ctx.Err() == nil {
		n, err := r.Read(chunk[:])
		if b.Len()+n > maxSlurp {
			return b.Bytes(), errTooMuch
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

// newBounded buffers writes to b, failing once it holds maxSlurp.
func newBounded(b *bytes.Buffer) *bufio.Writer { return bufio.NewWriterSize(&bounded{b}, 16<<10) }

type bounded struct{ b *bytes.Buffer }

func (w *bounded) Write(p []byte) (int, error) {
	if w.b.Len()+len(p) > maxSlurp {
		return 0, errTooMuch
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
	if s == "" || strings.ContainsAny(s, " \t\n'\"$&;|<>()*?[]`\\:!") {
		return quote(s)
	}
	return s
}

// quote is GNU's shell-escape-always quoting: 'name', with odd characters as $'\n'.
func quote(s string) string {
	if !strings.ContainsFunc(s, func(r rune) bool { return r < ' ' || r == 0x7f || r == '\'' }) {
		return "'" + s + "'"
	}
	if !strings.ContainsFunc(s, func(r rune) bool { return r < ' ' || r == 0x7f }) && !strings.ContainsAny(s, "\"$`\\!") {
		return `"` + s + `"`
	}
	var b strings.Builder
	b.WriteByte('\'')
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\'':
			b.WriteString(`'\''`)
		case c < ' ' || c == 0x7f:
			b.WriteString(`'$'`)
			switch c {
			case '\n':
				b.WriteString(`\n`)
			case '\t':
				b.WriteString(`\t`)
			case '\r':
				b.WriteString(`\r`)
			default:
				fmt.Fprintf(&b, `\%03o`, c)
			}
			b.WriteString(`''`)
		default:
			b.WriteByte(c)
		}
	}
	b.WriteByte('\'')
	return b.String()
}

// lookPath finds a command to run, or says what the shell would.
func lookPath(p *shell.Proc, name string) (problem string, status int) {
	if p.Has(name) {
		return "", 0
	}
	if strings.Contains(name, "/") {
		if _, err := p.FS.Stat(p.Path(name)); err == nil {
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
		e := strings.IndexByte("KMGTPE", u[0]&^0x20)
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
