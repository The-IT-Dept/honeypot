package ssh

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/ssh/capture"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// scpArgs is the arguments of a command that runs scp's old protocol, "scp -t dir" or "scp -f file". Anything that takes
// more of a shell than quotes is left to the shell.
func scpArgs(src string) ([]string, bool) {
	args, ok := words(src)
	if !ok || len(args) < 3 || path.Base(args[0]) != "scp" {
		return nil, false
	}
	for _, a := range args[1:] {
		if a == "--" || !strings.HasPrefix(a, "-") {
			break
		}
		if strings.ContainsAny(a, "tf") {
			return args[1:], true
		}
	}
	return nil, false
}

// words splits a simple command.
func words(src string) ([]string, bool) {
	if len(src) > 8<<10 {
		return nil, false
	}
	var out []string
	var w strings.Builder
	in, quote := false, byte(0)
	for i := 0; i < len(src); i++ {
		c := src[i]
		switch {
		case quote == '\'' && c != '\'', quote == '"' && !strings.ContainsRune("\"\\$`", rune(c)):
			w.WriteByte(c)
		case quote != 0 && c == quote:
			quote = 0
		case c == '\\' && i+1 < len(src):
			i++
			if quote == '"' && !strings.ContainsRune("\"\\$`", rune(src[i])) {
				w.WriteByte('\\')
			}
			w.WriteByte(src[i])
			in = true
		case strings.ContainsRune("$`;&|<>(){}\n\\#!", rune(c)):
			return nil, false
		case quote == 0 && (c == '\'' || c == '"'):
			quote, in = c, true
		case c == ' ' || c == '\t':
			if in {
				out = append(out, w.String())
			}
			w.Reset()
			in = false
		default:
			w.WriteByte(c)
			in = true
		}
	}
	if in {
		out = append(out, w.String())
	}
	return out, quote == 0
}

// scp is one run of the old protocol.
type scp struct {
	*files
	ctx     context.Context
	r       *bufio.Reader
	w       io.Writer
	failed  bool
	recurse bool
	times   bool
	dir     bool // the target must be a directory
	budget  int  // files and directories left to send or take
}

var (
	errProtocol = errors.New("scp: protocol error")
	errSkip     = errors.New("scp: the other side does not want this one")
)

func (s *session) scp(ctx context.Context, src string, args []string) int {
	c := &scp{files: s.l.files(), ctx: ctx, r: bufio.NewReader(s.ch), w: s.ch, budget: 10_000}
	status := c.run(args)
	c.log("scp", src, status)
	return status
}

func (c *scp) run(args []string) int {
	sink := false
	for len(args) > 0 && len(args[0]) > 1 && args[0][0] == '-' {
		a := args[0]
		if args = args[1:]; a == "--" {
			break
		}
		sink = sink || strings.Contains(a, "t")
		c.recurse = c.recurse || strings.Contains(a, "r")
		c.times = c.times || strings.Contains(a, "p")
		c.dir = c.dir || strings.Contains(a, "d")
	}
	var err error
	switch {
	case !sink:
		if err = c.reply(); err == nil || errors.Is(err, errSkip) {
			err = c.source(args)
		}
	case len(args) != 1:
		_ = c.fail("ambiguous target")
	default:
		err = c.sink(c.abs(args[0]))
	}
	if err != nil || c.failed {
		return 1
	}
	return 0
}

// fail tells the client of an error that does not end the transfer.
func (c *scp) fail(format string, a ...any) error {
	c.failed = true
	return c.write("\x01scp: " + fmt.Sprintf(format, a...) + "\n")
}

func (c *scp) write(s string) error {
	if c.ctx.Err() != nil {
		return c.ctx.Err()
	}
	_, err := io.WriteString(c.w, s)
	return err
}

// line reads up to a line feed.
func (c *scp) line() (string, error) {
	var b strings.Builder
	for b.Len() < 4096 {
		x, err := c.r.ReadByte()
		if err != nil {
			return "", err
		}
		if x == '\n' {
			return b.String(), nil
		}
		b.WriteByte(x)
	}
	return "", errProtocol
}

// reply reads the other side's answer: 0 for all is well, 1 or 2 and a message for not.
func (c *scp) reply() error {
	x, err := c.r.ReadByte()
	if err != nil || x == 0 {
		return err
	}
	c.failed = true
	if _, err = c.line(); err != nil {
		return err
	}
	if x != 1 {
		return errProtocol
	}
	return errSkip
}

// sink receives files into target.
func (c *scp) sink(target string) error {
	i, serr := c.fs.Stat(target)
	isDir := serr == nil && i.Mode.IsDir()
	if c.dir && !isDir {
		return c.fail("%s: %s", target, "Not a directory")
	}
	if err := c.write("\x00"); err != nil {
		return err
	}
	type level struct { // a directory being received
		path  string
		isDir bool
		mtime time.Time
	}
	at := []level{{path: target, isDir: isDir}}
	var mtime time.Time
	for {
		l, err := c.line()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if l == "" {
			return c.fail("protocol error: unexpected <newline>")
		}
		here := at[len(at)-1]
		switch l[0] {
		case 1, 2: // the client could not read one of its files
			c.failed = true
			if l[0] == 2 {
				return errProtocol
			}
			continue
		case 'T':
			var sec, usec, asec, ausec int64
			if n, _ := fmt.Sscanf(l, "T%d %d %d %d", &sec, &usec, &asec, &ausec); n != 4 {
				return c.fail("protocol error: mtime.sec not delimited")
			}
			mtime = time.Unix(sec, 0)
			if err := c.write("\x00"); err != nil {
				return err
			}
			continue
		case 'E':
			if len(at) == 1 {
				return c.fail("protocol error: unexpected E")
			}
			if !here.mtime.IsZero() {
				_ = c.fs.Chtimes(here.path, here.mtime)
			}
			at = at[:len(at)-1]
			if err := c.write("\x00"); err != nil {
				return err
			}
			continue
		case 'C', 'D':
		default:
			return c.fail("protocol error: expected control record")
		}
		f := strings.SplitN(l[1:], " ", 3)
		if len(f) != 3 {
			return c.fail("protocol error: mode not delimited")
		}
		mode, err := strconv.ParseUint(f[0], 8, 12)
		if err != nil {
			return c.fail("protocol error: bad mode")
		}
		n, err := strconv.ParseInt(f[1], 10, 64)
		if err != nil || n < 0 {
			return c.fail("protocol error: size not delimited")
		}
		if f[2] == "" || f[2] == "." || f[2] == ".." || strings.Contains(f[2], "/") {
			return c.fail("protocol error: unexpected filename: %s", f[2])
		}
		if c.budget--; c.budget < 0 || len(at) > 64 {
			return errProtocol
		}
		name := here.path
		if here.isDir {
			name = path.Join(name, f[2])
		}
		perm := fs.FileMode(mode) & 0o777
		if l[0] == 'D' {
			if !c.recurse {
				return c.fail("protocol error: received directory without -r")
			}
			if i, err := c.fs.Stat(name); err != nil {
				err = c.fs.Mkdir(name, perm|0o700)
				if err != nil {
					return c.fail("%s: %s", name, vfs.Errno(err))
				}
			} else if !i.Mode.IsDir() {
				return c.fail("%s: Not a directory", name)
			}
			at = append(at, level{name, true, mtime})
			mtime = time.Time{}
			if err := c.write("\x00"); err != nil {
				return err
			}
			continue
		}
		if err := c.receive(name, perm, n, mtime); err != nil {
			return err
		}
		mtime = time.Time{}
	}
}

// receive takes one file's content. What cannot be stored is still read and hashed.
func (c *scp) receive(name string, perm fs.FileMode, n int64, mtime time.Time) error {
	b := capture.NewBuffer(c.ctx)
	defer b.Close()
	if err := c.write("\x00"); err != nil {
		return err
	}
	_, rerr := io.CopyN(b, c.r, n)
	if rerr == nil {
		if rerr = c.reply(); errors.Is(rerr, errSkip) { // it could not read all of the file
			rerr = nil
		}
	}
	if _, got := b.Sum(); rerr != nil && got == 0 {
		return rerr
	}
	err := c.l.watch.Uploaded(c.fs, name, b, perm&^0o022, "scp")
	if err == nil {
		if c.times {
			_ = c.fs.Chmod(name, perm)
		}
		if !mtime.IsZero() {
			_ = c.fs.Chtimes(name, mtime)
		}
		c.wrote(name)
	}
	switch {
	case rerr != nil:
		return rerr
	case err != nil:
		return c.fail("%s: %s", name, vfs.Errno(err))
	}
	return c.write("\x00")
}

// source sends files.
func (c *scp) source(args []string) error {
	for _, a := range args {
		for _, name := range c.glob(c.abs(a)) {
			i, err := c.fs.Stat(name)
			if err != nil {
				err = c.fail("%s: %s", a, vfs.Errno(err))
			} else {
				err = c.send(name, i, 0)
			}
			if errors.Is(err, errSkip) {
				err = nil
			}
			if err != nil {
				return err
			}
		}
	}
	return nil
}

// glob matches a pattern in the last part of a path.
func (c *scp) glob(p string) []string {
	if !strings.ContainsAny(path.Base(p), "*?[") {
		return []string{p}
	}
	var out []string
	l, _ := c.fs.ReadDir(path.Dir(p))
	for _, i := range l {
		if ok, _ := path.Match(path.Base(p), i.Name); ok && (i.Name[0] != '.' || path.Base(p)[0] == '.') {
			out = append(out, path.Join(path.Dir(p), i.Name))
		}
	}
	if out == nil {
		return []string{p}
	}
	return out
}

func (c *scp) send(name string, i vfs.Info, depth int) error {
	if c.budget--; c.budget < 0 || depth > 64 {
		return errProtocol
	}
	if i.Mode.IsDir() && !c.recurse {
		return c.fail("%s: not a regular file", name)
	}
	var file *vfs.File
	var list []vfs.Info
	var err error
	if i.Mode.IsDir() {
		list, err = c.fs.ReadDir(name)
	} else {
		file, err = c.fs.Open(name)
	}
	if err != nil {
		return c.fail("%s: %s", name, vfs.Errno(err))
	}
	if c.times {
		if err := c.ask(fmt.Sprintf("T%d 0 %d 0\n", i.MTime.Unix(), i.MTime.Unix())); err != nil {
			return err
		}
	}
	if i.Mode.IsDir() {
		if err := c.ask(fmt.Sprintf("D%04o 0 %s\n", unixMode(i.Mode)&0o7777, path.Base(name))); err != nil {
			return err
		}
		for _, e := range list {
			f := path.Join(name, e.Name)
			if e, err := c.fs.Stat(f); err == nil && (e.Mode.IsDir() || e.Mode.IsRegular()) {
				if err := c.send(f, e, depth+1); err != nil && !errors.Is(err, errSkip) {
					return err
				}
			}
		}
		return c.ask("E\n")
	}
	size := file.Size()
	if err := c.ask(fmt.Sprintf("C%04o %d %s\n", unixMode(i.Mode)&0o7777, size, path.Base(name))); err != nil {
		return err
	}
	b := make([]byte, 32<<10)
	for off := int64(0); off < size; {
		n, err := file.ReadAt(b, off)
		if n == 0 {
			return err
		}
		if c.ctx.Err() != nil {
			return c.ctx.Err()
		}
		if _, err := c.w.Write(b[:n]); err != nil {
			return err
		}
		c.l.sess.Sends(file, off, int64(n), "scp")
		off += int64(n)
	}
	return c.ask("\x00")
}

// ask sends something that wants an answer.
func (c *scp) ask(s string) error {
	if err := c.write(s); err != nil {
		return err
	}
	return c.reply()
}
