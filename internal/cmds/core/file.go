package core

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/rand/v2"
	"path"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

func init() {
	bin(cp, "cp")
	bin(mv, "mv")
	bin(rm, "rm")
	bin(mkdir, "mkdir")
	bin(rmdir, "rmdir")
	bin(ln, "ln")
	bin(unlink, "unlink")
	bin(touch, "touch")
	bin(chmod, "chmod")
	bin(chown, "chown")
	bin(chgrp, "chgrp")
	bin(readlink, "readlink")
	bin(realpath, "realpath")
	bin(basename, "basename")
	bin(dirname, "dirname")
	bin(mktemp, "mktemp")
	bin(install, "install")
	bin(truncate, "truncate")
	bin(shred, "shred")
	bin(syncCmd, "sync")
}

// target works out where cp, mv, ln and install put things: into a directory, or at a new name.
func target(p *shell.Proc, f *flags) (srcs []string, dest string, dir bool, ok bool) {
	a := f.args
	if t := f.get("t", ""); t != "" {
		if !isDir(p, t) {
			errf(p, "target directory %s: %s", quote(t), missing(p, t, "Not a directory"))
			return nil, "", false, false
		}
		if len(a) == 0 {
			errf(p, "missing file operand")
			warn(p, "Try '%s --help' for more information.", p.Name)
			return nil, "", false, false
		}
		return a, t, true, true
	}
	if len(a) < 2 {
		if len(a) == 0 {
			errf(p, "missing file operand")
		} else {
			errf(p, "missing destination file operand after %s", quote(a[0]))
		}
		warn(p, "Try '%s --help' for more information.", p.Name)
		return nil, "", false, false
	}
	dest = a[len(a)-1]
	a = a[:len(a)-1]
	dir = isDir(p, dest) && !f.has("T")
	if len(a) > 1 && !dir {
		errf(p, "target %s: %s", quote(dest), missing(p, dest, "Not a directory"))
		return nil, "", false, false
	}
	return a, dest, dir, true
}

func missing(p *shell.Proc, name, otherwise string) string {
	if exists(p, name) {
		return otherwise
	}
	return "No such file or directory"
}

func into(dest, src string, dir bool) string {
	if !dir {
		return dest
	}
	return strings.TrimSuffix(dest, "/") + "/" + path.Base(src)
}

func confirm(p *shell.Proc, format string, a ...any) bool {
	_, _ = fmt.Fprintf(p.Stderr, p.Name+": "+format, a...)
	s, err := p.ReadLine()
	return err == nil && s != "" && (s[0] == 'y' || s[0] == 'Y')
}

func cp(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "a,archive b,backup? d f,force i,interactive H l,link L,dereference n,no-clobber P,no-dereference p r,R,recursive s,symbolic-link S:,suffix t:,target-directory T,no-target-directory u,update? v,verbose x,one-file-system Z ,preserve? ,no-preserve: ,parents ,reflink? ,sparse: ,remove-destination ,strip-trailing-slashes ,attributes-only", 1)
	if f == nil {
		return st
	}
	srcs, dest, dir, ok := target(p, f)
	if !ok {
		return 1
	}
	c := &copier{ctx: ctx, p: p, f: f, rec: f.has("r", "a"), keep: f.has("p", "a", "preserve"), links: f.has("d", "P", "a") || f.has("r") && !f.has("L", "H"), left: maxWalk}
	for _, s := range srcs {
		c.copy(s, into(dest, s, dir))
	}
	return c.status
}

type copier struct {
	ctx               context.Context
	p                 *shell.Proc
	f                 *flags
	rec, keep, links  bool
	status, left, dep int
}

func (c *copier) fail(format string, a ...any) { c.status = errf(c.p, format, a...) }

func (c *copier) copy(src, dst string) {
	p := c.p
	if c.left--; c.left < 0 || c.ctx.Err() != nil || c.dep > 128 {
		return
	}
	from, to := p.Path(src), p.Path(dst)
	stat := p.FS.Stat
	if c.links {
		stat = p.FS.Lstat
	}
	i, err := stat(from)
	if err != nil {
		c.fail("cannot stat %s: %s", quote(src), errno(err))
		return
	}
	old, oldErr := p.FS.Stat(to)
	if i.Mode.IsDir() {
		if !c.rec {
			c.fail("-r not specified; omitting directory %s", quote(src))
			return
		}
		if oldErr == nil && !old.Mode.IsDir() {
			c.fail("cannot overwrite non-directory %s with directory %s", quote(dst), quote(src))
			return
		}
		if to == i.Path || strings.HasPrefix(to, i.Path+"/") {
			c.fail("cannot copy a directory, %s, into itself, %s", quote(src), quote(dst))
			return
		}
		if oldErr != nil {
			if err := makeDir(p, to, 0o700|i.Mode.Perm()&^0o022); err != nil {
				c.fail("cannot create directory %s: %s", quote(dst), errno(err))
				return
			}
			if c.f.has("v") {
				_, _ = fmt.Fprintf(p.Stdout, "%s -> %s\n", quote(src), quote(dst))
			}
		}
		l, err := p.FS.ReadDir(from)
		if err != nil {
			c.fail("cannot access %s: %s", quote(src), errno(err))
		}
		c.dep++
		for _, k := range l {
			c.copy(strings.TrimSuffix(src, "/")+"/"+k.Name, strings.TrimSuffix(dst, "/")+"/"+k.Name)
		}
		c.dep--
		if c.keep {
			c.attrs(i, to)
		}
		return
	}
	if oldErr == nil {
		switch {
		case old.Path == i.Path:
			c.fail("%s and %s are the same file", quote(src), quote(dst))
			return
		case old.Mode.IsDir():
			c.fail("cannot overwrite directory %s with non-directory %s", quote(dst), quote(src))
			return
		case c.f.has("n"), c.f.has("u") && !i.MTime.After(old.MTime):
			return
		case c.f.has("i") && !c.f.has("f") && !confirm(p, "overwrite %s? ", quote(dst)):
			return
		}
		if c.f.has("b") {
			_ = p.FS.Rename(to, to+"~")
		}
	}
	switch {
	case i.Mode&fs.ModeSymlink != 0, c.f.has("s"):
		t := i.Target
		if c.f.has("s") {
			t = src
		}
		if oldErr == nil || exists(p, dst) {
			_ = p.FS.Remove(to)
		}
		if err := p.FS.Symlink(t, to); err != nil {
			c.fail("cannot create symbolic link %s: %s", quote(dst), errno(err))
			return
		}
	default:
		b, err := readAll(c.ctx, p, src, i)
		if err != nil {
			c.fail("cannot open %s for reading: %s", quote(src), errno(err))
			return
		}
		if err := save(p, dst, b, i.Mode.Perm()&^0o022, false); err != nil {
			if strings.HasSuffix(dst, "/") {
				err = syscall.ENOTDIR
			}
			if errno(err) == "No space left on device" {
				c.fail("error writing %s: %s", quote(dst), errno(err))
			} else {
				c.fail("cannot create regular file %s: %s", quote(dst), errno(err))
			}
			return
		}
		if c.keep {
			c.attrs(i, to)
		}
	}
	if c.f.has("v") {
		_, _ = fmt.Fprintf(p.Stdout, "%s -> %s\n", quote(src), quote(dst))
	}
}

func (c *copier) attrs(i vfs.Info, to string) {
	_ = c.p.FS.Chmod(to, i.Mode)
	if c.p.User.UID == 0 {
		_ = c.p.FS.Chown(to, i.UID, i.GID)
	}
	_ = c.p.FS.Chtimes(to, i.MTime)
}

// readAll is a file's content for a copy: /proc/self/exe and the devices are read, up to a limit.
func readAll(ctx context.Context, p *shell.Proc, name string, i vfs.Info) ([]byte, error) {
	if i.Mode.IsRegular() && i.Size == 0 && !strings.HasPrefix(p.Path(name), "/proc/self/") {
		return p.FS.ReadFile(p.Path(name))
	}
	if i.Mode.IsRegular() && bytes.HasPrefix(i.Data, []byte("\x7fELF")) {
		return p.FS.ReadFile(p.Path(name)) // only the start of a program is kept, and that is what the engine knows a copy by
	}
	r, err := openFile(ctx, p, name)
	if err != nil {
		return nil, err
	}
	return slurp(ctx, r)
}

func mv(_ context.Context, p *shell.Proc) int {
	f, st := parse(p, "b,backup? f,force i,interactive n,no-clobber S:,suffix t:,target-directory T,no-target-directory u,update? v,verbose Z ,strip-trailing-slashes", 1)
	if f == nil {
		return st
	}
	srcs, dest, dir, ok := target(p, f)
	if !ok {
		return 1
	}
	status := 0
	for _, s := range srcs {
		d := into(dest, s, dir)
		from, to := p.Path(s), p.Path(d)
		i, err := p.FS.Lstat(from)
		if err != nil {
			status = errf(p, "cannot stat %s: %s", quote(s), errno(err))
			continue
		}
		old, oldErr := p.FS.Lstat(to)
		if oldErr == nil {
			switch {
			case old.Path == i.Path:
				status = errf(p, "%s and %s are the same file", quote(s), quote(d))
				continue
			case f.has("n"), f.has("u") && !i.MTime.After(old.MTime):
				continue
			case i.Mode.IsDir() && !old.Mode.IsDir():
				status = errf(p, "cannot overwrite non-directory %s with directory %s", quote(d), quote(s))
				continue
			case f.last("i", "f") == "i" && !confirm(p, "overwrite %s? ", quote(d)):
				continue
			}
			if f.has("b") {
				_ = p.FS.Rename(to, to+"~")
			}
			if err := mayUnlink(p, to); err != nil {
				status = errf(p, "cannot move %s to %s: %s", quote(s), quote(d), errno(err))
				continue
			}
		}
		if strings.HasPrefix(to, i.Path+"/") {
			status = errf(p, "cannot move %s to a subdirectory of itself, %s", quote(s), quote(d))
			continue
		}
		err = mayUnlink(p, from)
		if err == nil && pseudo(i.Path) {
			err = syscall.EPERM
		}
		if err == nil {
			err = p.FS.Rename(from, to)
		}
		if err != nil {
			status = errf(p, "cannot move %s to %s: %s", quote(s), quote(d), errno(err))
			continue
		}
		NotePersistence(p.Sys, to)
		if f.has("v") {
			_, _ = fmt.Fprintf(p.Stdout, "renamed %s -> %s\n", quote(s), quote(d))
		}
	}
	return status
}

func rm(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "f,force i I r,R,recursive d,dir v,verbose ,interactive? ,one-file-system ,no-preserve-root ,preserve-root?", 1)
	if f == nil {
		return st
	}
	force := f.last("f", "i", "I", "interactive") == "f"
	if len(f.args) == 0 {
		if f.has("f") {
			return 0
		}
		operands(p, f, 1, -1)
		return 1
	}
	ask := f.last("f", "i", "I", "interactive") == "i"
	status := 0
	fail := func(name string, err error) { status = errf(p, "cannot remove %s: %s", quote(name), errno(err)) }
	left := maxWalk
	var remove func(name string, i vfs.Info, depth int) bool
	remove = func(name string, i vfs.Info, depth int) bool {
		if left--; left < 0 || ctx.Err() != nil || depth > 256 {
			return false
		}
		if i.Mode.IsDir() {
			if pseudo(i.Path) || i.Path == "/dev" || i.Path == "/run" || i.Path == "/boot" || i.Path == "/boot/efi" {
				fail(name, syscall.EBUSY)
				return false
			}
			l, err := p.FS.ReadDir(i.Path)
			if err != nil {
				fail(name, err)
				return false
			}
			if ask && len(l) > 0 && !confirm(p, "descend into directory %s? ", quote(name)) {
				return false
			}
			all := true
			for _, k := range l {
				all = remove(strings.TrimSuffix(name, "/")+"/"+k.Name, k, depth+1) && all
			}
			if !all {
				return false
			}
		}
		if ask {
			kind := describe(i)
			if !confirm(p, "remove %s %s? ", kind, quote(name)) {
				return false
			}
		}
		err := mayUnlink(p, i.Path)
		if err == nil {
			err = p.FS.Remove(i.Path)
		}
		if err != nil {
			fail(name, err)
			return false
		}
		setAttrs(p.Sys, i.Path, 0)
		if f.has("v") {
			what := "removed "
			if i.Mode.IsDir() {
				what = "removed directory "
			}
			_, _ = io.WriteString(p.Stdout, what+quote(name)+"\n")
		}
		return true
	}
	if f.has("I") && !force && (len(f.args) > 3 || f.has("r")) && !confirm(p, "remove %d argument(s)? ", len(f.args)) {
		return 0
	}
	for _, name := range f.args {
		full := p.Path(name)
		if b := path.Base(strings.TrimRight(name, "/")); full != "/" && (b == "." || b == "..") {
			status = errf(p, "refusing to remove '.' or '..' directory: skipping %s", quote(name))
			continue
		}
		i, err := p.FS.Lstat(full)
		if err != nil {
			if !f.has("f") || !isNotExist(err) && !errors.Is(err, syscall.ENOTDIR) {
				fail(name, err)
			}
			continue
		}
		if full == "/" {
			if !f.has("r") {
				fail(name, syscall.EISDIR)
				continue
			}
			if !f.has("no-preserve-root") {
				errf(p, "it is dangerous to operate recursively on '/'")
				status = errf(p, "use --no-preserve-root to override this failsafe")
				continue
			}
		}
		if i.Mode.IsDir() && !f.has("r") {
			if !f.has("d") {
				fail(name, syscall.EISDIR)
				continue
			}
			if l, _ := p.FS.ReadDir(full); len(l) > 0 {
				fail(name, syscall.ENOTEMPTY)
				continue
			}
		}
		remove(name, i, 0)
	}
	return status
}

// describe names a file's type as rm and stat do.
func describe(i vfs.Info) string {
	switch m := i.Mode; {
	case m.IsDir():
		return "directory"
	case m&fs.ModeSymlink != 0:
		return "symbolic link"
	case m&fs.ModeCharDevice != 0:
		return "character special file"
	case m&fs.ModeDevice != 0:
		return "block special file"
	case m&fs.ModeNamedPipe != 0:
		return "fifo"
	case m&fs.ModeSocket != 0:
		return "socket"
	case i.Len() == 0:
		return "regular empty file"
	}
	return "regular file"
}

func makeDir(p *shell.Proc, full string, mode fs.FileMode) error {
	if sealed(p, full) {
		return syscall.EPERM
	}
	if pseudo(full) {
		return syscall.ENOENT
	}
	return p.FS.Mkdir(full, mode)
}

func mkdir(_ context.Context, p *shell.Proc) int {
	f, st := parse(p, "m:,mode p,parents v,verbose Z ,context?", 1)
	if f == nil {
		return st
	}
	if !operands(p, f, 1, -1) {
		return 1
	}
	mode := uint32(0o755)
	if m := f.get("m", ""); m != "" {
		v, ok := parseMode(m, 0o777, true)
		if !ok {
			return errf(p, "invalid mode %s", curly(m))
		}
		mode = v
	}
	status := 0
	for _, d := range f.args {
		full := p.Path(d)
		var todo []string
		if f.has("p") {
			for x := path.Dir(full); x != "/" && len(todo) < 256; x = path.Dir(x) {
				if i, err := p.FS.Stat(x); err == nil {
					if !i.Mode.IsDir() {
						status = errf(p, "cannot create directory %s: Not a directory", curly(d))
						todo = nil
						full = ""
					}
					break
				}
				todo = append([]string{x}, todo...)
			}
			if full == "" {
				continue
			}
			if i, err := p.FS.Stat(full); err == nil && i.Mode.IsDir() {
				continue
			}
		}
		for n, x := range append(todo, full) {
			m := fs.FileMode(0o755)
			if n == len(todo) {
				m = fromOctal(mode)
			}
			show := d
			if n < len(todo) && strings.HasSuffix(full, d) {
				show = strings.TrimPrefix(x, strings.TrimSuffix(full, d))
			}
			if err := makeDir(p, x, m); err != nil {
				status = errf(p, "cannot create directory %s: %s", curly(show), errno(err))
				break
			}
			if m&^fs.ModePerm != 0 {
				_ = p.FS.Chmod(x, m)
			}
			if f.has("v") {
				_, _ = fmt.Fprintf(p.Stdout, "%s: created directory %s\n", p.Name, quote(show))
			}
		}
	}
	return status
}

func rmdir(_ context.Context, p *shell.Proc) int {
	f, st := parse(p, "p,parents v,verbose ,ignore-fail-on-non-empty", 1)
	if f == nil {
		return st
	}
	if !operands(p, f, 1, -1) {
		return 1
	}
	status := 0
	for _, d := range f.args {
		for {
			if f.has("v") {
				_, _ = fmt.Fprintf(p.Stdout, "%s: removing directory, %s\n", p.Name, quote(d))
			}
			i, err := p.FS.Lstat(p.Path(d))
			if err == nil && !i.Mode.IsDir() {
				err = syscall.ENOTDIR
			}
			if err == nil {
				err = mayUnlink(p, p.Path(d))
			}
			if err == nil {
				err = p.FS.Remove(p.Path(d))
			}
			if err != nil {
				if !f.has("ignore-fail-on-non-empty") || !errors.Is(err, syscall.ENOTEMPTY) {
					status = errf(p, "failed to remove %s: %s", quote(d), errno(err))
				}
				break
			}
			if d = path.Dir(strings.TrimRight(d, "/")); !f.has("p") || d == "." || d == "/" {
				break
			}
		}
	}
	return status
}

func ln(_ context.Context, p *shell.Proc) int {
	f, st := parse(p, "s,symbolic f,force n,no-dereference i,interactive b,backup? v,verbose r,relative t:,target-directory T,no-target-directory L,logical P,physical S:,suffix", 1)
	if f == nil {
		return st
	}
	if len(f.args) == 1 && f.get("t", "") == "" {
		f.args = append(f.args, ".")
	}
	if f.has("n") && len(f.args) == 2 {
		if i, err := p.FS.Lstat(p.Path(f.args[1])); err == nil && i.Mode&fs.ModeSymlink != 0 {
			f.seq = append(f.seq, opt{"T", ""})
		}
	}
	srcs, dest, dir, ok := target(p, f)
	if !ok {
		return 1
	}
	status := 0
	for _, s := range srcs {
		d := into(dest, s, dir)
		to := p.Path(d)
		kind := "symbolic link"
		if !f.has("s") {
			kind = "hard link"
			i, err := p.FS.Lstat(p.Path(s))
			if err != nil {
				status = errf(p, "failed to access %s: %s", quote(s), errno(err))
				continue
			}
			if i.Mode.IsDir() {
				status = errf(p, "%s: hard link not allowed for directory", s)
				continue
			}
		}
		if _, err := p.FS.Lstat(to); err == nil {
			err = syscall.EEXIST
			if f.has("f") {
				if err = mayUnlink(p, to); err == nil {
					err = p.FS.Remove(to)
				}
			}
			if err != nil {
				status = errf(p, "failed to create %s %s: %s", kind, quote(d), errno(err))
				continue
			}
		}
		var err error
		if f.has("s") {
			t := s
			if f.has("r") {
				t = relPath(path.Dir(to), p.Path(s))
			}
			err = p.FS.Symlink(t, to)
		} else { // there are no hard links here: a copy with the same mode and owner looks like one
			i, _ := p.FS.Stat(p.Path(s))
			var b []byte
			if b, err = p.FS.ReadFile(p.Path(s)); err == nil {
				if err = save(p, d, b, i.Mode.Perm(), false); err == nil {
					_ = p.FS.Chtimes(to, i.MTime)
				}
			}
		}
		if err != nil {
			status = errf(p, "failed to create %s %s: %s", kind, quote(d), errno(err))
			continue
		}
		NotePersistence(p.Sys, to)
		if f.has("v") {
			_, _ = fmt.Fprintf(p.Stdout, "%s -> %s\n", quote(d), quote(s))
		}
	}
	return status
}

// relPath is target as seen from dir.
func relPath(dir, target string) string {
	a, b := strings.Split(strings.Trim(dir, "/"), "/"), strings.Split(strings.Trim(target, "/"), "/")
	i := 0
	for i < len(a) && i < len(b) && a[i] == b[i] {
		i++
	}
	s := strings.Repeat("../", len(a)-i) + strings.Join(b[i:], "/")
	return strings.TrimSuffix(s, "/")
}

func unlink(_ context.Context, p *shell.Proc) int {
	f, st := parse(p, "", 1)
	if f == nil {
		return st
	}
	if !operands(p, f, 1, 1) {
		return 1
	}
	full := p.Path(f.args[0])
	err := mayUnlink(p, full)
	if err == nil && isDir(p, f.args[0]) {
		err = syscall.EISDIR
	}
	if err == nil {
		err = p.FS.Remove(full)
	}
	if err != nil {
		return errf(p, "cannot unlink %s: %s", quote(f.args[0]), errno(err))
	}
	return 0
}

func touch(_ context.Context, p *shell.Proc) int {
	f, st := parse(p, "a c,no-create d:,date f h,no-dereference m r:,reference t: ,time:", 1)
	if f == nil {
		return st
	}
	at := p.Now()
	if v := f.get("d", ""); v != "" {
		t, ok := parseDate(v, now(p))
		if !ok {
			return errf(p, "invalid date format %s", curly(v))
		}
		at = t
	}
	if v := f.get("t", ""); v != "" {
		t, ok := parseStamp(v, now(p))
		if !ok {
			return errf(p, "invalid date format %s", curly(v))
		}
		at = t
	}
	if v := f.get("r", ""); v != "" {
		i, err := p.FS.Stat(p.Path(v))
		if err != nil {
			return errf(p, "failed to get attributes of %s: %s", quote(v), errno(err))
		}
		at = i.MTime
	}
	if len(f.args) == 0 {
		errf(p, "missing file operand")
		warn(p, "Try '%s --help' for more information.", p.Name)
		return 1
	}
	status := 0
	for _, n := range f.args {
		full := p.Path(n)
		var err error
		if !exists(p, n) {
			if f.has("c", "h") {
				continue
			}
			err = save(p, n, nil, 0o644, false)
		} else if attrsOf(p.Sys, full)&attrImmutable != 0 {
			err = syscall.EPERM
		}
		if err == nil && exists(p, n) && (!f.has("a") || f.has("m")) {
			err = p.FS.Chtimes(full, at)
		}
		if err != nil {
			status = errf(p, "cannot touch %s: %s", quote(n), errno(err))
		}
	}
	return status
}

// parseMode applies a mode, octal or symbolic, to an old one.
func parseMode(s string, old uint32, dir bool) (uint32, bool) {
	if s == "" {
		return 0, false
	}
	if s[0] >= '0' && s[0] <= '7' {
		v, err := strconv.ParseUint(s, 8, 32)
		return uint32(v), err == nil && v <= 0o7777
	}
	m := old
	for _, part := range strings.Split(s, ",") {
		i := 0
		var who uint32
		for ; i < len(part) && strings.IndexByte("ugoa", part[i]) >= 0; i++ {
			who |= map[byte]uint32{'u': 0o4700, 'g': 0o2070, 'o': 0o1007, 'a': 0o7777}[part[i]]
		}
		mask := uint32(0)
		if who == 0 {
			who, mask = 0o7777, 0o022
		}
		if i == len(part) {
			return 0, false
		}
		for i < len(part) {
			op := part[i]
			if op != '+' && op != '-' && op != '=' {
				return 0, false
			}
			var bits uint32
			for i++; i < len(part) && part[i] != '+' && part[i] != '-' && part[i] != '='; i++ {
				switch part[i] {
				case 'r':
					bits |= 0o444
				case 'w':
					bits |= 0o222
				case 'x':
					bits |= 0o111
				case 'X':
					if dir || m&0o111 != 0 {
						bits |= 0o111
					}
				case 's':
					bits |= 0o6000
				case 't':
					bits |= 0o1000
				case 'u':
					bits |= m >> 6 & 7 * 0o111
				case 'g':
					bits |= m >> 3 & 7 * 0o111
				case 'o':
					bits |= m & 7 * 0o111
				default:
					return 0, false
				}
			}
			bits &= who &^ mask
			switch op {
			case '+':
				m |= bits
			case '-':
				m &^= bits
			case '=':
				keep := ^who
				if dir {
					keep |= 0o6000
				}
				m = m&keep | bits
			}
		}
	}
	return m, true
}

func chmod(ctx context.Context, p *shell.Proc) int {
	// A mode may begin with '-': chmod -x file.
	args := append([]string(nil), p.Args...)
	mode := ""
	for i, a := range args {
		if a == "--" {
			break
		}
		if len(a) > 1 && a[0] == '-' && strings.Trim(a[1:], "rwxXstugoa,+=-01234567") == "" {
			mode = a
			args = append(args[:i], args[i+1:]...)
			break
		}
	}
	f, st := parseArgs(p, "R,recursive v,verbose c,changes f,silent,quiet ,reference: ,preserve-root ,no-preserve-root", 1, args)
	if f == nil {
		return st
	}
	ref := f.get("reference", "")
	files := f.args
	if mode == "" && ref == "" {
		if len(files) == 0 {
			operands(p, f, 1, -1)
			return 1
		}
		mode, files = files[0], files[1:]
	}
	if len(files) == 0 {
		errf(p, "missing operand after %s", curly(mode))
		warn(p, "Try '%s --help' for more information.", p.Name)
		return 1
	}
	if ref != "" {
		i, err := p.FS.Stat(p.Path(ref))
		if err != nil {
			return errf(p, "failed to get attributes of %s: %s", quote(ref), errno(err))
		}
		mode = strconv.FormatUint(uint64(octal(i.Mode)), 8)
	}
	if _, ok := parseMode(mode, 0, false); !ok {
		errf(p, "invalid mode: %s", curly(mode))
		warn(p, "Try '%s --help' for more information.", p.Name)
		return 1
	}
	status := 0
	set := func(i vfs.Info, name string) {
		m, _ := parseMode(mode, octal(i.Mode), i.Mode.IsDir())
		if i.Mode.IsDir() && mode[0] >= '0' && mode[0] <= '7' && len(mode) < 5 {
			m |= octal(i.Mode) & 0o6000
		}
		was := octal(i.Mode)
		var err error
		if attrsOf(p.Sys, i.Path)&(attrImmutable|attrAppend) != 0 {
			err = syscall.EPERM
		}
		if err == nil && (m != was || p.User.UID != 0) {
			err = p.FS.Chmod(i.Path, fromOctal(m))
		}
		if err != nil {
			status = 1
			if !f.has("f") {
				errf(p, "changing permissions of %s: %s", quote(name), errno(err))
			}
			return
		}
		show := func(m uint32) string { return fmt.Sprintf("%04o (%s)", m, modeString(fromOctal(m))[1:]) }
		switch {
		case m != was && f.has("v", "c"):
			_, _ = fmt.Fprintf(p.Stdout, "mode of %s changed from %s to %s\n", quote(name), show(was), show(m))
		case f.has("v"):
			_, _ = fmt.Fprintf(p.Stdout, "mode of %s retained as %s\n", quote(name), show(m))
		}
	}
	forEach(ctx, p, files, f.has("R"), func(i vfs.Info, name string, err error) {
		if err != nil {
			status = 1
			if !f.has("f") {
				errf(p, "cannot access %s: %s", quote(name), errno(err))
			}
			return
		}
		set(i, name)
	})
	return status
}

// forEach calls f for each file, and for everything under the directories when rec is set. Links found on the way
// down are left alone.
func forEach(ctx context.Context, p *shell.Proc, names []string, rec bool, f func(i vfs.Info, name string, err error)) {
	for _, n := range names {
		i, err := p.FS.Stat(p.Path(n))
		if err != nil || !rec || !i.Mode.IsDir() {
			f(i, n, err)
			continue
		}
		root := i.Path
		walk(ctx, p.FS, root, func(i vfs.Info, depth int) bool {
			if i.Mode&fs.ModeSymlink == 0 && (depth == 0 || !pseudo(i.Path)) {
				f(i, strings.TrimSuffix(n, "/")+strings.TrimPrefix(i.Path, root), nil)
			}
			return true
		})
	}
}

func chown(ctx context.Context, p *shell.Proc) int { return owner(ctx, p, false) }
func chgrp(ctx context.Context, p *shell.Proc) int { return owner(ctx, p, true) }

func owner(ctx context.Context, p *shell.Proc, group bool) int {
	f, st := parse(p, "R,recursive v,verbose c,changes f,silent,quiet h,no-dereference H L P ,dereference ,reference: ,from: ,preserve-root ,no-preserve-root", 1)
	if f == nil {
		return st
	}
	uid, gid := -1, -1
	files := f.args
	if ref := f.get("reference", ""); ref != "" {
		i, err := p.FS.Stat(p.Path(ref))
		if err != nil {
			return errf(p, "failed to get attributes of %s: %s", quote(ref), errno(err))
		}
		gid = i.GID
		if !group {
			uid = i.UID
		}
	} else {
		if !operands(p, f, 2, -1) {
			return 1
		}
		spec := files[0]
		files = files[1:]
		u, g, has := strings.Cut(spec, ":")
		if group {
			u, g, has = "", spec, true
		} else if !has && strings.Contains(spec, ".") && lookupID(p, "/etc/passwd", spec) < 0 {
			u, g, has = strings.Cut(spec, ".")
		}
		if u != "" {
			if uid = lookupID(p, "/etc/passwd", u); uid < 0 {
				return errf(p, "invalid user: %s", curly(spec))
			}
			if has && g == "" {
				for _, l := range colonFile(p, "/etc/passwd") {
					if l[0] == u {
						gid, _ = strconv.Atoi(field(l, 3))
					}
				}
			}
		}
		if g != "" {
			if gid = lookupID(p, "/etc/group", g); gid < 0 {
				return errf(p, "invalid group: %s", curly(spec))
			}
		}
	}
	status := 0
	forEach(ctx, p, files, f.has("R"), func(i vfs.Info, name string, err error) {
		if err != nil {
			status = 1
			if !f.has("f") {
				errf(p, "cannot access %s: %s", quote(name), errno(err))
			}
			return
		}
		if attrsOf(p.Sys, i.Path)&(attrImmutable|attrAppend) != 0 {
			err = syscall.EPERM
		} else if (uid >= 0 && uid != i.UID) || (gid >= 0 && gid != i.GID) {
			err = p.FS.Chown(i.Path, uid, gid)
		}
		if err != nil {
			status = 1
			if !f.has("f") {
				what := "ownership"
				if group {
					what = "group"
				}
				errf(p, "changing %s of %s: %s", what, quote(name), errno(err))
			}
		}
	})
	return status
}

// lookupID finds a user or group by name or number, or returns -1.
func lookupID(p *shell.Proc, file, name string) int {
	for _, l := range colonFile(p, file) {
		if l[0] == name {
			if n, err := strconv.Atoi(field(l, 2)); err == nil {
				return n
			}
		}
	}
	if n, err := strconv.Atoi(name); err == nil && n >= 0 {
		return n
	}
	if name == "root" {
		return 0
	}
	return -1
}

func readlink(_ context.Context, p *shell.Proc) int {
	f, st := parse(p, "f,canonicalize e,canonicalize-existing m,canonicalize-missing n,no-newline q,quiet s,silent v,verbose z,zero", 1)
	if f == nil {
		return st
	}
	if !operands(p, f, 1, -1) {
		return 1
	}
	status := 0
	o := stdout(p)
	defer o.flush()
	for _, n := range f.args {
		full := p.Path(n)
		var s string
		var err error
		switch {
		case full == "/proc/self/exe":
			s = selfExe(p)
		case full == "/proc/self/cwd":
			s = p.Dir
		case f.has("f", "e", "m"):
			s, err = canonical(p, full, f.last("f", "e", "m"))
		default:
			var i vfs.Info
			if i, err = p.FS.Lstat(full); err == nil {
				if s = i.Target; i.Mode&fs.ModeSymlink == 0 {
					err = syscall.EINVAL
				}
			}
		}
		if err != nil {
			status = 1
			if f.has("v") {
				o.flush()
				errf(p, "%s: %s", n, errno(err))
			}
			continue
		}
		o.s(s)
		if !f.has("n") || len(f.args) > 1 {
			o.s("\n")
		}
	}
	return status
}

// canonical follows every link. How much may be missing depends on mode: "f" the last component, "m" anything.
func canonical(p *shell.Proc, full, mode string) (string, error) {
	s, err := p.FS.Resolve(full)
	if err == nil || mode == "e" {
		return s, err
	}
	dir := path.Dir(full)
	if mode == "f" && !isDir(p, dir) {
		return "", err
	}
	if dir == full {
		return full, nil
	}
	up, err := canonical(p, dir, mode)
	return path.Join(up, path.Base(full)), err
}

func realpath(_ context.Context, p *shell.Proc) int {
	f, st := parse(p, "e,canonicalize-existing m,canonicalize-missing L,logical P,physical q,quiet s,strip,no-symlinks z,zero ,relative-to: ,relative-base:", 1)
	if f == nil {
		return st
	}
	if !operands(p, f, 1, -1) {
		return 1
	}
	status := 0
	for _, n := range f.args {
		mode := f.last("e", "m")
		if mode == "" {
			mode = "f"
		}
		s, err := p.Path(n), error(nil)
		if !f.has("s") {
			s, err = canonical(p, p.Path(n), mode)
		}
		if err != nil {
			if status = 1; !f.has("q") {
				errf(p, "%s: %s", n, errno(err))
			}
			continue
		}
		if r := f.get("relative-to", ""); r != "" {
			s = relPath(p.Path(r), s)
		}
		_, _ = io.WriteString(p.Stdout, s+"\n")
	}
	return status
}

func basename(_ context.Context, p *shell.Proc) int {
	f, st := parse(p, "+a,multiple s:,suffix z,zero", 1)
	if f == nil {
		return st
	}
	many := f.has("a", "s")
	if !operands(p, f, 1, map[bool]int{true: -1, false: 2}[many]) {
		return 1
	}
	suffix, names := f.get("s", ""), f.args
	if !many && len(names) == 2 {
		suffix, names = names[1], names[:1]
	}
	o := stdout(p)
	defer o.flush()
	for _, n := range names {
		b := path.Base(n)
		if n == "" {
			b = ""
		}
		if b != suffix {
			b = strings.TrimSuffix(b, suffix)
		}
		o.s(b, "\n")
	}
	return 0
}

func dirname(_ context.Context, p *shell.Proc) int {
	f, st := parse(p, "+z,zero", 1)
	if f == nil {
		return st
	}
	if !operands(p, f, 1, -1) {
		return 1
	}
	o := stdout(p)
	defer o.flush()
	for _, n := range f.args {
		s := strings.TrimRight(n, "/")
		switch i := strings.LastIndexByte(s, '/'); {
		case s == "" && n != "":
			s = "/"
		case i < 0:
			s = "."
		default:
			if s = strings.TrimRight(s[:i], "/"); s == "" {
				s = "/"
			}
		}
		o.s(s, "\n")
	}
	return 0
}

func randomName(n int) string {
	const c = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, n)
	for i := range b {
		b[i] = c[rand.IntN(len(c))] //nolint:gosec // a pretend file's name
	}
	return string(b)
}

func mktemp(_ context.Context, p *shell.Proc) int {
	f, st := parse(p, "d,directory u,dry-run q,quiet p?,tmpdir? t ,suffix:", 1)
	if f == nil {
		return st
	}
	args := f.args
	dir := p.Getenv("TMPDIR")
	if f.has("p") {
		if v := f.get("p", ""); v != "" {
			dir = v
		} else if len(args) > 0 && isDir(p, args[0]) { // -p DIR as two words
			dir, args = args[0], args[1:]
		}
	}
	if dir == "" {
		dir = "/tmp"
	}
	if len(args) > 1 {
		errf(p, "too many templates")
		warn(p, "Try '%s --help' for more information.", p.Name)
		return 1
	}
	t := dir + "/tmp.XXXXXXXXXX"
	if len(args) == 1 {
		if t = args[0]; f.has("t", "p") {
			t = dir + "/" + t
		}
	}
	end := strings.LastIndexByte(t, 'X') + 1
	n := 0
	for n < end && t[end-1-n] == 'X' {
		n++
	}
	if n < 3 {
		return errf(p, "too few X's in template %s", curly(t))
	}
	name := t[:end-n] + randomName(min(n, 64)) + t[end:] + f.get("suffix", "")
	if !f.has("u") {
		var err error
		if f.has("d") {
			err = makeDir(p, p.Path(name), 0o700)
		} else {
			err = save(p, name, nil, 0o600, false)
		}
		if err != nil {
			kind := "file"
			if f.has("d") {
				kind = "directory"
			}
			if !f.has("q") {
				errf(p, "failed to create %s via template %s: %s", kind, curly(t), errno(err))
			}
			return 1
		}
	}
	_, _ = io.WriteString(p.Stdout, name+"\n")
	return 0
}

func install(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "b,backup? c C,compare d,directory D g:,group m:,mode o:,owner p,preserve-timestamps s,strip S:,suffix t:,target-directory T,no-target-directory v,verbose Z", 1)
	if f == nil {
		return st
	}
	mode, ok := parseMode(f.get("m", "755"), 0, false)
	if !ok {
		return errf(p, "invalid mode %s", curly(f.get("m", "")))
	}
	uid, gid := -1, -1
	if o := f.get("o", ""); o != "" {
		if uid = lookupID(p, "/etc/passwd", o); uid < 0 {
			return errf(p, "invalid user %s", curly(o))
		}
	}
	if g := f.get("g", ""); g != "" {
		if gid = lookupID(p, "/etc/group", g); gid < 0 {
			return errf(p, "invalid group %s", curly(g))
		}
	}
	finish := func(full string) {
		_ = p.FS.Chmod(full, fromOctal(mode))
		if uid >= 0 || gid >= 0 {
			_ = p.FS.Chown(full, uid, gid)
		}
	}
	status := 0
	if f.has("d") {
		for _, d := range f.args {
			if err := p.FS.MkdirAll(p.Path(d), 0o755); err != nil {
				status = errf(p, "cannot create directory %s: %s", curly(d), errno(err))
				continue
			}
			finish(p.Path(d))
			if f.has("v") {
				_, _ = fmt.Fprintf(p.Stdout, "%s: creating directory %s\n", p.Name, quote(d))
			}
		}
		return status
	}
	if f.has("D") {
		d := f.get("t", "")
		if d == "" && len(f.args) > 1 {
			d = path.Dir(p.Path(f.args[len(f.args)-1]))
		}
		if d != "" {
			_ = p.FS.MkdirAll(p.Path(d), 0o755)
		}
	}
	srcs, dest, dir, ok := target(p, f)
	if !ok {
		return 1
	}
	for _, s := range srcs {
		i, err := p.FS.Stat(p.Path(s))
		if err != nil {
			status = errf(p, "cannot stat %s: %s", quote(s), errno(err))
			continue
		}
		if i.Mode.IsDir() {
			status = errf(p, "omitting directory %s", quote(s))
			continue
		}
		d := into(dest, s, dir)
		b, err := readAll(ctx, p, s, i)
		if err == nil {
			err = save(p, d, b, 0o600, false)
		}
		if err != nil {
			status = errf(p, "cannot create regular file %s: %s", quote(d), errno(err))
			continue
		}
		finish(p.Path(d))
		if f.has("v") {
			_, _ = fmt.Fprintf(p.Stdout, "%s -> %s\n", quote(s), quote(d))
		}
	}
	return status
}

func truncate(_ context.Context, p *shell.Proc) int {
	f, st := parse(p, "s:,size c,no-create o,io-blocks r:,reference", 1)
	if f == nil {
		return st
	}
	v := f.get("s", "")
	if v == "" && !f.has("r") {
		errf(p, "you must specify either '--size' or '--reference'")
		warn(p, "Try '%s --help' for more information.", p.Name)
		return 1
	}
	if !operands(p, f, 1, -1) {
		return 1
	}
	op := byte(0)
	if v != "" && strings.IndexByte("+-<>", v[0]) >= 0 {
		op, v = v[0], v[1:]
	}
	n, ok := size(v)
	if ref := f.get("r", ""); ref != "" {
		i, err := p.FS.Stat(p.Path(ref))
		if err != nil {
			return errf(p, "cannot stat %s: %s", quote(ref), errno(err))
		}
		n, ok = i.Len(), true
	}
	if !ok {
		return errf(p, "Invalid number: %s", curly(f.get("s", "")))
	}
	status := 0
	for _, name := range f.args {
		b, err := p.FS.ReadFile(p.Path(name))
		if err != nil && (f.has("c") || !isNotExist(err)) {
			if !f.has("c") {
				status = errf(p, "cannot open %s for writing: %s", quote(name), errno(err))
			}
			continue
		}
		want := n
		switch op {
		case '+':
			want += int64(len(b))
		case '-':
			want = int64(len(b)) - n
		case '<':
			want = min(n, int64(len(b)))
		case '>':
			want = max(n, int64(len(b)))
		}
		if want = max(want, 0); want > maxSlurp {
			status = errf(p, "failed to truncate %s at %d bytes: No space left on device", quote(name), want)
			continue
		}
		c := make([]byte, want)
		copy(c, b)
		if err := save(p, name, c, 0o644, false); err != nil {
			status = errf(p, "cannot open %s for writing: %s", quote(name), errno(err))
		}
	}
	return status
}

func shred(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "f,force n:,iterations s:,size u ,remove? v,verbose x,exact z,zero ,random-source:", 1)
	if f == nil {
		return st
	}
	if !operands(p, f, 1, -1) {
		return 1
	}
	status := 0
	for _, n := range f.args {
		i, err := p.FS.Stat(p.Path(n))
		if err != nil {
			status = errf(p, "%s: failed to open for writing: %s", n, errno(err))
			continue
		}
		if !i.Mode.IsRegular() {
			status = errf(p, "%s: invalid file type", n)
			continue
		}
		b := make([]byte, len(i.Data))
		if !f.has("z") {
			_, _ = noise().Read(b)
		}
		if err := save(p, n, b, 0o600, false); err != nil {
			status = errf(p, "%s: failed to open for writing: %s", n, errno(err))
			continue
		}
		p.Sleep(ctx, 20*time.Millisecond)
		if f.has("u", "remove") {
			_ = p.FS.Remove(p.Path(n))
		}
	}
	return status
}

func syncCmd(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "d,data f,file-system", 1)
	if f == nil {
		return st
	}
	p.Sleep(ctx, 15*time.Millisecond)
	for _, n := range f.args {
		if _, err := p.FS.Stat(p.Path(n)); err != nil {
			return errf(p, "error opening %s: %s", quote(n), errno(err))
		}
	}
	return 0
}
