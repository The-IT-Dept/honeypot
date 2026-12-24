package core

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"strconv"
	"strings"
	"syscall"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

func init() {
	bin(cp, "cp")
	bin(mv, "mv")
	bin(rm, "rm")
	bin(rmdir, "rmdir")
	bin(unlink, "unlink")
}

// choice reads an option whose argument is one of a set of words, written "none,off simple,never". It is "" when the
// option is absent or has no argument.
func choice(p *shell.Proc, f *flags, key, what, from string) (string, bool) {
	v := f.get(key, "")
	if v == "" {
		return "", true
	}
	var l [][]string
	for _, w := range strings.Fields(from) {
		l = append(l, strings.Split(w, ","))
	}
	return argMatch(p, what, v, l)
}

// umask is the bits a new file does not get.
func umask(p *shell.Proc) fs.FileMode {
	b, _ := p.FS.ReadFile("/proc/self/status")
	if _, s, ok := strings.Cut(string(b), "Umask:\t"); ok {
		s, _, _ = strings.Cut(s, "\n")
		if n, err := strconv.ParseUint(s, 8, 9); err == nil {
			return fs.FileMode(n)
		}
	}
	return 0o022
}

// target works out where cp, mv, ln and install put things: into a directory, or at a new name.
func target(p *shell.Proc, f *flags) (srcs []string, dest string, dir bool, ok bool) {
	a := f.args
	if len(a) == 0 {
		errf(p, "missing file operand")
		mistake(p, 1)
		return nil, "", false, false
	}
	if f.has("t") {
		t := f.get("t", "")
		if !isDir(p, t) {
			errf(p, "target directory %s: %s", quote(t), missing(p, t, "Not a directory"))
			return nil, "", false, false
		}
		return a, t, true, true
	}
	if len(a) < 2 {
		errf(p, "missing destination file operand after %s", quote(a[0]))
		mistake(p, 1)
		return nil, "", false, false
	}
	if f.has("T") && len(a) > 2 {
		errf(p, "extra operand %s", quote(a[2]))
		mistake(p, 1)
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
	return strings.TrimSuffix(dest, "/") + "/" + strings.TrimPrefix(path.Base(src), "/")
}

func confirm(p *shell.Proc, format string, a ...any) bool {
	_, _ = fmt.Fprintf(p.Stderr, p.Name+": "+format, a...)
	s, err := p.ReadLine()
	return err == nil && s != "" && (s[0] == 'y' || s[0] == 'Y')
}

// backups is how the file a new one replaces is kept.
type backups struct {
	on, numbered, existing bool

	suffix string
}

// backupsOf reads -b, --backup and -S.
func backupsOf(p *shell.Proc, f *flags) (b backups, ok bool) {
	const words = "none,off simple,never existing,nil numbered,t"
	b.suffix = or(f.get("S", p.Getenv("SIMPLE_BACKUP_SUFFIX")), "~")
	if strings.Contains(b.suffix, "/") {
		b.suffix = "~"
	}
	if !f.has("b", "backup", "S") {
		return b, true
	}
	kind, ok := choice(p, f, "backup", "backup type", words)
	if !ok {
		return b, false
	}
	b.on = kind != "none"
	b.numbered, b.existing = kind == "numbered", kind == "existing" || kind == ""
	return b, true
}

// keep moves the file at full aside and returns the name it has now, for messages.
func (b backups) keep(p *shell.Proc, name, full string) (string, error) {
	if !b.on {
		return "", nil
	}
	most := 0
	if b.numbered || b.existing {
		l, _ := p.FS.ReadDir(path.Dir(full))
		for _, i := range l {
			if s, ok := strings.CutPrefix(i.Name, path.Base(full)+".~"); ok {
				if n, err := strconv.Atoi(strings.TrimSuffix(s, "~")); err == nil && strings.HasSuffix(s, "~") {
					most = max(most, n)
				}
			}
		}
	}
	end := b.suffix
	if b.numbered || most > 0 {
		end = fmt.Sprintf(".~%d~", most+1)
	}
	return name + end, p.FS.Rename(full, full+end)
}

// updates reads -n, -u and --update, of which the last counts: whether to replace nothing, or only what is older.
func updates(p *shell.Proc, f *flags) (none, older, ok bool) {
	how, ok := choice(p, f, "update", "--update", "all none older")
	if !ok {
		return false, false, false
	}
	switch f.last("u", "update") {
	case "u":
		how = "older"
	case "update":
		how = or(how, "older")
	}
	return how == "none", how == "older", true
}

func cp(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "a,archive b ,backup? d f,force i,interactive H l,link L,dereference n,no-clobber P,no-dereference p r,recursive R s,symbolic-link S:,suffix t:,target-directory T,no-target-directory u ,update? v,verbose x,one-file-system Z ,context? ,preserve? ,no-preserve: ,parents ,reflink? ,sparse: ,remove-destination ,strip-trailing-slashes ,attributes-only ,copy-contents ,debug", 1)
	if f == nil {
		return st
	}
	c := &copier{ctx: ctx, p: p, f: f, rec: f.has("r", "R", "a"), links: f.has("d", "P", "a") || f.has("r", "R") && !f.has("L", "H"),
		left: maxWalk, made: map[string]bool{}, seen: map[string]bool{}, mask: umask(p), at: "."}
	for _, o := range f.seq {
		switch o.key {
		case "L":
			c.links = false
		case "P", "d", "a":
			c.links = true
		}
	}
	const attrs = "mode timestamps ownership links context xattr all"
	switch f.last("a", "p", "preserve") {
	case "a", "p":
		c.mode, c.times, c.owner = true, true, true
	}
	for _, k := range []string{"preserve", "no-preserve"} {
		if !f.has(k) {
			continue
		}
		for _, w := range strings.Split(or(f.get(k, ""), "mode,ownership,timestamps"), ",") {
			g := &flags{seq: []opt{{k, w}}}
			w, ok := choice(p, g, k, "--"+k, attrs)
			if !ok {
				return 1
			}
			on := k == "preserve"
			c.plain = c.plain || !on && (w == "mode" || w == "all")
			if w == "mode" || w == "all" {
				c.mode = on
			}
			if w == "timestamps" || w == "all" {
				c.times = on
			}
			if w == "ownership" || w == "all" {
				c.owner = on
			}
		}
	}
	var ok bool
	if _, ok = choice(p, f, "reflink", "--reflink", "auto always never"); !ok {
		return 1
	}
	if _, ok = choice(p, f, "sparse", "--sparse", "never auto always"); !ok {
		return 1
	}
	if c.none, c.older, ok = updates(p, f); !ok {
		return 1
	}
	if c.back, ok = backupsOf(p, f); !ok {
		return 1
	}
	if f.has("n") {
		if warn(p, "%s: warning: behavior of -n is non-portable and may change in future; use --update=none instead", p.Name); f.last("i", "n") == "n" {
			c.none = true
		}
	}
	c.ask = f.last("i", "n") == "i"
	srcs, dest, dir, ok := target(p, f)
	if !ok {
		return 1
	}
	if f.has("parents") && !dir {
		errf(p, "with --parents, the destination must be a directory")
		return mistake(p, 1)
	}
	for _, s := range srcs {
		if f.has("strip-trailing-slashes") && len(s) > 1 {
			s = strings.TrimRight(s, "/")
		}
		if f.has("parents") {
			if d := dest + "/" + strings.TrimLeft(s, "/"); c.parents(dest, s) {
				c.top(s, d)
			}
			continue
		}
		d := into(dest, s, dir)
		if b := path.Base(s); dir && b == ".." {
			d = dest
		}
		c.top(s, d)
	}
	return c.status
}

type copier struct {
	ctx context.Context
	p   *shell.Proc
	f   *flags

	rec, links                bool
	mode, times, owner, plain bool // what of a file is kept; plain gives it the mode of a new one
	none, older, ask          bool
	back                      backups
	mask                      fs.FileMode
	made, seen                map[string]bool // what this run copied to and from
	status, left, dep         int
	at                        string // the directory that is copied, as it was named
	root, rootName            string // where it goes
}

func (c *copier) fail(format string, a ...any) { c.status = errf(c.p, format, a...) }

func (c *copier) say(src, dst, backup string) {
	if !c.f.has("v", "debug") {
		return
	}
	if backup != "" {
		backup = " (backup: " + quote(backup) + ")"
	}
	_, _ = fmt.Fprintf(c.p.Stdout, "%s -> %s%s\n", quote(src), quote(dst), backup)
	if c.f.has("debug") {
		_, _ = io.WriteString(c.p.Stdout, "copy offload: yes, reflink: unsupported, sparse detection: no\n")
	}
}

// parents makes the directories of src under dest.
func (c *copier) parents(dest, src string) bool {
	src = strings.TrimRight(src, "/")
	for i := 1; i < len(src); i++ {
		if src[i] != '/' || src[i-1] == '/' {
			continue
		}
		from, to := src[:i], dest+"/"+strings.TrimLeft(src[:i], "/")
		if isDir(c.p, to) {
			continue
		}
		s, err := c.p.FS.Stat(loc(c.p, from))
		if err != nil {
			c.fail("failed to get attributes of %s: %s", quote(from), errno(err))
			return false
		}
		if err := c.p.FS.Mkdir(loc(c.p, to), s.Mode.Perm()&^c.mask); err != nil {
			c.fail("cannot make directory %s: %s", quote(to), errno(err))
			return false
		}
		if c.f.has("v") {
			_, _ = fmt.Fprintf(c.p.Stdout, "%s -> %s\n", from, to)
		}
	}
	return true
}

func (c *copier) top(src, dst string) {
	c.at, c.root, c.rootName = src, "", dst
	c.copy(src, dst)
}

func (c *copier) copy(src, dst string) {
	p := c.p
	if c.left--; c.left < 0 || c.ctx.Err() != nil || c.dep > 128 {
		return
	}
	from, to := loc(p, src), loc(p, dst)
	stat := p.FS.Stat
	if c.links && (c.dep != 0 || !c.f.has("H")) {
		stat = p.FS.Lstat
	}
	i, err := stat(from)
	if err != nil {
		c.fail("cannot stat %s: %s", quote(src), errno(err))
		return
	}
	isDir := i.Mode.IsDir()
	if isDir && !c.rec {
		c.fail("-r not specified; omitting directory %s", quote(src))
		return
	}
	if c.dep == 0 {
		if c.seen[i.Path] {
			warn(p, "%s: warning: source %s %s specified more than once", p.Name, map[bool]string{true: "directory", false: "file"}[isDir], quote(src))
			return
		}
		c.seen[i.Path] = true
	}
	isLink := i.Mode&fs.ModeSymlink != 0
	old, oldErr := p.FS.Stat(to)
	was, wasErr := p.FS.Lstat(to)
	if isLink || c.f.has("l", "s") {
		old, oldErr = was, wasErr
	}
	backup := ""
	switch {
	case oldErr != nil && errors.Is(oldErr, syscall.ENOTDIR) && len(dst) > 0:
		c.fail("cannot stat %s: %s", quote(dst), errno(oldErr))
		return
	case oldErr == nil:
		if same := old.Path == i.Path && (!isDir || c.root != ""); same && !isDir && !c.f.has("remove-destination") {
			c.fail("%s and %s are the same file", quote(src), quote(dst))
			return
		}
		switch {
		case !isDir && (c.none || c.older && !i.MTime.After(old.MTime)):
			return
		case isDir && !old.Mode.IsDir():
			c.fail("cannot overwrite non-directory %s with directory %s", quote(dst), quote(src))
			return
		case !isDir && c.ask && !confirm(p, "overwrite %s? ", quote(dst)):
			c.status = 1
			return
		case !isDir && old.Mode.IsDir():
			c.fail("cannot overwrite directory %s with non-directory", quote(dst))
			return
		case !isDir && c.made[to] && !c.back.on:
			c.fail("will not overwrite just-created %s with %s", quote(dst), quote(src))
			return
		}
		if isDir {
			break
		}
		if c.back.on {
			if backup, err = c.back.keep(p, dst, to); err != nil {
				c.fail("cannot backup %s: %s", quote(dst), errno(err))
				return
			}
			oldErr = syscall.ENOENT
		} else if c.f.has("remove-destination") || c.f.has("f") && c.f.has("s", "l") {
			if err := p.FS.Remove(was.Path); err != nil {
				c.fail("cannot remove %s: %s", quote(dst), errno(err))
				return
			}
			if c.f.has("v") && c.f.has("remove-destination") {
				_, _ = fmt.Fprintf(p.Stdout, "removed %s\n", quote(dst))
			}
			oldErr = syscall.ENOENT
		}
	case wasErr == nil && !isDir:
		if !c.f.has("remove-destination") {
			c.fail("not writing through dangling symlink %s", quote(dst))
			return
		}
		_ = p.FS.Remove(to)
	}
	c.made[to] = true
	switch {
	case isDir:
		c.dir(i, src, dst, to, oldErr != nil)
		return
	case c.f.has("l"):
		if err = p.FS.Link(i.Path, to); err != nil {
			c.fail("cannot create hard link %s to %s: %s", quote(dst), quote(src), errno(err))
			return
		}
	case isLink, c.f.has("s"):
		t := i.Target
		if c.f.has("s") {
			if t = src; !strings.HasPrefix(src, "/") && strings.Contains(strings.TrimPrefix(dst, "./"), "/") {
				c.fail("%s: can make relative symbolic links only in current directory", quoteName(dst))
				return
			}
		}
		if err = syscall.EEXIST; oldErr != nil || isLink && p.FS.Remove(to) == nil {
			err = p.FS.Symlink(t, to)
		}
		if err != nil {
			c.fail("cannot create symbolic link %s%s: %s", quote(dst), map[bool]string{true: " to " + quote(t)}[c.f.has("s")], errno(err))
			return
		}
		if c.owner && p.User.UID == 0 {
			_ = p.FS.Lchown(to, i.UID, i.GID)
		}
	case c.rec && i.Mode&(fs.ModeNamedPipe|fs.ModeSocket|fs.ModeDevice) != 0:
		major, minor := device(i)
		if err := p.FS.Mknod(to, i.Mode&^c.mask, major, minor); err != nil {
			c.fail("cannot create special file %s: %s", quote(dst), errno(err))
			return
		}
	default:
		if !c.file(i, src, dst, to, oldErr != nil) {
			return
		}
	}
	c.say(src, dst, backup)
}

// file copies an ordinary file.
func (c *copier) file(i vfs.Info, src, dst, to string, isNew bool) bool {
	p := c.p
	if _, err := p.FS.Open(i.Path); err != nil {
		c.fail("cannot open %s for reading: %s", quote(src), errno(err))
		return false
	}
	var err error
	switch {
	case isNew && strings.HasSuffix(dst, "/"):
		err = syscall.ENOTDIR
	case c.f.has("attributes-only"):
		if isNew {
			err = save(p, dst, nil, i.Mode.Perm()&^c.mask, false)
		}
	default:
		err = copyFile(c.ctx, p, src, dst, i)
	}
	if err != nil && !isNew && c.f.has("f") && p.FS.Remove(to) == nil {
		err = copyFile(c.ctx, p, src, dst, i)
	}
	if err != nil {
		if errno(err) == "No space left on device" {
			c.fail("error writing %s: %s", quote(dst), errno(err))
		} else {
			c.fail("cannot create regular file %s: %s", quote(dst), errno(err))
		}
		return false
	}
	if isNew && c.plain {
		_ = p.FS.Chmod(to, 0o666&^c.mask)
	}
	c.attrs(i, to)
	return true
}

func (c *copier) dir(i vfs.Info, src, dst, to string, isNew bool) {
	p := c.p
	if isNew {
		if err := p.FS.Mkdir(to, 0o700|i.Mode.Perm()&^c.mask); err != nil {
			c.fail("cannot create directory %s: %s", quote(dst), errno(err))
			return
		}
		c.say(src, dst, "")
	}
	if c.root == "" {
		if c.root = to; !isNew {
			if s, err := p.FS.Resolve(to); err == nil {
				c.root = s
			}
		}
	}
	l, err := p.FS.ReadDir(i.Path)
	if err != nil {
		c.fail("cannot access %s: %s", quote(src), errno(err))
	}
	c.dep++
	for _, k := range l {
		if path.Join(i.Path, k.Name) == c.root {
			c.fail("cannot copy a directory, %s, into itself, %s", quote(c.at), quote(c.rootName))
			continue
		}
		c.copy(strings.TrimSuffix(src, "/")+"/"+k.Name, strings.TrimSuffix(dst, "/")+"/"+k.Name)
	}
	c.dep--
	if isNew && !c.mode {
		_ = p.FS.Chmod(to, i.Mode&^c.mask)
	}
	c.attrs(i, to)
}

func (c *copier) attrs(i vfs.Info, to string) {
	if c.owner && c.p.User.UID == 0 {
		_ = c.p.FS.Chown(to, i.UID, i.GID)
	}
	if c.mode {
		_ = c.p.FS.Chmod(to, i.Mode)
	}
	if c.times {
		_ = c.p.FS.SetTimes(to, i.ATime, i.MTime, true)
	}
}

// copyFile gives dst what src holds.
func copyFile(ctx context.Context, p *shell.Proc, src, dst string, i vfs.Info) error {
	full := loc(p, dst)
	mode := i.Mode.Perm() &^ umask(p)
	if i.Mode.IsRegular() && !strings.HasPrefix(full, "/dev/") && (p.FS.Live != nil || loc(p, src) != "/proc/self/exe") {
		if err := p.FS.Copy(loc(p, src), full, mode); err != nil {
			return err
		}
		noteWrite(p, full)
		return nil
	}
	r, err := openFile(ctx, p, src)
	if err != nil {
		return err
	}
	b, err := slurp(ctx, r)
	if err != nil {
		return err
	}
	return save(p, dst, b, mode, false)
}

func mv(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "b ,backup? f,force i,interactive n,no-clobber S:,suffix t:,target-directory T,no-target-directory u ,update? v,verbose Z,context ,strip-trailing-slashes ,no-copy ,debug", 1)
	if f == nil {
		return st
	}
	none, older, ok := updates(p, f)
	if !ok {
		return 1
	}
	back, ok := backupsOf(p, f)
	if !ok {
		return 1
	}
	srcs, dest, dir, ok := target(p, f)
	if !ok {
		return 1
	}
	status, how := 0, f.last("i", "f", "n")
	made := map[string]bool{}
	for _, s := range srcs {
		if f.has("strip-trailing-slashes") && len(s) > 1 {
			s = strings.TrimRight(s, "/")
		}
		d := into(dest, s, dir)
		from, to := loc(p, s), loc(p, d)
		i, err := p.FS.Lstat(from)
		if err != nil {
			status = errf(p, "cannot stat %s: %s", quote(s), errno(err))
			continue
		}
		isDir, backup := i.Mode.IsDir(), ""
		old, oldErr := p.FS.Lstat(to)
		if errors.Is(oldErr, syscall.ENOTDIR) {
			status = errf(p, "cannot stat %s: %s", quote(d), errno(oldErr))
			continue
		}
		if b := path.Base(s); b == "." || b == ".." || i.Path == "/" {
			status = errf(p, "cannot move %s to %s: Device or resource busy", quote(s), quote(d))
			continue
		}
		if oldErr == nil {
			at := old
			if t, err := p.FS.Stat(to); err == nil && !old.Mode.IsDir() {
				at = t
			}
			if at.Path == i.Path || i.Mode&fs.ModeSymlink != 0 && func() bool { t, err := p.FS.Stat(from); return err == nil && t.Path == old.Path }() {
				if isDir {
					status = errf(p, "cannot move %s to a subdirectory of itself, %s", quote(s), quote(into(d, s, true)))
				} else {
					status = errf(p, "%s and %s are the same file", quote(s), quote(d))
				}
				continue
			}
			switch {
			case none, older && !i.MTime.After(old.MTime):
				continue
			case how == "n":
				status = errf(p, "not replacing %s", quote(d))
				continue
			case how == "i" && !confirm(p, "overwrite %s? ", quote(d)):
				status = 1
				continue
			case how == "" && p.IsTTY(0) && p.User.UID != 0 && old.Mode&fs.ModeSymlink == 0 && p.FS.MayWrite(to, false) != nil && !old.Mode.IsDir() &&
				!confirm(p, "replace %s, overriding mode %04o (%s)? ", quote(d), octal(old.Mode), modeString(old.Mode)[1:]):
				status = 1
				continue
			case isDir && !old.Mode.IsDir():
				status = errf(p, "cannot overwrite non-directory %s with directory %s", quote(d), quote(s))
				continue
			case !isDir && old.Mode.IsDir():
				status = errf(p, "cannot overwrite directory %s with non-directory", quote(d))
				continue
			case made[to] && !back.on:
				status = errf(p, "will not overwrite just-created %s with %s", quote(d), quote(s))
				continue
			}
			if backup, err = back.keep(p, d, to); err != nil {
				status = errf(p, "cannot backup %s: %s", quote(d), errno(err))
				continue
			}
		} else if strings.HasSuffix(d, "/") && !isDir {
			status = errf(p, "cannot move %s to %s: Not a directory", quote(s), quote(d))
			continue
		}
		if strings.HasPrefix(to, i.Path+"/") {
			status = errf(p, "cannot move %s to a subdirectory of itself, %s", quote(s), quote(d))
			continue
		}
		made[to] = true
		far := vfs.Mount(from) != vfs.Mount(to) // another file system, to which the file is copied
		if far && strings.HasPrefix(to, "/proc/") {
			status = errf(p, "cannot create %s %s: No such file or directory", map[bool]string{true: "directory", false: "regular file"}[isDir], quote(d))
			continue
		}
		if err := p.FS.Rename(from, to); err != nil {
			switch {
			case errors.Is(err, syscall.ENOTEMPTY):
				status = errf(p, "cannot overwrite %s: Directory not empty", quote(d))
			case far && !errors.Is(err, syscall.EACCES) && !isDir:
				status = errf(p, "cannot create regular file %s: %s", quote(d), errno(err))
			default:
				status = errf(p, "cannot move %s to %s: %s", quote(s), quote(d), errno(err))
			}
			continue
		}
		noteWrite(p, to)
		if !f.has("v", "debug") {
			continue
		}
		if backup != "" {
			backup = " (backup: " + quote(backup) + ")"
		}
		if !far {
			_, _ = fmt.Fprintf(p.Stdout, "renamed %s -> %s%s\n", quote(s), quote(d), backup)
			continue
		}
		var l, gone []string
		kind := func(m fs.FileMode, name string) string {
			return "removed " + map[bool]string{true: "directory "}[m.IsDir()] + quote(name) + "\n"
		}
		walk(ctx, p.FS, to, func(k vfs.Info, _ int) bool {
			rest := strings.TrimPrefix(k.Path, to)
			verb := "copied "
			if k.Mode.IsDir() {
				verb = "created directory "
				l = append(l, verb+quote(d+rest)+"\n")
			} else {
				l = append(l, verb+quote(s+rest)+" -> "+quote(d+rest)+backup+"\n")
			}
			gone = append(gone, kind(k.Mode, s+rest))
			return len(l) < maxWalk
		})
		o := stdout(p)
		o.s(l...)
		for n := len(gone) - 1; n >= 0; n-- {
			o.s(gone[n])
		}
		o.flush()
	}
	return status
}

func rm(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "f,force i I r,recursive R d,dir v,verbose ,interactive? ,one-file-system ,no-preserve-root ,preserve-root?", 1)
	if f == nil {
		return st
	}
	when, ok := choice(p, f, "interactive", "--interactive", "never,no,none once always,yes")
	if !ok {
		return 1
	}
	switch f.last("f", "i", "I", "interactive") {
	case "f":
		when = "never"
	case "i":
		when = "always"
	case "I":
		when = "once"
	case "interactive":
		when = or(when, "always")
	}
	rec := f.has("r", "R")
	if len(f.args) == 0 {
		if f.has("f") {
			return 0
		}
		operands(p, f, 1, -1)
		return 1
	}
	ask := when == "always"
	status := 0
	fail := func(name string, err error) { status = errf(p, "cannot remove %s: %s", quote(name), errno(err)) }
	left := maxWalk
	var remove func(name string, i vfs.Info, depth int) bool
	remove = func(name string, i vfs.Info, depth int) bool {
		if left--; left < 0 || ctx.Err() != nil || depth > 256 {
			return false
		}
		shut := when == "" && p.IsTTY(0) && p.User.UID != 0 && i.Mode&fs.ModeSymlink == 0 && p.FS.MayWrite(i.Path, false) != nil // it asks about these too
		if shut && i.Mode.IsDir() {
			shut = !p.FS.CanExec(i.Path)
		}
		what := describe(i)
		if shut {
			what = "write-protected " + what
		}
		if i.Mode.IsDir() {
			l, err := p.FS.ReadDir(i.Path)
			if err != nil {
				fail(name, err)
				return false
			}
			if (ask || shut) && len(l) > 0 && !confirm(p, "descend into %s %s? ", what, quote(name)) {
				return false
			}
			all := true
			for _, k := range l {
				all = remove(strings.TrimSuffix(name, "/")+"/"+k.Name, k, depth+1) && all
			}
			if !all && !ask && !shut {
				return false
			}
		}
		if (ask || shut) && !confirm(p, "remove %s %s? ", what, quote(name)) {
			return false
		}
		if err := p.FS.Remove(i.Path); err != nil {
			fail(name, err)
			return false
		}
		if f.has("v") {
			_, _ = io.WriteString(p.Stdout, "removed "+map[bool]string{true: "directory "}[i.Mode.IsDir()]+quote(name)+"\n")
		}
		return true
	}
	if when == "once" && (len(f.args) > 3 || rec) {
		s := map[bool]string{true: "s"}[len(f.args) > 1]
		if rec {
			s += " recursively"
		}
		if !confirm(p, "remove %d argument%s? ", len(f.args), s) {
			return 0
		}
	}
	for _, name := range f.args {
		full := loc(p, name)
		i, err := p.FS.Lstat(full)
		if t := strings.TrimRight(name, "/"); t != name && t != "" { // a link is not the directory it names
			if l, err := p.FS.Lstat(loc(p, t)); err == nil && l.Mode&fs.ModeSymlink != 0 {
				fail(name, syscall.ENOTDIR)
				continue
			}
		}
		if err != nil {
			if !f.has("f") || !isNotExist(err) && !errors.Is(err, syscall.ENOTDIR) {
				fail(name, err)
			}
			continue
		}
		if i.Mode.IsDir() && !rec {
			if !f.has("d") {
				fail(name, syscall.EISDIR)
				continue
			}
			if l, _ := p.FS.ReadDir(full); len(l) > 0 {
				fail(name, syscall.ENOTEMPTY)
				continue
			}
		}
		if b := path.Base(strings.TrimRight(name, "/")); full != "/" && (b == "." || b == "..") || b == ".." {
			status = errf(p, "refusing to remove '.' or '..' directory: skipping %s", quote(name))
			continue
		}
		if full == "/" && !f.has("no-preserve-root") {
			if name == "/" {
				errf(p, "it is dangerous to operate recursively on '/'")
			} else {
				errf(p, "it is dangerous to operate recursively on %s (same as '/')", quote(name))
			}
			status = errf(p, "use --no-preserve-root to override this failsafe")
			continue
		}
		remove(name, i, 0)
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
		for what := ""; ; what = "directory " { // the parents are named as such
			if f.has("v") {
				_, _ = fmt.Fprintf(p.Stdout, "%s: removing directory, %s\n", p.Name, quote(d))
			}
			i, err := p.FS.Lstat(loc(p, d))
			switch b := path.Base(d); {
			case err != nil:
			case !i.Mode.IsDir():
				err = syscall.ENOTDIR
			case i.Path == "/":
				err = syscall.EBUSY
			case b == ".":
				err = syscall.EINVAL
			case b == "..":
				err = syscall.ENOTEMPTY
			default:
				err = p.FS.Remove(loc(p, d))
			}
			if err != nil {
				if !f.has("ignore-fail-on-non-empty") || !errors.Is(err, syscall.ENOTEMPTY) {
					status = errf(p, "failed to remove %s%s: %s", what, quote(d), errno(err))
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

func unlink(_ context.Context, p *shell.Proc) int {
	f, st := parse(p, "", 1)
	if f == nil {
		return st
	}
	if !operands(p, f, 1, 1) {
		return 1
	}
	full := loc(p, f.args[0])
	i, err := p.FS.Lstat(full)
	if err == nil {
		if err = syscall.EISDIR; !i.Mode.IsDir() {
			err = p.FS.Remove(full)
		}
	}
	if err != nil {
		return errf(p, "cannot unlink %s: %s", quote(f.args[0]), errno(err))
	}
	return 0
}
