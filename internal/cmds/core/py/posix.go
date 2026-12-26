package py

import (
	"io/fs"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/the-it-dept/honeypot/internal/cmds/core/unix"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// This file is the module posix, from which the library's os takes its functions.

var (
	statNames = []string{"st_mode", "st_ino", "st_dev", "st_nlink", "st_uid", "st_gid", "st_size", "_atime", "_mtime", "_ctime", "st_atime", "st_mtime", "st_ctime", "st_atime_ns", "st_mtime_ns", "st_ctime_ns", "st_blksize", "st_blocks", "st_rdev"}
	statT     = func() *Type {
		c := structSeq("os.stat_result", 10, statNames...)
		c.def("__repr__", "", func(t *Thread, a []Value) Value {
			l := a[0].(*Object).val.(*Tuple).l
			s := make([]string, 10)
			for i := range s {
				s[i] = t.cat(t.replaced(statNames[i], "_", "", map[bool]int{true: 0, false: 1}[i < 7]), "=", t.repr(l[i]))
				if i > 6 {
					s[i] = t.cat("st_", s[i])
				}
			}
			return t.cat("os.stat_result(", t.joinedBy(s, ", "), ")")
		}).whole = true
		return c
	}()
	unameT    = structSeq("posix.uname_result", 5, "sysname", "nodename", "release", "version", "machine")
	termSizeT = structSeq("os.terminal_size", 2, "columns", "lines")
	timesT    = structSeq("posix.times_result", 5, "user", "system", "children_user", "children_system", "elapsed")
	vfsNames  = []string{"f_bsize", "f_frsize", "f_blocks", "f_bfree", "f_bavail", "f_files", "f_ffree", "f_favail", "f_flag", "f_namemax", "f_fsid"}
	vfsT      = structSeq("os.statvfs_result", 10, vfsNames...)
	waitidT   = structSeq("posix.waitid_result", 5, "si_pid", "si_uid", "si_signo", "si_status", "si_code")
	schedT    = structSeq("posix.sched_param", 1, "sched_priority")
	dirEntryT = newType("posix.DirEntry")
	scandirT  = newType("posix.ScandirIterator")
)

func nanos(t time.Time) int64 { return t.UnixNano() }

// kindOnly reports whether the library asks only of what kind a file is, for os.path.isdir and the like. What that says
// goes no further, and to make a file for its size would take a while.
func (t *Thread) kindOnly() bool {
	if t.frame == nil {
		return false
	}
	c := t.frame.code
	return c.src != nil && c.src.frozen && strings.Contains(c.src.name, "genericpath") && slices.Contains([]string{"exists", "isfile", "isdir", "islink"}, c.name)
}

func (t *Thread) statOf(i vfs.Info) Value {
	if i.Size == vfs.Measured && t.kindOnly() {
		n := *i.Node
		n.Size, n.Gen = 0, nil
		i.Node = &n
	}
	dev, rdev := unix.Device(i)
	links := 1
	if i.Path != "" {
		links = t.in.os.Sh.FS.Links(i)
	}
	l := []Value{int64(unix.ModeBits(i.Mode)), int64(i.Ino), dev, int64(links), int64(i.UID), int64(i.GID), i.Len()}
	at := []time.Time{i.Accessed(), i.MTime, i.Changed()}
	for _, x := range at {
		l = t.push(l, x.Unix())
	}
	for _, x := range at {
		l = t.push(l, float64(x.Unix())+float64(x.Nanosecond())*1e-9)
	}
	for _, x := range at {
		l = t.push(l, nanos(x))
	}
	return statT.seq(statNames, 10, append(l, int64(4096), i.Blocks(), rdev)...)
}

// pathArg is a path given to a function of os: text, or a descriptor where that will do.
func (t *Thread) pathArg(v Value, dirFD Value) (p string, fd int) {
	if n := t.intOf(v); n != nil {
		fd = int(t.index(n))
		return t.in.os.PathOf(fd), fd
	}
	p = t.diskPath(v)
	if dirFD != nil && dirFD != None && !strings.HasPrefix(p, "/") {
		dir := t.in.os.PathOf(int(t.index(dirFD)))
		if dir == "" {
			t.throw(osError(9, v))
		}
		return dir + "/" + p, -1
	}
	if p == "" {
		t.throw(osError(2, v))
	}
	return t.in.os.Path(p), -1
}

type dirEntry struct {
	info  vfs.Info
	dir   string
	bytes bool
}

func (*dirEntry) pyType() *Type { return dirEntryT }

func (d *dirEntry) text(t *Thread, s string) Value {
	if d.bytes {
		return Bytes(s)
	}
	return t.decode(s, "utf-8", "surrogateescape")
}

func (d *dirEntry) path() string {
	if d.dir == "" {
		return d.info.Name
	}
	return strings.TrimSuffix(d.dir, "/") + "/" + d.info.Name
}

func (t *Thread) environ() *Dict {
	d := NewDict()
	for _, kv := range t.in.os.Sh.Environ() {
		if k, v, ok := strings.Cut(kv, "="); ok && k != "" {
			t.set(d, Bytes(k), Bytes(v))
		}
	}
	return d
}

// envList is a mapping as KEY=value.
func (t *Thread) envList(v Value) []string {
	var out []string
	t.eachItem(v, func(k, x Value) {
		out = push(t, out, t.cat(t.osText(k), "=", t.osText(x)))
	})
	return out
}

func (t *Thread) args(v Value, what string) []string {
	switch v.(type) {
	case *List, *Tuple:
	default:
		t.raise(TypeError, "%s", what)
	}
	var out []string
	for _, x := range t.list(v) {
		out = push(t, out, t.osText(x))
	}
	return out
}

// kids hides nothing: a status as wait(2) has it.
func waitStatus(status, sig int) int64 {
	if sig != 0 {
		return int64(sig)
	}
	return int64(status) << 8
}

// started tells of a command that has ended, once it is waited for.
func (t *Thread) ended(pid, status, sig int) {
	if a, ok := t.in.begun[pid]; ok {
		delete(t.in.begun, pid)
		if t.in.Started != nil {
			if sig != 0 {
				status = 128 + sig
			}
			t.in.Started(a, status)
		}
	}
}

// Unwaited tells of the commands that were started and that nobody has waited for by the end of a cell: they run on, or
// the cell broke off before it looked.
func (in *Interp) Unwaited() {
	for _, pid := range slices.Sorted(maps.Keys(in.begun)) {
		if in.Started != nil {
			in.Started(in.begun[pid], 0)
		}
	}
	in.begun = nil
}

func (t *Thread) wait(pid int, flags int64) (int, int64) {
	var got, st, sig int
	var err error
	for {
		if flags&1 != 0 {
			got, st, sig, err = t.in.os.Wait(pid, true)
		} else {
			t.away(func() { got, st, sig, err = t.in.os.Wait(pid, false) })
		}
		if err != syscall.EINTR { //nolint:errorlint // not wrapped
			break
		}
		t.runSignals()
	}
	t.check(err)
	if got > 0 {
		t.ended(got, st, sig)
	}
	return got, waitStatus(st, sig)
}

// become is exec: another program goes on in place of this one.
func (t *Thread) become(file string, argv []string, env []string) {
	t.sync()
	os := t.in.os
	fds := os.Inherited()
	var pid int
	pid, err := os.Start(unix.Program{File: file, Argv: argv, Env: env, Fds: fds})
	t.check(err, file)
	t.in.begunAs(pid, argv)
	var st, sig int
	t.away(func() { _, st, sig, _ = os.Wait(pid, false) })
	t.ended(pid, st, sig)
	if sig != 0 {
		st = 128 + sig
	}
	panic(&exit{status: st, now: true})
}

func (in *Interp) begunAs(pid int, argv []string) {
	if in.begun == nil {
		in.begun = map[int][]string{}
	}
	in.begun[pid] = argv
}

func (t *Thread) envNow() []string {
	m := t.module("posix")
	if x, ok := t.in.modules.Str("os"); ok {
		if v := t.attr(x, "environb"); v != nil {
			return t.envList(v)
		}
		if v := t.attr(x, "environ"); v != nil {
			return t.envList(v)
		}
	}
	return t.envList(t.getattr(m, "environ"))
}

func secs(v Value, t *Thread) time.Time {
	f := t.float(v)
	return time.Unix(int64(f), int64((f-float64(int64(f)))*1e9))
}

func init() {
	c := dirEntryT
	c.attr("name", func(t *Thread, v Value) Value { d := v.(*dirEntry); return d.text(t, d.info.Name) })
	c.attr("path", func(t *Thread, v Value) Value { d := v.(*dirEntry); return d.text(t, d.path()) })
	c.def("__fspath__", "", func(t *Thread, a []Value) Value { d := a[0].(*dirEntry); return d.text(t, d.path()) })
	c.def("__repr__", "", func(t *Thread, a []Value) Value {
		d := a[0].(*dirEntry)
		return t.cat("<DirEntry ", t.repr(d.text(t, d.info.Name)), ">")
	})
	c.def("inode", "", func(_ *Thread, a []Value) Value { return int64(a[0].(*dirEntry).info.Ino) })
	c.def("is_junction", "", func(*Thread, []Value) Value { return false })
	c.def("is_symlink", "", func(_ *Thread, a []Value) Value { return a[0].(*dirEntry).info.Mode&fs.ModeSymlink != 0 })
	follow := func(t *Thread, a []Value) (vfs.Info, error) {
		d := a[0].(*dirEntry)
		if d.info.Mode&fs.ModeSymlink == 0 || a[1] != nil && !t.truth(a[1]) {
			return d.info, nil
		}
		return t.in.os.FS().Stat(d.info.Path)
	}
	c.def("is_dir", "*, follow_symlinks=", func(t *Thread, a []Value) Value {
		i, err := follow(t, a)
		return err == nil && i.Mode.IsDir()
	})
	c.def("is_file", "*, follow_symlinks=", func(t *Thread, a []Value) Value {
		i, err := follow(t, a)
		return err == nil && i.Mode.IsRegular()
	})
	c.def("stat", "*, follow_symlinks=", func(t *Thread, a []Value) Value {
		i, err := follow(t, a)
		if err == nil && i.Path != "" {
			i, err = t.in.os.FS().Lstat(i.Path)
		}
		t.check(err, a[0].(*dirEntry).text(t, a[0].(*dirEntry).path()))
		return t.statOf(i)
	})
	iterator(scandirT)
	scandirT.def("close", "", func(_ *Thread, a []Value) Value {
		a[0].(*Iter).next = func(*Thread) (Value, bool) { return nil, false }
		return None
	})
	scandirT.def("__enter__", "", func(_ *Thread, a []Value) Value { return a[0] })
	scandirT.def("__exit__", "*args", func(t *Thread, a []Value) Value { return t.method(a[0], "close") })

	m := library("posix", func(t *Thread, d *Dict) { d.SetStr("environ", t.environ()) })
	m.ints(posixInts)
	m.set("error", OSError)
	for _, c := range []*Type{statT, unameT, termSizeT, timesT, vfsT, waitidT, schedT, dirEntryT} {
		m.set(c.name, c)
	}
	have := &List{}
	for s := range strings.FieldsSeq("HAVE_FACCESSAT HAVE_FCHDIR HAVE_FCHMOD HAVE_FCHMODAT HAVE_FCHOWN HAVE_FCHOWNAT HAVE_FDOPENDIR HAVE_FEXECVE HAVE_FPATHCONF HAVE_FSTATAT HAVE_FSTATVFS HAVE_FTRUNCATE HAVE_FUTIMENS HAVE_LINKAT HAVE_LCHOWN HAVE_LSTAT HAVE_LUTIMES HAVE_MEMFD_CREATE HAVE_MKDIRAT HAVE_MKFIFOAT HAVE_MKNODAT HAVE_OPENAT HAVE_READLINKAT HAVE_RENAMEAT HAVE_SYMLINKAT HAVE_UNLINKAT HAVE_UTIMENSAT") {
		have.l = append(have.l, s)
	}
	m.set("_have_functions", have)

	info := func(t *Thread, v, dir Value, follow bool) (vfs.Info, error) {
		t.sync()
		p, fd := t.pathArg(v, dir)
		if fd >= 0 {
			return t.in.os.Stat(fd)
		}
		if strings.HasPrefix(p, "/proc/self/fd/") || strings.HasPrefix(p, "/dev/fd/") {
			if n, err := strconv.Atoi(path.Base(p)); err == nil && follow {
				return t.in.os.Stat(n)
			}
		}
		if follow {
			return t.in.os.FS().Stat(p)
		}
		return t.in.os.FS().Lstat(p)
	}
	m.fn("stat", "path, *, dir_fd=, follow_symlinks=", func(t *Thread, a []Value) Value {
		i, err := info(t, a[0], a[1], a[2] == nil || t.truth(a[2]))
		t.check(err, a[0])
		return t.statOf(i)
	})
	m.fn("lstat", "path, *, dir_fd=", func(t *Thread, a []Value) Value {
		i, err := info(t, a[0], a[1], false)
		t.check(err, a[0])
		return t.statOf(i)
	})
	m.fn("fstat", "fd", func(t *Thread, a []Value) Value {
		t.sync()
		i, err := t.in.os.Stat(int(t.index(a[0])))
		t.check(err)
		return t.statOf(i)
	})
	m.fn("access", "path, mode, *, dir_fd=, effective_ids=, follow_symlinks=", func(t *Thread, a []Value) Value {
		t.sync()
		p, _ := t.pathArg(a[0], a[2])
		mode := t.index(a[1])
		f := t.in.os.FS()
		i, err := f.Stat(p)
		if err != nil {
			return false
		}
		if mode&2 != 0 && f.MayWrite(p, false) != nil && (!i.Mode.IsDir() || t.in.os.Sh.User.UID != 0) {
			if !i.Mode.IsDir() || !mayPut(t, i) {
				return false
			}
		}
		if mode&1 != 0 && !i.Mode.IsDir() && !f.CanExec(p) {
			return false
		}
		if mode&4 != 0 {
			if i.Mode.IsDir() {
				_, err = f.ReadDir(p)
			} else if i.Mode.IsRegular() {
				err = f.MayRead(p)
			}
			return err == nil
		}
		return true
	})
	m.fn("listdir", "path=", func(t *Thread, a []Value) Value {
		t.sync()
		if a[0] == nil || a[0] == None {
			a[0] = "."
		}
		p, _ := t.pathArg(a[0], nil)
		l, err := t.in.os.FS().ReadDir(p)
		t.check(err, a[0])
		_, raw := a[0].(Bytes)
		out := &List{}
		for _, i := range l {
			out.l = t.push(out.l, (&dirEntry{bytes: raw}).text(t, i.Name))
			t.step(1)
		}
		return out
	})
	m.fn("scandir", "path=", func(t *Thread, a []Value) Value {
		t.sync()
		if a[0] == nil || a[0] == None {
			a[0] = "."
		}
		p, fd := t.pathArg(a[0], nil)
		l, err := t.in.os.FS().ReadDir(p)
		t.check(err, a[0])
		dir := ""
		if fd < 0 {
			dir = t.diskPath(a[0])
		}
		_, raw := a[0].(Bytes)
		n := 0
		return newIter(scandirT, nil, func(*Thread) (Value, bool) {
			if n >= len(l) {
				return nil, false
			}
			n++
			t.charge(256)
			return &dirEntry{info: l[n-1], dir: dir, bytes: raw}, true
		})
	})
	m.fn("getcwd", "", func(t *Thread, _ []Value) Value { return t.decode(t.in.os.Getcwd(), "utf-8", "surrogateescape") })
	m.fn("getcwdb", "", func(t *Thread, _ []Value) Value { return Bytes(t.in.os.Getcwd()) })
	m.fn("chdir", "path", func(t *Thread, a []Value) Value {
		p, _ := t.pathArg(a[0], nil)
		t.check(t.in.os.Chdir(p), a[0])
		return None
	})
	m.fn("fchdir", "fd", func(t *Thread, a []Value) Value {
		t.check(t.in.os.Chdir(t.in.os.PathOf(int(t.index(a[0])))))
		return None
	})

	// What changes files.
	change := func(name, par string, f func(t *Thread, fsys *vfs.FS, p string, a []Value) error) {
		m.fn(name, par, func(t *Thread, a []Value) Value {
			t.sync()
			var dir Value
			for i, s := range newSpec(par).names {
				if s == "dir_fd" || s == "dst_dir_fd" && name == "symlink" {
					dir = a[i]
				}
			}
			p, _ := t.pathArg(a[0], dir)
			t.check(f(t, t.in.os.FS(), p, a), a[0])
			return None
		})
	}
	mode := func(t *Thread, v Value, def int64) fs.FileMode {
		if v != nil {
			def = t.index(v)
		}
		return t.in.os.Mode(unix.FileMode(def))
	}
	change("mkdir", "path, mode=, *, dir_fd=", func(t *Thread, f *vfs.FS, p string, a []Value) error { return f.Mkdir(p, mode(t, a[1], 0o777)) })
	change("rmdir", "path, *, dir_fd=", func(_ *Thread, f *vfs.FS, p string, _ []Value) error {
		if i, err := f.Lstat(p); err != nil {
			return err
		} else if !i.Mode.IsDir() {
			return syscall.ENOTDIR
		}
		return f.Remove(p)
	})
	for _, s := range []string{"unlink", "remove"} {
		change(s, "path, *, dir_fd=", func(_ *Thread, f *vfs.FS, p string, _ []Value) error {
			if i, err := f.Lstat(p); err != nil {
				return err
			} else if i.Mode.IsDir() {
				return syscall.EISDIR
			}
			return f.Remove(p)
		})
	}
	change("chmod", "path, mode, *, dir_fd=, follow_symlinks=", func(t *Thread, f *vfs.FS, p string, a []Value) error { return f.Chmod(p, unix.FileMode(t.index(a[1]))) })
	change("fchmod", "fd, mode", func(t *Thread, f *vfs.FS, p string, a []Value) error { return f.Chmod(p, unix.FileMode(t.index(a[1]))) })
	ids := func(t *Thread, a []Value) (int, int) { return int(t.index(a[1])), int(t.index(a[2])) }
	own := func(name, par string) {
		change(name, par, func(t *Thread, f *vfs.FS, p string, a []Value) error {
			u, g := ids(t, a)
			if name == "lchown" || len(a) > 4 && a[4] != nil && !t.truth(a[4]) {
				return f.Lchown(p, u, g)
			}
			return f.Chown(p, u, g)
		})
	}
	own("chown", "path, uid, gid, *, dir_fd=, follow_symlinks=")
	own("lchown", "path, uid, gid")
	own("fchown", "fd, uid, gid")
	change("truncate", "path, length", func(t *Thread, f *vfs.FS, p string, a []Value) error {
		if _, err := f.Stat(p); err != nil {
			return err
		}
		return f.Truncate(p, t.index(a[1]), false, 0o644)
	})
	m.fn("ftruncate", "fd, length, /", func(t *Thread, a []Value) Value {
		t.check(t.in.os.Truncate(int(t.index(a[0])), t.index(a[1])))
		return None
	})
	change("mkfifo", "path, mode=, *, dir_fd=", func(t *Thread, f *vfs.FS, p string, a []Value) error {
		return f.Mknod(p, fs.ModeNamedPipe|mode(t, a[1], 0o666), 0, 0)
	})
	change("mknod", "path, mode=, device=, *, dir_fd=", func(t *Thread, f *vfs.FS, p string, a []Value) error {
		bits, dev := int64(0o600), int64(0)
		if a[1] != nil {
			bits = t.index(a[1])
		}
		if a[2] != nil {
			dev = t.index(a[2])
		}
		k := map[int64]fs.FileMode{0o10000: fs.ModeNamedPipe, 0o20000: fs.ModeDevice | fs.ModeCharDevice, 0o60000: fs.ModeDevice}[bits&0o170000]
		if k == 0 {
			return f.WriteFile(p, nil, t.in.os.Mode(unix.FileMode(bits)))
		}
		return f.Mknod(p, k|t.in.os.Mode(unix.FileMode(bits)), int(dev>>8&0xfff), int(dev&0xff|dev>>12&0xfff00))
	})
	change("chroot", "path", func(t *Thread, f *vfs.FS, p string, _ []Value) error {
		if t.in.os.Sh.User.UID != 0 {
			return syscall.EPERM
		}
		if i, err := f.Stat(p); err != nil {
			return err
		} else if !i.Mode.IsDir() {
			return syscall.ENOTDIR
		}
		t.unknown("os.chroot")
		return nil
	})
	change("utime", "path, times=, *, ns=, dir_fd=, follow_symlinks=", func(t *Thread, f *vfs.FS, p string, a []Value) error {
		at, mt := t.in.Now(), t.in.Now()
		if a[1] != nil && a[1] != None {
			l := t.list(a[1])
			if len(l) != 2 {
				t.raise(TypeError, "utime: 'times' must be either a tuple of two ints or None")
			}
			at, mt = secs(l[0], t), secs(l[1], t)
		} else if a[2] != nil && a[2] != None {
			l := t.list(a[2])
			if len(l) != 2 {
				t.raise(TypeError, "utime: 'ns' must be a tuple of two ints")
			}
			at, mt = time.Unix(0, t.index(l[0])), time.Unix(0, t.index(l[1]))
		}
		return f.SetTimes(p, at, mt, a[4] == nil || t.truth(a[4]))
	})
	two := func(name, par string, f func(t *Thread, fsys *vfs.FS, from, to string) error) {
		m.fn(name, par, func(t *Thread, a []Value) Value {
			t.sync()
			from, _ := t.pathArg(a[0], a[2])
			to, _ := t.pathArg(a[1], a[3])
			t.check(f(t, t.in.os.FS(), from, to), a[0], a[1])
			return None
		})
	}
	for _, s := range []string{"rename", "replace"} {
		two(s, "src, dst, *, src_dir_fd=, dst_dir_fd=", func(_ *Thread, f *vfs.FS, from, to string) error { return f.Rename(from, to) })
	}
	two("link", "src, dst, *, src_dir_fd=, dst_dir_fd=, follow_symlinks=", func(_ *Thread, f *vfs.FS, from, to string) error { return f.Link(from, to) })
	m.fn("symlink", "src, dst, target_is_directory=, *, dir_fd=", func(t *Thread, a []Value) Value {
		t.sync()
		to, _ := t.pathArg(a[1], a[3])
		t.check(t.in.os.FS().Symlink(t.diskPath(a[0]), to), a[0], a[1])
		return None
	})
	m.fn("readlink", "path, *, dir_fd=", func(t *Thread, a []Value) Value {
		p, _ := t.pathArg(a[0], a[1])
		i, err := t.in.os.FS().Lstat(p)
		if err == nil && i.Mode&fs.ModeSymlink == 0 {
			err = syscall.EINVAL
		}
		t.check(err, a[0])
		if p == "/proc/self" {
			return strconv.Itoa(t.in.os.Sh.PID)
		}
		_, raw := a[0].(Bytes)
		return (&dirEntry{bytes: raw}).text(t, i.Target)
	})
	m.fn("sync", "", func(t *Thread, _ []Value) Value { t.sync(); return None })
	m.fn("statvfs", "path", func(t *Thread, a []Value) Value {
		p, _ := t.pathArg(a[0], nil)
		_, err := t.in.os.FS().Stat(p)
		t.check(err, a[0])
		return t.room(p)
	})
	m.fn("fstatvfs", "fd", func(t *Thread, a []Value) Value { return t.room(t.in.os.PathOf(int(t.index(a[0])))) })
	for _, s := range []string{"getxattr", "setxattr", "removexattr"} {
		m.fn(s, "path, attribute, value=, flags=, *, follow_symlinks=", func(t *Thread, a []Value) Value {
			_, err := info(t, a[0], nil, true)
			t.check(err, a[0])
			if s == "setxattr" {
				return None
			}
			t.throw(osError(61, a[0]))
			return nil
		})
	}
	m.fn("listxattr", "path=, *, follow_symlinks=", func(t *Thread, a []Value) Value {
		if a[0] != nil && a[0] != None {
			_, err := info(t, a[0], nil, true)
			t.check(err, a[0])
		}
		return &List{}
	})

	// Descriptors.
	m.fn("open", "path, flags, mode=, *, dir_fd=", func(t *Thread, a []Value) Value {
		t.sync()
		p, _ := t.pathArg(a[0], a[3])
		bits := int64(0o777)
		if a[2] != nil {
			bits = t.index(a[2])
		}
		var fd int
		var err error
		flags := int(t.indexQuiet(a[1]))
		t.away(func() { fd, err = t.in.os.Open(p, flags, unix.FileMode(bits)) })
		t.check(err, a[0])
		return int64(fd)
	})
	file := func(fd Value, t *Thread) *fileIO { return &fileIO{fd: int(t.index(fd)), r: true, w: true, keep: true} }
	m.fn("read", "fd, length, /", func(t *Thread, a []Value) Value {
		n := t.index(a[1])
		if n < 0 {
			t.throw(osError(22))
		}
		b := file(a[0], t).read(t, int(min(n, 1<<20)))
		if b == nil {
			t.throw(osError(11))
		}
		return Bytes(t.copied(b))
	})
	m.fn("write", "fd, data, /", func(t *Thread, a []Value) Value {
		b := t.bytesOf(a[1])
		return int64(file(a[0], t).write(t, b))
	})
	m.fn("readv", "fd, buffers, /", func(t *Thread, a []Value) Value {
		n := 0
		for _, x := range t.list(a[1]) {
			to := t.writable(x)
			k := to.put(file(a[0], t).read(t, len(to.b)))
			if n += k; k < len(to.b) {
				break
			}
		}
		return int64(n)
	})
	m.fn("writev", "fd, buffers, /", func(t *Thread, a []Value) Value {
		n := 0
		for _, x := range t.list(a[1]) {
			n += file(a[0], t).write(t, t.bytesOf(x))
		}
		return int64(n)
	})
	at := func(t *Thread, fd Value, off int64, f func()) {
		o := t.in.os
		n := int(t.index(fd))
		was, err := o.Seek(n, 0, 1)
		t.check(err)
		_, err = o.Seek(n, off, 0)
		t.check(err)
		defer func() { _, _ = o.Seek(n, was, 0) }()
		f()
	}
	m.fn("pread", "fd, length, offset, /", func(t *Thread, a []Value) Value {
		var b []byte
		at(t, a[0], t.index(a[2]), func() { b = file(a[0], t).read(t, int(min(t.index(a[1]), 1<<20))) })
		return Bytes(t.copied(b))
	})
	m.fn("pwrite", "fd, buffer, offset, /", func(t *Thread, a []Value) Value {
		n := 0
		at(t, a[0], t.index(a[2]), func() { n = file(a[0], t).write(t, t.bytesOf(a[1])) })
		return int64(n)
	})
	m.fn("close", "fd", func(t *Thread, a []Value) Value { t.check(t.in.os.Close(int(t.index(a[0])))); return None })
	m.fn("closerange", "fd_low, fd_high, /", func(t *Thread, a []Value) Value {
		lo, hi := int(t.index(a[0])), int(t.index(a[1]))
		for _, fd := range t.in.os.Fds() {
			if fd >= lo && fd < hi {
				_ = t.in.os.Close(fd)
			}
		}
		return None
	})
	m.fn("lseek", "fd, position, whence, /", func(t *Thread, a []Value) Value {
		n, err := t.in.os.Seek(int(t.index(a[0])), t.index(a[1]), int(t.index(a[2])))
		t.check(err)
		return n
	})
	m.fn("dup", "fd, /", func(t *Thread, a []Value) Value {
		n, err := t.in.os.Dup(int(t.index(a[0])), 0)
		t.check(err)
		return int64(n)
	})
	m.fn("dup2", "fd, fd2, inheritable=", func(t *Thread, a []Value) Value {
		t.check(t.in.os.Dup2(int(t.index(a[0])), int(t.index(a[1])), a[2] == nil || t.truth(a[2])))
		return a[1]
	})
	pipe := func(t *Thread, _ []Value) Value {
		r, w, err := t.in.os.Pipe()
		t.check(err)
		return NewTuple(int64(r), int64(w))
	}
	m.fn("pipe", "", pipe)
	m.fn("pipe2", "flags, /", pipe)
	m.fn("isatty", "fd, /", func(t *Thread, a []Value) Value { return t.in.os.Isatty(int(t.index(a[0]))) })
	m.fn("fsync", "fd", func(t *Thread, a []Value) Value {
		fd := t.index(a[0])
		if t.intOf(a[0]) == nil {
			fd = t.index(t.method(a[0], "fileno"))
		}
		t.check(t.in.os.Sync(int(fd)))
		return None
	})
	m.set("fdatasync", first2(m.d.Str("fsync")))
	m.fn("get_inheritable", "fd, /", func(t *Thread, a []Value) Value { return t.in.os.Kept(int(t.index(a[0]))) })
	m.fn("set_inheritable", "fd, inheritable, /", func(t *Thread, a []Value) Value {
		t.in.os.Keep(int(t.index(a[0])), t.truth(a[1]))
		return None
	})
	m.fn("get_blocking", "fd, /", func(t *Thread, a []Value) Value {
		f, err := t.in.os.File(int(t.index(a[0])))
		t.check(err)
		return f.Mode()&unix.ONonblock == 0
	})
	m.fn("set_blocking", "fd, blocking, /", func(t *Thread, a []Value) Value {
		t.check(t.in.os.Block(int(t.index(a[0])), t.truth(a[1])))
		return None
	})
	// splice is for files that nobody can hold: the copy is made of the same pieces, after as long as a disk takes.
	splice := func(t *Thread, to, from Value, n int64) (moved int64, ok bool) {
		var err error
		if moved, ok, err = t.in.os.Splice(int(t.index(to)), int(t.index(from)), n); !ok {
			return 0, false
		}
		t.check(err)
		for d := time.Duration(moved) / 2; d > 0; d -= time.Minute { // two bytes in a nanosecond
			t.away(func() { t.in.os.Sh.Sleep(t.in.os.Ctx, min(d, time.Minute)) })
			t.step(1)
		}
		return moved, true
	}
	m.fn("sendfile", "out_fd, in_fd, offset, count", func(t *Thread, a []Value) Value {
		var b []byte
		if a[2] != None {
			n, ok := int64(0), false
			at(t, a[1], t.index(a[2]), func() { n, ok = splice(t, a[0], a[1], t.index(a[3])) })
			if ok {
				return n
			}
		} else if n, ok := splice(t, a[0], a[1], t.index(a[3])); ok {
			return n
		}
		n := int(min(t.index(a[3]), 1<<20))
		if a[2] == None {
			b = file(a[1], t).read(t, n)
		} else {
			at(t, a[1], t.index(a[2]), func() { b = file(a[1], t).read(t, n) })
		}
		return int64(file(a[0], t).write(t, b))
	})
	m.fn("copy_file_range", "src, dst, count, offset_src=, offset_dst=", func(t *Thread, a []Value) Value {
		if n, ok := splice(t, a[1], a[0], t.index(a[2])); ok {
			return n
		}
		return int64(file(a[1], t).write(t, file(a[0], t).read(t, int(min(t.index(a[2]), 1<<20)))))
	})
	m.fn("posix_fallocate", "fd, offset, length, /", func(t *Thread, a []Value) Value {
		fd, end := int(t.index(a[0])), t.index(a[1])+t.index(a[2])
		i, err := t.in.os.Stat(fd)
		t.check(err)
		if i.Len() < end {
			t.check(t.in.os.Truncate(fd, end))
		}
		return None
	})
	m.fn("posix_fadvise", "fd, offset, length, advice, /", func(*Thread, []Value) Value { return None })
	m.fn("memfd_create", "name, flags=", func(t *Thread, a []Value) Value {
		p := t.cat("/dev/shm/.memfd-", strconv.FormatInt(t.address(&List{}), 36))
		fd, err := t.in.os.Open(p, unix.ORdwr|unix.OCreat, 0o777)
		t.check(err)
		t.unknown(t.cat("os.memfd_create(", t.repr(a[0]), ")"))
		return int64(fd)
	})
	m.fn("get_terminal_size", "fd=, /", func(t *Thread, a []Value) Value {
		fd := 1
		if a[0] != nil {
			fd = int(t.index(a[0]))
		}
		if _, err := t.in.os.File(fd); err != nil {
			t.check(err)
		}
		if !t.in.os.Isatty(fd) {
			t.throw(osError(25))
		}
		cols, rows := t.in.os.Sh.Size()
		return termSizeT.record(int64(cols), int64(rows))
	})
	m.fn("ttyname", "fd, /", func(t *Thread, a []Value) Value {
		if !t.in.os.Isatty(int(t.index(a[0]))) {
			t.throw(osError(25))
		}
		if name := t.in.os.TTYName(int(t.index(a[0]))); name != "" {
			return name
		}
		return "/dev/" + t.in.os.Sh.TTY
	})
	m.fn("ctermid", "", func(*Thread, []Value) Value { return "/dev/tty" })
	m.fn("device_encoding", "fd", func(t *Thread, a []Value) Value {
		if t.in.os.Isatty(int(t.index(a[0]))) {
			return "UTF-8"
		}
		return None
	})
	m.fn("openpty", "", func(t *Thread, _ []Value) Value {
		a, b, err := t.in.os.Pty()
		t.check(err)
		return NewTuple(int64(a), int64(b))
	})
	m.fn("login_tty", "fd, /", func(t *Thread, a []Value) Value {
		for i := range 3 {
			t.check(t.in.os.Dup2(int(t.index(a[0])), i, true))
		}
		return None
	})

	// Who and where.
	num := func(name string, f func(t *Thread) int64) {
		m.fn(name, "", func(t *Thread, _ []Value) Value { return f(t) })
	}
	num("getpid", func(t *Thread) int64 { return int64(t.in.os.Sh.PID) })
	num("getppid", func(t *Thread) int64 { return int64(t.in.os.Parent()) })
	num("getpgrp", func(t *Thread) int64 { n, _ := t.in.os.Group(0); return int64(n) })
	for _, s := range []string{"getuid", "geteuid"} {
		num(s, func(t *Thread) int64 { return int64(t.in.os.Sh.User.UID) })
	}
	for _, s := range []string{"getgid", "getegid"} {
		num(s, func(t *Thread) int64 { return int64(t.in.os.Sh.User.GID) })
	}
	num("cpu_count", func(t *Thread) int64 { return int64(t.cpus()) })
	m.fn("getresuid", "", func(t *Thread, _ []Value) Value {
		u := int64(t.in.os.Sh.User.UID)
		return NewTuple(u, u, u)
	})
	m.fn("getresgid", "", func(t *Thread, _ []Value) Value {
		u := int64(t.in.os.Sh.User.GID)
		return NewTuple(u, u, u)
	})
	groups := func(t *Thread, u string, gid int) Value {
		l := NewList(int64(gid))
		b, _ := t.fileText("/etc/group")
		for line := range strings.Lines(b) {
			f := t.parts(strings.TrimSpace(line), ":", -1)
			if n, err := strconv.ParseInt(f[min(2, len(f)-1)], 10, 32); err == nil && len(f) == 4 && slices.Contains(t.parts(f[3], ",", -1), u) {
				l.l = t.push(l.l, n)
			}
		}
		return l
	}
	m.fn("getgroups", "", func(t *Thread, _ []Value) Value { u := t.in.os.Sh.User; return groups(t, u.Name, u.GID) })
	m.fn("getgrouplist", "user, group, /", func(t *Thread, a []Value) Value { return groups(t, t.str(a[0]), int(t.index(a[1]))) })
	m.fn("setgroups", "groups, /", func(t *Thread, _ []Value) Value {
		if t.in.os.Sh.User.UID != 0 {
			t.throw(osError(1))
		}
		return None
	})
	m.fn("initgroups", "username, gid, /", func(t *Thread, a []Value) Value { return t.call(first2(m.d.Str("setgroups")), a[:1], nil) })
	for name, n := range map[string]int{"setuid": 1, "seteuid": 1, "setreuid": 2, "setresuid": 3, "setgid": 1, "setegid": 1, "setregid": 2, "setresgid": 3} {
		m.fn(name, "id, id, id"[:4*n-2]+", /", func(t *Thread, a []Value) Value {
			want := int(t.index(a[min(1, len(a)-1)]))
			if strings.HasSuffix(name, "uid") {
				t.check(t.in.os.SetUser(want, -1))
			} else {
				t.check(t.in.os.SetUser(-1, want))
			}
			return None
		})
	}
	m.fn("getlogin", "", func(t *Thread, _ []Value) Value {
		if t.in.os.Sh.TTY == "" {
			t.throw(osError(6))
		}
		return t.in.os.Sh.User.Name
	})
	m.fn("getpgid", "pid", func(t *Thread, a []Value) Value {
		n, err := t.in.os.Group(int(t.index(a[0])))
		t.check(err)
		return int64(n)
	})
	m.fn("getsid", "pid, /", func(t *Thread, a []Value) Value { return int64(t.in.os.Parent()) })
	m.fn("setsid", "", func(t *Thread, _ []Value) Value { t.check(t.in.os.Setsid()); return None })
	m.fn("setpgid", "pid, pgrp, /", func(t *Thread, a []Value) Value {
		t.check(t.in.os.SetGroup(int(t.index(a[0])), int(t.index(a[1]))))
		return None
	})
	m.fn("setpgrp", "", func(t *Thread, _ []Value) Value { t.check(t.in.os.SetGroup(0, 0)); return None })
	m.fn("tcgetpgrp", "fd, /", func(t *Thread, a []Value) Value { n, _ := t.in.os.Group(0); return int64(n) })
	m.fn("tcsetpgrp", "fd, pgid, /", func(*Thread, []Value) Value { return None })
	m.fn("getpriority", "which, who", func(*Thread, []Value) Value { return int64(0) })
	m.fn("setpriority", "which, who, priority", func(*Thread, []Value) Value { return None })
	m.fn("nice", "increment, /", func(t *Thread, a []Value) Value {
		if t.index(a[0]) < 0 && t.in.os.Sh.User.UID != 0 {
			t.throw(osError(1))
		}
		t.in.nice = min(max(t.in.nice+t.index(a[0]), -20), 19)
		return t.in.nice
	})
	m.fn("umask", "mask, /", func(t *Thread, a []Value) Value { return int64(t.in.os.Umask(fs.FileMode(t.index(a[0])))) })
	m.fn("uname", "", func(t *Thread, _ []Value) Value {
		l := make([]Value, 5)
		for i := range l {
			l[i] = t.in.Kernel[i]
		}
		return unameT.record(l...)
	})
	m.fn("getloadavg", "", func(t *Thread, _ []Value) Value {
		b, _ := t.fileText("/proc/loadavg")
		f := push(t, t.fields(b), "0", "0", "0")
		l := &Tuple{}
		for _, s := range f[:3] {
			x, _ := strconv.ParseFloat(s, 64)
			l.l = t.push(l.l, x)
		}
		return l
	})
	m.fn("times", "", func(t *Thread, _ []Value) Value {
		used := t.cpuTime().Seconds()
		return timesT.record(float64(int(used*80))/100, float64(int(used*20))/100, 0.0, 0.0, float64(int(t.in.Up().Seconds()*100))/100)
	})
	m.fn("sched_getaffinity", "pid, /", func(t *Thread, _ []Value) Value {
		s := &Set{}
		for i := range t.cpus() {
			t.add(s, int64(i))
		}
		return s
	})
	m.fn("sched_setaffinity", "pid, mask, /", func(*Thread, []Value) Value { return None })
	m.fn("sched_yield", "", func(t *Thread, _ []Value) Value { t.away(func() {}); return None })
	m.fn("sched_getscheduler", "pid, /", func(*Thread, []Value) Value { return int64(0) })
	m.fn("sched_get_priority_max", "policy", func(_ *Thread, a []Value) Value {
		return map[bool]int64{true: 99}[a[0] == int64(1) || a[0] == int64(2)]
	})
	m.fn("sched_get_priority_min", "policy", func(_ *Thread, a []Value) Value { return map[bool]int64{true: 1}[a[0] == int64(1) || a[0] == int64(2)] })
	conf := map[string]int64{"SC_ARG_MAX": 0, "SC_CHILD_MAX": 1, "SC_CLK_TCK": 2, "SC_NGROUPS_MAX": 3, "SC_OPEN_MAX": 4, "SC_JOB_CONTROL": 7, "SC_SAVED_IDS": 8, "SC_VERSION": 29, "SC_PAGESIZE": 30, "SC_PAGE_SIZE": 30, "SC_IOV_MAX": 60, "SC_NPROCESSORS_CONF": 83, "SC_NPROCESSORS_ONLN": 84, "SC_PHYS_PAGES": 85, "SC_AVPHYS_PAGES": 86, "SC_HOST_NAME_MAX": 180, "SC_GETPW_R_SIZE_MAX": 70, "SC_GETGR_R_SIZE_MAX": 69, "SC_SEM_NSEMS_MAX": 32}
	names := NewDict()
	for _, k := range slices.Sorted(maps.Keys(conf)) {
		names.SetStr(k, conf[k])
	}
	m.set("sysconf_names", names)
	m.fn("sysconf", "name, /", func(t *Thread, a []Value) Value {
		n, _ := a[0].(int64)
		if s, is := a[0].(string); is {
			ok := false
			if n, ok = conf[s]; !ok {
				t.raise(ValueError, "unrecognized configuration name")
			}
		}
		switch n {
		case 0:
			return int64(2097152)
		case 1:
			return int64(4127252)
		case 2:
			return int64(100)
		case 3:
			return int64(65536)
		case 4:
			return int64(1024)
		case 29:
			return int64(200809)
		case 30:
			return int64(4096)
		case 60, 69, 70:
			return int64(1024)
		case 83, 84:
			return int64(t.cpus())
		case 85:
			return t.meminfo("MemTotal") / 4
		case 86:
			return t.meminfo("MemFree") / 4
		case 180:
			return int64(64)
		case 7, 8:
			return int64(1)
		}
		return int64(-1)
	})
	m.set("confstr_names", dictOfPairs("CS_PATH", int64(0), "CS_GNU_LIBC_VERSION", int64(2), "CS_GNU_LIBPTHREAD_VERSION", int64(3)))
	m.set("pathconf_names", NewDict())
	const glibc = "2.39"
	m.fn("confstr", "name, /", func(t *Thread, a []Value) Value {
		texts := map[string]string{"CS_PATH": "/bin:/usr/bin", "CS_GNU_LIBC_VERSION": "glibc " + glibc, "CS_GNU_LIBPTHREAD_VERSION": "NPTL " + glibc}
		name, ok := base(a[0]).(string)
		if !ok {
			name = []string{"CS_PATH", "", "CS_GNU_LIBC_VERSION", "CS_GNU_LIBPTHREAD_VERSION", ""}[min(uint64(t.index(a[0])), 4)]
		}
		s, known := texts[name]
		if !known && ok {
			t.raise(ValueError, "unrecognized configuration name")
		} else if !known {
			return None
		}
		return s
	})
	m.fn("pathconf", "path, name", func(*Thread, []Value) Value { return int64(255) })
	m.fn("fpathconf", "fd, name, /", func(*Thread, []Value) Value { return int64(255) })
	m.fn("strerror", "code, /", func(t *Thread, a []Value) Value { return strerror(t.index(a[0])) })
	m.fn("urandom", "size, /", func(t *Thread, a []Value) Value {
		n := t.index(a[0])
		if n < 0 {
			t.raise(ValueError, "negative argument not allowed")
		}
		t.sized(int(min(n, 1<<40)))
		b := t.zeros(int(min(n, maxOne+1)))
		unix.Random(b)
		return Bytes(t.copied(b))
	})
	m.fn("getrandom", "size, flags=", func(t *Thread, a []Value) Value { return t.call(first2(m.d.Str("urandom")), a[:1], nil) })
	m.fn("fspath", "path", func(t *Thread, a []Value) Value {
		switch base(a[0]).(type) {
		case string, Bytes:
			return a[0]
		}
		if f := t.special(a[0], "__fspath__"); f != nil {
			r := t.callSpecial(f, a[0])
			switch base(r).(type) {
			case string, Bytes:
				return r
			}
			t.raise(TypeError, "expected %s.__fspath__() to return str or bytes, not %s", t.typeName(a[0]), t.typeName(r))
		}
		t.raise(TypeError, "expected str, bytes or os.PathLike object, not %s", t.typeName(a[0]))
		return nil
	})
	m.fn("_path_normpath", "path", func(t *Thread, a []Value) Value {
		_, raw := base(a[0]).(Bytes)
		s := t.osText(a[0])
		out := path.Clean(s)
		if s == "" {
			out = "."
		} else if strings.HasPrefix(s, "//") && !strings.HasPrefix(s, "///") {
			out = t.cat("/", out)
		}
		return (&dirEntry{bytes: raw}).text(t, out)
	})
	m.fn("putenv", "name, value, /", func(*Thread, []Value) Value { return None })
	m.fn("unsetenv", "name, /", func(*Thread, []Value) Value { return None })
	m.fn("major", "device, /", func(t *Thread, a []Value) Value { return t.index(a[0]) >> 8 & 0xfff })
	m.fn("minor", "device, /", func(t *Thread, a []Value) Value { n := t.index(a[0]); return n&0xff | n>>12&0xfff00 })
	m.fn("makedev", "major, minor, /", func(t *Thread, a []Value) Value { return unix.MakeDev(t.index(a[0]), t.index(a[1])) })

	// Processes.
	m.fn("_exit", "status", func(t *Thread, a []Value) Value { panic(&exit{status: int(uint8(t.index(a[0]))), now: true}) })
	m.fn("abort", "", func(t *Thread, _ []Value) Value {
		_ = t.in.os.Kill(0, 6)
		t.away(func() { t.in.os.Sleep(time.Second) })
		panic(&exit{status: 134, now: true})
	})
	m.fn("fork", "", func(t *Thread, _ []Value) Value {
		return t.fork(func(*Thread) Value { return int64(0) })
	})
	m.fn("forkpty", "", func(t *Thread, _ []Value) Value {
		a, b, err := t.in.os.Pty()
		t.check(err)
		pid := t.fork(func(t *Thread) Value {
			for i := range 3 {
				_ = t.in.os.Dup2(b, i, true)
			}
			_, _ = t.in.os.Close(a), t.in.os.Close(b)
			return NewTuple(int64(0), int64(-1))
		})
		_ = t.in.os.Close(b)
		return NewTuple(pid, int64(a))
	})
	m.fn("register_at_fork", "*, before=, after_in_child=, after_in_parent=", func(t *Thread, a []Value) Value {
		t.in.atFork = append(t.in.atFork, [3]Value{a[0], a[1], a[2]})
		return None
	})
	m.fn("system", "command", func(t *Thread, a []Value) Value {
		cmd := t.osText(a[0])
		t.sync()
		argv := []string{"sh", "-c", cmd}
		pid, err := t.in.os.Start(unix.Program{File: "/bin/sh", Argv: argv, Env: t.envNow(), Fds: t.in.os.Inherited()})
		t.check(err)
		t.in.begunAs(pid, argv)
		_, st := t.wait(pid, 0)
		return st
	})
	execv := func(t *Thread, a []Value, env []string) Value {
		file := t.diskPath(a[0])
		argv := t.args(a[1], "execv() arg 2 must be a tuple or list")
		if len(argv) == 0 {
			t.raise(ValueError, "execv() arg 2 must not be empty")
		}
		if _, err := t.in.os.Find(t.in.os.Path(file), nil); err != nil {
			t.check(err)
		}
		t.become(t.in.os.Path(file), argv, env)
		return nil
	}
	m.fn("execv", "path, argv, /", func(t *Thread, a []Value) Value { return execv(t, a, t.envNow()) })
	m.fn("execve", "path, argv, env", func(t *Thread, a []Value) Value { return execv(t, a, t.envList(a[2])) })
	m.fn("wait", "", func(t *Thread, _ []Value) Value { p, s := t.wait(-1, 0); return NewTuple(int64(p), s) })
	m.fn("waitpid", "pid, options, /", func(t *Thread, a []Value) Value {
		p, s := t.wait(int(t.index(a[0])), t.index(a[1]))
		return NewTuple(int64(p), s)
	})
	for _, s := range []string{"wait3", "wait4"} {
		par := map[string]string{"wait3": "options", "wait4": "pid, options"}[s]
		m.fn(s, par, func(t *Thread, a []Value) Value {
			pid := -1
			if s == "wait4" {
				pid = int(t.index(a[0]))
			}
			p, st := t.wait(pid, t.index(a[len(a)-1]))
			return NewTuple(int64(p), st, t.usage(0.001))
		})
	}
	m.fn("waitstatus_to_exitcode", "status", func(t *Thread, a []Value) Value {
		n := t.index(a[0])
		if n&0x7f != 0 {
			return -(n & 0x7f)
		}
		return n >> 8 & 0xff
	})
	for name, f := range map[string]func(n int64) Value{
		"WIFEXITED": func(n int64) Value { return n&0x7f == 0 }, "WEXITSTATUS": func(n int64) Value { return n >> 8 & 0xff }, "WIFSIGNALED": func(n int64) Value { return n&0x7f != 0 && n&0x7f != 0x7f }, "WTERMSIG": func(n int64) Value { return n & 0x7f },
		"WIFSTOPPED": func(n int64) Value { return n&0xff == 0x7f }, "WSTOPSIG": func(n int64) Value { return n >> 8 & 0xff }, "WCOREDUMP": func(n int64) Value { return n&0x80 != 0 }, "WIFCONTINUED": func(n int64) Value { return n == 0xffff },
	} {
		m.fn(name, "status", func(t *Thread, a []Value) Value { return f(t.index(a[0])) })
	}
	m.fn("kill", "pid, signal, /", func(t *Thread, a []Value) Value {
		pid, sig := int(t.index(a[0])), int(t.index(a[1]))
		t.check(t.in.os.Kill(pid, sig))
		if pid == t.in.os.Sh.PID {
			t.stopped()
			t.runSignals()
		}
		return None
	})
	m.fn("killpg", "pgid, signal, /", func(t *Thread, a []Value) Value {
		t.check(t.in.os.Kill(-int(t.index(a[0])), int(t.index(a[1]))))
		return None
	})
	spawn := func(search bool) func(t *Thread, a []Value) Value {
		return func(t *Thread, a []Value) Value {
			file := t.diskPath(a[0])
			if !search {
				file = t.in.os.Path(file)
			}
			t.sync()
			fds := t.in.os.Inherited()
			if a[3] != nil && a[3] != None {
				for _, x := range t.list(a[3]) {
					l := t.list(x)
					switch to := int(t.index(l[1])); t.index(l[0]) {
					case 1:
						delete(fds, to)
					case 2:
						fds[int(t.index(l[2]))] = to
					default:
						fd, err := t.in.os.Open(t.diskPath(l[2]), int(t.index(l[3])), unix.FileMode(t.index(l[4])))
						t.check(err, l[2])
						defer func() { _ = t.in.os.Close(fd) }()
						fds[to] = fd
					}
				}
			}
			argv := t.args(a[1], "posix_spawn: argv must be a tuple or list")
			pid, err := t.in.os.Start(unix.Program{File: file, Argv: argv, Env: t.envList(a[2]), Fds: fds})
			t.check(err, a[0])
			t.in.begunAs(pid, argv)
			return int64(pid)
		}
	}
	m.fn("posix_spawn", "path, argv, env, /, *, file_actions=, setpgroup=, resetids=, setsid=, setsigmask=, setsigdef=, scheduler=", spawn(false))
	m.fn("posix_spawnp", "path, argv, env, /, *, file_actions=, setpgroup=, resetids=, setsid=, setsigmask=, setsigdef=, scheduler=", spawn(true))
	m.fn("unshare", "flags", func(t *Thread, a []Value) Value {
		if t.in.os.Sh.User.UID != 0 && t.index(a[0])&0x10000000 == 0 {
			t.throw(osError(1))
		}
		t.unknown("os.unshare")
		return None
	})
	m.fn("setns", "fd, nstype=", func(t *Thread, _ []Value) Value {
		if t.in.os.Sh.User.UID != 0 {
			t.throw(osError(1))
		}
		t.unknown("os.setns")
		return None
	})

	p := library("_posixsubprocess", nil)
	p.fn("fork_exec", "args, executable_list, close_fds, pass_fds, cwd, env, p2cread, p2cwrite, c2pread, c2pwrite, errread, errwrite, errpipe_read, errpipe_write, restore_signals, start_new_session, process_group, gid, extra_groups, uid, umask, preexec_fn, allow_vfork, /", func(t *Thread, a []Value) Value {
		os := t.in.os
		t.sync()
		argv := &List{l: t.list(a[0])}
		args := t.args(argv, "")
		n := func(i int) int { return int(t.index(a[i])) }
		fds := map[int]int{0: 0, 1: 1, 2: 2}
		if !t.truth(a[2]) {
			maps.Copy(fds, os.Inherited())
		}
		for _, x := range t.list(a[3]) {
			if fd := int(t.index(x)); fd != n(13) {
				fds[fd] = fd
			}
		}
		for i, fd := range []int{n(6), n(9), n(11)} {
			if fd >= 0 {
				fds[i] = fd
			}
		}
		env := t.envNow()
		if a[5] != None {
			env = nil
			for _, x := range t.list(a[5]) {
				env = push(t, env, t.copied(t.bytesOf(x)))
			}
		}
		fail := func(err error, where string) {
			_, _ = os.Write(n(13), t.octets(t.sprintf("OSError:%x:%s", errnoOf(err), where)))
		}
		dir := ""
		if a[4] != None {
			dir = t.diskPath(a[4])
			if i, err := os.FS().Stat(os.Path(dir)); err != nil || !i.Mode.IsDir() {
				if err == nil {
					err = syscall.ENOTDIR
				}
				fail(err, "noexec:chdir")
				return int64(os.Ghost())
			}
		}
		group := -1
		if t.truth(a[15]) {
			group = 0
		} else if a[16] != None {
			group = n(16)
		}
		if a[21] != None {
			var o *Object
			if g := os.AsChild(func() { o = t.catch(func() { t.call(a[21], nil, nil) }, ExceptionT) }); g >= 0 {
				group = g
			}
			if o != nil {
				_, _ = os.Write(n(13), []byte("SubprocessError:0:Exception occurred in preexec_fn."))
				return int64(os.Ghost())
			}
		}
		last := error(syscall.ENOENT)
		for _, x := range t.list(a[1]) {
			file := t.diskPath(x)
			if dir != "" && !strings.HasPrefix(file, "/") {
				file = path.Join(os.Path(dir), file)
			}
			if !strings.Contains(file, "/") {
				file = t.cat("./", file)
			}
			pid, err := os.Start(unix.Program{File: file, Argv: args, Env: env, Dir: dir, Fds: fds})
			if err == nil {
				if group >= 0 {
					_ = os.SetGroup(pid, group)
				}
				t.in.begunAs(pid, args)
				return int64(pid)
			}
			if err != syscall.ENOENT && err != syscall.ENOTDIR { //nolint:errorlint // not wrapped
				last = err
				if err != syscall.EACCES { //nolint:errorlint // not wrapped
					break
				}
			}
		}
		fail(last, "")
		return int64(os.Ghost())
	})
}

// mayPut reports whether the program's user may make files in a directory.
func mayPut(t *Thread, i vfs.Info) bool {
	u := t.in.os.Sh.User
	bit := fs.FileMode(2)
	switch {
	case u.UID == 0:
		return true
	case u.UID == i.UID:
		bit = 0o200
	case u.GID == i.GID:
		bit = 0o20
	}
	return i.Mode&bit != 0
}

func (t *Thread) indexQuiet(v Value) int64 { n, _ := base(v).(int64); return n }

// flushStd writes out what sys.stdout or stderr hold.
func (t *Thread) flushStd(fd int) {
	if x, ok := t.in.stdio[fd].(*textIO); ok && fd > 0 && !x.isClosed(t) {
		x.flush(t)
	}
}

func (t *Thread) cpus() int {
	if t.in.cpus == 0 {
		b, _ := t.fileText("/proc/cpuinfo")
		t.in.cpus = max(1, t.countOf(b, "processor\t"))
	}
	return t.in.cpus
}

// meminfo reads a line of /proc/meminfo, in KiB.
func (t *Thread) meminfo(name string) int64 {
	b, _ := t.fileText("/proc/meminfo")
	for l := range strings.Lines(b) {
		if v, ok := strings.CutPrefix(l, t.cat(name, ":")); ok {
			n, _ := strconv.ParseInt(strings.TrimSuffix(strings.TrimSpace(v), " kB"), 10, 64)
			return n
		}
	}
	return 0
}

// room is the space of the file system that p is on, as df shows it.
func (t *Thread) room(p string) Value {
	size, free := t.in.os.Space(p)
	return vfsT.seq(vfsNames, 10, int64(4096), int64(4096), size/4096, (free+size/20)/4096, free/4096, size/16384, size/16384-size/400_000, size/16384-size/400_000, int64(4096), int64(255), int64(0x5a3c1d7f))
}

var posixInts = map[string]int64{
	"F_OK": 0, "R_OK": 4, "W_OK": 2, "X_OK": 1, "NGROUPS_MAX": 65536, "TMP_MAX": 238328, "WCONTINUED": 8, "WNOHANG": 1, "WUNTRACED": 2, "O_RDONLY": 0, "O_WRONLY": 1, "O_RDWR": 2, "O_NDELAY": 2048, "O_NONBLOCK": 2048, "O_APPEND": 1024, "O_DSYNC": 4096, "O_RSYNC": 1052672, "O_SYNC": 1052672, "O_NOCTTY": 256, "O_CREAT": 64, "O_EXCL": 128, "O_TRUNC": 512, "O_LARGEFILE": 0, "O_PATH": 2097152, "O_TMPFILE": 4259840, "PRIO_PROCESS": 0, "PRIO_PGRP": 1, "PRIO_USER": 2, "O_CLOEXEC": 524288, "O_ACCMODE": 3, "O_FSYNC": 1052672, "SEEK_HOLE": 4, "SEEK_DATA": 3, "O_ASYNC": 8192, "O_DIRECT": 16384, "O_DIRECTORY": 65536, "O_NOFOLLOW": 131072, "O_NOATIME": 262144,
	"EX_OK": 0, "EX_USAGE": 64, "EX_DATAERR": 65, "EX_NOINPUT": 66, "EX_NOUSER": 67, "EX_NOHOST": 68, "EX_UNAVAILABLE": 69, "EX_SOFTWARE": 70, "EX_OSERR": 71, "EX_OSFILE": 72, "EX_CANTCREAT": 73, "EX_IOERR": 74, "EX_TEMPFAIL": 75, "EX_PROTOCOL": 76, "EX_NOPERM": 77, "EX_CONFIG": 78,
	"ST_RDONLY": 1, "ST_NOSUID": 2, "ST_NODEV": 4, "ST_NOEXEC": 8, "ST_SYNCHRONOUS": 16, "ST_MANDLOCK": 64, "ST_WRITE": 128, "ST_APPEND": 256, "ST_NOATIME": 1024, "ST_NODIRATIME": 2048, "ST_RELATIME": 4096,
	"POSIX_FADV_NORMAL": 0, "POSIX_FADV_SEQUENTIAL": 2, "POSIX_FADV_RANDOM": 1, "POSIX_FADV_NOREUSE": 5, "POSIX_FADV_WILLNEED": 3, "POSIX_FADV_DONTNEED": 4, "P_PID": 1, "P_PGID": 2, "P_ALL": 0, "P_PIDFD": 3, "WEXITED": 4, "WNOWAIT": 16777216, "WSTOPPED": 2, "CLD_EXITED": 1, "CLD_KILLED": 2, "CLD_DUMPED": 3, "CLD_TRAPPED": 4, "CLD_STOPPED": 5, "CLD_CONTINUED": 6, "F_LOCK": 1, "F_TLOCK": 2, "F_ULOCK": 0, "F_TEST": 3,
	"RWF_DSYNC": 2, "RWF_HIPRI": 1, "RWF_SYNC": 4, "RWF_NOWAIT": 8, "RWF_APPEND": 16, "SPLICE_F_MOVE": 1, "SPLICE_F_NONBLOCK": 2, "SPLICE_F_MORE": 4, "POSIX_SPAWN_OPEN": 0, "POSIX_SPAWN_CLOSE": 1, "POSIX_SPAWN_DUP2": 2, "SCHED_OTHER": 0, "SCHED_FIFO": 1, "SCHED_RR": 2, "SCHED_BATCH": 3, "SCHED_IDLE": 5, "SCHED_RESET_ON_FORK": 1073741824,
	"CLONE_FS": 512, "CLONE_FILES": 1024, "CLONE_NEWNS": 131072, "CLONE_NEWCGROUP": 33554432, "CLONE_NEWUTS": 67108864, "CLONE_NEWIPC": 134217728, "CLONE_NEWUSER": 268435456, "CLONE_NEWPID": 536870912, "CLONE_NEWNET": 1073741824, "CLONE_NEWTIME": 128, "CLONE_SYSVSEM": 262144, "CLONE_THREAD": 65536, "CLONE_SIGHAND": 2048, "CLONE_VM": 256,
	"XATTR_CREATE": 1, "XATTR_REPLACE": 2, "XATTR_SIZE_MAX": 65536, "RTLD_LAZY": 1, "RTLD_NOW": 2, "RTLD_GLOBAL": 256, "RTLD_LOCAL": 0, "RTLD_NODELETE": 4096, "RTLD_NOLOAD": 4, "RTLD_DEEPBIND": 8, "GRND_RANDOM": 2, "GRND_NONBLOCK": 1,
	"MFD_CLOEXEC": 1, "MFD_ALLOW_SEALING": 2, "MFD_HUGETLB": 4, "MFD_HUGE_SHIFT": 26, "MFD_HUGE_MASK": 63, "MFD_HUGE_64KB": 1073741824, "MFD_HUGE_512KB": 1275068416, "MFD_HUGE_1MB": 1342177280, "MFD_HUGE_2MB": 1409286144, "MFD_HUGE_8MB": 1543503872, "MFD_HUGE_16MB": 1610612736, "MFD_HUGE_32MB": 1677721600, "MFD_HUGE_256MB": 1879048192, "MFD_HUGE_512MB": 1946157056, "MFD_HUGE_1GB": 2013265920, "MFD_HUGE_2GB": 2080374784, "MFD_HUGE_16GB": 2281701376, "EFD_CLOEXEC": 524288, "EFD_NONBLOCK": 2048, "EFD_SEMAPHORE": 1,
}
