package vfs

import (
	"errors"
	"io/fs"
	"path"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

// maxSize is the largest file ext4 can hold.
const maxSize = 16<<40 - 4096

// parent checks that an entry may be put at r, where there is none.
func (f *FS) parent(r string) error {
	d := f.get(path.Dir(r))
	switch {
	case d == nil:
		return syscall.ENOENT
	case !d.Mode.IsDir():
		return syscall.ENOTDIR
	case Mount(r) == "/proc":
		return syscall.ENOENT
	case Mount(r) == "/sys":
		return syscall.EACCES
	case d.Attr&Immutable != 0:
		return syscall.EPERM
	case !f.can(d, 3):
		return syscall.EACCES
	}
	return nil
}

// spot is where a new entry p goes: its path, or why it cannot be made.
func (f *FS) spot(p string) (string, error) {
	r, old, err := f.walk(p, false)
	switch {
	case old != nil:
		return r, syscall.EEXIST
	case !errors.Is(err, syscall.ENOENT):
		return r, err
	}
	return r, f.parent(r)
}

// writable says whether n may be opened for writing, or only for appending.
func (f *FS) writable(n *Node, app bool) error {
	switch {
	case n.Mode.IsDir():
		return syscall.EISDIR
	case n.Attr&Immutable != 0 || n.Attr&AppendOnly != 0 && !app:
		return syscall.EPERM
	case !f.can(n, 2):
		return syscall.EACCES
	case n.Mode&fs.ModeSocket != 0:
		return syscall.ENXIO
	}
	return nil
}

// MayWrite is the error that opening p to write to it, or with app to append to it, would give.
func (f *FS) MayWrite(p string, app bool) error {
	defer f.rlock()()
	r, n, err := f.walk(p, true)
	switch {
	case err == nil:
		err = f.writable(n, app)
	case errors.Is(err, syscall.ENOENT):
		err = f.parent(r)
	}
	return perr("open", p, err)
}

// WriteFile creates or replaces a file, keeping an existing one's owner and mode.
func (f *FS) WriteFile(p string, data []byte, mode fs.FileMode) error {
	return f.put(p, mode, false, len(data) > 0, func(n *Node) error {
		n.holds(slices.Clone(data), 0, nil, Made, nil)
		return nil
	})
}

// GiveFile is WriteFile for data that nobody changes any more: it is kept as it is, not copied, unless it is a small part
// of what would be kept with it.
func (f *FS) GiveFile(p string, data []byte, mode fs.FileMode) error {
	if cap(data)-len(data) > len(data)/2 {
		return f.WriteFile(p, data, mode)
	}
	return f.put(p, mode, false, len(data) > 0, func(n *Node) error {
		n.holds(slices.Clip(data), 0, nil, Made, nil)
		return nil
	})
}

// AppendFile adds to the end of a file, creating it if needed.
func (f *FS) AppendFile(p string, data []byte, mode fs.FileMode) error {
	return f.put(p, mode, true, len(data) > 0, func(n *Node) error { return f.extend(n, data) })
}

// Grow adds to a file what a program goes on writing to it, creating the file if it is missing: more says what that is by
// a time, and last when there was last something new. It is made when somebody reads the file. As soon as anybody else
// writes to it, it is an ordinary file with what is in it then.
func (f *FS) Grow(p string, mode fs.FileMode, more func(now time.Time) []byte, last func(now time.Time) time.Time) error {
	return f.put(p, mode, true, true, func(n *Node) error {
		if n.Size != 0 || len(n.Tail()) > 0 || n.Body != nil || len(n.Data) > maxGrown {
			return syscall.EFBIG
		}
		before := n.Data[:len(n.Data):len(n.Data)]
		n.Size = Measured
		n.with(func(m *More) { m.Wrote, m.Weight = last, growing })
		n.Gen = func(now time.Time) []byte { return append(before, more(now)...) }
		return nil
	})
}

// maxGrown is how long a file may be that Grow adds to: all of it is copied for each reader.
const maxGrown = 1 << 20

// growing is about what such a file holds of the program, which is there for as long as the file is.
const growing = 48 << 10

func (f *FS) extend(n *Node, data []byte) error {
	size := n.Len() + int64(len(data))
	if int64(len(n.Data)+len(n.Tail())+len(data)) > f.o.lim.Bytes {
		return syscall.ENOSPC
	}
	switch {
	case size > maxSize:
		return syscall.EFBIG
	case n.Size == 0:
		n.grow(data)
	case size <= maxWhole/2 && n.Rest != Hole:
		n.holds(slices.Concat(whole(n, f.o.mark), data), 0, nil, Made, nil)
	default:
		n.Size = size
		n.with(func(m *More) { m.Tail = slices.Concat(m.Tail, data) })
	}
	return nil
}

// grow adds to Data. Nodes never change, but one that goes on from another may take the room after it in the same array,
// which nobody else can see: used says how much of it is taken, so that only the first who asks gets it. A program that
// arrives in thousands of pieces would otherwise be copied as many times.
func (n *Node) grow(data []byte) {
	had := int64(len(n.Data))
	if used := n.more().used; used == nil || cap(n.Data)-len(n.Data) < len(data) || !used.CompareAndSwap(had, had+int64(len(data))) {
		b := make([]byte, had, int(had)+len(data)+int(had)/4)
		copy(b, n.Data)
		used = new(atomic.Int64)
		used.Store(had + int64(len(data)))
		n.Data = b
		n.with(func(m *More) { m.used = used })
	}
	n.Data = append(n.Data, data...)
}

// WriteSized makes a file that begins with head and claims to be size bytes long. Only head is held.
func (f *FS) WriteSized(p string, head []byte, size int64, rest Rest, mode fs.FileMode) error {
	return f.put(p, mode, false, size > 0, func(n *Node) error {
		h := slices.Clone(head[:min(int64(len(head)), max(size, 0))])
		n.holds(h, 0, nil, Made, nil)
		if size > int64(len(h)) {
			n.Size, n.Rest = size, rest
		}
		return f.fits(n)
	})
}

// fits says whether the pretend disk has room for n.
func (f *FS) fits(n *Node) error {
	switch {
	case n.Size > maxSize:
		return syscall.EFBIG
	case n.Rest != Hole && n.Size > f.o.lim.Bytes && f.o.lim.Disk > 0 && f.o.taken("/")+n.Size > f.o.lim.Disk:
		return syscall.ENOSPC
	}
	return nil
}

// Copy writes the content of one file to another, as cp does. A file that only claims its size is copied as that, and
// the copy reads the same.
func (f *FS) Copy(from, to string, mode fs.FileMode) error { return f.CopyFrom(f, from, to, mode) }

// CopyFrom is Copy for a file that is on another machine.
func (f *FS) CopyFrom(other *FS, from, to string, mode fs.FileMode) error {
	src, err := other.Open(from)
	if err != nil {
		return err
	}
	if src.Mode&(fs.ModeDevice|fs.ModeNamedPipe) != 0 {
		return perr("read", from, syscall.EINVAL)
	}
	return f.put(to, mode, false, src.size > 0, func(n *Node) error {
		n.holds(src.head, 0, nil, Made, nil)
		if src.size > int64(len(src.head)) {
			n.holds(src.head, src.size, src.Tail(), src.Rest, src.Body)
		}
		return f.fits(n)
	})
}

// Truncate gives a file a size, creating it if needed. A longer file gets zeros, which only take up room on the
// pretend disk if alloc is set, as fallocate does.
func (f *FS) Truncate(p string, size int64, alloc bool, mode fs.FileMode) error {
	if size < 0 {
		return perr("truncate", p, syscall.EINVAL)
	}
	return f.put(p, mode, false, true, func(n *Node) error {
		rest := Hole
		if alloc {
			rest = Zeros
		}
		switch old := n.Len(); {
		case size == old:
			return nil
		case size <= int64(len(n.Data)):
			n.holds(n.Data[:size:size], 0, nil, Made, nil)
			return nil
		case size < old:
			keep := max(0, int64(len(n.Tail()))-(old-size))
			n.Size = size
			n.with(func(m *More) { m.Tail = m.Tail[:keep:keep] })
			return nil
		case n.Body != nil && len(n.Data)+len(n.Tail()) == 0:
			if n.Body = n.Body.Slice(0, old).Join(zeros(size - old)); n.Body == nil {
				return syscall.ENOSPC
			}
			n.Size = size
		case old == int64(len(n.Data)) || len(n.Tail()) == 0 && n.Rest != Made:
			n.Size, n.Rest = size, rest
		case old <= maxWhole/2:
			n.holds(whole(n, f.o.mark), size, nil, rest, nil)
		default:
			return syscall.ENOSPC
		}
		return f.fits(n)
	})
}

// put opens p for writing, creating it if it is missing, and lets change give a copy of its node new content. some says
// that there is something to write. OnWrite hears of it unless nothing was there to add.
func (f *FS) put(p string, mode fs.FileMode, app, some bool, change func(*Node) error) error {
	r, n, err := f.putLocked(p, mode, app, some, change)
	if err != nil {
		return perr("open", p, err)
	}
	if n != nil && (some || !app) {
		f.wrote(r, n)
	}
	if s, ok := f.Live.(Setter); ok && n == nil && some && asks(r) {
		var c Node
		if err := change(&c); err != nil {
			return perr("write", p, err)
		} else if len(c.Data) == 0 { // it was only to have a size
			return nil
		}
		return perr("write", p, s.Set(r, c.Data))
	}
	return nil
}

// wrote tells of a change, once the locks are open.
func (f *FS) wrote(p string, n *Node) {
	f.o.mu.RLock()
	h := f.o.homes // none once the overlay has retired
	f.o.mu.RUnlock()
	if h != nil && h.OnKeys != nil && (strings.HasPrefix(path.Base(p), "authorized_keys") || p == "/etc/passwd" || p == "/etc/shadow") && n.Mode.IsRegular() {
		h.OnKeys(f.o.key, p, n.Data)
	}
	if f.OnWrite != nil {
		f.OnWrite(p, n)
	}
}

func (f *FS) putLocked(p string, mode fs.FileMode, app, some bool, change func(*Node) error) (string, *Node, error) {
	defer f.lock()()
	f.o.grows = app
	r, n, err := f.walk(p, true)
	now := f.now()
	if errors.Is(err, syscall.ENOENT) {
		if err := f.parent(r); err != nil {
			return r, nil, err
		}
		n = &Node{Mode: mode.Perm(), UID: f.UID, GID: f.GID, MTime: now}
		f.inherit(r, n)
		if err := change(n); err != nil {
			return r, nil, err
		}
		return r, n, f.o.add(r, n, now)
	}
	if err != nil {
		return r, nil, err
	}
	if err := f.writable(n, app); err != nil {
		return r, nil, err
	}
	if !n.Mode.IsRegular() || n.Gen != nil && Mount(r) != "/" || f.live(r) {
		if some && Mount(r) == "/proc" && n.Mode.Perm()&0o222 == 0 {
			return r, nil, syscall.EIO
		}
		return r, nil, nil // /dev/null, /proc/sys/…: accepted and forgotten
	}
	c := *n
	if c.Gen != nil { // a log: it is an ordinary file from now on
		c.Data, c.Gen = c.Gen(now), nil
		c.with(func(m *More) { m.Wrote, m.Weight, m.derived = nil, 0, false })
		if c.Size <= int64(len(c.Data)) {
			c.Size = 0
		}
	}
	if err := change(&c); err != nil {
		return r, nil, err
	}
	c.MTime, c.CTime, c.ATime, c.BTime = now, StampOf(now), StampOf(n.Accessed()), StampOf(n.Born())
	if f.UID != 0 {
		c.Mode &^= fs.ModeSetuid | fs.ModeSetgid
	}
	return r, &c, f.o.replace(r, &c)
}

// live reports whether p is made by Live.
func (f *FS) live(p string) bool {
	if f.Live == nil || !asks(p) {
		return false
	}
	_, ok := f.Live.Lookup(p)
	return ok
}

// inherit applies a set-group-ID directory to a new file in it.
func (f *FS) inherit(r string, n *Node) {
	if d := f.get(path.Dir(r)); d != nil && d.Mode&fs.ModeSetgid != 0 {
		n.GID = d.GID
		if n.Mode.IsDir() {
			n.Mode |= fs.ModeSetgid
		}
	}
}

const modeBits = fs.ModePerm | fs.ModeSetuid | fs.ModeSetgid | fs.ModeSticky

// Mkdir makes one directory.
func (f *FS) Mkdir(p string, mode fs.FileMode) error {
	return f.create("mkdir", p, &Node{Mode: fs.ModeDir | mode&modeBits})
}

// MkdirAll makes a directory and its parents.
func (f *FS) MkdirAll(p string, mode fs.FileMode) error {
	p = path.Clean("/" + p)
	if i, err := f.look(p, true); err == nil {
		if i.Mode.IsDir() {
			return nil
		}
		return perr("mkdir", p, syscall.EEXIST)
	}
	if d := path.Dir(p); d != p {
		if err := f.MkdirAll(d, mode); err != nil {
			return err
		}
	}
	return f.Mkdir(p, mode)
}

// Symlink makes a symlink at p to target.
func (f *FS) Symlink(target, p string) error {
	n := &Node{Mode: fs.ModeSymlink | 0o777, Target: target}
	err := f.create("symlink", p, n)
	if err == nil { // what is linked into some directories runs at the next start
		f.wrote(p, n)
	}
	return err
}

// Mknod makes a named pipe, a socket or, for root, a device with its numbers.
func (f *FS) Mknod(p string, mode fs.FileMode, major, minor int) error {
	n := &Node{Mode: mode & (modeBits | fs.ModeDevice | fs.ModeCharDevice | fs.ModeNamedPipe | fs.ModeSocket)}
	if n.Mode&fs.ModeDevice != 0 {
		if f.UID != 0 {
			return perr("mknod", p, syscall.EPERM)
		}
		n.Target = device(major, minor)
	}
	return f.create("mknod", p, n)
}

func (f *FS) create(op, p string, n *Node) error {
	defer f.lock()()
	r, err := f.spot(p)
	if err != nil {
		if op == "mkdir" && Mount(r) == "/sys" && errors.Is(err, syscall.EACCES) {
			err = syscall.EPERM
		}
		return perr(op, p, err)
	}
	now := f.now()
	n.UID, n.GID, n.MTime = f.UID, f.GID, now
	f.inherit(r, n)
	return perr(op, p, f.o.add(r, n, now))
}

// Link gives the file at old another name. Neither is followed if it is a symlink.
func (f *FS) Link(old, p string) error {
	r, n, err := f.link(old, p)
	if err != nil {
		return perr("link", p, err)
	}
	if n.Mode.IsRegular() {
		f.wrote(r, n)
	}
	return nil
}

func (f *FS) link(old, p string) (string, *Node, error) {
	defer f.lock()()
	a, n, err := f.walk(old, false)
	if err != nil {
		return a, nil, err
	}
	r, err := f.spot(p)
	switch {
	case err != nil:
		return r, nil, err
	case Mount(a) != Mount(r):
		return r, nil, syscall.EXDEV
	case n.Mode.IsDir() || n.Attr&(Immutable|AppendOnly) != 0:
		return r, nil, syscall.EPERM
	case f.UID != 0 && f.UID != n.UID && (!n.Mode.IsRegular() || n.Mode&fs.ModeSetuid != 0 || !f.can(n, 6)):
		return r, nil, syscall.EPERM // fs.protected_hardlinks
	case !f.o.room(2, int64(len(a)+len(r))):
		return r, nil, syscall.ENOSPC
	}
	now := f.now()
	c := *n
	c.CTime, c.BTime = StampOf(now), StampOf(n.Born())
	i := f.o.own(a)
	i.n, i.quiet = &c, false
	i.names++
	f.o.note(r, i)
	f.o.touch(path.Dir(r), now)
	return r, &c, nil
}

// mayRemove applies the parent's write bit, the sticky bit of /tmp and friends, and attributes.
func (f *FS) mayRemove(r string, n *Node) error {
	const kept = Immutable | AppendOnly
	d := f.get(path.Dir(r))
	in := Mount(r)
	switch {
	case r == "/" || r == in || d == nil:
		return syscall.EBUSY
	case in == "/proc" || in == "/sys":
		return syscall.EPERM
	case !f.can(d, 3):
		return syscall.EACCES
	case d.Mode&fs.ModeSticky != 0 && f.UID != 0 && f.UID != n.UID && f.UID != d.UID, d.Attr&kept != 0, n.Attr&kept != 0:
		return syscall.EPERM
	}
	return nil
}

// Remove deletes a file, symlink or empty directory.
func (f *FS) Remove(p string) error { return f.remove(p, false) }

// RemoveAll deletes p and everything under it that may be deleted, and returns the first error. A missing p is none.
func (f *FS) RemoveAll(p string) error { return f.remove(p, true) }

func (f *FS) remove(p string, all bool) error {
	defer f.lock()()
	r, n, err := f.walk(p, false)
	if err != nil {
		if all && errors.Is(err, syscall.ENOENT) {
			return nil
		}
		return perr("remove", p, err)
	}
	now := f.now()
	if all && n.Mode.IsDir() {
		below := f.under(r)
		slices.Reverse(below)
		for _, c := range below {
			n := f.get(c)
			if n == nil {
				continue
			}
			e := f.mayRemove(c, n)
			if e == nil && n.Mode.IsDir() && len(f.names(c)) > 0 {
				continue // because something in it could not be removed
			}
			if e != nil {
				if err == nil {
					err = perr("remove", c, e)
				}
				continue
			}
			f.o.drop(c)
			f.o.touch(path.Dir(c), now)
		}
		if err != nil {
			return err
		}
	}
	if err := f.mayRemove(r, n); err != nil {
		return perr("remove", p, err)
	}
	if n.Mode.IsDir() && len(f.names(r)) > 0 {
		return perr("remove", p, syscall.ENOTEMPTY)
	}
	f.unlink(r, now)
	return nil
}

// unlink takes a name away and tells its directory, and the names that are left, the time.
func (f *FS) unlink(r string, now time.Time) {
	i := f.o.files[r]
	if i == nil && len(f.o.base().links[f.o.base().nodes[r]]) > 1 {
		i = f.o.own(r)
	}
	f.o.drop(r)
	if i != nil && i.names > 0 {
		c := *i.n
		c.CTime, c.BTime = StampOf(now), StampOf(i.n.Born())
		i.n = &c
	}
	f.o.touch(path.Dir(r), now)
}

// Hide takes away a file, or a directory with all that is in it, whatever forbids that. It is for the pretend kernel:
// the directory in /proc of a process that has ended.
func (f *FS) Hide(p string) {
	defer f.lock()()
	p = path.Clean("/" + p)
	if f.o.get(p) == nil || p == "/" {
		return
	}
	todo := []string{p}
	for i := 0; i < len(todo); i++ {
		for _, k := range f.o.names(todo[i]) {
			todo = append(todo, path.Join(todo[i], k))
		}
	}
	for _, c := range slices.Backward(todo) {
		f.o.drop(c)
	}
}

// under lists every live path below dir, deepest last.
func (f *FS) under(dir string) []string {
	var out []string
	for todo := []string{dir}; len(todo) > 0; {
		d := todo[0]
		todo = todo[1:]
		for _, k := range f.names(d) {
			c := path.Join(d, k)
			out = append(out, c)
			if n := f.get(c); n != nil && n.Mode.IsDir() {
				todo = append(todo, c)
			}
		}
	}
	return out
}

// Rename moves a file or a whole directory, replacing a file or an empty directory at the new path.
func (f *FS) Rename(from, to string) error {
	r, n, err := f.rename(from, to)
	if err != nil {
		return err
	}
	if n != nil && n.Mode.IsRegular() {
		f.wrote(r, n)
	}
	return nil
}

func (f *FS) rename(from, to string) (string, *Node, error) {
	defer f.lock()()
	a, n, err := f.walk(from, false)
	if err != nil {
		return a, nil, perr("rename", from, err)
	}
	b, old, err := f.walk(to, false)
	switch {
	case old == nil && !errors.Is(err, syscall.ENOENT):
		return b, nil, perr("rename", to, err)
	case a == b, old != nil && old == n && !n.Mode.IsDir(): // the second: two names of one file, which stay
		return b, nil, nil
	case strings.HasPrefix(b, a+"/"):
		return b, nil, perr("rename", to, syscall.EINVAL)
	}
	if err := f.mayRemove(a, n); err != nil {
		return b, nil, perr("rename", from, err)
	}
	if old == nil {
		err = f.parent(b)
	} else {
		err = f.mayRemove(b, old)
	}
	if err != nil {
		return b, nil, perr("rename", to, err)
	}
	if old != nil {
		switch {
		case old.Mode.IsDir() && !n.Mode.IsDir():
			return b, nil, perr("rename", to, syscall.EISDIR)
		case !old.Mode.IsDir() && n.Mode.IsDir():
			return b, nil, perr("rename", to, syscall.ENOTDIR)
		case old.Mode.IsDir() && len(f.names(b)) > 0:
			return b, nil, perr("rename", to, syscall.ENOTEMPTY)
		}
	}
	moved := []string{a}
	if n.Mode.IsDir() {
		moved = append(moved, f.under(a)...)
	}
	cost := int64(0)
	for _, p := range moved {
		cost += int64(2*len(p) + len(b) - len(a))
	}
	if !f.o.room(2*len(moved), cost) {
		return b, nil, perr("rename", to, syscall.ENOSPC)
	}
	now := f.now()
	if old != nil {
		f.unlink(b, now)
	}
	for _, p := range moved {
		i := f.o.own(p)
		i.quiet = false
		i.names++
		to := b + strings.TrimPrefix(p, a)
		f.o.note(to, i)
		f.o.rested(to, i)
	}
	for _, p := range moved {
		f.o.drop(p)
	}
	i := f.o.files[b]
	c := *i.n
	c.CTime, c.BTime = StampOf(now), StampOf(i.n.Born())
	i.n = &c
	f.o.touch(path.Dir(a), now)
	f.o.touch(path.Dir(b), now)
	return b, &c, nil
}

// Chmod changes a file's permission bits, following symlinks.
func (f *FS) Chmod(p string, mode fs.FileMode) error {
	return f.change("chmod", p, true, func(n *Node) error {
		if f.UID != 0 && f.UID != n.UID {
			return syscall.EPERM
		}
		n.Mode = n.Mode&^modeBits | mode&modeBits
		return nil
	})
}

// Chown changes a file's owner and group, keeping an id given as -1. Lchown changes a symlink itself.
func (f *FS) Chown(p string, uid, gid int) error  { return f.chown(p, uid, gid, true) }
func (f *FS) Lchown(p string, uid, gid int) error { return f.chown(p, uid, gid, false) }

func (f *FS) chown(p string, uid, gid int, follow bool) error {
	return f.change("chown", p, follow, func(n *Node) error {
		mine := f.UID == n.UID && (uid < 0 || uid == n.UID) && (gid < 0 || gid == f.GID || gid == n.GID || slices.Contains(f.Groups, gid))
		if f.UID != 0 && !mine {
			return syscall.EPERM
		}
		if uid >= 0 {
			n.UID = uid
		}
		if gid >= 0 {
			n.GID = gid
		}
		if n.Mode.IsRegular() {
			n.Mode &^= fs.ModeSetuid
			if n.Mode&0o010 != 0 {
				n.Mode &^= fs.ModeSetgid
			}
		}
		return nil
	})
}

// Chtimes sets a file's access and modification times, following symlinks.
func (f *FS) Chtimes(p string, at time.Time) error { return f.SetTimes(p, at, at, true) }

// SetTimes sets the access and modification times, leaving one that is zero. follow false is for a symlink itself.
func (f *FS) SetTimes(p string, atime, mtime time.Time, follow bool) error {
	return f.change("utimes", p, follow, func(n *Node) error {
		if f.UID != n.UID && !f.can(n, 2) {
			return syscall.EACCES
		}
		n.ATime = StampOf(n.Accessed())
		if !atime.IsZero() {
			n.ATime = StampOf(atime)
		}
		if !mtime.IsZero() {
			n.MTime = mtime
		}
		return nil
	})
}

// SetAttr replaces a file's attributes, as chattr does.
func (f *FS) SetAttr(p string, a Attr) error {
	return f.change("chattr", p, true, func(n *Node) error {
		switch in := Mount(p); {
		case !n.Mode.IsRegular() && !n.Mode.IsDir():
			return syscall.EOPNOTSUPP
		case in == "/proc" || in == "/sys":
			return syscall.ENOTTY
		case f.UID != 0 && (f.UID != n.UID || (a^n.Attr)&(Immutable|AppendOnly) != 0):
			return syscall.EPERM
		}
		n.Attr = a
		return nil
	})
}

func (f *FS) change(op, p string, follow bool, do func(*Node) error) error {
	defer f.lock()()
	r, n, err := f.walk(p, follow)
	if err != nil {
		return perr(op, p, err)
	}
	if op != "chattr" && n.Attr&(Immutable|AppendOnly) != 0 {
		return perr(op, p, syscall.EPERM)
	}
	c := *n
	c.BTime = StampOf(n.Born())
	if err := do(&c); err != nil {
		return perr(op, p, err)
	}
	if f.live(r) {
		return nil
	}
	c.CTime = StampOf(f.now())
	return perr(op, p, f.o.replace(r, &c))
}
