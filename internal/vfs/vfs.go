// Package vfs is the pretend file system. It lives entirely in memory and never touches the real one. A base tree is
// built once and shared by everyone; each attacker writes to a private overlay with a quota, so files they drop are
// still there when they reconnect and nobody sees anybody else's.
package vfs

import (
	"errors"
	"io/fs"
	"path"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Node is one file, directory or symlink. Nodes are immutable once in a tree: change one by replacing it.
type Node struct {
	Mode   fs.FileMode // permission bits, setuid/setgid/sticky, and fs.ModeDir, ModeSymlink, ModeDevice, …
	UID    int
	GID    int
	MTime  time.Time
	Data   []byte
	Target string                     // of a symlink
	Gen    func(now time.Time) []byte // content made when read: /proc/uptime and the like
	Size   int64                      // a pretend size for a file too big to hold (model weights); 0 means len(Data)
}

// Len is the size the file reports.
func (n *Node) Len() int64 {
	switch {
	case n.Mode.IsDir():
		return 4096
	case n.Mode&fs.ModeSymlink != 0:
		return int64(len(n.Target))
	case n.Size > 0:
		return n.Size
	}
	return int64(len(n.Data))
}

// Info is a Node with its name.
type Info struct {
	Name string
	Path string
	*Node
}

// Tree is a base file system. Build it, then stop changing it: reads take no lock.
type Tree struct {
	nodes map[string]*Node
	kids  map[string][]string // directory to the sorted names in it, built by Freeze
}

// NewTree returns a tree holding only "/".
func NewTree(at time.Time) *Tree {
	return &Tree{nodes: map[string]*Node{"/": {Mode: fs.ModeDir | 0o755, MTime: at}}}
}

// Add puts n at p, making missing parents as root-owned 0755 directories with n's time.
func (t *Tree) Add(p string, n *Node) {
	p = path.Clean("/" + p)
	for d := path.Dir(p); ; d = path.Dir(d) {
		if _, ok := t.nodes[d]; !ok {
			t.nodes[d] = &Node{Mode: fs.ModeDir | 0o755, MTime: n.MTime}
		}
		if d == "/" {
			break
		}
	}
	t.nodes[p] = n
	t.kids = nil
}

// File adds a root-owned file.
func (t *Tree) File(p string, mode fs.FileMode, at time.Time, data string) {
	t.Add(p, &Node{Mode: mode, MTime: at, Data: []byte(data)})
}

// Dir adds a root-owned directory.
func (t *Tree) Dir(p string, mode fs.FileMode, at time.Time) {
	t.Add(p, &Node{Mode: fs.ModeDir | mode, MTime: at})
}

// Link adds a symlink.
func (t *Tree) Link(p, target string, at time.Time) {
	t.Add(p, &Node{Mode: fs.ModeSymlink | 0o777, MTime: at, Target: target})
}

// Gen adds a file whose content is made on each read.
func (t *Tree) Gen(p string, mode fs.FileMode, at time.Time, f func(now time.Time) []byte) {
	t.Add(p, &Node{Mode: mode, MTime: at, Gen: f})
}

// Freeze builds the directory index. Overlay calls need it done first.
func (t *Tree) Freeze() *Tree {
	t.kids = map[string][]string{}
	for p := range t.nodes {
		if p != "/" {
			d := path.Dir(p)
			t.kids[d] = append(t.kids[d], path.Base(p))
		}
	}
	for _, k := range t.kids {
		sort.Strings(k)
	}
	return t
}

// Limits bounds one overlay.
type Limits struct {
	Bytes int64
	Nodes int
}

// DefaultLimits suit one attacker.
var DefaultLimits = Limits{Bytes: 32 << 20, Nodes: 4096}

// Overlay is one attacker's private changes over a base tree. It is safe for concurrent sessions.
type Overlay struct {
	base  *Tree
	lim   Limits
	mu    sync.RWMutex
	nodes map[string]*Node               // nil value: deleted
	kids  map[string]map[string]struct{} // names the overlay itself has an entry for, by directory
	bytes int64
}

// NewOverlay returns an empty overlay over a frozen base.
func NewOverlay(base *Tree, lim Limits) *Overlay {
	if base.kids == nil {
		panic("vfs: overlay over a tree that is not frozen")
	}
	return &Overlay{base: base, lim: lim, nodes: map[string]*Node{}, kids: map[string]map[string]struct{}{}}
}

// Bytes is how much the overlay holds.
func (o *Overlay) Bytes() int64 { o.mu.RLock(); defer o.mu.RUnlock(); return o.bytes }

// Own lists what this overlay holds itself: files the attacker made or changed, by path. Deleted ones are left out.
func (o *Overlay) Own() []Info {
	o.mu.RLock()
	defer o.mu.RUnlock()
	out := make([]Info, 0, len(o.nodes))
	for p, n := range o.nodes {
		if n != nil {
			out = append(out, Info{Name: path.Base(p), Path: p, Node: n})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

func (o *Overlay) get(p string) *Node {
	if n, ok := o.nodes[p]; ok {
		return n
	}
	return o.base.nodes[p]
}

func cost(n *Node) int64 {
	if n == nil {
		return 0
	}
	return int64(len(n.Data) + len(n.Target))
}

func (o *Overlay) set(p string, n *Node) error {
	old, had := o.nodes[p]
	d := cost(n) - cost(old)
	if n != nil && (d > 0 && o.bytes+d > o.lim.Bytes || !had && len(o.nodes) >= o.lim.Nodes) {
		return syscall.ENOSPC
	}
	o.nodes[p] = n
	o.bytes += d
	dir := path.Dir(p)
	if o.kids[dir] == nil {
		o.kids[dir] = map[string]struct{}{}
	}
	o.kids[dir][path.Base(p)] = struct{}{}
	return nil
}

// names lists the directory, unsorted duplicates removed.
func (o *Overlay) names(dir string) []string {
	var out []string
	for _, k := range o.base.kids[dir] {
		if n, ok := o.nodes[path.Join(dir, k)]; !ok || n != nil {
			out = append(out, k)
		}
	}
	for k := range o.kids[dir] {
		p := path.Join(dir, k)
		if o.nodes[p] != nil && o.base.nodes[p] == nil {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// FS is a user's view of an overlay: a working identity over it, with ordinary permission checks. Every path must be
// absolute; use Abs to resolve one against a working directory.
type FS struct {
	o        *Overlay
	UID, GID int
	Now      func() time.Time
}

// As returns the view of a user. Now nil means time.Now.
func (o *Overlay) As(uid, gid int) *FS { return &FS{o: o, UID: uid, GID: gid, Now: time.Now} }

// Abs resolves p against dir.
func Abs(dir, p string) string {
	if !strings.HasPrefix(p, "/") {
		p = dir + "/" + p
	}
	return path.Clean(p)
}

func perr(op, p string, err error) error {
	if err == nil {
		return nil
	}
	return &fs.PathError{Op: op, Path: p, Err: err}
}

func (f *FS) can(n *Node, bit fs.FileMode) bool {
	if f.UID == 0 {
		return true
	}
	m := n.Mode.Perm()
	switch {
	case n.UID == f.UID:
		m >>= 6
	case n.GID == f.GID:
		m >>= 3
	}
	return m&bit == bit
}

// walk resolves p's symlinks. With follow false the last component is not followed. The node is nil, with ENOENT, if
// only the last component is missing, and the returned path is then where it would be.
func (f *FS) walk(p string, follow bool) (string, *Node, error) {
	if len(p) > 4096 {
		return p, nil, syscall.ENAMETOOLONG
	}
	todo := strings.Split(strings.Trim(path.Clean("/"+p), "/"), "/")
	cur, n := "/", f.o.get("/")
	for hops := 0; len(todo) > 0; {
		name := todo[0]
		todo = todo[1:]
		switch name {
		case "", ".":
			continue
		case "..":
			cur = path.Dir(cur)
			n = f.o.get(cur)
			continue
		}
		if !n.Mode.IsDir() {
			return cur, nil, syscall.ENOTDIR
		}
		if !f.can(n, 1) {
			return cur, nil, syscall.EACCES
		}
		if len(name) > 255 {
			return cur, nil, syscall.ENAMETOOLONG
		}
		next := path.Join(cur, name)
		c := f.o.get(next)
		if c == nil {
			if len(todo) == 0 {
				return next, nil, syscall.ENOENT
			}
			return next + "/" + todo[0], nil, syscall.ENOENT
		}
		if c.Mode&fs.ModeSymlink != 0 && (len(todo) > 0 || follow) {
			if hops++; hops > 40 {
				return next, nil, syscall.ELOOP
			}
			todo = append(strings.Split(strings.Trim(c.Target, "/"), "/"), todo...)
			if strings.HasPrefix(c.Target, "/") {
				cur, n = "/", f.o.get("/")
			}
			continue
		}
		cur, n = next, c
	}
	return cur, n, nil
}

// Resolve returns p with every symlink followed.
func (f *FS) Resolve(p string) (string, error) {
	f.o.mu.RLock()
	defer f.o.mu.RUnlock()
	r, _, err := f.walk(p, true)
	return r, perr("readlink", p, err)
}

// Stat follows symlinks; Lstat does not follow the last one.
func (f *FS) Stat(p string) (Info, error)  { return f.stat(p, true) }
func (f *FS) Lstat(p string) (Info, error) { return f.stat(p, false) }

func (f *FS) stat(p string, follow bool) (Info, error) {
	f.o.mu.RLock()
	defer f.o.mu.RUnlock()
	r, n, err := f.walk(p, follow)
	if err != nil {
		return Info{}, perr("stat", p, err)
	}
	return Info{Name: path.Base(path.Clean("/" + p)), Path: r, Node: n}, nil
}

// ReadDir lists a directory in name order.
func (f *FS) ReadDir(p string) ([]Info, error) {
	f.o.mu.RLock()
	defer f.o.mu.RUnlock()
	r, n, err := f.walk(p, true)
	switch {
	case err != nil:
		return nil, perr("open", p, err)
	case !n.Mode.IsDir():
		return nil, perr("readdir", p, syscall.ENOTDIR)
	case !f.can(n, 4):
		return nil, perr("open", p, syscall.EACCES)
	}
	names := f.o.names(r)
	out := make([]Info, 0, len(names))
	for _, k := range names {
		c := path.Join(r, k)
		if n := f.o.get(c); n != nil {
			out = append(out, Info{Name: k, Path: c, Node: n})
		}
	}
	return out, nil
}

// ReadFile returns a file's content. The caller must not change it.
func (f *FS) ReadFile(p string) ([]byte, error) {
	f.o.mu.RLock()
	_, n, err := f.walk(p, true)
	f.o.mu.RUnlock()
	switch {
	case err != nil:
		return nil, perr("open", p, err)
	case n.Mode.IsDir():
		return nil, perr("read", p, syscall.EISDIR)
	case !f.can(n, 4):
		return nil, perr("open", p, syscall.EACCES)
	case n.Gen != nil:
		return n.Gen(f.Now()), nil
	}
	return n.Data, nil
}

// CanExec reports whether the user may execute the file at p.
func (f *FS) CanExec(p string) bool {
	i, err := f.Stat(p)
	if err != nil || i.Mode.IsDir() || i.Mode.Perm()&0o111 == 0 {
		return false
	}
	return f.UID == 0 || f.can(i.Node, 1)
}

// WriteFile creates or replaces a file, keeping an existing one's owner and mode.
func (f *FS) WriteFile(p string, data []byte, mode fs.FileMode) error {
	return f.write(p, data, mode, false)
}

// AppendFile adds to the end of a file, creating it if needed.
func (f *FS) AppendFile(p string, data []byte, mode fs.FileMode) error {
	return f.write(p, data, mode, true)
}

func (f *FS) write(p string, data []byte, mode fs.FileMode, app bool) error {
	f.o.mu.Lock()
	defer f.o.mu.Unlock()
	r, n, err := f.walk(p, true)
	if err != nil && (!errors.Is(err, syscall.ENOENT) || !f.parentOK(r)) {
		return perr("open", p, err)
	}
	if n == nil {
		if !f.can(f.o.get(path.Dir(r)), 3) {
			return perr("open", p, syscall.EACCES)
		}
		n = &Node{Mode: mode.Perm(), UID: f.UID, GID: f.GID}
	} else {
		if n.Mode.IsDir() {
			return perr("open", p, syscall.EISDIR)
		}
		if !f.can(n, 2) {
			return perr("open", p, syscall.EACCES)
		}
		if n.Mode&fs.ModeDevice != 0 || n.Gen != nil {
			return nil // /dev/null, /proc/sys/…: accepted and forgotten
		}
	}
	c := *n
	if app {
		if int64(len(n.Data))+int64(len(data)) > f.o.lim.Bytes {
			return perr("write", p, syscall.ENOSPC)
		}
		c.Data = slices.Concat(n.Data, data)
	} else {
		c.Data = slices.Clone(data)
	}
	c.Size, c.MTime = 0, f.Now()
	return perr("write", p, f.o.set(r, &c))
}

func (f *FS) parentOK(r string) bool { n := f.o.get(path.Dir(r)); return n != nil && n.Mode.IsDir() }

// Mkdir makes one directory.
func (f *FS) Mkdir(p string, mode fs.FileMode) error {
	return f.create("mkdir", p, &Node{Mode: fs.ModeDir | mode.Perm()})
}

// MkdirAll makes a directory and its parents.
func (f *FS) MkdirAll(p string, mode fs.FileMode) error {
	p = path.Clean("/" + p)
	if i, err := f.Stat(p); err == nil {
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
	return f.create("symlink", p, &Node{Mode: fs.ModeSymlink | 0o777, Target: target})
}

func (f *FS) create(op, p string, n *Node) error {
	f.o.mu.Lock()
	defer f.o.mu.Unlock()
	r, old, err := f.walk(p, false)
	switch {
	case old != nil:
		return perr(op, p, syscall.EEXIST)
	case !errors.Is(err, syscall.ENOENT) || !f.parentOK(r):
		return perr(op, p, err)
	case !f.can(f.o.get(path.Dir(r)), 3):
		return perr(op, p, syscall.EACCES)
	}
	n.UID, n.GID, n.MTime = f.UID, f.GID, f.Now()
	return perr(op, p, f.o.set(r, n))
}

// mayRemove applies the parent's write bit and, for /tmp and friends, its sticky bit.
func (f *FS) mayRemove(r string, n *Node) error {
	d := f.o.get(path.Dir(r))
	if r == "/" || d == nil {
		return syscall.EBUSY
	}
	if !f.can(d, 3) || d.Mode&fs.ModeSticky != 0 && f.UID != 0 && f.UID != n.UID && f.UID != d.UID {
		return syscall.EACCES
	}
	return nil
}

// Remove deletes a file, symlink or empty directory.
func (f *FS) Remove(p string) error { return f.remove(p, false) }

// RemoveAll deletes p and everything under it. A missing p is not an error.
func (f *FS) RemoveAll(p string) error { return f.remove(p, true) }

func (f *FS) remove(p string, all bool) error {
	f.o.mu.Lock()
	defer f.o.mu.Unlock()
	r, n, err := f.walk(p, false)
	if err != nil {
		if all && errors.Is(err, syscall.ENOENT) {
			return nil
		}
		return perr("remove", p, err)
	}
	if err := f.mayRemove(r, n); err != nil {
		return perr("remove", p, err)
	}
	if n.Mode.IsDir() {
		if !all && len(f.o.names(r)) > 0 {
			return perr("remove", p, syscall.ENOTEMPTY)
		}
		for _, c := range f.under(r) {
			f.o.drop(c)
		}
	}
	f.o.drop(r)
	return nil
}

// drop forgets an overlay entry, leaving a deletion mark only where the base has the file.
func (o *Overlay) drop(p string) {
	o.bytes -= cost(o.nodes[p])
	if o.base.nodes[p] != nil {
		o.nodes[p] = nil
		d := path.Dir(p)
		if o.kids[d] == nil {
			o.kids[d] = map[string]struct{}{}
		}
		o.kids[d][path.Base(p)] = struct{}{}
		return
	}
	delete(o.nodes, p)
	delete(o.kids[path.Dir(p)], path.Base(p))
}

// under lists every live path below dir, deepest last.
func (f *FS) under(dir string) []string {
	var out []string
	for todo := []string{dir}; len(todo) > 0; {
		d := todo[0]
		todo = todo[1:]
		for _, k := range f.o.names(d) {
			c := path.Join(d, k)
			out = append(out, c)
			if n := f.o.get(c); n != nil && n.Mode.IsDir() {
				todo = append(todo, c)
			}
		}
	}
	return out
}

// Rename moves a file or a whole directory, replacing a file at the new path.
func (f *FS) Rename(from, to string) error {
	f.o.mu.Lock()
	defer f.o.mu.Unlock()
	a, n, err := f.walk(from, false)
	if err != nil {
		return perr("rename", from, err)
	}
	b, old, err := f.walk(to, false)
	if old == nil && (!errors.Is(err, syscall.ENOENT) || !f.parentOK(b)) {
		return perr("rename", to, err)
	}
	if a == b {
		return nil
	}
	if strings.HasPrefix(b, a+"/") {
		return perr("rename", to, syscall.EINVAL)
	}
	if err := f.mayRemove(a, n); err != nil {
		return perr("rename", from, err)
	}
	if !f.can(f.o.get(path.Dir(b)), 3) {
		return perr("rename", to, syscall.EACCES)
	}
	if old != nil && old.Mode.IsDir() {
		if !n.Mode.IsDir() {
			return perr("rename", to, syscall.EISDIR)
		}
		if len(f.o.names(b)) > 0 {
			return perr("rename", to, syscall.ENOTEMPTY)
		}
	}
	moved := map[string]*Node{b: n}
	var gone []string
	if n.Mode.IsDir() {
		for _, c := range f.under(a) {
			moved[b+strings.TrimPrefix(c, a)] = f.o.get(c)
			gone = append(gone, c)
		}
	}
	var size int64
	for _, m := range moved {
		size += cost(m)
	}
	if f.o.bytes+size > f.o.lim.Bytes || len(f.o.nodes)+len(moved) > f.o.lim.Nodes {
		return perr("rename", to, syscall.ENOSPC)
	}
	for p, m := range moved {
		if err := f.o.set(p, m); err != nil {
			return perr("rename", to, err)
		}
	}
	for _, c := range append(gone, a) {
		f.o.drop(c)
	}
	return nil
}

// Chmod, Chown and Chtimes change a file's attributes, following symlinks. Chown keeps an id given as -1.
func (f *FS) Chmod(p string, mode fs.FileMode) error {
	const bits = fs.ModePerm | fs.ModeSetuid | fs.ModeSetgid | fs.ModeSticky
	return f.change("chmod", p, func(n *Node) error {
		if f.UID != 0 && f.UID != n.UID {
			return syscall.EPERM
		}
		n.Mode = n.Mode&^bits | mode&bits
		return nil
	})
}

func (f *FS) Chown(p string, uid, gid int) error {
	return f.change("chown", p, func(n *Node) error {
		if f.UID != 0 {
			return syscall.EPERM
		}
		if uid >= 0 {
			n.UID = uid
		}
		if gid >= 0 {
			n.GID = gid
		}
		return nil
	})
}

func (f *FS) Chtimes(p string, at time.Time) error {
	return f.change("utimes", p, func(n *Node) error {
		if f.UID != n.UID && !f.can(n, 2) {
			return syscall.EACCES
		}
		n.MTime = at
		return nil
	})
}

func (f *FS) change(op, p string, do func(*Node) error) error {
	f.o.mu.Lock()
	defer f.o.mu.Unlock()
	r, n, err := f.walk(p, true)
	if err != nil {
		return perr(op, p, err)
	}
	c := *n
	if err := do(&c); err != nil {
		return perr(op, p, err)
	}
	return perr(op, p, f.o.set(r, &c))
}

// Errno returns the message a Unix program prints for err: "No such file or directory".
func Errno(err error) string {
	var e syscall.Errno
	if !errors.As(err, &e) {
		return "Input/output error"
	}
	switch e {
	case syscall.ENOENT:
		return "No such file or directory"
	case syscall.EACCES:
		return "Permission denied"
	case syscall.EPERM:
		return "Operation not permitted"
	case syscall.EISDIR:
		return "Is a directory"
	case syscall.ENOTDIR:
		return "Not a directory"
	case syscall.EEXIST:
		return "File exists"
	case syscall.ENOTEMPTY:
		return "Directory not empty"
	case syscall.ENOSPC:
		return "No space left on device"
	case syscall.EROFS:
		return "Read-only file system"
	case syscall.ELOOP:
		return "Too many levels of symbolic links"
	case syscall.ENAMETOOLONG:
		return "File name too long"
	case syscall.EBUSY:
		return "Device or resource busy"
	case syscall.EINVAL:
		return "Invalid argument"
	}
	return "Input/output error"
}

// Homes keeps an overlay for each source, dropping the least recently used when there are too many.
type Homes struct {
	base *Tree
	max  int
	mu   sync.Mutex
	m    map[string]*home
}

type home struct {
	o    *Overlay
	used time.Time
}

// NewHomes keeps at most n overlays over base.
func NewHomes(base *Tree, n int) *Homes { return &Homes{base: base, max: n, m: map[string]*home{}} }

// For returns the overlay for key, usually a source address.
func (h *Homes) For(key string) *Overlay {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := time.Now()
	if e := h.m[key]; e != nil {
		e.used = now
		return e.o
	}
	if len(h.m) >= h.max {
		var oldest string
		for k, e := range h.m {
			if oldest == "" || e.used.Before(h.m[oldest].used) {
				oldest = k
			}
		}
		delete(h.m, oldest)
	}
	e := &home{o: NewOverlay(h.base, DefaultLimits), used: now}
	h.m[key] = e
	return e.o
}
