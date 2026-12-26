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
	"sync/atomic"
	"syscall"
	"time"
)

// Limits bounds one overlay.
type Limits struct {
	Bytes int64 // of memory: content that is really held, and what it costs to remember each file
	Nodes int   // files made or changed
	Disk  int64 // of the pretend disk that is free for files which only claim a size
}

// DefaultLimits suit one attacker.
var DefaultLimits = Limits{Bytes: 32 << 20, Nodes: 1 << 16, Disk: 1 << 40}

// Overlay is one attacker's private changes over a base tree. It is safe for concurrent sessions.
type Overlay struct {
	tree   atomic.Pointer[Tree] // see base
	from   *Homes               // that it is one of, if any
	homes  *Homes               // and that count what it holds
	key    string               // and its name there
	mark   uint64               // of the source, for the content that is made for it
	mu     sync.RWMutex
	lim    Limits
	files  map[string]*inode              // nil: deleted
	kids   map[string]map[string]struct{} // names the overlay itself has an entry for, by directory
	bytes  int64
	held   atomic.Int64 // bytes, for whoever has not got the lock
	disk   uint64       // the last inode number given out on the disk, and in memory
	mem    uint64
	used   atomic.Int64              // when it was last looked at, in Unix nanoseconds
	woke   atomic.Int64              // when much was last brought back, the same
	rev    atomic.Uint64             // goes up with every change
	saved  atomic.Uint64             // rev, when it was last written to the state directory
	put    sync.Mutex                // held while it is written
	stored bool                      // something is there, under put or else mu
	away   atomic.Bool               // its files are in the state directory only: see wake
	light  bool                      // but its State is here
	slept  bool                      // that has been so before
	fresh  map[any]map[*inode]*entry // by who wrote them
	told   map[uint64]struct{}       // lines that News has returned
	lost   []loss                    // for whoever holds the lock to hand over once it is free
	by     any                       // who that is, whom to tell of what is lost, and whether it only adds to files
	tell   func(Written)
	grows  bool
	state  map[string][]byte // see State
	boot   time.Time         // when the machine was last started, if that was since the tree was built
	down   time.Time         // and when it went down before that

	watch []string            // directories that other machines have too: see Moved
	moved map[string]struct{} // what has changed in them
	quiet bool                // whoever holds the lock brings what another machine has changed
}

// inode is a file, which hard links make several names share.
type inode struct {
	n     *Node
	names int
	held  int64  // bytes of content that count towards the limit: not those that the base tree holds anyway
	quiet bool   // a directory that is here only because something in it changed
	by    any    // who gave it its content
	told  digest // of the content that was settled last
	far   bool   // it is another machine's, which Show has put here: it takes up none of this one's disk
}

// entryCost is about what the maps and the node of one file take, besides its name and content.
const entryCost = 320

// NewOverlay returns an empty overlay over a frozen base.
func NewOverlay(base *Tree, lim Limits) *Overlay {
	if base.kids == nil {
		panic("vfs: overlay over a tree that is not frozen")
	}
	o := &Overlay{lim: lim}
	o.tree.Store(base)
	o.empty()
	return o
}

// base is the tree that it lies over. Who is not at one of its files need not have that made: see Homes.Remake.
func (o *Overlay) base() *Tree {
	if t := o.tree.Load(); t != nil {
		return t
	}
	t := o.from.Base()
	o.tree.CompareAndSwap(nil, t)
	return t
}

// last is the highest inode number in it.
func (o *Overlay) last() uint64 {
	if o.from != nil {
		return o.from.last
	}
	return o.base().last
}

// read and write are the lock of an overlay, whose files are there from then on: use them for whatever is about those.
func (o *Overlay) read() {
	for {
		o.mu.RLock()
		if !o.away.Load() {
			return
		}
		o.mu.RUnlock()
		o.wake()
	}
}

// know is read for what stays in memory as a rule when the files are put away.
func (o *Overlay) know() {
	o.mu.RLock()
	for o.away.Load() && !o.light {
		o.mu.RUnlock()
		o.wake()
		o.mu.RLock()
	}
}

func (o *Overlay) write() { o.hold(); o.rev.Add(1) }

// hold is write for what is not kept.
func (o *Overlay) hold() {
	o.mu.Lock()
	for o.away.Load() {
		o.mu.Unlock()
		o.wake()
		o.mu.Lock()
	}
}

func (o *Overlay) empty() {
	o.files, o.kids = map[string]*inode{}, map[string]map[string]struct{}{}
	o.fresh, o.state, o.boot, o.down = nil, nil, time.Time{}, time.Time{}
	o.disk, o.mem = max(o.disk, o.last()+77), max(o.mem, 1000)
	o.charge(-o.bytes)
}

func (o *Overlay) charge(n int64) {
	o.bytes += n
	o.held.Store(o.bytes)
	if o.homes != nil {
		o.homes.add(n)
	}
}

// Bytes is how much memory the overlay holds. It does not wait for the lock, which one that is read back has for as long as
// that takes: Homes looks at all of them while it keeps everybody else out.
func (o *Overlay) Bytes() int64 { return o.held.Load() }

// Own lists what this overlay holds itself: files the attacker made or changed, by path. Deleted ones are left out.
func (o *Overlay) Own() []Info {
	o.read()
	defer o.mu.RUnlock()
	out := make([]Info, 0, len(o.files))
	for p, f := range o.files {
		if f != nil && !f.quiet && !f.far && !f.n.more().derived {
			out = append(out, Info{Name: path.Base(p), Path: p, Node: f.n})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

// Gone lists what was deleted of the files that came with the machine, by path, without what is under a directory that is
// gone itself.
func (o *Overlay) Gone() (out []string) {
	o.read()
	defer o.mu.RUnlock()
	gone := func(p string) bool { f, ok := o.files[p]; return ok && f == nil && o.Original(p) != nil }
	for p := range o.files {
		if gone(p) && !gone(path.Dir(p)) {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}

// Used is how many more bytes of a mount's disk are in use than when the machine was as it came: for df.
func (o *Overlay) Used(mount string) int64 {
	o.read()
	defer o.mu.RUnlock()
	return o.taken(mount)
}

func (o *Overlay) taken(mount string) int64 {
	var sum int64
	seen := map[*inode]bool{}
	for p, f := range o.files {
		if Mount(p) != mount {
			continue
		}
		if f != nil && !seen[f] && !f.far {
			seen[f] = true
			sum += Info{Path: p, Node: f.n}.Blocks()
		}
		if n := o.base().nodes[p]; n != nil {
			sum -= Info{Path: p, Node: n}.Blocks()
		}
	}
	return sum * 512
}

func (o *Overlay) get(p string) *Node {
	if f, ok := o.files[p]; ok {
		if f == nil {
			return nil
		}
		return o.now(p, f.n)
	}
	return o.now(p, o.base().nodes[p])
}

// Original is what the machine came with at a clean path, whatever has been done to it since, or nil. It takes no
// lock, so a Live may call it.
func (o *Overlay) Original(p string) *Node { return o.base().nodes[p] }

// OriginalNames lists the names in a directory of the machine as it came. The caller must not change the slice.
func (o *Overlay) OriginalNames(dir string) []string { return o.base().kids[dir] }

// note gives p an entry: f, or nil for a file that is deleted.
func (o *Overlay) note(p string, f *inode) {
	o.news(p)
	if _, ok := o.files[p]; !ok {
		o.charge(entryCost + int64(len(p)))
	}
	o.files[p] = f
	d := path.Dir(p)
	if o.kids[d] == nil {
		o.kids[d] = map[string]struct{}{}
	}
	o.kids[d][path.Base(p)] = struct{}{}
}

// room says whether there is space for n more files and some bytes more.
func (o *Overlay) room(files int, bytes int64) bool {
	return bytes <= 0 && files == 0 || len(o.files)+files <= o.lim.Nodes && o.bytes+bytes+int64(files)*entryCost <= o.lim.Bytes
}

// own returns the inode at p, which must exist, bringing it up from the base tree if need be.
func (o *Overlay) own(p string) *inode {
	if f := o.files[p]; f != nil {
		return f
	}
	n := o.base().nodes[p]
	f := &inode{n: n}
	names := o.base().links[n]
	if names == nil {
		names = []string{p}
	}
	for _, q := range names {
		if _, ok := o.files[q]; !ok {
			o.note(q, f)
			f.names++
		}
	}
	return f
}

func content(n *Node) int64 {
	return int64(len(n.Data)+len(n.Tail())+len(n.Target)) + n.Body.weight() + n.more().Weight
}

// shared reports whether two slices are the same memory.
func shared(a, b []byte) bool { return len(a) == len(b) && (len(a) == 0 || &a[0] == &b[0]) }

// replace changes the file at p, under all its names.
func (o *Overlay) replace(p string, n *Node) error {
	held, files := int64(0), 1
	if f := o.files[p]; f != nil {
		held, files = f.held, 0
	}
	d := int64(0)
	if old := o.get(p); content(n) != content(old) || n.Body != old.Body || !shared(n.Data, old.Data) || !shared(n.Tail(), old.Tail()) {
		d = content(n) - held
	}
	if !o.room(files, d) {
		return syscall.ENOSPC
	}
	f := o.own(p)
	same := shared(n.Data, f.n.Data) && shared(n.Tail(), f.n.Tail()) && n.Size == f.n.Size && n.Body == f.n.Body
	if !same {
		o.lose(f, n)
	}
	mode := n.Mode != f.n.Mode
	f.n, f.quiet, f.far = n, false, f.far && same
	o.news(p)
	f.held += d
	o.charge(d)
	if !same {
		o.wrote(p, f, o.by)
	} else if mode {
		o.rested(p, f)
	}
	return nil
}

// add puts a new file at p.
func (o *Overlay) add(p string, n *Node, now time.Time) error {
	if !o.room(1, content(n)) {
		return syscall.ENOSPC
	}
	last := &o.disk
	if in := Mount(p); memory(in) || in == "/proc" || in == "/sys" {
		last = &o.mem
	}
	*last++
	n.Ino, n.BTime, n.CTime = *last, StampOf(now), StampOf(now)
	f := &inode{n: n, names: 1, held: content(n)}
	o.note(p, f)
	o.charge(content(n))
	o.wrote(p, f, o.by)
	o.touch(path.Dir(p), now)
	return nil
}

// touch gives a directory whose entries changed a new time.
func (o *Overlay) touch(dir string, now time.Time) {
	n := o.get(dir)
	if n == nil {
		return
	}
	quiet := o.files[dir] == nil || o.files[dir].quiet
	c := *n
	c.MTime, c.CTime, c.ATime = now, StampOf(now), StampOf(n.Accessed())
	f := o.own(dir)
	f.n, f.quiet = &c, quiet
}

// drop takes a name away, leaving a mark only where the base has the file.
func (o *Overlay) drop(p string) {
	if f := o.files[p]; f != nil {
		if f.names--; f.names == 0 {
			o.lose(f, nil)
			o.charge(-f.held)
		}
	} else if n := o.base().nodes[p]; len(o.base().links[n]) > 1 { // the other names must know that there is one fewer
		o.own(p).names--
	}
	if o.base().nodes[p] != nil {
		o.note(p, nil)
		return
	}
	o.news(p)
	if _, ok := o.files[p]; ok {
		o.charge(-entryCost - int64(len(p)))
	}
	delete(o.files, p)
	dir := path.Dir(p)
	if delete(o.kids[dir], path.Base(p)); len(o.kids[dir]) == 0 {
		delete(o.kids, dir)
	}
}

// names lists the directory in order.
func (o *Overlay) names(dir string) []string {
	var out []string
	for _, k := range o.base().kids[dir] {
		if f, ok := o.files[path.Join(dir, k)]; !ok || f != nil {
			out = append(out, k)
		}
	}
	for k := range o.kids[dir] {
		p := path.Join(dir, k)
		if o.files[p] != nil && o.base().nodes[p] == nil {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// dirSize is the size a directory shows, or 0 for the usual one.
func (o *Overlay) dirSize(dir string) int64 {
	if memory(Mount(dir)) {
		n := len(o.base().kids[dir])
		for k := range o.kids[dir] {
			p := path.Join(dir, k)
			switch base := o.base().nodes[p] != nil; {
			case base && o.files[p] == nil:
				n--
			case !base && o.files[p] != nil:
				n++
			}
		}
		return 40 + 20*int64(n)
	}
	if len(o.kids[dir]) > 100 {
		return max(o.base().dirs[dir], diskDir(o.names(dir)))
	}
	return o.base().dirs[dir]
}

// Live makes the part of /proc that is different for each session: /proc/self, and the processes that an attacker has
// started or killed; and the control groups of those. It is asked about paths below /proc and /sys/fs/cgroup, and to list
// these and what is in them. It is called with the
// overlay locked, so it must not use an FS; Overlay.Original is safe. A Gen of a node it returns is called without the
// lock. Nothing can be created or removed there, and writes to its files are accepted and forgotten.
type Live interface {
	// Lookup returns the file at p, or nil if there is none. ok false leaves the answer to the ordinary files.
	Lookup(p string) (n *Node, ok bool)
	// List returns the names in dir, in order, given those of the ordinary files.
	List(dir string, names []string) []string
}

// Setter is a Live that does something about what is written to its files. It is called without the locks, and its error
// is the writer's.
type Setter interface {
	Set(p string, data []byte) error
}

// FS is a user's view of an overlay: a working identity over it, with ordinary permission checks. Every path must be
// absolute; use Abs to resolve one against a working directory. A copy of an FS with some fields changed is a view too.
type FS struct {
	o        *Overlay
	UID, GID int
	Groups   []int // the user's other groups
	Now      func() time.Time
	Live     Live // nil: /proc is as the tree has it
	// OnWrite, if set, is told of each file whose content was changed by a write, a copy, a move or a link, and what it
	// is now. It is called without locks held, so it may use the FS.
	OnWrite func(p string, n *Node)
	// By is the visitor whose writes these are, for Settled. Nil means the machine itself: nobody needs to record what it
	// writes. OnLost is told of a file By wrote whose content goes away before it was settled.
	By     any
	OnLost func(w Written)
	Quiet  bool // what this one changes is no news for Moved
	// Idle, if set, is called before a wait for what is made for everybody, and what it returns after it.
	Idle func() (back func())
}

// As returns the view of a user. Now nil means time.Now.
func (o *Overlay) As(uid, gid int) *FS { return &FS{o: o, UID: uid, GID: gid, Now: time.Now} }

// Overlay is what f is a view of.
func (f *FS) Overlay() *Overlay { return f.o }

func (f *FS) now() time.Time {
	if f.Now == nil {
		return time.Now()
	}
	return f.Now()
}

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

// back has the files be there again if they were put away, and others make room for them. The caller holds no lock.
func (f *FS) back() {
	if f.o.away.Load() {
		f.o.wake()
		if f.o.from != nil {
			f.o.from.settle(f.o)
		}
	}
}

func (f *FS) rlock() func() {
	f.o.used.Store(time.Now().UnixNano())
	f.back()
	f.o.read()
	return f.o.mu.RUnlock
}

// lock is for a change. Unlocking lets the homes make room if the change put them over their limit.
func (f *FS) lock() func() {
	f.o.used.Store(time.Now().UnixNano())
	f.back()
	f.o.write()
	f.o.by, f.o.tell, f.o.grows, f.o.quiet = f.By, f.OnLost, false, f.Quiet
	return func() {
		h, tell := f.o.homes, f.o.lostNow()
		f.o.by, f.o.tell = nil, nil // or the files would keep whoever changed them last, and all his processes
		f.o.quiet = false
		f.o.mu.Unlock()
		if h != nil {
			h.settle(f.o)
		}
		tell()
	}
}

func (f *FS) get(p string) *Node {
	if f.Live != nil && asks(p) {
		if n, ok := f.Live.Lookup(p); ok {
			return n
		}
	}
	return f.o.get(p)
}

func (f *FS) names(dir string) []string {
	l := f.o.names(dir)
	if f.Live != nil && (dir == "/proc" || dir == "/sys/fs/cgroup" || asks(dir)) {
		l = f.Live.List(dir, l)
	}
	return l
}

func (f *FS) can(n *Node, bit fs.FileMode) bool {
	if f.UID == 0 {
		return true
	}
	m := n.Mode.Perm()
	switch {
	case n.UID == f.UID:
		m >>= 6
	case n.GID == f.GID || slices.Contains(f.Groups, n.GID):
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
	cur, n := "/", f.get("/")
	for hops := 0; len(todo) > 0; {
		name := todo[0]
		todo = todo[1:]
		switch name {
		case "", ".":
			continue
		case "..":
			cur = path.Dir(cur)
			n = f.get(cur)
			continue
		}
		if n == nil { // a process that ended while its directory was being walked
			return cur, nil, syscall.ENOENT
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
		c := f.get(next)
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
				cur, n = "/", f.get("/")
			}
			continue
		}
		cur, n = next, c
	}
	if n == nil {
		return cur, nil, syscall.ENOENT
	}
	return cur, n, nil
}

func (f *FS) info(name, p string, n *Node) Info {
	i := Info{Name: name, Path: p, Node: n}
	if n.Mode.IsDir() {
		i.size = f.o.dirSize(p)
	}
	return i
}

// measured has a log tell its size, for which it has to be made: that is done when somebody asks for the size, and then
// once. The overlay must not be locked at that time.
func (f *FS) measured(i Info) Info {
	if i.Size == Measured && i.Gen != nil {
		n, now := i.Node, f.now()
		c := *n
		c.with(func(m *More) {
			m.length = sync.OnceValue(func() int64 { return int64(len(f.gen(n, now))) })
			if m.Wrote != nil {
				c.MTime = m.Wrote(now)
			}
		})
		i.Node = &c
	}
	return i
}

// gen makes the content of a file with a Gen.
func (f *FS) gen(n *Node, now time.Time) []byte {
	if f.Idle != nil && n.Waits() {
		defer f.Idle()()
	}
	return n.Gen(now)
}

// Resolve returns p with every symlink followed.
func (f *FS) Resolve(p string) (string, error) {
	defer f.rlock()()
	r, _, err := f.walk(p, true)
	return r, perr("readlink", p, err)
}

// Stat follows symlinks; Lstat does not follow the last one.
func (f *FS) Stat(p string) (Info, error)  { return f.stat(p, true) }
func (f *FS) Lstat(p string) (Info, error) { return f.stat(p, false) }

func (f *FS) stat(p string, follow bool) (Info, error) {
	i, err := f.look(p, follow)
	if err != nil {
		return Info{}, perr("stat", p, err)
	}
	return f.measured(i), nil
}

func (f *FS) look(p string, follow bool) (Info, error) {
	defer f.rlock()()
	r, n, err := f.walk(p, follow)
	if err != nil {
		return Info{}, err
	}
	return f.info(path.Base(path.Clean("/"+p)), r, n), nil
}

// ReadDir lists a directory in name order.
func (f *FS) ReadDir(p string) ([]Info, error) {
	out, err := f.readDir(p)
	for i := range out {
		out[i] = f.measured(out[i])
	}
	return out, err
}

func (f *FS) readDir(p string) ([]Info, error) {
	defer f.rlock()()
	r, n, err := f.walk(p, true)
	switch {
	case err != nil:
		return nil, perr("open", p, err)
	case !n.Mode.IsDir():
		return nil, perr("readdir", p, syscall.ENOTDIR)
	case !f.can(n, 4):
		return nil, perr("open", p, syscall.EACCES)
	}
	names := f.names(r)
	out := make([]Info, 0, len(names))
	for _, k := range names {
		c := path.Join(r, k)
		if n := f.get(c); n != nil {
			out = append(out, f.info(k, c, n))
		}
	}
	return out, nil
}

// Links is a file's link count: its names, or for a directory two and one for each directory in it.
func (f *FS) Links(i Info) int {
	defer f.rlock()()
	if !i.Mode.IsDir() {
		if o := f.o.files[i.Path]; o != nil {
			return o.names
		}
		return max(1, len(f.o.base().links[f.o.base().nodes[i.Path]]))
	}
	n := 2
	for _, k := range f.names(i.Path) {
		if c := f.get(path.Join(i.Path, k)); c != nil && c.Mode.IsDir() {
			n++
		}
	}
	return n
}

// Open reads a file, whatever its size, without holding all of it.
func (f *FS) Open(p string) (*File, error) {
	i, err := f.readable(p)
	if err != nil {
		return nil, err
	}
	head := i.Data
	if i.Gen != nil {
		head = f.gen(i.Node, f.now())
	}
	r := fileOf(i, head)
	r.mark, r.own = f.o.mark, f.o.base().nodes[i.Path] == nil
	return r, nil
}

// MayRead is the error that Open would give, for whoever does not want what is in the file.
func (f *FS) MayRead(p string) error {
	_, err := f.readable(p)
	return err
}

func (f *FS) readable(p string) (Info, error) {
	i, err := f.look(p, true)
	switch {
	case err != nil:
		return i, perr("open", p, err)
	case i.Mode.IsDir():
		return i, perr("read", p, syscall.EISDIR)
	case !f.can(i.Node, 4):
		return i, perr("open", p, syscall.EACCES)
	case i.Mode&fs.ModeSocket != 0:
		return i, perr("open", p, syscall.ENXIO)
	}
	return i, nil
}

// ReadFile returns a file's content, but no more than the first 8 MiB of one that only claims its size. The caller must
// not change it.
func (f *FS) ReadFile(p string) ([]byte, error) {
	r, err := f.Open(p)
	if err != nil {
		return nil, err
	}
	if r.size == int64(len(r.head)) {
		return r.head, nil
	}
	b := make([]byte, min(r.size, maxWhole))
	n, _ := r.ReadAt(b, 0)
	return b[:n], nil
}

// CanExec reports whether the user may execute the file at p.
func (f *FS) CanExec(p string) bool {
	i, err := f.look(p, true)
	if err != nil || i.Mode.IsDir() || i.Mode.Perm()&0o111 == 0 {
		return false
	}
	return f.can(i.Node, 1)
}

// Errno returns the message a Unix program prints for err: "No such file or directory".
func Errno(err error) string {
	var e syscall.Errno
	if errors.As(err, &e) {
		if s, ok := messages[e]; ok {
			return s
		}
	}
	return "Input/output error"
}

// messages are glibc's. The system this runs on may word them differently.
var messages = map[syscall.Errno]string{
	syscall.ENOENT: "No such file or directory", syscall.EACCES: "Permission denied", syscall.EPERM: "Operation not permitted",
	syscall.EISDIR: "Is a directory", syscall.ENOTDIR: "Not a directory", syscall.EEXIST: "File exists",
	syscall.ENOTEMPTY: "Directory not empty", syscall.ENOSPC: "No space left on device", syscall.EROFS: "Read-only file system",
	syscall.ELOOP: "Too many levels of symbolic links", syscall.ENAMETOOLONG: "File name too long",
	syscall.EBUSY: "Device or resource busy", syscall.EINVAL: "Invalid argument", syscall.EXDEV: "Invalid cross-device link",
	syscall.ENXIO: "No such device or address", syscall.EFBIG: "File too large", syscall.EBADF: "Bad file descriptor",
	syscall.EPIPE: "Broken pipe", syscall.ETXTBSY: "Text file busy", syscall.ENOTTY: "Inappropriate ioctl for device",
	syscall.EOPNOTSUPP: "Operation not supported", syscall.ESPIPE: "Illegal seek", syscall.EMLINK: "Too many links",
	syscall.ECONNREFUSED: "Connection refused", syscall.EHOSTUNREACH: "No route to host", syscall.ETIMEDOUT: "Connection timed out",
	syscall.ECONNRESET: "Connection reset by peer",
}
