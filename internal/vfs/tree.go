package vfs

import (
	"bytes"
	"hash/fnv"
	"io/fs"
	"maps"
	"path"
	"slices"
	"strings"
	"time"
)

// Tree is a base file system. Build it, then stop changing it: reads take no lock.
type Tree struct {
	nodes map[string]*Node
	same  map[string]string   // a hard link to the name it was made from
	kids  map[string][]string // directory to the sorted names in it, built by Freeze
	links map[*Node][]string  // the names of a file with more than one
	dirs  map[string]int64    // sizes of directories too full for one block
	last  uint64              // the highest inode number on the disk
}

// NewTree returns a tree holding only "/".
func NewTree(at time.Time) *Tree {
	return &Tree{nodes: map[string]*Node{"/": {Mode: fs.ModeDir | 0o755, MTime: at}}, same: map[string]string{}}
}

// Add puts n at p, making missing parents as root-owned 0755 directories with n's time.
func (t *Tree) Add(p string, n *Node) {
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	p = path.Clean(p) // which is p itself as a rule: it makes no other string for the map to hold
	for d := path.Dir(p); ; d = path.Dir(d) {
		if _, ok := t.nodes[d]; !ok {
			t.nodes[d] = &Node{Mode: fs.ModeDir | 0o755, MTime: n.MTime}
		}
		if d == "/" {
			break
		}
	}
	t.nodes[p] = n
	delete(t.same, p)
	t.kids = nil
}

// Len is how many files and directories there are.
func (t *Tree) Len() int { return len(t.nodes) }

// Has reports whether something was added at p.
func (t *Tree) Has(p string) bool { return t.nodes[path.Clean("/"+p)] != nil }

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

// Again gives the file at p, which must be there, what it holds once a visitor has had the machine restarted.
func (t *Tree) Again(p string, f func(down, boot, now time.Time) []byte) {
	t.nodes[path.Clean("/"+p)].with(func(m *More) { m.Again = f })
}

// Drop takes files out again, and directories with all that is in them. It must be called before Freeze.
func (t *Tree) Drop(paths ...string) {
	for p := range t.nodes {
		for _, d := range paths {
			if strings.HasPrefix(p, d) && (len(p) == len(d) || p[len(d)] == '/') { // to join them each time is most of the work
				delete(t.nodes, p)
				delete(t.same, p)
			}
		}
	}
}

// Each calls f with everything in the tree, a directory before what is in it. Only before Freeze may f change a node.
func (t *Tree) Each(f func(p string, n *Node)) {
	for _, p := range slices.Sorted(maps.Keys(t.nodes)) {
		f(p, t.nodes[p])
	}
}

// HardLink gives the file at old, which must be there, another name.
func (t *Tree) HardLink(p, old string) {
	p, old = path.Clean("/"+p), path.Clean("/"+old)
	if first, ok := t.same[old]; ok {
		old = first
	}
	t.Add(p, t.nodes[old])
	t.same[p] = old
}

// Gen adds a file whose content is made on each read.
func (t *Tree) Gen(p string, mode fs.FileMode, at time.Time, f func(now time.Time) []byte) {
	n := &Node{Mode: mode, MTime: at, Gen: f}
	if in := Mount(path.Clean("/" + p)); in != "/proc" && in != "/sys" {
		n.Size = Measured
	}
	t.Add(p, n)
}

// Like shares the contents of files that are the same in from, which most are when both are machines of one kind. It is
// for a tree that nobody uses yet.
func (t *Tree) Like(from *Tree) {
	for p, n := range t.nodes {
		if o := from.nodes[p]; o != nil && len(n.Data) > 0 && bytes.Equal(n.Data, o.Data) {
			n.Data = o.Data
		}
	}
}

// Freeze builds the directory index and numbers the inodes. Overlay calls need it done first.
func (t *Tree) Freeze() *Tree {
	paths := make([]string, 0, len(t.nodes))
	many := map[string]int{}
	for p := range t.nodes {
		if paths = append(paths, p); p != "/" {
			many[path.Dir(p)]++
		}
	}
	slices.Sort(paths)
	// All names are in one array, and what a map has grown by is left behind: there are many trees, and they stay.
	names := make([]string, 0, len(paths))
	t.kids = make(map[string][]string, len(many))
	nodes := make(map[string]*Node, len(paths))
	for _, p := range paths {
		if nodes[p] = t.nodes[p]; p == "/" {
			continue
		}
		d := path.Dir(p)
		k, ok := t.kids[d]
		if !ok {
			n := len(names)
			names = names[:n+many[d]]
			k = names[n:n:len(names)]
		}
		t.kids[d] = append(k, path.Base(p))
	}
	t.nodes = nodes
	t.dirs = map[string]int64{}
	for d, k := range t.kids {
		slices.Sort(k)
		if n := diskDir(k); n > 4096 {
			t.dirs[d] = n
		}
	}
	t.number(paths)
	return t
}

// diskDir estimates the size of an ext4 directory: one block until that is full, then an index and blocks that are
// about two thirds full.
func diskDir(names []string) int64 {
	n := 24
	for _, k := range names {
		n += (8 + len(k) + 3) &^ 3
	}
	if n <= 4084 {
		return 4096
	}
	return (int64(n)/2800 + 2) * 4096
}

// groupInodes is how many inodes an ext4 block group has. The files of a directory get numbers in one group.
const groupInodes = 8192

// number gives every file an inode number that is unique on its mount and stays the same from one start to the next. A
// node added at several paths becomes several files, except through HardLink. paths are all there are, in order.
func (t *Tree) number(paths []string) {
	t.links = map[*Node][]string{}
	salt := t.nodes["/"].MTime.Unix() // differs between installs
	hash := func(s string) uint64 {
		h := fnv.New64a()
		_, _ = h.Write([]byte(s))
		return mix(h.Sum64() ^ uint64(salt)) //nolint:gosec // any number will do
	}
	type spot struct {
		mount string
		ino   uint64
	}
	used, next := map[spot]bool{}, map[spot]uint64{}
	for _, p := range paths {
		if _, ok := t.same[p]; ok {
			continue
		}
		in, dir := Mount(p), path.Dir(p)
		var ino uint64
		switch {
		case p == "/":
			ino = 2
		case p == in:
			ino = 1
			if !memory(in) && in != "/proc" && in != "/sys" {
				ino = 2
			}
		case in == "/proc" && dir == "/proc" && (p[6] < '0' || p[6] > '9'):
			ino = 4026531841 // the kernel's own entries
		case in == "/proc":
			ino = 100_000 + hash(dir)%30_000_000
		case in == "/sys" || memory(in):
			ino = 2
		case t.nodes[p].Mode.IsDir():
			ino = hash(p)%14_000*groupInodes + 1
		default:
			ino = hash(dir)%14_000*groupInodes + 12
		}
		from := spot{in, ino}
		for ino = max(ino, next[from]); used[spot{in, ino}]; {
			ino++
		}
		next[from] = ino + 1
		used[spot{in, ino}] = true
		if in == "/" {
			t.last = max(t.last, ino)
		}
		c := *t.nodes[p]
		c.Ino = ino
		t.nodes[p] = &c
	}
	for p, old := range t.same {
		n := t.nodes[old]
		t.nodes[p] = n
		if len(t.links[n]) == 0 {
			t.links[n] = []string{old}
		}
		t.links[n] = append(t.links[n], p)
	}
}

// asks reports whether p is where a Live is asked.
func asks(p string) bool {
	return strings.HasPrefix(p, "/proc/") || strings.HasPrefix(p, "/sys/fs/cgroup/")
}
