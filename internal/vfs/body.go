package vfs

import (
	"encoding/binary"
	"io/fs"
	"slices"
	"syscall"
)

// Maker makes the content of a file that is too big to hold, from any place in it. mark is that of whoever reads: it
// may go into the content, and is the same for one overlay for as long as the seed is.
type Maker interface {
	Fill(b []byte, off int64, mark uint64)
}

// Body is content that is made when it is read: all of a big file, or pieces of some, as split, dd and cat leave them.
// It never changes.
type Body struct {
	parts []part
	size  int64
}

// part is a piece of what a maker makes.
type part struct {
	path string // where the base tree has a file with this content, for a part to be found by after a restart
	key  uint64 // of Made bytes, instead of a path
	m    Maker  // nil: zeros
	at   int64  // where in the body it is
	off  int64  // where in what m makes it begins
	n    int64
}

// maxParts is how many pieces a body may be put together from.
const maxParts = 4096

// made is the content of a file that nobody has said more about: see Made.
type made uint64

func (k made) Fill(b []byte, off int64, _ uint64) {
	var w [8]byte
	for i := 0; i < len(b); {
		at := uint64(off) + uint64(i) //nolint:gosec // not negative
		if at%8 == 0 && len(b)-i >= 8 {
			binary.LittleEndian.PutUint64(b[i:], mix(uint64(k)+at/8))
			i += 8
			continue
		}
		binary.LittleEndian.PutUint64(w[:], mix(uint64(k)+at/8))
		i += copy(b[i:], w[at%8:])
	}
}

// NewBody is the content of the file at p in the base tree, which m makes.
func NewBody(p string, m Maker, size int64) *Body {
	return &Body{parts: []part{{path: p, m: m, n: size}}, size: size}
}

// Size is how long the content is.
func (b *Body) Size() int64 { return b.size }

func (b *Body) fill(p []byte, off int64, mark uint64) {
	i, _ := slices.BinarySearchFunc(b.parts, off, func(x part, off int64) int {
		if x.at+x.n <= off {
			return -1
		}
		return 1
	})
	for ; len(p) > 0 && i < len(b.parts); i++ {
		x := &b.parts[i]
		n := min(int64(len(p)), x.at+x.n-off)
		if x.m == nil {
			clear(p[:n])
		} else {
			x.m.Fill(p[:n], x.off+off-x.at, mark)
		}
		p, off = p[n:], off+n
	}
}

// Slice is a piece of the content.
func (b *Body) Slice(off, n int64) *Body {
	out := &Body{}
	end := min(b.size, off+n)
	for _, x := range b.parts {
		from, to := max(off, x.at), min(end, x.at+x.n)
		if from < to {
			y := x
			y.off, y.n = x.off+from-x.at, to-from
			out.add(y)
		}
	}
	return out
}

func (b *Body) add(x part) {
	x.at = b.size
	b.size += x.n
	if k := len(b.parts) - 1; k >= 0 { // pieces in their order make one again
		l := &b.parts[k]
		if l.m == x.m && l.path == x.path && l.key == x.key && (l.m == nil || l.off+l.n == x.off) {
			l.n += x.n
			return
		}
	}
	b.parts = append(b.parts, x)
}

// Join is one content after another. It is nil if that takes too many pieces.
func (b *Body) Join(c *Body) *Body {
	if len(b.parts)+len(c.parts) > maxParts {
		return nil
	}
	out := &Body{parts: slices.Clone(b.parts), size: b.size}
	for _, x := range c.parts {
		out.add(x)
	}
	return out
}

func zeros(n int64) *Body { return &Body{parts: []part{{n: n}}, size: n} }

func (b *Body) same(c *Body) bool {
	return b == c || b != nil && c != nil && slices.Equal(b.parts, c.parts)
}

// Piece is n bytes of the file from off on as something that a new file can hold without anybody making them. ok is
// false for a file that is held in memory, and where something that is held is in the way.
func (f *File) Piece(off, n int64) (*Body, bool) {
	n = min(n, f.size-off)
	if f.Node.Size <= 0 || off < int64(len(f.head)) || n <= 0 || off+n > f.size-int64(len(f.Tail)) {
		return nil, false
	}
	switch {
	case f.Body != nil:
		return f.Body.Slice(off, n), true
	case f.Rest != Made:
		return zeros(n), true
	}
	return &Body{parts: []part{{key: f.key, m: made(f.key), off: off, n: n}}, size: n}, true
}

// WriteBody makes a file with this content, or adds it to the end of one.
func (f *FS) WriteBody(p string, b *Body, app bool, mode fs.FileMode) error {
	return f.put(p, mode, app, b.size > 0, func(n *Node) error {
		old := &Body{}
		if app && n.Len() > 0 {
			o, ok := newFile(Info{Node: n}, f.now()).Piece(0, n.Len())
			if !ok {
				return syscall.ENOSPC
			}
			old = o
		}
		all := old.Join(b)
		if all == nil {
			return syscall.ENOSPC
		}
		n.Data, n.Size, n.Tail, n.Rest, n.Body = nil, all.size, nil, Made, all
		return f.fits(n)
	})
}

// keptPart is a part in the state directory.
type keptPart struct {
	Path []byte `json:",omitempty"`
	Key  uint64 `json:",omitempty"`
	Off  int64  `json:",omitempty"`
	N    int64
}

func (b *Body) kept() (out []keptPart) {
	if b != nil {
		for _, x := range b.parts {
			out = append(out, keptPart{[]byte(x.path), x.key, x.off, x.n})
		}
	}
	return out
}

// body puts one together again. It is nil if a file it is of is no longer there.
func (t *Tree) body(kept []keptPart) *Body {
	b := &Body{}
	for _, k := range kept {
		x := part{path: string(k.Path), key: k.Key, off: k.Off, n: k.N}
		if k.Off < 0 || k.N <= 0 || k.Off > maxSize || k.N > maxSize || b.size > maxSize || len(b.parts) == maxParts {
			return nil
		}
		switch n := t.nodes[x.path]; {
		case x.path == "" && x.key != 0:
			x.m = made(x.key)
		case x.path == "":
		case n == nil || n.Body == nil || len(n.Body.parts) != 1 || k.Off+k.N > n.Body.size:
			return nil
		default:
			x.m = n.Body.parts[0].m
		}
		b.add(x)
	}
	return b
}
