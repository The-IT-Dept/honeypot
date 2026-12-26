package vfs

import (
	"encoding/binary"
	"io/fs"
	"path"
	"slices"
	"syscall"
)

// Maker makes the content of a file that is too big to hold, from any place in it. mark is that of whoever reads: it
// may go into the content, and is the same for one overlay for as long as the seed is.
type Maker interface {
	Fill(b []byte, off int64, mark uint64)
}

// Unmarked is a Maker whose content is the same for everybody.
type Unmarked interface{ Unmarked() }

// marked reports whether anything in b tells one reader's copy from another's.
func (b *Body) marked() bool {
	for _, x := range b.parts {
		if _, no := x.m.(Unmarked); x.m != nil && !no {
			return true
		}
	}
	return false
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

// Unmarked implements Unmarked.
func (made) Unmarked() {}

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

// Noisy is a Maker of which stretches are numbers that no words are in. Run says how much there is from a place on that
// is all of the one kind or all of the other.
type Noisy interface {
	Run(off int64) (n int64, noise bool)
}

// run is Run of the content.
func (b *Body) run(off int64) (int64, bool) {
	for i := range b.parts {
		x := &b.parts[i]
		if off >= x.at+x.n {
			continue
		}
		left := x.at + x.n - off
		if m, ok := x.m.(Noisy); ok {
			n, noise := m.Run(x.off + off - x.at)
			return min(n, left), noise
		}
		_, words := x.m.(*held)
		return left, !words
	}
	return 0, false
}

// Run says how much there is of the file from off on that is all noise, which is made of the seed and has no words in
// it, or that has none of that: so a search for words need not go through all of what a model weighs.
func (f *File) Run(off int64) (n int64, noise bool) {
	tail := f.size - int64(len(f.Tail))
	switch {
	case off >= f.size:
		return 0, false
	case f.Node.Size <= 0 || off >= tail:
		return f.size - off, false
	case off < int64(len(f.head)):
		return int64(len(f.head)) - off, false
	case f.Body == nil:
		return tail - off, true
	}
	n, noise = f.Body.run(off)
	return min(n, tail-off), noise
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

// held is a text between the pieces of others.
type held struct{ b []byte }

// Unmarked implements Unmarked.
func (h *held) Unmarked() {}

func (h *held) Fill(b []byte, off int64, _ uint64) { copy(b, h.b[off:]) }

// Held is content that is kept in memory, to go between pieces of big files.
func Held(b []byte) *Body {
	return &Body{parts: []part{{m: &held{slices.Clone(b)}, n: int64(len(b))}}, size: int64(len(b))}
}

// gz is content as gzip packs what does not get smaller: in blocks that hold it as it is. So the packed file can be made
// from any place too.
type gz struct{ of *Body }

const gzBlock = 65535

func (g *gz) Fill(b []byte, off int64, mark uint64) {
	for len(b) > 0 {
		i, at := off/(gzBlock+5), off%(gzBlock+5)
		size := min(gzBlock, g.of.size-i*gzBlock)
		var n int
		if at < 5 {
			last := byte(0)
			if (i+1)*gzBlock >= g.of.size {
				last = 1
			}
			l := uint16(size) //nolint:gosec // at most 65535
			n = copy(b, []byte{last, byte(l), byte(l >> 8), byte(^l), byte(^l >> 8)}[at:])
		} else {
			n = int(min(int64(len(b)), size+5-at))
			g.of.fill(b[:n], i*gzBlock+at-5, mark)
		}
		b, off = b[n:], off+int64(n)
	}
}

// Gzipped is a gzip file of the content, whose sum the caller has reckoned. head is what comes before the first block.
func (b *Body) Gzipped(head []byte, sum uint32) *Body {
	size := b.size + (b.size+gzBlock-1)/gzBlock*5
	tail := binary.LittleEndian.AppendUint32(binary.LittleEndian.AppendUint32(nil, sum), uint32(b.size)) //nolint:gosec // as gzip has it
	return Held(head).Join(&Body{parts: []part{{m: &gz{b}, n: size}}, size: size}).Join(Held(tail))
}

// Packed is what a file that Gzipped made is of.
func (f *File) Packed() (*Body, bool) {
	if f.Body == nil || len(f.Body.parts) != 3 {
		return nil, false
	}
	x := f.Body.parts[1]
	g, ok := x.m.(*gz)
	if !ok || x.off != 0 {
		return nil, false
	}
	return g.of, true
}

// View is a file with this content that is in no directory.
func (f *FS) View(b *Body, name string) *File {
	v := newFile(Info{Path: name, Node: &Node{Mode: 0o644, Size: b.size, Rest: Made, Body: b, MTime: f.now()}}, f.now())
	v.mark = f.o.mark
	return v
}

// weight is how much memory the pieces take.
func (b *Body) weight() (n int64) {
	if b == nil || len(b.parts) < 2 {
		return 0
	}
	for _, x := range b.parts {
		if n += 64; x.m != nil {
			switch m := x.m.(type) {
			case *held:
				n += int64(len(m.b))
			case *gz:
				n += m.of.weight()
			}
		}
	}
	return n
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
	Text []byte     `json:",omitempty"`
	Gzip []keptPart `json:",omitempty"`
}

func (b *Body) kept() (out []keptPart) {
	if b != nil {
		for _, x := range b.parts {
			k := keptPart{Path: []byte(x.path), Key: x.key, Off: x.off, N: x.n}
			if h, ok := x.m.(*held); ok {
				k.Off, k.Text = 0, h.b[x.off:x.off+x.n]
			}
			if g, ok := x.m.(*gz); ok {
				k.Gzip = g.of.kept()
			}
			out = append(out, k)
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
		case len(k.Text) > 0:
			if k.Off != 0 || k.N != int64(len(k.Text)) {
				return nil
			}
			x.m = &held{k.Text}
		case len(k.Gzip) > 0:
			of := t.body(k.Gzip)
			if of == nil || k.Off+k.N > of.size+(of.size+gzBlock-1)/gzBlock*5 {
				return nil
			}
			x.m = &gz{of}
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

// Mark is that of what is made for whoever this file system is of.
func (f *FS) Mark() uint64 { return f.o.mark }

// Stock is the file at p as the machine came, whatever the visitor has done to it since: what another service has a
// copy of. It has the visitor's mark all the same.
func (f *FS) Stock(p string) (*File, bool) {
	n := f.o.base.nodes[p]
	if n == nil || !n.Mode.IsRegular() {
		return nil, false
	}
	v := newFile(Info{Path: p, Name: path.Base(p), Node: n}, f.now())
	v.mark = f.o.mark
	return v, true
}

// StockIn lists the files that a directory came with.
func (f *FS) StockIn(dir string) (l []Info) {
	for _, k := range f.o.base.kids[dir] {
		if p := path.Join(dir, k); f.o.base.nodes[p] != nil && f.o.base.nodes[p].Mode.IsRegular() {
			l = append(l, Info{Path: p, Name: k, Node: f.o.base.nodes[p]})
		}
	}
	return l
}
