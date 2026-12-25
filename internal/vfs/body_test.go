package vfs

import (
	"bytes"
	"io"
	"testing"
	"time"
)

type counter struct{}

func (*counter) Fill(b []byte, off int64, mark uint64) {
	for i := range b {
		b[i] = byte(off+int64(i))*7 + byte((off+int64(i))>>8) + byte(mark)
	}
}

type memory1 map[string][]byte

func (m memory1) Load(k string) []byte    { return m[k] }
func (m memory1) Save(k string, b []byte) { m[k] = b }

// What is cut out of a big file, put together, copied and brought back after a restart is what it was cut from.
func TestPiecesOfABody(t *testing.T) {
	const size = 1 << 40
	at := time.Unix(1700000000, 0)
	tree := NewTree(at)
	tree.Add("/raid/big", &Node{Mode: 0o644, MTime: at, Size: size, Body: NewBody("/raid/big", &counter{}, size)})
	tree.Dir("/tmp", 0o777, at)
	tree.Freeze()
	store := memory1{}
	homes := func() *Homes {
		h := NewHomes(tree, 4)
		h.Mark = func(k string) uint64 { return uint64(k[0]) }
		h.Keep(store)
		return h
	}
	h := homes()
	f := h.For("a").As(0, 0)
	read := func(f *FS, p string, off, n int64) []byte {
		t.Helper()
		r, err := f.Open(p)
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(io.NewSectionReader(r, off, n))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	piece := func(off, n int64) *Body {
		r, _ := f.Open("/raid/big")
		b, ok := r.Piece(off, n)
		if !ok {
			t.Fatal("no piece")
		}
		return b
	}
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	const cut = 5<<30 + 13
	check(f.WriteBody("/tmp/1", piece(0, cut), false, 0o644))
	check(f.WriteBody("/tmp/2", piece(cut, 100<<20), false, 0o644))
	check(f.Copy("/tmp/1", "/tmp/all", 0o644))
	two, _ := f.Open("/tmp/2")
	b, _ := two.Piece(0, 1<<40)
	check(f.WriteBody("/tmp/all", b, true, 0o644))
	check(f.Truncate("/tmp/2", 200<<20, false, 0o644))
	for range 2 {
		if i, _ := f.Stat("/tmp/all"); i.Len() != cut+100<<20 || len(i.Body.parts) != 1 {
			t.Fatalf("%d bytes in %d parts", i.Len(), len(i.Body.parts))
		}
		if !bytes.Equal(read(f, "/tmp/all", cut-500, 1000), read(f, "/raid/big", cut-500, 1000)) {
			t.Error("differs across the cut")
		}
		if got := read(f, "/tmp/2", 100<<20-10, 20); !bytes.Equal(got[:10], read(f, "/raid/big", cut+100<<20-10, 10)) || !bytes.Equal(got[10:], make([]byte, 10)) {
			t.Error("differs at the end", got)
		}
		h.Save()
		f = homes().For("a").As(0, 0)
	}
	if other := h.For("b").As(0, 0); bytes.Equal(read(other, "/raid/big", 0, 100), read(f, "/raid/big", 0, 100)) {
		t.Error("no mark")
	}
	if n := f.o.Bytes(); n > 4096 {
		t.Error("holds", n)
	}
}
