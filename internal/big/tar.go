package big

import (
	"archive/tar"
	"bytes"
	"encoding/binary"
	"sort"
)

// Member is what is in a tar file: its header, whose size counts, and the first bytes of it. The rest is noise, as what is
// packed looks.
type Member struct {
	tar.Header
	Data []byte
	Body Filler // makes all of it, instead
}

// Filler makes a piece of a file, as a vfs.Maker does.
type Filler interface {
	Fill(b []byte, off int64, mark uint64)
}

// Tar is a tar file that is made as it is read, such as the backup of an application. It is a vfs.Maker.
type Tar struct {
	seed uint64
	text []seg // what is not noise, in order
	made []piece
	size int64
}

type piece struct {
	off, n int64
	by     Filler
}

// NewTar lays the file out.
func NewTar(seed uint64, members []Member) *Tar {
	t := &Tar{seed: seed}
	for _, x := range members {
		var head bytes.Buffer
		h := x.Header
		h.Format = tar.FormatGNU
		_ = tar.NewWriter(&head).WriteHeader(&h) // which cannot fail for a name and a time that somebody wrote down
		t.put(append(head.Bytes(), x.Data...))
		if x.Body != nil {
			t.made = append(t.made, piece{t.size, h.Size, x.Body})
		}
		t.size += max(0, h.Size-int64(len(x.Data)))
		t.put(make([]byte, -t.size&511))
	}
	end := t.size + 1024 // which GNU tar rounds up
	t.put(make([]byte, 1024+(10240-end%10240)%10240))
	return t
}

func (t *Tar) put(b []byte) {
	t.text = append(t.text, seg{off: t.size, n: int64(len(b)), text: b})
	t.size += int64(len(b))
}

// Size is how long the file is.
func (t *Tar) Size() int64 { return t.size }

// Unmarked implements vfs.Unmarked.
func (t *Tar) Unmarked() {}

// Fill implements vfs.Maker.
func (t *Tar) Fill(b []byte, off int64, mark uint64) {
	var w [8]byte
	for i := 0; i < len(b); {
		at := off + int64(i)
		binary.LittleEndian.PutUint64(w[:], mix(t.seed+uint64(at/8))) //nolint:gosec // not negative
		i += copy(b[i:], w[at%8:])
	}
	end := off + int64(len(b))
	for _, s := range t.made {
		if from, to := max(off, s.off), min(end, s.off+s.n); from < to {
			s.by.Fill(b[from-off:to-off], from-s.off, mark)
		}
	}
	t.over(b, off)
}

// over writes what is text over a piece.
func (t *Tar) over(b []byte, off int64) {
	end := off + int64(len(b))
	for i := sort.Search(len(t.text), func(i int) bool { return t.text[i].off+t.text[i].n > off }); i < len(t.text) && t.text[i].off < end; i++ {
		s := t.text[i]
		from := max(off, s.off)
		copy(b[from-off:], s.text[from-s.off:])
	}
}
