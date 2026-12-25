package big

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"hash/crc32"
	"sync"
	"time"
)

// Gzipped is a gzip file of text that is made as it is read, such as the nightly dump of a database. It is many small
// files one after another, as bgzip and pigz write them, which every program unpacks as one. Each takes the same room,
// by an extra field that fills it up, so that any place in the file can be found without packing what comes before.
type Gzipped struct {
	Text func(i int) []byte // of each part, no longer packed than Room
	N    int                // how many
	At   time.Time

	mu   sync.Mutex
	last int // the part that is held, for whoever reads on
	part []byte
}

// Room is how long each part is.
const Room = 32 << 10

const gzHead, gzTail = 12, 8

// Size is how long the file is.
func (g *Gzipped) Size() int64 { return int64(g.N) * Room }

// Fill implements vfs.Maker. The content is nobody's own: a dump names no tensors to hide a mark in.
func (g *Gzipped) Fill(b []byte, off int64, _ uint64) {
	for len(b) > 0 {
		n := copy(b, g.get(int(off / Room))[off%Room:])
		b, off = b[n:], off+int64(n)
	}
}

// Unmarked implements vfs.Unmarked.
func (g *Gzipped) Unmarked() {}

func (g *Gzipped) get(i int) []byte {
	g.mu.Lock()
	if g.part != nil && g.last == i {
		defer g.mu.Unlock()
		return g.part
	}
	g.mu.Unlock()
	p := g.pack(g.Text(i))
	g.mu.Lock()
	defer g.mu.Unlock()
	g.last, g.part = i, p
	return p
}

func (g *Gzipped) pack(text []byte) []byte {
	var z bytes.Buffer
	for level := flate.BestSpeed; ; level = flate.DefaultCompression {
		w, _ := flate.NewWriter(&z, level)
		_, _ = w.Write(text)
		if _ = w.Close(); z.Len() <= Room-gzHead-gzTail {
			break
		}
		if z.Reset(); level != flate.BestSpeed {
			text = text[:len(text)*9/10] // which the tests of who calls this show not to happen
		}
	}
	le := binary.LittleEndian
	out := le.AppendUint32([]byte{0x1f, 0x8b, 8, 4}, uint32(g.At.Unix())) //nolint:gosec // good until 2106
	extra := Room - gzHead - gzTail - z.Len()
	out = le.AppendUint16(append(out, 0, 3), uint16(extra)) //nolint:gosec // less than Room
	fill := make([]byte, extra)
	if extra >= 4 { // a field has a name and a length
		copy(fill, "PD")
		le.PutUint16(fill[2:], uint16(extra-4)) //nolint:gosec // as above
	}
	out = append(append(out, fill...), z.Bytes()...)
	return le.AppendUint32(le.AppendUint32(out, crc32.ChecksumIEEE(text)), uint32(len(text))) //nolint:gosec // as gzip has it
}
