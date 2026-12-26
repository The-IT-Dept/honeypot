// Package big makes the content of files that are too big to hold: the weights of a model, the state of its optimizer,
// a shard of tokens. Every byte follows from the seed, the name of the file, its place in the file and the mark of
// whoever reads it, so any piece can be made when it is asked for, in any order and by any number of connections, and is
// the same each time. What is made stands up to being read: a checkpoint is a zip file that torch.load takes, with the
// tensors of the model it is of, whose numbers are spread like those of trained weights.
package big

import (
	"encoding/binary"
	"math"
	"sort"
	"sync"
)

// chunk is the piece in which tensors are made.
const chunk = 4096

// Blob is the content of one file. It is a vfs.Maker.
type Blob struct {
	key  *Key
	size int64
	segs []seg
	late []late
}

// seg is a run of bytes: a text, or a tensor.
type seg struct {
	off, n int64
	text   []byte
	t      *tensor
}

// late is a few bytes that depend on who reads them.
type late struct {
	off int64
	n   int
	of  func(mark uint64) []byte
}

// Size is how long the file is.
func (b *Blob) Size() int64 { return b.size }

// Weight is about how much memory it takes to know what is where in the file.
func (b *Blob) Weight() int64 {
	n := int64(len(b.segs))*200 + int64(len(b.late))*64
	for i := range b.segs {
		n += int64(len(b.segs[i].text))
	}
	return n
}

func (b *Blob) text(t []byte) {
	if len(t) > 0 {
		b.segs = append(b.segs, seg{off: b.size, n: int64(len(t)), text: t})
		b.size += int64(len(t))
	}
}

func (b *Blob) tensor(t *tensor) {
	if t.n > 0 {
		b.segs = append(b.segs, seg{off: b.size, n: t.n, t: t})
		b.size += t.n
	}
}

// Fill makes the bytes from off on, all of which must be in the file.
func (b *Blob) Fill(p []byte, off int64, mark uint64) {
	i := sort.Search(len(b.segs), func(i int) bool { return b.segs[i].off+b.segs[i].n > off })
	end := off + int64(len(p))
	for at := off; at < end && i < len(b.segs); i++ {
		s := &b.segs[i]
		q := p[at-off : min(end, s.off+s.n)-off]
		if s.t != nil {
			s.t.fill(q, at-s.off, b.key, mark)
		} else {
			copy(q, s.text[at-s.off:])
		}
		at += int64(len(q))
	}
	for _, l := range b.late {
		if l.off < end && l.off+int64(l.n) > off {
			t := l.of(mark)
			for k := range l.n {
				if at := l.off + int64(k); at >= off && at < end {
					p[at-off] = t[k]
				}
			}
		}
	}
}

// Run implements vfs.Noisy: tensors are noise.
func (b *Blob) Run(off int64) (n int64, noise bool) {
	i := sort.Search(len(b.segs), func(i int) bool { return b.segs[i].off+b.segs[i].n > off })
	if i == len(b.segs) {
		return 0, false
	}
	noise = b.segs[i].t != nil
	end := off
	for ; i < len(b.segs) && (b.segs[i].t != nil) == noise; i++ {
		end = b.segs[i].off + b.segs[i].n
	}
	return end - off, noise
}

// Kind is what the numbers of a tensor are.
type Kind uint8

// The kinds of numbers.
const (
	F32 Kind = iota
	BF16
	F8     // float8_e4m3fn
	Tokens // numbers of words of a vocabulary, in 32 bits
	Bits   // small numbers packed into 32 bits, which look like noise
)

func (k Kind) size() int64 { return [...]int64{4, 2, 1, 4, 4}[k] }

// tensor is a run of numbers.
type tensor struct {
	n      int64
	kind   Kind
	key    uint64 // of its numbers, which later checkpoints of a run have as well
	step   uint64 // of the bits in them that those do not
	spread spread
	even   bool   // all rows are alike
	crc    uint32 // of the first chunk, in a file that has to tell
	summed bool
}

// spread is how the numbers of a tensor are spread: round a middle, by so much, or their squares.
type spread struct {
	mid, dev float32
	square   bool
	words    int32 // of a vocabulary
}

const (
	buckets = 4096
	normal  = 1.4142135623730951
)

// tables hold the number for each of so many equal parts of a distribution.
var tables sync.Map // shape to *table

type shape struct {
	spread
	kind Kind
}

type table struct {
	high []uint16 // the upper half of a float32, which is a bfloat16
	byte []uint8  // a float8_e4m3fn
	word []uint32
	wide []uint32 // how many words a part has
}

func (s shape) table() *table {
	if t, ok := tables.Load(s); ok {
		return t.(*table)
	}
	t := &table{}
	switch s.kind {
	case Bits:
		return t
	case Tokens: // by Zipf's law: the n-th word comes 1/n times as often as the first
		t.word, t.wide = make([]uint32, buckets), make([]uint32, buckets)
		most := math.Log(float64(s.words))
		for i := range buckets {
			lo, hi := math.Exp(float64(i)/buckets*most), math.Exp(float64(i+1)/buckets*most)
			t.word[i] = uint32(lo - 1)
			t.wide[i] = min(uint32(max(1, hi-lo)), uint32(s.words)-t.word[i]) //nolint:gosec // positive
		}
	case F8:
		t.byte = make([]uint8, buckets)
	default:
		t.high = make([]uint16, buckets)
	}
	for i := range buckets {
		z := normal * math.Erfinv(2*(float64(i)+0.5)/buckets-1)
		z *= 0.93 + 0.035*z*z // trained weights have longer tails
		v := float64(s.mid) + float64(float64(s.dev)*z)
		if s.square {
			v = float64(s.dev) * z * z
		}
		if t.high != nil {
			t.high[i] = uint16(math.Float32bits(float32(v)) >> 16) //nolint:gosec // its upper half
		}
		if t.byte != nil {
			t.byte[i] = e4m3(v)
		}
	}
	got, _ := tables.LoadOrStore(s, t)
	return got.(*table)
}

// e4m3 is a number in the float8 format of that name, rounded down.
func e4m3(v float64) uint8 {
	var sign uint8
	if v < 0 {
		sign, v = 0x80, -v
	}
	f, e := math.Frexp(v) // f in [0.5, 1)
	e += 6                // the exponent of 2f with a bias of 7
	switch {
	case e <= 0:
		return sign | uint8(v*512) // subnormal: eighths of 2^-6
	case e > 15 || e == 15 && f >= 15.0/16:
		return sign | 0x7e
	}
	return sign | uint8(e)<<3 | uint8((2*f-1)*8) //nolint:gosec // 4 bits and 3
}

// mix is the output step of SplitMix64: it turns neighbouring numbers into unrelated ones.
func mix(x uint64) uint64 {
	x += 0x9e3779b97f4a7c15
	x = (x ^ x>>30) * 0xbf58476d1ce4e5b9
	x = (x ^ x>>27) * 0x94d049bb133111eb
	return x ^ x>>31
}

// Mix makes a number of another, as good as at random, for who fills a file by places in it.
func Mix(x uint64) uint64 { return mix(x) }

// fill makes the bytes from off on.
func (t *tensor) fill(p []byte, off int64, k *Key, mark uint64) {
	var held [chunk]byte
	for len(p) > 0 {
		i, from := off/chunk, off%chunk
		n := min(chunk, t.n-i*chunk)
		b := held[:n]
		if from == 0 && int64(len(p)) >= n {
			b = p[:n:n]
			t.chunk(b, i, k, mark)
		} else {
			t.chunk(b, i, k, mark)
			n = int64(copy(p, b[from:]))
		}
		p = p[n:]
		off += n
	}
}

// chunk makes the i-th chunk, which is shorter than the others if it is the last. A short one has no mark, so that its
// CRC is the same for everybody.
func (t *tensor) chunk(b []byte, i int64, k *Key, mark uint64) {
	s := t.spread
	if !t.even { // rows differ in how much they have learnt
		s.dev *= [4]float32{0.85, 0.95, 1.05, 1.2}[mix(t.key^uint64(i/4))>>62] //nolint:gosec // not negative
	}
	t.numbers(b, shape{s, t.kind}.table(), uint64(i)*chunk/8) //nolint:gosec // not negative
	if len(b) < chunk {
		return
	}
	if k != nil {
		n := len(b)
		if t.summed { // fix needs the end
			n -= 128
		}
		k.put(b[:n], mark)
	}
	if t.summed {
		fix(b, mul(t.crc, power(step, uint64(i)))) //nolint:gosec // not negative
	}
}

// numbers makes the numbers of a chunk, of which the first eight bytes are the at-th of the tensor.
func (t *tensor) numbers(b []byte, d *table, at uint64) {
	if t.kind == F32 && len(b)%8 == 0 { // which is most of what is ever read
		high := (*[buckets]uint16)(d.high)
		for ; len(b) >= 8; b = b[8:] {
			r, s := mix(t.key+at), (at+t.step)*0x9e3779b97f4a7c15
			binary.LittleEndian.PutUint64(b, uint64(high[r&4095])<<16|(r>>12^s>>40)&0xffff|uint64(high[r>>28&4095])<<48|((r>>40^s>>20)&0xffff)<<32)
			at++
		}
		return
	}
	var last [8]byte
	for i := 0; i < len(b); i += 8 {
		r := mix(t.key + at)
		var v uint64
		switch t.kind {
		case Bits:
			v = r
		case F32:
			s := (at + t.step) * 0x9e3779b97f4a7c15
			v = uint64(d.high[r&4095])<<16 | (r>>12^s>>40)&0xffff
			v |= uint64(d.high[r>>28&4095])<<48 | ((r>>40^s>>20)&0xffff)<<32
		case BF16:
			v = uint64(d.high[r&4095]) | uint64(d.high[r>>12&4095])<<16 | uint64(d.high[r>>24&4095])<<32 | uint64(d.high[r>>36&4095])<<48
		case F8:
			for j := 0; j < 5; j++ {
				v |= uint64(d.byte[r>>(12*j)&4095]) << (8 * j)
			}
			r = mix(r)
			for j := range 3 {
				v |= uint64(d.byte[r>>(12*j)&4095]) << (40 + 8*j)
			}
		case Tokens:
			a, z := r&4095, r>>32&4095
			v = uint64(d.word[a]+uint32((r>>12&0xffff)*uint64(d.wide[a])>>16)) | uint64(d.word[z]+uint32((r>>44&0xffff)*uint64(d.wide[z])>>16))<<32 //nolint:gosec // below the vocabulary
		}
		at++
		if i+8 <= len(b) {
			binary.LittleEndian.PutUint64(b[i:], v)
		} else {
			binary.LittleEndian.PutUint64(last[:], v)
			copy(b[i:], last[:])
		}
	}
}

// sum is the CRC of all of the tensor, which from now on its chunks see to.
func (t *tensor) sum() uint32 {
	t.summed, t.crc = true, uint32(mix(t.key^t.step^0x637263)|1) //nolint:gosec // any number but 0 will do
	n := t.n / chunk
	c := crcOf(t.crc, n)
	if left := t.n % chunk; left > 0 {
		b := make([]byte, left)
		t.chunk(b, n, nil, 0)
		c = join(c, sumOf(b), left)
	}
	return c
}
