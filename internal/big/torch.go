package big

import (
	"encoding/binary"
	"fmt"
	"math"
	"strconv"
)

// Tensor is one of a model's: its name in the file, and what is in it.
type Tensor struct {
	Name  string
	Shape []int64
	Kind  Kind
	Mid   float64 // round which its numbers are; of Tokens, how many words there are
	Dev   float64 // and how far from it, about
	// Square is for the second moment of an optimizer, which has no negative numbers.
	Square bool
	Held   []byte // what is in it, if somebody knows
}

func (t Tensor) count() int64 {
	n := int64(1)
	for _, d := range t.Shape {
		n *= d
	}
	return n
}

// make gives the tensor its numbers. step tells the checkpoints of one run apart.
func (t Tensor) make(seed uint64, step int64) *tensor {
	key := mix(seed)
	for i := range len(t.Name) {
		key = mix(key ^ uint64(t.Name[i]))
	}
	x := &tensor{n: t.count() * t.Kind.size(), kind: t.Kind, key: key, step: uint64(step) * 0x9e3779b97f4a7c15, even: len(t.Shape) < 2} //nolint:gosec // any number will do
	if t.Kind == Tokens {
		x.spread, x.even = spread{words: int32(t.Mid)}, true //nolint:gosec // the size of a vocabulary
		return x
	}
	// Not every tensor gets a table of its own.
	dev := math.Exp2(math.Round(4*math.Log2(t.Dev)) / 4)
	x.spread = spread{mid: float32(math.Round(t.Mid*32) / 32), dev: float32(dev), square: t.Square}
	return x
}

// Torch is a file that torch.save has written.
type Torch struct {
	Name    string // of the archive: that of the file, without its ending
	Device  string // which the tensors were on
	Tensors []Tensor
	Modules []string // of a state dict, whose versions it has
	Seed    uint64
	Step    int64
	// Pickle writes something other than a dict of the tensors. It gets a function that writes the i-th of them.
	Pickle func(p *Pickler, tensor func(i int))
}

// Blob lays the file out.
func (t Torch) Blob(k *Key) *Blob {
	p := &Pickler{memo: map[string]int{}}
	p.b = append(p.b, 0x80, 2)
	tensor := func(i int) { p.tensor(t.Tensors[i], strconv.Itoa(i), t.Device) }
	if t.Pickle != nil {
		t.Pickle(p, tensor)
	} else {
		p.stateDict(t.Tensors, t.Modules, tensor)
	}
	p.b = append(p.b, '.')

	z := &archive{b: &Blob{key: k}, name: t.Name}
	z.member("data.pkl", p.b)
	z.member(".format_version", []byte("1"))
	z.member(".storage_alignment", []byte("64"))
	z.member("byteorder", []byte("little"))
	for i, x := range t.Tensors {
		if name := "data/" + strconv.Itoa(i); x.Held != nil {
			z.member(name, x.Held)
		} else {
			z.tensor(name, x.make(t.Seed, t.Step))
		}
	}
	z.member("version", []byte("3\n"))
	z.end(uint64(len(t.Tensors)) ^ t.Seed)
	return z.b
}

// archive is a zip file as PyTorch's writer makes them: nothing in it is packed, every member begins at a multiple of
// 64, and the sizes come after it.
type archive struct {
	b    *Blob
	name string
	dir  []byte
	n    int
	last struct{ head, sum int64 } // where the last member's header is, and its CRC in the directory
}

const align = 64

func (z *archive) begin(name string) (at int64, wide bool, full string) {
	full = z.name + "/" + name
	at = z.b.size
	wide = at >= math.MaxUint32
	extra := 4
	if wide {
		extra += 12
	}
	pad := (align - (at+30+int64(len(full))+int64(extra))%align) % align
	h := []byte("PK\x03\x04\x00\x00\x08\x08\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00")
	h = binary.LittleEndian.AppendUint16(h, uint16(len(full)))        //nolint:gosec // short
	h = binary.LittleEndian.AppendUint16(h, uint16(int64(extra)+pad)) //nolint:gosec // short
	h = append(h, full...)
	if wide {
		h = append(h, 1, 0, 8, 0)
		h = binary.LittleEndian.AppendUint64(h, uint64(at)) //nolint:gosec // not negative
	}
	h = append(h, 'F', 'B')
	h = binary.LittleEndian.AppendUint16(h, uint16(pad)) //nolint:gosec // short
	for range pad {
		h = append(h, 'Z')
	}
	z.b.text(h)
	return at, wide, full
}

func (z *archive) finish(at int64, wide bool, full string, crc uint32, n int64) {
	d := binary.LittleEndian.AppendUint32([]byte("PK\x07\x08"), crc)
	if wide {
		d = binary.LittleEndian.AppendUint64(d, uint64(n)) //nolint:gosec // not negative
		d = binary.LittleEndian.AppendUint64(d, uint64(n)) //nolint:gosec // not negative
	} else {
		d = binary.LittleEndian.AppendUint32(d, uint32(n)) //nolint:gosec // no tensor has 4 GB
		d = binary.LittleEndian.AppendUint32(d, uint32(n)) //nolint:gosec // the same
	}
	z.b.text(d)
	z.n++
	z.last.sum = int64(len(z.dir)) + 16
	e := append(z.dir, "PK\x01\x02\x00\x00\x00\x00\x08\x08\x00\x00\x00\x00\x00\x00"...) //nolint:gocritic // it is z.dir again below
	e = binary.LittleEndian.AppendUint32(e, crc)
	e = binary.LittleEndian.AppendUint32(e, uint32(n))         //nolint:gosec // as above
	e = binary.LittleEndian.AppendUint32(e, uint32(n))         //nolint:gosec // as above
	e = binary.LittleEndian.AppendUint16(e, uint16(len(full))) //nolint:gosec // short
	if wide {
		e = append(e, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff)
	} else {
		e = append(e, make([]byte, 12)...)
		e = binary.LittleEndian.AppendUint32(e, uint32(at)) //nolint:gosec // just checked
	}
	e = append(e, full...)
	if wide {
		e = append(e, 1, 0, 8, 0)
		e = binary.LittleEndian.AppendUint64(e, uint64(at)) //nolint:gosec // not negative
	}
	z.dir = e
}

func (z *archive) member(name string, data []byte) {
	at, wide, full := z.begin(name)
	z.b.text(data)
	z.finish(at, wide, full, sumOf(data), int64(len(data)))
}

func (z *archive) tensor(name string, t *tensor) {
	at, wide, full := z.begin(name)
	z.b.tensor(t)
	z.finish(at, wide, full, t.sum(), t.n)
}

// end writes the number by which PyTorch tells archives apart, whose second half is the mark, and the directory.
func (z *archive) end(names uint64) {
	id := func(mark uint64) []byte {
		if z.b.key != nil {
			mark = mix(mark ^ z.b.key.find)
		}
		return fmt.Appendf(nil, "%020d%020d", mix(names), mark)
	}
	at, wide, full := z.begin(".data/serialization_id")
	here := z.b.size
	z.b.text(id(0))
	z.finish(at, wide, full, 0, 40)
	sum := func(mark uint64) []byte { return binary.LittleEndian.AppendUint32(nil, sumOf(id(mark))) }
	dir := z.b.size
	z.b.late = []late{{here, 40, id}, {here + 44, 4, sum}, {dir + z.last.sum, 4, sum}}

	n, size := uint64(z.n), uint64(len(z.dir)) //nolint:gosec // small
	z.b.text(z.dir)
	at = z.b.size
	low := uint32(min(dir, math.MaxUint32)) //nolint:gosec // just bounded
	e := []byte("PK\x06\x06\x2c\x00\x00\x00\x00\x00\x00\x00\x1e\x03\x2d\x00\x00\x00\x00\x00\x00\x00\x00\x00")
	for _, v := range []uint64{n, n, size, uint64(dir)} { //nolint:gosec // not negative
		e = binary.LittleEndian.AppendUint64(e, v)
	}
	e = append(e, "PK\x06\x07\x00\x00\x00\x00"...)
	e = binary.LittleEndian.AppendUint64(e, uint64(at)) //nolint:gosec // not negative
	e = append(e, 1, 0, 0, 0)
	e = append(e, "PK\x05\x06\x00\x00\x00\x00"...)
	e = binary.LittleEndian.AppendUint16(e, uint16(n))    //nolint:gosec // some hundreds
	e = binary.LittleEndian.AppendUint16(e, uint16(n))    //nolint:gosec // some hundreds
	e = binary.LittleEndian.AppendUint32(e, uint32(size)) //nolint:gosec // some kilobytes
	e = binary.LittleEndian.AppendUint32(e, low)
	z.b.text(append(e, 0, 0))
}

// Serial reads the mark from the number that end has written.
func (k *Key) Serial(id string) (mark uint64, ok bool) {
	if len(id) != 40 {
		return 0, false
	}
	n, err := strconv.ParseUint(id[20:], 10, 64)
	return unmix(n) ^ k.find, err == nil
}

// unmix undoes mix.
func unmix(x uint64) uint64 {
	x = (x ^ x>>31 ^ x>>62) * 0x319642b2d24d8ec3
	x = (x ^ x>>27 ^ x>>54) * 0x96de1b173f119089
	x = x ^ x>>30 ^ x>>60
	return x - 0x9e3779b97f4a7c15
}
