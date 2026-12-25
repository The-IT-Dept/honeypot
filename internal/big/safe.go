package big

import (
	"encoding/binary"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
)

// Safe is a file of the safetensors library: a header in JSON, and the tensors after it.
type Safe struct {
	Tensors []Tensor
	Seed    uint64
	Step    int64
	// Size is how long the file has to be, 0 if as long as it needs. The header takes up the difference, as it does to
	// bring the first tensor to a multiple of eight.
	Size int64
}

var names = map[Kind]string{F32: "F32", BF16: "BF16", F8: "F8_E4M3", Tokens: "I32", Bits: "I32"}

// Room is how much a tensor takes in the file, with what the header says of it, when at bytes of others are before it.
func (t Tensor) Room(at int64) int64 {
	n := t.Bytes()
	digits := func(v int64) int { return len(strconv.FormatInt(v, 10)) }
	h := len(`,"":{"dtype":"","shape":[],"data_offsets":[,]}`) + len(t.Name) + len(names[t.Kind]) + digits(at) + digits(at+n) + max(0, len(t.Shape)-1)
	for _, d := range t.Shape {
		h += digits(d)
	}
	return n + int64(h)
}

// Bytes is how much its numbers take.
func (t Tensor) Bytes() int64 { return t.count() * t.Kind.size() }

// Blob lays the file out: the wider numbers first, and by name.
func (s Safe) Blob(k *Key) *Blob {
	l := slices.Clone(s.Tensors)
	slices.SortFunc(l, func(a, b Tensor) int {
		if c := b.Kind.size() - a.Kind.size(); c != 0 {
			return int(c)
		}
		return strings.Compare(a.Name, b.Name)
	})
	const about = `"__metadata__":{"format":"pt"},`
	h := []byte("{" + about[:len(about)-1])
	var off int64
	for _, t := range l {
		name, _ := json.Marshal(t.Name) //nolint:errchkjson // a string
		h = append(append(h, ','), name...)
		h = append(h, `:{"dtype":"`+names[t.Kind]+`","shape":[`...)
		for i, d := range t.Shape {
			if i > 0 {
				h = append(h, ',')
			}
			h = strconv.AppendInt(h, d, 10)
		}
		h = append(h, `],"data_offsets":[`...)
		h = strconv.AppendInt(h, off, 10)
		off += t.Bytes()
		h = append(strconv.AppendInt(append(h, ','), off, 10), ']', '}')
	}
	h = append(h, '}')
	n := (int64(len(h)) + 7) &^ 7
	if s.Size > 0 {
		if n = s.Size - off - 8; n < int64(len(h)) { // some files are written without
			h = slices.Delete(h, 1, 1+min(len(about), len(h)-2))
		}
	}
	for int64(len(h)) < n {
		h = append(h, ' ')
	}
	b := &Blob{key: k}
	b.text(append(binary.LittleEndian.AppendUint64(nil, uint64(len(h))), h...))
	for _, t := range l {
		if t.Held != nil {
			b.text(t.Held)
		} else {
			b.tensor(t.make(s.Seed, s.Step))
		}
	}
	return b
}

// Numbers is a file with nothing but numbers in it, as numpy.memmap reads.
func Numbers(k *Key, t Tensor, seed uint64) *Blob {
	b := &Blob{key: k}
	b.tensor(t.make(seed, 0))
	return b
}

// Text is a file of text that is kept only while it is read.
func Text(t []byte) *Blob {
	b := &Blob{}
	b.text(t)
	return b
}
