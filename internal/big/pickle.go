package big

import (
	"encoding/binary"
	"math"
	"strings"
)

// Pickler writes what Python's pickle does with protocol 2, down to the numbers of its memo.
type Pickler struct {
	b    []byte
	n    int            // things in the memo
	memo map[string]int // the texts and globals in it that come again
}

func (p *Pickler) put() int {
	n := p.n
	if p.n++; n < 256 {
		p.b = append(p.b, 'q', byte(n))
	} else {
		p.b = binary.LittleEndian.AppendUint32(append(p.b, 'r'), uint32(n)) //nolint:gosec // some thousands
	}
	return n
}

func (p *Pickler) get(n int) {
	if n < 256 {
		p.b = append(p.b, 'h', byte(n))
	} else {
		p.b = binary.LittleEndian.AppendUint32(append(p.b, 'j'), uint32(n)) //nolint:gosec // some thousands
	}
}

// Text writes a string that is one object wherever it comes, as those in the source of a program are.
func (p *Pickler) Text(s string) {
	if n, ok := p.memo["s"+s]; ok {
		p.get(n)
		return
	}
	p.Fresh(s)
	p.memo["s"+s] = p.n - 1
}

// Fresh writes a string that was made just now.
func (p *Pickler) Fresh(s string) {
	p.b = binary.LittleEndian.AppendUint32(append(p.b, 'X'), uint32(len(s))) //nolint:gosec // short
	p.b = append(p.b, s...)
	p.put()
}

// Global writes a class or function: "torch FloatStorage".
func (p *Pickler) Global(s string) {
	if n, ok := p.memo["c"+s]; ok {
		p.get(n)
		return
	}
	p.b = append(p.b, 'c')
	p.b = append(p.b, strings.Replace(s, " ", "\n", 1)...)
	p.b = append(p.b, '\n')
	p.memo["c"+s] = p.put()
}

// Int writes a whole number.
func (p *Pickler) Int(n int64) {
	switch {
	case n >= 0 && n < 256:
		p.b = append(p.b, 'K', byte(n))
	case n >= 0 && n < 1<<16:
		p.b = binary.LittleEndian.AppendUint16(append(p.b, 'M'), uint16(n))
	case n >= math.MinInt32 && n <= math.MaxInt32:
		p.b = binary.LittleEndian.AppendUint32(append(p.b, 'J'), uint32(n)) //nolint:gosec // its bits
	default: // as many bytes as it needs, with room for the sign
		l := binary.LittleEndian.AppendUint64(nil, uint64(n)) //nolint:gosec // its bits
		for n > 0 && l[len(l)-1] == 0 && l[len(l)-2] < 0x80 {
			l = l[:len(l)-1]
		}
		p.b = append(append(p.b, 0x8a, byte(len(l))), l...) //nolint:gosec // at most 8
	}
}

// Float writes a number, Bool a truth value and None nothing.
func (p *Pickler) Float(f float64) {
	p.b = binary.BigEndian.AppendUint64(append(p.b, 'G'), math.Float64bits(f))
}

// Bool writes True or False.
func (p *Pickler) Bool(b bool) {
	if b {
		p.b = append(p.b, 0x88)
	} else {
		p.b = append(p.b, 0x89)
	}
}

// None writes None.
func (p *Pickler) None() { p.b = append(p.b, 'N') }

func (p *Pickler) tuple(n int, each func(i int)) {
	switch {
	case n == 0:
		p.b = append(p.b, ')')
		return
	case n > 3:
		p.b = append(p.b, '(')
	}
	for i := range n {
		each(i)
	}
	p.b = append(p.b, "t\x85\x86\x87t"[min(n, 4)])
	p.put()
}

func (p *Pickler) sizes(l []int64) { p.tuple(len(l), func(i int) { p.Int(l[i]) }) }

// Tuple writes numbers in a tuple.
func (p *Pickler) Tuple(l ...float64) { p.tuple(len(l), func(i int) { p.Float(l[i]) }) }

// List writes a list of n things.
func (p *Pickler) List(n int, each func(i int)) {
	p.b = append(p.b, ']')
	p.put()
	p.batches(n, 'a', 'e', each)
}

// Dict writes a dict of n things, for each of which each writes the key and then the value.
func (p *Pickler) Dict(n int, each func(i int)) {
	p.b = append(p.b, '}')
	p.put()
	p.batches(n, 's', 'u', each)
}

// batches are of a thousand at most, and one thing alone has none.
func (p *Pickler) batches(n int, single, many byte, each func(i int)) {
	for at := 0; at < n; at += 1000 {
		k := min(1000, n-at)
		if k == 1 {
			each(at)
			p.b = append(p.b, single)
			return
		}
		p.b = append(p.b, '(')
		for i := range k {
			each(at + i)
		}
		p.b = append(p.b, many)
	}
}

// ordered writes an OrderedDict.
func (p *Pickler) ordered(n int, each func(i int)) {
	p.Global("collections OrderedDict")
	p.b = append(p.b, ')', 'R')
	p.put()
	p.batches(n, 's', 'u', each)
}

var storages = map[Kind]string{F32: "torch FloatStorage", BF16: "torch BFloat16Storage", F8: "torch ByteStorage", Tokens: "torch IntStorage", Bits: "torch IntStorage"}

// tensor writes a tensor whose numbers are in the member data/name.
func (p *Pickler) tensor(t Tensor, name, device string) {
	p.Global("torch._utils _rebuild_tensor_v2")
	p.b = append(p.b, '(', '(')
	p.Text("storage")
	p.Global(storages[t.Kind])
	p.Fresh(name)
	p.Text(device)
	p.Int(t.count())
	p.b = append(p.b, 't')
	p.put()
	p.b = append(p.b, 'Q')
	p.Int(0)
	p.sizes(t.Shape)
	steps := make([]int64, len(t.Shape))
	n := int64(1)
	for i := len(steps) - 1; i >= 0; i-- {
		steps[i] = n
		n *= t.Shape[i]
	}
	p.sizes(steps)
	p.Bool(false)
	p.Global("collections OrderedDict")
	p.b = append(p.b, ')', 'R')
	p.put()
	p.b = append(p.b, 't')
	p.put()
	p.b = append(p.b, 'R')
	p.put()
}

// stateDict writes what a module's state_dict returns.
func (p *Pickler) stateDict(l []Tensor, modules []string, tensor func(i int)) {
	p.ordered(len(l), func(i int) {
		p.Text(l[i].Name)
		tensor(i)
	})
	if modules == nil {
		return
	}
	p.Dict(1, func(int) {
		p.Text("_metadata")
		p.ordered(len(modules), func(i int) {
			p.Fresh(modules[i])
			p.Dict(1, func(int) {
				p.Text("version")
				p.Int(1)
			})
		})
	})
	p.b = append(p.b, 'b')
}
