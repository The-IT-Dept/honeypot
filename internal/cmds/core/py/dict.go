package py

import (
	"hash/maphash"
	"math"
	"math/big"
	"math/bits"
	"math/rand/v2"
	"slices"
	"strconv"
)

// Dict keeps the order things were put in. Keys that mean the same (1, 1.0 and True) have one normal form, which is what
// is looked up: in a line of a few, or by a table when there are more.
type Dict struct {
	ents []ent
	idx  *table
	live int
	mark
}

type ent struct{ k, v, n Value } // n is k's normal form, or nil when the entry is gone

// Normal forms of keys that Go cannot compare as Python does.
type (
	bigKey  string
	tupKey  string
	noneKey struct{}
	// hashKey is that of an object with a __hash__ of its own. n tells those with the same hash apart.
	hashKey struct {
		h int64
		n int32
	}
)

const line = 8 // entries that are looked through without a table

// table says where in ents each normal form is. A map of Go's does the same with 40 bytes for each and not 16, and a set
// of small values is mostly that.
type table struct {
	at   []slot // a power of two of them, of which some are always free
	used int    // slots, those of what has been deleted too
}

type slot struct {
	h uint32
	i int32 // the place in ents and 1, or -1 for one that is not there any more
}

var (
	seed = maphash.MakeSeed()
	salt = [2]uint64{rand.Uint64(), rand.Uint64() | 1} //nolint:gosec // it is for spreading
)

func hashed(n Value) uint32 {
	switch x := n.(type) {
	case string:
		return uint32(maphash.String(seed, x))
	case int64:
		a, b := bits.Mul64(uint64(x)^salt[0], salt[1])
		return uint32(a ^ b)
	}
	return uint32(maphash.Comparable(seed, n))
}

// tabled makes the table for n entries and as many as will come before the next one.
func tabled(n int) *table {
	size := 2 * line
	for size < 2*(n+1) {
		size *= 2
	}
	collect(8 * int64(size))
	return &table{at: make([]slot, size)}
}

func (p *table) find(ents []ent, n Value) int {
	h := hashed(n)
	for k := int(h) & (len(p.at) - 1); ; k = (k + 1) & (len(p.at) - 1) {
		switch s := p.at[k]; {
		case s.i == 0:
			return -1
		case s.h == h && s.i > 0 && int(s.i) <= len(ents) && ents[s.i-1].n == n:
			return int(s.i - 1)
		}
	}
}

func (p *table) full() bool { return 3*p.used >= 2*len(p.at) }

// add notes that n, which is not in it, is at i. There must be a free slot.
func (p *table) add(n Value, i int) {
	h := hashed(n)
	k := int(h) & (len(p.at) - 1)
	for p.at[k].i > 0 {
		k = (k + 1) & (len(p.at) - 1)
	}
	if p.at[k].i == 0 {
		p.used++
	}
	p.at[k] = slot{h, int32(i + 1)}
}

// drop forgets n, which was at i.
func (p *table) drop(n Value, i int) {
	h := hashed(n)
	for k := int(h) & (len(p.at) - 1); p.at[k].i != 0; k = (k + 1) & (len(p.at) - 1) {
		if p.at[k] == (slot{h, int32(i + 1)}) {
			p.at[k].i = -1
			return
		}
	}
}

// index makes the table anew.
func (d *Dict) index() {
	d.idx = tabled(d.live)
	for i := range d.ents {
		if n := d.ents[i].n; n != nil {
			d.idx.add(n, i)
		}
	}
}

// NewDict makes an empty one.
func NewDict() *Dict { return &Dict{} }

// Len is how many entries there are.
func (d *Dict) Len() int { return d.live }

// find returns the place of a normal key, or -1.
func (d *Dict) find(n Value) int {
	if d.idx != nil {
		return d.idx.find(d.ents, n)
	}
	if s, ok := n.(string); ok {
		for i := range d.ents {
			if x, ok := d.ents[i].n.(string); ok && x == s {
				return i
			}
		}
		return -1
	}
	for i := range d.ents {
		if d.ents[i].n == n {
			return i
		}
	}
	return -1
}

// Str is the value of a string key.
func (d *Dict) Str(k string) (Value, bool) {
	if d.idx != nil {
		h := uint32(maphash.String(seed, k))
		for j := int(h) & (len(d.idx.at) - 1); ; j = (j + 1) & (len(d.idx.at) - 1) {
			s := d.idx.at[j]
			if s.i == 0 {
				return nil, false
			}
			if s.h == h && s.i > 0 && int(s.i) <= len(d.ents) {
				if x, ok := d.ents[s.i-1].n.(string); ok && x == k {
					return d.ents[s.i-1].v, true
				}
			}
		}
	}
	for i := range d.ents {
		if x, ok := d.ents[i].n.(string); ok && x == k {
			return d.ents[i].v, true
		}
	}
	return nil, false
}

// SetStr gives a string key a value.
func (d *Dict) SetStr(k string, v Value) { d.put(k, k, v) }

func (d *Dict) put(n, k, v Value) {
	if i := d.find(n); i >= 0 {
		d.ents[i].v = v
		return
	}
	if len(d.ents) == cap(d.ents) { // it moves, and what it leaves is garbage that nobody charges for
		collect(entSize * int64(len(d.ents)))
	}
	d.ents = append(d.ents, ent{k, v, n})
	d.live++
	if d.idx != nil && !d.idx.full() {
		d.idx.add(n, len(d.ents)-1)
	} else if d.idx != nil || len(d.ents) > line {
		d.index()
	}
}

// tighten makes the table anew that says where each key is, and leaves the gaps out.
func (t *Thread) tighten(d *Dict) {
	if d.live <= line {
		d.ents = slices.DeleteFunc(d.ents, func(e ent) bool { return e.n == nil })
		d.idx = nil
		return
	}
	t.charge(entSize * d.live)
	ents, idx := make([]ent, 0, d.live), tabled(d.live)
	for i := range d.ents {
		e := d.ents[i]
		if t.quiet(); e.n == nil {
			continue
		}
		if h, ok := e.n.(hashKey); ok {
			h.n = 0
			for idx.find(ents, h) >= 0 {
				h.n++
				t.quiet()
			}
			e.n = h
		}
		idx.add(e.n, len(ents))
		ents = append(ents, e)
	}
	d.ents, d.idx = ents, idx
}

func (d *Dict) delAt(t *Thread, i int) {
	n := d.ents[i].n
	if d.idx != nil {
		if h, ok := n.(hashKey); ok { // those with the same hash move up
			last := h
			for {
				t.step(1)
				last.n++
				if d.idx.find(d.ents, last) < 0 {
					last.n--
					break
				}
			}
			d.idx.drop(h, i)
			if last != h {
				j := d.idx.find(d.ents, last)
				d.idx.drop(last, j)
				d.ents[i].n, d.ents[j].n = nil, h
				if d.idx.add(h, j); d.idx.full() {
					d.index()
				}
			}
		} else {
			d.idx.drop(n, i)
		}
	}
	d.ents[i] = ent{}
	d.live--
	switch {
	case d.live == 0:
		d.ents, d.idx = nil, nil
	case i == len(d.ents)-1:
		for len(d.ents) > 0 && d.ents[len(d.ents)-1].n == nil {
			d.ents = d.ents[:len(d.ents)-1]
		}
	case len(d.ents) > 32 && len(d.ents) > 4*d.live:
		t.tighten(d)
	}
}

// DelStr removes a string key.
func (d *Dict) DelStr(t *Thread, k string) bool {
	i := d.find(k)
	if i >= 0 {
		d.delAt(t, i)
	}
	return i >= 0
}

func (d *Dict) clear() { d.ents, d.idx, d.live = nil, nil, 0 }

// copyOf is a copy with nothing left of what d has lost.
func (t *Thread) copyOf(d *Dict) *Dict {
	c := &Dict{ents: d.ents, live: d.live}
	if d.live > line {
		t.tighten(c)
		return c
	}
	c.ents = nil
	if d.live > 0 {
		c.ents = some[ent](t, d.live)[:0]
		for i := range d.ents {
			if e := &d.ents[i]; e.n != nil {
				c.ents = append(c.ents, *e)
			}
		}
	}
	return c
}

// keyOf is k's normal form. own says that it has a hash of its own, so that the key must also be compared.
func (t *Thread) keyOf(k Value) (n Value, own bool) {
	switch x := k.(type) {
	case string:
		return x, false
	case int64:
		return x, false
	case bool:
		if x {
			return int64(1), false
		}
		return int64(0), false
	case float64:
		if x == math.Trunc(x) && math.Abs(x) < 1<<62 {
			return int64(x), false
		}
		return x, false
	case *big.Int:
		b := t.zeros(1 + (x.BitLen()+7)/8)
		x.FillBytes(b[1:])
		b[0] = byte('1' + x.Sign())
		return bigKey(t.copied(b)), false
	case Bytes:
		return x, false
	case noneT:
		return noneKey{}, false
	case *Tuple:
		b, own := t.packKey(nil, x, 0)
		if own {
			h := t.hashOf(k)
			return hashKey{h: h}, true
		}
		return tupKey(b), false
	case *Object:
		f, up := x.cls.find("__hash__"), Value(nil)
		if b, ok := f.(*Builtin); ok && b.typ != nil {
			if b.typ == objectT {
				return x, false
			}
			if up = x.val; up != nil {
				if e, ok := x.cls.find("__eq__").(*Builtin); ok && e.typ != objectT {
					return t.keyOf(up)
				}
			}
		}
		h := t.hashOf(k)
		return hashKey{h: h}, true
	case *Set, *alias, *union, Range, *Slice, complex128, *List, *Dict, *ByteArray, *Method, *memView, *dictView:
		h := t.hashOf(k)
		return hashKey{h: h}, true
	}
	return k, false
}

// packKey writes a tuple of plain things as bytes that no other tuple gives. A long one goes by its hash.
func (t *Thread) packKey(b []byte, x *Tuple, depth int) ([]byte, bool) {
	if depth > 200 || len(b) > 4096 {
		return b, true
	}
	b = append(b, '(')
	for _, v := range x.l {
		n, own := Value(nil), false
		if y, ok := v.(*Tuple); ok {
			if b, own = t.packKey(b, y, depth+1); own {
				return b, true
			}
			continue
		}
		if n, own = t.keyOf(v); own || len(b) > 4096 {
			return b, true
		}
		switch n := n.(type) {
		case string:
			if len(n) > 4096 {
				return b, true
			}
			b = push(t, strconv.AppendInt(push(t, b, 's'), int64(len(n)), 36), ':')
			b = t.write(b, n)
		case Bytes:
			if len(n) > 4096 {
				return b, true
			}
			b = push(t, strconv.AppendInt(push(t, b, 'b'), int64(len(n)), 36), ':')
			b = t.write(b, string(n))
		case int64:
			b = push(t, strconv.AppendInt(push(t, b, 'i'), n, 36), ':')
		case float64:
			b = push(t, strconv.AppendUint(push(t, b, 'f'), math.Float64bits(n), 36), ':')
		case bigKey:
			if len(n) > 4096 {
				return b, true
			}
			b = push(t, strconv.AppendInt(push(t, b, 'g'), int64(len(n)), 36), ':')
			b = t.write(b, string(n))
		case noneKey:
			b = push(t, b, 'N')
		default:
			b = push(t, strconv.AppendInt(push(t, b, 'p'), t.address(n), 36), ':')
		}
	}
	return append(b, ')'), false
}

// at finds a key, or -1, and gives its normal form.
func (t *Thread) at(d *Dict, k Value) (int, Value) {
	n, own := t.keyOf(k)
	if t.quiet(); !own {
		return d.find(n), n
	}
	h := n.(hashKey)
	if d.idx == nil {
		most := int32(-1)
		for i := 0; i < len(d.ents); i++ {
			if x, ok := d.ents[i].n.(hashKey); ok && x.h == h.h {
				if is(d.ents[i].k, k) || t.eq(d.ents[i].k, k) {
					return i, d.ents[i].n
				}
				most = max(most, x.n)
			}
		}
		h.n = most + 1
		return -1, h
	}
	for ; ; h.n++ {
		t.step(0)
		i := d.idx.find(d.ents, h)
		if i < 0 {
			return -1, h
		}
		if is(d.ents[i].k, k) || t.eq(d.ents[i].k, k) {
			return i, h
		}
	}
}

// get looks a key up.
func (t *Thread) get(d *Dict, k Value) (Value, bool) {
	if i, _ := t.at(d, k); i >= 0 {
		return d.ents[i].v, true
	}
	return nil, false
}

const entSize = 80 // bytes that an entry takes, with its place in the table

func (t *Thread) set(d *Dict, k, v Value) {
	i, n := t.at(d, k)
	if i >= 0 {
		d.ents[i].v = v
		return
	}
	t.charge(entSize)
	d.put(n, k, v)
}

func (t *Thread) del(d *Dict, k Value) (Value, bool) {
	i, _ := t.at(d, k)
	if i < 0 {
		return nil, false
	}
	v := d.ents[i].v
	d.delAt(t, i)
	return v, true
}

// keys are the keys, in order.
func (t *Thread) keys(d *Dict) []Value {
	l := t.values(d.live)[:0]
	for i := range d.ents {
		if d.ents[i].n != nil && len(l) < cap(l) {
			l = append(l, d.ents[i].k)
		}
	}
	return l
}

func (t *Thread) add(s *Set, v Value) { t.set(&s.d, v, nil) }

func (t *Thread) has(s *Set, v Value) bool { i, _ := t.at(&s.d, v); return i >= 0 }

// tidy puts the elements of a set of numbers in the order that CPython has them in: that of its hash table, as they went
// into it. For any others the order is another one in each process there.
func (t *Thread) tidy(x *Set) {
	if x.tidied == len(x.d.ents) {
		return
	}
	defer func() { x.tidied = len(x.d.ents) }()
	hash := func(e *ent) uint64 {
		switch v := e.k.(type) {
		case int64, *big.Int:
			return uint64(hashInt(v))
		case float64:
			return uint64(hashFloat(v))
		case bool:
			if v {
				return 1
			}
		}
		return 0
	}
	for i := range x.d.ents {
		if e := &x.d.ents[i]; e.n != nil {
			switch e.k.(type) {
			case int64, float64, bool, *big.Int:
			default:
				return
			}
		}
	}
	t.charge(24 * x.d.live) // for the tables, the last of which has two to five places for each
	table := make([]*ent, 8)
	put := func(e *ent) {
		mask := uint64(len(table) - 1)
		h := hash(e)
		for i, rest := h&mask, h; ; {
			for j := i; j == i || i+9 <= mask && j <= i+9; j++ {
				if table[j] == nil {
					table[j] = e
					return
				}
			}
			rest >>= 5
			i = (i*5 + 1 + rest) & mask
		}
	}
	n := 0
	for i := range x.d.ents {
		if e := &x.d.ents[i]; e.n != nil {
			t.quiet()
			put(e)
			if n++; n*5 < (len(table)-1)*3 {
				continue
			}
			least, size := n*4, 8
			if n > 50000 {
				least = n * 2
			}
			for size <= least {
				size *= 2
			}
			old := table
			t.charge(8 * size)
			table = make([]*ent, size)
			for _, e := range old {
				if e != nil {
					put(e)
				}
			}
		}
	}
	l := some[ent](t, n)[:0]
	for _, e := range table {
		if e != nil {
			l = append(l, *e)
		}
	}
	x.d.ents = l
	t.tighten(&x.d)
}

func (t *Thread) members(x *Set) []Value { t.tidy(x); return t.keys(&x.d) }
