package pack

import (
	"context"
	"errors"
	"math/bits"
)

// The probabilities of LZMA's range coder, shared by both directions. lc, lp and pb are its three parameters; writing
// uses the usual 3, 0, 2.
type model struct {
	lc, lp, pb uint
	state      int
	reps       [4]int // distances minus one
	match      [12][16]prob
	rep        [12]prob
	rep0       [12]prob
	rep1       [12]prob
	rep2       [12]prob
	long       [12][16]prob
	slot       [4][64]prob
	special    [128]prob
	align      [16]prob
	lens       [2]lengths // of matches and of repeats
	lit        []prob
}

type prob = uint16

type lengths struct {
	choice, choice2 prob
	low, mid        [16][8]prob
	high            [256]prob
}

func newModel(lc, lp, pb uint) *model {
	m := &model{lc: lc, lp: lp, pb: pb}
	m.reset()
	return m
}

func (m *model) reset() {
	*m = model{lc: m.lc, lp: m.lp, pb: m.pb, lit: m.lit}
	if n := 0x300 << (m.lc + m.lp); len(m.lit) != n {
		m.lit = make([]prob, n)
	}
	fill := func(l []prob) {
		for i := range l {
			l[i] = 1024
		}
	}
	for i := range m.match {
		fill(m.match[i][:])
		fill(m.long[i][:])
	}
	for _, l := range [][]prob{m.rep[:], m.rep0[:], m.rep1[:], m.rep2[:], m.special[:], m.align[:], m.lit} {
		fill(l)
	}
	for i := range m.slot {
		fill(m.slot[i][:])
	}
	for i := range m.lens {
		l := &m.lens[i]
		l.choice, l.choice2 = 1024, 1024
		for j := range l.low {
			fill(l.low[j][:])
			fill(l.mid[j][:])
		}
		fill(l.high[:])
	}
}

// literal is the table for the byte at pos after prev.
func (m *model) literal(pos int, prev byte) []prob {
	i := (pos&(1<<m.lp-1))<<m.lc + int(prev>>(8-m.lc))
	return m.lit[0x300*i : 0x300*(i+1)]
}

func (m *model) wasLiteral() {
	switch {
	case m.state < 4:
		m.state = 0
	case m.state < 10:
		m.state -= 3
	default:
		m.state -= 6
	}
}

// next is the state after something else than a literal: after one, and after anything else.
func (m *model) next(literal, other int) {
	if m.state < 7 {
		m.state = literal
	} else {
		m.state = other
	}
}

var errData = errors.New("Compressed data is corrupt") //nolint:staticcheck // xz's own words

// ErrShort is data that stops too soon.
var ErrShort = errors.New("Unexpected end of input") //nolint:staticcheck // xz's own words

// ErrTooMuch is output past the limit.
var ErrTooMuch = errors.New("too much output")

// decoder reads one range-coded piece.
type decoder struct {
	in          []byte
	i           int
	rng, code   uint32
	out         []byte
	from, limit int // where the dictionary starts in out, and how long out may grow
	short       bool
}

func (d *decoder) start() {
	d.rng, d.code, d.i = 0xffffffff, 0, 0
	for range 5 {
		d.code = d.code<<8 | uint32(d.byte())
	}
}

func (d *decoder) byte() byte {
	if d.i >= len(d.in) {
		d.short = true
		return 0
	}
	d.i++
	return d.in[d.i-1]
}

func (d *decoder) norm() {
	if d.rng < 1<<24 {
		d.rng <<= 8
		d.code = d.code<<8 | uint32(d.byte())
	}
}

func (d *decoder) bit(p *prob) int {
	d.norm()
	bound := d.rng >> 11 * uint32(*p)
	if d.code < bound {
		d.rng = bound
		*p += (2048 - *p) >> 5
		return 0
	}
	d.rng -= bound
	d.code -= bound
	*p -= *p >> 5
	return 1
}

func (d *decoder) direct(n int) int {
	v := 0
	for range n {
		d.norm()
		d.rng >>= 1
		b := 0
		if d.code >= d.rng {
			d.code -= d.rng
			b = 1
		}
		v = v<<1 | b
	}
	return v
}

func (d *decoder) tree(p []prob, n int) int {
	m := 1
	for range n {
		m = m<<1 | d.bit(&p[m])
	}
	return m - 1<<n
}

func (d *decoder) reverse(p []prob, n int) int {
	m, v := 1, 0
	for i := range n {
		b := d.bit(&p[m])
		m = m<<1 | b
		v |= b << i
	}
	return v
}

func (d *decoder) length(l *lengths, pos int) int {
	if d.bit(&l.choice) == 0 {
		return 2 + d.tree(l.low[pos][:], 3)
	}
	if d.bit(&l.choice2) == 0 {
		return 10 + d.tree(l.mid[pos][:], 3)
	}
	return 18 + d.tree(l.high[:], 8)
}

// run decodes until out is end long, or to the end marker when end is negative.
func (d *decoder) run(m *model, end int) error {
	for steps := 0; end < 0 || len(d.out) < end; steps++ {
		if d.short {
			return ErrShort
		}
		if len(d.out) >= d.limit {
			return ErrTooMuch
		}
		pos := len(d.out) - d.from
		ps := pos & (1<<m.pb - 1)
		if d.bit(&m.match[m.state][ps]) == 0 {
			var prev byte
			if pos > 0 {
				prev = d.out[len(d.out)-1]
			}
			p, sym := m.literal(pos, prev), 1
			if m.state >= 7 {
				if m.reps[0] >= pos {
					return errData
				}
				near := int(d.out[len(d.out)-1-m.reps[0]])
				for sym < 0x100 {
					near <<= 1
					want := near >> 8 & 1
					b := d.bit(&p[0x100+want<<8+sym])
					sym = sym<<1 | b
					if b != want {
						break
					}
				}
			}
			for sym < 0x100 {
				sym = sym<<1 | d.bit(&p[sym])
			}
			d.out = append(d.out, byte(sym))
			m.wasLiteral()
			continue
		}
		n := 1
		if d.bit(&m.rep[m.state]) == 0 {
			n = d.length(&m.lens[0], ps)
			m.next(7, 10)
			slot := d.tree(m.slot[min(n-2, 3)][:], 6)
			dist := slot
			if slot >= 4 {
				k := slot>>1 - 1
				dist = (2 | slot&1) << k
				if slot < 14 {
					dist += d.reverse(m.special[dist-slot:], k)
				} else {
					dist += d.direct(k-4)<<4 + d.reverse(m.align[:], 4)
				}
			}
			if dist == 0xffffffff {
				if end < 0 {
					return nil
				}
				return errData
			}
			m.reps = [4]int{dist, m.reps[0], m.reps[1], m.reps[2]}
		} else {
			short := false
			if d.bit(&m.rep0[m.state]) == 0 {
				short = d.bit(&m.long[m.state][ps]) == 0
			} else {
				k := 1
				if d.bit(&m.rep1[m.state]) == 1 {
					k = 2 + d.bit(&m.rep2[m.state])
				}
				dist := m.reps[k]
				copy(m.reps[1:k+1], m.reps[:k])
				m.reps[0] = dist
			}
			if short {
				m.next(9, 11)
			} else {
				n = d.length(&m.lens[1], ps)
				m.next(8, 11)
			}
		}
		if m.reps[0] >= pos || end >= 0 && len(d.out)+n > end {
			return errData
		}
		if len(d.out)+n > d.limit {
			return ErrTooMuch
		}
		for range n {
			d.out = append(d.out, d.out[len(d.out)-1-m.reps[0]])
		}
	}
	return nil
}

// encoder writes one range-coded piece.
type encoder struct {
	low   uint64
	rng   uint32
	cache byte
	hold  int
	out   []byte
}

func (e *encoder) start() { *e = encoder{rng: 0xffffffff, hold: 1, out: e.out[:0]} }

// size is how long the piece would be if it ended here.
func (e *encoder) size() int { return len(e.out) + e.hold + 4 }

func (e *encoder) shift() {
	if e.low < 0xff000000 || e.low >= 1<<32 {
		for c := e.cache; e.hold > 0; e.hold-- {
			e.out = append(e.out, c+byte(e.low>>32))
			c = 0xff
		}
		e.cache = byte(e.low >> 24)
	}
	e.hold++
	e.low = e.low & 0x00ffffff << 8
}

func (e *encoder) bit(p *prob, b int) {
	bound := e.rng >> 11 * uint32(*p)
	if b == 0 {
		e.rng = bound
		*p += (2048 - *p) >> 5
	} else {
		e.low += uint64(bound)
		e.rng -= bound
		*p -= *p >> 5
	}
	for e.rng < 1<<24 {
		e.rng <<= 8
		e.shift()
	}
}

func (e *encoder) direct(v, n int) {
	for n--; n >= 0; n-- {
		e.rng >>= 1
		if v>>n&1 == 1 {
			e.low += uint64(e.rng)
		}
		for e.rng < 1<<24 {
			e.rng <<= 8
			e.shift()
		}
	}
}

func (e *encoder) tree(p []prob, v, n int) {
	m := 1
	for n--; n >= 0; n-- {
		b := v >> n & 1
		e.bit(&p[m], b)
		m = m<<1 | b
	}
}

func (e *encoder) reverse(p []prob, v, n int) {
	m := 1
	for i := range n {
		b := v >> i & 1
		e.bit(&p[m], b)
		m = m<<1 | b
	}
}

func (e *encoder) length(l *lengths, n, pos int) {
	switch {
	case n < 10:
		e.bit(&l.choice, 0)
		e.tree(l.low[pos][:], n-2, 3)
	case n < 18:
		e.bit(&l.choice, 1)
		e.bit(&l.choice2, 0)
		e.tree(l.mid[pos][:], n-10, 3)
	default:
		e.bit(&l.choice, 1)
		e.bit(&l.choice2, 1)
		e.tree(l.high[:], n-18, 8)
	}
}

func (e *encoder) literal(m *model, b []byte, i int) {
	var prev byte
	if i > 0 {
		prev = b[i-1]
	}
	e.bit(&m.match[m.state][i&3], 0)
	p, c := m.literal(i, prev), int(b[i])
	if m.state < 7 {
		e.tree(p, c, 8)
		m.wasLiteral()
		return
	}
	near, sym, same := int(b[i-1-m.reps[0]]), 1, true
	for n := 7; n >= 0; n-- {
		bit := c >> n & 1
		if want := near >> n & 1; same {
			e.bit(&p[0x100+want<<8+sym], bit)
			same = bit == want
		} else {
			e.bit(&p[sym], bit)
		}
		sym = sym<<1 | bit
	}
	m.wasLiteral()
}

// repeat writes a match at one of the last four distances.
func (e *encoder) repeat(m *model, k, n, pos int) {
	e.bit(&m.match[m.state][pos], 1)
	e.bit(&m.rep[m.state], 1)
	if k == 0 {
		e.bit(&m.rep0[m.state], 0)
		if n == 1 {
			e.bit(&m.long[m.state][pos], 0)
			m.next(9, 11)
			return
		}
		e.bit(&m.long[m.state][pos], 1)
	} else {
		e.bit(&m.rep0[m.state], 1)
		if k == 1 {
			e.bit(&m.rep1[m.state], 0)
		} else {
			e.bit(&m.rep1[m.state], 1)
			e.bit(&m.rep2[m.state], k-2)
		}
		dist := m.reps[k]
		copy(m.reps[1:k+1], m.reps[:k])
		m.reps[0] = dist
	}
	e.length(&m.lens[1], n, pos)
	m.next(8, 11)
}

func (e *encoder) match(m *model, dist, n, pos int) {
	e.bit(&m.match[m.state][pos], 1)
	e.bit(&m.rep[m.state], 0)
	e.length(&m.lens[0], n, pos)
	m.next(7, 10)
	slot := dist
	if dist >= 4 {
		k := bits.Len(uint(dist)) - 1
		slot = k<<1 | dist>>(k-1)&1
	}
	e.tree(m.slot[min(n-2, 3)][:], slot, 6)
	if slot >= 4 {
		k := slot>>1 - 1
		low := dist & (1<<k - 1)
		if slot < 14 {
			e.reverse(m.special[dist-low-slot:], low, k)
		} else {
			e.direct(low>>4, k-4)
			e.reverse(m.align[:], low&15, 4)
		}
	}
	m.reps = [4]int{dist, m.reps[0], m.reps[1], m.reps[2]}
}

const (
	dictSize = 8 << 20
	maxMatch = 273
)

// finder looks for earlier copies of what is next, through chains of places that begin with the same bytes.
type finder struct {
	b    []byte
	head []int32
	prev []int32
	at   int // everything before it is in the chains
}

func (f *finder) hash(i int) uint32 {
	v := uint32(f.b[i]) | uint32(f.b[i+1])<<8 | uint32(f.b[i+2])<<16
	return v * 0x9e3779b1 >> 16
}

func (f *finder) add(to int) {
	for ; f.at < to && f.at+3 <= len(f.b); f.at++ {
		h := f.hash(f.at)
		f.prev[f.at] = f.head[h]
		f.head[h] = int32(f.at + 1)
	}
}

func (f *finder) same(i, j int) int {
	n := 0
	for j+n < len(f.b) && n < maxMatch && f.b[i+n] == f.b[j+n] {
		n++
	}
	return n
}

// find returns the longest copy of what is at i, and its distance minus one.
func (f *finder) find(i int) (dist, n int) {
	if i+3 > len(f.b) {
		return 0, 0
	}
	f.add(i)
	for j, left := int(f.head[f.hash(i)])-1, 48; j >= 0 && i-j <= dictSize && left > 0; j, left = int(f.prev[j])-1, left-1 {
		if n > 0 && (i+n >= len(f.b) || f.b[j+n] != f.b[i+n]) {
			continue
		}
		if k := f.same(j, i); k > n {
			dist, n = i-j-1, k
			if k == maxMatch {
				break
			}
		}
	}
	return dist, n
}

// pack codes what comes at i, up to most bytes, and for one of LZMA2's pieces until its 64 KiB are nearly full. It
// returns where it stopped.
func (e *encoder) pack(ctx context.Context, m *model, f *finder, i, most int) int {
	b, from := f.b, i
	for step := 0; i < len(b) && i-from < most && (most > 2<<20 || e.size() < 64<<10-64); step++ {
		if step&0xfff == 0 && ctx.Err() != nil {
			break
		}
		pos := i & 3
		bestK, bestN := 0, 0
		for k, d := range m.reps {
			if d < i {
				if n := f.same(i-1-d, i); n > bestN {
					bestK, bestN = k, n
				}
			}
		}
		dist, n := f.find(i)
		if n == 3 && dist > 1<<15 || n == 2 {
			n = 0
		}
		switch {
		case bestN >= 2 && (bestN+1 >= n || bestN+2 >= n && dist > 1<<9 || bestN+3 >= n && dist > 1<<15):
			e.repeat(m, bestK, bestN, pos)
			i += bestN
		case n >= 3:
			if i+1 < len(b) && n < 64 { // the next byte may start a longer one
				if _, later := f.find(i + 1); later > n+1 {
					e.literal(m, b, i)
					i++
					continue
				}
			}
			e.match(m, dist, n, pos)
			i += n
		case m.reps[0] < i && b[i] == b[i-1-m.reps[0]] && m.state >= 7:
			e.repeat(m, 0, 1, pos)
			i++
		default:
			e.literal(m, b, i)
			i++
		}
	}
	return i
}

func newFinder(b []byte) *finder {
	return &finder{b: b, head: make([]int32, 1<<16), prev: make([]int32, len(b))}
}

// LZMA packs data in the older .lzma format, its end marked rather than its length given. It returns nil when ctx ends
// first.
func LZMA(ctx context.Context, b []byte) []byte {
	m := newModel(3, 0, 2)
	e := &encoder{}
	e.start()
	e.pack(ctx, m, newFinder(b), 0, len(b)+2<<20)
	if ctx.Err() != nil {
		return nil
	}
	e.match(m, 1<<32-1, 2, len(b)&3)
	for range 5 {
		e.shift()
	}
	head := []byte{(2*5+0)*9 + 3, 0, 0, dictSize >> 16, 0, 255, 255, 255, 255, 255, 255, 255, 255}
	return append(head, e.out...)
}

// lzma2 packs data in LZMA2's pieces. It returns nil when ctx ends first.
func lzma2(ctx context.Context, b []byte) []byte {
	var out []byte
	m := newModel(3, 0, 2)
	e := &encoder{}
	f := newFinder(b)
	control := byte(0xe0) // reset everything
	for i := 0; i < len(b); {
		if ctx.Err() != nil {
			return nil
		}
		from := i
		e.start()
		if control >= 0xa0 {
			m.reset()
		}
		i = e.pack(ctx, m, f, i, 2<<20-maxMatch)
		for range 5 {
			e.shift()
		}
		if len(e.out) >= i-from { // it did not shrink: stored as it is
			for from < i {
				part := b[from:min(i, from+64<<10)]
				c := byte(2)
				if control == 0xe0 {
					c = 1
				}
				out = append(append(out, c, byte((len(part)-1)>>8), byte(len(part)-1)), part...)
				from += len(part)
				if control != 0xc0 {
					control = 0xc0 // the parameters have still to be given, once
				}
			}
			continue
		}
		size := i - from - 1
		out = append(out, control|byte(size>>16), byte(size>>8), byte(size), byte((len(e.out)-1)>>8), byte(len(e.out)-1))
		if control >= 0xc0 {
			out = append(out, (2*5+0)*9+3)
		}
		out = append(out, e.out...)
		control = 0x80
	}
	return append(out, 0)
}
