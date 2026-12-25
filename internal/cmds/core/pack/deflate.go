package pack

import (
	"context"
	"encoding/binary"
	"hash/crc32"
	"slices"
	"time"
)

// This is RFC 1951 compression that makes the same choices as gzip and zip do: the same matches, blocks and trees,
// so that a file comes out at the size, and with the very bytes, that it would on a real machine. compress/flate is
// good but looks like nothing else, and ends every stream with five bytes the C programs do not.

const (
	flWindow  = 1 << 15
	flNear    = 258 + 3 + 1 // as much must be ahead for a full match
	flMaxDist = flWindow - flNear
	flTooFar  = 4096 // a match of three from further back is not worth it
	flBuffer  = 0x8000
)

// flLevels are gzip's settings for 1 to 9: shorten the search after a good match, how long a match to be content with
// before trying the next byte, how long to stop searching at, and how far along a chain to go.
var flLevels = [10]struct{ good, lazy, nice, chain int }{{}, {4, 4, 8, 4}, {4, 5, 16, 8}, {4, 6, 32, 32}, {4, 4, 16, 16}, {8, 16, 32, 32}, {8, 16, 128, 128}, {8, 32, 128, 256}, {32, 128, 258, 1024}, {32, 258, 258, 4096}}

var (
	flLenExtra  = [29]int{0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0}
	flDistExtra = [30]int{0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13}
	flTreeExtra = [19]int{16: 2, 17: 3, 18: 7}
	flOrder     = [19]int{16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15}
	flLenBase   [29]int
	flDistBase  [30]int
	flLenCode   [256]uint8
	flDistCode  [flWindow]uint8
	flFixedLit  = flFixed()
	flFixedDist = flTree{size: slices.Repeat([]int{5}, 30)}
)

func init() {
	n := 0
	for c := range 28 {
		flLenBase[c] = n
		for range 1 << flLenExtra[c] {
			flLenCode[n] = uint8(c)
			n++
		}
	}
	flLenCode[255], flLenBase[28] = 28, 255 // 258 has a code of its own
	n = 0
	for c := range 30 {
		flDistBase[c] = n
		for range 1 << flDistExtra[c] {
			flDistCode[n] = uint8(c)
			n++
		}
	}
	flFixedLit.codes()
	flFixedDist.codes()
}

func flFixed() flTree {
	t := flTree{size: make([]int, 288)}
	for i := range t.size {
		switch {
		case i < 144, i > 279:
			t.size[i] = 8
		case i < 256:
			t.size[i] = 9
		default:
			t.size[i] = 7
		}
	}
	return t
}

// flTree is a set of codes: how often each is used, how long it is and what it is, back to front.
type flTree struct {
	freq, size []int
	code       []uint16
	most       int // the highest that is used
}

func (t *flTree) codes() {
	t.code = make([]uint16, len(t.size))
	var count, next [17]int
	for _, n := range t.size {
		count[n]++
	}
	count[0] = 0
	for i, c := 1, 0; i < 17; i++ {
		c = (c + count[i-1]) << 1
		next[i] = c
	}
	for i, n := range t.size {
		if n > 0 {
			c := next[n]
			next[n]++
			for range n {
				t.code[i] = t.code[i]<<1 | uint16(c&1) //nolint:gosec // one bit
				c >>= 1
			}
		}
	}
}

// build makes the tree, none of it longer than limit. It returns the bits that takes, and that the fixed one would.
func (t *flTree) build(extra []int, from, limit int, fixed *flTree) (bits, still int) {
	n := len(t.freq)
	freq := append(slices.Clone(t.freq), make([]int, n+2)...)
	depth, dad, size := make([]int, len(freq)), make([]int, len(freq)), make([]int, len(freq))
	heap := []int{0}
	t.most = -1
	for i, f := range t.freq {
		if f > 0 {
			heap = append(heap, i)
			t.most = i
		}
	}
	for len(heap) < 3 { // the format wants two codes at least
		i := 0
		if t.most < 2 {
			t.most++
			i = t.most
		}
		heap = append(heap, i)
		freq[i] = 1
		if bits--; fixed != nil {
			still -= fixed.size[i]
		}
	}
	less := func(a, b int) bool { return freq[a] < freq[b] || freq[a] == freq[b] && depth[a] <= depth[b] }
	down := func(k int) {
		v := heap[k]
		for j := k << 1; j < len(heap); j <<= 1 {
			if j+1 < len(heap) && less(heap[j+1], heap[j]) {
				j++
			}
			if less(v, heap[j]) {
				break
			}
			heap[k] = heap[j]
			k = j
		}
		heap[k] = v
	}
	for k := (len(heap) - 1) / 2; k > 0; k-- {
		down(k)
	}
	var order []int // nodes, the least used first
	for node := n; ; node++ {
		a := heap[1]
		heap[1] = heap[len(heap)-1]
		heap = heap[:len(heap)-1]
		down(1)
		b := heap[1]
		order = append(order, a, b)
		freq[node], depth[node] = freq[a]+freq[b], max(depth[a], depth[b])+1
		dad[a], dad[b] = node, node
		heap[1] = node
		if down(1); len(heap) == 2 {
			order = append(order, node)
			break
		}
	}
	var count [16]int
	over := 0
	for i := len(order) - 2; i >= 0; i-- {
		x := order[i]
		l := size[dad[x]] + 1
		if l > limit {
			l = limit
			over++
		}
		if size[x] = l; x > t.most {
			continue
		}
		count[l]++
		more := 0
		if x >= from {
			more = extra[x-from]
		}
		if bits += freq[x] * (l + more); fixed != nil {
			still += freq[x] * (fixed.size[x] + more)
		}
	}
	fits := over == 0
	for ; over > 0; over -= 2 {
		l := limit - 1
		for count[l] == 0 {
			l--
		}
		count[l]--
		count[l+1] += 2
		count[limit]--
	}
	i := 0
	for l := limit; l > 0 && !fits; l-- {
		for left := count[l]; left > 0; i++ {
			if x := order[i]; x <= t.most {
				bits += (l - size[x]) * freq[x]
				size[x] = l
				left--
			}
		}
	}
	t.size = size[:n]
	for i := t.most + 1; i < n; i++ {
		t.size[i] = 0
	}
	t.codes()
	return bits, still
}

// flater is a stream being made.
type flater struct {
	data      []byte
	out       []byte
	hold      uint64
	held      int
	lit, dist flTree
	seen      []uint32 // a byte, or a length less three and a distance
	matches   int
	start     int // of the block
	level     int
}

func (d *flater) bits(v, n int) {
	d.hold |= uint64(v) << d.held //nolint:gosec // never negative
	for d.held += n; d.held >= 8; d.held -= 8 {
		d.out = append(d.out, byte(d.hold))
		d.hold >>= 8
	}
}

func (d *flater) align() {
	if d.held > 0 {
		d.out = append(d.out, byte(d.hold))
	}
	d.hold, d.held = 0, 0
}

func (d *flater) fresh(at int) {
	d.lit.freq, d.dist.freq = make([]int, 286), make([]int, 30)
	d.lit.freq[256] = 1
	d.seen, d.matches, d.start = d.seen[:0], 0, at
}

// tally notes a byte (with no distance) or a match, and reports whether the block should end after it.
func (d *flater) tally(dist, c, at int) bool {
	d.seen = append(d.seen, uint32(dist)<<8|uint32(c)) //nolint:gosec // 16 bits and 8
	if dist == 0 {
		d.lit.freq[c]++
	} else {
		d.matches++
		d.lit.freq[257+int(flLenCode[c])]++
		d.dist.freq[flDistCode[dist-1]]++
	}
	if d.level > 2 && len(d.seen)&0xfff == 0 {
		size := len(d.seen) * 8
		for i, n := range d.dist.freq {
			size += n * (5 + flDistExtra[i])
		}
		if d.matches < len(d.seen)/2 && size/8 < (at-d.start)/2 {
			return true
		}
	}
	return len(d.seen) == flBuffer-1 || d.matches == flBuffer
}

// flush writes the block that ends before at, in whichever way is shortest.
func (d *flater) flush(at int, last bool) {
	final := 0
	if last {
		final = 1
	}
	best, still := d.lit.build(flLenExtra[:], 257, 15, &flFixedLit)
	b, s := d.dist.build(flDistExtra[:], 0, 15, &flFixedDist)
	best, still = best+b, still+s
	runs := append(flRuns(d.lit.size[:d.lit.most+1]), flRuns(d.dist.size[:d.dist.most+1])...)
	tree := flTree{freq: make([]int, 19)}
	for _, r := range runs {
		tree.freq[r[0]]++
	}
	b, _ = tree.build(flTreeExtra[:], 0, 7, nil)
	top := 18
	for top > 2 && tree.size[flOrder[top]] == 0 {
		top--
	}
	best = (best + b + 3*(top+1) + 14 + 10) / 8
	still = (still + 10) / 8
	best = min(best, still)
	lit, dist := &d.lit, &d.dist
	switch n := at - d.start; {
	case n+4 <= best && n < 1<<16:
		d.bits(final, 3)
		d.align()
		d.out = binary.LittleEndian.AppendUint16(d.out, uint16(n))  //nolint:gosec // checked
		d.out = binary.LittleEndian.AppendUint16(d.out, ^uint16(n)) //nolint:gosec // checked
		d.out = append(d.out, d.data[d.start:at]...)
		d.fresh(at)
		return
	case still == best:
		d.bits(2+final, 3)
		lit, dist = &flFixedLit, &flFixedDist
	default:
		d.bits(4+final, 3)
		d.bits(d.lit.most-256, 5)
		d.bits(d.dist.most, 5)
		d.bits(top-3, 4)
		for _, c := range flOrder[:top+1] {
			d.bits(tree.size[c], 3)
		}
		for _, r := range runs {
			d.bits(int(tree.code[r[0]]), tree.size[r[0]])
			d.bits(r[1], flTreeExtra[r[0]])
		}
	}
	for _, x := range d.seen {
		c, from := int(x&0xff), int(x>>8)
		if from == 0 {
			d.bits(int(lit.code[c]), lit.size[c])
			continue
		}
		l := int(flLenCode[c])
		d.bits(int(lit.code[257+l]), lit.size[257+l])
		d.bits(c-flLenBase[l], flLenExtra[l])
		from--
		f := int(flDistCode[from])
		d.bits(int(dist.code[f]), dist.size[f])
		d.bits(from-flDistBase[f], flDistExtra[f])
	}
	d.bits(int(lit.code[256]), lit.size[256])
	d.fresh(at)
}

// flRuns is a list of code lengths with its repeats shortened: codes 16 to 18, and how many less the least.
func flRuns(size []int) (out [][2]int) {
	prev := -1
	for i := 0; i < len(size); {
		c, n := size[i], 1
		most, least := 7, 4
		switch c {
		case 0:
			most, least = 138, 3
		case prev:
			most, least = 6, 3
		}
		for i+n < len(size) && size[i+n] == c && n < most {
			n++
		}
		i += n
		switch {
		case n < least:
			for range n {
				out = append(out, [2]int{c})
			}
		case c != 0:
			if c != prev {
				out = append(out, [2]int{c})
				n--
			}
			out = append(out, [2]int{16, n - 3})
		case n <= 10:
			out = append(out, [2]int{17, n - 3})
		default:
			out = append(out, [2]int{18, n - 11})
		}
		prev = c
	}
	return out
}

// Deflate compresses data at a level from 1 to 9.
func Deflate(ctx context.Context, data []byte, level int) []byte {
	level = min(max(level, 1), 9)
	set := flLevels[level]
	d := &flater{data: data, level: level}
	d.fresh(0)
	head, prev := make([]int32, 1<<15), make([]int32, flWindow) // 0 for none
	base := 0                                                   // where the C programs' buffer starts
	get := func(i int) int {
		if i < len(data) {
			return int(data[i])
		}
		return 0
	}
	insert := func(i int) int {
		h := (get(i)<<10 ^ get(i+1)<<5 ^ get(i+2)) & (1<<15 - 1)
		was := head[h]
		prev[i%flWindow], head[h] = was, int32(i) //nolint:gosec // no archive is that big
		return int(was)
	}
	found := 0 // where the match longest found begins
	longest := func(at, from, best int) int {
		limit, chain := max(at-flMaxDist, base), set.chain
		if best >= set.good {
			chain >>= 2
		}
		room := min(258, len(data)-at)
		for first := true; first || from > limit; first, from = false, int(prev[from%flWindow]) {
			if best < room && data[from+best] == data[at+best] && data[from] == data[at] {
				n := 0
				for n < room && data[from+n] == data[at+n] {
					n++
				}
				if n > best {
					found, best = from, n
					if n >= set.nice || n == room {
						break
					}
				}
			}
			if chain--; chain == 0 {
				break
			}
		}
		return best
	}
	length, had := 2, false
	for at := 0; at < len(data); {
		if at&0xfff == 0 && ctx.Err() != nil {
			break
		}
		if at-base > flWindow+flMaxDist {
			base += flWindow
		}
		from := insert(at)
		near := from > base && at-from <= flMaxDist
		if level < 4 { // take what is found
			if length = 2; near {
				length = longest(at, from, 2)
			}
			end := false
			if length > 2 {
				end = d.tally(at-found, length-3, at)
				if length <= set.lazy {
					for i := 1; i < length; i++ {
						insert(at + i)
					}
				}
				at += length
			} else {
				end = d.tally(0, int(data[at]), at)
				at++
			}
			if end {
				d.flush(at, false)
			}
			continue
		}
		last, was := length, found
		if length = 2; near && last < set.lazy {
			if length = longest(at, from, last); length == 3 && at-found > flTooFar {
				length = 2
			}
		}
		switch {
		case last > 2 && length <= last: // the one a byte ago was no worse
			end := d.tally(at-1-was, last-3, at)
			for i := 1; i < last-1; i++ {
				insert(at + i)
			}
			at += last - 1
			length, had = 2, false
			if end {
				d.flush(at, false)
			}
		case had:
			if d.tally(0, int(data[at-1]), at) {
				d.flush(at, false)
			}
			at++
		default:
			had = true
			at++
		}
	}
	if had {
		d.tally(0, int(data[len(data)-1]), len(data))
	}
	d.flush(len(data), true)
	d.align()
	return d.out
}

// Gzip is a whole gzip file. A name and time go into it if there are any.
func Gzip(ctx context.Context, data []byte, level int, name string, at time.Time) []byte {
	b := append(GzipHead(level, name, at), Deflate(ctx, data, level)...)
	b = binary.LittleEndian.AppendUint32(b, crc32.ChecksumIEEE(data))
	return binary.LittleEndian.AppendUint32(b, uint32(len(data))) //nolint:gosec // the format keeps these bits
}

// GzipHead is what a gzip file begins with.
func GzipHead(level int, name string, at time.Time) []byte {
	b := []byte{0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3}
	if !at.IsZero() {
		binary.LittleEndian.PutUint32(b[4:], uint32(at.Unix())) //nolint:gosec // good until 2106
	}
	switch level {
	case 9:
		b[8] = 2
	case 1:
		b[8] = 4
	}
	if name != "" {
		b[3] = 8
		b = append(append(b, name...), 0)
	}
	return b
}
