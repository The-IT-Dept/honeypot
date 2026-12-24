// Package pack writes and reads the compressed formats that Go's library does not: it makes bzip2 files, byte for
// byte the ones the real program makes, and packs and unpacks xz. Everything is bounded by its caller.
package pack

import (
	"context"
	"hash/crc32"
	"math/bits"
)

type bitWriter struct {
	b    []byte
	word uint64
	n    uint
}

func (w *bitWriter) put(v uint32, n uint) {
	w.word = w.word<<n | uint64(v)
	for w.n += n; w.n >= 8; w.n -= 8 {
		w.b = append(w.b, byte(w.word>>(w.n-8)))
	}
}

// Bzip2 compresses data in blocks of level times 100 kB. It returns nil when ctx ends first.
func Bzip2(ctx context.Context, data []byte, level int) []byte {
	level = min(max(level, 1), 9)
	w := &bitWriter{b: []byte{'B', 'Z', 'h', byte('0' + level)}}
	full := level*100_000 - 19
	var all uint32
	block := make([]byte, 0, min(len(data)+len(data)/4+8, level*100_000))
	var last, run = -1, 0
	crc := ^uint32(0)
	flush := func() { // a run of 4 to 255 is 4 bytes and a count
		if run == 0 {
			return
		}
		for range run {
			crc = crc<<8 ^ bzTable[byte(crc>>24)^byte(last)]
		}
		for range min(run, 4) {
			block = append(block, byte(last))
		}
		if run >= 4 {
			block = append(block, byte(run-4))
		}
		run = 0
	}
	emit := func() {
		if len(block) == 0 {
			return
		}
		all = bits.RotateLeft32(all, 1) ^ ^crc
		bzBlock(w, block, ^crc)
		block, crc = block[:0], ^uint32(0)
	}
	for _, c := range data {
		if len(block) >= full {
			if ctx.Err() != nil {
				return nil
			}
			emit()
		}
		if int(c) != last || run == 255 {
			flush()
			last = int(c)
		}
		run++
	}
	flush()
	emit()
	w.put(0x177245, 24)
	w.put(0x385090, 24)
	w.put(all>>16, 16)
	w.put(all&0xffff, 16)
	if w.n > 0 {
		w.put(0, 8-w.n)
	}
	return w.b
}

// bzTable is CRC-32 with the bits the other way round from everybody else's.
var bzTable = func() (t [256]uint32) {
	for i := range t {
		t[i] = bits.Reverse32(crc32.IEEETable[bits.Reverse8(uint8(i))])
	}
	return t
}()

func bzBlock(w *bitWriter, block []byte, crc uint32) {
	order := rotations(block)
	w.put(0x314159, 24)
	w.put(0x265359, 24)
	w.put(crc>>16, 16)
	w.put(crc&0xffff, 16)
	w.put(0, 1)
	for i, p := range order {
		if p == 0 {
			w.put(uint32(i), 24)
			break
		}
	}
	var used [256]bool
	for _, c := range block {
		used[c] = true
	}
	// Move to front, with runs of zeros written in a base-2 of their own.
	var front []byte
	for c, u := range used {
		if u {
			front = append(front, byte(c))
		}
	}
	alpha := len(front) + 2
	syms := make([]uint16, 0, len(block)+1)
	freq := make([]int32, alpha)
	add := func(v int) {
		syms = append(syms, uint16(v))
		freq[v]++
	}
	zeros := 0
	ended := func() {
		for ; zeros > 0; zeros = (zeros - 1) / 2 {
			add((zeros + 1) & 1)
		}
	}
	for _, p := range order {
		c := block[(int(p)+len(block)-1)%len(block)]
		if front[0] == c {
			zeros++
			continue
		}
		ended()
		i := 1
		for front[i] != c {
			i++
		}
		copy(front[1:i+1], front[:i])
		front[0] = c
		add(i + 1)
	}
	ended()
	add(alpha - 1)

	for i := range 16 {
		var any uint32
		for j := range 16 {
			if used[i*16+j] {
				any = 1
			}
		}
		w.put(any, 1)
	}
	for i := range 16 {
		var row uint32
		for j := range 16 {
			row <<= 1
			if used[i*16+j] {
				row |= 1
			}
		}
		if row != 0 {
			w.put(row, 16)
		}
	}
	bzCode(w, syms, freq)
}

// bzCode writes the symbols with two to six Huffman tables, each group of 50 with the one that suits it best.
func bzCode(w *bitWriter, syms []uint16, freq []int32) {
	const group = 50
	alpha := len(freq)
	tables := 6
	for i, n := range []int{200, 600, 1200, 2400} {
		if len(syms) < n {
			tables = i + 2
			break
		}
	}
	lens := make([][]uint8, tables)
	left, from := int32(len(syms)), 0
	for part := tables; part > 0; part-- {
		want, to, have := left/int32(part), from-1, int32(0)
		for have < want && to < alpha-1 {
			to++
			have += freq[to]
		}
		if to > from && part != tables && part != 1 && (tables-part)%2 == 1 {
			have -= freq[to]
			to--
		}
		l := make([]uint8, alpha)
		for v := range l {
			if v < from || v > to {
				l[v] = 15
			}
		}
		lens[part-1] = l
		from = to + 1
		left -= have
	}
	var chosen []uint8
	for range 4 {
		counts := make([][]int32, tables)
		for t := range counts {
			counts[t] = make([]int32, alpha)
		}
		chosen = chosen[:0]
		for g := 0; g < len(syms); g += group {
			part := syms[g:min(g+group, len(syms))]
			best, cost := 0, 1<<30
			for t, l := range lens {
				c := 0
				for _, v := range part {
					c += int(l[v])
				}
				if c < cost {
					best, cost = t, c
				}
			}
			chosen = append(chosen, uint8(best))
			for _, v := range part {
				counts[best][v]++
			}
		}
		for t := range lens {
			codeLengths(lens[t], counts[t])
		}
	}
	w.put(uint32(tables), 3)
	w.put(uint32(len(chosen)), 15)
	front := []uint8{0, 1, 2, 3, 4, 5}
	for _, c := range chosen {
		i := 0
		for front[i] != c {
			w.put(1, 1)
			i++
		}
		w.put(0, 1)
		copy(front[1:i+1], front[:i])
		front[0] = c
	}
	codes := make([][]uint32, tables)
	for t, l := range lens {
		codes[t] = make([]uint32, alpha)
		code := uint32(0)
		for n := uint8(1); n <= 20; n++ {
			for v, x := range l {
				if x == n {
					codes[t][v] = code
					code++
				}
			}
			code <<= 1
		}
		cur := l[0]
		w.put(uint32(cur), 5)
		for _, x := range l {
			for ; cur < x; cur++ {
				w.put(2, 2)
			}
			for ; cur > x; cur-- {
				w.put(3, 2)
			}
			w.put(0, 1)
		}
	}
	for g, c := range chosen {
		for _, v := range syms[g*group : min((g+1)*group, len(syms))] {
			w.put(codes[c][v], uint(lens[c][v]))
		}
	}
}

// codeLengths makes a Huffman code of at most 17 bits, breaking ties the way bzip2 does: by depth, in its heap's order.
func codeLengths(lens []uint8, freq []int32) {
	n := len(freq)
	weight := make([]int32, 2*n+2)
	parent := make([]int32, 2*n+2)
	heap := make([]int32, n+2)
	for i, f := range freq {
		weight[i+1] = max(f, 1) << 8
	}
	for {
		nodes, size := n, 0
		up := func(z int) {
			t := heap[z]
			for ; weight[t] < weight[heap[z>>1]]; z >>= 1 {
				heap[z] = heap[z>>1]
			}
			heap[z] = t
		}
		down := func(z int) {
			t := heap[z]
			for {
				y := z << 1
				if y > size {
					break
				}
				if y < size && weight[heap[y+1]] < weight[heap[y]] {
					y++
				}
				if weight[t] < weight[heap[y]] {
					break
				}
				heap[z] = heap[y]
				z = y
			}
			heap[z] = t
		}
		pop := func() int32 {
			t := heap[1]
			heap[1] = heap[size]
			size--
			down(1)
			return t
		}
		heap[0], weight[0], parent[0] = 0, 0, -2
		for i := 1; i <= n; i++ {
			parent[i] = -1
			size++
			heap[size] = int32(i)
			up(size)
		}
		for size > 1 {
			a, b := pop(), pop()
			nodes++
			parent[a], parent[b] = int32(nodes), int32(nodes)
			weight[nodes] = (weight[a]&^0xff + weight[b]&^0xff) | (1 + max(weight[a]&0xff, weight[b]&0xff))
			parent[nodes] = -1
			size++
			heap[size] = int32(nodes)
			up(size)
		}
		long := false
		for i := 1; i <= n; i++ {
			d := 0
			for k := int32(i); parent[k] >= 0; k = parent[k] {
				d++
			}
			lens[i-1] = uint8(min(d, 255))
			long = long || d > 17
		}
		if !long {
			return
		}
		for i := 1; i <= n; i++ {
			weight[i] = (1 + (weight[i]>>8)/2) << 8
		}
	}
}

// rotations sorts the rotations of b, by their first byte, then two, then four and so on.
func rotations(b []byte) []int32 {
	n := len(b)
	order, next := make([]int32, n), make([]int32, n)
	class, fresh := make([]int32, n), make([]int32, n)
	count := make([]int32, max(n, 256)+1)
	for _, c := range b {
		count[int(c)+1]++
	}
	for i := range 256 {
		count[i+1] += count[i]
	}
	for i, c := range b {
		order[count[c]] = int32(i)
		count[c]++
	}
	classes := int32(0)
	for i, p := range order {
		if i > 0 && b[p] != b[order[i-1]] {
			classes++
		}
		class[p] = classes
	}
	for k := 1; k < n && int(classes) < n-1; k *= 2 {
		for i, p := range order { // sorted by the second half already
			if next[i] = p - int32(k); next[i] < 0 {
				next[i] += int32(n)
			}
		}
		clear(count[:classes+2])
		for _, c := range class {
			count[c+1]++
		}
		for c := int32(0); c <= classes; c++ {
			count[c+1] += count[c]
		}
		for _, p := range next {
			c := class[p]
			order[count[c]] = p
			count[c]++
		}
		classes = 0
		half := func(p int32) int32 {
			if p += int32(k); p >= int32(n) {
				p -= int32(n)
			}
			return class[p]
		}
		fresh[order[0]] = 0
		for i := 1; i < n; i++ {
			p, q := order[i], order[i-1]
			if class[p] != class[q] || half(p) != half(q) {
				classes++
			}
			fresh[p] = classes
		}
		class, fresh = fresh, class
	}
	return order
}
