package big

import (
	"hash/crc32"
	"math/bits"
	"sync"
)

// A zip file says the CRC-32 of every member, and there are readers that check it. To know it one would have to make all
// of a member, gigabytes of it, before the first byte of the directory. But a CRC is linear: so the last words of each
// chunk of a tensor take in their lowest bits what brings the CRC of the chunk to a value that was chosen before, and the
// CRC of all of them together is a sum that can be written down.
//
// A CRC here is a polynomial over GF(2) with the term of degree 0 in the highest bit, as in zlib.

const poly = 0xedb88320

// mul multiplies two polynomials, modulo that of the CRC.
func mul(a, b uint32) (p uint32) {
	for a != 0 {
		if a&(1<<31) != 0 {
			p ^= b
		}
		a <<= 1
		b = b>>1 ^ poly&-(b&1)
	}
	return p
}

const one = uint32(1) << 31 // x to the 0

// power is a to the n.
func power(a uint32, n uint64) uint32 {
	p := one
	for ; n != 0; n >>= 1 {
		if n&1 != 0 {
			p = mul(p, a)
		}
		a = mul(a, a)
	}
	return p
}

// invert is 1/a: the numbers without 0 are a group of 2^32-1.
func invert(a uint32) uint32 { return power(a, 1<<32-2) }

// after is what n more bytes multiply a CRC by.
func after(n int64) uint32 { return power(one>>8, uint64(n)) } //nolint:gosec // a length

// join is the CRC of two texts after one another, from theirs and the length of the second.
func join(a, b uint32, n int64) uint32 { return mul(after(n), a) ^ b }

// step is by what the CRC of a chunk differs from that of the one before. Any number will do that is not after(chunk).
const step = one >> 3

// crcOf is the CRC of n chunks of which the first has the CRC c and each other step times that of the one before.
func crcOf(c uint32, n int64) uint32 {
	b := after(chunk)
	return mul(mul(c, power(step, uint64(n))^power(b, uint64(n))), invert(step^b)) //nolint:gosec // a length
}

// fixer is about the lowest bits of the last 32 words of a chunk. It says which of them to turn for each bit of a CRC,
// a byte of it at a time.
var fixer = sync.OnceValue(func() *[4][256]uint32 {
	var effect [4][256]uint32
	// What turning bit k does to the CRC is a column of a matrix; its inverse is what we want.
	var row, inv [32]uint32
	var b [chunk]byte
	none := crc32.ChecksumIEEE(b[:])
	for k := range 32 {
		at := chunk - 128 + 4*k
		b[at] = 1
		d := crc32.ChecksumIEEE(b[:]) ^ none
		b[at] = 0
		for i := range 32 {
			row[i] |= d >> i & 1 << k
		}
		inv[k] = 1 << k
	}
	for i := range 32 {
		for j := i; j < 32; j++ {
			if row[j]>>i&1 != 0 {
				row[i], row[j], inv[i], inv[j] = row[j], row[i], inv[j], inv[i]
				break
			}
		}
		for j := range 32 {
			if j != i && row[j]>>i&1 != 0 {
				row[j] ^= row[i]
				inv[j] ^= inv[i]
			}
		}
	}
	for n := range 4 {
		for v := range 256 {
			d := uint32(v) << (8 * n) //nolint:gosec // a byte
			for k := range 32 {
				effect[n][v] |= uint32(bits.OnesCount32(inv[k]&d)&1) << k //nolint:gosec // 0 or 1
			}
		}
	}
	return &effect
})

// fix gives a whole chunk the CRC want.
func fix(b []byte, want uint32) {
	d := crc32.ChecksumIEEE(b) ^ want
	e := fixer()
	turn := e[0][d&255] ^ e[1][d>>8&255] ^ e[2][d>>16&255] ^ e[3][d>>24]
	last := b[chunk-128 : chunk]
	for k := range 32 {
		last[4*k] ^= byte(turn >> k & 1)
	}
}

func sumOf(b []byte) uint32 { return crc32.ChecksumIEEE(b) }
