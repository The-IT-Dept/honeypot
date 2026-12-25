package py

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"hash"

	"golang.org/x/crypto/salsa20/salsa" //nolint:staticcheck // what scrypt is made of
)

// This file is the functions that make keys of passwords. They are meant to take long, and those of Go's cannot be
// stopped meanwhile.

// shortKey is a key for an HMAC, which hashes one that is longer than a block: here in parts.
func (t *Thread) shortKey(name string, v Value) []byte {
	h := hashes[name]()
	if t.length(v) <= h.BlockSize() {
		return t.bytesOf(v)
	}
	t.fed(h, v)
	return h.Sum(nil)
}

func (t *Thread) pbkdf2(h func() hash.Hash, key, salt []byte, n, size int) []byte {
	mac := hmac.New(h, key)
	out := t.zeros(0)
	var sum []byte
	var all [64]byte // as many as the longest hash has
	for block := uint32(1); len(out) < size; block++ {
		mac.Reset()
		_, _ = mac.Write(salt)
		_ = binary.Write(mac, binary.BigEndian, block)
		t.step(len(salt) / 64)
		sum = mac.Sum(sum[:0])
		copy(all[:], sum)
		for range n - 1 {
			mac.Reset()
			_, _ = mac.Write(sum)
			sum = mac.Sum(sum[:0])
			for i, c := range sum {
				all[i] ^= c
			}
			t.step(4)
		}
		out = push(t, out, all[:len(sum)]...)
	}
	return out[:size]
}

func (t *Thread) scrypt(key, salt []byte, n, r, p, size int) []byte {
	b := t.pbkdf2(sha256.New, key, salt, 1, p*128*r)
	v := some[[64]byte](t, 2*r*n)
	x, y := some[[64]byte](t, 2*r), some[[64]byte](t, 2*r)
	mix := func() {
		last := x[2*r-1]
		for i := range x {
			for j := range last {
				last[j] ^= x[i][j]
			}
			salsa.Core208(&last, &last)
			y[i/2+i%2*r] = last
		}
		x, y = y, x
		t.step(2 * r)
	}
	for i := range p {
		part := b[i*128*r:]
		for j := range x {
			copy(x[j][:], part[64*j:])
		}
		for k := range n {
			copy(v[2*r*k:], x)
			mix()
		}
		for range n {
			k := int(binary.LittleEndian.Uint32(x[2*r-1][:])) & (n - 1)
			for j, w := range v[2*r*k : 2*r*(k+1)] {
				for l := range w {
					x[j][l] ^= w[l]
				}
			}
			mix()
		}
		for j := range x {
			copy(part[64*j:], x[j][:])
		}
	}
	return t.pbkdf2(sha256.New, key, b, 1, size)
}
