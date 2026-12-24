package ssh

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"math/bits"
)

// umac is UMAC (RFC 4418) with a tag of 4, 8, 12 or 16 bytes. The transport writes a packet's sequence number first,
// because an HMAC covers it. UMAC takes it as the nonce instead, so the first four bytes after a Reset are that.
type umac struct {
	size int
	pad  cipher.Block  // makes the pad that hides the hash
	l1   []uint32      // NH key; each further pass starts four words later
	l2   []uint64      // polynomial key, one for each pass
	l3a  [][8]uint64   // inner product key, one for each pass
	l3b  []uint32      // and what is finally added to it
	seq  []byte        // the nonce so far
	y    []uint64      // polynomial value, one for each pass
	buf  [l1Block]byte // the block being filled
	n    int
	long bool // a whole block has been hashed
}

const l1Block = 1024

// umacKDF is the key derivation function: AES in a counter mode of its own.
func umacKDF(b cipher.Block, index byte, n int) []byte {
	out := make([]byte, (n+15)/16*16)
	for i := 0; i < len(out); i += 16 {
		var in [16]byte
		in[7] = index
		binary.BigEndian.PutUint64(in[8:], uint64(i/16+1))
		b.Encrypt(out[i:], in[:])
	}
	return out[:n]
}

func newUMAC(key []byte, size int) *umac {
	b, err := aes.NewCipher(key)
	if err != nil {
		panic(err) // the key's length is a constant in macModes
	}
	passes := size / 4
	u := &umac{size: size, y: make([]uint64, passes)}
	if u.pad, err = aes.NewCipher(umacKDF(b, 0, 16)); err != nil {
		panic(err)
	}
	k := umacKDF(b, 1, l1Block+(passes-1)*16)
	for i := 0; i < len(k); i += 4 {
		u.l1 = append(u.l1, binary.BigEndian.Uint32(k[i:]))
	}
	k2, k3, k4 := umacKDF(b, 2, passes*24), umacKDF(b, 3, passes*64), umacKDF(b, 4, passes*4)
	for i := range passes {
		u.l2 = append(u.l2, binary.BigEndian.Uint64(k2[24*i:])&0x01ffffff01ffffff)
		var a [8]uint64
		for j := range a {
			a[j] = binary.BigEndian.Uint64(k3[64*i+8*j:]) % prime36
		}
		u.l3a = append(u.l3a, a)
		u.l3b = append(u.l3b, binary.BigEndian.Uint32(k4[4*i:]))
	}
	u.Reset()
	return u
}

const (
	prime36 = 1<<36 - 5
	prime64 = 1<<64 - 59
)

func (u *umac) Size() int      { return u.size }
func (u *umac) BlockSize() int { return l1Block }

func (u *umac) Reset() {
	u.seq, u.n, u.long = u.seq[:0], 0, false
	for i := range u.y {
		u.y[i] = 1
	}
}

func (u *umac) Write(p []byte) (int, error) {
	total := len(p)
	if need := 4 - len(u.seq); need > 0 {
		need = min(need, len(p))
		u.seq = append(u.seq, p[:need]...)
		p = p[need:]
	}
	for len(p) > 0 {
		if u.n == l1Block { // only now is it known not to be the last
			for i := range u.y {
				u.y[i] = poly64(u.l2[i], u.y[i], u.nh(i, u.buf[:], l1Block))
			}
			u.n, u.long = 0, true
		}
		k := copy(u.buf[u.n:], p)
		u.n += k
		p = p[k:]
	}
	return total, nil
}

// nh is the first layer: a 64-bit hash of up to 1024 bytes, which are padded to a multiple of 32.
func (u *umac) nh(pass int, b []byte, n int) uint64 {
	key, sum := u.l1[4*pass:], uint64(n)*8
	for i := 0; i < len(b); i += 32 {
		k := key[i/4 : i/4+8]
		for j := range 4 {
			x := binary.LittleEndian.Uint32(b[i+4*j:]) + k[j]
			y := binary.LittleEndian.Uint32(b[i+16+4*j:]) + k[j+4]
			sum += uint64(x) * uint64(y)
		}
	}
	return sum
}

// mulAdd64 is (a*b + c) mod 2^64-59. b is below the prime and a below 2^57, so the quotient fits.
func mulAdd64(a, b, c uint64) uint64 {
	hi, lo := bits.Mul64(a, b)
	lo, carry := bits.Add64(lo, c, 0)
	_, r := bits.Div64(hi+carry, lo, prime64)
	return r
}

// poly64 is a step of the second layer. Messages here stay far below the 16 MiB at which UMAC changes to a wider one.
func poly64(k, y, m uint64) uint64 {
	if m >= 1<<64-1<<32 {
		y = mulAdd64(k, y, prime64-1)
		m -= 59
	}
	return mulAdd64(k, y, m)
}

// Sum appends the tag of what has been written.
func (u *umac) Sum(in []byte) []byte {
	last := make([]byte, max(32, (u.n+31)/32*32))
	copy(last, u.buf[:u.n])
	tag := make([]byte, 0, 16)
	for i := range u.y {
		v := u.nh(i, last, u.n)
		if u.long {
			v = poly64(u.l2[i], u.y[i], v)
		}
		// Third layer: v as eight 16-bit numbers, of which the first four are always zero.
		var s uint64
		for j := range 4 {
			s += (v >> (48 - 16*j) & 0xffff) * u.l3a[i][4+j]
		}
		tag = binary.BigEndian.AppendUint32(tag, uint32(s%prime36)^u.l3b[i])
	}
	var nonce, pad [16]byte
	copy(nonce[8-len(u.seq):], u.seq)
	return append(in, u.hide(tag, nonce, pad[:])...)
}

// hide adds the pad for a nonce to a tag. With short tags one AES block serves several nonces.
func (u *umac) hide(tag []byte, nonce [16]byte, pad []byte) []byte {
	at := 0
	if u.size <= 8 {
		low := int(nonce[7]) % (16 / u.size)
		nonce[7] -= byte(low)
		at = low * u.size
	}
	u.pad.Encrypt(pad, nonce[:])
	for i := range tag {
		tag[i] ^= pad[at+i]
	}
	return tag
}
