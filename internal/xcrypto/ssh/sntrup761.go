// The server's half of sntrup761x25519-sha512@openssh.com, which needs only encapsulation. It follows the public domain
// reference code that OpenSSH carries as sntrup761.c.

package ssh

import (
	"crypto"
	"crypto/ecdh"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"io"
	"slices"
)

const (
	snP, snQ, snW = 761, 4591, 286
	snQ12         = (snQ - 1) / 2
	snPK          = 1158 // public key
)

func snHash(b byte, parts ...[]byte) []byte {
	h := sha512.New()
	h.Write([]byte{b})
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)[:32]
}

func snEncode(out []byte, R, M []uint32) []byte {
	if len(M) == 1 {
		for r, m := R[0], M[0]; m > 1; m = (m + 255) >> 8 {
			out = append(out, byte(r))
			r >>= 8
		}
		return out
	}
	var R2, M2 []uint32
	i := 0
	for ; i < len(M)-1; i += 2 {
		r, m := R[i]+R[i+1]*M[i], M[i+1]*M[i] //nolint:gosec // R is as long as M
		for m >= 16384 {
			out = append(out, byte(r))
			r >>= 8
			m = (m + 255) >> 8
		}
		R2, M2 = append(R2, r), append(M2, m)
	}
	if i < len(M) {
		R2, M2 = append(R2, R[i]), append(M2, M[i])
	}
	return snEncode(out, R2, M2)
}

func snDecode(s []byte, M []uint32) []uint32 {
	if len(M) == 1 {
		switch {
		case M[0] == 1:
			return []uint32{0}
		case M[0] <= 256:
			return []uint32{uint32(s[0]) % M[0]}
		}
		return []uint32{(uint32(s[0]) | uint32(s[1])<<8) % M[0]}
	}
	var M2, br, bt []uint32
	i := 0
	for ; i < len(M)-1; i += 2 {
		m := M[i] * M[i+1]
		switch {
		case m > 256*16383:
			bt, br = append(bt, 65536), append(br, uint32(s[0])|uint32(s[1])<<8)
			s = s[2:]
			m = (((m + 255) >> 8) + 255) >> 8
		case m >= 16384:
			bt, br = append(bt, 256), append(br, uint32(s[0]))
			s = s[1:]
			m = (m + 255) >> 8
		default:
			bt, br = append(bt, 1), append(br, 0)
		}
		M2 = append(M2, m)
	}
	if i < len(M) {
		M2 = append(M2, M[i])
	}
	R2 := snDecode(s, M2)
	out := make([]uint32, 0, len(M))
	for i = 0; i < len(M)-1; i += 2 {
		r := br[i/2] + bt[i/2]*R2[i/2]
		out = append(out, r%M[i], (r/M[i])%M[i+1])
	}
	if i < len(M) {
		out = append(out, R2[i/2])
	}
	return out
}

func snMod(size int, m uint32) []uint32 { return slices.Repeat([]uint32{m}, size) }

func sntrup761Encap(rand io.Reader, pk []byte) (ct, key []byte, err error) {
	// random short polynomial: weight 286, coefficients in {-1,0,1}
	raw := make([]byte, 4*snP)
	if _, err = io.ReadFull(rand, raw); err != nil {
		return
	}
	L := make([]uint32, snP)
	for i := range L {
		L[i] = binary.LittleEndian.Uint32(raw[4*i:])
		if i < snW {
			L[i] &^= 1
		} else {
			L[i] = L[i]&^3 | 1
		}
	}
	slices.Sort(L)
	r := make([]int32, snP)
	for i := range r {
		r[i] = int32(L[i]&3) - 1
	}
	h := snDecode(pk, snMod(snP, snQ))
	// h*r in Z_q[x]/(x^p-x-1)
	acc := make([]int64, 2*snP-1)
	for i := range h {
		hi := int64(h[i]) - snQ12
		for j, rj := range r {
			acc[i+j] += hi * int64(rj)
		}
	}
	for i := 2*snP - 2; i >= snP; i-- {
		acc[i-snP] += acc[i]
		acc[i-snP+1] += acc[i]
	}
	R := make([]uint32, snP)
	for i := range R {
		v := ((acc[i]+snQ12)%snQ + snQ) % snQ // 0..q-1, value v-q12
		R[i] = uint32((v + 1) / 3)            // round to multiple of 3, then /3
	}
	ct = snEncode(nil, R, snMod(snP, (snQ+2)/3))
	enc := make([]byte, 191)
	for i, c := range r {
		enc[i/4] |= byte(c+1) << (2 * (i % 4))
	}
	hr := snHash(3, enc)
	ct = append(ct, snHash(2, hr, snHash(4, pk))...)
	return ct, snHash(1, hr, ct), nil
}

// sntrup761x25519 hashes the two secrets together, and the result goes into the exchange hash as a string.
func sntrup761x25519(c kexPeer, rand io.Reader) (*agreement, error) {
	var init kexECDHInitMsg
	if err := readInto(c, msgKexInitial, &init); err != nil {
		return nil, err
	}
	if len(init.ClientPubKey) != snPK+32 {
		return nil, errors.New("ssh: bad sntrup761 public value length")
	}
	ct, kemKey, err := sntrup761Encap(rand, init.ClientPubKey[:snPK])
	if err != nil {
		return nil, err
	}
	pub, secret, err := agreeECDH(ecdh.X25519(), rand, init.ClientPubKey[snPK:])
	if err != nil {
		return nil, err
	}
	k := sha512.Sum512(slices.Concat(kemKey, secret))
	return ecdhAgreement(crypto.SHA512, init.ClientPubKey, slices.Concat(ct, pub), appendString(nil, string(k[:]))), nil
}
