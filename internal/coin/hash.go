package coin

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"

	"golang.org/x/crypto/ripemd160" //nolint:gosec,staticcheck // Bitcoin's addresses are made with it
	"golang.org/x/crypto/sha3"
)

// Keccak is the hash of Ethereum, which is SHA-3 as it was before it became a standard.
func Keccak(parts ...[]byte) []byte {
	h := sha3.NewLegacyKeccak256()
	for _, p := range parts {
		_, _ = h.Write(p)
	}
	return h.Sum(nil)
}

// Hash160 is what an address of Bitcoin has of a public key.
func Hash160(b []byte) []byte {
	s := sha256.Sum256(b)
	h := ripemd160.New() //nolint:gosec // as above
	_, _ = h.Write(s[:])
	return h.Sum(nil)
}

func twice(b []byte) []byte {
	a := sha256.Sum256(b)
	c := sha256.Sum256(a[:])
	return c[:]
}

const digits58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

// Base58 writes bytes with the digits that nobody mistakes for each other.
func Base58(b []byte) string {
	zeros := 0
	for zeros < len(b) && b[zeros] == 0 {
		zeros++
	}
	var out []byte // backwards, in base 58
	for _, c := range b[zeros:] {
		carry := int(c)
		for i := range out {
			carry += int(out[i]) << 8
			out[i] = byte(carry % 58)
			carry /= 58
		}
		for carry > 0 {
			out = append(out, byte(carry%58))
			carry /= 58
		}
	}
	s := []byte(strings.Repeat("1", zeros))
	for i := len(out) - 1; i >= 0; i-- {
		s = append(s, digits58[out[i]])
	}
	return string(s)
}

var errDigits = errors.New("invalid digits")

// From58 reads them. A text of more than 200 characters is refused, as the work grows with the square of it.
func From58(s string) ([]byte, error) {
	if len(s) > 200 {
		return nil, errDigits
	}
	zeros := 0
	for zeros < len(s) && s[zeros] == '1' {
		zeros++
	}
	var out []byte
	for i := zeros; i < len(s); i++ {
		carry := strings.IndexByte(digits58, s[i])
		if carry < 0 {
			return nil, errDigits
		}
		for j := range out {
			carry += int(out[j]) * 58
			out[j] = byte(carry)
			carry >>= 8
		}
		for carry > 0 {
			out = append(out, byte(carry))
			carry >>= 8
		}
	}
	b := make([]byte, zeros, zeros+len(out))
	for i := len(out) - 1; i >= 0; i-- {
		b = append(b, out[i])
	}
	return b, nil
}

// Check58 is Base58 with a checksum after the bytes, and FromCheck58 takes that off.
func Check58(b []byte) string { return Base58(append(b[:len(b):len(b)], twice(b)[:4]...)) }

// FromCheck58 reads what Check58 wrote.
func FromCheck58(s string) ([]byte, error) {
	b, err := From58(s)
	if err != nil || len(b) < 5 {
		return nil, errDigits
	}
	n := len(b) - 4
	if string(twice(b[:n])[:4]) != string(b[n:]) {
		return nil, errors.New("invalid checksum")
	}
	return b[:n], nil
}

const digits32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

func polymod(v []byte) uint32 {
	c := uint32(1)
	for _, x := range v {
		top := c >> 25
		c = (c&0x1ffffff)<<5 ^ uint32(x)
		for i, k := range [5]uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3} {
			if top>>i&1 == 1 {
				c ^= k
			}
		}
	}
	return c
}

func spread(hrp string) (v []byte) {
	for i := range len(hrp) {
		v = append(v, hrp[i]>>5)
	}
	v = append(v, 0)
	for i := range len(hrp) {
		v = append(v, hrp[i]&31)
	}
	return v
}

// The last step of the checksum, for version 0 of a witness program and for the later ones.
const bech32, bech32m = 1, 0x2bc830a3

// Segwit is the address of a witness program: bc1q… for version 0, bc1p… for 1.
func Segwit(hrp string, version byte, program []byte) string {
	v := []byte{version}
	acc, bits := 0, 0
	for _, b := range program {
		acc, bits = acc<<8|int(b), bits+8
		for bits >= 5 {
			bits -= 5
			v = append(v, byte(acc>>bits&31))
		}
		acc &= 1<<bits - 1
	}
	if bits > 0 {
		v = append(v, byte(acc<<(5-bits)&31))
	}
	last := uint32(bech32)
	if version > 0 {
		last = bech32m
	}
	c := polymod(append(append(spread(hrp), v...), 0, 0, 0, 0, 0, 0)) ^ last
	for i := range 6 {
		v = append(v, byte(c>>(5*(5-i))&31))
	}
	b := []byte(hrp + "1")
	for _, x := range v {
		b = append(b, digits32[x])
	}
	return string(b)
}

// FromSegwit reads such an address.
func FromSegwit(hrp, s string) (version byte, program []byte, err error) {
	bad := errors.New("invalid address")
	if len(s) > 90 || strings.ToLower(s) != s && strings.ToUpper(s) != s {
		return 0, nil, bad
	}
	s = strings.ToLower(s)
	if !strings.HasPrefix(s, hrp+"1") || len(s) < len(hrp)+8 {
		return 0, nil, bad
	}
	var v []byte
	for _, c := range s[len(hrp)+1:] {
		i := strings.IndexRune(digits32, c)
		if i < 0 {
			return 0, nil, bad
		}
		v = append(v, byte(i))
	}
	c := polymod(append(spread(hrp), v...))
	if version = v[0]; version == 0 && c != bech32 || version > 0 && c != bech32m || version > 16 {
		return 0, nil, bad
	}
	acc, bits := 0, 0
	for _, x := range v[1 : len(v)-6] {
		if acc, bits = acc<<5|int(x), bits+5; bits >= 8 {
			bits -= 8
			program = append(program, byte(acc>>bits))
			acc &= 1<<bits - 1
		}
	}
	if len(program) < 2 || len(program) > 40 || version == 0 && len(program) != 20 && len(program) != 32 || bits >= 5 || acc != 0 {
		return 0, nil, bad
	}
	return version, program, nil
}

// Hex is 0x and the bytes, as Ethereum writes them.
func Hex(b []byte) string { return "0x" + hex.EncodeToString(b) }
