package coin

import (
	"crypto/ed25519"
	"crypto/sha512"
	"encoding/hex"
	"math/big"
	"slices"
	"strings"
)

// Monero is a wallet of that coin: the key to spend with, the key to see with, and the address.
type Monero struct {
	Spend, View string // hexadecimal
	Address     string
}

// l is the order of the point that ed25519 begins with.
var group = func() *big.Int {
	n, _ := new(big.Int).SetString("27742317777372353535851937790883648493", 10)
	return n.Add(n, new(big.Int).Lsh(big.NewInt(1), 252))
}()

// half25519 is a number and that many times the first point. The library multiplies only the numbers that it makes of a
// seed, which serve here as well as any.
func half25519(seed []byte) (secret, public []byte) {
	k := ed25519.NewKeyFromSeed(seed)
	h := sha512.Sum512(seed)
	b := h[:32]
	b[0], b[31] = b[0]&248, b[31]&63|64
	slices.Reverse(b)
	n := new(big.Int).SetBytes(b)
	b = n.Mod(n, group).FillBytes(make([]byte, 32))
	slices.Reverse(b)
	return b, k[32:]
}

// NewMonero makes a wallet of two seeds of 32 bytes.
func NewMonero(spend, view []byte) Monero {
	s, a := half25519(spend)
	v, b := half25519(view)
	return Monero{hex.EncodeToString(s), hex.EncodeToString(v), moneroAddress(18, a, b)}
}

func moneroAddress(kind byte, parts ...[]byte) string {
	b := append([]byte{kind}, slices.Concat(parts...)...)
	b = append(b, Keccak(b)[:4]...)
	var out strings.Builder
	for len(b) > 0 {
		n := min(8, len(b))
		s := Base58(b[:n])
		s = strings.TrimLeft(s, "1") // of a fixed width, whatever it begins with
		out.WriteString(strings.Repeat("1", [9]int{0, 2, 3, 5, 6, 7, 9, 10, 11}[n]-len(s)) + s)
		b = b[n:]
	}
	return out.String()
}

// MoneroKind tells what sort of address of the main chain s is: "address", "subaddress", "integrated", or "" for none.
func MoneroKind(s string) string {
	var b []byte
	if len(s) != 95 && len(s) != 106 {
		return ""
	}
	for len(s) > 0 {
		n := min(11, len(s))
		width := map[int]int{11: 8, 7: 5, 10: 7}[n]
		part, err := From58(strings.TrimLeft(s[:n], "1"))
		if err != nil || width == 0 || len(part) > width {
			return ""
		}
		b = append(append(b, make([]byte, width-len(part))...), part...)
		s = s[n:]
	}
	k := len(b) - 4
	if string(Keccak(b[:k])[:4]) != string(b[k:]) {
		return ""
	}
	return map[byte]string{18: "address", 42: "subaddress", 19: "integrated"}[b[0]]
}
