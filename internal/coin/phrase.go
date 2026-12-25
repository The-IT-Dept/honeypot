package coin

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/sha256"
	"crypto/sha512"
	_ "embed"
	"encoding/binary"
	"math/big"
	"slices"
	"strings"
	"sync"
)

// The list of BIP 39, which every wallet has.
//
//go:embed english.txt
var english string

var words = sync.OnceValue(func() []string { return strings.Fields(english) })

// Phrase is the words for 16 or 32 bytes: twelve, or twenty-four. The last has a checksum in it.
func Phrase(entropy []byte) string {
	sum := sha256.Sum256(entropy)
	n := new(big.Int).SetBytes(append(slices.Clone(entropy), sum[0]))
	n.Rsh(n, uint(8-len(entropy)/4)) //nolint:gosec // of 16 or 32
	count := (len(entropy)*8 + len(entropy)/4) / 11
	out := make([]string, count)
	mask := big.NewInt(2047)
	for i := count - 1; i >= 0; i-- {
		out[i] = words()[new(big.Int).And(n, mask).Int64()]
		n.Rsh(n, 11)
	}
	return strings.Join(out, " ")
}

// IsPhrase reports whether those are words of a wallet, with the checksum right.
func IsPhrase(s string) bool {
	l := strings.Fields(s)
	if len(l) < 12 || len(l) > 24 || len(l)%3 != 0 {
		return false
	}
	n := new(big.Int)
	for _, w := range l {
		i, ok := slices.BinarySearch(words(), w)
		if !ok {
			return false
		}
		n.Lsh(n, 11).Or(n, big.NewInt(int64(i)))
	}
	check := uint(len(l) / 3) //nolint:gosec // small
	last := new(big.Int).And(n, new(big.Int).SetInt64(1<<check-1)).Int64()
	sum := sha256.Sum256(n.Rsh(n, check).FillBytes(make([]byte, len(l)/3*4)))
	return int64(sum[0]>>(8-check)) == last
}

// SeedOf is what the keys of a phrase are made from.
func SeedOf(phrase, password string) []byte {
	b, err := pbkdf2.Key(sha512.New, phrase, []byte("mnemonic"+password), 2048, 64)
	if err != nil { // only for a hash that is not approved of
		return make([]byte, 64)
	}
	return b
}

func mac(key []byte, parts ...[]byte) (left, right []byte) {
	m := hmac.New(sha512.New, key)
	for _, p := range parts {
		_, _ = m.Write(p)
	}
	s := m.Sum(nil)
	return s[:32], s[32:]
}

// Hard marks a step of a path that is written with an apostrophe: 44'.
const Hard = 1 << 31

// Branch is a key in the tree that grows from a seed (BIP 32).
type Branch struct {
	Key
	Chain  []byte
	Depth  byte
	Parent [4]byte
	Index  uint32
}

// Trunk is the first of them.
func Trunk(seed []byte) Branch {
	l, r := mac([]byte("Bitcoin seed"), seed)
	k, _ := NewKey(l)
	return Branch{Key: k, Chain: r}
}

// At follows a path: At(44|Hard, 60|Hard, Hard, 0, 0).
func (b Branch) At(path ...uint32) Branch {
	for _, i := range path {
		in := append([]byte{0}, b.Bytes()...)
		if i < Hard {
			in = b.Compressed()
		}
		l, r := mac(b.Chain, in, binary.BigEndian.AppendUint32(nil, i))
		d := new(big.Int).SetBytes(l)
		k, _ := NewKey(d.Add(d, b.D).Mod(d, order).FillBytes(make([]byte, 32)))
		b = Branch{k, r, b.Depth + 1, [4]byte(Hash160(b.Compressed())), i}
	}
	return b
}

func (b Branch) extended(version uint32, key []byte) string {
	o := binary.BigEndian.AppendUint32(nil, version)
	o = append(append(o, b.Depth), b.Parent[:]...)
	return Check58(append(append(binary.BigEndian.AppendUint32(o, b.Index), b.Chain...), key...))
}

// Private is the branch as a text, xprv…, and Public the half of it that only tells the addresses, xpub….
func (b Branch) Private() string { return b.extended(0x0488ade4, append([]byte{0}, b.Bytes()...)) }

// Public is the branch without its secret.
func (b Branch) Public() string { return b.extended(0x0488b21e, b.Compressed()) }

// Solana is the first key that the wallets of Solana make of a seed: m/44'/501'/0'/0', of SLIP-10.
func Solana(seed []byte) ed25519.PrivateKey {
	l, r := mac([]byte("ed25519 seed"), seed)
	for _, i := range []uint32{44, 501, 0, 0} {
		l, r = mac(r, []byte{0}, l, binary.BigEndian.AppendUint32(nil, i|Hard))
	}
	return ed25519.NewKeyFromSeed(l)
}

// WIF is a private key as Bitcoin's wallets show it.
func (k Key) WIF() string { return Check58(append(append([]byte{0x80}, k.Bytes()...), 1)) }

// Bech is the address bc1q… of a key.
func (p Point) Bech() string { return Segwit("bc", 0, Hash160(p.Compressed())) }
