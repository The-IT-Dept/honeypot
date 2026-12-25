package coin

import (
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

// Address is an account of Ethereum.
type Address [20]byte

// Address is that of the key.
func (p Point) Address() Address { return Address(Keccak(p.Long())[12:]) }

// String is the address with a checksum in the case of its letters (EIP-55).
func (a Address) String() string {
	b := []byte(hex.EncodeToString(a[:]))
	h := Keccak(b)
	for i, c := range b {
		if c >= 'a' && h[i/2]>>(4-4*(i%2))&8 != 0 {
			b[i] = c - 'a' + 'A'
		}
	}
	return "0x" + string(b)
}

// Hex is the address in small letters, as a node says it.
func (a Address) Hex() string { return Hex(a[:]) }

// ParseAddress reads one, whatever the case of the letters.
func ParseAddress(s string) (a Address, ok bool) {
	b, ok := Unhex(s)
	if !ok || len(b) != 20 {
		return a, false
	}
	return Address(b), true
}

// Unhex reads bytes after 0x.
func Unhex(s string) ([]byte, bool) {
	if len(s) < 2 || s[0] != '0' || s[1]|0x20 != 'x' {
		return nil, false
	}
	b, err := hex.DecodeString(s[2:])
	return b, err == nil
}

// Bytes and List write the parts of RLP, the format of everything on that chain.
func Bytes(b []byte) []byte {
	if len(b) == 1 && b[0] < 0x80 {
		return []byte{b[0]}
	}
	return append(length(0x80, len(b)), b...)
}

// List is a list of what is written already.
func List(parts ...[]byte) []byte {
	n := 0
	for _, p := range parts {
		n += len(p)
	}
	b := length(0xc0, n)
	for _, p := range parts {
		b = append(b, p...)
	}
	return b
}

func length(base byte, n int) []byte {
	if n < 56 {
		return []byte{base + byte(n)}
	}
	b := new(big.Int).SetInt64(int64(n)).Bytes()
	return append([]byte{base + 55 + byte(len(b))}, b...) //nolint:gosec // at most 8
}

// Uint is a number, without zeros before it.
func Uint(n uint64) []byte { return Bytes(new(big.Int).SetUint64(n).Bytes()) }

// Big is one of any size.
func Big(n *big.Int) []byte {
	if n == nil {
		return Bytes(nil)
	}
	return Bytes(n.Bytes())
}

// item is a piece of RLP: bytes, or a list.
type item struct {
	b    []byte
	list []item
	is   bool // a list
	raw  []byte
}

var errRLP = errors.New("rlp: value size exceeds available input length")

// parse reads one item. most is how many there may be in it.
func parse(b []byte, depth int, most *int) (x item, rest []byte, err error) {
	if *most--; len(b) == 0 || depth > 8 || *most < 0 {
		return x, nil, errRLP
	}
	c, head, n := b[0], 1, 0
	long := func(k int) bool {
		if k > 4 || len(b) < 1+k {
			return false
		}
		for _, y := range b[1 : 1+k] {
			n = n<<8 | int(y)
		}
		head += k
		return true
	}
	switch {
	case c < 0x80:
		return item{b: b[:1], raw: b[:1]}, b[1:], nil
	case c < 0xb8:
		n = int(c - 0x80)
	case c < 0xc0:
		if !long(int(c - 0xb7)) {
			return x, nil, errRLP
		}
	case c < 0xf8:
		n = int(c - 0xc0)
	default:
		if !long(int(c - 0xf7)) {
			return x, nil, errRLP
		}
	}
	if n > len(b)-head {
		return x, nil, errRLP
	}
	x.raw, x.b, rest = b[:head+n], b[head:head+n], b[head+n:]
	if x.is = c >= 0xc0; !x.is {
		return x, rest, nil
	}
	for in := x.b; len(in) > 0; {
		var y item
		if y, in, err = parse(in, depth+1, most); err != nil {
			return x, nil, err
		}
		x.list = append(x.list, y)
	}
	return x, rest, nil
}

// Tx is a transaction of Ethereum.
type Tx struct {
	Type     byte
	Chain    *big.Int
	Nonce    uint64
	Tip, Fee *big.Int // of an old one both are the gas price
	Gas      uint64
	To       *Address // nil for one that makes a contract
	Value    *big.Int
	Data     []byte
	Sig      Signature
	old      bool   // signed without the number of the chain
	between  []byte // the fields after Data and before the signature, as they came
	blobs    bool
}

// Price is what a unit of gas costs in a block with that base fee.
func (t *Tx) Price(base *big.Int) *big.Int {
	if t.Type < 2 || base == nil {
		return t.Fee
	}
	if p := new(big.Int).Add(base, t.Tip); p.Cmp(t.Fee) < 0 {
		return p
	}
	return t.Fee
}

func (t *Tx) body(signed bool) []byte {
	var to []byte
	if t.To != nil {
		to = t.To[:]
	}
	var l [][]byte
	if t.Type == 0 {
		l = [][]byte{Uint(t.Nonce), Big(t.Fee), Uint(t.Gas), Bytes(to), Big(t.Value), Bytes(t.Data)}
		switch {
		case signed:
			l = append(l, Big(t.V()), Big(t.Sig.R), Big(t.Sig.S))
		case !t.old:
			l = append(l, Big(t.Chain), Uint(0), Uint(0))
		}
		return List(l...)
	}
	l = [][]byte{Big(t.Chain), Uint(t.Nonce)}
	if t.Type > 1 {
		l = append(l, Big(t.Tip))
	}
	l = append(l, Big(t.Fee), Uint(t.Gas), Bytes(to), Big(t.Value), Bytes(t.Data))
	if t.between == nil {
		l = append(l, List())
	} else {
		l = append(l, t.between)
	}
	if signed {
		l = append(l, Uint(uint64(t.Sig.V)), Big(t.Sig.R), Big(t.Sig.S))
	}
	return append([]byte{t.Type}, List(l...)...)
}

// V is the last number of the signature as it is written: with the chain in it for an old kind of transaction.
func (t *Tx) V() *big.Int {
	v := big.NewInt(int64(t.Sig.V))
	switch {
	case t.Type > 0:
		return v
	case t.old:
		return v.Add(v, big.NewInt(27))
	}
	return v.Add(v, new(big.Int).Lsh(t.Chain, 1)).Add(v, big.NewInt(35))
}

// Raw is the transaction as it is sent, Hash its name and SignHash what is signed.
func (t *Tx) Raw() []byte { return t.body(true) }

// Hash is the name of the transaction.
func (t *Tx) Hash() []byte { return Keccak(t.body(true)) }

// SignHash is what its sender signs.
func (t *Tx) SignHash() []byte { return Keccak(t.body(false)) }

// From is who signed it.
func (t *Tx) From() (Address, error) {
	p, err := Recover(t.SignHash(), t.Sig)
	if err != nil {
		return Address{}, errors.New("invalid sender")
	}
	return p.Address(), nil
}

// ParseTx reads a signed transaction as eth_sendRawTransaction takes it. The errors are those of geth.
func ParseTx(b []byte) (*Tx, error) {
	if len(b) == 0 {
		return nil, errors.New("typed transaction too short")
	}
	t := &Tx{}
	if b[0] < 0xc0 {
		if t.Type = b[0]; t.Type == 0 || t.Type > 4 {
			return nil, errors.New("transaction type not supported")
		}
		if b = b[1:]; len(b) == 0 {
			return nil, errors.New("typed transaction too short")
		}
	}
	most := 20_000
	x, rest, err := parse(b, 0, &most)
	if err != nil || !x.is {
		return nil, errRLP
	}
	if len(rest) > 0 {
		return nil, errors.New("rlp: input contains more than one value")
	}
	l := x.list
	if t.Type == 3 && len(l) > 0 && l[0].is { // with its blobs, which are not in the hash
		l, t.blobs = l[0].list, true
	}
	want, first := [5]int{9, 11, 12, 14, 13}[t.Type], [5]int{0, 1, 1, 1, 1}[t.Type]
	if len(l) < want {
		return nil, fmt.Errorf("rlp: too few elements for types.%s", [5]string{"LegacyTx", "AccessListTx", "DynamicFeeTx", "BlobTx", "SetCodeTx"}[t.Type])
	}
	if len(l) > want {
		return nil, fmt.Errorf("rlp: input list has too many elements for types.%s", [5]string{"LegacyTx", "AccessListTx", "DynamicFeeTx", "BlobTx", "SetCodeTx"}[t.Type])
	}
	num := func(i int) *big.Int {
		if l[i].is || len(l[i].b) > 32 {
			err = errors.New("rlp: input string too long for uint256")
			return new(big.Int)
		}
		return new(big.Int).SetBytes(l[i].b)
	}
	small := func(i int) uint64 {
		n := num(i)
		if !n.IsUint64() {
			err = errors.New("rlp: input string too long for uint64")
		}
		return n.Uint64()
	}
	i := 0
	if first == 1 {
		t.Chain = num(0)
		i++
	}
	t.Nonce = small(i)
	i++
	if t.Type > 1 {
		t.Tip = num(i)
		i++
	}
	t.Fee, t.Gas = num(i), small(i+1)
	if t.Type < 2 {
		t.Tip = t.Fee
	}
	switch to := l[i+2]; {
	case to.is || len(to.b) != 0 && len(to.b) != 20:
		return nil, errors.New("rlp: input string too short for common.Address")
	case len(to.b) == 20:
		a := Address(to.b)
		t.To = &a
	}
	t.Value, t.Data = num(i+3), l[i+4].b
	i += 5
	for ; i < want-3; i++ {
		t.between = append(t.between, l[i].raw...)
	}
	v := num(want - 3)
	t.Sig.R, t.Sig.S = num(want-2), num(want-1)
	if err != nil {
		return nil, err
	}
	switch {
	case t.Type > 0 && v.IsUint64() && v.Uint64() < 2:
		t.Sig.V = byte(v.Uint64()) //nolint:gosec // 0 or 1
	case t.Type > 0:
		return nil, errors.New("invalid transaction v, r, s values")
	case v.IsUint64() && (v.Uint64() == 27 || v.Uint64() == 28):
		t.old, t.Sig.V, t.Chain = true, byte(v.Uint64()-27), new(big.Int) //nolint:gosec // 0 or 1
	case v.Cmp(big.NewInt(35)) >= 0:
		v.Sub(v, big.NewInt(35))
		t.Sig.V = byte(v.Bit(0)) //nolint:gosec // a bit
		t.Chain = v.Rsh(v, 1)
	default:
		return nil, errors.New("invalid transaction v, r, s values")
	}
	return t, nil
}

// Old reports whether it is signed for any chain there is.
func (t *Tx) Old() bool { return t.old }

// SignTx signs a transaction.
func (k Key) SignTx(t *Tx) { t.Sig = k.Sign(t.SignHash()) }

// Said is what a wallet signs of a text, so that no transaction can be passed off as one (EIP-191).
func Said(text []byte) []byte {
	return Keccak(fmt.Appendf(nil, "\x19Ethereum Signed Message:\n%d", len(text)), text)
}

// Ether writes a number of the smallest units with the decimals of the coin, without zeros at the end.
func Ether(n *big.Int, decimals int) string {
	if n == nil {
		return "0"
	}
	s := new(big.Int).Abs(n).String()
	if len(s) <= decimals {
		s = strings.Repeat("0", decimals-len(s)+1) + s
	}
	s = s[:len(s)-decimals] + "." + s[len(s)-decimals:]
	if s = strings.TrimRight(strings.TrimRight(s, "0"), "."); n.Sign() < 0 {
		return "-" + s
	}
	return s
}

// Units reads such a number: "1.5" with 18 decimals.
func Units(s string, decimals int) (*big.Int, bool) {
	a, b, _ := strings.Cut(s, ".")
	if len(s) > 80 || len(b) > decimals || a+b == "" || strings.ContainsFunc(a+b, func(r rune) bool { return r < '0' || r > '9' }) {
		return nil, false
	}
	return new(big.Int).SetString(a+b+strings.Repeat("0", decimals-len(b)), 10)
}
