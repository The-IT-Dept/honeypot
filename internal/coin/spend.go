package coin

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math/big"
	"slices"
	"strings"
)

// Outpoint names an output of a transaction of Bitcoin. The hash is in the order of the bytes, and not as it is shown.
type Outpoint struct {
	Hash  [32]byte
	Index uint32
}

// ID is the hash of a transaction or a block as people see it: backwards.
func ID(h [32]byte) string {
	slices.Reverse(h[:])
	return hex.EncodeToString(h[:])
}

// ParseID reads one.
func ParseID(s string) (h [32]byte, ok bool) {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		return h, false
	}
	slices.Reverse(b)
	return [32]byte(b), true
}

// Input is where the coins of a transaction come from.
type Input struct {
	From     Outpoint
	Script   []byte
	Sequence uint32
	Witness  [][]byte
}

// Output is where some of them go to.
type Output struct {
	Sat    int64
	Script []byte
}

// Spend is a transaction of Bitcoin.
type Spend struct {
	Version uint32
	In      []Input
	Out     []Output
	Lock    uint32
}

func (t *Spend) body(witness bool) []byte {
	b := le32(nil, t.Version)
	if witness {
		b = append(b, 0, 1)
	}
	b = varint(b, len(t.In))
	for _, i := range t.In {
		b = le32(append(b, i.From.Hash[:]...), i.From.Index)
		b = le32(append(varint(b, len(i.Script)), i.Script...), i.Sequence)
	}
	b = append(varint(b, len(t.Out)), t.outs()...)
	if witness {
		for _, i := range t.In {
			b = varint(b, len(i.Witness))
			for _, w := range i.Witness {
				b = append(varint(b, len(w)), w...)
			}
		}
	}
	return le32(b, t.Lock)
}

func (t *Spend) outs() (b []byte) {
	for _, o := range t.Out {
		b = le64(b, uint64(o.Sat)) //nolint:gosec // as it is written
		b = append(varint(b, len(o.Script)), o.Script...)
	}
	return b
}

func (t *Spend) witnessed() bool {
	return slices.ContainsFunc(t.In, func(i Input) bool { return len(i.Witness) > 0 })
}

// Raw is the transaction as it is sent.
func (t *Spend) Raw() []byte { return t.body(t.witnessed()) }

// Hash is what it is known by, and WHash the same over the signatures too.
func (t *Spend) Hash() [32]byte { return [32]byte(twice(t.body(false))) }

// WHash is Hash with the witnesses.
func (t *Spend) WHash() [32]byte { return [32]byte(twice(t.Raw())) }

// Weight is four times the size without the witnesses, and once that of them.
func (t *Spend) Weight() int { return 3*len(t.body(false)) + len(t.Raw()) }

// Sign signs the i-th input, which spends sat that lie on the key's address bc1q… (BIP 143).
func (t *Spend) Sign(i int, k Key, sat int64) {
	t.In[i].Witness = [][]byte{append(k.Sign(t.signed(i, k.Point, sat)).DER(), 1), k.Compressed()}
}

// Right reports whether the i-th input is signed so.
func (t *Spend) Right(i int, p Point, sat int64) bool {
	w := t.In[i].Witness
	if len(w) != 2 || !slices.Equal(w[1], p.Compressed()) || len(w[0]) < 9 || len(w[0]) > 73 {
		return false
	}
	b := w[0]
	n := int(b[3])
	if b[0] != 0x30 || b[2] != 2 || n > 33 || len(b) < 4+n+3 || b[4+n] != 2 || len(b) != 6+n+int(b[5+n])+1 {
		return false
	}
	s := Signature{R: new(big.Int).SetBytes(b[4 : 4+n]), S: new(big.Int).SetBytes(b[6+n : len(b)-1])}
	h := t.signed(i, p, sat)
	for v := range byte(2) {
		s.V = v
		if q, err := Recover(h, s); err == nil && q.X.Cmp(p.X) == 0 && q.Y.Cmp(p.Y) == 0 {
			return true
		}
	}
	return false
}

func (t *Spend) signed(i int, p Point, sat int64) []byte {
	var from, seq []byte
	for _, x := range t.In {
		from = le32(append(from, x.From.Hash[:]...), x.From.Index)
		seq = le32(seq, x.Sequence)
	}
	x := t.In[i]
	b := append(le32(nil, t.Version), twice(from)...)
	b = append(b, twice(seq)...)
	b = le32(append(b, x.From.Hash[:]...), x.From.Index)
	b = append(append(b, 0x19, 0x76, 0xa9, 0x14), Hash160(p.Compressed())...)
	b = le64(append(b, 0x88, 0xac), uint64(sat)) //nolint:gosec // positive
	b = append(le32(b, x.Sequence), twice(t.outs())...)
	return twice(le32(le32(b, t.Lock), 1))
}

// DER is the signature as Bitcoin has it.
func (s Signature) DER() []byte {
	whole := func(n *big.Int) []byte {
		b := n.Bytes()
		if b[0]&0x80 != 0 {
			b = append([]byte{0}, b...)
		}
		return append([]byte{2, byte(len(b))}, b...)
	}
	b := append(whole(s.R), whole(s.S)...)
	return append([]byte{0x30, byte(len(b))}, b...)
}

var errSpend = errors.New("TX decode failed. Make sure the tx has at least one input.") //nolint:staticcheck // as Bitcoin Core says it

// ParseSpend reads a transaction. It holds no more than the bytes that it came in.
func ParseSpend(b []byte) (*Spend, error) {
	bad := false
	take := func(n uint64) []byte {
		if bad || n > uint64(len(b)) {
			bad = true
			return nil
		}
		x := b[:n:n]
		b = b[n:]
		return x
	}
	u32 := func() uint32 {
		if x := take(4); x != nil {
			return binary.LittleEndian.Uint32(x)
		}
		return 0
	}
	count := func() uint64 {
		x := take(1)
		if x == nil {
			return 0
		}
		if x[0] < 0xfd {
			return uint64(x[0])
		}
		var w [8]byte
		copy(w[:], take(uint64(2)<<(x[0]-0xfd)))
		return binary.LittleEndian.Uint64(w[:])
	}
	t := &Spend{Version: u32()}
	n := count()
	witness := n == 0
	if witness {
		if x := take(1); x == nil || x[0] != 1 {
			return nil, errSpend
		}
		n = count()
	}
	if n == 0 || n > uint64(len(b)/41) {
		return nil, errSpend
	}
	for range n {
		var i Input
		copy(i.From.Hash[:], take(32))
		i.From.Index = u32()
		i.Script, i.Sequence = take(count()), u32()
		t.In = append(t.In, i)
	}
	if n = count(); n > uint64(len(b)/9) {
		return nil, errSpend
	}
	for range n {
		var o Output
		if x := take(8); x != nil {
			o.Sat = int64(binary.LittleEndian.Uint64(x)) //nolint:gosec // as it is written
		}
		o.Script = take(count())
		t.Out = append(t.Out, o)
	}
	if witness {
		for i := range t.In {
			if n = count(); n > uint64(len(b)) {
				return nil, errSpend
			}
			for range n {
				t.In[i].Witness = append(t.In[i].Witness, take(count()))
			}
		}
	}
	if t.Lock = u32(); bad || len(b) > 0 {
		return nil, errSpend
	}
	return t, nil
}

// Script is what an output to an address says. ok is false for what is no address of the main chain.
func Script(address string) (script []byte, ok bool) {
	if v, p, err := FromSegwit("bc", address); err == nil {
		if v > 0 {
			v += 0x50
		}
		return append([]byte{v, byte(len(p))}, p...), true
	}
	b, err := FromCheck58(address)
	if err != nil || len(b) != 21 {
		return nil, false
	}
	switch b[0] {
	case 0:
		return slices.Concat([]byte{0x76, 0xa9, 0x14}, b[1:], []byte{0x88, 0xac}), true
	case 5:
		return slices.Concat([]byte{0xa9, 0x14}, b[1:], []byte{0x87}), true
	}
	return nil, false
}

// Payee is the address that a script pays to, and what Bitcoin Core calls such a script. There is not always one.
func Payee(s []byte) (address, kind string) {
	switch n := len(s); {
	case n == 22 && s[0] == 0 && s[1] == 20:
		return Segwit("bc", 0, s[2:]), "witness_v0_keyhash"
	case n == 34 && s[0] == 0 && s[1] == 32:
		return Segwit("bc", 0, s[2:]), "witness_v0_scripthash"
	case n == 34 && s[0] == 0x51 && s[1] == 32:
		return Segwit("bc", 1, s[2:]), "witness_v1_taproot"
	case n == 25 && string(s[:3]) == "\x76\xa9\x14" && string(s[23:]) == "\x88\xac":
		return Check58(append([]byte{0}, s[3:23]...)), "pubkeyhash"
	case n == 23 && string(s[:2]) == "\xa9\x14" && s[22] == 0x87:
		return Check58(append([]byte{5}, s[2:22]...)), "scripthash"
	case n > 0 && s[0] == 0x6a:
		return "", "nulldata"
	}
	return "", "nonstandard"
}

// Assembly is the script of an address or of a note in words.
func Assembly(s []byte) string {
	switch _, kind := Payee(s); kind {
	case "witness_v0_keyhash", "witness_v0_scripthash":
		return "0 " + hex.EncodeToString(s[2:])
	case "witness_v1_taproot":
		return "1 " + hex.EncodeToString(s[2:])
	case "pubkeyhash":
		return "OP_DUP OP_HASH160 " + hex.EncodeToString(s[3:23]) + " OP_EQUALVERIFY OP_CHECKSIG"
	case "scripthash":
		return "OP_HASH160 " + hex.EncodeToString(s[2:22]) + " OP_EQUAL"
	case "nulldata":
		if len(s) > 2 && int(s[1]) == len(s)-2 {
			return "OP_RETURN " + hex.EncodeToString(s[2:])
		}
		return "OP_RETURN"
	}
	return strings.TrimSpace(hex.EncodeToString(s))
}
