package coin

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math/big"
	"slices"
)

// Transfer is an instruction of a transaction of Solana that moves coins: its own, or those of a token, for which From
// and To are the accounts that hold it.
type Transfer struct {
	From, To string
	Units    uint64
	Token    string // the account of the mint, if the instruction names it, or "?"
}

// Move is a transaction of Solana, as far as anybody here wants to know it.
type Move struct {
	Signature string // of the first signer, by which it is known
	Payer     string
	Signed    bool // the payer's signature is right
	Transfers []Transfer
	Programs  []string
	Recent    string
}

// The programs of Solana that move coins.
const (
	SystemProgram = "11111111111111111111111111111111"
	TokenProgram  = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA" //nolint:gosec // an address
	Token2022     = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb" //nolint:gosec // an address
)

var errMove = errors.New("invalid transaction")

// ParseMove reads a transaction as it is sent.
func ParseMove(b []byte) (*Move, error) {
	bad := false
	take := func(n int) []byte {
		if bad || n > len(b) {
			bad = true
			return make([]byte, min(n, 64))
		}
		x := b[:n]
		b = b[n:]
		return x
	}
	count := func() (n int) { // seven bits in a byte
		for i := 0; i < 3; i++ {
			c := take(1)[0]
			if n |= int(c&0x7f) << (7 * i); c < 0x80 {
				break
			}
		}
		return n
	}
	signs := count()
	if signs == 0 || signs > 19 || signs*64 > len(b) {
		return nil, errMove
	}
	first := take(64)
	take((signs - 1) * 64)
	message := b
	m := &Move{Signature: Base58(first)}
	if len(b) > 0 && b[0]&0x80 != 0 {
		take(1) // the version, which has tables of addresses at the end
	}
	take(3)
	n := count()
	if n == 0 || n > 256 || n*32 > len(b) {
		return nil, errMove
	}
	keys := make([]string, n)
	raw := b
	for i := range keys {
		keys[i] = Base58(take(32))
	}
	m.Payer, m.Recent = keys[0], Base58(take(32))
	m.Signed = ed25519.Verify(raw[:32], message, first)
	key := func(i int) string {
		if i < len(keys) {
			return keys[i]
		}
		return "?"
	}
	n = count()
	if n > 64 {
		return nil, errMove
	}
	for range n {
		program := key(int(take(1)[0]))
		at := take(count())
		data := take(count())
		if bad {
			return nil, errMove
		}
		m.Programs = append(m.Programs, program)
		account := func(i int) string {
			if i < len(at) {
				return key(int(at[i]))
			}
			return "?"
		}
		switch {
		case program == SystemProgram && len(data) >= 12 && binary.LittleEndian.Uint32(data) == 2:
			m.Transfers = append(m.Transfers, Transfer{account(0), account(1), binary.LittleEndian.Uint64(data[4:]), ""})
		case program != TokenProgram && program != Token2022 || len(data) < 9:
		case data[0] == 3:
			m.Transfers = append(m.Transfers, Transfer{account(0), account(1), binary.LittleEndian.Uint64(data[1:]), "?"})
		case data[0] == 12:
			m.Transfers = append(m.Transfers, Transfer{account(0), account(2), binary.LittleEndian.Uint64(data[1:]), account(1)})
		}
	}
	if bad {
		return nil, errMove
	}
	return m, nil
}

// USDC and USDT are the tokens of dollars on Solana.
const (
	SolanaUSDC = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"
	SolanaUSDT = "Es9vMFrzaCERmJfrF4H2FYD4KConYiCFyKJjNtLRh7fS"
)

// TokenAccount is the account in which an owner has a token: the first address of its kind that no key can have.
func TokenAccount(owner, mint string) string {
	o, err := From58(owner)
	m, err2 := From58(mint)
	if err != nil || err2 != nil {
		return ""
	}
	p, _ := From58(TokenProgram)
	program, _ := From58("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL")
	for bump := 255; bump >= 0; bump-- {
		h := sha256.Sum256(slices.Concat(o, p, m, []byte{byte(bump)}, program, []byte("ProgramDerivedAddress")))
		if !onCurve(h[:]) {
			return Base58(h[:])
		}
	}
	return ""
}

// The prime of Curve25519, and the d of its other form.
var (
	prime25519 = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))
	d25519, _  = new(big.Int).SetString("37095705934669439343138083508754565189542113879843219016388785533085940283555", 10)
)

// onCurve reports whether 32 bytes are the public half of some key: x² = (y²-1)/(dy²+1) has a root.
func onCurve(b []byte) bool {
	r := slices.Clone(b)
	r[31] &= 0x7f
	slices.Reverse(r)
	y := new(big.Int).SetBytes(r)
	y.Mul(y, y).Mod(y, prime25519)
	u := new(big.Int).Sub(y, big.NewInt(1))
	v := new(big.Int).Mul(y, d25519)
	v.Add(v, big.NewInt(1)).Mod(v, prime25519)
	return big.Jacobi(u.Mul(u, v).Mod(u, prime25519), prime25519) >= 0
}

// NewMove is a signed transaction that sends lamports to an address, as the solana program makes it. ok is false for
// addresses that are none.
func NewMove(from ed25519.PrivateKey, to string, lamports uint64, recent string) (b []byte, ok bool) {
	dst, err := From58(to)
	at, err2 := From58(recent)
	if err != nil || err2 != nil || len(dst) != 32 || len(at) != 32 || len(from) != ed25519.PrivateKeySize {
		return nil, false
	}
	m := append([]byte{1, 0, 1, 3}, from[32:]...) // one signs, and of the three accounts the program is only read
	m = append(append(append(m, dst...), make([]byte, 32)...), at...)
	m = append(m, 1, 2, 2, 0, 1, 12, 2, 0, 0, 0)
	m = binary.LittleEndian.AppendUint64(m, lamports)
	return append(append([]byte{1}, ed25519.Sign(from, m)...), m...), true
}
