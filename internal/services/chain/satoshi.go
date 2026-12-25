package chain

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/big"
	"slices"
	"strconv"
	"time"

	"github.com/the-it-dept/honeypot/internal/coin"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
)

// satoshi is the pretend chain of Bitcoin. A block has a hash that is as small as its difficulty asks for, but nobody
// can find a header that gives it: that takes the work of all miners for ten minutes.
type satoshi struct{ seed identity.Seed }

// What was looked up on 25 December 2026.
const (
	tipBlock   = 981560
	tipTime    = 1798208148
	tipBits    = 386012937
	tipPeriod  = tipBlock / retarget
	retarget   = 2016
	perWindow  = 12 // blocks in two hours: how they lie in them differs
	windowTime = perWindow * 600
)

func (b satoshi) noise(label string, n uint64) [32]byte {
	return [32]byte(coin.Keccak([]byte(b.seed), []byte("bitcoin/"+label), binary.BigEndian.AppendUint64(nil, n)))
}

func (b satoshi) n(label string, n uint64, below int) int {
	h := b.noise(label, n)
	return int(binary.BigEndian.Uint64(h[:8]) % uint64(below)) //nolint:gosec // below below
}

// window has the times of the twelve blocks of one, which is before the calibrated one for a negative i.
func (b satoshi) window(i int64) (at [perWindow]int64) {
	h := b.noise("window", uint64(i))      //nolint:gosec // only noise
	more := b.noise("window/2", uint64(i)) //nolint:gosec // only noise
	l := append(h[:], more[:]...)
	for k := range at {
		at[k] = tipTime + i*windowTime + int64(binary.BigEndian.Uint32(l[4*k:])%windowTime)
	}
	slices.Sort(at[:])
	return at
}

// floor divides downwards.
func floor(a, by int64) int64 {
	if q := a / by; a%by < 0 {
		return q - 1
	} else {
		return q
	}
}

func (b satoshi) time(n int64) int64 {
	i := floor(n-tipBlock, perWindow)
	return b.window(i)[n-tipBlock-i*perWindow]
}

// height is that of the last block at a time.
func (b satoshi) height(t time.Time) int64 {
	i := floor(t.Unix()-tipTime, windowTime)
	n := tipBlock + i*perWindow - 1
	for _, at := range b.window(i) {
		if at <= t.Unix() {
			n++
		}
	}
	return n
}

// expand is the target that the four bytes in a header stand for, and compact the other way.
func expand(bits uint32) *big.Int {
	return new(big.Int).Lsh(big.NewInt(int64(bits&0x7fffff)), uint(8*(bits>>24-3)))
}

func compact(t *big.Int) uint32 {
	size := (t.BitLen() + 7) / 8
	m := uint32(new(big.Int).Rsh(t, uint(8*(size-3))).Uint64()) //nolint:gosec // three bytes
	if m&0x800000 != 0 {
		m, size = m>>8, size+1
	}
	return uint32(size)<<24 | m //nolint:gosec // small
}

// bits is the difficulty of a block, which changes a little every two weeks.
func (b satoshi) bits(n int64) uint32 {
	p, t := n/retarget, expand(tipBits)
	step := func(p int64) int64 { return 970 + int64(b.n("retarget", uint64(p), 75)) } //nolint:gosec // positive
	for i := int64(tipPeriod) + 1; i <= min(p, tipPeriod+400); i++ {
		t.Mul(t, big.NewInt(1000)).Div(t, big.NewInt(step(i)))
	}
	for i := int64(tipPeriod); i > max(p, tipPeriod-400); i-- {
		t.Mul(t, big.NewInt(1012)).Div(t, big.NewInt(1000)) // it was easier
	}
	if p == tipPeriod {
		return tipBits
	}
	return compact(t)
}

func difficulty(bits uint32) float64 {
	d, _ := new(big.Float).Quo(new(big.Float).SetInt(expand(0x1d00ffff)), new(big.Float).SetInt(expand(bits))).Float64()
	return d
}

// digits is a float as C++ prints it with sixteen of them.
func digits(f float64) web.Raw { return web.Raw(strconv.FormatFloat(f, 'g', 16, 64)) }

// hash is that of a block, as it is shown. The last four bytes tell the height to whoever has the seed.
func (b satoshi) hash(n int64) string {
	if n == 0 {
		return "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"
	}
	r := b.noise("block", uint64(n)) //nolint:gosec // positive
	top := new(big.Int).Rsh(expand(b.bits(n)), 128)
	top.Mod(new(big.Int).SetBytes(r[:16]), top)
	h := top.FillBytes(make([]byte, 16))
	h = append(h, r[16:28]...)
	h = binary.BigEndian.AppendUint32(h, uint32(n)^b.mask(h)) //nolint:gosec // small
	return hex.EncodeToString(h)
}

func (b satoshi) mask(h []byte) uint32 {
	return binary.BigEndian.Uint32(coin.Keccak([]byte(b.seed), []byte("bitcoin/mask"), h))
}

// find is the height of the block with a hash.
func (b satoshi) find(s string, tip int64) (int64, bool) {
	h, err := hex.DecodeString(s)
	if err != nil || len(h) != 32 {
		return 0, false
	}
	if s == b.hash(0) {
		return 0, true
	}
	n := int64(binary.BigEndian.Uint32(h[28:]) ^ b.mask(h[:28]))
	return n, n > 0 && n <= tip && b.hash(n) == s
}

// work is what was done for the chain up to a block. The sum is about that of the real one.
func (b satoshi) work(n int64) string {
	w, _ := new(big.Int).SetString("15dc21a98e0b4d92f6c1a7703", 16)
	each := new(big.Int).Div(new(big.Int).Lsh(big.NewInt(1), 256), expand(tipBits))
	w.Add(w, each.Mul(each, big.NewInt(n-tipBlock)))
	if w.Sign() < 0 {
		w.SetInt64(n)
	}
	return fmt.Sprintf("%064x", w)
}

// about is what is told of a block with its header.
func (b satoshi) about(n, tip int64) web.O {
	if n == 0 { // everybody knows this one
		return web.O{"hash", b.hash(0), "confirmations", tip + 1, "height", 0, "version", 1, "versionHex", "00000001", "merkleroot", "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b", "time", 1231006505, "mediantime", 1231006505, "nonce", 2083236893, "bits", "1d00ffff",
			"target", fmt.Sprintf("%064x", expand(0x1d00ffff)), "difficulty", 1, "chainwork", fmt.Sprintf("%064x", 0x100010001), "nTx", 1, "nextblockhash", b.hash(1)}
	}
	bits := b.bits(n)
	v := []uint32{0x20000000, 0x20000000, 0x2000e000, 0x27ffe000, 0x20a00000, 0x2fff0000}[b.n("version", uint64(n), 6)] //nolint:gosec // positive
	if v == 0x2fff0000 {
		v = 0x20000000 | uint32(b.n("roll", uint64(n), 0xffff))<<13 //nolint:gosec // sixteen bits
	}
	o := web.O{"hash", b.hash(n), "confirmations", tip - n + 1, "height", n, "version", v, "versionHex", fmt.Sprintf("%08x", v), "merkleroot", hex.EncodeToString(some(b.noise("merkle", uint64(n)))), "time", b.time(n), "mediantime", b.time(n - 5), //nolint:gosec // positive
		"nonce", uint32(b.n("nonce", uint64(n), 1<<32)), "bits", fmt.Sprintf("%08x", bits), "target", fmt.Sprintf("%064x", expand(bits)), "difficulty", digits(difficulty(bits)), "chainwork", b.work(n), "nTx", b.count(n)} //nolint:gosec // positive
	o = append(o, "previousblockhash", b.hash(n-1))
	if n < tip {
		o = append(o, "nextblockhash", b.hash(n+1))
	}
	return o
}

func some(h [32]byte) []byte { return h[:] }

func (b satoshi) count(n int64) int { return 1900 + b.n("count", uint64(n), 3400) } //nolint:gosec // positive

// txs are the names of the transactions of a block.
func (b satoshi) txs(label string, n int64, count int) web.A {
	l := make(web.A, count)
	for i := range l {
		l[i] = hex.EncodeToString(some(b.noise(label, uint64(n)<<16|uint64(i)))) //nolint:gosec // positive
	}
	return l
}

// rate is what a transaction costs now, in satoshi for a thousand bytes.
func (b satoshi) rate(t time.Time) int64 {
	return 1010 + int64(b.n("fee", uint64(t.Unix()/1800), 1900)) //nolint:gosec // after 1970
}
