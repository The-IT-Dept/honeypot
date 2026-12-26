package pool

import (
	"cmp"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/big"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/coin"
	"github.com/the-it-dept/honeypot/internal/identity"
)

// Work is what a pool has everybody look for at a time. All that ask at the same moment get the same.
type Work struct {
	ID     string // of the job
	Height int64
	Prev   string    // the block before
	Header string    // the hash of the new one, for the coins that send no more
	Root   string    // of its transactions
	Payee  string    // of what the block brings: the hash of a key
	Seed   string    // of the memory that the algorithm fills
	Bits   uint32    // the target of the network
	Since  time.Time // of the block before
	At     time.Time // of the job
	Clean  bool      // the work before it is worth nothing now
}

// fresh is how often a pool has new work while the block is the same, for the transactions that came in.
const fresh = 45 * time.Second

// born is when the block n after the one at epoch was found. They come as chance has it, though never so late that the
// next is there first.
func (c Coin) born(seed identity.Seed, n int64) time.Time {
	late := time.Duration(seed.Int("pool/block/"+c.Ticker+"/"+strconv.FormatInt(n, 10), 900)) * c.every() / 1000
	return epoch.Add(time.Duration(n)*c.every() + late)
}

func (c Coin) every() time.Duration { return cmp.Or(c.Every, 2*time.Minute) }

// block is the last one at a time, counted from epoch.
func (c Coin) block(seed identity.Seed, now time.Time) int64 {
	n := int64(now.Sub(epoch) / c.every())
	if now.Before(epoch) {
		n--
	}
	if c.born(seed, n).After(now) {
		n--
	}
	return n
}

// Work is the job that the pool sends at a time.
func (p Pool) Work(seed identity.Seed, now time.Time) Work {
	n := p.Coin.block(seed, now)
	h, since := p.Coin.tip+n, p.Coin.born(seed, n)
	turn := int64(now.Sub(since) / fresh)
	key := fmt.Sprintf("pool/%s/%d", p.Coin.Ticker, h)
	mine := fmt.Sprintf("%s/%s/%d", key, p.Host, turn)
	return Work{
		ID: seed.Hex(mine+"/id", 8), Height: h + 1, Prev: seed.Hex(key+"/prev", 64), Header: seed.Hex(mine+"/header", 64), Root: seed.Hex(mine+"/root", 64),
		Payee: seed.Hex("pool/payee/"+p.Coin.Ticker+"/"+p.Host, 40), Seed: p.Coin.seed(seed, h+1), Bits: p.Coin.bits(seed, h), Since: since, At: since.Add(time.Duration(turn) * fresh), Clean: turn == 0,
	}
}

// Next is when there is other work than at now.
func (p Pool) Next(seed identity.Seed, now time.Time) time.Time {
	end := p.Work(seed, now).At.Add(fresh)
	if next := p.Coin.born(seed, p.Coin.block(seed, now)+1); next.Before(end) {
		return next
	}
	return end
}

// seed is what the memory of the algorithm is filled from: for a RandomX coin an old block, and for those with a DAG the
// hash of the hash and so on, once for each epoch, as every miner computes it.
func (c Coin) seed(s identity.Seed, height int64) string {
	each := map[string]int64{"etchash": 60000, "ethash": 30000, "kawpow": 7500}[c.Algo]
	if each == 0 {
		return s.Hex(fmt.Sprintf("pool/seed/%s/%d", c.Ticker, (height-64)/2048), 64)
	}
	n := min(height/each, 5000)
	epochs.Lock()
	defer epochs.Unlock()
	if x, ok := epochs.m[c.Algo]; ok && x.n == n {
		return x.hash
	}
	h := make([]byte, 32)
	for range n {
		h = coin.Keccak(h)
	}
	x := epochOf{n, hex.EncodeToString(h)}
	epochs.m[c.Algo] = x
	return x.hash
}

// epochs has the last one of each algorithm: hundreds of hashes are too much for every message of a miner who asks for work
// over and over.
var epochs = struct {
	sync.Mutex
	m map[string]epochOf
}{m: map[string]epochOf{}}

type epochOf struct {
	n    int64
	hash string
}

// bits is the target of the network, in the form that a header has it in.
func (c Coin) bits(s identity.Seed, height int64) uint32 {
	top := map[Dialect]uint32{Bitcoin: 0x17000000, Kawpow: 0x1b000000, Kaspa: 0x19000000, Pearl: 0x18000000}[c.Dialect]
	if top == 0 {
		top = 0x1a000000
	}
	if c.Algo == "scrypt" || c.Algo == "x11" {
		top += 2 << 24
	}
	return top | uint32(0x010000+s.Int(fmt.Sprintf("pool/bits/%s/%d", c.Ticker, height/2016), 0x6f0000)) //nolint:gosec // three bytes
}

// whole is one more than the greatest hash.
var whole = new(big.Int).Lsh(big.NewInt(1), 256)

// Target is the greatest hash that is a share when one in so many hashes is to be: 64 hexadecimal digits.
func Target(hashes float64) string {
	d, _ := big.NewFloat(max(hashes, 1)).Int(nil)
	t := new(big.Int).Div(whole, d)
	if t.BitLen() > 256 {
		t.Sub(whole, big.NewInt(1))
	}
	return fmt.Sprintf("%064x", t)
}

// Difficulty is a number of hashes as the pools of a dialect count it.
func (d Dialect) Difficulty(hashes float64) float64 {
	switch d {
	case Login:
		return hashes
	case Pearl:
		return hashes / (1 << 18)
	case Ergo:
		return 1 // the job has the target in it
	}
	return hashes / (1 << 32)
}

// hashes is the other way.
func (d Dialect) hashes(difficulty float64) float64 {
	return difficulty * d.unit()
}

func (d Dialect) unit() float64 {
	switch d {
	case Login:
		return 1
	case Pearl:
		return 1 << 18
	}
	return 1 << 32
}

// blob is the 76 bytes that a cryptonote coin has hashed, with four of nothing for the nonce.
func (w Work) blob() string {
	b := []byte{16, 16}
	b = binary.AppendUvarint(b, uint64(w.At.Unix())) //nolint:gosec // after 1970
	return hex.EncodeToString(b) + w.Prev + "00000000" + w.Root + "2c"
}

// short is the target as cryptonote's pools send it: its first four bytes, the lowest first.
func short(hashes float64) string {
	n := uint32(min(max(float64(1<<32)/max(hashes, 1), 1), 1<<32-1))
	return fmt.Sprintf("%08x", binary.LittleEndian.Uint32(binary.BigEndian.AppendUint32(nil, n)))
}

// turned has each four bytes of a hash the other way round, as stratum sends that of the block before.
func turned(h string) string {
	b, _ := hex.DecodeString(h)
	for i := 0; i+4 <= len(b); i += 4 {
		b[i], b[i+1], b[i+2], b[i+3] = b[i+3], b[i+2], b[i+1], b[i]
	}
	return hex.EncodeToString(b)
}

func quoted(l ...string) string { return `"` + strings.Join(l, `","`) + `"` }
