// Package chain poses as the nodes and miners of the common coins with a wallet in them: geth, Bitcoin Core, Solana, a
// wallet of Monero, and the consoles of mining programs. Bots look for such nodes on every address, to send what lies on
// them to themselves. Where to is the best evidence that there is, and an event of its own.
//
// Nothing here has ever talked to another node, and nothing that a visitor hands over goes anywhere. The chain is made
// up from the seed and the clock: its height is about that of the real one, since that much everybody can look up, and
// blocks, transactions and their hashes hold together as far as a client checks them. The roots of the tries are noise,
// for to have them right each header would need all transactions of the four thousand before it.
package chain

import (
	"encoding/binary"
	"math"
	"math/big"
	"math/rand/v2"
	"slices"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/coin"
	"github.com/the-it-dept/honeypot/internal/identity"
)

// Ethereum's clock: a slot every twelve seconds since the start of the beacon chain. Of each 104 slots one has no block,
// which is how often a validator sleeps, so that the height follows from the time without looking at what was before.
const (
	slotTime  = 12
	beacon    = 1606824023
	perMiss   = 104
	baseBlock = 26708303 - (15949079/perMiss)*(perMiss-1) - 15949079%perMiss + 1 // looked up on 25 December 2026
	merge     = 15537394                                                         // what is older this node has thrown away
	epochLen  = 4096
	gasLimit  = 60_000_000
	amsterdam = 1800974423 // from then on a header has two more fields
)

const genesisHash = "0xd4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3"

type hash [32]byte

func (h hash) String() string { return coin.Hex(h[:]) }

// ether is the pretend chain of a machine. All visitors see the same.
type ether struct {
	seed  identity.Seed
	first *big.Int // the key of the first of the crowd that sends all transactions
	phase float64  // where in the day its fees are

	mu     sync.Mutex
	epochs map[uint64]*epoch
	used   []uint64 // the epochs by their last use
	blocks map[uint64]*block
	order  []uint64          // the blocks as they were made
	where  map[uint64]uint64 // the first bytes of the hash of a transaction to its block
	asked  []uint64          // the same in the order in which they were put there
}

// epoch is what is kept of the headers of a run of blocks.
type epoch struct {
	once sync.Once
	hash [epochLen]hash
	fee  [epochLen]uint64 // the base fee in wei
	gas  [epochLen]uint64 // that was used
}

const (
	maxEpochs = 6    // about a megabyte
	maxBlocks = 48   // whole ones
	maxKnown  = 60e3 // transactions that are found by their hash
)

func newEther(seed identity.Seed) *ether {
	n, _ := new(big.Int).SetString(seed.Hex("chain/crowd", 60), 16)
	e := &ether{seed: seed, first: n, epochs: map[uint64]*epoch{}, blocks: map[uint64]*block{}, where: map[uint64]uint64{}}
	e.phase = float64(e.n("fee/phase", 0, 7000))
	return e
}

// noise is a value that depends on the seed, a label and a number.
func (e *ether) noise(label string, n uint64) hash {
	return hash(coin.Keccak(e.seed, []byte(label), binary.BigEndian.AppendUint64(nil, n)))
}

func (e *ether) n(label string, n uint64, below int) int {
	h := e.noise(label, n)
	return int(binary.BigEndian.Uint64(h[:]) % uint64(below)) //nolint:gosec // below is small and positive
}

// missed is the slot without a block in a group.
func (e *ether) missed(group uint64) uint64 { return uint64(e.n("missed", group, perMiss)) } //nolint:gosec // below 104

// at is the number of the newest block at a time. Blocks come a second or two after their slot begins.
func (e *ether) at(t time.Time) uint64 {
	s := uint64(max(0, t.Add(-1500*time.Millisecond).Unix()-beacon)) / slotTime
	group, r := s/perMiss, s%perMiss
	n := baseBlock + group*(perMiss-1) + r
	if r >= e.missed(group) {
		n--
	}
	return n
}

// slot is where a block is.
func (e *ether) slot(n uint64) uint64 {
	n -= baseBlock
	group, r := n/(perMiss-1), n%(perMiss-1)
	if r >= e.missed(group) {
		r++
	}
	return group*perMiss + r
}

func (e *ether) time(n uint64) uint64 { return beacon + e.slot(n)*slotTime }

// wanted is about what the base fee is at a block: it follows the hours of the day and the days of the week, with the
// unrest of the market on top.
func (e *ether) wanted(n uint64) float64 {
	x := float64(n)
	phase := e.phase
	day := math.Sin((x + phase) / 7131 * 2 * math.Pi)
	week := math.Sin((x + 3*phase) / 49917 * 2 * math.Pi)
	hour := math.Sin((x + 7*phase) / 611 * 2 * math.Pi)
	burst := 1.0
	if e.n("fee/burst", n/40, 60) == 0 {
		burst = 1.9
	}
	return 0.19e9 * math.Exp(0.45*day+0.3*week+0.22*hour) * burst
}

// builders are those who put most blocks together, with what they write into them.
var builders = []struct{ miner, extra string }{
	{"4838b106fce9647bdf1e7877bf73ce8b0bad5f97", "Titan (titanbuilder.xyz)"}, {"4838b106fce9647bdf1e7877bf73ce8b0bad5f97", "Titan (titanbuilder.xyz)"},
	{"95222290dd7278aa3ddd389cc1e1d165cc4bafe5", "beaverbuild.org"}, {"1f9090aae28b8a3dceadf281b0f12828e676c326", "@rsyncbuilder"},
	{"", "builder.ultrasound.money"}, {"", "BuilderNet (Flashbots)"}, {"", "BuilderNet (Nethermind)"}, {"", "\xd8\x83\x01\x11\x0c\x84geth\x88go1.27.4\x85linux"}, {"", ""},
}

var (
	noUncles, _   = coin.Unhex("0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347")
	noRequests, _ = coin.Unhex("0xe3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
)

// header is a block's, as it is hashed.
type header struct {
	number, time, slot    uint64
	parent, hash          hash
	miner                 coin.Address
	extra                 []byte
	state, txs, receipts  hash
	mix, beacon, withdraw hash
	access                hash
	bloom                 []byte
	fee, gas, excess      uint64
}

// head makes the header of a block but for its hash and that of its parent.
func (e *ether) head(n uint64) header {
	// One stream of noise for all of it, as four thousand of these are made at once.
	r := rand.NewChaCha8(e.noise("head", n))
	h := header{number: n, slot: e.slot(n), excess: 190_180_000 + uint64(e.n("excess", n/epochLen, 900_000)), bloom: make([]byte, 256)} //nolint:gosec // positive
	for _, x := range []*hash{&h.state, &h.txs, &h.receipts, &h.mix, &h.beacon, &h.withdraw} {
		_, _ = r.Read(x[:])
	}
	h.time = beacon + h.slot*slotTime
	b := builders[r.Uint64()%uint64(len(builders))]
	if b.miner == "" {
		a := e.noise("validator", r.Uint64()%900)
		h.miner = coin.Address(a[:20])
	} else {
		h.miner, _ = coin.ParseAddress("0x" + b.miner)
	}
	h.extra = []byte(b.extra)
	for i := 0; i < len(h.bloom); i += 8 {
		x, y, z := r.Uint64(), r.Uint64(), r.Uint64()
		binary.LittleEndian.PutUint64(h.bloom[i:], x&(y|z))
	}
	if h.time >= amsterdam {
		_, _ = r.Read(h.access[:])
	}
	return h
}

// rlp is what the hash of a header is of.
func (h *header) rlp() []byte {
	l := [][]byte{coin.Bytes(h.parent[:]), coin.Bytes(noUncles), coin.Bytes(h.miner[:]), coin.Bytes(h.state[:]), coin.Bytes(h.txs[:]), coin.Bytes(h.receipts[:]), coin.Bytes(h.bloom), coin.Uint(0), coin.Uint(h.number), coin.Uint(gasLimit), coin.Uint(h.gas), coin.Uint(h.time),
		coin.Bytes(h.extra), coin.Bytes(h.mix[:]), coin.Bytes(make([]byte, 8)), coin.Uint(h.fee), coin.Bytes(h.withdraw[:]), coin.Uint(0), coin.Uint(h.excess), coin.Bytes(h.beacon[:]), coin.Bytes(noRequests)}
	if h.time >= amsterdam {
		l = append(l, coin.Bytes(h.access[:]), coin.Uint(h.slot))
	}
	return coin.List(l...)
}

// next is the base fee that follows from a block (EIP-1559).
func next(fee, gas uint64) uint64 {
	const target = gasLimit / 2
	if gas > target {
		return fee + max(1, fee*(gas-target)/target/8)
	}
	return fee - fee*(target-gas)/target/8
}

// of returns an epoch, which is worked out at the first use. The hash of its last block is given and not worked out, so
// that the next can begin without it: one block in four thousand does not have the hash of its header.
func (e *ether) of(i uint64) *epoch {
	x := e.slotFor(i)
	x.once.Do(func() { e.work(i, x) }) // not under the lock: who asks for old ones keeps nobody waiting
	return x
}

// has reports whether an epoch has been worked out.
func (e *ether) has(i uint64) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.epochs[i] != nil
}

func (e *ether) slotFor(i uint64) *epoch {
	e.mu.Lock()
	defer e.mu.Unlock()
	x := e.epochs[i]
	if x != nil {
		if e.used[len(e.used)-1] != i {
			e.used = append(slices.DeleteFunc(e.used, func(o uint64) bool { return o == i }), i)
		}
		return x
	}
	if len(e.used) >= maxEpochs {
		newest := slices.Max(e.used) // which everybody needs, and the one before it
		k := slices.IndexFunc(e.used, func(o uint64) bool { return o+1 < newest })
		k = max(k, 0)
		delete(e.epochs, e.used[k])
		e.used = slices.Delete(e.used, k, k+1)
	}
	x = &epoch{}
	e.epochs[i], e.used = x, append(e.used, i)
	return x
}

func (e *ether) work(i uint64, x *epoch) {
	parent := e.noise("last", i-1)
	fee := uint64(e.wanted(i * epochLen))
	for k := range uint64(epochLen) {
		n := i*epochLen + k
		h := e.head(n)
		h.parent, h.fee = parent, fee
		// As much gas as brings the fee of the next to where it should be, give or take.
		want := e.wanted(n+1) * (0.90 + 0.2*float64(e.n("fee/noise", n, 1000))/1000)
		ratio := min(max(want/float64(fee)-1, -0.112), 0.12)
		h.gas = uint64((1+8*ratio)*gasLimit/2) + uint64(e.n("gas/more", n, 90_000)) //nolint:gosec // positive
		x.fee[k], x.gas[k] = fee, h.gas
		parent = hash(coin.Keccak(h.rlp()))
		if k == epochLen-1 {
			parent = e.noise("last", i)
		}
		x.hash[k] = parent
		fee = next(fee, h.gas)
	}
}

// hashOf is the hash of a block.
func (e *ether) hashOf(n uint64) hash { return e.of(n / epochLen).hash[n%epochLen] }

// header is the whole header of a block after the merge.
func (e *ether) header(n uint64) header {
	x := e.of(n / epochLen)
	h := e.head(n)
	k := n % epochLen
	h.hash, h.fee, h.gas = x.hash[k], x.fee[k], x.gas[k]
	if h.parent = e.noise("last", n/epochLen-1); k > 0 {
		h.parent = x.hash[k-1]
	}
	return h
}

// find is the number of the block with a hash, among those that somebody can have the hash of.
func (e *ether) find(h hash, now uint64) (uint64, bool) {
	e.mu.Lock()
	known := slices.Clone(e.used)
	e.mu.Unlock()
	for _, i := range append(known, now/epochLen, now/epochLen-1) {
		x := e.of(i)
		for k := range x.hash {
			if x.hash[k] == h {
				n := i*epochLen + uint64(k) //nolint:gosec // small
				return n, n <= now
			}
		}
	}
	return 0, false
}
