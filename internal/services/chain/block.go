package chain

import (
	"encoding/binary"
	"math"
	"math/big"
	"math/rand/v2"
	"slices"

	"github.com/the-it-dept/honeypot/internal/coin"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
)

// sent is a transaction that a block has, or will have.
type sent struct {
	coin.Tx
	hash     hash
	from     coin.Address
	used     uint64 // gas
	price    *big.Int
	failed   bool
	logs     []note
	bloom    []byte
	contract coin.Address // that it made
}

// note is an entry of the log of a contract.
type note struct {
	at     coin.Address
	topics []hash
	data   []byte
}

// block is a header with what is in it.
type block struct {
	header
	txs  []sent
	size int
}

func mustAddress(s string) coin.Address { a, _ := coin.ParseAddress(s); return a }

// The contracts that most of the traffic is for.
var (
	usdt      = mustAddress("0xdac17f958d2ee523a2206206994597c13d831ec7")
	usdc      = mustAddress("0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48")
	weth      = mustAddress("0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2")
	dai       = mustAddress("0x6b175474e89094c44da98b954eedeac495271d0f")
	multicall = mustAddress("0xca11bde05977b3631167028862be2a173976ca11")
	routers   = []coin.Address{mustAddress("0x66a9893cc07d91d95644aedd05d03f95e1dba8af"), mustAddress("0x7a250d5630b4cf539739df2c5dacb4c659f2488d"), mustAddress("0x111111125421ca6dc452d289314280a0f8842a65"), mustAddress("0xe592427a0aece92de3edee1f18e0157c05861564")}
	calls     = [][]byte{{0x35, 0x93, 0x56, 0x4c}, {0x7f, 0xf3, 0x6a, 0xb5}, {0x07, 0xed, 0x23, 0x79}, {0x41, 0x4b, 0xf3, 0x89}, {0x5c, 0x11, 0xd7, 0x95}, {0xac, 0x96, 0x50, 0xd8}}
	transfer  = []byte{0xa9, 0x05, 0x9c, 0xbb}
	moved     = hash(coin.Keccak([]byte("Transfer(address,address,uint256)")))
)

const (
	crowd  = 256 // senders of a block, each of whom sends one in it
	phases = 64  // blocks after which they are back
)

func word(b []byte) (w hash) { copy(w[32-len(b):], b); return w }

func pad(n *big.Int) []byte { return n.FillBytes(make([]byte, 32)) }

// told is what a token writes when it moves.
func told(token, from, to coin.Address, amount *big.Int) note {
	return note{token, []hash{moved, word(from[:]), word(to[:])}, pad(amount)}
}

// bloomOf is the filter that a log is in.
func bloomOf(l []note) []byte {
	b := make([]byte, 256)
	put := func(v []byte) {
		h := coin.Keccak(v)
		for i := 0; i < 6; i += 2 {
			k := binary.BigEndian.Uint16(h[i:]) & 2047
			b[255-k/8] |= 1 << (k % 8)
		}
	}
	for _, x := range l {
		put(x.at[:])
		for _, t := range x.topics {
			put(t[:])
		}
	}
	return b
}

// nonceOf is how many transactions the i-th of a block's senders had sent before.
func (e *ether) nonceOf(n uint64, i int) uint64 {
	return uint64(e.n("nonce", n%phases*crowd+uint64(i), 3000)) + (n-merge)/phases - 160_000 //nolint:gosec // positive for as long as the block is above 25.8 million
}

// block gives a whole block. The same is made each time.
func (e *ether) block(n uint64) *block {
	h := e.header(n)
	e.mu.Lock()
	b := e.blocks[n]
	e.mu.Unlock()
	if b != nil {
		return b
	}
	b = e.fill(h)
	e.mu.Lock()
	defer e.mu.Unlock()
	if o := e.blocks[n]; o != nil {
		return o
	}
	if len(e.order) >= maxBlocks {
		delete(e.blocks, e.order[0])
		e.order = e.order[1:]
	}
	e.blocks[n], e.order = b, append(e.order, n)
	for i := range b.txs {
		k := binary.BigEndian.Uint64(b.txs[i].hash[:])
		if _, had := e.where[k]; !had {
			e.where[k], e.asked = n, append(e.asked, k)
		}
	}
	if d := len(e.asked) - maxKnown; d > 0 {
		for _, k := range e.asked[:d] {
			delete(e.where, k)
		}
		e.asked = append(e.asked[:0:0], e.asked[d:]...)
	}
	return b
}

// known is the block in which somebody has seen a transaction.
func (e *ether) known(h hash) (uint64, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	n, ok := e.where[binary.BigEndian.Uint64(h[:])]
	return n, ok
}

func (e *ether) fill(h header) *block {
	r := rand.New(rand.NewChaCha8(e.noise("body", h.number))) //nolint:gosec // not a secret
	count := min(110+r.IntN(110), int(h.gas/60_000), crowd)   //nolint:gosec // small
	keys := coin.Series(new(big.Int).Add(e.first, big.NewInt(int64(h.number%phases*crowd))), crowd)
	signer := coin.NewSigner(new(big.Int).SetBytes(e.noiseBytes("signer", h.number)), count)
	who := r.Perm(crowd)[:count]
	tips := make([]float64, count) // in wei
	for i := range tips {
		tips[i] = 5e6 * math.Exp(2.1*r.NormFloat64())
	}
	slices.SortFunc(tips, func(a, b float64) int { return int(b/1e3) - int(a/1e3) })
	b := &block{header: h, txs: make([]sent, count)}
	stranger := func(label string, below int) coin.Address {
		x := e.noise(label, uint64(r.IntN(below))) //nolint:gosec // positive
		return coin.Address(x[12:])
	}
	left, weights := h.gas, 0.0
	weight := make([]float64, count)
	const least = 34_000
	for i := range b.txs {
		t := &b.txs[i]
		k := keys[who[i]]
		t.from = k.Address()
		t.Type, t.Chain, t.Nonce = 2, big.NewInt(1), e.nonceOf(h.number, who[i])
		t.Value = new(big.Int)
		tip := big.NewInt(int64(tips[i]))
		if r.IntN(3) == 0 {
			tip = big.NewInt(int64(tips[i]/1e6+1) * 1e6)
		}
		t.Tip, t.Fee = tip, new(big.Int).Add(tip, big.NewInt(int64(float64(h.fee)*(1.2+1.5*r.Float64())))) //nolint:gosec // small
		if r.IntN(10) == 0 {
			t.Type = 0
			t.Fee = new(big.Int).Add(tip, new(big.Int).SetUint64(h.fee))
			t.Tip = t.Fee
		}
		switch x := r.IntN(100); {
		case x < 38: // a token
			token := usdt
			if x < 11 {
				token = usdc
			}
			to := stranger("person", 400_000)
			amount := big.NewInt(int64(1e6 * math.Min(math.Exp(5.5+2*r.NormFloat64()), 9e9)))
			if r.IntN(2) == 0 {
				amount.Div(amount, big.NewInt(1e6)).Add(amount, big.NewInt(1)).Mul(amount, big.NewInt(1e6))
			}
			t.To, t.Data = &token, slices.Concat(transfer, make([]byte, 12), to[:], pad(amount))
			t.used = []uint64{46_109, 63_209, 41_309, 46_121, 63_197}[r.IntN(5)]
			t.Gas = []uint64{65_000, 90_000, 100_000, 78_000, 70_000}[r.IntN(5)]
			t.logs = []note{told(token, t.from, to, amount)}
		case x < 56:
			to := stranger("person", 400_000)
			t.To, t.used, t.Gas = &to, 21_000, 21_000
			t.Value = new(big.Int).Mul(big.NewInt(int64(1e9*math.Min(math.Exp(-2.5+2*r.NormFloat64()), 4000))+1), big.NewInt(1e9))
		default:
			to := stranger("contract", 900)
			if x < 70 {
				to = routers[r.IntN(len(routers))]
			}
			t.To, t.used = &to, least
			t.Data = make([]byte, 4+32*(1+r.IntN(1+r.IntN(20))))
			copy(t.Data, calls[r.IntN(len(calls))])
			for j := 4; j < len(t.Data); j += 32 {
				switch w := t.Data[j : j+32]; r.IntN(3) {
				case 0:
					y := stranger("person", 400_000)
					copy(w[12:], y[:])
				case 1:
					binary.BigEndian.PutUint64(w[24:], r.Uint64()>>r.IntN(60))
				default:
					w[31] = byte(32 * r.IntN(8)) //nolint:gosec // small
				}
			}
			if x < 75 {
				t.Value = new(big.Int).Mul(big.NewInt(1+r.Int64N(3e9)), big.NewInt(1e8))
			}
			weight[i] = math.Exp(r.NormFloat64())
			weights += weight[i]
			for range r.IntN(5) {
				token := []coin.Address{weth, usdt, usdc, stranger("token", 3000), stranger("token", 200)}[r.IntN(5)]
				t.logs = append(t.logs, told(token, stranger("contract", 900), t.from, new(big.Int).SetUint64(r.Uint64()>>r.IntN(24))))
			}
		}
		left -= min(left, t.used)
	}
	rest, last := left, -1
	for i := range b.txs {
		if weight[i] > 0 {
			more := uint64(float64(rest) * weight[i] / weights)
			b.txs[i].used += min(more, left)
			left -= min(more, left)
			last = i
		}
	}
	if last >= 0 {
		b.txs[last].used += left
	}
	for i := range b.txs {
		t := &b.txs[i]
		if t.Gas == 0 {
			t.Gas = t.used * uint64(105+r.IntN(60)) / 100 //nolint:gosec // positive
			if t.failed = r.IntN(40) == 0; t.failed {
				t.logs = nil
			}
		}
		k := keys[who[i]]
		t.Sig = signer.Sign(i, k, t.SignHash())
		t.settle(h.fee)
		b.size += len(t.Raw()) + 3
	}
	b.size += len(h.rlp()) + 16*46 + 12
	return b
}

func (e *ether) noiseBytes(label string, n uint64) []byte { h := e.noise(label, n); return h[:] }

// settle works out what follows from the fields and the base fee.
func (t *sent) settle(fee uint64) {
	t.hash, t.price, t.bloom = hash(t.Hash()), t.Price(new(big.Int).SetUint64(fee)), bloomOf(t.logs)
}

func quantity(n uint64) string { return "0x" + big.NewInt(0).SetUint64(n).Text(16) }
func amount(n *big.Int) string { return "0x" + n.Text(16) }

// or0 is a pointer's address, or null.
func or0(a *coin.Address) any {
	if a == nil {
		return nil
	}
	return a.Hex()
}

// json is the transaction as geth shows it. Without a block it waits for one.
func (t *sent) json(b *header, i int) web.O {
	o := web.O{"blockHash", nil, "blockNumber", nil, "blockTimestamp", nil, "from", t.from.Hex(), "gas", quantity(t.Gas), "gasPrice", amount(t.price)}
	if b != nil {
		o = web.O{"blockHash", b.hash.String(), "blockNumber", quantity(b.number), "blockTimestamp", quantity(b.time), "from", t.from.Hex(), "gas", quantity(t.Gas), "gasPrice", amount(t.price)}
	} else if t.Type > 1 {
		o[len(o)-1] = amount(t.Fee)
	}
	if t.Type > 1 {
		o = append(o, "maxFeePerGas", amount(t.Fee), "maxPriorityFeePerGas", amount(t.Tip))
	}
	o = append(o, "hash", t.hash.String(), "input", coin.Hex(t.Data), "nonce", quantity(t.Nonce), "to", or0(t.To), "transactionIndex", nil, "value", amount(t.Value), "type", quantity(uint64(t.Type)))
	if b != nil {
		o = o.Set("transactionIndex", quantity(uint64(i))) //nolint:gosec // small
	}
	if t.Type > 0 {
		o = append(o, "accessList", web.A{})
	}
	if !t.Old() {
		o = append(o, "chainId", amount(t.Chain))
	}
	o = append(o, "v", amount(t.V()), "r", amount(t.Sig.R), "s", amount(t.Sig.S))
	if t.Type > 0 {
		o = append(o, "yParity", quantity(uint64(t.Sig.V)))
	}
	return o
}

// noteJSON is an entry of a log. first is how many the block had before the transaction.
func (t *sent) noteJSON(b *header, i, k, first int) web.O {
	x := t.logs[k]
	topics := web.A{}
	for _, h := range x.topics {
		topics = append(topics, h.String())
	}
	return web.O{"address", x.at.Hex(), "topics", topics, "data", coin.Hex(x.data), "blockNumber", quantity(b.number), "transactionHash", t.hash.String(), "transactionIndex", quantity(uint64(i)), //nolint:gosec // small
		"blockHash", b.hash.String(), "blockTimestamp", quantity(b.time), "logIndex", quantity(uint64(first + k)), "removed", false} //nolint:gosec // small
}

// receipt is what came of the i-th transaction of txs, which are those of b as a visitor sees them.
func receipt(b *header, txs []sent, i int) web.O {
	t := &txs[i]
	var gas uint64
	first := 0
	for _, x := range txs[:i] {
		gas += x.used
		first += len(x.logs)
	}
	logs := web.A{}
	for k := range t.logs {
		logs = append(logs, t.noteJSON(b, i, k, first))
	}
	var made any
	if t.To == nil {
		made = t.contract.Hex()
	}
	return web.O{"blockHash", b.hash.String(), "blockNumber", quantity(b.number), "contractAddress", made, "cumulativeGasUsed", quantity(gas + t.used), "effectiveGasPrice", amount(t.price), "from", t.from.Hex(), "gasUsed", quantity(t.used),
		"logs", logs, "logsBloom", coin.Hex(t.bloom), "status", pick(t.failed, "0x0", "0x1"), "to", or0(t.To), "transactionHash", t.hash.String(), "transactionIndex", quantity(uint64(i)), "type", quantity(uint64(t.Type))} //nolint:gosec // small
}

func pick[T any](b bool, x, y T) T {
	if b {
		return x
	}
	return y
}

// json is the header as geth shows it: in the order of the alphabet.
func (h *header) json() web.O {
	o := web.O{"baseFeePerGas", quantity(h.fee), "blobGasUsed", "0x0"}
	if h.time >= amsterdam {
		o = append(o, "blockAccessListHash", h.access.String())
	}
	o = append(o, "difficulty", "0x0", "excessBlobGas", quantity(h.excess), "extraData", coin.Hex(h.extra), "gasLimit", quantity(gasLimit), "gasUsed", quantity(h.gas), "hash", h.hash.String(), "logsBloom", coin.Hex(h.bloom), "miner", h.miner.Hex(), "mixHash", h.mix.String(), "nonce", "0x0000000000000000", "number", quantity(h.number),
		"parentBeaconBlockRoot", h.beacon.String(), "parentHash", h.parent.String(), "receiptsRoot", h.receipts.String(), "requestsHash", coin.Hex(noRequests), "sha3Uncles", coin.Hex(noUncles))
	if h.time >= amsterdam {
		o = append(o, "slotNumber", quantity(h.slot))
	}
	return append(o, "stateRoot", h.state.String(), "timestamp", quantity(h.time), "transactionsRoot", h.txs.String(), "withdrawalsRoot", h.withdraw.String())
}

// withdrawals are what sixteen validators are paid in each block, one after the other.
func (e *ether) withdrawals(n uint64) web.A {
	l := web.A{}
	const validators = 1_050_000
	for i := range uint64(16) {
		index := 0x939a85b + (n-26708311)*16 + i
		v := (index + uint64(e.n("withdraw/first", 0, validators))) % validators                                                                                                               //nolint:gosec // positive
		a := e.noise("withdraw/to", v/uint64(1+e.n("withdraw/of", v>>9, 500)))                                                                                                                 //nolint:gosec // positive
		l = append(l, web.O{"index", quantity(index), "validatorIndex", quantity(v), "address", coin.Hex(a[12:]), "amount", quantity(uint64(10_300_000 + e.n("withdraw/n", index, 900_000)))}) //nolint:gosec // positive
	}
	return l
}
