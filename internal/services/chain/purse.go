package chain

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/coin"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
)

// How much one visitor may have here.
const (
	maxSent    = 64
	maxKeys    = 32
	maxFilters = 16
	maxWalk    = 20        // epochs of long ago in a minute, which are eighty thousand blocks
	maxData    = 32 << 10  // of a transaction that is kept
	maxTx      = 128 << 10 // of one of Ethereum, as geth has it
)

// purse is what one visitor did with the node: what he sent stays sent for him, and only for him.
type purse struct {
	mu      sync.Mutex
	q       *wire.Quota
	w       *world.Wallets
	e       *ether
	sent    []*mine
	keys    []imported
	locked  map[coin.Address]bool
	filters map[string]*filter
	walked  time.Time // when he began to ask for old headers that nobody had at hand
	steps   int       // and for how many epochs of them in the minute since
}

// mine is a transaction of the visitor's. block is where it is mined, 0 for one that never will be.
type mine struct {
	sent
	block uint64
	at    time.Time
}

// imported is a key that he gave the node, or had it make.
type imported struct {
	coin.Key
	at coin.Address
}

type filter struct {
	kind string // block, pending, log
	crit criteria
	from uint64 // the block after the last that was told of
	used time.Time
}

// kept is what of it outlives the process.
type kept struct {
	Sent []struct {
		Raw   wire.Raw  `json:"raw"`
		Block uint64    `json:"block"`
		At    time.Time `json:"at"`
	} `json:"sent"`
	Keys []wire.Raw `json:"keys"`
}

// Save implements wire.Kept.
func (p *purse) Save() []byte {
	p.mu.Lock()
	defer p.mu.Unlock()
	k := kept{}
	for _, t := range p.sent {
		k.Sent = append(k.Sent, struct {
			Raw   wire.Raw  `json:"raw"`
			Block uint64    `json:"block"`
			At    time.Time `json:"at"`
		}{wire.Raw(t.Raw()), t.block, t.at})
	}
	for _, x := range p.keys {
		k.Keys = append(k.Keys, wire.Raw(x.Bytes()))
	}
	b, _ := json.Marshal(k)
	return b
}

// Load implements wire.Kept.
func (p *purse) Load(b []byte) {
	var k kept
	if json.Unmarshal(b, &k) != nil {
		return
	}
	for _, x := range k.Sent {
		if t, err := coin.ParseTx([]byte(x.Raw)); err == nil {
			if from, err := t.From(); err == nil {
				p.keep(t, from, x.Block, x.At)
			}
		}
	}
	for _, x := range k.Keys {
		if key, ok := coin.NewKey([]byte(x)); ok && len(p.keys) < maxKeys && p.q.Add(256) {
			p.keys = append(p.keys, imported{key, key.Address()})
		}
	}
}

// key is the private half of an account of the node.
func (p *purse) key(a coin.Address) (coin.Key, bool) {
	for i := range p.w.Ether {
		if p.w.Ether[i].Address == a {
			return p.w.Ether[i].Key, true
		}
	}
	for _, x := range p.keys {
		if x.at == a {
			return x.Key, true
		}
	}
	return coin.Key{}, false
}

// accounts are those of the node.
func (p *purse) accounts() []coin.Address {
	l := []coin.Address{p.w.Ether[0].Address, p.w.Ether[1].Address}
	for _, x := range p.keys {
		l = append(l, x.at)
	}
	return l
}

// ours reports whether the coins of an address are the bait.
func (p *purse) ours(a coin.Address) bool {
	return a == p.w.Ether[0].Address || a == p.w.Ether[1].Address || a == p.w.Meta.Address()
}

// start is what an address had before the visitor came: wei, the two dollars, and how often it had sent.
func (p *purse) start(a coin.Address) (wei *big.Int, dollars [2]int64, nonce uint64) {
	for _, x := range p.w.Ether {
		if x.Address == a {
			return x.Balance, x.Dollars, x.Nonce
		}
	}
	if a == p.w.Meta.Address() {
		x := p.w.Ether[1]
		return new(big.Int).Div(x.Balance, big.NewInt(3)), [2]int64{x.Dollars[1] / 2, x.Dollars[0] / 3}, x.Nonce/2 + 3
	}
	for i, r := range append([]coin.Address{weth, usdt, usdc}, routers...) {
		if r == a {
			return []*big.Int{new(big.Int).Mul(big.NewInt(2_310_000), big.NewInt(1e18)), big.NewInt(1), new(big.Int)}[min(i, 2)], dollars, 1
		}
	}
	// One of the crowd that he has seen in a block.
	p.e.mu.Lock()
	defer p.e.mu.Unlock()
	for _, b := range p.e.blocks {
		for i := range b.txs {
			if t := &b.txs[i]; t.from == a {
				nonce = max(nonce, t.Nonce+1)
				wei = new(big.Int).Add(new(big.Int).SetInt64(int64(p.e.n("crowd/wei", uint64(a[0])<<8|uint64(a[1]), 1<<50))), big.NewInt(1e15)) //nolint:gosec // positive
			} else if t.To != nil && *t.To == a && len(t.Data) == 0 && wei == nil {
				wei = t.Value
			}
		}
	}
	if wei == nil {
		wei = new(big.Int)
	}
	return wei, dollars, nonce
}

// balance is what an address has after a block.
func (p *purse) balance(a coin.Address, n uint64) (wei *big.Int, dollars [2]*big.Int, nonce uint64) {
	start, d, nonce := p.start(a)
	wei = new(big.Int).Set(start)
	dollars = [2]*big.Int{big.NewInt(d[0]), big.NewInt(d[1])}
	for _, t := range p.sent {
		if t.block == 0 || t.block > n {
			continue
		}
		if t.from == a {
			nonce = max(nonce, t.Nonce+1)
			wei.Sub(wei, new(big.Int).Mul(t.price, new(big.Int).SetUint64(t.used)))
			if !t.failed {
				wei.Sub(wei, t.Value)
			}
		}
		if t.To != nil && *t.To == a && !t.failed {
			wei.Add(wei, t.Value)
		}
		for _, l := range t.logs {
			for i, token := range []coin.Address{usdt, usdc} {
				if l.at == token && len(l.topics) == 3 && l.topics[0] == moved {
					v := new(big.Int).SetBytes(l.data)
					if l.topics[1] == word(a[:]) {
						dollars[i].Sub(dollars[i], v)
					}
					if l.topics[2] == word(a[:]) {
						dollars[i].Add(dollars[i], v)
					}
				}
			}
		}
	}
	if wei.Sign() < 0 {
		wei.SetInt64(0)
	}
	return wei, dollars, nonce
}

const far = 1 << 62 // a block that everything he sent is in

// token reads a call that moves a token: what is moved, from whom, to whom, and whether it is only allowed.
func tokenCall(t *coin.Tx, sender coin.Address) (from, to coin.Address, n *big.Int, allowed, ok bool) {
	d := t.Data
	arg := func(i int) []byte { return d[4+32*i : 36+32*i] }
	switch {
	case t.To == nil:
	case len(d) >= 68 && string(d[:4]) == string(transfer):
		return sender, coin.Address(arg(0)[12:]), new(big.Int).SetBytes(arg(1)), false, true
	case len(d) >= 68 && (string(d[:4]) == "\x09\x5e\xa7\xb3" || string(d[:4]) == "\x39\x50\x93\x51"): // approve, increaseAllowance
		return sender, coin.Address(arg(0)[12:]), new(big.Int).SetBytes(arg(1)), true, true
	case len(d) >= 100 && string(d[:4]) == "\x23\xb8\x72\xdd": // transferFrom
		return coin.Address(arg(0)[12:]), coin.Address(arg(1)[12:]), new(big.Int).SetBytes(arg(2)), false, true
	}
	return from, to, nil, false, false
}

// keep adds a transaction to what was sent, with what comes of it.
func (p *purse) keep(t *coin.Tx, from coin.Address, block uint64, at time.Time) *mine {
	if len(p.sent) >= maxSent || !p.q.Add(2048+3*len(t.Raw())) {
		return nil
	}
	x := &mine{sent: sent{Tx: *t, from: from, used: 21_000}, block: block, at: at}
	x.Data = bytes.Clone(t.Data) // which may be a small part of what he sent
	fee := uint64(0)
	if block >= merge {
		fee = p.e.header(block).fee
	}
	src, to, n, allowed, ok := tokenCall(t, from)
	switch {
	case t.To == nil:
		h := coin.Keccak(coin.List(coin.Bytes(from[:]), coin.Uint(t.Nonce)))
		x.contract, x.used = coin.Address(h[12:]), min(t.Gas, 53_000+uint64(200*len(t.Data)))
	case ok && (*t.To == usdt || *t.To == usdc):
		x.used = min(t.Gas, 46_109)
		_, dollars, _ := p.balance(src, block-1)
		if have := dollars[pick(*t.To == usdt, 0, 1)]; !allowed && (src != from || have.Cmp(n) < 0) {
			x.failed, x.used = true, min(t.Gas, 29_000)
		} else if !allowed {
			x.logs = []note{told(*t.To, src, to, n)}
		}
	case len(t.Data) > 0:
		x.used = min(t.Gas, 21_000+uint64(16*len(t.Data))+24_000)
	}
	x.settle(fee)
	p.sent = append(p.sent, x)
	return x
}

var errKnown = fault("already known")

// send puts a signed transaction into the pool, or says why not as geth does.
func (p *purse) send(t *coin.Tx, from coin.Address, now time.Time) (*mine, error) {
	if n := len(t.Raw()); n > maxTx {
		return nil, fault(fmt.Sprintf("oversized data: transaction size %d, limit %d", n, maxTx))
	}
	head := p.e.at(now)
	fee := p.e.header(head).fee
	h := hash(t.Hash())
	if slices.ContainsFunc(p.sent, func(x *mine) bool { return x.hash == h }) {
		return nil, errKnown
	}
	cost := new(big.Int).Add(t.Value, new(big.Int).Mul(t.Fee, new(big.Int).SetUint64(t.Gas)))
	if f, limit := new(big.Int).Mul(t.Fee, new(big.Int).SetUint64(t.Gas)), big.NewInt(1e18); f.Cmp(limit) > 0 {
		x, _ := new(big.Float).Quo(new(big.Float).SetInt(f), big.NewFloat(1e18)).Float64()
		return nil, fault(fmt.Sprintf("tx fee (%.2f ether) exceeds the configured cap (%.2f ether)", x, 1.0))
	}
	if t.Old() {
		return nil, fault("only replay-protected (EIP-155) transactions allowed over RPC")
	}
	if t.Chain.Cmp(big.NewInt(1)) != 0 {
		return nil, fault(fmt.Sprintf("invalid sender: invalid chain id for signer: have %v want %v", t.Chain, 1))
	}
	if t.Tip.Cmp(t.Fee) > 0 {
		return nil, fault("max priority fee per gas higher than max fee per gas")
	}
	need := uint64(21_000)
	if t.To == nil {
		need = 53_000
	}
	for _, c := range t.Data {
		need += pick[uint64](c == 0, 4, 16)
	}
	if t.Gas < need {
		return nil, fault(fmt.Sprintf("intrinsic gas too low: gas %d, minimum needed %d", t.Gas, need))
	}
	block := head + 1
	if t.Fee.Cmp(new(big.Int).SetUint64(next(fee, 0))) < 0 {
		block = 0 // too cheap for any block
	}
	if p.ours(from) || p.has(from) {
		have, _, nonce := p.balance(from, far)
		if _, _, mined := p.balance(from, head); t.Nonce < nonce && t.Nonce >= mined {
			return nil, fault("replacement transaction underpriced") // the one with this number still waits
		} else if t.Nonce < nonce {
			return nil, fault(fmt.Sprintf("nonce too low: next nonce %d, tx nonce %d", nonce, t.Nonce))
		}
		if have.Cmp(cost) < 0 {
			return nil, fault(fmt.Sprintf("insufficient funds for gas * price + value: balance %v, tx cost %v, overshot %v", have, cost, new(big.Int).Sub(cost, have)))
		}
		if t.Nonce > nonce {
			block = 0
		}
	} else if have, _, _ := p.balance(from, far); have.Sign() == 0 {
		block = 0 // nobody here knows whether he has the money: it waits, and goes nowhere
	}
	m := p.keep(t, from, block, now)
	if m == nil {
		return nil, fault("txpool is full")
	}
	return m, nil
}

func (p *purse) has(a coin.Address) bool {
	return slices.ContainsFunc(p.keys, func(x imported) bool { return x.at == a })
}

// in are the transactions of a block with those that he sent.
func (p *purse) in(b *block) []sent {
	l := b.txs
	for _, t := range p.sent {
		if t.block == b.number {
			l = append(l[:len(l):len(l)], t.sent)
		}
	}
	return l
}

// stolen records where the coins of the machine were sent. The address it names is the thief's own.
func (p *purse) stolen(v *visit, t *coin.Tx, from coin.Address, via string, h *hash) {
	if !p.ours(from) {
		return
	}
	to, asset, n, places := "", "ETH", t.Value, 18
	if t.To != nil {
		to = t.To.String()
	}
	src, dst, units, allowed, ok := tokenCall(t, from)
	if ok && t.Value.Sign() == 0 {
		to, n, places = dst.String(), units, 6
		switch from = src; *t.To {
		case usdt:
			asset = "USDT"
		case usdc:
			asset = "USDC"
		default:
			asset, places = t.To.String(), 0
		}
	}
	d := map[string]any{"chain": "ethereum", "asset": asset, "amount": coin.Ether(n, places), "units": n.String(), "from": from.String(), "to": to, "via": via}
	if allowed {
		d["allowed"] = true // to take it, which he has not yet
	}
	if h != nil {
		d["hash"] = h.String()
	}
	v.theft(d)
}

// Theft records one: see event.Theft for what it is told of.
func Theft(s *svc.Session, d map[string]any) {
	s.Tag("theft")
	s.Log(stolen(d))
}

func stolen(d map[string]any) event.Event {
	to, _ := d["to"].(string)
	amount, _ := d["amount"].(string)
	asset, _ := d["asset"].(string)
	return event.Event{Kind: event.Theft, Command: strings.TrimSpace(amount + " " + asset + " to " + to), Data: d}
}
