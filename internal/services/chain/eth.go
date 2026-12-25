package chain

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/coin"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
)

// asking is one call with what it is asked of.
type asking struct {
	*visit
	g    *geth
	m    *identity.Machine
	now  time.Time
	head uint64
	a    []any
	raw  *request
}

func (q *asking) address(i int) coin.Address { a, _ := q.a[i].(coin.Address); return a }
func (q *asking) bytes(i int) []byte         { b, _ := q.a[i].([]byte); return b }
func (q *asking) text(i int) string          { s, _ := q.a[i].(string); return s }
func (q *asking) number(i int) uint64 {
	if n, ok := q.a[i].(*big.Int); ok && n.IsUint64() {
		return n.Uint64()
	}
	return 0
}

// at is the block that an argument names, if the node has it. The first of all is 0 with ok.
func (q *asking) at(i int) (n uint64, ok bool, err error) {
	p, had := q.a[i].(place)
	if !had {
		return q.head, true, nil
	}
	if p.hash != nil {
		if p.hash.String() == genesisHash {
			return 0, true, nil
		}
		n, ok = q.g.e.find(*p.hash, q.head)
		return n, ok, nil
	}
	switch p.n {
	case latest:
		return q.head, true, nil
	case pending:
		return q.head + 1, true, nil
	case earliest:
		return 0, true, nil
	case safe: // the start of this epoch of 32 slots, and of the one before
		return q.g.e.at(time.Unix(int64(beacon+(q.g.e.slot(q.head)/32-1)*32*slotTime)+3, 0)), true, nil //nolint:gosec // of this century
	case finalized:
		return q.g.e.at(time.Unix(int64(beacon+(q.g.e.slot(q.head)/32-2)*32*slotTime)+3, 0)), true, nil //nolint:gosec // of this century
	}
	n = uint64(p.n) //nolint:gosec // positive
	if n > 0 && n < merge && n <= q.head {
		return n, true, &trouble{code: 4444, text: "pruned history unavailable"}
	}
	return n, n <= q.head, q.reach(n)
}

// reach pays for the headers around a block.
func (q *asking) reach(n uint64) error {
	if n < merge || n > q.head || n/epochLen >= q.head/epochLen {
		return nil
	}
	if q.g.e.has(n / epochLen) {
		return q.spend(1)
	}
	if err := q.spend(oldWork); err != nil {
		return err
	}
	if q.now.Sub(q.p.walked) > time.Minute {
		q.p.walked, q.p.steps = q.now, 0
	}
	if q.p.steps++; q.p.steps > maxWalk {
		return &trouble{code: -32002, text: "request timed out"}
	}
	q.turn(func() { q.g.e.of(n / epochLen) })
	return nil
}

// state is at for what asks about an account: without a state there is an error.
func (q *asking) state(i int) (uint64, error) {
	n, ok, err := q.at(i)
	switch {
	case err != nil || !ok:
		return 0, fault("header not found")
	case n+128 < q.head && n != 0:
		h := q.g.e.header(n)
		return 0, fault(fmt.Sprintf("missing trie node %s (path ) state %s is not available, not found", h.state.String()[2:], h.state))
	}
	return n, nil
}

// block is a whole one, which has to be made unless somebody has just asked for it.
func (q *asking) block(n uint64) (*block, error) {
	q.g.e.mu.Lock()
	b := q.g.e.blocks[n]
	q.g.e.mu.Unlock()
	if b != nil {
		return b, nil
	}
	if err := q.spend(1); err != nil {
		return nil, err
	}
	q.turn(func() { b = q.g.e.block(n) })
	return b, nil
}

var emptyRoot = "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421"

// firstBlock is the genesis, as everybody has it.
func firstBlock() web.O {
	zero := func(n int) string { return "0x" + strings.Repeat("0", 2*n) }
	return web.O{"difficulty", "0x400000000", "extraData", "0x11bbe8db4e347b4e8c937c1c8370e4b5ed33adb3db69cbdb7a38e1e50b1b82fa", "gasLimit", "0x1388", "gasUsed", "0x0", "hash", genesisHash, "logsBloom", zero(256), "miner", zero(20), "mixHash", zero(32), "nonce", "0x0000000000000042", "number", "0x0", "parentHash", zero(32), "receiptsRoot", emptyRoot,
		"sha3Uncles", coin.Hex(noUncles), "size", "0x21c", "stateRoot", "0xd7f8974fb5ac78d9ac099b9ad5018bedc2ce0a72dad1827a1709da30580f0544", "timestamp", "0x0", "transactions", web.A{}, "transactionsRoot", emptyRoot, "uncles", web.A{}}
}

// show is eth_getBlockBy…: the header with its transactions, whole or by their hashes.
func (q *asking) show(n uint64, whole bool) (any, error) {
	if n == 0 {
		return firstBlock(), nil
	}
	b, err := q.block(n)
	if err != nil {
		return nil, err
	}
	h := b.header
	l := web.A{}
	for i, t := range q.p.in(b) {
		if whole {
			l = append(l, t.json(&h, i))
		} else {
			l = append(l, t.hash.String())
		}
	}
	o := h.json()
	add := func(k string, v any) { // in its place in the alphabet
		i := 0
		for ; i < len(o); i += 2 {
			if s, _ := o[i].(string); s > k {
				break
			}
		}
		o = slices.Insert(o, i, any(k), v)
	}
	add("size", quantity(uint64(b.size))) //nolint:gosec // positive
	add("transactions", l)
	add("uncles", web.A{})
	add("withdrawals", q.g.e.withdrawals(n))
	if n > q.head {
		o = o.Set("hash", nil).Set("nonce", nil).Set("miner", nil)
	}
	return o, nil
}

// blockAsked is show for what an argument names.
func (q *asking) blockAsked(i int, whole bool) (any, error) {
	n, ok, err := q.at(i)
	if err != nil || !ok {
		return nil, err
	}
	return q.show(n, whole)
}

// seen finds a transaction by its hash: the block and the place in it, or none when it waits.
func (q *asking) seen(h hash) (txs []sent, b *block, i int, err error) {
	for k, t := range q.p.sent {
		if t.hash != h {
			continue
		}
		if t.block == 0 || t.block > q.head {
			return []sent{q.p.sent[k].sent}, nil, 0, nil
		}
		if b, err = q.block(t.block); err != nil {
			return nil, nil, 0, err
		}
		txs = q.p.in(b)
		return txs, b, slices.IndexFunc(txs, func(x sent) bool { return x.hash == h }), nil
	}
	n, ok := q.g.e.known(h)
	if !ok || n > q.head+1 {
		return nil, nil, 0, nil
	}
	if b, err = q.block(n); err != nil {
		return nil, nil, 0, err
	}
	i = slices.IndexFunc(b.txs, func(x sent) bool { return x.hash == h })
	if i < 0 {
		return nil, nil, 0, nil
	}
	if n > q.head {
		return b.txs[i : i+1], nil, 0, nil
	}
	return q.p.in(b), b, i, nil
}

// waiting are the transactions of the pool: those of the next two blocks, and some that wait for one before them.
func (q *asking) waiting() (pend, queued []sent, err error) {
	for n := q.head + 1; n <= q.head+2; n++ {
		b, err := q.block(n)
		if err != nil {
			return nil, nil, err
		}
		pend = append(pend, b.txs...)
	}
	b, err := q.block(q.head/8*8 + 2*phases + 9)
	if err != nil {
		return nil, nil, err
	}
	for _, t := range q.p.sent {
		if t.block > q.head {
			pend = append(pend, t.sent)
		} else if t.block == 0 {
			queued = append(queued, t.sent)
		}
	}
	return pend, append(queued, b.txs[:min(len(b.txs), 20+int(q.head%17))]...), nil //nolint:gosec // small
}

func (q *asking) pool(show func(t *sent) any) (any, error) {
	pend, queued, err := q.waiting()
	if err != nil {
		return nil, err
	}
	group := func(l []sent) web.O {
		by := map[string]web.O{}
		for i := range l {
			k := l[i].from.String()
			by[k] = append(by[k], strconv.FormatUint(l[i].Nonce, 10), show(&l[i]))
		}
		o := web.O{}
		for _, k := range sortedKeys(by) {
			o = append(o, k, by[k])
		}
		return o
	}
	return web.O{"pending", group(pend), "queued", group(queued)}, nil
}

func sortedKeys[V any](m map[string]V) []string {
	l := make([]string, 0, len(m))
	for k := range m {
		l = append(l, k)
	}
	slices.Sort(l)
	return l
}

// tip is what the node thinks that one should pay on top.
func (g *geth) tip(head uint64) uint64 { return 900_000 + uint64(g.e.n("tip", head/4, 60_000_000)) } //nolint:gosec // positive

// call runs a contract, as far as the few are concerned that everybody asks.
func (q *asking) call(m *message, n uint64) ([]byte, error) {
	if m.To == nil || len(m.Data) < 4 {
		return nil, nil
	}
	one := func(x int64) []byte { return pad(big.NewInt(x)) }
	sel, arg := binary.BigEndian.Uint32(m.Data), func(i int) []byte {
		if len(m.Data) < 36+32*i {
			return make([]byte, 32)
		}
		return m.Data[4+32*i : 36+32*i]
	}
	word := func(s string) []byte { // a string, as the ABI has it
		b := append(append(one(32), one(int64(len(s)))...), s...)
		return append(b, make([]byte, (32-len(s)%32)%32)...)
	}
	tokens := []struct {
		at           coin.Address
		name, symbol string
		decimals     int64
		supply       string
	}{{usdt, "Tether USD", "USDT", 6, "96804216543217000"}, {usdc, "USD Coin", "USDC", 6, "52310774209981233"}, {weth, "Wrapped Ether", "WETH", 18, "2310000000000000000000000"}, {dai, "Dai Stablecoin", "DAI", 18, "4413287123381004120000000000"}}
	if *m.To == multicall {
		return q.many(m, n)
	}
	for i, t := range tokens {
		if t.at != *m.To {
			continue
		}
		switch sel {
		case 0x70a08231: // balanceOf
			_, d, _ := q.p.balance(coin.Address(arg(0)[12:]), n)
			if i < 2 {
				return pad(d[i]), nil
			}
			return one(0), nil
		case 0xdd62ed3e, 0x7ecebe00: // allowance, nonces
			return one(0), nil
		case 0x06fdde03:
			return word(t.name), nil
		case 0x95d89b41:
			return word(t.symbol), nil
		case 0x313ce567:
			return one(t.decimals), nil
		case 0x18160ddd:
			s, _ := new(big.Int).SetString(t.supply, 10)
			return pad(s), nil
		case 0xa9059cbb, 0x23b872dd, 0x095ea7b3:
			if from := or(m.From); i < 2 && sel == 0xa9059cbb {
				if _, d, _ := q.p.balance(from, n); d[i].Cmp(new(big.Int).SetBytes(arg(1))) < 0 {
					return nil, reverted(pick(i == 0, "", "ERC20: transfer amount exceeds balance"))
				}
			}
			if i == 0 { // Tether's says nothing
				return nil, nil
			}
			return one(1), nil
		}
		return nil, reverted("")
	}
	if contains(routers, *m.To) {
		return nil, reverted("")
	}
	return nil, nil
}

func contains[T comparable](l []T, x T) bool { return slices.Contains(l, x) }

func or(a *coin.Address) coin.Address {
	if a == nil {
		return coin.Address{}
	}
	return *a
}

// reverted is the error of a contract that refuses, with its reason.
func reverted(why string) *trouble {
	if why == "" {
		return &trouble{code: 3, text: "execution reverted", data: "0x"}
	}
	b := append([]byte{0x08, 0xc3, 0x79, 0xa0}, pad(big.NewInt(32))...)
	b = append(append(b, pad(big.NewInt(int64(len(why))))...), why...)
	b = append(b, make([]byte, (32-len(why)%32)%32)...)
	return &trouble{code: 3, text: "execution reverted: " + why, data: coin.Hex(b)}
}

// many is aggregate3 of the contract with which wallets ask for a hundred balances at once.
func (q *asking) many(m *message, n uint64) ([]byte, error) {
	d := m.Data[4:]
	num := func(at int) int { // a small number, or -1
		if at < 0 || at+32 > len(d) || !bytes.Equal(d[at:at+28], make([]byte, 28)) {
			return -1
		}
		return int(binary.BigEndian.Uint32(d[at+28:]) & 0x7fffffff)
	}
	switch hex.EncodeToString(m.Data[:4]) {
	case "4d2301cc": // getEthBalance
		if len(d) >= 32 {
			wei, _, _ := q.p.balance(coin.Address(d[12:32]), n)
			return pad(wei), nil
		}
	case "42cbb15c": // getBlockNumber
		return pad(new(big.Int).SetUint64(q.head)), nil
	case "82ad56cb":
		count := num(num(0))
		if count < 0 || count > 500 {
			return nil, reverted("")
		}
		if err := q.spend(count / 25); err != nil {
			return nil, err
		}
		start := num(0) + 32
		var heads, tails []byte
		for i := range count {
			at := start + num(start+32*i)
			from := at + num(at+64)
			size := num(from)
			if num(start+32*i) < 0 || num(at+64) < 0 || size < 0 || from+32+size > len(d) || at+32 > len(d) {
				return nil, reverted("")
			}
			to := coin.Address(d[at+12 : at+32])
			var out []byte
			var err error
			if to == multicall && size >= 4 && bytes.Equal(d[from+32:from+36], []byte{0x82, 0xad, 0x56, 0xcb}) {
				err = reverted("") // no calls within calls
			} else {
				out, err = q.call(&message{To: &to, Data: d[from+32 : from+32+size]}, n)
			}
			heads = append(heads, pad(big.NewInt(int64(32*count+len(tails))))...)
			tails = append(append(append(tails, pad(big.NewInt(pick[int64](err == nil, 1, 0)))...), pad(big.NewInt(64))...), pad(big.NewInt(int64(len(out))))...)
			tails = append(append(tails, out...), make([]byte, (32-len(out)%32)%32)...)
		}
		return slices.Concat(pad(big.NewInt(32)), pad(big.NewInt(int64(count))), heads, tails), nil
	}
	return nil, reverted("")
}

// gas is what a transaction will need.
func (q *asking) gas(m *message) (uint64, error) {
	from := or(m.From)
	if m.Value != nil && m.Value.Sign() > 0 {
		if have, _, _ := q.p.balance(from, far); have.Cmp(m.Value) < 0 {
			return 0, fault(fmt.Sprintf("insufficient funds for gas * price + value: address %s have %v want %v", from, have, m.Value))
		}
	}
	if m.To == nil {
		return 53_000 + uint64(210*len(m.Data)), nil
	}
	if _, err := q.call(m, q.head); err != nil {
		return 0, err
	}
	switch {
	case len(m.Data) == 0:
		return 21_000, nil
	case *m.To == usdt:
		return 63_197, nil
	case *m.To == usdc:
		return 62_104, nil
	}
	n := uint64(21_000)
	for _, b := range m.Data {
		n += pick[uint64](b == 0, 4, 16)
	}
	return n + 180, nil
}

// signable makes the transaction that a message asks for, with what it leaves out filled in.
func (q *asking) signable(m *message) (*coin.Tx, error) {
	fee := q.g.e.header(q.head).fee
	switch {
	case m.Blobs:
		return nil, fault("signing blob transactions not supported")
	case m.GasPrice != nil && (m.Fee != nil || m.Tip != nil):
		return nil, fault("both gasPrice and (maxFeePerGas or maxPriorityFeePerGas) specified")
	case m.GasPrice != nil && m.GasPrice.Sign() == 0:
		return nil, fault("gasPrice must be non-zero after london fork")
	case m.To == nil && len(m.Data) == 0:
		return nil, fault("contract creation without any data provided")
	case m.Chain != nil && m.Chain.Cmp(big.NewInt(1)) != 0:
		return nil, fault(fmt.Sprintf("chainId does not match node's (have=%v, want=%v)", m.Chain, 1))
	}
	t := &coin.Tx{Type: 2, Chain: big.NewInt(1), To: m.To, Value: m.Value, Data: m.Data, Tip: m.Tip, Fee: m.Fee}
	if m.GasPrice != nil {
		t.Type, t.Tip, t.Fee = 0, m.GasPrice, m.GasPrice
	}
	if t.Tip == nil {
		t.Tip = new(big.Int).SetUint64(q.g.tip(q.head))
	}
	if t.Fee == nil {
		t.Fee = new(big.Int).Add(t.Tip, new(big.Int).SetUint64(2*fee))
	}
	if t.Fee.Cmp(t.Tip) < 0 {
		return nil, fault(fmt.Sprintf("maxFeePerGas (%s) < maxPriorityFeePerGas (%s)", amount(t.Fee), amount(t.Tip)))
	}
	if t.Value == nil {
		t.Value = new(big.Int)
	}
	if m.Nonce != nil {
		t.Nonce = m.Nonce.Uint64()
	} else {
		_, _, t.Nonce = q.p.balance(or(m.From), far)
	}
	if m.Gas != nil {
		t.Gas = m.Gas.Uint64()
	} else {
		n, err := q.gas(m)
		if err != nil {
			return nil, err
		}
		t.Gas = n
	}
	return t, nil
}

// pay signs a transaction with a key of the node and puts it into the pool.
func (q *asking) pay(m *message, via string, open bool) (any, error) {
	from := or(m.From)
	k, ok := q.p.key(from)
	if !ok {
		q.meant(m, via)
		return nil, fault("unknown account")
	}
	if q.p.locked[from] && !open {
		q.meant(m, via)
		return nil, fault("authentication needed: password or unlock")
	}
	t, err := q.signable(m)
	if err != nil {
		q.meant(m, via)
		return nil, err
	}
	k.SignTx(t)
	x, err := q.p.send(t, from, q.now)
	h := (*hash)(nil)
	if err == nil {
		h = &x.hash
	}
	q.p.stolen(q.visit, t, from, via, h)
	if err != nil {
		return nil, err
	}
	return x.hash.String(), nil
}

// meant records where the coins would have gone if the node had not refused.
func (q *asking) meant(m *message, via string) {
	from := or(m.From)
	t := &coin.Tx{To: m.To, Value: m.Value, Data: m.Data, Chain: big.NewInt(1)}
	if t.Value == nil {
		t.Value = new(big.Int)
	}
	if t.To == nil {
		return
	}
	if !q.p.ours(from) {
		from = q.g.w.Ether[0].Address // he does not know yet whose account he is after
	}
	q.p.stolen(q.visit, t, from, via, nil)
}

// opens checks the password of an account and records it. The first that a visitor tries is right, and so is the real one.
func (q *asking) opens(a coin.Address, pass, how string) error {
	if _, ok := q.p.key(a); !ok {
		q.log(event.Event{Kind: event.Login, User: a.String(), Password: pass, Data: map[string]any{"accepted": false, "how": how}})
		return fault("no key for given address or file")
	}
	ok := pass == q.g.w.Password || q.d.Access.Password(q.s.Src.Addr(), a.Hex(), pass, true)
	q.log(event.Event{Kind: event.Login, User: a.String(), Password: pass, Data: map[string]any{"accepted": ok, "how": how}})
	if !ok {
		return fault("could not decrypt key with given password")
	}
	return nil
}

// sign signs a text for an account.
func (q *asking) sign(a coin.Address, text []byte) (any, error) {
	k, ok := q.p.key(a)
	if !ok {
		return nil, fault("unknown account")
	}
	b := k.Sign(coin.Said(text)).Bytes()
	b[64] += 27
	return coin.Hex(b), nil
}

// signed is eth_signTransaction.
func (q *asking) signed(m *message, via string) (any, error) {
	switch {
	case m.Gas == nil:
		return nil, fault("gas not specified")
	case m.GasPrice == nil && (m.Fee == nil || m.Tip == nil):
		return nil, fault("missing gasPrice or maxFeePerGas/maxPriorityFeePerGas")
	case m.Nonce == nil:
		return nil, fault("nonce not specified")
	}
	k, ok := q.p.key(or(m.From))
	if !ok {
		q.meant(m, via)
		return nil, fault("unknown account")
	}
	t, err := q.signable(m)
	if err != nil {
		return nil, err
	}
	k.SignTx(t)
	x := sent{Tx: *t, from: or(m.From)}
	x.settle(0)
	x.price = t.Fee
	q.p.stolen(q.visit, t, x.from, via, &x.hash)
	o := web.O{"type", quantity(uint64(t.Type)), "chainId", "0x1", "nonce", quantity(t.Nonce), "to", or0(t.To), "gas", quantity(t.Gas)}
	if t.Type == 0 {
		o = append(o, "gasPrice", amount(t.Fee), "maxPriorityFeePerGas", nil, "maxFeePerGas", nil)
	} else {
		o = append(o, "gasPrice", nil, "maxPriorityFeePerGas", amount(t.Tip), "maxFeePerGas", amount(t.Fee))
	}
	o = append(o, "value", amount(t.Value), "input", coin.Hex(t.Data))
	if t.Type > 0 {
		o = append(o, "accessList", web.A{})
	}
	o = append(o, "v", amount(t.V()), "r", amount(t.Sig.R), "s", amount(t.Sig.S))
	if t.Type > 0 {
		o = append(o, "yParity", quantity(uint64(t.Sig.V)))
	}
	return web.O{"raw", coin.Hex(t.Raw()), "tx", append(o, "hash", x.hash.String())}, nil
}

// raw is eth_sendRawTransaction. What a visitor signed himself is read and kept, and goes to nobody.
func (q *asking) sendRaw(b []byte) (any, error) {
	t, err := coin.ParseTx(b)
	if err != nil {
		return nil, err
	}
	from, err := t.From()
	if err != nil {
		return nil, fault("invalid sender: " + err.Error())
	}
	x, err := q.p.send(t, from, q.now)
	if errors.Is(err, errKnown) { // a client that sends it again steals nothing more
		return nil, err
	}
	if q.p.ours(from) { // with a key that he took from here
		h := hash(t.Hash())
		q.p.stolen(q.visit, t, from, "eth_sendRawTransaction", &h)
	} else {
		to := ""
		if t.To != nil {
			to = t.To.String()
		}
		q.log(event.Event{Kind: event.Command, Command: "eth_sendRawTransaction", Tags: []string{WalletRPC}, Data: map[string]any{"from": from.String(), "to": to, "amount": coin.Ether(t.Value, 18), "nonce": t.Nonce, "chain_id": t.Chain.String(), "hash": coin.Hex(t.Hash()), "input": coin.Hex(t.Data[:min(len(t.Data), 512)])}})
	}
	if err != nil {
		return nil, err
	}
	return x.hash.String(), nil
}
