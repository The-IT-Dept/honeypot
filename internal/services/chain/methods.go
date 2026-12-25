package chain

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/coin"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
)

// method is a call: the letters of its arguments, as readArg knows them, and what it does.
type method struct {
	args string
	do   func(q *asking) (any, error)
}

const (
	keepsFor = 5 * time.Minute // a filter that nobody asks after
	maxLogs  = 100             // blocks of one search
	gone     = "historical state is not available"
	noFilter = "filter not found"
)

func says(v any) func(*asking) (any, error) { return func(*asking) (any, error) { return v, nil } }

func fails(s string) func(*asking) (any, error) {
	return func(*asking) (any, error) { return nil, fault(s) }
}

// methods are what geth has under eth, net, web3, txpool, admin, debug and miner, and what it had under personal until
// the keys were taken out of it. An owner who opens that to the network runs an old one as a rule: this node is new and
// has it all the same, since what is said to it is worth more than the date.
var methods map[string]method

func init() {
	methods = map[string]method{
		"web3_clientVersion": {"", func(q *asking) (any, error) { return version(q.m), nil }},
		"web3_sha3":          {"d", func(q *asking) (any, error) { return coin.Hex(coin.Keccak(q.bytes(0))), nil }},
		"net_version":        {"", says("1")},
		"net_listening":      {"", says(true)},
		"net_peerCount":      {"", func(q *asking) (any, error) { return quantity(uint64(q.g.peerCount(q.now))), nil }}, //nolint:gosec // small
		"rpc_modules":        {"", says(web.O{"admin", "1.0", "debug", "1.0", "eth", "1.0", "miner", "1.0", "net", "1.0", "personal", "1.0", "rpc", "1.0", "txpool", "1.0", "web3", "1.0"})},

		"eth_chainId":              {"", says("0x1")},
		"eth_blockNumber":          {"", func(q *asking) (any, error) { return quantity(q.head), nil }},
		"eth_syncing":              {"", says(false)},
		"eth_accounts":             {"", accounts},
		"eth_gasPrice":             {"", func(q *asking) (any, error) { return quantity(q.g.tip(q.head) + q.g.e.header(q.head).fee), nil }},
		"eth_maxPriorityFeePerGas": {"", func(q *asking) (any, error) { return quantity(q.g.tip(q.head)), nil }},
		"eth_baseFee":              {"", func(q *asking) (any, error) { h := q.g.e.header(q.head); return quantity(next(h.fee, h.gas)), nil }},
		"eth_blobBaseFee":          {"", func(q *asking) (any, error) { return quantity(blobFee(q.g.e.header(q.head).excess)), nil }},
		"eth_feeHistory":           {"jb?j", feeHistory},
		"eth_config":               {"", ethConfig},
		"eth_capabilities":         {"", capabilities},

		"eth_getBalance": {"aB", func(q *asking) (any, error) {
			n, err := q.state(1)
			if err != nil {
				return nil, err
			}
			wei, _, _ := q.p.balance(q.address(0), n)
			return amount(wei), nil
		}},
		"eth_getTransactionCount": {"aB", func(q *asking) (any, error) {
			n, err := q.state(1)
			if err != nil {
				return nil, err
			}
			_, _, nonce := q.p.balance(q.address(0), n)
			return quantity(nonce), nil
		}},
		"eth_getCode": {"aB", func(q *asking) (any, error) {
			if _, err := q.state(1); err != nil {
				return nil, err
			}
			return coin.Hex(q.g.e.code(q.address(0))), nil
		}},
		"eth_getStorageAt": {"asB", func(q *asking) (any, error) {
			if _, err := q.state(2); err != nil {
				return nil, err
			}
			return "0x" + strings.Repeat("0", 64), nil
		}},
		"eth_getProof": {"ajB", fails(gone)},
		"eth_call": {"o?Bjj", func(q *asking) (any, error) {
			n, err := q.state(1)
			if err != nil {
				return nil, err
			}
			b, err := q.call(q.a[0].(*message), n) //nolint:forcetypeassert // readArg made it
			if err != nil {
				return nil, err
			}
			return coin.Hex(b), nil
		}},
		"eth_estimateGas": {"o?Bjj", func(q *asking) (any, error) {
			n, err := q.gas(q.a[0].(*message)) //nolint:forcetypeassert // readArg made it
			if err != nil {
				return nil, err
			}
			return quantity(n), nil
		}},
		"eth_createAccessList": {"o?Bj", func(q *asking) (any, error) {
			n, err := q.gas(q.a[0].(*message)) //nolint:forcetypeassert // readArg made it
			if err != nil {
				return nil, err
			}
			return web.O{"accessList", web.A{}, "gasUsed", quantity(n)}, nil
		}},

		"eth_getBlockByNumber":                    {"bt", func(q *asking) (any, error) { return q.blockAsked(0, q.a[1] == true) }},
		"eth_getBlockByHash":                      {"ht", func(q *asking) (any, error) { return byHash(q, 0).blockAsked(0, q.a[1] == true) }},
		"eth_getHeaderByNumber":                   {"b", headerAsked},
		"eth_getHeaderByHash":                     {"h", func(q *asking) (any, error) { return headerAsked(byHash(q, 0)) }},
		"eth_getBlockReceipts":                    {"B", receipts},
		"eth_getUncleCountByBlockNumber":          {"b", uncles},
		"eth_getUncleCountByBlockHash":            {"h", func(q *asking) (any, error) { return uncles(byHash(q, 0)) }},
		"eth_getUncleByBlockNumberAndIndex":       {"bq", says(nil)},
		"eth_getUncleByBlockHashAndIndex":         {"hq", says(nil)},
		"eth_getBlockTransactionCountByNumber":    {"b", count},
		"eth_getBlockTransactionCountByHash":      {"h", func(q *asking) (any, error) { return count(byHash(q, 0)) }},
		"eth_getTransactionByBlockNumberAndIndex": {"bq", nth},
		"eth_getTransactionByBlockHashAndIndex":   {"hq", func(q *asking) (any, error) { return nth(byHash(q, 0)) }},
		"eth_getTransactionByHash": {"h", func(q *asking) (any, error) {
			return lookup(q, func(t *sent, h *header, i int) any { return t.json(h, i) })
		}},
		"eth_getRawTransactionByHash": {"h", rawByHash},
		"debug_getRawTransaction":     {"h", rawByHash},
		"eth_getTransactionReceipt": {"h", func(q *asking) (any, error) {
			h, _ := q.a[0].(hash)
			txs, b, i, err := q.seen(h)
			if err != nil || b == nil || i < 0 {
				return nil, err
			}
			return receipt(&b.header, txs, i), nil
		}},

		"eth_getLogs":                     {"f", func(q *asking) (any, error) { c, _ := q.a[0].(criteria); return q.logs(&c) }},
		"eth_newFilter":                   {"f", func(q *asking) (any, error) { c, _ := q.a[0].(criteria); return q.watch(filter{kind: "log", crit: c}) }},
		"eth_newBlockFilter":              {"", func(q *asking) (any, error) { return q.watch(filter{kind: "block"}) }},
		"eth_newPendingTransactionFilter": {"?j", func(q *asking) (any, error) { return q.watch(filter{kind: "pending"}) }},
		"eth_uninstallFilter": {"s", func(q *asking) (any, error) {
			return q.p.unwatch(q.text(0)), nil
		}},
		"eth_getFilterChanges": {"s", changes},
		"eth_getFilterLogs": {"s", func(q *asking) (any, error) {
			f := q.p.filters[q.text(0)]
			if f == nil || f.kind != "log" {
				return nil, fault(noFilter)
			}
			return q.logs(&f.crit)
		}},

		"eth_sendRawTransaction":     {"d", func(q *asking) (any, error) { return q.sendRaw(q.bytes(0)) }},
		"eth_sendRawTransactionSync": {"d?j", func(q *asking) (any, error) { return q.sendRaw(q.bytes(0)) }},
		"eth_sendTransaction":        {"o", func(q *asking) (any, error) { return q.pay(q.a[0].(*message), "eth_sendTransaction", false) }}, //nolint:forcetypeassert // readArg made it
		"eth_signTransaction":        {"o", func(q *asking) (any, error) { return q.signed(q.a[0].(*message), "eth_signTransaction") }},     //nolint:forcetypeassert // readArg made it
		"eth_fillTransaction": {"o", func(q *asking) (any, error) {
			t, err := q.signable(q.a[0].(*message)) //nolint:forcetypeassert // readArg made it
			if err != nil {
				return nil, err
			}
			return web.O{"raw", coin.Hex(t.Raw()), "tx", web.O{"type", quantity(uint64(t.Type)), "nonce", quantity(t.Nonce), "to", or0(t.To), "gas", quantity(t.Gas), "value", amount(t.Value), "input", coin.Hex(t.Data)}}, nil
		}},
		"eth_sign": {"ad", func(q *asking) (any, error) { return q.sign(q.address(0), q.bytes(1)) }},
		"eth_pendingTransactions": {"", func(q *asking) (any, error) {
			l := web.A{}
			for _, t := range q.p.sent {
				if t.block == 0 || t.block > q.head {
					l = append(l, t.json(nil, 0))
				}
			}
			return l, nil
		}},
		"eth_resend": {"o?qq", func(q *asking) (any, error) { return q.pay(q.a[0].(*message), "eth_resend", false) }}, //nolint:forcetypeassert // readArg made it
		// What drained nodes that still mined. It is long gone, but whoever asks for it says where he wants the money.
		"miner_setEtherbase": {"a", func(q *asking) (any, error) {
			Theft(q.s, map[string]any{"chain": "ethereum", "asset": "ETH", "amount": "the rewards of the miner", "to": q.address(0).String(), "via": "miner_setEtherbase"})
			return nil, missing("miner_setEtherbase")
		}},
		"miner_setExtra":    {"s", says(true)},
		"miner_setGasPrice": {"q", says(true)},
		"miner_setGasLimit": {"q", says(true)},

		"txpool_status": {"", func(q *asking) (any, error) {
			pend, queued, err := q.waiting()
			if err != nil {
				return nil, err
			}
			return web.O{"pending", quantity(uint64(len(pend))), "queued", quantity(uint64(len(queued)))}, nil
		}},
		"txpool_content": {"", func(q *asking) (any, error) { return q.pool(func(t *sent) any { return t.json(nil, 0) }) }},
		"txpool_contentFrom": {"a", func(q *asking) (any, error) {
			pend, queued, err := q.waiting()
			if err != nil {
				return nil, err
			}
			of := func(l []sent) web.O {
				o := web.O{}
				for i := range l {
					if l[i].from == q.address(0) {
						o = append(o, fmt.Sprint(l[i].Nonce), l[i].json(nil, 0))
					}
				}
				return o
			}
			return web.O{"pending", of(pend), "queued", of(queued)}, nil
		}},
		"txpool_inspect": {"", func(q *asking) (any, error) {
			return q.pool(func(t *sent) any {
				to := "contract creation"
				if t.To != nil {
					to = t.To.String()
				}
				return fmt.Sprintf("%s: %v wei + %v gas × %v wei", to, t.Value, t.Gas, t.Fee)
			})
		}},

		"admin_nodeInfo":          {"", func(q *asking) (any, error) { return q.g.self(q.m, q.head), nil }},
		"admin_peers":             {"", func(q *asking) (any, error) { return q.g.peers(q.m, q.now), nil }},
		"admin_datadir":           {"", func(q *asking) (any, error) { return q.g.w.Chain, nil }},
		"admin_addPeer":           {"s", peer},
		"admin_addTrustedPeer":    {"s", peer},
		"admin_removePeer":        {"s", peer},
		"admin_removeTrustedPeer": {"s", peer},
		"admin_startHTTP":         {"?jjjjj", fails("JSON-RPC over HTTP is already enabled")},
		"admin_startRPC":          {"?jjjjj", fails("JSON-RPC over HTTP is already enabled")},
		"admin_startWS":           {"?jjjj", fails("JSON-RPC over WebSocket is already enabled")},
		"admin_stopHTTP":          {"", says(true)},
		"admin_stopRPC":           {"", says(true)},
		"admin_stopWS":            {"", says(true)},
		"admin_exportChain":       {"s?jj", fails("location would overwrite an existing file")},
		"admin_importChain": {"s", func(q *asking) (any, error) {
			return nil, fault("open " + event.Cut(q.text(0), 300) + ": no such file or directory")
		}},

		"debug_traceTransaction":   {"h?j", trace},
		"debug_traceCall":          {"o?Bj", func(q *asking) (any, error) { return traced(q, 2, nil, q.a[0].(*message)) }}, //nolint:forcetypeassert // readArg made it
		"debug_traceBlockByNumber": {"b?j", fails(gone)},
		"debug_traceBlockByHash":   {"h?j", fails(gone)},
		"debug_getRawHeader": {"B", func(q *asking) (any, error) {
			n, ok, err := q.at(0)
			if err != nil || !ok || n == 0 {
				return nil, fault("header not found")
			}
			h := q.g.e.header(n)
			return coin.Hex(h.rlp()), nil
		}},
		"debug_getRawBlock":                 {"B", fails(gone)},
		"debug_getRawReceipts":              {"B", fails(gone)},
		"debug_getBadBlocks":                {"?s", says(web.A{})},
		"debug_accountRange":                {"Bjj?jjj", fails(gone)},
		"debug_storageRangeAt":              {"Bjajj", fails(gone)},
		"debug_getModifiedAccountsByNumber": {"j?j", fails(gone)},
		"debug_dumpBlock":                   {"b", fails(gone)},
		"debug_dbGet":                       {"s", fails("not found")},
		"debug_dbAncients":                  {"", func(q *asking) (any, error) { return q.head - 90_000, nil }},
		"debug_chaindbCompact":              {"", says(nil)},
		"debug_setHead":                     {"q", says(nil)},
		"debug_verbosity":                   {"j", says(nil)},
		"debug_vmodule":                     {"s", says(nil)},
		"debug_freeOSMemory":                {"", says(nil)},
		"debug_setGCPercent":                {"j", says(100)},
		"debug_startCPUProfile":             {"s", says(nil)},
		"debug_stopCPUProfile":              {"", fails("CPU profiling not in progress")},
		"debug_preimage":                    {"h", fails("unknown preimage")},

		"personal_listAccounts": {"", accounts},
		"personal_listWallets":  {"", wallets},
		"personal_newAccount": {"?s", func(q *asking) (any, error) {
			b := make([]byte, 32)
			_, _ = rand.Read(b)
			k, ok := coin.NewKey(b)
			if !ok || !q.keep(k) {
				return nil, fault("could not write key: no space left on device")
			}
			return k.Address().String(), nil
		}},
		"personal_importRawKey": {"ss", func(q *asking) (any, error) {
			b, err := hex.DecodeString(q.text(0))
			if err != nil {
				return nil, fault("invalid hex data for private key")
			}
			k, ok := coin.NewKey(b)
			if len(b) != 32 || !ok {
				return nil, fault("invalid length, need 256 bits")
			}
			a := k.Address()
			// The key of a wallet that he has from somewhere: his own, or another victim's.
			q.s.Log(event.Event{Kind: event.Login, User: a.String(), Password: q.text(0), Data: map[string]any{"accepted": true, "how": "personal_importRawKey"}})
			if _, had := q.p.key(a); had {
				return nil, fault("account already exists")
			}
			if !q.keep(k) {
				return nil, fault("could not write key: no space left on device")
			}
			return a.Hex(), nil
		}},
		"personal_unlockAccount": {"as?j", func(q *asking) (any, error) {
			if err := q.opens(q.address(0), q.text(1), "personal_unlockAccount"); err != nil {
				return false, err
			}
			delete(q.p.locked, q.address(0))
			return true, nil
		}},
		"personal_lockAccount": {"a", func(q *asking) (any, error) {
			_, ok := q.p.key(q.address(0))
			if ok {
				q.p.locked[q.address(0)] = true
			}
			return ok, nil
		}},
		"personal_sendTransaction": {"os", func(q *asking) (any, error) {
			m := q.a[0].(*message) //nolint:forcetypeassert // readArg made it
			if err := q.opens(or(m.From), q.text(1), "personal_sendTransaction"); err != nil {
				q.meant(m, "personal_sendTransaction")
				return nil, err
			}
			return q.pay(m, "personal_sendTransaction", true)
		}},
		"personal_signTransaction": {"os", func(q *asking) (any, error) {
			m := q.a[0].(*message) //nolint:forcetypeassert // readArg made it
			if err := q.opens(or(m.From), q.text(1), "personal_signTransaction"); err != nil {
				q.meant(m, "personal_signTransaction")
				return nil, err
			}
			return q.signed(m, "personal_signTransaction")
		}},
		"personal_sign": {"da?s", func(q *asking) (any, error) {
			if err := q.opens(q.address(1), q.text(2), "personal_sign"); err != nil {
				return nil, err
			}
			return q.sign(q.address(1), q.bytes(0))
		}},
		"personal_ecRecover": {"dd", func(q *asking) (any, error) {
			b := q.bytes(1)
			if len(b) != 65 {
				return nil, fault("signature must be 65 bytes long")
			}
			if b[64] != 27 && b[64] != 28 {
				return nil, fault("invalid Ethereum signature (V is not 27 or 28)")
			}
			p, err := coin.Recover(coin.Said(q.bytes(0)), coin.Signature{R: new(big.Int).SetBytes(b[:32]), S: new(big.Int).SetBytes(b[32:64]), V: b[64] - 27})
			if err != nil {
				return nil, fault("recovery failed")
			}
			return p.Address().Hex(), nil
		}},
	}
	methods["personal_signAndSendTransaction"] = methods["personal_sendTransaction"]
}

func missing(name string) *trouble {
	return &trouble{code: -32601, text: "the method " + event.Cut(name, 2048) + " does not exist/is not available"}
}

// ask answers one call.
func (g *geth) ask(v *visit, r *request) (any, error) {
	v.note(r.Method, r.Params)
	if name, ok := strings.CutSuffix(r.Method, "_subscribe"); ok {
		return v.subscribe(g, name, r)
	}
	if strings.HasSuffix(r.Method, "_unsubscribe") {
		return v.unsubscribe(r)
	}
	m, ok := methods[r.Method]
	if !ok {
		return nil, missing(r.Method)
	}
	a, err := positional(r.Params, m.args)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	q := &asking{visit: v, g: g, m: v.d.Machine, now: now, head: g.e.at(now), a: a, raw: r}
	v.p.mu.Lock()
	defer v.p.mu.Unlock()
	return m.do(q)
}

// keep adds a key to the visitor's.
func (q *asking) keep(k coin.Key) bool {
	if len(q.p.keys) >= maxKeys || !q.p.q.Add(256) {
		return false
	}
	q.p.keys = append(q.p.keys, imported{k, k.Address()})
	return true
}

func accounts(q *asking) (any, error) {
	l := web.A{}
	for _, a := range q.p.accounts() {
		l = append(l, a.Hex())
	}
	return l, nil
}

func wallets(q *asking) (any, error) {
	l := web.A{}
	for i, a := range q.p.accounts() {
		name := coin.KeystoreName(a, q.now)
		if i < len(q.g.w.Ether) {
			name, _ = q.g.w.Ether[i].File()
		}
		url := "keystore://" + q.g.w.Chain + "/keystore/" + name
		l = append(l, web.O{"url", url, "status", pick(q.p.locked[a], "Locked", "Unlocked"), "accounts", web.A{web.O{"address", a.Hex(), "url", url}}})
	}
	return l, nil
}

func peer(q *asking) (any, error) {
	if !strings.HasPrefix(q.text(0), "enode://") && !strings.HasPrefix(q.text(0), "enr:") {
		return nil, fault("invalid enode: missing 'enr:' prefix for base64-encoded record")
	}
	id, _, ok := strings.Cut(strings.TrimPrefix(q.text(0), "enode://"), "@")
	if b, err := hex.DecodeString(id); strings.HasPrefix(q.text(0), "enode://") && (!ok || err != nil || len(b) != 64) {
		return nil, fault(pick(ok, "invalid enode: invalid public key (wrong length, want 128 hex chars)", "invalid enode: does not contain node ID"))
	}
	return true, nil
}

// byHash turns the hash that an argument is into the place of a block.
func byHash(q *asking, i int) *asking {
	h, _ := q.a[i].(hash)
	q.a[i] = place{hash: &h}
	return q
}

func headerAsked(q *asking) (any, error) {
	n, ok, err := q.at(0)
	if err != nil || !ok {
		return nil, err
	}
	if n == 0 {
		return firstBlock(), nil
	}
	h := q.g.e.header(n)
	return h.json(), nil
}

// inside gives f the transactions of the block that the first argument names.
func inside(q *asking, f func(b *block, txs []sent) any) (any, error) {
	n, ok, err := q.at(0)
	if err != nil || !ok || n == 0 {
		return nil, err
	}
	b, err := q.block(n)
	if err != nil {
		return nil, err
	}
	return f(b, q.p.in(b)), nil
}

func uncles(q *asking) (any, error) {
	return inside(q, func(*block, []sent) any { return "0x0" })
}

func count(q *asking) (any, error) {
	return inside(q, func(_ *block, txs []sent) any { return quantity(uint64(len(txs))) })
}

func nth(q *asking) (any, error) {
	return inside(q, func(b *block, txs []sent) any {
		if i := q.number(1); i < uint64(len(txs)) {
			return txs[i].json(&b.header, int(i)) //nolint:gosec // below the length
		}
		return nil
	})
}

func receipts(q *asking) (any, error) {
	return inside(q, func(b *block, txs []sent) any {
		l := make(web.A, 0, len(txs))
		for i := range txs {
			l = append(l, receipt(&b.header, txs, i))
		}
		return l
	})
}

func lookup(q *asking, show func(t *sent, h *header, i int) any) (any, error) {
	h, _ := q.a[0].(hash)
	txs, b, i, err := q.seen(h)
	if err != nil || i < 0 || len(txs) == 0 {
		return nil, err
	}
	if b == nil {
		return show(&txs[0], nil, 0), nil
	}
	return show(&txs[i], &b.header, i), nil
}

func rawByHash(q *asking) (any, error) {
	x, err := lookup(q, func(t *sent, _ *header, _ int) any { return coin.Hex(t.Raw()) })
	if x == nil && err == nil {
		x = "0x"
	}
	return x, err
}

func trace(q *asking) (any, error) {
	h, _ := q.a[0].(hash)
	txs, b, i, err := q.seen(h)
	if err != nil {
		return nil, err
	}
	if b == nil || i < 0 {
		return nil, fault("transaction not found")
	}
	return traced(q, 1, &txs[i], nil)
}

// traced is what a tracer says of a call that did nothing inside. Which one is in the options.
func traced(q *asking, i int, t *sent, m *message) (any, error) {
	var o struct{ Tracer string }
	if raw, ok := q.a[i].(json.RawMessage); ok {
		_ = json.Unmarshal(raw, &o)
	}
	var out []byte
	if t == nil {
		var err error
		if out, err = q.call(m, q.head); err != nil {
			return nil, err
		}
		n, _ := q.gas(m)
		v := m.Value
		if v == nil {
			v = new(big.Int)
		}
		t = &sent{Tx: coin.Tx{To: m.To, Data: m.Data, Value: v, Gas: 50_000_000}, from: or(m.From), used: n}
	}
	switch o.Tracer {
	case "":
		return web.O{"gas", t.used, "failed", t.failed, "returnValue", coin.Hex(out), "structLogs", web.A{}}, nil
	case "callTracer":
		r := web.O{"from", t.from.Hex(), "gas", quantity(t.Gas), "gasUsed", quantity(t.used), "to", or0(t.To), "input", coin.Hex(t.Data)}
		if len(out) > 0 {
			r = append(r, "output", coin.Hex(out))
		}
		if t.failed {
			r = append(r, "error", "execution reverted")
		}
		return append(r, "value", amount(t.Value), "type", "CALL"), nil
	}
	return nil, fault("ReferenceError: " + event.Cut(o.Tracer, 200) + " is not defined at <eval>:1:2(0)")
}

// code is what stands behind an address. That of the contracts which everybody uses begins as theirs does.
func (e *ether) code(a coin.Address) []byte {
	head, size := "", 0
	switch {
	case a == usdt:
		head, size = "606060405260043610610196576000357c0100000000000000000000000000000000000000000000000000000000900463ffffffff16806306fdde031461019b", 11075
	case a == usdc:
		head, size = "60806040526004361061006d576000357c0100000000000000000000000000000000000000000000000000000000900463ffffffff1680633659cfe614610077", 2186
	case a == weth:
		head, size = "6060604052600436106100af576000357c0100000000000000000000000000000000000000000000000000000000900463ffffffff16806306fdde03146100b9", 3124
	case a == dai:
		head, size = "608060405234801561001057600080fd5b50600436106101425760003560e01c80637ecebe00116100b8578063a9059cbb1161007c578063a9059cbb14610689", 7904
	case a == multicall:
		head, size = "6080604052600436106100f35760003560e01c80634d2301cc1161008a578063a8b0574e11610059578063a8b0574e1461025a578063bce38bd714610275578063", 3808
	case contains(routers, a):
		head, size = "608060405260043610", 18_000
	default:
		return nil
	}
	b, _ := hex.DecodeString(head[:len(head)/2*2])
	for i := uint64(0); len(b) < size; i++ {
		b = append(b, e.noiseBytes("code/"+a.Hex(), i)...)
	}
	return b[:size]
}

// blobFee is the price of a blob's gas (EIP-4844).
func blobFee(excess uint64) uint64 {
	n, d := new(big.Int).SetUint64(excess), big.NewInt(11684671)
	out, term := new(big.Int), new(big.Int).Set(d)
	for i := int64(1); term.Sign() > 0; i++ {
		out.Add(out, term)
		term.Mul(term, n).Div(term, new(big.Int).Mul(d, big.NewInt(i)))
	}
	return out.Div(out, d).Uint64()
}

func feeHistory(q *asking) (any, error) {
	var count uint64
	raw, _ := q.a[0].(json.RawMessage)
	s := strings.Trim(string(raw), `"`)
	if _, err := fmt.Sscanf(s, pick(strings.HasPrefix(s, "0x"), "0x%x", "%d"), &count); err != nil {
		return nil, wrong("invalid argument 0: invalid hex or decimal integer " + web.Go.JSON(event.Cut(s, 100)))
	}
	n, ok, err := q.at(1)
	if err != nil {
		return nil, err
	}
	if !ok || n > q.head+1 {
		return nil, fault(fmt.Sprintf("request beyond head block: requested %d, head %d", n, q.head))
	}
	var percent []float64
	if raw, ok := q.a[2].(json.RawMessage); ok && json.Unmarshal(raw, &percent) != nil {
		return nil, wrong("invalid argument 2: json: cannot unmarshal " + jsonKind(raw) + " into Go value of type []float64")
	}
	if len(percent) > 100 {
		return nil, fault("invalid reward percentile: over the query limit 100")
	}
	for i, x := range percent {
		if x < 0 || x > 100 {
			return nil, fault(fmt.Sprintf("invalid reward percentile: %f", x))
		}
		if i > 0 && x <= percent[i-1] {
			return nil, fault(fmt.Sprintf("invalid reward percentile: #%d:%f >= #%d:%f", i-1, percent[i-1], i, x))
		}
	}
	if n = min(n, q.head); count == 0 || n < merge {
		return web.O{"oldestBlock", "0x0", "gasUsedRatio", nil}, nil
	}
	count = min(count, 1024, n-merge)
	first := n - count + 1
	if err := q.reach(first); err != nil {
		return nil, err
	}
	rewards, fees, ratio, blob, blobRatio := web.A{}, web.A{}, web.A{}, web.A{}, web.A{}
	for i := first; i <= n; i++ {
		h := q.g.e.header(i)
		var r web.A
		for _, x := range percent {
			r = append(r, quantity(uint64(1e4+x*x*x*float64(200+q.g.e.n("reward", i, 900))))) //nolint:gosec // positive
		}
		rewards = append(rewards, r)
		fees = append(fees, quantity(h.fee))
		ratio = append(ratio, float64(h.gas)/gasLimit)
		blob, blobRatio = append(blob, quantity(blobFee(h.excess))), append(blobRatio, 0)
	}
	last := q.g.e.header(n)
	o := web.O{"oldestBlock", quantity(first)}
	if len(percent) > 0 {
		o = append(o, "reward", rewards)
	}
	return append(o, "baseFeePerGas", append(fees, quantity(next(last.fee, last.gas))), "gasUsedRatio", ratio, "baseFeePerBlobGas", append(blob, quantity(blobFee(last.excess))), "blobGasUsedRatio", blobRatio), nil
}

func capabilities(q *asking) (any, error) {
	h := q.g.e.hashOf(q.head)
	state := quantity(q.head - 127)
	window := func(oldest string, n uint64) web.O {
		return web.O{"disabled", false, "oldestBlock", oldest, "deleteStrategy", web.O{"type", "window", "retentionBlocks", quantity(n)}}
	}
	indexed := quantity(q.head - 2_350_000)
	return web.O{"head", web.O{"number", quantity(q.head), "hash", h.String()}, "state", window(state, 128), "tx", window(indexed, 2_350_000), "logs", window(indexed, 2_350_000),
		"receipts", web.O{"disabled", false, "oldestBlock", quantity(merge)}, "blocks", web.O{"disabled", false, "oldestBlock", quantity(merge)}, "stateproofs", window(state, 128)}, nil
}

// ethConfig is EIP-7910: the fork that the chain is on, and the one that comes.
func ethConfig(*asking) (any, error) {
	contracts := web.O{"BLAKE2F", 9, "BLS12_G1ADD", 11, "BLS12_G1MSM", 12, "BLS12_G2ADD", 13, "BLS12_G2MSM", 14, "BLS12_MAP_FP2_TO_G2", 17, "BLS12_MAP_FP_TO_G1", 16, "BLS12_PAIRING_CHECK", 15, "BN254_ADD", 6, "BN254_MUL", 7, "BN254_PAIRING", 8, "ECREC", 1, "ID", 4, "KZG_POINT_EVALUATION", 10, "MODEXP", 5, "P256VERIFY", 256, "RIPEMD160", 3, "SHA256", 2}
	for i := 1; i < len(contracts); i += 2 {
		contracts[i] = fmt.Sprintf("0x%040x", contracts[i])
	}
	system := web.O{"BEACON_ROOTS_ADDRESS", "0x000f3df6d732807ef1319fb7b8bb8522d0beac02", "CONSOLIDATION_REQUEST_PREDEPLOY_ADDRESS", "0x0000bbddc7ce488642fb579f8b00f3a590007251", "DEPOSIT_CONTRACT_ADDRESS", "0x00000000219ab540356cbb839cbe05303d7705fa", "HISTORY_STORAGE_ADDRESS", "0x0000f90827f1c53a10cb7a02335b175320002935", "WITHDRAWAL_REQUEST_PREDEPLOY_ADDRESS", "0x00000961ef480eb55e80d19ad83579a64c007002"}
	of := func(at uint64) web.O {
		return web.O{"activationTime", at, "blobSchedule", blobs(14, 21, 11684671), "chainId", "0x1", "forkId", forkID(at), "precompiles", contracts, "systemContracts", system}
	}
	return web.O{"current", of(bpo2), "next", of(amsterdam), "last", of(amsterdam)}, nil
}

// logs searches the blocks that the criteria name.
func (q *asking) logs(c *criteria) (any, error) {
	from, to := q.head, q.head
	q.a = []any{nil, nil}
	if c.block != nil {
		q.a[0] = place{hash: c.block}
		n, ok, _ := q.at(0)
		if !ok {
			return nil, fault("unknown block")
		}
		from, to = n, n
	} else {
		var err error
		if c.from != nil {
			q.a[0] = *c.from
			if from, _, err = q.at(0); err != nil {
				return nil, err
			}
		}
		if c.to != nil {
			q.a[1] = *c.to
			if to, _, err = q.at(1); err != nil {
				return nil, err
			}
		}
		if from == 0 {
			return nil, &trouble{code: 4444, text: "pruned history unavailable"}
		}
		if from > to {
			return nil, wrong("invalid block range params")
		}
		to = min(to, q.head)
	}
	return q.search(c, from, to)
}

func (q *asking) search(c *criteria, from, to uint64) (web.A, error) {
	l := web.A{}
	if from > to {
		return l, nil
	}
	// Of an address that no block has anything of, the filter says so without looking.
	likely := len(c.at) == 0
	for _, a := range c.at {
		likely = likely || a == usdt || a == usdc || a == weth
	}
	if to-from >= maxLogs && likely {
		return nil, fault(fmt.Sprintf("exceed maximum block range: %d", maxLogs))
	}
	for n := from; n <= to && likely; n++ {
		b, err := q.block(n)
		if err != nil {
			return nil, err
		}
		first := 0
		txs := q.p.in(b)
		for i := range txs {
			for k := range txs[i].logs {
				if c.wants(&txs[i].logs[k]) {
					l = append(l, txs[i].noteJSON(&b.header, i, k, first))
				}
			}
			first += len(txs[i].logs)
		}
		if len(l) > 20_000 {
			return nil, &trouble{code: -32003, text: "response too large"}
		}
	}
	return l, nil
}

func (q *asking) watch(f filter) (any, error) {
	for k, x := range q.p.filters {
		if q.now.Sub(x.used) > keepsFor || len(q.p.filters) >= maxFilters {
			q.p.unwatch(k)
		}
	}
	if !q.p.q.Add(f.crit.size()) {
		return nil, fault("too many filters")
	}
	f.from, f.used = q.head+1, q.now
	id := "0x" + web.RandomHex(16)
	q.p.filters[id] = &f
	return id, nil
}

func (p *purse) unwatch(id string) bool {
	f := p.filters[id]
	if f != nil {
		p.q.Add(-f.crit.size())
		delete(p.filters, id)
	}
	return f != nil
}

func changes(q *asking) (any, error) {
	f := q.p.filters[q.text(0)]
	if f == nil || q.now.Sub(f.used) > keepsFor {
		return nil, fault(noFilter)
	}
	since := f.used
	f.used = q.now
	switch f.kind {
	case "log":
		from := f.from
		f.from = q.head + 1
		return q.search(&f.crit, from, q.head)
	case "block":
		l := web.A{}
		for ; f.from <= q.head; f.from++ {
			l = append(l, q.g.e.hashOf(f.from).String())
		}
		return l, nil
	}
	l := web.A{}
	arrived, err := q.arrived(since, q.now)
	for _, t := range arrived {
		l = append(l, t.hash.String())
	}
	return l, err
}

// arrived are the transactions that came into the pool in a time of at most a minute: those of the blocks after it, each
// up to twelve seconds before its block.
func (q *asking) arrived(since, now time.Time) (l []*sent, err error) {
	if now.Sub(since) > time.Minute {
		since = now.Add(-time.Minute)
	}
	for n := q.g.e.at(since) + 1; n <= q.g.e.at(now)+2; n++ {
		b, err := q.block(n)
		if err != nil {
			return nil, err
		}
		end := time.Unix(int64(q.g.e.time(n)), 0) //nolint:gosec // of this century
		for i := range b.txs {
			at := end.Add(-time.Duration(q.g.e.n("arrived", b.txs[i].Nonce^n<<20^uint64(i)<<44, 12_000)) * time.Millisecond) //nolint:gosec // small
			if at.After(since) && !at.After(now) {
				l = append(l, &b.txs[i])
			}
		}
	}
	return l, nil
}
