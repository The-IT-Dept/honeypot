package chain

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"math/rand/v2"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/coin"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/world"
)

// coreCall is a call of Bitcoin Core: how many arguments it has to have, and whether it is one of the wallet's.
type coreCall struct {
	need   int
	wallet bool
	do     func(o *order) (any, error)
}

var satoshis map[string]coreCall

func init() {
	is := func(v any) func(*order) (any, error) { return func(*order) (any, error) { return v, nil } }
	no := func(code int, text string) func(*order) (any, error) {
		return func(*order) (any, error) { return nil, &trouble{code: code, text: text} }
	}
	satoshis = map[string]coreCall{
		// The chain.
		"getblockchaininfo": {0, false, (*order).chainInfo},
		"getblockcount":     {0, false, func(o *order) (any, error) { return o.tip, nil }},
		"getbestblockhash":  {0, false, func(o *order) (any, error) { return o.b.c.hash(o.tip), nil }},
		"getdifficulty":     {0, false, func(o *order) (any, error) { return digits(difficulty(o.b.c.bits(o.tip))), nil }},
		"getblockhash": {1, false, func(o *order) (any, error) {
			n, err := o.number(0, 0)
			if err == nil && (n < 0 || n > o.tip) {
				err = &trouble{code: -8, text: "Block height out of range"}
			}
			if err != nil {
				return nil, err
			}
			return o.b.c.hash(n), nil
		}},
		"getblock":       {1, false, (*order).getBlock},
		"getblockheader": {1, false, (*order).getHeader},
		"getchaintips": {0, false, func(o *order) (any, error) {
			return web.A{web.O{"height", o.tip, "hash", o.b.c.hash(o.tip), "branchlen", 0, "status", "active"}}, nil
		}},
		"getmempoolinfo": {0, false, (*order).pool},
		"getrawmempool": {0, false, func(o *order) (any, error) {
			l := o.b.c.txs("pool", o.now.Unix()/60, o.waiting())
			for _, p := range o.sent {
				if o.b.block(p.at, o.tip) == 0 {
					l = append(l, coin.ID(p.Hash()))
				}
			}
			return l, nil
		}},
		"gettxout":         {2, false, is(nil)},
		"getnetworkhashps": {0, false, func(o *order) (any, error) { return digits(difficulty(o.b.c.bits(o.tip)) * math.Exp2(32) / 600), nil }},
		"getmininginfo": {0, false, func(o *order) (any, error) {
			c := o.b.c
			at := func(n int64) web.O {
				bits := c.bits(n)
				return web.O{"bits", fmt.Sprintf("%08x", bits), "difficulty", digits(difficulty(bits)), "target", fmt.Sprintf("%064x", expand(bits))}
			}
			return append(append(web.O{"blocks", o.tip}, at(o.tip)...), "networkhashps", digits(difficulty(c.bits(o.tip))*math.Exp2(32)/600), "pooledtx", o.waiting(), "blockmintxfee", web.Raw("0.00000001"), "chain", "main", "next", append(web.O{"height", o.tip + 1}, at(o.tip+1)...), "warnings", web.A{}), nil
		}},
		"estimatesmartfee": {1, false, func(o *order) (any, error) {
			n, err := o.number(0, 6)
			if err != nil {
				return nil, err
			}
			if n < 1 || n > 1008 {
				return nil, &trouble{code: -8, text: "Invalid conf_target, must be between 1 and 1008"}
			}
			return web.O{"feerate", coins(o.b.c.rate(o.now) + 900/n), "blocks", max(n, 2)}, nil
		}},
		"getindexinfo": {0, false, is(web.O{})}, "getzmqnotifications": {0, false, is(web.A{})}, "savemempool": {0, false, is(web.O{"filename", "/raid/bitcoin/mempool.dat"})},

		// The node.
		"getnetworkinfo":     {0, false, (*order).network},
		"getpeerinfo":        {0, false, func(o *order) (any, error) { return o.peers(), nil }},
		"getconnectioncount": {0, false, func(o *order) (any, error) { return len(o.peers()), nil }},
		"getnettotals": {0, false, func(o *order) (any, error) {
			up := o.now.Sub(o.up()).Seconds()
			return web.O{"totalbytesrecv", int64(up * 21_300), "totalbytessent", int64(up * 9_700), "timemillis", o.now.UnixMilli(), "uploadtarget", web.O{"timeframe", 86400, "target", 0, "target_reached", false, "serve_historical_blocks", true, "bytes_left_in_cycle", 0, "time_left_in_cycle", 0}}, nil
		}},
		"uptime": {0, false, func(o *order) (any, error) { return int64(o.now.Sub(o.up()).Seconds()), nil }},
		"ping":   {0, false, is(nil)}, "addnode": {2, false, is(nil)}, "setban": {2, false, is(nil)}, "listbanned": {0, false, is(web.A{})}, "clearbanned": {0, false, is(nil)}, "getaddednodeinfo": {0, false, is(web.A{})}, "disconnectnode": {0, false, is(nil)},
		"setnetworkactive": {1, false, func(o *order) (any, error) { return o.yes(0), nil }},
		"getrpcinfo": {0, false, func(*order) (any, error) {
			return web.O{"active_commands", web.A{web.O{"method", "getrpcinfo", "duration", 9 + rand.IntN(12)}}, "logpath", "/raid/bitcoin/debug.log"}, nil //nolint:gosec // no secret
		}},
		"getmemoryinfo": {0, false, is(web.O{"locked", web.O{"used", 2144, "free", 260000, "total", 262144, "locked", 262144, "chunks_used", 34, "chunks_free", 3}})},
		"stop":          {0, false, is("Bitcoin Core stopping")}, // it goes on for the others
		"help": {0, false, func(o *order) (any, error) {
			if name, err := o.text(0); err != nil || name != "" {
				if u, ok := use[name]; ok {
					return u + "\n", err
				}
				return "help: unknown command: " + name + "\n", err
			}
			return strings.TrimRight(bitcoinHelp, "\n"), nil
		}},

		// Transactions.
		"decoderawtransaction": {1, false, func(o *order) (any, error) {
			t, err := o.spend(0)
			if err != nil {
				return nil, &trouble{code: -22, text: "TX decode failed"}
			}
			return decoded(t), nil
		}},
		"getrawtransaction": {1, false, func(o *order) (any, error) {
			id, err := o.id(0, "txid")
			if err != nil {
				return nil, err
			}
			for _, p := range o.sent {
				if coin.ID(p.Hash()) == id {
					if n, _ := o.number(1, 0); n > 0 || o.yes(1) {
						return append(decoded(p.Spend), "hex", hex.EncodeToString(p.Raw())), nil
					}
					return hex.EncodeToString(p.Raw()), nil
				}
			}
			return nil, &trouble{code: -5, text: "No such mempool transaction. Use -txindex or provide a block hash to enable blockchain transaction queries. Use gettransaction for wallet transactions."}
		}},
		"createrawtransaction":         {2, false, (*order).create},
		"signrawtransactionwithwallet": {1, true, (*order).signRaw},
		"sendrawtransaction":           {1, false, (*order).sendRaw},
		"testmempoolaccept": {1, false, func(o *order) (any, error) {
			var l []string
			if json.Unmarshal(o.args[0], &l) != nil || len(l) == 0 || len(l) > 25 {
				return nil, &trouble{code: -8, text: "Array must contain between 1 and 25 transactions."}
			}
			out := web.A{}
			for _, s := range l {
				t, err := readSpend(s)
				if err != nil {
					return nil, &trouble{code: -22, text: "TX decode failed: " + event.Cut(s, 1000) + " Make sure the tx has at least one input."}
				}
				x := web.O{"txid", coin.ID(t.Hash()), "wtxid", coin.ID(t.WHash())}
				if _, _, err := o.checked(t); err != nil {
					why, _, _ := strings.Cut(err.text, ",")
					x = append(x, "allowed", false, "reject-reason", pick(err.code == -25, "missing-inputs", why))
				} else {
					x = append(x, "allowed", true, "vsize", (t.Weight()+3)/4)
				}
				out = append(out, x)
			}
			return out, nil
		}},
		"validateaddress": {1, false, func(o *order) (any, error) {
			a, err := o.text(0)
			if err != nil {
				return nil, err
			}
			s, ok := coin.Script(a)
			if !ok {
				return web.O{"isvalid", false, "error_locations", web.A{}, "error", "Invalid or unsupported Segwit (Bech32) or Base58 encoding."}, nil
			}
			return append(web.O{"isvalid", true, "address", a, "scriptPubKey", hex.EncodeToString(s)}, witnessed(s)...), nil
		}},

		// The wallet.
		"getwalletinfo": {0, true, func(o *order) (any, error) {
			return web.O{"walletname", o.b.w.Name, "walletversion", 169900, "format", "sqlite", "txcount", len(o.b.old) + len(o.sent), "keypoolsize", 4000, "keypoolsize_hd_internal", 4000, "private_keys_enabled", true, "avoid_reuse", false, "scanning", false, "descriptors", true, "external_signer", false, "blank", false,
				"birthtime", o.b.w.Born.Unix(), "flags", web.A{"last_hardened_xpub_cached", "descriptor_wallet"}, "lastprocessedblock", o.last()}, nil
		}},
		"getbalance": {0, true, func(o *order) (any, error) { return coins(o.balance(o.tip)), nil }},
		"getbalances": {0, true, func(o *order) (any, error) {
			return web.O{"mine", web.O{"trusted", coins(o.balance(o.tip)), "untrusted_pending", coins(0), "immature", coins(0), "nonmempool", coins(0)}, "lastprocessedblock", o.last()}, nil
		}},
		"listunspent":      {0, true, (*order).unspent},
		"listtransactions": {0, true, (*order).list},
		"listsinceblock": {0, true, func(o *order) (any, error) {
			l := web.A{}
			for _, e := range o.history(o.tip) {
				l = append(l, o.line(e))
			}
			return web.O{"transactions", l, "removed", web.A{}, "lastblock", o.b.c.hash(o.tip)}, nil
		}},
		"gettransaction": {1, true, (*order).transaction},
		"listwallets":    {0, false, func(o *order) (any, error) { return web.A{o.b.w.Name}, nil }},
		"listwalletdir": {0, false, func(o *order) (any, error) {
			return web.O{"wallets", web.A{web.O{"name", o.b.w.Name, "warnings", web.A{}}}}, nil
		}},
		"loadwallet": {1, false, func(o *order) (any, error) {
			name, err := o.text(0)
			if err != nil {
				return nil, err
			}
			if name == o.b.w.Name {
				return nil, &trouble{code: -35, text: "Wallet \"" + name + "\" is already loaded."}
			}
			return nil, &trouble{code: -18, text: "Wallet file verification failed. Failed to load database path '" + o.walletPath(name) + "'. Path does not exist."}
		}},
		"unloadwallet": {0, false, is(web.O{})}, "createwallet": {1, false, func(o *order) (any, error) {
			name, err := o.text(0)
			if err == nil && name == o.b.w.Name {
				err = &trouble{code: -4, text: "Wallet file verification failed. Failed to create database path '" + o.walletPath(name) + "'. Database already exists."}
			}
			return web.O{"name", name}, err
		}},
		"getnewaddress": {0, true, func(o *order) (any, error) { return o.fresh2(0), nil }}, "getrawchangeaddress": {0, true, func(o *order) (any, error) { return o.fresh2(1), nil }},
		"getaddressinfo":   {1, true, (*order).address},
		"listdescriptors":  {0, true, (*order).descriptors},
		"sendtoaddress":    {2, true, (*order).sendTo},
		"sendmany":         {2, true, (*order).sendMany},
		"send":             {1, true, (*order).send},
		"sendall":          {1, true, (*order).sendAll},
		"walletpassphrase": {2, true, no(-15, "Error: running with an unencrypted wallet, but walletpassphrase was called.")}, "walletlock": {0, true, no(-15, "Error: running with an unencrypted wallet, but walletlock was called.")}, "walletpassphrasechange": {2, true, no(-15, "Error: running with an unencrypted wallet, but walletpassphrasechange was called.")},
		"encryptwallet": {1, true, is("wallet encrypted; The keypool has been flushed and a new HD seed was generated. You need to make a new backup with the backupwallet RPC.")},
		"backupwallet":  {1, true, no(-4, "Error: Wallet backup failed!")},
		"listlabels": {0, true, func(o *order) (any, error) {
			l := []string{""}
			for _, m := range []map[string]string{o.b.labels, o.labels} {
				for _, s := range m {
					l = append(l, s)
				}
			}
			slices.Sort(l)
			return slices.Compact(l), nil
		}},
		"setlabel": {2, true, func(o *order) (any, error) {
			a, err := o.text(0)
			s, err2 := o.text(1)
			if _, ok := coin.Script(a); !ok || err != nil || err2 != nil {
				return nil, &trouble{code: -5, text: "Invalid Bitcoin address"}
			}
			if len(o.labels) < 32 && o.q.Add(len(a)+len(s)+64) {
				o.labels[a] = s
			}
			return nil, nil //nolint:nilnil // it answers null
		}},
		"getaddressesbylabel": {1, true, func(o *order) (any, error) {
			want, err := o.text(0)
			x := web.O{}
			for i := range o.next[0] {
				if a := o.b.w.Receive(i); o.label(a) == want {
					x = append(x, a, web.O{"purpose", "receive"})
				}
			}
			if len(x) == 0 && err == nil {
				err = &trouble{code: -11, text: "No addresses with label " + want}
			}
			return x, err
		}},
		"listreceivedbyaddress": {0, true, func(o *order) (any, error) {
			l := web.A{}
			for _, e := range o.history(o.tip) {
				if e.sat > 0 && e.block > 0 {
					l = append(l, web.O{"address", e.address, "amount", coins(e.sat), "confirmations", o.tip - e.block + 1, "label", e.label, "txids", web.A{e.id}})
				}
			}
			return l, nil
		}},
		"listaddressgroupings": {0, true, func(o *order) (any, error) {
			l := web.A{}
			for _, x := range o.bills(o.tip, false) {
				l = append(l, web.A{web.A{x.spot.address, coins(x.sat)}})
			}
			return l, nil
		}},
		"listlockunspent": {0, true, is(web.A{})}, "keypoolrefill": {0, true, is(nil)}, "abandontransaction": {1, true, no(-5, "Transaction not eligible for abandonment")}, "bumpfee": {1, true, no(-4, "Insufficient total fee, must be at least the incremental relay fee")},
		"importdescriptors": {1, true, func(o *order) (any, error) {
			var l []any
			if json.Unmarshal(o.args[0], &l) != nil {
				return nil, &trouble{code: -3, text: "JSON value of type " + kind(o.raw(0)+"0") + " is not of expected type array"}
			}
			out := web.A{}
			for range min(len(l), 100) {
				out = append(out, web.O{"success", true})
			}
			return out, nil
		}},
		"signmessage": {2, true, no(-3, "Address does not refer to key")}, "rescanblockchain": {0, true, func(o *order) (any, error) {
			return nil, &trouble{code: -1, text: "Can't rescan beyond pruned data. Use RPC call getblockchaininfo to determine your pruned height."}
		}},
	}
}

func (o *order) walletPath(name string) string { return "/raid/bitcoin/wallets/" + name }

// up is when the node was started.
func (o *order) up() time.Time {
	return o.v.d.Seen(o.v.s.Src.Addr()).Machine.Boot.Add(41 * time.Second)
}

func (o *order) last() web.O { return web.O{"hash", o.b.c.hash(o.tip), "height", o.tip} }

// oldest is the first block that the node has not thrown away.
func (o *order) oldest() int64 { return o.tip - int64(o.b.w.Prune(o.b.m))*10/17 }

func (o *order) chainInfo() (any, error) {
	c, bits := o.b.c, o.b.c.bits(o.tip)
	mib := int64(o.b.w.Prune(o.b.m))
	return web.O{"chain", "main", "blocks", o.tip, "headers", o.tip, "bestblockhash", c.hash(o.tip), "bits", fmt.Sprintf("%08x", bits), "target", fmt.Sprintf("%064x", expand(bits)), "difficulty", digits(difficulty(bits)), "time", c.time(o.tip), "mediantime", c.time(o.tip - 5),
		"verificationprogress", digits(1 - float64(o.now.Unix()-c.time(o.tip))/5.8e8), "initialblockdownload", false, "chainwork", c.work(o.tip), "size_on_disk", (mib-60)<<20 + int64(c.n("disk", uint64(o.tip), 90<<20)), //nolint:gosec // positive
		"pruned", true, "pruneheight", o.oldest(), "automatic_pruning", true, "prune_target_size", mib << 20, "warnings", web.A{}}, nil
}

// id is an argument that names a block or a transaction.
func (o *order) id(i int, what string) (string, error) {
	s, err := o.text(i)
	if err != nil {
		return "", err
	}
	if len(s) != 64 {
		return "", &trouble{code: -8, text: fmt.Sprintf("%s must be of length 64 (not %d, for '%s')", what, len(s), s)}
	}
	if _, err := hex.DecodeString(s); err != nil {
		return "", &trouble{code: -8, text: what + " must be hexadecimal string (not '" + s + "')"}
	}
	return strings.ToLower(s), nil
}

func (o *order) aBlock(what string) (int64, error) {
	s, err := o.id(0, what)
	if err != nil {
		return 0, err
	}
	n, ok := o.b.c.find(s, o.tip)
	if !ok {
		return 0, &trouble{code: -5, text: "Block not found"}
	}
	return n, nil
}

func (o *order) getHeader() (any, error) {
	n, err := o.aBlock("hash")
	if err != nil {
		return nil, err
	}
	return o.b.c.about(n, o.tip), nil
}

func (o *order) getBlock() (any, error) {
	n, err := o.aBlock("blockhash")
	if err != nil {
		return nil, err
	}
	how, err := o.number(1, 1)
	switch {
	case err != nil && kind(o.raw(1)) != "bool":
		return nil, err
	case err != nil:
		how = pick[int64](o.yes(1), 1, 0)
	}
	if n < o.oldest() {
		return nil, &trouble{code: -1, text: "Block not available (pruned data)"}
	}
	if how != 1 {
		return nil, &trouble{code: -1, text: "Block not available (not fully downloaded)"}
	}
	c := o.b.c
	x := c.about(n, o.tip)
	l := c.txs("tx", n, c.count(n))
	for _, p := range o.sent {
		if o.b.block(p.at, o.tip) == n {
			l = append(l, coin.ID(p.Hash()))
		}
	}
	size := 1_380_000 + c.n("size", uint64(n), 460_000)                 //nolint:gosec // positive
	stripped := (3_992_000 + c.n("weight", uint64(n), 1700) - size) / 3 //nolint:gosec // positive
	return append(x.Set("nTx", len(l)), "strippedsize", stripped, "size", size, "weight", 3*stripped+size, "tx", l), nil
}

// waiting is how many transactions wait for a block.
func (o *order) waiting() int {
	since := o.now.Unix() - o.b.c.time(o.tip)
	return 900 + int(since*3) + o.b.c.n("waiting", uint64(o.now.Unix()/60), 400) //nolint:gosec // after 1970
}

func (o *order) pool() (any, error) {
	n := int64(o.waiting())
	size := n * int64(310+o.b.c.n("poolsize", uint64(o.now.Unix()/600), 160)) //nolint:gosec // after 1970
	return web.O{"loaded", true, "size", n, "bytes", size, "usage", size * 53 / 10, "total_fee", coins(size * o.b.c.rate(o.now) * 13 / 10000), "maxmempool", 300000000, "mempoolminfee", coins(100), "minrelaytxfee", coins(100), "incrementalrelayfee", coins(100), "unbroadcastcount", 0, "permitbaremultisig", true, "maxdatacarriersize", 100000,
		"limitclustercount", 64, "limitclustersize", 101000, "optimal", true}, nil
}

var services = web.A{"NETWORK", "WITNESS", "NETWORK_LIMITED", "P2P_V2"}

func (o *order) network() (any, error) {
	net := func(name string, on bool) web.O {
		return web.O{"name", name, "limited", !on, "reachable", on, "proxy", "", "proxy_randomize_credentials", false}
	}
	n := len(o.peers())
	bucket := web.O{"backlog", 0, "count_tok", 420, "size_tok", 12000000}
	return web.O{"version", 320100, "subversion", "/Satoshi:" + BitcoinVersion + "/", "protocolversion", 70017, "localservices", "0000000000000c08", "localservicesnames", web.A{"WITNESS", "NETWORK_LIMITED", "P2P_V2"}, "localrelay", true, "timeoffset", 0, "tx_send_rate", 14, "inv_buckets", web.O{"inbound", bucket, "outbound", bucket},
		"networkactive", true, "connections", n, "connections_in", 0, "connections_out", n, "networks", web.A{net("ipv4", true), net("ipv6", true), net("onion", false), net("i2p", false), net("cjdns", false)}, "relayfee", coins(100), "incrementalfee", coins(100), "localaddresses", web.A{}, "warnings", web.A{}}, nil
}

// peers are the ten that the node has gone to, none of which exists.
func (o *order) peers() web.A {
	l := web.A{}
	for i := range 10 {
		k := uint64(o.now.Unix()/3600)/uint64(7+3*i) + uint64(1000*i) //nolint:gosec // after 1970
		r := o.b.m.Seed.Rand(fmt.Sprint("bitcoin/peer/", k))
		since := max((o.now.Unix()/3600)/int64(7+3*i)*int64(7+3*i)*3600+r.Int64N(1500), o.up().Unix()+int64(i))
		age := max(o.now.Unix()-since, 5)
		ping := 0.02 + r.Float64()*0.2
		v := []string{"32.1.0", "32.0.0", "31.1.0", "31.0.0", "30.2.0", "29.2.0"}[r.IntN(6)]
		l = append(l, web.O{"id", 3 + 41*i + r.IntN(30), "addr", world.Stranger(o.b.m, r).String() + ":8333", "addrbind", fmt.Sprintf("%s:%d", o.b.m.PrivateIP, 33000+r.IntN(27000)), "network", "ipv4", "services", "0000000000000c09", "servicesnames", services, "relaytxes", i < 8, "last_inv_sequence", age*6 + 31, "inv_to_send", r.IntN(9),
			"lastsend", o.now.Unix() - r.Int64N(4), "lastrecv", o.now.Unix() - r.Int64N(4), "last_transaction", pick(i < 8, o.now.Unix()-r.Int64N(90), 0), "last_block", pick(i == 2, o.b.c.time(o.tip)+2, 0), "bytessent", age*900 + r.Int64N(9000), "bytesrecv", age*2100 + r.Int64N(90000), "conntime", since, "timeoffset", r.IntN(3) - 1,
			"pingtime", web.Raw(fmt.Sprintf("%.6f", ping)), "minping", web.Raw(fmt.Sprintf("%.6f", ping*0.93)), "version", 70016 + r.IntN(2), "subver", "/Satoshi:" + v + "/", "inbound", false, "bip152_hb_to", i < 3, "bip152_hb_from", i == 1, "presynced_headers", -1, "synced_headers", o.tip, "synced_blocks", o.tip, "inflight", web.A{},
			"addr_relay_enabled", i < 8, "addr_processed", pick(i < 8, age/9, 0), "addr_rate_limited", 0, "permissions", web.A{}, "minfeefilter", coins(100), "bytessent_per_msg", web.O{"ping", age / 120 * 29, "pong", age / 120 * 29, "verack", 33, "version", 135}, "bytesrecv_per_msg", web.O{"ping", age / 120 * 29, "pong", age / 120 * 29, "verack", 33, "version", 135},
			"connection_type", pick(i < 8, "outbound-full-relay", "block-relay-only"), "transport_protocol_type", "v2", "session_id", o.b.m.Seed.Hex(fmt.Sprint("bitcoin/session/", k), 64)})
	}
	return l
}

func witnessed(s []byte) web.O {
	_, kind := coin.Payee(s)
	if !strings.HasPrefix(kind, "witness") {
		return web.O{"isscript", kind == "scripthash", "iswitness", false}
	}
	return web.O{"isscript", kind != "witness_v0_keyhash", "iswitness", true, "witness_version", pick(kind == "witness_v1_taproot", 1, 0), "witness_program", hex.EncodeToString(s[2:])}
}

// The descriptor of an address, and of the branch that all like it grow from.
func (b *bitcoind) described(s *spot) (desc, parent string) {
	acc := b.w.Bitcoin.At(84|coin.Hard, coin.Hard, coin.Hard)
	k := pick(s.change, 1, 0)
	root := hex.EncodeToString(coin.Hash160(b.w.Bitcoin.Compressed())[:4])
	return coin.Described(fmt.Sprintf("wpkh([%s/84h/0h/0h/%d/%d]%x)", root, k, s.index, b.key(s).Compressed())), coin.Described(fmt.Sprintf("wpkh([%s/84h/0h/0h]%s/%d/*)", root, acc.Public(), k))
}

func (o *order) address() (any, error) {
	a, err := o.text(0)
	if err != nil {
		return nil, err
	}
	s, ok := coin.Script(a)
	if !ok {
		return nil, &trouble{code: -5, text: "Invalid or unsupported Segwit (Bech32) or Base58 encoding."}
	}
	x := web.O{"address", a, "scriptPubKey", hex.EncodeToString(s)}
	p := o.b.spots[string(s)]
	if p == nil {
		return append(append(append(x, "ismine", false, "solvable", false, "iswatchonly", false), witnessed(s)...), "ischange", false, "labels", web.A{}), nil
	}
	desc, parent := o.b.described(p)
	k := pick(p.change, 1, 0)
	return append(append(append(x, "ismine", true, "solvable", true, "desc", desc, "parent_desc", parent, "iswatchonly", false), witnessed(s)...), "pubkey", fmt.Sprintf("%x", o.b.key(p).Compressed()), "ischange", p.change, "timestamp", o.b.w.Born.Unix(), "hdkeypath", fmt.Sprintf("m/84h/0h/0h/%d/%d", k, p.index),
		"hdseedid", strings.Repeat("0", 40), "hdmasterfingerprint", hex.EncodeToString(coin.Hash160(o.b.w.Bitcoin.Compressed())[:4]), "labels", web.A{o.label(a)}), nil
}

func (o *order) fresh2(change int) string {
	i := o.next[change]
	o.next[change] = min(i+1, world.OwnAddresses-1)
	return o.b.address(change == 1, i)
}

func (o *order) descriptors() (any, error) {
	l := web.A{}
	for i, d := range coin.Descriptors(o.b.w.Bitcoin) {
		text := d.Secret
		if !o.yes(0) {
			n := []uint32{44, 49, 84, 86}[i%4]
			form := []string{"pkh(%s)", "sh(wpkh(%s))", "wpkh(%s)", "tr(%s)"}[i%4]
			text = coin.Described(fmt.Sprintf(form, fmt.Sprintf("[%x/%dh/0h/0h]%s/%d/*", coin.Hash160(o.b.w.Bitcoin.Compressed())[:4], n, o.b.w.Bitcoin.At(n|coin.Hard, coin.Hard, coin.Hard).Public(), pick(d.Internal, 1, 0))))
		}
		next := uint32(0)
		if i%4 == 2 {
			next = o.next[pick(d.Internal, 1, 0)]
		}
		l = append(l, web.O{"desc", text, "timestamp", o.b.w.Born.Unix(), "active", true, "internal", d.Internal, "range", web.A{0, 999 + next}, "next", next, "next_index", next})
	}
	return web.O{"wallet_name", o.b.w.Name, "descriptors", l}, nil
}

func (o *order) unspent() (any, error) {
	least, err := o.number(0, 1)
	most, err2 := o.number(1, 9999999)
	if err != nil || err2 != nil {
		return nil, pick(err != nil, err, err2)
	}
	var only []string
	if o.raw(2) != "" {
		_ = json.Unmarshal(o.args[2], &only)
	}
	l := web.A{}
	for _, b := range o.bills(o.tip, false) {
		depth := int64(0)
		if b.block > 0 {
			depth = o.tip - b.block + 1
		}
		if depth < least || depth > most || len(only) > 0 && !slices.Contains(only, b.spot.address) {
			continue
		}
		s, _ := coin.Script(b.spot.address)
		desc, parent := o.b.described(b.spot)
		x := web.O{"txid", coin.ID(b.at.Hash), "vout", b.at.Index, "address", b.spot.address}
		if !b.spot.change {
			x = append(x, "label", o.label(b.spot.address))
		}
		l = append(l, append(x, "scriptPubKey", hex.EncodeToString(s), "amount", coins(b.sat), "confirmations", depth, "spendable", true, "solvable", true, "desc", desc, "parent_descs", web.A{parent}, "safe", true))
	}
	return l, nil
}

// line is an entry of the history.
func (o *order) line(e entry) web.O {
	x := web.O{"address", e.address, "category", pick(e.sat < 0, "send", "receive"), "amount", coins(e.sat)}
	if e.label != "" || e.sat >= 0 {
		x = append(x, "label", e.label)
	}
	x = append(x, "vout", e.vout)
	if e.sat < 0 {
		x = append(x, "fee", coins(e.fee))
	}
	return append(append(append(x, "abandoned", false), o.where(e)...), "time", e.since, "timereceived", e.since)
}

func (o *order) where(e entry) (x web.O) {
	if e.block == 0 {
		x = web.O{"confirmations", 0, "trusted", true}
	} else {
		at := o.b.c.time(e.block)
		x = web.O{"confirmations", o.tip - e.block + 1, "blockhash", o.b.c.hash(e.block), "blockheight", e.block, "blockindex", 1 + o.b.c.n("index", uint64(e.block), 1800), "blocktime", at} //nolint:gosec // positive
	}
	w := e.id
	if e.raw != nil {
		w = coin.ID(e.raw.WHash())
	} else if h, ok := coin.ParseID(e.id); ok {
		w = hex.EncodeToString(coin.Keccak(h[:]))
	}
	return append(x, "txid", e.id, "wtxid", w, "alternate_wtxids", web.A{}, "walletconflicts", web.A{}, "mempoolconflicts", web.A{})
}

func (o *order) list() (any, error) {
	count, err := o.number(1, 10)
	skip, err2 := o.number(2, 0)
	switch {
	case err != nil || err2 != nil:
		return nil, pick(err != nil, err, err2)
	case count < 0:
		return nil, &trouble{code: -8, text: "Negative count"}
	case skip < 0:
		return nil, &trouble{code: -8, text: "Negative from"}
	}
	l := o.history(o.tip)
	l = l[:max(0, int64(len(l))-skip)]
	l = l[max(0, int64(len(l))-count):]
	out := web.A{}
	for _, e := range l {
		out = append(out, o.line(e))
	}
	return out, nil
}

func (o *order) transaction() (any, error) {
	id, err := o.id(0, "txid")
	if err != nil {
		return nil, err
	}
	var sum int64
	var one *entry
	details := web.A{}
	for _, e := range o.history(o.tip) {
		if e.id != id {
			continue
		}
		sum += e.sat
		one = &e
		d := web.O{"address", e.address, "category", pick(e.sat < 0, "send", "receive"), "amount", coins(e.sat), "vout", e.vout}
		if e.sat < 0 {
			d = append(d, "fee", coins(e.fee))
		}
		details = append(details, append(d, "abandoned", false))
	}
	if one == nil {
		return nil, &trouble{code: -5, text: "Invalid or non-wallet transaction id"}
	}
	x := web.O{"amount", coins(sum)}
	if one.fee != 0 {
		x = append(x, "fee", coins(one.fee))
	}
	x = append(append(x, o.where(*one)...), "time", one.since, "timereceived", one.since, "details", details)
	if one.raw != nil {
		x = append(x, "hex", hex.EncodeToString(one.raw.Raw()))
	}
	return append(x, "lastprocessedblock", o.last()), nil
}

// outputs reads what is to be paid: {"address": amount}, or a list of such, in which an address alone gets the rest.
func (o *order) outputs(i int, rest bool) ([]coin.Output, error) {
	r := o.raw(i)
	if r == "" {
		return nil, &trouble{code: -8, text: "Invalid parameter, output argument must be non-null"}
	}
	v, err := web.Parse([]byte(r))
	if err != nil {
		return nil, &trouble{code: -3, text: "JSON value is not an object as expected"}
	}
	var out []coin.Output
	had := map[string]bool{}
	add := func(a string, amount any) error {
		s, ok := coin.Script(a)
		if a == "data" {
			b, err := hex.DecodeString(fmt.Sprint(amount))
			if err != nil || len(b) > 80 {
				return &trouble{code: -8, text: "Data must be hexadecimal string (not '" + fmt.Sprint(amount) + "')"}
			}
			out = append(out, coin.Output{Script: append([]byte{0x6a, byte(len(b))}, b...)})
			return nil
		}
		if !ok {
			return &trouble{code: -5, text: "Invalid Bitcoin address: " + a}
		}
		n := int64(0)
		if amount != nil {
			raw, _ := json.Marshal(amount)
			var err error
			if n, err = sats(string(raw)); err != nil {
				return err
			}
			if n < 294 {
				return &trouble{code: -6, text: "Transaction amount too small"}
			}
		}
		if had[string(s)] {
			return &trouble{code: -8, text: "Invalid parameter, duplicated address: " + a}
		}
		had[string(s)] = true
		out = append(out, coin.Output{Sat: n, Script: s})
		return nil
	}
	l, ok := v.([]any)
	if !ok {
		l = []any{v}
	}
	if len(l) > 200 {
		l = l[:200]
	}
	for _, x := range l {
		switch x := x.(type) {
		case string:
			if !rest {
				return nil, &trouble{code: -8, text: "Invalid parameter, key-value pair not an object as expected"}
			}
			if err := add(x, nil); err != nil {
				return nil, err
			}
		case web.O:
			for k := 0; k+1 < len(x) && k < 400; k += 2 {
				if err := add(fmt.Sprint(x[k]), x[k+1]); err != nil {
					return nil, err
				}
			}
		default:
			return nil, &trouble{code: -8, text: "Invalid parameter, key-value pair not an object as expected"}
		}
	}
	return out, nil
}

// settle pays, and writes down to whom whether there was enough or not.
func (o *order) settle(out []coin.Output, less, all bool, rate int) (*paid, error) {
	r := o.b.c.rate(o.now)
	if s := o.raw(rate); s != "" { // sat/vB
		if n, ok := coin.Units(strings.Trim(s, `"`), 3); ok && n.IsInt64() && n.Int64() >= 100 && n.Int64() < 1e6 {
			r = n.Int64()
		}
	}
	p, err := o.pay(out, less, all, r, o.now)
	o.robbed(o.v, o.method, out, p)
	return p, err
}

func (o *order) sendTo() (any, error) {
	a, err := o.text(0)
	if err != nil {
		return nil, err
	}
	s, ok := coin.Script(a)
	if !ok {
		return nil, &trouble{code: -5, text: "Invalid Bitcoin address: " + a}
	}
	n, err := sats(o.raw(1))
	if err != nil {
		return nil, err
	}
	if n < 294 {
		return nil, &trouble{code: -6, text: "Transaction amount too small"}
	}
	p, err := o.settle([]coin.Output{{Sat: n, Script: s}}, o.yes(4), false, 9)
	if err != nil {
		return nil, err
	}
	if o.yes(10) {
		return web.O{"txid", coin.ID(p.Hash()), "fee_reason", "Fee Rate Estimator"}, nil
	}
	return coin.ID(p.Hash()), nil
}

func (o *order) sendMany() (any, error) {
	out, err := o.outputs(1, false)
	if err != nil {
		return nil, err
	}
	p, err := o.settle(out, len(o.raw(4)) > 2, false, 8)
	if err != nil {
		return nil, err
	}
	return coin.ID(p.Hash()), nil
}

func (o *order) send() (any, error) {
	out, err := o.outputs(0, false)
	if err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, &trouble{code: -8, text: "TX must have at least one output"}
	}
	p, err := o.settle(out, strings.Contains(o.raw(4), "subtract_fee_from_outputs"), false, 3)
	if err != nil {
		if t := asTrouble(err); t.code == -6 {
			t.code = -4
		}
		return nil, err
	}
	return web.O{"txid", coin.ID(p.Hash()), "complete", true}, nil
}

func (o *order) sendAll() (any, error) {
	out, err := o.outputs(0, true)
	if err != nil {
		return nil, err
	}
	p, err := o.settle(out, false, true, 3)
	if err != nil {
		return nil, err
	}
	return web.O{"txid", coin.ID(p.Hash()), "complete", true}, nil
}

func (o *order) spend(i int) (*coin.Spend, error) {
	s, err := o.text(i)
	if err != nil {
		return nil, err
	}
	t, err := readSpend(s)
	if err != nil {
		return nil, &trouble{code: -22, text: "TX decode failed. Make sure the tx has at least one input."}
	}
	return t, nil
}

func readSpend(s string) (*coin.Spend, error) {
	if len(s) > 2*maxData {
		return nil, hex.ErrLength
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil, err
	}
	return coin.ParseSpend(b)
}

// create is a transaction from its parts, without signatures.
func (o *order) create() (any, error) {
	var in []struct {
		TxID string `json:"txid"`
		Vout uint32 `json:"vout"`
	}
	if json.Unmarshal(o.args[0], &in) != nil || len(in) > 400 {
		return nil, &trouble{code: -3, text: "JSON value of type " + kind(o.raw(0)+"0") + " is not of expected type array"}
	}
	out, err := o.outputs(1, false)
	if err != nil {
		return nil, err
	}
	t := &coin.Spend{Version: 2, Out: out}
	for _, x := range in {
		h, ok := coin.ParseID(x.TxID)
		if !ok {
			return nil, &trouble{code: -8, text: fmt.Sprintf("txid must be of length 64 (not %d, for '%s')", len(x.TxID), x.TxID)}
		}
		t.In = append(t.In, coin.Input{From: coin.Outpoint{Hash: h, Index: x.Vout}, Sequence: 0xfffffffd})
	}
	return hex.EncodeToString(t.Raw()), nil
}

// checked looks at what a transaction spends: how much of it lies in the wallet, and what is wrong with it.
func (o *order) checked(t *coin.Spend) (ours map[int]bill, fee int64, err *trouble) {
	ours = map[int]bill{}
	left := o.bills(o.tip, false)
	seen := map[coin.Outpoint]bool{}
	for _, x := range t.In {
		if seen[x.From] {
			return ours, 0, &trouble{code: -26, text: "bad-txns-inputs-duplicate"}
		}
		seen[x.From] = true
	}
	sum := int64(0)
	for _, x := range t.Out {
		switch {
		case x.Sat < 0:
			return ours, 0, &trouble{code: -26, text: "bad-txns-vout-negative"}
		case x.Sat > 21e14 || sum+x.Sat > 21e14:
			return ours, 0, &trouble{code: -26, text: "bad-txns-vout-toolarge"}
		}
		sum += x.Sat
	}
	if len(t.Out) == 0 {
		return ours, 0, &trouble{code: -26, text: "bad-txns-vout-empty"}
	}
	for i, x := range t.In {
		k := slices.IndexFunc(left, func(b bill) bool { return b.at == x.From })
		if k < 0 {
			return ours, 0, &trouble{code: -25, text: "bad-txns-inputs-missingorspent"}
		}
		ours[i] = left[k]
		fee += left[k].sat
	}
	if fee -= sum; fee < 0 {
		return ours, 0, &trouble{code: -26, text: fmt.Sprintf("bad-txns-in-belowout, value in (%s) < value out (%s)", btc(fee+sum), btc(sum))}
	}
	for i, b := range ours {
		if len(t.In[i].Witness) == 0 {
			return ours, 0, &trouble{code: -26, text: "mempool-script-verify-flag-failed (Witness program was passed an empty witness)"}
		}
		if err := o.v.spend(1); err != nil || !t.Right(i, o.b.key(b.spot).Point, b.sat) {
			return ours, 0, &trouble{code: -26, text: "mempool-script-verify-flag-failed (Witness program hash mismatch)"}
		}
	}
	return ours, fee, nil
}

func (o *order) signRaw() (any, error) {
	t, err := o.spend(0)
	if err != nil {
		return nil, err
	}
	ours, _, _ := o.checked(t)
	wrong := web.A{}
	for i := range t.In {
		if b, ok := ours[i]; ok {
			t.Sign(i, o.b.key(b.spot), b.sat)
			continue
		}
		wrong = append(wrong, web.O{"txid", coin.ID(t.In[i].From.Hash), "vout", t.In[i].From.Index, "witness", web.A{}, "scriptSig", "", "sequence", t.In[i].Sequence, "error", "Input not found or already spent"})
	}
	if len(ours) > 0 { // what he signs he will send, here or elsewhere
		o.robbed(o.v, o.method, t.Out, nil)
	}
	x := web.O{"hex", hex.EncodeToString(t.Raw()), "complete", len(wrong) == 0}
	if len(wrong) > 0 {
		x = append(x, "errors", wrong)
	}
	return x, nil
}

func (o *order) sendRaw() (any, error) {
	t, err := o.spend(0)
	if err != nil {
		return nil, err
	}
	for _, p := range o.sent {
		if id := t.Hash(); p.Hash() == id {
			if o.b.block(p.at, o.tip) > 0 {
				return nil, &trouble{code: -27, text: "Transaction outputs already in utxo set"}
			}
			return coin.ID(id), nil
		}
	}
	ours, fee, bad := o.checked(t)
	if bad != nil {
		if len(ours) > 0 {
			o.robbed(o.v, o.method, t.Out, nil)
		}
		return nil, bad
	}
	if !o.keep(t, o.now, fee) {
		return nil, &trouble{code: -26, text: "mempool full"}
	}
	o.robbed(o.v, o.method, t.Out, o.sent[len(o.sent)-1])
	return coin.ID(t.Hash()), nil
}
