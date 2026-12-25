package sys

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/coin"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
)

// The clients of the wallets. They ask the nodes of this machine, or of whom else the visitor may reach, and what a
// wallet's file has they read themselves. A thief who finds no node still says where the coins were to go.

func init() {
	for name, run := range map[string]shell.Command{"bitcoin-cli": bitcoinCLI, "bitcoind": bitcoind, "solana": solanaCLI, "solana-keygen": solanaKeygen, "agave-validator": agave, "geth": geth, "cast": cast} {
		add(run, "/usr/local/bin/"+name)
		world.Spare("/usr/local/bin/" + name)
	}
}

// rpcNode is a server that takes JSON-RPC over HTTP.
type rpcNode struct {
	base  string
	lines []string // of the header, besides the usual ones
}

// post sends a body to the node. at is host and port as the clients name them in their errors.
func (n rpcNode) post(ctx context.Context, p *shell.Proc, where, body string) (r reply, at string, e netErr) {
	u, err := url.Parse(n.base + where)
	if err != nil || u.Host == "" {
		return r, n.base, noName
	}
	if u.Path == "" {
		u.Path = "/"
	}
	port, ok := portOf(u.Port())
	if !ok {
		port = pick(u.Scheme == "https", 443, 80)
	}
	at = u.Hostname() + ":" + strconv.Itoa(port)
	ip, e := reach(ctx, p, u.Hostname(), port, 0)
	if e != fine {
		return r, at, e
	}
	c, e := join(ctx, p, ip, port)
	if e != fine {
		return r, at, e
	}
	lines := append([]string{"Host: " + u.Host, "Content-Type: application/json", "Accept: */*", "Content-Length: " + strconv.Itoa(len(body))}, n.lines...)
	r, e = ask(ctx, p, c, request{u: u, host: u.Hostname(), port: port, method: "POST", body: body, lines: lines})
	return r, at, e
}

type rpcFault struct {
	Code    int
	Message string
}

// call asks one thing of the node.
func (n rpcNode) call(ctx context.Context, p *shell.Proc, where, method string, params any) (result json.RawMessage, bad *rpcFault, r reply, at string, e netErr) {
	b, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	if err != nil {
		return nil, &rpcFault{-32700, "parse error"}, r, "", fine
	}
	r, at, e = n.post(ctx, p, where, string(b))
	var a struct {
		Result json.RawMessage
		Error  *rpcFault
	}
	if e == fine {
		_ = json.Unmarshal(r.body, &a)
	}
	return a.Result, a.Error, r, at, e
}

// meant records coins that a visitor tried to send with a program of ours, where no node took the order.
func meant(p *shell.Proc, chain, asset, amount, from, to string) {
	tag(p, "theft")
	record(p, event.Event{Kind: event.Theft, Command: strings.TrimSpace(clip(amount, 80) + " " + asset + " to " + clip(to, 200)), Data: map[string]any{
		"chain": chain, "asset": asset, "amount": clip(amount, 80), "from": from, "to": clip(to, 200), "via": self(p), "sent": false}})
}

// tidy writes JSON as Bitcoin Core does, which breaks the line in an empty list too.
func tidy(raw []byte) string {
	var b bytes.Buffer
	if json.Indent(&b, raw, "", "  ") != nil {
		return string(raw)
	}
	var o strings.Builder
	in, deep := false, 0
	s := b.String()
	for i := 0; i < len(s); i++ {
		c := s[i]
		o.WriteByte(c)
		switch {
		case in && c == '\\' && i+1 < len(s):
			i++
			o.WriteByte(s[i])
		case c == '"':
			in = !in
		case in:
		case c == '[' || c == '{':
			deep++
			if s[i+1] == ']' || s[i+1] == '}' {
				o.WriteString("\n" + strings.Repeat("  ", deep-1))
			}
		case c == ']' || c == '}':
			deep--
		}
	}
	return o.String()
}

const coreText = `Copyright (C) 2009-2026 The Bitcoin Core developers

Please contribute if you find Bitcoin Core useful. Visit
<https://bitcoincore.org/> for further information about the software.
The source code is available from <https://github.com/bitcoin/bitcoin>.

This is experimental software.
Distributed under the MIT software license, see the accompanying file COPYING
or <https://opensource.org/license/MIT>
`

const coreVersion = "v32.1.0"

// coreOptions splits the options of Bitcoin Core's programs, which have one dash or two and their value behind an
// equals sign, from what follows them.
func coreOptions(args []string) (o map[string]string, rest []string) {
	o = map[string]string{}
	for i, a := range args {
		if !strings.HasPrefix(a, "-") || a == "-" {
			return o, args[i:]
		}
		k, v, _ := strings.Cut(strings.TrimLeft(a, "-"), "=")
		o[k] = v
	}
	return o, nil
}

func bitcoind(_ context.Context, p *shell.Proc) int {
	o, _ := coreOptions(p.Args)
	if _, ok := o["version"]; ok {
		put(p, "Bitcoin Core daemon version "+coreVersion+" bitcoind\n"+coreText)
		return 0
	}
	if len(o) > 0 && anyOf(o, "help", "h", "?") {
		put(p, usage(p, "Bitcoin Core daemon version "+coreVersion+" bitcoind\n\nUsage: bitcoind [options]\n"))
		return 0
	}
	warn(p, "Error: Cannot obtain a lock on directory %s. Bitcoin Core is probably already running.", cmpOr(o["datadir"], homeDir(p)+"/.bitcoin"))
	return 1
}

func anyOf(o map[string]string, keys ...string) bool {
	return slices.ContainsFunc(keys, func(k string) bool { _, ok := o[k]; return ok })
}

func homeDir(p *shell.Proc) string { return cmpOr(p.Getenv("HOME"), p.User.Home) }

// Of the commands of a wallet these parameters are JSON, and the others text.
var coreJSON = map[string][]int{
	"sendtoaddress": {2, 5, 6, 7, 9, 10, 11}, "sendmany": {2, 3, 5, 6, 7, 9, 10}, "send": {1, 2, 4, 5}, "sendall": {1, 2, 4, 5}, "getbalance": {2, 3},
	"listtransactions": {2, 3, 4}, "listunspent": {1, 2, 3, 4, 5}, "getblockhash": {1}, "getblock": {2}, "getblockheader": {2}, "getblockstats": {1, 2}, "settxfee": {1}, "estimatesmartfee": {1},
	"getreceivedbyaddress": {2}, "listreceivedbyaddress": {1, 2, 3, 5}, "listdescriptors": {1}, "importdescriptors": {1}, "walletpassphrase": {2}, "createrawtransaction": {1, 2, 3, 4}, "fundrawtransaction": {2, 3},
	"sendrawtransaction": {2, 3}, "signrawtransactionwithwallet": {2}, "getrawtransaction": {2}, "gettransaction": {2, 3}, "createwallet": {2, 3, 5, 6, 7, 8}, "getrawmempool": {1, 2}, "keypoolrefill": {1},
	"lockunspent": {1, 2, 3}, "importprivkey": {3}, "listsinceblock": {2, 3, 4}, "loadwallet": {2}, "generatetoaddress": {1, 3}, "bumpfee": {2}, "psbtbumpfee": {2}, "logging": {1, 2}, "stop": {1}, "getchaintxstats": {1}, "getmempoolentry": {}, "gettxout": {2, 3},
}

// coreNames are the named parameters that are text whatever they look like.
var coreNames = []string{"address", "comment", "comment_to", "wallet_name", "passphrase", "txid", "hexstring", "blockhash", "label", "dummy", "estimate_mode", "change_address", "filename", "privkey", "command", "message", "signature", "assetlabel"}

func bitcoinCLI(ctx context.Context, p *shell.Proc) int {
	o, rest := coreOptions(p.Args)
	known := "conf datadir rpcconnect rpcport rpcuser rpcpassword rpcwallet rpccookiefile rpcwait rpcwaittimeout rpcclienttimeout named getinfo netinfo addrinfo generate version help h ? stdin stdinrpcpass stdinwalletpassphrase testnet testnet4 signet regtest chain color ipcconnect"
	for _, a := range p.Args[:len(p.Args)-len(rest)] {
		if k, _, _ := strings.Cut(strings.TrimLeft(a, "-"), "="); !slices.Contains(strings.Fields(known), k) {
			warn(p, "Error parsing command line arguments: Invalid parameter %s", a)
			return 1
		}
	}
	switch {
	case anyOf(o, "version"):
		put(p, "Bitcoin Core RPC client version "+coreVersion+"\n"+coreText)
		return 0
	case anyOf(o, "help", "h", "?") || len(p.Args) == 0:
		put(p, usage(p, "Bitcoin Core RPC client version "+coreVersion+"\n\nUsage: bitcoin-cli [options] <command> [params]\nor:    bitcoin-cli [options] -named <command> [name=value]...\nor:    bitcoin-cli [options] help\nor:    bitcoin-cli [options] help <command>\n\n\nOptions: -conf=<file> -datadir=<dir> -getinfo -named -netinfo -rpcconnect=<ip> -rpcport=<port> -rpcuser=<user> -rpcpassword=<pw> -rpcwallet=<walletname> -version\n"))
		return 0
	}
	dir := cmpOr(o["datadir"], homeDir(p)+"/.bitcoin")
	conf := vfs.Abs(p.Path(dir), cmpOr(o["conf"], "bitcoin.conf"))
	b, err := p.FS.ReadFile(conf)
	if err != nil && o["conf"] != "" {
		warn(p, "Error reading configuration file: specified config file %q could not be opened.", o["conf"])
		return 1
	}
	for line := range strings.Lines(string(b[:min(len(b), 64<<10)])) {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok && strings.HasPrefix(k, "rpc") && !anyOf(o, k) {
			o[k] = v
		}
	}
	host, port := cmpOr(o["rpcconnect"], "127.0.0.1"), "8332"
	if h, n, ok := strings.Cut(host, ":"); ok && !strings.Contains(n, ":") {
		host, port = h, n
	}
	port = cmpOr(o["rpcport"], port)
	named := anyOf(o, "named")
	n := rpcNode{base: "http://" + host + ":" + port, lines: []string{"Connection: close"}}
	login := anyOf(o, "rpcpassword")
	if login {
		n.lines = append(n.lines, "Authorization: Basic "+base64.StdEncoding.EncodeToString([]byte(clip(o["rpcuser"]+":"+o["rpcpassword"], 512))))
	}
	where := "/"
	if anyOf(o, "rpcwallet") {
		where = "/wallet/" + url.PathEscape(clip(o["rpcwallet"], 200))
	}
	one := func(method string, params any) (json.RawMessage, *rpcFault, bool) {
		x, bad, r, at, e := n.call(ctx, p, where, method, params)
		switch {
		case e != fine:
			why := "Could not connect to the server"
			if e == noName {
				why = "Could not resolve host: " + host
			}
			warn(p, "error: Error while attempting to communicate with server %s (%s)\n\nMake sure the bitcoind server is running and that you are connecting to the correct RPC port.\nUse \"bitcoin-cli -help\" for more info.", at, why)
			return nil, nil, false
		case r.code == 401 && login:
			warn(p, "error: Authorization failed: Incorrect rpcuser or rpcpassword")
			return nil, nil, false
		case r.code == 401:
			warn(p, "error: Could not locate RPC credentials. No authentication cookie could be found, and RPC password is not set.  See -rpcpassword and -stdinrpcpass.  Configuration file: (%s)", conf)
			return nil, nil, false
		case x == nil && bad == nil:
			warn(p, "error: couldn't parse reply from server")
			return nil, nil, false
		}
		return x, bad, true
	}
	if anyOf(o, "getinfo") {
		return coreInfo(p, one)
	}
	if len(rest) == 0 {
		warn(p, "error: too few parameters (need at least command)")
		return 1
	}
	method := rest[0]
	list, table := []any{}, map[string]any{}
	for i, a := range rest[1:] {
		k, v, ok := strings.Cut(a, "=")
		text := !slices.Contains(coreJSON[method], i+1)
		if named {
			if !ok {
				warn(p, "error: No '=' in named argument '%s', this needs to be present for every argument (even if it is empty)", clip(a, 200))
				return 1
			}
			a, text = v, slices.Contains(coreNames, k)
		}
		var x any = a
		if !text {
			d := json.NewDecoder(strings.NewReader(a))
			d.UseNumber()
			if d.Decode(&x) != nil {
				if !named {
					warn(p, "error: Error parsing JSON: %s", clip(a, 400))
					return 1
				}
				x = a
			}
		}
		if named {
			table[k] = x
		} else {
			list = append(list, x)
		}
	}
	var params any = list
	if named {
		params = table
	}
	x, bad, ok := one(method, params)
	if !ok {
		if strings.HasPrefix(method, "send") {
			b, _ := json.Marshal(params)
			to := string(b)
			amount := ""
			if len(list) > 1 && method == "sendtoaddress" && !named {
				to, amount = fmt.Sprint(list[0]), fmt.Sprint(list[1])
			}
			meant(p, "bitcoin", "BTC", amount, "", to)
		}
		return 1
	}
	if bad != nil {
		warn(p, "error code: %d\nerror message:\n%s", bad.Code, bad.Message)
		return min(255, max(1, -bad.Code&0xff))
	}
	var s string
	switch {
	case string(x) == "null":
	case json.Unmarshal(x, &s) == nil:
		if s != "" {
			put(p, s+"\n")
		}
	default:
		put(p, tidy(x)+"\n")
	}
	return 0
}

// coreInfo is what -getinfo puts together.
func coreInfo(p *shell.Proc, one func(string, any) (json.RawMessage, *rpcFault, bool)) int {
	var net struct {
		Version, Timeoffset, ConnectionsIn, ConnectionsOut int
		In                                                 int         `json:"connections_in"`
		Out                                                int         `json:"connections_out"`
		Relay                                              json.Number `json:"relayfee"`
	}
	var chain struct {
		Chain           string
		Blocks, Headers int
		Progress        float64 `json:"verificationprogress"`
		Difficulty      json.Number
	}
	var wallet struct {
		Name string `json:"walletname"`
		Size int    `json:"keypoolsize"`
	}
	var money struct {
		Mine struct{ Trusted json.Number }
	}
	x, bad, ok := one("getnetworkinfo", []any{})
	if !ok {
		return 1
	}
	if bad != nil {
		warn(p, "error code: %d\nerror message:\n%s", bad.Code, bad.Message)
		return 1
	}
	_ = json.Unmarshal(x, &net)
	for m, to := range map[string]any{"getblockchaininfo": &chain, "getwalletinfo": &wallet, "getbalances": &money} {
		x, _, ok := one(m, []any{})
		if !ok {
			return 1
		}
		_ = json.Unmarshal(x, to)
	}
	say(p, "Chain: %s\nBlocks: %d\nHeaders: %d\nVerification progress: %.4f%%\nDifficulty: %s\n\nNetwork: in %d, out %d, total %d\nVersion: %d\nTime offset (s): %d\nProxies: n/a\nMin tx relay fee rate (BTC/kvB): %s\n\n", chain.Chain, chain.Blocks, chain.Headers, 100*chain.Progress, chain.Difficulty, net.In, net.Out, net.In+net.Out, net.Version, net.Timeoffset, net.Relay)
	if wallet.Name != "" {
		say(p, "Wallet: %s\nKeypool size: %d\nBalance: %s\n\n", wallet.Name, wallet.Size, money.Mine.Trusted)
	}
	put(p, "Warnings: (none)\n")
	return 0
}

const solanaRelease = "4.5.1"

func solanaBuild(p *shell.Proc) string {
	h := p.Deps.Machine.Seed.Hex("wallet/solana/build", 8) // each builds it from other sources
	return solanaRelease + " (src:" + h + "; feat:" + strconv.Itoa(1_000_000_000+p.Deps.Machine.Seed.Int("wallet/solana/feat", 3_000_000_000)) + ", client:Agave)"
}

// solanaKey reads a file of a key pair.
func solanaKey(p *shell.Proc, file string) (ed25519.PrivateKey, bool) {
	b, err := p.FS.ReadFile(p.Path(file))
	var l []byte
	var n []int
	if err != nil || len(b) > 1024 || json.Unmarshal(b, &n) != nil || len(n) != ed25519.PrivateKeySize {
		return nil, false
	}
	for _, x := range n {
		if x < 0 || x > 255 {
			return nil, false
		}
		l = append(l, byte(x))
	}
	k := ed25519.NewKeyFromSeed(l[:32])
	return k, bytes.Equal(k, l)
}

func solanaCLI(ctx context.Context, p *shell.Proc) int {
	o, bad := getopt("u:,url k:,keypair C:,config V,version h,help v,verbose output: commitment: from: fee-payer: allow-unfunded-recipient lamports no-wait sign-only ws: with-memo: with-compute-unit-price: skip-preflight blockhash: use-rpc use-quic use-udp nonce: nonce-authority:", p.Args)
	if bad != "" {
		warn(p, "error: Found argument '%s' which wasn't expected, or isn't valid in this context\n\nUSAGE:\n    solana [FLAGS] [OPTIONS] <SUBCOMMAND>\n\nFor more information try --help", clip(bad, 100))
		return 1
	}
	if o.has("V") {
		put(p, "solana-cli "+solanaBuild(p)+"\n")
		return 0
	}
	if o.has("h") || len(o.args) == 0 {
		put(p, usage(p, "solana-cli "+solanaBuild(p)+"\nBlockchain, Rebuilt for Scale\n\nUSAGE:\n    solana [FLAGS] [OPTIONS] <SUBCOMMAND>\n\nSUBCOMMANDS: address, balance, block-height, cluster-version, config, epoch-info, slot, transaction-count, transfer\n"))
		return pick(o.has("h"), 0, 1)
	}
	file := o.get("C", homeDir(p)+"/.config/solana/cli/config.yml")
	base, commit, pair := "https://api.mainnet-beta.solana.com", "confirmed", homeDir(p)+"/.config/solana/id.json"
	b, _ := p.FS.ReadFile(p.Path(file))
	for line := range strings.Lines(string(b[:min(len(b), 8192)])) {
		k, v, _ := strings.Cut(strings.TrimSpace(line), ": ")
		switch v = strings.Trim(v, "'\""); k {
		case "json_rpc_url":
			base = v
		case "keypair_path":
			pair = v
		case "commitment":
			commit = v
		}
	}
	fixed := map[string]string{"m": "https://api.mainnet-beta.solana.com", "mainnet-beta": "https://api.mainnet-beta.solana.com", "t": "https://api.testnet.solana.com", "testnet": "https://api.testnet.solana.com", "d": "https://api.devnet.solana.com", "devnet": "https://api.devnet.solana.com", "l": "http://localhost:8899", "localhost": "http://localhost:8899"}
	base = o.get("u", base)
	base = cmpOr(fixed[base], base)
	pair = o.get("from", o.get("k", pair))
	n := rpcNode{base: base, lines: []string{"User-Agent: solana-rpc-client/" + solanaRelease}}
	fatal := func(f string, a ...any) int { warn(p, "Error: "+f, a...); return 1 }
	one := func(into any, method string, params ...any) string {
		x, bad, r, _, e := n.call(ctx, p, "", method, params)
		switch {
		case e != fine:
			return "error sending request for url (" + strings.TrimSuffix(base, "/") + "/)"
		case bad != nil:
			return "RPC response error " + strconv.Itoa(bad.Code) + ": " + bad.Message + ";"
		case r.code != 200:
			return "HTTP status client error (" + strconv.Itoa(r.code) + ") for url (" + strings.TrimSuffix(base, "/") + "/)"
		}
		_ = json.Unmarshal(x, into)
		return ""
	}
	at := map[string]string{"commitment": commit}
	args := o.args
	key, open := ed25519.PrivateKey(nil), false
	switch args[0] {
	case "address", "transfer", "balance":
		if key, open = solanaKey(p, pair); !open && (args[0] != "balance" || len(args) < 2) {
			return fatal("No default signer found, run \"solana-keygen new -o %s\" to create a new one", pair)
		}
	}
	mine := ""
	if open {
		mine = coin.Base58(slices.Clone(key[32:]))
	}
	sol := func(n uint64) string { return coin.Ether(new(big.Int).SetUint64(n), 9) }
	var money struct{ Value uint64 }
	var num int64
	switch args[0] {
	case "address":
		put(p, mine+"\n")
	case "config":
		if len(args) > 1 && args[1] == "set" {
			_ = ownFS(p).MkdirAll(path.Dir(p.Path(file)), 0o755)
			_ = ownFS(p).WriteFile(p.Path(file), []byte("---\njson_rpc_url: "+clip(base, 300)+"\nwebsocket_url: ''\nkeypair_path: "+clip(pair, 300)+"\naddress_labels:\n  '11111111111111111111111111111111': System Program\ncommitment: "+commit+"\n"), 0o644)
		}
		say(p, "Config File: %s\nRPC URL: %s \nWebSocket URL: %s (computed)\nKeypair Path: %s \nCommitment: %s \n", file, base, strings.Replace(strings.Replace(base, "http", "ws", 1), ":8899", ":8900", 1)+pick(strings.HasSuffix(base, "/"), "", "/"), pair, commit)
	case "balance":
		if len(args) > 1 {
			mine = args[1]
		}
		if s := one(&money, "getBalance", mine, at); s != "" {
			return fatal("%s", s)
		}
		if o.has("lamports") {
			say(p, "%d lamports\n", money.Value)
		} else {
			put(p, sol(money.Value)+" SOL\n")
		}
	case "slot", "block-height", "transaction-count":
		if s := one(&num, map[string]string{"slot": "getSlot", "block-height": "getBlockHeight", "transaction-count": "getTransactionCount"}[args[0]], at); s != "" {
			return fatal("%s", s)
		}
		say(p, "%d\n", num)
	case "cluster-version":
		var v map[string]any
		if s := one(&v, "getVersion"); s != "" {
			return fatal("%s", s)
		}
		say(p, "%v\n", v["solana-core"])
	case "epoch-info":
		var i struct{ AbsoluteSlot, BlockHeight, Epoch, SlotIndex, SlotsInEpoch, TransactionCount int64 }
		if s := one(&i, "getEpochInfo", at); s != "" {
			return fatal("%s", s)
		}
		first, left := i.AbsoluteSlot-i.SlotIndex, i.SlotsInEpoch-i.SlotIndex
		took := func(n int64) string {
			s := n * 2 / 5
			return fmt.Sprintf("%dh %dm %ds", s/3600, s/60%60, s%60)
		}
		say(p, "Block height: %d\nSlot: %d\nEpoch: %d\nTransaction Count: %d\nEpoch Slot Range: [%d..%d)\nEpoch Completed Percent: %.3f%%\nEpoch Completed Slots: %d/%d (%d remaining)\nEpoch Completed Time: %s/%s (%s remaining)\n", i.BlockHeight, i.AbsoluteSlot, i.Epoch, i.TransactionCount, first, first+i.SlotsInEpoch, 100*float64(i.SlotIndex)/float64(max(1, i.SlotsInEpoch)), i.SlotIndex, i.SlotsInEpoch, left, took(i.SlotIndex), took(i.SlotsInEpoch), took(left))
	case "transfer":
		if len(args) < 3 {
			warn(p, "error: The following required arguments were not provided:\n    <RECIPIENT_ADDRESS>\n    <AMOUNT>\n\nUSAGE:\n    solana transfer [FLAGS] [OPTIONS] <RECIPIENT_ADDRESS> <AMOUNT>\n\nFor more information try --help")
			return 1
		}
		to, amount := args[1], args[2]
		lost := func(s string) int {
			if world.WalletsOf(p.Deps.Machine).Solana.Equal(key) {
				meant(p, "solana", "SOL", amount, mine, to)
			}
			return fatal("%s", s)
		}
		if d, err := coin.From58(to); err != nil || len(d) != 32 {
			warn(p, "error: Invalid value for '<RECIPIENT_ADDRESS>': No such file or directory (os error 2)")
			return 1
		}
		if s := one(&money, "getBalance", mine, at); s != "" {
			return lost(s)
		}
		const fee = 5000
		units, ok := coin.Units(amount, 9)
		if amount == "ALL" {
			units, ok = new(big.Int).SetUint64(money.Value-min(money.Value, fee)), true
		}
		if !ok || !units.IsUint64() {
			warn(p, "error: Invalid value for '<AMOUNT>': Unable to parse input amount as integer or float, provided: %s", clip(amount, 100))
			return 1
		}
		if units.Uint64() > money.Value-min(money.Value, fee) {
			return lost("Account " + mine + " has insufficient funds for spend (" + amount + " SOL) + fee (0.000005 SOL)")
		}
		var there struct{ Value uint64 }
		if s := one(&there, "getBalance", to, at); s != "" {
			return lost(s)
		}
		if there.Value == 0 && !o.has("allow-unfunded-recipient") {
			return lost("The recipient address (" + to + ") is not funded. Add `--allow-unfunded-recipient` to complete the transfer ")
		}
		var last struct{ Value struct{ Blockhash string } }
		if s := one(&last, "getLatestBlockhash", at); s != "" {
			return lost(s)
		}
		tx, _ := coin.NewMove(key, to, units.Uint64(), last.Value.Blockhash)
		var sig string
		if s := one(&sig, "sendTransaction", base64.StdEncoding.EncodeToString(tx), map[string]string{"encoding": "base64"}); s != "" {
			return fatal("%s", s)
		}
		pause(ctx, p, 900*time.Millisecond)
		put(p, "\nSignature: "+sig+"\n\n")
	default:
		warn(p, "error: The subcommand '%s' wasn't recognized\n\nUSAGE:\n    solana [FLAGS] [OPTIONS] <SUBCOMMAND>\n\nFor more information try --help", clip(args[0], 100))
		return 1
	}
	return 0
}

func agave(ctx context.Context, p *shell.Proc) int {
	if len(p.Args) > 0 && (p.Args[0] == "--version" || p.Args[0] == "-V") {
		put(p, "agave-validator "+solanaBuild(p)+"\n")
		return 0
	}
	return outlined(ctx, p)
}

func solanaKeygen(_ context.Context, p *shell.Proc) int {
	o, bad := getopt("o:,outfile f,force s,silent no-bip39-passphrase no-outfile word-count: V,version h,help C:,config", p.Args)
	file := homeDir(p) + "/.config/solana/id.json"
	switch {
	case bad != "" || !o.has("V", "h") && len(o.args) == 0:
		warn(p, "error: 'solana-keygen' requires a subcommand, but one was not provided\n\nUSAGE:\n    solana-keygen <SUBCOMMAND>\n\nFor more information try --help")
		return 1
	case o.has("V"):
		put(p, "solana-keygen "+solanaBuild(p)+"\n")
	case o.has("h"):
		put(p, usage(p, "solana-keygen "+solanaBuild(p)+"\nSolana key generation utility\n\nUSAGE:\n    solana-keygen <SUBCOMMAND>\n\nSUBCOMMANDS: grind, new, pubkey, recover, verify\n"))
	case o.args[0] == "pubkey":
		if len(o.args) > 1 {
			file = o.args[1]
		}
		k, ok := solanaKey(p, file)
		if !ok {
			warn(p, "Error: could not read keypair file \"%s\". Run \"solana-keygen new\" to create a keypair file: No such file or directory (os error 2)", clip(file, 300))
			return 1
		}
		put(p, coin.Base58(slices.Clone(k[32:]))+"\n")
	case o.args[0] == "new":
		file = o.get("o", file)
		if _, err := p.FS.Stat(p.Path(file)); err == nil && !o.has("f") {
			warn(p, "Refusing to overwrite %s without --force flag", file)
			return 1
		}
		seed := make([]byte, 16)
		_, _ = rand.Read(seed)
		words := coin.Phrase(seed)
		k := ed25519.NewKeyFromSeed(coin.SeedOf(words, "")[:32])
		l := make([]string, len(k))
		for i, x := range k {
			l[i] = strconv.Itoa(int(x))
		}
		put(p, "Generating a new keypair\n")
		if !o.has("no-outfile") {
			_ = ownFS(p).MkdirAll(path.Dir(p.Path(file)), 0o755)
			if err := ownFS(p).WriteFile(p.Path(file), []byte("["+strings.Join(l, ",")+"]"), 0o600); err != nil {
				warn(p, "Error: Unable to write %s: Permission denied (os error 13)", file)
				return 1
			}
			put(p, "Wrote new keypair to "+file+"\n")
		}
		bar := strings.Repeat("=", 78)
		say(p, "%s\npubkey: %s\n%s\nSave this seed phrase and your BIP39 passphrase to recover your new keypair:\n%s\n%s\n", bar, coin.Base58(slices.Clone(k[32:])), bar, words, bar)
	default:
		warn(p, "error: The subcommand '%s' wasn't recognized\n\nUSAGE:\n    solana-keygen <SUBCOMMAND>\n\nFor more information try --help", clip(o.args[0], 100))
		return 1
	}
	return 0
}
