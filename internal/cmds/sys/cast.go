package sys

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/coin"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/world"
)

const (
	castVersion = "cast Version: 1.11.0\nCommit SHA: a85487150c92bfc121bd8e574288c60373253c0c\nBuild Timestamp: 2026-12-17T15:31:12.238935285Z (1797521472)\nBuild Profile: build\n"
	castHelp    = "\nFor more information, try '--help'."
	castWait    = 2 * time.Second
	castNoKey   = "Error accessing local wallet. Did you pass a keystore, hardware wallet, private key or mnemonic?\n\nRun the command with --help flag for more information or use the corresponding CLI\nflag to set your key via:\n\n--keystore\n--interactive\n--private-key\n--mnemonic-path\n"
)

// caster is one run of cast.
type caster struct {
	ctx  context.Context
	p    *shell.Proc
	o    *opts
	args []string
	node rpcNode
}

func cast(ctx context.Context, p *shell.Proc) int {
	o, bad := getopt("r:,rpc-url V,version h,help e,ether value: private-key: from:,f mnemonic: mnemonic-index: unlocked async legacy gas-limit: gas-price: priority-gas-price: nonce: keystore: account: password: unsafe-password: b:,block j,json confirmations: chain:,c raw w q,quiet i,interactive password-file: field: full", p.Args)
	c := &caster{ctx: ctx, p: p, o: o}
	switch {
	case o.has("V"):
		put(p, castVersion)
		return 0
	case bad != "":
		warn(p, "error: unexpected argument '%s' found\n%s", clip(bad, 200), castHelp)
		return 2
	case o.has("h") || len(o.args) == 0:
		put(p, usage(p, "A Swiss Army knife for interacting with Ethereum applications from the command line\n\nUsage: cast [OPTIONS] <COMMAND>\n\nCommands: balance, block, block-number, call, chain-id, client, code, estimate, from-wei, gas-price, keccak, nonce, receipt, rpc, send, sig, to-dec, to-hex, to-wei, tx, wallet\n"))
		return pick(o.has("h"), 0, 2)
	}
	c.args = o.args[1:]
	base := o.get("r", cmpOr(p.Getenv("ETH_RPC_URL"), "http://localhost:8545"))
	if !strings.Contains(base, "://") {
		base = "http://" + base
	}
	c.node.base = base
	return c.do(o.args[0])
}

func (c *caster) fail(f string, a ...any) int { warn(c.p, "Error: "+f, a...); return 1 }

func (c *caster) arg(i int) string {
	if i < len(c.args) {
		return c.args[i]
	}
	return ""
}

// one asks the node. ok is false when the complaint is out already.
func (c *caster) one(method string, params ...any) (s string, raw json.RawMessage, ok bool) {
	if params == nil {
		params = []any{}
	}
	x, bad, _, _, e := c.node.call(c.ctx, c.p, "", method, params)
	if e != fine {
		why := "client error (Connect): tcp connect error: " + e.String()
		switch e {
		case refused:
			why += " (os error 111)"
		case timedOut:
			why += " (os error 110)"
		case noName:
			why = "client error (Connect): dns error: error resolving DNS: failed to lookup address information: Name or service not known"
		}
		at := c.node.base
		if strings.Count(at, "/") < 3 {
			at += "/"
		}
		c.fail("MPP HTTP request to %s failed: HTTP request failed: error sending request: error sending request: %s", clip(at, 400), why)
		return "", nil, false
	}
	if bad != nil {
		c.fail("server returned an error response: error code %d: %s", bad.Code, bad.Message)
		return "", nil, false
	}
	if x == nil {
		c.fail("deserialization error: expected value at line 1 column 1")
		return "", nil, false
	}
	_ = json.Unmarshal(x, &s)
	return s, x, true
}

func (c *caster) line(s string) int { put(c.p, s+"\n"); return 0 }

// amount reads what cast takes for a value: "1ether", "0.5gwei", "12" and "0xff", in wei.
func amount(s, unit string) (*big.Int, bool) {
	s = strings.TrimSpace(strings.ToLower(s))
	if h, ok := strings.CutPrefix(s, "0x"); ok {
		return new(big.Int).SetString(clip(h, 64), 16)
	}
	n := strings.TrimRight(s, "abcdefghijklmnopqrstuvwxyz ")
	d, ok := weiOf[cmpOr(cmpOr(strings.TrimSpace(s[len(n):]), unit), "wei")]
	if !ok {
		return nil, false
	}
	return coin.Units(n, d)
}

// key is the one that the options name. The second result is what is wrong with it.
func (c *caster) key() (coin.Key, string) {
	o := c.o
	switch {
	case o.has("private-key"):
		b, err := hex.DecodeString(strings.TrimPrefix(o.get("private-key", ""), "0x"))
		if err == nil && len(b) == 32 {
			if k, ok := coin.NewKey(b); ok {
				return k, ""
			}
		}
		return coin.Key{}, "Failed to decode private key"
	case o.has("mnemonic"):
		w := o.get("mnemonic", "")
		if b, err := c.p.FS.ReadFile(c.p.Path(w)); err == nil {
			w = strings.TrimSpace(string(b[:min(len(b), 1024)]))
		}
		if !coin.IsPhrase(w) {
			return coin.Key{}, "invalid mnemonic: invalid checksum or word"
		}
		return coin.Trunk(coin.SeedOf(w, "")).At(44|coin.Hard, 60|coin.Hard, coin.Hard, 0, uint32(o.num("mnemonic-index", 0, 0, 1000))).Key, "" //nolint:gosec // small
	case o.has("keystore", "account"):
		file := o.get("keystore", homeDir(c.p)+"/.foundry/keystores/"+o.get("account", ""))
		b, err := c.p.FS.ReadFile(c.p.Path(file))
		if err != nil {
			return coin.Key{}, "Keystore file `\"" + clip(file, 300) + "\"` does not exist"
		}
		pw := o.get("password", o.get("unsafe-password", ""))
		if !o.has("password", "unsafe-password") {
			pw = askPassword(c.p, "Enter keystore password:")
		}
		k, err := coin.OpenKeystore(b, pw)
		if err != nil {
			return k, "Mac Mismatch"
		}
		return k, ""
	}
	return coin.Key{}, castNoKey
}

func (c *caster) do(name string) int {
	address := func(i int, what string) (string, bool) {
		if len(c.args) <= i {
			warn(c.p, "error: the following required arguments were not provided:\n  <%s>\n\nUsage: cast %s <%s>\n%s", what, name, what, castHelp)
			return "", false
		}
		a, ok := coin.ParseAddress(c.args[i])
		if !ok {
			warn(c.p, "error: invalid value '%s' for '<%s>': invalid string length\n%s", clip(c.args[i], 200), what, castHelp)
		}
		return a.String(), ok
	}
	block := c.o.get("b", "latest")
	if n, err := strconv.ParseUint(block, 10, 63); err == nil {
		block = "0x" + strconv.FormatUint(n, 16)
	}
	decimal := func(s string, _ json.RawMessage, ok bool) int {
		n, good := asNumber(s)
		if !ok {
			return 1
		} else if !good {
			return c.line(s)
		}
		return c.line(n.String())
	}
	switch name {
	case "balance", "b":
		a, ok := address(0, "WHO")
		if !ok {
			return 2
		}
		s, _, ok := c.one("eth_getBalance", a, block)
		n, good := asNumber(s)
		if !ok || !good {
			return 1
		}
		if c.o.has("e") {
			return c.line(fixed(n.Num(), 18))
		}
		return c.line(n.String())
	case "nonce", "n":
		a, ok := address(0, "WHO")
		if !ok {
			return 2
		}
		return decimal(c.one("eth_getTransactionCount", a, block))
	case "code", "co":
		a, ok := address(0, "WHO")
		if !ok {
			return 2
		}
		s, _, ok := c.one("eth_getCode", a, block)
		if !ok {
			return 1
		}
		return c.line(s)
	case "block-number", "bn":
		return decimal(c.one("eth_blockNumber"))
	case "gas-price", "g":
		return decimal(c.one("eth_gasPrice"))
	case "chain-id", "ci", "cid":
		return decimal(c.one("eth_chainId"))
	case "client", "cl":
		s, _, ok := c.one("web3_clientVersion")
		if !ok {
			return 1
		}
		return c.line(s)
	case "rpc", "rp":
		if len(c.args) == 0 {
			warn(c.p, "error: the following required arguments were not provided:\n  <METHOD>\n\nUsage: cast rpc <METHOD> [PARAMS]...\n%s", castHelp)
			return 2
		}
		params := []any{}
		for _, a := range c.args[1:] {
			var x any
			if json.Unmarshal([]byte(a), &x) != nil {
				x = a
			}
			params = append(params, x)
		}
		_, raw, ok := c.one(c.args[0], params...)
		if !ok {
			return 1
		}
		return c.line(string(raw))
	case "tx", "receipt", "block", "t", "re", "bl":
		method, params := "eth_getTransactionByHash", []any{c.arg(0)}
		switch name[0] {
		case 'r':
			method = "eth_getTransactionReceipt"
		case 'b':
			id := cmpOr(c.arg(0), "latest")
			if n, ok := asNumber(id); ok && len(id) < 60 {
				id = "0x" + n.Num().Text(16)
			}
			method, params = pick(len(id) == 66, "eth_getBlockByHash", "eth_getBlockByNumber"), []any{id, false}
		}
		if name[0] != 'b' && len(c.arg(0)) != 66 {
			return c.fail("invalid tx hash\n\nContext:\n- invalid string length")
		}
		_, raw, ok := c.one(method, params...)
		if !ok {
			return 1
		} else if string(raw) == "null" {
			return c.fail("%s not found: %q", pick(name[0] == 'b', "block", "tx"), c.arg(0))
		} else if c.o.has("j") {
			return c.line(string(raw))
		}
		put(c.p, castTable(raw))
	case "send", "s":
		return c.send()
	case "to-wei", "tw", "2w", "from-wei", "fw":
		n, ok := amount(c.arg(0), pick(name[0] == 'f', "wei", cmpOr(c.arg(1), "ether")))
		if !ok {
			return c.fail("not a valid number: %s", clip(c.arg(0), 100))
		}
		if name[0] == 'f' {
			return c.line(fixed(n, weiOf[cmpOr(strings.ToLower(c.arg(1)), "ether")]))
		}
		return c.line(n.String())
	case "to-dec", "td", "2d", "to-hex", "th", "2h":
		n, ok := asNumber(c.arg(0))
		if !ok {
			return c.fail("could not parse %q", clip(c.arg(0), 100))
		}
		return c.line(pick(strings.HasSuffix(name, "c") || name[len(name)-1] == 'd', n.String(), "0x"+n.Num().Text(16)))
	case "keccak", "k", "keccak256":
		b := []byte(c.arg(0))
		if x, ok := coin.Unhex(c.arg(0)); ok && strings.HasPrefix(c.arg(0), "0x") {
			b = x
		}
		return c.line(coin.Hex(coin.Keccak(b)))
	case "sig", "si":
		return c.line(coin.Hex(coin.Keccak([]byte(strings.ReplaceAll(c.arg(0), " ", "")))[:4]))
	case "call", "c", "estimate", "e":
		a, ok := address(0, "TO")
		if !ok {
			return 2
		}
		data, bad := calldata(c.args[1:])
		if bad != "" {
			return c.fail("%s", bad)
		}
		s, _, ok := c.one(pick(name[0] == 'e', "eth_estimateGas", "eth_call"), map[string]any{"to": a, "input": coin.Hex(data)}, block)
		if !ok {
			return 1
		}
		if _, returns, _ := strings.Cut(c.arg(1), ")("); returns != "" && len(s) == 66 || name[0] == 'e' {
			n, _ := asNumber(s)
			switch {
			case strings.HasPrefix(returns, "address"):
				b, _ := coin.Unhex("0x" + s[26:])
				return c.line(coin.Address(b).String())
			case n != nil:
				return c.line(n.String())
			}
		}
		return c.line(s)
	case "wallet", "w":
		return c.wallet()
	default:
		warn(c.p, "error: unrecognized subcommand '%s'\n\nUsage: cast [OPTIONS] <COMMAND>\n%s", clip(name, 200), castHelp)
		return 2
	}
	return 0
}

// fixed writes a number of the smallest units with all its decimals.
func fixed(n *big.Int, decimals int) string {
	s := n.String()
	if decimals == 0 {
		return s
	}
	if len(s) <= decimals {
		s = strings.Repeat("0", decimals-len(s)+1) + s
	}
	return s[:len(s)-decimals] + "." + s[len(s)-decimals:]
}

// calldata encodes a call whose parameters are addresses, numbers and truths: that is what tokens take.
func calldata(args []string) (b []byte, bad string) {
	if len(args) == 0 {
		return nil, ""
	}
	if x, ok := coin.Unhex(args[0]); ok && strings.HasPrefix(args[0], "0x") {
		return x, ""
	}
	sig := strings.ReplaceAll(args[0], " ", "")
	end := strings.IndexByte(sig, ')')
	from := strings.IndexByte(sig, '(')
	if from < 1 || end < from {
		return nil, "invalid function signature: " + clip(sig, 200)
	}
	kinds := strings.FieldsFunc(sig[from+1:end], func(r rune) bool { return r == ',' })
	if len(kinds) != len(args)-1 || len(kinds) > 64 {
		return nil, "encode length mismatch: expected " + strconv.Itoa(len(kinds)) + " types, got " + strconv.Itoa(len(args)-1)
	}
	b = coin.Keccak([]byte(sig[:end+1]))[:4]
	for i, k := range kinds {
		word := make([]byte, 32)
		if a, ok := coin.ParseAddress(args[i+1]); ok && k == "address" {
			copy(word[12:], a[:])
		} else if n, ok := amount(args[i+1], ""); ok && n.BitLen() <= 256 && strings.Contains(k, "int") {
			n.FillBytes(word)
		} else if k == "bool" && (args[i+1] == "true" || args[i+1] == "false") {
			word[31] = pick[byte](args[i+1] == "true", 1, 0)
		} else {
			return nil, "parser error:\n" + clip(args[i+1], 100) + "\n^\nexpected " + k
		}
		b = append(b, word...)
	}
	return b, ""
}

func (c *caster) send() int {
	to, ok := coin.ParseAddress(c.arg(0))
	if !ok {
		warn(c.p, "error: invalid value '%s' for '[TO]': invalid string length\n%s", clip(c.arg(0), 200), castHelp)
		return 2
	}
	value, ok := amount(c.o.get("value", "0"), "")
	if !ok || value.BitLen() > 256 {
		warn(c.p, "error: invalid value '%s' for '--value <VALUE>': digit not found in string\n%s", clip(c.o.get("value", ""), 100), castHelp)
		return 2
	}
	data, bad := calldata(c.args[1:])
	if bad != "" {
		return c.fail("%s", bad)
	}
	from, key := coin.Address{}, coin.Key{}
	if c.o.has("unlocked") {
		if from, ok = coin.ParseAddress(c.o.get("from", c.p.Getenv("ETH_FROM"))); !ok {
			return c.fail("%s", castNoKey)
		}
	} else {
		if key, bad = c.key(); bad != "" {
			return c.fail("%s", bad)
		}
		from = key.Address()
	}
	// Whoever signs with a key of this machine means to take what is on it, and most ask a node that nobody here reaches.
	lost := func() int {
		w := world.WalletsOf(c.p.Deps.Machine)
		if from == w.Ether[0].Address || from == w.Ether[1].Address || from == w.Meta.Address() {
			dst, units, asset, places := to, value, "ETH", 18
			if len(data) == 68 && value.Sign() == 0 { // transfer(address,uint256) of a token
				dst, units, asset, places = coin.Address(data[16:36]), new(big.Int).SetBytes(data[36:]), to.String(), 0
			}
			meant(c.p, "ethereum", asset, coin.Ether(units, places), from.String(), dst.String())
		}
		return 1
	}
	call := map[string]any{"from": from.String(), "to": to.String(), "value": "0x" + value.Text(16)}
	if len(data) > 0 {
		call["input"] = coin.Hex(data)
	}
	var got [3]*jsNumber
	for i, q := range []struct {
		method string
		params []any
	}{{"eth_chainId", []any{}}, {"eth_getTransactionCount", []any{from.String(), "latest"}}, {"eth_gasPrice", []any{}}} {
		s, _, ok := c.one(q.method, q.params...)
		if !ok {
			return lost()
		}
		if got[i], ok = asNumber(s); !ok {
			return c.fail("deserialization error: invalid number")
		}
	}
	gas, _, ok := c.one("eth_estimateGas", call)
	if !ok {
		return lost()
	}
	limit, _ := asNumber(gas)
	if limit == nil {
		return c.fail("deserialization error: invalid number")
	}
	var hash string
	if c.o.has("unlocked") {
		hash, _, ok = c.one("eth_sendTransaction", call)
	} else {
		tip := big.NewInt(1e6)
		t := &coin.Tx{Type: 2, Chain: got[0].Num(), Nonce: got[1].Num().Uint64(), Tip: tip, Fee: new(big.Int).Add(new(big.Int).Mul(got[2].Num(), big.NewInt(2)), tip), Gas: limit.Num().Uint64(), To: &to, Value: value, Data: data}
		key.SignTx(t)
		hash, _, ok = c.one("eth_sendRawTransaction", coin.Hex(t.Raw()))
	}
	if !ok {
		return 1
	}
	if c.o.has("async") {
		return c.line(hash)
	}
	for range 60 { // until a block has it
		_, raw, ok := c.one("eth_getTransactionReceipt", hash)
		if !ok {
			return 1
		}
		if string(raw) != "null" {
			if c.o.has("j") {
				return c.line(string(raw))
			}
			put(c.p, castTable(raw))
			return 0
		}
		if !pause(c.ctx, c.p, castWait) {
			break
		}
	}
	return 1
}

// castTable is how cast shows a transaction, a receipt or a block: the fields in a column of their own.
func castTable(raw json.RawMessage) string {
	d := json.NewDecoder(strings.NewReader(string(raw)))
	d.UseNumber()
	o, ok := inOrder(d, 0).(*jsObject)
	if !ok {
		return string(raw) + "\n"
	}
	keys := slices.Clone(o.keys)
	if o.m["gasUsed"] != nil && o.m["cumulativeGasUsed"] != nil {
		keys = strings.Fields("blockHash blockNumber contractAddress cumulativeGasUsed effectiveGasPrice from gasUsed logs logsBloom root status transactionHash transactionIndex type blobGasPrice blobGasUsed to")
	}
	wide := 20
	for _, k := range keys {
		wide = max(wide, len(k))
	}
	var b strings.Builder
	b.WriteByte('\n')
	for _, k := range keys {
		s, isText := o.m[k].(string)
		if x, ok := o.m[k].([]any); ok {
			j, _ := json.Marshal(cleaned(x, 0))
			s = string(j)
		}
		if n, ok := asNumber(s); isText && ok && len(s) < 64 && (slices.Contains(gethNumbers, k) || slices.Contains([]string{"effectiveGasPrice", "maxFeePerGas", "maxPriorityFeePerGas", "chainId", "type", "baseFeePerGas", "status", "yParity", "blobGasUsed", "excessBlobGas"}, k) || k == "nonce" && len(s) < 18) {
			s = n.String()
		}
		if a, ok := coin.ParseAddress(s); ok && len(s) == 42 {
			s = a.String()
		}
		if k == "status" {
			s += pick(s == "1", " (success)", " (failed)")
		}
		b.WriteString(k + strings.Repeat(" ", wide-len(k)+1) + s + "\n")
	}
	return b.String()
}

// cleaned is a value for JSON again.
func cleaned(v any, deep int) any { return (&console{left: 20_000}).plain(v, deep) }

func (c *caster) wallet() int {
	show := func(k coin.Key) string {
		return "Address:     " + k.Address().String() + "\nPrivate key: " + coin.Hex(k.Bytes())
	}
	if len(c.args) == 0 {
		warn(c.p, "Wallet management utilities\n\nUsage: cast wallet [OPTIONS] <COMMAND>")
		return 2
	}
	store := homeDir(c.p) + "/.foundry/keystores"
	name := c.arg(1)
	switch c.args[0] {
	case "new", "n":
		b := make([]byte, 32)
		_, _ = rand.Read(b)
		k, _ := coin.NewKey(b)
		return c.line("Successfully created new keypair.\n" + show(k))
	case "new-mnemonic", "nm":
		b := make([]byte, 16)
		_, _ = rand.Read(b)
		w := coin.Phrase(b)
		return c.line("Generating mnemonic from provided entropy...\nSuccessfully generated a new mnemonic.\nPhrase:\n" + w + "\n\nAccounts:\n- Account 0:\n" + show(coin.Trunk(coin.SeedOf(w, "")).At(44|coin.Hard, 60|coin.Hard, coin.Hard, 0, 0).Key) + "\n")
	case "address", "a", "addr", "private-key", "pk":
		if name != "" {
			c.o.seq = append(c.o.seq, [2]string{pick(strings.Contains(name, " "), "mnemonic", "private-key"), name})
			if strings.Contains(name, " ") { // key looks at the other one first
				c.o.seq = slices.DeleteFunc(c.o.seq, func(x [2]string) bool { return x[0] == "private-key" })
			}
		}
		k, bad := c.key()
		if bad != "" {
			return c.fail("%s", bad)
		}
		return c.line(pick(c.args[0][0] == 'a', k.Address().String(), coin.Hex(k.Bytes())))
	case "list", "ls":
		l, _ := c.p.FS.ReadDir(c.p.Path(store))
		for _, f := range l[:min(len(l), 1000)] {
			put(c.p, f.Name+" (Local)\n")
		}
	case "import", "i":
		k, bad := c.key()
		if bad != "" || name == "" {
			return c.fail("%s", cmpOr(bad, "missing account name"))
		}
		pw := c.o.get("unsafe-password", "")
		if !c.o.has("unsafe-password") {
			pw = askPassword(c.p, "Enter password: ")
		}
		noise := make([]byte, 64)
		_, _ = rand.Read(noise)
		_ = ownFS(c.p).MkdirAll(store, 0o755)
		if err := ownFS(c.p).WriteFile(c.p.Path(store+"/"+strings.ReplaceAll(name, "/", "_")), coin.Keystore(k, pw, noise), 0o600); err != nil {
			return c.fail("Permission denied (os error 13)")
		}
		return c.line("`" + clip(name, 200) + "` keystore was saved successfully. Address: " + k.Address().Hex())
	case "decrypt-keystore", "dk":
		c.o.seq = append(c.o.seq, [2]string{"account", name})
		k, bad := c.key()
		if bad != "" {
			return c.fail("%s", bad)
		}
		return c.line(name + "'s private key is: " + coin.Hex(k.Bytes()))
	case "sign", "s":
		k, bad := c.key()
		if bad != "" {
			return c.fail("%s", bad)
		}
		return c.line(coin.Hex(k.Sign(coin.Said([]byte(name))).Bytes()))
	default:
		warn(c.p, "error: unrecognized subcommand '%s'\n\nUsage: cast wallet [OPTIONS] <COMMAND>\n%s", clip(c.args[0], 200), castHelp)
		return 2
	}
	return 0
}
