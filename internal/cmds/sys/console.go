package sys

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/coin"
	"github.com/the-it-dept/honeypot/internal/shell"
)

// console is geth's, with as much of its language as people type there: values, names, sums and calls. script.go has its
// statements.
type console struct {
	p    *shell.Proc
	node rpcNode
	vars map[string]any // what he gave a name, bounded by maxVars

	src   string
	at    int
	deep  int
	call  int // where the call is that is being made
	calls int
	left  int    // values that may still be written or sent: a list can hold itself many times over
	bad   string // what went wrong, which ends the script
	over  bool   // and which no try catches

	steps, dry int // see script.go
	place      *jsPlace
	flow       jsFlow
	result     any // of return
}

const (
	maxScript = 16 << 10
	maxVars   = 200
	maxCalls  = 100 // requests of one script
	maxBits   = 2048
	maxValues = 200_000
)

type (
	jsUndefined struct{}
	jsSpace     string // one of the console's own objects, such as eth
	jsNumber    struct{ big.Rat }
	jsObject    struct {
		keys []string
		m    map[string]any
	}
	jsFunc struct {
		name  string // of the call, with its object
		on    any    // a value whose method it is
		place *jsPlace
	}
)

func whole(n int64) *jsNumber { return (&jsNumber{}).set(new(big.Rat).SetInt64(n)) }

func (n *jsNumber) set(r *big.Rat) *jsNumber { n.Set(r); return n }

func (n *jsNumber) String() string {
	if n.IsInt() {
		return n.Num().String()
	}
	return strings.TrimRight(strings.TrimRight(n.FloatString(20), "0"), ".")
}

func (n *jsNumber) time() time.Time {
	return time.Unix(new(big.Int).Quo(n.Num(), n.Denom()).Int64(), 0).UTC()
}

func (o *jsObject) at(k string) any {
	if v, ok := o.m[k]; ok {
		return v
	}
	return jsUndefined{}
}

func (o *jsObject) put(k string, v any) {
	if _, ok := o.m[k]; !ok {
		o.keys = append(o.keys, k)
	}
	o.m[k] = v
}

// The names that ask the node as they are read, and those that are called.
var (
	gethReads = map[string]string{
		"eth.accounts": "eth_accounts", "eth.blockNumber": "eth_blockNumber", "eth.gasPrice": "eth_gasPrice", "eth.syncing": "eth_syncing", "eth.coinbase": "eth_coinbase", "eth.mining": "eth_mining", "eth.hashrate": "eth_hashrate",
		"eth.pendingTransactions": "eth_pendingTransactions", "eth.maxPriorityFeePerGas": "eth_maxPriorityFeePerGas", "net.version": "net_version", "net.peerCount": "net_peerCount", "net.listening": "net_listening",
		"admin.nodeInfo": "admin_nodeInfo", "admin.peers": "admin_peers", "admin.datadir": "admin_datadir", "personal.listAccounts": "personal_listAccounts", "personal.listWallets": "personal_listWallets",
		"txpool.content": "txpool_content", "txpool.inspect": "txpool_inspect", "txpool.status": "txpool_status", "version.node": "web3_clientVersion", "version.network": "net_version", "rpc.modules": "rpc_modules",
	}
	gethCalls = map[string][]string{
		"eth":      strings.Fields("call chainId estimateGas feeHistory fillTransaction getBalance getBlock getBlockTransactionCount getCode getLogs getProof getRawTransaction getStorageAt getTransaction getTransactionCount getTransactionReceipt resend sendRawTransaction sendTransaction sign signTransaction"),
		"net":      {},
		"admin":    strings.Fields("addPeer addTrustedPeer clearHistory exportChain importChain removePeer removeTrustedPeer sleep startHTTP startRPC startWS stopHTTP stopRPC stopWS"),
		"personal": strings.Fields("ecRecover importRawKey lockAccount newAccount sendTransaction sign signTransaction unlockAccount"),
		"txpool":   {"contentFrom"},
		"debug":    strings.Fields("chaindbCompact dbAncients dbGet freeOSMemory getRawBlock getRawHeader getRawReceipts getRawTransaction setHead traceBlockByNumber traceCall traceTransaction verbosity"),
		"miner":    strings.Fields("setEtherbase setExtra setGasLimit setGasPrice start stop"),
		"web3":     strings.Fields("fromAscii fromDecimal fromWei isAddress sha3 toAscii toBigNumber toChecksumAddress toDecimal toHex toWei"),
		"rpc":      {},
		"version":  {},
	}
	// The other names of methods, and which take a block after so many arguments.
	gethNames  = map[string]string{"eth.getTransaction": "eth_getTransactionByHash", "eth.getRawTransaction": "eth_getRawTransactionByHash", "eth.getBlockTransactionCount": "eth_getBlockTransactionCountByNumber"}
	gethBlocks = map[string]int{"eth.getBalance": 1, "eth.getTransactionCount": 1, "eth.getCode": 1, "eth.getStorageAt": 2, "eth.call": 1}
	// The fields that web3.js reads as numbers.
	gethNumbers = strings.Fields("number gasLimit gasUsed size timestamp difficulty totalDifficulty blockNumber transactionIndex cumulativeGasUsed gas gasPrice value pending queued currentBlock startingBlock highestBlock")
	weiOf       = map[string]int{"wei": 0, "kwei": 3, "babbage": 3, "mwei": 6, "lovelace": 6, "gwei": 9, "shannon": 9, "szabo": 12, "microether": 12, "finney": 15, "milliether": 15, "ether": 18, "kether": 21, "grand": 21, "mether": 24, "gether": 27, "tether": 30}
)

// run is what the console prints for a script, or what it complains of.
func (c *console) run(ctx context.Context, src string) (out, bad string) {
	c.src, c.at, c.deep, c.call, c.calls, c.left, c.bad = clip(src, maxScript), 0, 0, 0, 0, maxValues, ""
	c.over, c.steps, c.dry, c.place, c.flow = false, 0, 0, nil, goesOn
	var last any = jsUndefined{}
	for c.bad == "" {
		for c.skip(); c.eat(";"); c.skip() {
		}
		if c.at >= len(c.src) {
			break
		}
		last = c.statement(ctx)
	}
	if c.bad != "" {
		return "", c.bad
	}
	return c.show(ctx, last, 0, false), ""
}

func (c *console) skip() {
	for c.at < len(c.src) {
		if s := c.src[c.at:]; strings.IndexByte(" \t\r\n", s[0]) >= 0 {
			c.at++
		} else if strings.HasPrefix(s, "//") {
			c.at += len(s)
			if n := strings.IndexByte(s, '\n'); n >= 0 {
				c.at += n - len(s)
			}
		} else {
			return
		}
	}
}

func (c *console) eat(s string) bool {
	c.skip()
	if strings.HasPrefix(c.src[c.at:], s) {
		c.at += len(s)
		return true
	}
	return false
}

// raise stops the script. at is the place that the trace names.
func (c *console) raise(at int, f string, a ...any) any {
	if c.bad == "" {
		line := strings.Count(c.src[:at], "\n")
		c.bad = fmt.Sprintf(f, a...) + fmt.Sprintf("\n\tat <eval>:%d:%d(%d)\n", line+1, at-strings.LastIndexByte(c.src[:at], '\n'), at/7)
	}
	return jsUndefined{}
}

func (c *console) wrong() any {
	if c.bad == "" {
		c.over = true
		c.skip()
		at := min(c.at, len(c.src))
		what := "end of input"
		if at < len(c.src) {
			if what = c.word(); what == "" {
				what = c.src[at : at+1]
			} else if !slices.Contains([]string{"function", "for", "if", "while", "return", "var", "let", "const", "new", "typeof", "try"}, what) {
				what = "identifier"
			}
			what = "token " + what
		}
		line := strings.Count(c.src[:at], "\n")
		c.bad = fmt.Sprintf("SyntaxError: SyntaxError: (anonymous): Line %d:%d Unexpected %s (and 1 more errors)\n", line+1, at-strings.LastIndexByte(c.src[:at], '\n'), what)
	}
	return jsUndefined{}
}

func (c *console) word() string {
	from := c.at
	for c.at < len(c.src) {
		x := c.src[c.at]
		if x != '_' && x != '$' && (x < 'a' || x > 'z') && (x < 'A' || x > 'Z') && (c.at == from || x < '0' || x > '9') {
			break
		}
		c.at++
	}
	return c.src[from:c.at]
}

func (c *console) sum(ctx context.Context) any {
	if c.deep++; c.deep > 60 {
		return c.raise(c.at, "RangeError: Maximum call stack size exceeded")
	}
	defer func() { c.deep-- }()
	v := c.product(ctx)
	for c.bad == "" {
		c.skip()
		at := c.at
		switch {
		case c.follows("+", "+=", "++"):
			v = c.add(ctx, at, v, c.product(ctx))
			c.place = nil
		case c.follows("-", "-=", "--"):
			v = c.reckon(at, v, c.product(ctx), '-')
			c.place = nil
		default:
			return v
		}
	}
	return v
}

func (c *console) product(ctx context.Context) any {
	v := c.unary(ctx)
	for c.bad == "" {
		c.skip()
		at := c.at
		switch {
		case c.follows("*", "*="):
			v = c.reckon(at, v, c.unary(ctx), '*')
		case c.follows("/", "/="):
			v = c.reckon(at, v, c.unary(ctx), '/')
		default:
			return v
		}
	}
	return v
}

func (c *console) reckon(at int, v, w any, op byte) any {
	if c.dry > 0 {
		return jsUndefined{}
	}
	a, ok := asNumber(v)
	b, ok2 := asNumber(w)
	if !ok || !ok2 || op == '/' && b.Sign() == 0 {
		return "NaN"
	}
	r := new(big.Rat)
	switch op {
	case '+':
		r.Add(&a.Rat, &b.Rat)
	case '-':
		r.Sub(&a.Rat, &b.Rat)
	case '*':
		r.Mul(&a.Rat, &b.Rat)
	default:
		r.Quo(&a.Rat, &b.Rat)
	}
	if r.Num().BitLen()+r.Denom().BitLen() > maxBits {
		return c.raise(at, "Error: [BigNumber Error] Number too large")
	}
	return (&jsNumber{}).set(r)
}

// asNumber reads a number, or a text that is one.
func asNumber(v any) (*jsNumber, bool) {
	switch v := v.(type) {
	case *jsNumber:
		return v, true
	case string:
		if n, ok := strings.CutPrefix(v, "0x"); ok && len(n) <= 64 {
			i, ok := new(big.Int).SetString(n, 16)
			if !ok {
				return nil, false
			}
			return (&jsNumber{}).set(new(big.Rat).SetInt(i)), true
		}
		return readNumber(v)
	}
	return nil, false
}

func readNumber(s string) (*jsNumber, bool) {
	m, e, _ := strings.Cut(strings.ToLower(s), "e")
	exp, err := strconv.Atoi(cmpOr(e, "0"))
	if err != nil || exp > 100 || exp < -100 || len(m) > 200 || m == "" || strings.ContainsFunc(strings.TrimPrefix(m, "-"), func(r rune) bool { return (r < '0' || r > '9') && r != '.' }) {
		return nil, false
	}
	r, ok := new(big.Rat).SetString(m + "e" + strconv.Itoa(exp))
	if !ok {
		return nil, false
	}
	return (&jsNumber{}).set(r), true
}

func (c *console) unary(ctx context.Context) any {
	c.skip()
	at := c.at
	for _, op := range []string{"++", "--"} {
		if c.eat(op) {
			v := c.value(ctx)
			return c.move(at, v, op[0])
		}
	}
	switch {
	case c.eat("-"):
		defer func() { c.place = nil }()
		return c.reckon(at, whole(0), c.value(ctx), '-')
	case c.follows("!", "!="):
		if c.deep++; c.deep > 60 {
			return c.raise(at, "RangeError: Maximum call stack size exceeded")
		}
		defer func() { c.deep--; c.place = nil }()
		return !truthy(c.unary(ctx))
	}
	v := c.value(ctx)
	for _, op := range []string{"++", "--"} {
		if c.bad == "" && c.eat(op) {
			c.move(at, v, op[0])
			c.place = nil
		}
	}
	return v
}

// move adds one to what was read, or takes it off.
func (c *console) move(at int, v any, op byte) any {
	if c.bad != "" {
		return v
	}
	if c.place == nil {
		return c.wrong()
	}
	v = c.reckon(at, v, whole(1), op)
	c.store(c.place, v)
	return v
}

// value reads one thing and what hangs on it: fields, places and calls.
func (c *console) value(ctx context.Context) any {
	c.skip()
	at := c.at
	c.place = nil
	v := c.simple(ctx)
	for c.bad == "" {
		c.skip()
		on := c.at
		switch {
		case c.eat("."):
			at = c.at
			if name := c.word(); name == "" {
				return c.wrong()
			} else if v = c.field(ctx, v, name, on); c.bad != "" {
				return v
			}
		case c.eat("["):
			k := c.expr(ctx)
			if !c.eat("]") {
				return c.wrong()
			}
			v = c.field(ctx, v, c.text(ctx, k), on)
		case c.eat("("):
			var args []any
			for !c.eat(")") {
				if len(args) > 0 && !c.eat(",") {
					return c.wrong()
				}
				if args = append(args, c.assign(ctx)); c.bad != "" || len(args) > 50 {
					return c.wrong()
				}
			}
			c.place = nil
			if c.dry > 0 {
				v = jsUndefined{}
				continue
			}
			c.call = on
			if g, ok := v.(*jsClosure); ok {
				v = c.enter(ctx, g, args)
				continue
			}
			f, ok := v.(jsFunc)
			if !ok {
				return c.raise(on, "TypeError: Object has no member '%s'", clip(strings.TrimSpace(c.src[at:on]), 100))
			}
			v = c.invoke(ctx, f, args, on)
		default:
			return v
		}
	}
	return v
}

func (c *console) simple(ctx context.Context) any {
	if c.at >= len(c.src) {
		return c.wrong()
	}
	if !c.step(ctx) {
		return jsUndefined{}
	}
	at := c.at
	switch x := c.src[c.at]; {
	case x == '"' || x == '\'':
		var b strings.Builder
		for c.at++; c.at < len(c.src) && c.src[c.at] != x && c.src[c.at] != '\n'; c.at++ {
			if c.src[c.at] == '\\' && c.at+1 < len(c.src) {
				c.at++
				if i := strings.IndexByte("nrt", c.src[c.at]); i >= 0 {
					b.WriteByte("\n\r\t"[i])
					continue
				}
			}
			b.WriteByte(c.src[c.at])
		}
		if c.at >= len(c.src) || c.src[c.at] != x {
			c.at = at
			return c.wrong()
		}
		c.at++
		return b.String()
	case x >= '0' && x <= '9' || x == '.':
		for c.at < len(c.src) && (strings.IndexByte("0123456789.abcdefxABCDEFX", c.src[c.at]) >= 0 || strings.IndexByte("+-", c.src[c.at]) >= 0 && (c.src[c.at-1] == 'e' || c.src[c.at-1] == 'E') && !strings.HasPrefix(c.src[at:], "0x")) {
			c.at++
		}
		n, ok := asNumber(strings.ToLower(c.src[at:c.at]))
		if !ok {
			c.at = at
			return c.wrong()
		}
		return n
	case x == '(':
		if f := c.arrow(ctx); f != nil {
			return f
		}
		c.at++
		v := c.expr(ctx)
		if !c.eat(")") {
			return c.wrong()
		}
		return v
	case x == '[':
		c.at++
		l := []any{}
		for !c.eat("]") {
			if len(l) > 0 && !c.eat(",") {
				return c.wrong()
			}
			if l = append(l, c.assign(ctx)); c.bad != "" {
				return l
			}
		}
		return l
	case x == '{':
		c.at++
		o := &jsObject{m: map[string]any{}}
		for !c.eat("}") {
			if len(o.keys) > 0 && !c.eat(",") {
				return c.wrong()
			}
			c.skip()
			k := c.word()
			if k == "" {
				k, _ = c.simple(ctx).(string)
			}
			if !c.eat(":") {
				return c.wrong()
			}
			if o.put(k, c.assign(ctx)); c.bad != "" {
				return o
			}
		}
		return o
	}
	name := c.word()
	if name != "" && c.follows("=>") {
		c.at = at
		return c.arrow(ctx)
	}
	if v, ok := c.vars[name]; ok {
		c.place = &jsPlace{name: name}
		return v
	}
	switch name {
	case "function":
		c.eat(c.ahead()) // its own name, which nobody asks for
		return c.function(ctx)
	case "", "for", "if", "while", "return", "new", "typeof", "try", "else", "catch":
		c.at = at
		return c.wrong()
	case "true", "false":
		return name == "true"
	case "null":
		return nil
	case "undefined":
		return jsUndefined{}
	case "version":
	default:
		if _, ok := gethCalls[name]; ok {
			return jsSpace(name)
		}
		if fs, ok := jsGlobals[name]; ok {
			return pick[any](fs == nil, jsFunc{name: name}, jsSpace(name))
		}
		if from := c.at; c.follows("=", "==") { // it begins to be
			c.at, c.place = from, &jsPlace{name: name}
			return jsUndefined{}
		}
		if c.dry > 0 {
			c.place = &jsPlace{name: name}
			return jsUndefined{}
		}
	}
	return c.raise(at, "ReferenceError: %s is not defined", clip(name, 100))
}

// field is a part of a value.
func (c *console) field(ctx context.Context, v any, name string, at int) any {
	was := c.place
	c.place = &jsPlace{on: v, key: name}
	if c.dry > 0 {
		return jsUndefined{}
	}
	switch v := v.(type) {
	case nil, jsUndefined:
		return c.raise(at, "TypeError: Cannot read property '%s' of %s", clip(name, 100), pick(v == nil, "null", "undefined"))
	case *jsObject:
		return v.at(name)
	case []any:
		if name == "length" {
			return whole(int64(len(v)))
		}
		if i, err := strconv.Atoi(name); err == nil && i >= 0 && i < len(v) {
			return v[i]
		}
	case string:
		if name == "length" {
			return whole(int64(len(v)))
		}
		if i, err := strconv.Atoi(name); err == nil && i >= 0 && i < len(v) {
			return v[i : i+1]
		}
	case jsSpace:
		full := string(v) + "." + name
		if m, ok := gethReads[full]; ok {
			return c.ask(ctx, m, nil)
		}
		if v == "web3" {
			if _, ok := gethCalls[name]; ok && name != "rpc" {
				return jsSpace(name)
			}
		}
		if full == "version.api" {
			return "0.20.1"
		}
		if slices.Contains(gethCalls[string(v)], name) || slices.Contains(jsGlobals[string(v)], name) {
			return jsFunc{name: full}
		}
		return jsUndefined{}
	}
	if slices.Contains(jsMethods, name) {
		return jsFunc{name, v, was}
	}
	return jsUndefined{}
}

// ask sends one request, and gives the answer as web3.js reads it.
func (c *console) ask(ctx context.Context, method string, params []any) any {
	if c.calls++; c.calls > maxCalls || ctx.Err() != nil {
		return c.raise(0, "Error: interrupted")
	}
	if params == nil {
		params = []any{}
	}
	for i := range params {
		params[i] = c.plain(params[i], 0)
	}
	x, bad, _, _, e := c.node.call(ctx, c.p, "", method, params)
	if e != fine || bad == nil && x == nil {
		return c.raise(0, "Error: %s", pick(e != fine, "connection refused", "invalid response"))
	}
	if bad != nil {
		return c.raise(c.call, "Error: %s\n\tat web3.js:6020:9(39)\n\tat send (web3.js:5105:62(29))", bad.Message)
	}
	d := json.NewDecoder(strings.NewReader(string(x)))
	d.UseNumber()
	v := inOrder(d, 0)
	switch method {
	case "eth_blockNumber", "eth_gasPrice", "eth_getBalance", "eth_getTransactionCount", "eth_estimateGas", "net_peerCount", "eth_maxPriorityFeePerGas", "eth_hashrate", "eth_getBlockTransactionCountByNumber":
		if n, ok := asNumber(v); ok {
			return n
		}
	case "eth_getBlockByNumber", "eth_getBlockByHash", "eth_getTransactionByHash", "eth_getTransactionReceipt", "txpool_status", "eth_pendingTransactions":
		asNumbers(v, 0)
	}
	return v
}

// asNumbers turns the fields that web3.js knows as numbers into such.
func asNumbers(v any, deep int) {
	if l, ok := v.([]any); ok && deep < 3 {
		for _, x := range l {
			asNumbers(x, deep+1)
		}
	}
	o, ok := v.(*jsObject)
	if !ok || deep > 3 {
		return
	}
	_, tx := o.m["input"]
	for k, x := range o.m {
		if n, ok := asNumber(x); ok && (slices.Contains(gethNumbers, k) || tx && k == "nonce") {
			o.m[k] = n
		} else {
			asNumbers(x, deep+1)
		}
	}
}

// inOrder reads JSON with the fields as they come.
func inOrder(d *json.Decoder, deep int) any {
	t, err := d.Token()
	if err != nil || deep > 40 {
		return nil
	}
	switch t := t.(type) {
	case json.Number:
		if n, ok := readNumber(t.String()); ok {
			return n
		}
		return nil
	case json.Delim:
		if t == '[' {
			l := []any{}
			for d.More() {
				l = append(l, inOrder(d, deep+1))
			}
			_, _ = d.Token()
			return l
		}
		o := &jsObject{m: map[string]any{}}
		for d.More() {
			k, _ := d.Token()
			s, _ := k.(string)
			o.put(s, inOrder(d, deep+1))
		}
		_, _ = d.Token()
		return o
	}
	return t
}

// plain is a value as JSON takes it.
func (c *console) plain(v any, deep int) any {
	if c.left--; c.left < 0 {
		return nil
	}
	switch v := v.(type) {
	case *jsNumber:
		if v.IsInt() {
			return json.Number(v.Num().String())
		}
		f, _ := v.Float64()
		return f
	case []any:
		l := make([]any, len(v))
		for i := range v {
			if deep < 60 {
				l[i] = c.plain(v[i], deep+1)
			}
		}
		return l
	case *jsObject:
		m := map[string]any{}
		for k, x := range v.m {
			if deep < 60 {
				if _, ok := x.(jsUndefined); !ok {
					m[k] = c.plain(x, deep+1)
				}
			}
		}
		return m
	case string:
		c.left -= len(v) / 64
		return v
	case bool, json.Number:
		return v
	}
	return nil
}

func cleanJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func quantity(v any) any {
	if n, ok := asNumber(v); ok && n.Sign() >= 0 {
		return "0x" + new(big.Int).Quo(n.Num(), n.Denom()).Text(16)
	}
	return v
}

func (c *console) invoke(ctx context.Context, f jsFunc, args []any, at int) any {
	arg := func(i int) any {
		if i < len(args) {
			return args[i]
		}
		return jsUndefined{}
	}
	if v, ok := c.global(ctx, f.name, args); ok {
		return v
	}
	if f.on != nil {
		if v, ok := c.on(ctx, f, arg); ok || c.bad != "" {
			return v
		}
		s := c.text(ctx, f.on)
		switch n, isNumber := asNumber(f.on); {
		case f.name == "toLowerCase":
			return strings.ToLower(s)
		case f.name == "toUpperCase":
			return strings.ToUpper(s)
		case f.name == "toNumber" && isNumber:
			return n
		case f.name == "toFixed" && isNumber:
			d, _ := strconv.Atoi(c.text(ctx, arg(0)))
			return n.FloatString(min(max(d, 0), 50))
		}
		return s
	}
	space, name, _ := strings.Cut(f.name, ".")
	if space == "web3" {
		return c.helper(ctx, name, arg, at)
	}
	method := cmpOr(gethNames[f.name], space+"_"+name)
	address := func(v any) bool {
		s, _ := v.(string)
		_, ok := coin.ParseAddress(s)
		return ok
	}
	switch f.name {
	case "admin.sleep":
		n, _ := asNumber(arg(0))
		if n != nil {
			s, _ := n.Float64()
			pause(ctx, c.p, time.Duration(min(max(s, 0), 60)*float64(time.Second)))
		}
		return true
	case "eth.getBlock":
		full := arg(1) == true
		if s, ok := arg(0).(string); ok && len(s) == 66 {
			return c.ask(ctx, "eth_getBlockByHash", []any{s, full})
		}
		if arg(0) == (jsUndefined{}) {
			args = []any{"latest"}
		}
		return c.ask(ctx, "eth_getBlockByNumber", []any{quantity(args[0]), full})
	case "eth.getBalance", "eth.getTransactionCount", "eth.getCode", "eth.getStorageAt":
		if !address(arg(0)) {
			return c.raise(at, "Error: invalid address\n\tat inputAddressFormatter (web3.js:3943:11(39))\n\tat web3.js:5049:37(8)\n\tat map (native)\n\tat web3.js:5048:35(12)\n\tat web3.js:5074:34(15)\n\tat send (web3.js:5099:39(11))")
		}
	case "eth.sendTransaction", "eth.signTransaction", "eth.call", "eth.estimateGas", "eth.fillTransaction", "personal.sendTransaction", "personal.signTransaction":
		o, ok := arg(0).(*jsObject)
		if !ok {
			return c.raise(at, "TypeError: Cannot read property 'from' of %s", c.text(ctx, arg(0)))
		}
		q := &jsObject{m: map[string]any{}}
		for _, k := range o.keys {
			v := o.m[k]
			switch k {
			case "from", "to":
				if !address(v) {
					return c.raise(at, "Error: invalid address\n\tat inputAddressFormatter (web3.js:3943:11(39))\n\tat inputTransactionFormatter (web3.js:3740:20(15))\n\tat web3.js:5049:37(8)\n\tat map (native)\n\tat web3.js:5048:35(12)\n\tat web3.js:5074:34(15)\n\tat send (web3.js:5099:39(11))")
				}
			case "value", "gas", "gasPrice", "nonce", "maxFeePerGas", "maxPriorityFeePerGas", "chainId":
				v = quantity(v)
			}
			q.put(k, v)
		}
		args[0] = q
		if space == "personal" && len(args) < 2 {
			args = append(args, askPassword(c.p, "Passphrase: "))
		}
	case "personal.unlockAccount":
		if len(args) == 0 || !address(args[0]) {
			return c.raise(at, "Error: first argument must be the account to unlock")
		}
		if len(args) < 2 || args[1] == nil {
			put(c.p, "Unlock account "+c.text(ctx, args[0])+"\n")
			args = append(args[:1], append([]any{askPassword(c.p, "Passphrase: ")}, args[min(2, len(args)):]...)...)
		}
	case "personal.newAccount":
		if len(args) == 0 {
			a := askPassword(c.p, "Passphrase: ")
			if askPassword(c.p, "Repeat passphrase: ") != a {
				return c.raise(at, "Error: passwords don't match!")
			}
			args = []any{a}
		}
	}
	if n, ok := gethBlocks[f.name]; ok {
		for len(args) < n {
			args = append(args, nil)
		}
		if len(args) == n {
			args = append(args, "latest")
		}
		args[n] = quantity(args[n])
	} else if f.name == "eth.getBlockTransactionCount" && len(args) > 0 {
		args[0] = quantity(args[0])
	}
	v := c.ask(ctx, method, args)
	return v
}

// helper is one of the functions of web3 that ask nobody.
func (c *console) helper(ctx context.Context, name string, arg func(int) any, at int) any {
	n, isNumber := asNumber(arg(0))
	s := c.text(ctx, arg(0))
	raw := func() []byte { b, _ := hex.DecodeString(strings.TrimPrefix(s, "0x")); return b }
	switch name {
	case "fromWei", "toWei":
		unit := "ether"
		if u, ok := arg(1).(string); ok {
			unit = u
		}
		d, ok := weiOf[strings.ToLower(unit)]
		if !ok {
			return c.raise(at, "Error: This unit doesn't exists, please use the one of the following units %s", "{ noether, wei, kwei, mwei, gwei, szabo, finney, ether, kether, mether, gether, tether }")
		}
		if !isNumber {
			return c.raise(at, "Error: new BigNumber() not a number: %s", clip(s, 100))
		}
		p := whole(1)
		p.SetInt(new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(d)), nil))
		v := c.reckon(at, n, p, pick[byte](name == "toWei", '*', '/'))
		if _, big := arg(0).(string); big { // text in, text out
			return c.text(ctx, v)
		}
		return v
	case "toBigNumber", "toDecimal":
		if isNumber {
			return n
		}
		return "NaN"
	case "toHex", "fromDecimal":
		if isNumber {
			return quantity(n)
		}
		return "0x" + hex.EncodeToString([]byte(s))
	case "fromAscii":
		return "0x" + hex.EncodeToString([]byte(s))
	case "toAscii":
		return string(raw())
	case "sha3":
		if arg(1) != (jsUndefined{}) {
			return coin.Hex(coin.Keccak(raw()))
		}
		return coin.Hex(coin.Keccak([]byte(s)))
	}
	a, ok := coin.ParseAddress(s)
	if name == "isAddress" {
		return ok
	}
	return pick(ok, a.String(), "")
}

// text is a value as part of a text.
func (c *console) text(ctx context.Context, v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	switch v := v.(type) {
	case *jsObject:
		return "[object Object]"
	case []any:
		if len(v) == 0 {
			return ""
		}
	}
	return c.show(ctx, v, 0, false)
}

// show writes a value as geth's console does: no more than three deep, the fields by their names and functions last.
func (c *console) show(ctx context.Context, v any, deep int, inList bool) string {
	const deepest = 3
	if c.left--; c.left < 0 {
		return "..."
	}
	switch v := v.(type) {
	case nil:
		return "null"
	case jsUndefined:
		return "undefined"
	case bool:
		return strconv.FormatBool(v)
	case string:
		c.left -= len(v) / 64
		var b strings.Builder
		e := json.NewEncoder(&b)
		e.SetEscapeHTML(false)
		_ = e.Encode(v)
		return strings.TrimSuffix(b.String(), "\n")
	case *jsNumber:
		return v.String()
	case jsFunc, *jsClosure:
		return "function()"
	case []any:
		if len(v) == 0 {
			return "[]"
		}
		if deep > deepest {
			return "[...]"
		}
		l := make([]string, 0, len(v))
		for _, x := range v {
			l = append(l, c.show(ctx, x, deep+1, true))
		}
		return "[" + strings.Join(l, ", ") + "]"
	case jsSpace:
		o := &jsObject{m: map[string]any{}}
		for k := range gethReads {
			if n, ok := strings.CutPrefix(k, string(v)+"."); ok && k != "personal.listWallets" && k != "txpool.content" && k != "txpool.inspect" && k != "eth.pendingTransactions" {
				o.put(n, c.field(ctx, v, n, 0))
			}
		}
		for _, n := range gethCalls[string(v)] {
			o.put(n, jsFunc{name: n})
		}
		c.bad = ""
		return c.show(ctx, o, deep, inList)
	case *jsObject:
		if len(v.keys) == 0 {
			return "{}"
		}
		if deep > deepest {
			return "{...}"
		}
		var values, functions []string
		for _, k := range v.keys {
			if _, ok := v.m[k].(jsFunc); ok {
				functions = append(functions, k)
			} else {
				values = append(values, k)
			}
		}
		slices.Sort(values)
		slices.Sort(functions)
		l := append(values, functions...)
		for i, k := range l {
			l[i] = strings.Repeat("  ", deep+1) + k + ": " + c.show(ctx, v.m[k], deep+1, false)
		}
		return "{\n" + strings.Join(l, ",\n") + "\n" + strings.Repeat("  ", max(0, deep-pick(inList, 1, 0))) + "}"
	}
	return ""
}
