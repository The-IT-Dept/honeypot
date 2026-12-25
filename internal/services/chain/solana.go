package chain

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math/big"
	"mime"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/coin"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/jsonsize"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
)

// SolanaVersion is that of Agave, the validator of Solana, and SolanaFeatures what it says of its rules.
const (
	SolanaVersion  = world.SolanaVersion
	SolanaFeatures = world.SolanaFeatures
)

// Solana's clock, looked up on 25 December 2026: a slot takes a little over two tenths of a second.
const (
	solSlot   = 485864463
	solTime   = 1798216241
	solHeight = 463864716
	solSpent  = 572778901521
	solEpoch  = 432000
	solRate   = 4.6335
)

// solana is the RPC node of a machine.
type solana struct {
	d       svc.Deps
	m       *identity.Machine
	w       *world.Wallets
	seed    identity.Seed
	owner   string    // the address of the wallet
	tokens  [2]string // its accounts for USDC and USDT
	pouches *wire.Sources[*pouch]
	cluster func() web.A
}

// pouch is what one visitor sent.
type pouch struct {
	mu   sync.Mutex
	q    *wire.Quota
	sent []*landed
}

type landed struct {
	*coin.Move
	raw  []byte
	slot int64
}

type keptMove struct {
	Raw  wire.Raw `json:"raw"`
	Slot int64    `json:"slot"`
}

// Save implements wire.Kept.
func (p *pouch) Save() []byte {
	p.mu.Lock()
	defer p.mu.Unlock()
	var k []keptMove
	for _, x := range p.sent {
		k = append(k, keptMove{wire.Raw(x.raw), x.slot})
	}
	b, _ := json.Marshal(k)
	return b
}

// Load implements wire.Kept.
func (p *pouch) Load(b []byte) {
	var k []keptMove
	if json.Unmarshal(b, &k) != nil {
		return
	}
	for _, x := range k {
		if m, err := coin.ParseMove([]byte(x.Raw)); err == nil && len(p.sent) < maxSent && p.q.Add(4*len(x.Raw)+512) {
			p.sent = append(p.sent, &landed{m, []byte(x.Raw), x.Slot})
		}
	}
}

var solanas = struct {
	sync.Mutex
	m map[*identity.Machine]*solana
}{m: map[*identity.Machine]*solana{}}

func solanaOf(d svc.Deps) *solana {
	solanas.Lock()
	defer solanas.Unlock()
	if s := solanas.m[d.Machine]; s != nil {
		return s
	}
	if len(solanas.m) >= 16 { // there is one in a process, except in tests
		clear(solanas.m)
	}
	w := world.WalletsOf(d.Machine)
	s := &solana{d: d, m: d.Machine, w: w, seed: d.Machine.Seed, owner: coin.Base58(w.Solana[32:])}
	s.tokens = [2]string{coin.TokenAccount(s.owner, coin.SolanaUSDC), coin.TokenAccount(s.owner, coin.SolanaUSDT)}
	s.pouches = wire.SourcesOf(d, "solana", func(q *wire.Quota) *pouch { return &pouch{q: q} })
	s.cluster = sync.OnceValue(s.others)
	solanas.m[d.Machine] = s
	return s
}

func init() {
	web.Register("solana", func(d svc.Deps) *web.App {
		s := solanaOf(d)
		all := func(r *web.Req) { s.serve(r) }
		return &web.App{Style: web.Rust, MaxBody: 50 << 10, Routes: []web.Route{web.On("", "/", all)}, Missing: all}
	})
}

func (s *solana) serve(r *web.Req) {
	r.W.Tag(WalletRPC)
	plain := func(code int, text string) { r.W.Send(code, "text/plain; charset=utf-8", text) }
	if r.Header.Get("Origin") != "" {
		r.W.Set("vary", "origin")
		r.W.Set("access-control-allow-origin", "*")
	}
	switch kind, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); {
	case r.Method == http.MethodGet && r.URL.Path == "/health":
		plain(http.StatusOK, "ok")
		return
	case r.Method == http.MethodOptions:
		r.W.Set("allow", "OPTIONS, POST")
		r.W.WriteHeader(http.StatusOK)
		return
	case r.Method != http.MethodPost:
		plain(http.StatusMethodNotAllowed, "Used HTTP Method is not allowed. POST or OPTIONS is required\n")
		return
	case kind != "application/json":
		plain(http.StatusUnsupportedMediaType, "Supplied content type is not allowed. Content-Type: application/json is required\n")
		return
	}
	v := &visit{ctx: r.Context(), d: r.Deps, s: r.Sess}
	defer v.done()
	r.W.Send(http.StatusOK, "application/json; charset=utf-8", s.answers(v, r.Body)+"\n")
}

// answers does for jsonrpc-core what visit.answers does for geth: its texts are others.
func (s *solana) answers(v *visit, body []byte) (answer string) {
	reply := func(id json.RawMessage, x any, err error) string {
		if len(id) == 0 {
			id = null
		}
		if err == nil {
			return `{"jsonrpc":"2.0","result":` + web.Compact.JSON(x) + `,"id":` + string(id) + `}`
		}
		t := asTrouble(err)
		o := web.O{"code", t.code, "message", t.text}
		if t.data != nil {
			o = append(o, "data", t.data)
		}
		return `{"jsonrpc":"2.0","error":` + web.Compact.JSON(o) + `,"id":` + string(id) + `}`
	}
	one := func(r *request) string {
		if !r.fine || r.Version != "2.0" || r.Method == "" {
			return reply(r.ID, nil, &trouble{code: -32600, text: "Invalid request"})
		}
		v.note(r.Method, r.Params)
		x, err := s.answer(v, r)
		if len(r.ID) == 0 {
			return ""
		}
		return reply(r.ID, x, err)
	}
	if body = []byte(strings.TrimSpace(string(body))); !v.waits {
		v.working(strings.HasPrefix(string(body), "["), func() { answer = s.answers(v, body) })
		return answer
	}
	broken := reply(nil, nil, &trouble{code: -32700, text: "Parse error"})
	if !json.Valid(body) {
		return broken
	}
	if body[0] != '[' {
		r := &request{}
		if jsonsize.Decode(v.ctx, body, r) != nil {
			return broken
		}
		return one(r)
	}
	var l []*request
	if jsonsize.Decode(v.ctx, body, &l) != nil {
		return broken
	}
	var out []string
	size := 0
	for _, r := range l {
		if r == nil {
			r = &request{}
		}
		if size > 4<<20 || budget.Rest(v.ctx) != nil {
			break
		}
		if x := one(r); x != "" && v.room(len(x)) {
			out, size = append(out, x), size+len(x)
		}
	}
	return "[" + strings.Join(out, ",") + "]"
}

func slotAt(t time.Time) int64 {
	return solSlot + int64(t.Sub(time.Unix(solTime, 0)).Seconds()*solRate)
}

func slotTimeOf(n int64) int64 { return solTime + int64(float64(n-solSlot)/solRate) }

func (s *solana) hash(label string, n int64) string {
	return coin.Base58(coin.Keccak([]byte(s.seed), []byte("solana/"+label), binary.BigEndian.AppendUint64(nil, uint64(n)))) //nolint:gosec // only noise
}

// others are the machines of the network, none of which exists.
func (s *solana) others() web.A {
	l := web.A{}
	for i := range 640 {
		r := s.seed.Rand("solana/peer/" + strconv.Itoa(i))
		at := world.Stranger(s.m, r).String()
		port := 8000 + 100*(r.IntN(9)/7)
		on := func(n int) string { return at + ":" + strconv.Itoa(port+n) }
		v := []string{SolanaVersion, SolanaVersion, SolanaVersion, "4.5.0", "4.4.3"}[r.IntN(5)]
		var rpc any
		if r.IntN(12) == 0 {
			rpc = at + ":8899"
		}
		l = append(l, web.O{"clientId", []string{"JitoLabs", "Agave", "Agave", "Frankendancer"}[r.IntN(4)], "featureSet", SolanaFeatures, "gossip", on(0), "pubkey", s.hash("node", int64(i)), "pubsub", nil, "rpc", rpc, "serveRepair", on(7), "shredVersion", 50093, "tpu", nil, "tpuForwards", nil, "tpuForwardsQuic", on(3), "tpuQuic", on(2), "tvu", on(1), "version", v})
	}
	return l
}

// has is what an account holds now: lamports, or units of its token.
func (s *solana) has(p *pouch, account string) int64 {
	n := int64(0)
	switch account {
	case s.owner:
		n = s.w.Lamports
	case s.tokens[0]:
		n = s.w.Ether[1].Dollars[1] * 3
	case s.tokens[1]:
		n = s.w.Ether[1].Dollars[0]
	case s.w.NodeIdentity(s.m):
		n = 1_200_000_000 + int64(s.seed.Int("solana/node/has", 4_000_000_000))
	}
	for _, x := range p.sent {
		if x.Payer == account {
			n -= 5000
		}
		for _, t := range x.Transfers {
			if t.From == account {
				n -= int64(t.Units) //nolint:gosec // checked when it was sent
			}
			if t.To == account {
				n += int64(t.Units) //nolint:gosec // checked when it was sent
			}
		}
	}
	return max(n, 0)
}

func (s *solana) mint(account string) string {
	switch account {
	case s.tokens[0]:
		return coin.SolanaUSDC
	case s.tokens[1]:
		return coin.SolanaUSDT
	}
	return ""
}

// asked is one call.
type asked struct {
	*solana
	v    *visit
	p    *pouch
	slot int64
	now  time.Time
	l    []json.RawMessage
}

func (s *solana) answer(v *visit, r *request) (any, error) {
	do, ok := solanaCalls[r.Method]
	if !ok {
		return nil, &trouble{code: -32601, text: "Method not found"}
	}
	q := &asked{solana: s, v: v, p: s.pouches.For(v.s.Src.Addr()), now: time.Now()}
	q.slot = slotAt(q.now)
	if b := strings.TrimSpace(string(r.Params)); b != "" && b != "null" && json.Unmarshal([]byte(b), &q.l) != nil {
		return nil, &trouble{code: -32602, text: "Invalid params: invalid type: map, expected a sequence."}
	}
	if len(q.l) < do.need {
		return nil, &trouble{code: -32602, text: "`params` should have at least " + strconv.Itoa(do.need) + " argument(s)"}
	}
	if v.spend(1) != nil {
		return nil, &trouble{code: -32005, text: "Node is behind by 151 slots"}
	}
	q.p.mu.Lock()
	defer q.p.mu.Unlock()
	return do.do(q)
}

func (q *asked) with(value any) web.O {
	return web.O{"context", web.O{"apiVersion", SolanaVersion, "slot", q.slot}, "value", value}
}

// key is an argument that is an address.
func (q *asked) key(i int) (string, error) {
	var s string
	if json.Unmarshal(q.l[i], &s) != nil {
		return "", &trouble{code: -32602, text: "Invalid params: invalid type: " + strings.Replace(kind(string(q.l[i])), "number", "integer", 1) + ", expected a string."}
	}
	b, err := coin.From58(s)
	if err != nil {
		return "", &trouble{code: -32602, text: "Invalid param: Invalid"}
	}
	if len(b) != 32 {
		return "", &trouble{code: -32602, text: "Invalid param: WrongSize"}
	}
	return s, nil
}

// option is a field of the object with the options.
func (q *asked) option(name string) string {
	for _, l := range q.l {
		var m map[string]any
		if json.Unmarshal(l, &m) == nil {
			if s, ok := m[name]; ok {
				return fmt.Sprint(s)
			}
		}
	}
	return ""
}

type solanaCall struct {
	need int
	do   func(q *asked) (any, error)
}

var solanaCalls map[string]solanaCall

func init() {
	is := func(v any) func(*asked) (any, error) { return func(*asked) (any, error) { return v, nil } }
	num := func(f func(q *asked) int64) func(*asked) (any, error) {
		return func(q *asked) (any, error) { return f(q), nil }
	}
	solanaCalls = map[string]solanaCall{
		"getVersion": {0, is(web.O{"feature-set", SolanaFeatures, "solana-core", SolanaVersion})}, "getHealth": {0, is("ok")}, "getGenesisHash": {0, is("5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d")},
		"getIdentity": {0, func(q *asked) (any, error) { return web.O{"identity", q.w.NodeIdentity(q.m)}, nil }},
		"getSlot":     {0, num(func(q *asked) int64 { return q.slot })}, "getBlockHeight": {0, num(func(q *asked) int64 { return q.height() })}, "getTransactionCount": {0, num(func(q *asked) int64 { return solSpent + (q.slot-solSlot)*374 })},
		"getFirstAvailableBlock": {0, num(func(q *asked) int64 { return q.slot - 402_117 })}, "minimumLedgerSlot": {0, num(func(q *asked) int64 { return q.slot - 402_117 })}, "getMaxRetransmitSlot": {0, num(func(q *asked) int64 { return q.slot })}, "getMaxShredInsertSlot": {0, num(func(q *asked) int64 { return q.slot + 1 })},
		"getEpochInfo": {0, func(q *asked) (any, error) {
			return web.O{"absoluteSlot", q.slot, "blockHeight", q.height(), "epoch", q.slot / solEpoch, "slotIndex", q.slot % solEpoch, "slotsInEpoch", solEpoch, "transactionCount", solSpent + (q.slot-solSlot)*374}, nil
		}},
		"getEpochSchedule": {0, is(web.O{"firstNormalEpoch", 0, "firstNormalSlot", 0, "leaderScheduleSlotOffset", solEpoch, "slotsPerEpoch", solEpoch, "warmup", false})},
		"getLatestBlockhash": {0, func(q *asked) (any, error) {
			return q.with(web.O{"blockhash", q.hash("block", q.slot), "lastValidBlockHeight", q.height() + 150}), nil
		}},
		"isBlockhashValid": {1, func(q *asked) (any, error) {
			k, err := q.key(0)
			ok := false
			for n := q.slot; n > q.slot-150 && !ok; n-- {
				ok = q.hash("block", n) == k
			}
			return q.with(ok), err
		}},
		"getBlockTime": {1, func(q *asked) (any, error) {
			var n int64
			if json.Unmarshal(q.l[0], &n) != nil || n < 0 || n > q.slot {
				return nil, &trouble{code: -32004, text: fmt.Sprintf("Block not available for slot %d", n)}
			}
			return slotTimeOf(n), nil
		}},
		"getBlock": {1, func(q *asked) (any, error) {
			return nil, &trouble{code: -32004, text: "Block not available for slot " + string(q.l[0])}
		}},
		"getMinimumBalanceForRentExemption": {1, func(q *asked) (any, error) {
			var n int64
			if json.Unmarshal(q.l[0], &n) != nil || n < 0 || n > 10<<20 {
				return nil, &trouble{code: -32602, text: "Invalid params: invalid value"}
			}
			return (n + 128) * 2575, nil // it was 6960 for years
		}},
		"getRecentPrioritizationFees": {0, func(q *asked) (any, error) {
			l := web.A{}
			for n := q.slot - 149; n <= q.slot; n++ {
				l = append(l, web.O{"prioritizationFee", 0, "slot", n})
			}
			return l, nil
		}},
		"getRecentPerformanceSamples": {0, func(q *asked) (any, error) {
			n := 20
			if len(q.l) > 0 && (json.Unmarshal(q.l[0], &n) != nil || n < 0 || n > 720) {
				return nil, &trouble{code: -32602, text: "Invalid limit; max 720"}
			}
			l := web.A{}
			for i := range int64(n) {
				at := q.slot/278*278 - 278*i
				k := 86_000 + int64(q.seed.Int(fmt.Sprint("solana/sample/", at), 60_000))
				l = append(l, web.O{"numNonVoteTransactions", k, "numSlots", 278, "numTransactions", k, "samplePeriodSecs", 60, "slot", at})
			}
			return l, nil
		}},
		"getSupply": {0, func(q *asked) (any, error) {
			burnt := (q.slot - solSlot) * 91_712_500
			return q.with(web.O{"circulating", 596582226893464550 - burnt, "nonCirculating", int64(43275323639148308), "nonCirculatingAccounts", web.A{}, "total", 639857550532612858 - burnt}), nil
		}},
		"getClusterNodes": {0, func(q *asked) (any, error) {
			me := web.O{"clientId", "Agave", "featureSet", SolanaFeatures, "gossip", q.m.PublicIP.String() + ":8000", "pubkey", q.w.NodeIdentity(q.m), "pubsub", q.m.PublicIP.String() + ":8900", "rpc", q.m.PublicIP.String() + ":8899", "serveRepair", q.m.PublicIP.String() + ":8007", "shredVersion", 50093, "tpu", nil, "tpuForwards", nil, "tpuForwardsQuic", nil, "tpuQuic", nil, "tvu", q.m.PublicIP.String() + ":8001", "version", SolanaVersion}
			return append(web.A{me}, q.cluster()...), nil
		}},
		"getSlotLeader":  {0, func(q *asked) (any, error) { return q.hash("node", q.slot/4%640), nil }},
		"requestAirdrop": {2, func(*asked) (any, error) { return nil, &trouble{code: -32600, text: "Invalid request"} }},
		"getProgramAccounts": {1, func(q *asked) (any, error) {
			k, err := q.key(0)
			if err == nil {
				err = &trouble{code: -32010, text: k + " excluded from account secondary indexes; this RPC method unavailable for key"}
			}
			return nil, err
		}},

		"getBalance": {1, func(q *asked) (any, error) {
			k, err := q.key(0)
			if err != nil {
				return nil, err
			}
			if q.mint(k) != "" {
				return q.with(2039280), nil
			}
			return q.with(q.has(q.p, k)), nil
		}},
		"getAccountInfo": {1, func(q *asked) (any, error) {
			k, err := q.key(0)
			if err != nil {
				return nil, err
			}
			return q.with(q.account(k)), nil
		}},
		"getMultipleAccounts": {1, func(q *asked) (any, error) {
			var l []string
			if json.Unmarshal(q.l[0], &l) != nil || len(l) > 100 {
				return nil, &trouble{code: -32602, text: "Too many inputs provided; max 100"}
			}
			out := web.A{}
			for _, k := range l {
				out = append(out, q.account(k))
			}
			return q.with(out), nil
		}},
		"getTokenAccountsByOwner": {2, (*asked).tokensOf},
		"getTokenAccountBalance": {1, func(q *asked) (any, error) {
			k, err := q.key(0)
			if err == nil && q.mint(k) == "" {
				err = &trouble{code: -32602, text: "Invalid param: could not find account"}
			}
			if err != nil {
				return nil, err
			}
			return q.with(amountOf(q.has(q.p, k))), nil
		}},
		"getFeeForMessage":    {1, func(q *asked) (any, error) { return q.with(5000), nil }},
		"sendTransaction":     {1, func(q *asked) (any, error) { return q.send(true) }},
		"simulateTransaction": {1, func(q *asked) (any, error) { return q.send(false) }},
		"getSignatureStatuses": {1, func(q *asked) (any, error) {
			var l []string
			if json.Unmarshal(q.l[0], &l) != nil || len(l) > 256 {
				return nil, &trouble{code: -32602, text: "Too many inputs provided; max 256"}
			}
			out := web.A{}
			for _, k := range l {
				i := slices.IndexFunc(q.p.sent, func(x *landed) bool { return x.Signature == k })
				if i < 0 || q.p.sent[i].slot > q.slot {
					out = append(out, nil)
					continue
				}
				x := q.p.sent[i]
				how, n := x.progress(q.slot)
				out = append(out, web.O{"confirmationStatus", how, "confirmations", n, "err", nil, "slot", x.slot, "status", web.O{"Ok", nil}})
			}
			return q.with(out), nil
		}},
		"getSignaturesForAddress": {1, (*asked).signatures},
		"getTransaction":          {1, (*asked).transaction},
	}
}

func (q *asked) height() int64 { return solHeight + (q.slot-solSlot)*9989/10000 }

// progress is how sure the others are of a transaction.
func (x *landed) progress(slot int64) (string, any) {
	switch d := slot - x.slot; {
	case d < 2:
		return "processed", 0
	case d < 32:
		return "confirmed", d
	}
	return "finalized", nil
}

func amountOf(n int64) web.O {
	f := strconv.FormatFloat(float64(n)/1e6, 'f', -1, 64)
	return web.O{"amount", strconv.FormatInt(n, 10), "decimals", 6, "uiAmount", web.Raw(pick(strings.Contains(f, "."), f, f+".0")), "uiAmountString", f}
}

func (q *asked) account(k string) any {
	about := func(lamports int64, owner string, data any, space int, runs bool) any {
		return web.O{"data", data, "executable", runs, "lamports", lamports, "owner", owner, "rentEpoch", web.Raw("18446744073709551615"), "space", space}
	}
	how := q.option("encoding")
	if m := q.mint(k); m != "" {
		if how == "jsonParsed" {
			return about(2039280, coin.TokenProgram, web.O{"parsed", web.O{"info", web.O{"isNative", false, "mint", m, "owner", q.owner, "state", "initialized", "tokenAmount", amountOf(q.has(q.p, k))}, "type", "account"}, "program", "spl-token", "space", 165}, 165, false)
		}
		b := make([]byte, 165)
		a, _ := coin.From58(m)
		o, _ := coin.From58(q.owner)
		copy(b, a)
		copy(b[32:], o)
		binary.LittleEndian.PutUint64(b[64:], uint64(q.has(q.p, k))) //nolint:gosec // positive
		b[108] = 1
		return about(2039280, coin.TokenProgram, web.A{base64.StdEncoding.EncodeToString(b), "base64"}, 165, false)
	}
	if k == coin.SystemProgram || k == coin.TokenProgram {
		return about(1, "NativeLoader1111111111111111111111111111111", web.A{"c3lzdGVtX3Byb2dyYW0=", "base64"}, 14, true)
	}
	n := q.has(q.p, k)
	if n == 0 {
		return nil
	}
	return about(n, coin.SystemProgram, pick[any](how == "", "", web.A{"", how}), 0, false)
}

func (q *asked) tokensOf() (any, error) {
	k, err := q.key(0)
	if err != nil {
		return nil, err
	}
	l := web.A{}
	if k == q.owner {
		for _, t := range q.tokens {
			if m := q.option("mint"); m == "" || m == q.mint(t) {
				if p := q.option("programId"); p == "" || p == coin.TokenProgram {
					l = append(l, web.O{"account", q.account(t), "pubkey", t})
				}
			}
		}
	}
	return q.with(l), nil
}

// send takes a transaction, or only says what would come of it.
func (q *asked) send(real bool) (any, error) {
	var s string
	bad := &trouble{code: -32602, text: "failed to deserialize transaction"}
	if json.Unmarshal(q.l[0], &s) != nil || len(s) > 4000 {
		return nil, bad
	}
	var b []byte
	var err error
	if q.option("encoding") == "base64" {
		b, err = base64.StdEncoding.DecodeString(s)
	} else {
		b, err = coin.From58(s)
	}
	if err != nil {
		return nil, &trouble{code: -32602, text: "invalid base" + pick(q.option("encoding") == "base64", "64", "58") + " encoding: " + err.Error()}
	}
	m, err := coin.ParseMove(b)
	if err != nil {
		return nil, bad
	}
	if !m.Signed && real {
		return nil, &trouble{code: -32003, text: "Transaction signature verification failure"}
	}
	if i := slices.IndexFunc(q.p.sent, func(x *landed) bool { return x.Signature == m.Signature }); real && i >= 0 {
		if q.p.sent[i].slot > q.slot {
			return m.Signature, nil // a client sends it again and again until it has landed
		}
		return nil, &trouble{code: -32002, text: "Transaction simulation failed: This transaction has already been processed", data: web.O{"accounts", nil, "err", "AlreadyProcessed", "innerInstructions", nil, "loadedAccountsDataSize", 0, "logs", web.A{}, "replacementBlockhash", nil, "returnData", nil, "unitsConsumed", 0}}
	}
	var why any
	text, logs := "", web.A{}
	fail := func(e any, t string) { why, text = e, t }
	have := q.has(q.p, m.Payer)
	if have == 0 {
		fail("AccountNotFound", "Attempt to debit an account but found no record of a prior credit.")
	} else if have < 5000 {
		fail("InsufficientFundsForFee", "Insufficient funds for fee")
	}
	left := map[string]int64{m.Payer: have - 5000} // of whom the transfers before took from or gave to
	of := func(who string) int64 {
		if _, ok := left[who]; !ok {
			left[who] = q.has(q.p, who)
		}
		return left[who]
	}
	for i, t := range m.Transfers {
		if why != nil {
			break
		}
		program := pick(t.Token == "", coin.SystemProgram, coin.TokenProgram)
		logs = append(logs, "Program "+program+" invoke [1]")
		if got := max(of(t.From), 0); t.Units > uint64(got) {
			logs = append(logs, pick(t.Token == "", fmt.Sprintf("Transfer: insufficient lamports %d, need %d", got, t.Units), "Program log: Error: insufficient funds"), "Program "+program+" failed: custom program error: 0x1")
			fail(web.O{"InstructionError", web.A{i, web.O{"Custom", 1}}}, fmt.Sprintf("Error processing Instruction %d: custom program error: 0x1", i))
			break
		}
		left[t.From] -= int64(t.Units)         //nolint:gosec // no more than was there
		left[t.To] = of(t.To) + int64(t.Units) //nolint:gosec // the same
		logs = append(logs, "Program "+program+" success")
	}
	q.robbed(m, why == nil && real)
	result := web.O{"accounts", nil, "err", why, "innerInstructions", nil, "loadedAccountsDataSize", 206, "logs", logs, "replacementBlockhash", nil, "returnData", nil, "unitsConsumed", 150 * len(m.Programs)}
	if !real {
		return q.with(result), nil
	}
	if why != nil {
		return nil, &trouble{code: -32002, text: "Transaction simulation failed: " + text, data: result}
	}
	if len(q.p.sent) >= maxSent || !q.p.q.Add(4*len(b)+512) {
		return nil, &trouble{code: -32005, text: "Node is unhealthy"}
	}
	q.p.sent = append(q.p.sent, &landed{m, b, q.slot + 3})
	return m.Signature, nil
}

// robbed writes down where coins were sent: those of the wallet as a theft, and others with the request.
func (q *asked) robbed(m *coin.Move, done bool) {
	for i, t := range m.Transfers {
		if i > 20 || t.From != q.owner && q.mint(t.From) == "" {
			continue
		}
		asset, units := "SOL", 9
		switch q.mint(t.From) {
		case coin.SolanaUSDC:
			asset, units = "USDC", 6
		case coin.SolanaUSDT:
			asset, units = "USDT", 6
		}
		d := map[string]any{"chain": "solana", "asset": asset, "amount": coin.Ether(new(big.Int).SetUint64(t.Units), units), "units": strconv.FormatUint(t.Units, 10), "from": q.owner, "to": t.To, "via": "sendTransaction"}
		if done {
			d["hash"] = m.Signature
		}
		if m.Signed && m.Payer == q.owner { // which nobody can do without the key from the disk
			d["key"] = "Solana key"
		}
		q.v.theft(d)
	}
}

func (q *asked) signatures() (any, error) {
	k, err := q.key(0)
	if err != nil {
		return nil, err
	}
	l := web.A{}
	add := func(sig string, slot int64, how string) {
		l = append(l, web.O{"blockTime", slotTimeOf(slot), "confirmationStatus", how, "err", nil, "memo", nil, "signature", sig, "slot", slot, "transactionIndex", len(sig)*7 + int(slot%900)})
	}
	for _, x := range slices.Backward(q.p.sent) {
		if x.slot <= q.slot && (x.Payer == k || slices.ContainsFunc(x.Transfers, func(t coin.Transfer) bool { return t.From == k || t.To == k })) {
			how, _ := x.progress(q.slot)
			add(x.Signature, x.slot, how)
		}
	}
	if k == q.owner {
		slot := int64(solSlot)
		for i := range int64(6) {
			slot -= 900_000 + int64(q.seed.Int(fmt.Sprint("solana/old/", i), 9_000_000))
			a, _ := coin.From58(q.hash("sig", i))
			b, _ := coin.From58(q.hash("sig/2", i))
			add(coin.Base58(append(a, b...)), slot, "finalized")
		}
	}
	if n, err := strconv.Atoi(q.option("limit")); err == nil && n >= 0 && n < len(l) {
		l = l[:n]
	}
	return l, nil
}

func (q *asked) transaction() (any, error) {
	var sig string
	if json.Unmarshal(q.l[0], &sig) != nil {
		return nil, &trouble{code: -32602, text: "Invalid params: invalid type: map, expected a string."}
	}
	for _, x := range q.p.sent {
		if x.Signature == sig && x.slot <= q.slot {
			return web.O{"blockTime", slotTimeOf(x.slot), "meta", web.O{"computeUnitsConsumed", 150 * len(x.Programs), "err", nil, "fee", 5000, "innerInstructions", web.A{}, "logMessages", web.A{}, "rewards", web.A{}, "status", web.O{"Ok", nil}}, "slot", x.slot, "transaction", web.A{base64.StdEncoding.EncodeToString(x.raw), "base64"}, "version", "legacy"}, nil
		}
	}
	return nil, nil //nolint:nilnil // it answers null
}
