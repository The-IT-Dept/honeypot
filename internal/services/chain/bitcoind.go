package chain

import (
	"bytes"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/coin"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/httpx"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/jsonsize"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
)

// The calls that Bitcoin Core has, as its own help lists them (MIT licence).
//
//go:embed bitcoin-help.txt
var bitcoinHelp string

// BitcoinVersion is that of Bitcoin Core.
const BitcoinVersion = "32.1.0"

const untyped = "\x00type" // a Content-Type that the server adds by itself, after the others

// libevent is the server in Bitcoin Core.
var libevent = web.Style{Order: []string{"WWW-Authenticate", "Content-Type", "Cache-Control", "*", "Date", "Content-Length", untyped, "Connection"}, JSON: web.Compact, Wait: httpx.Wait{First: 30 * time.Second, Next: 30 * time.Second},
	Bad: "HTTP/1.1 400 Bad Request\r\nContent-Type: text/html; charset=ISO-8859-1\r\nConnection: close\r\nDate: {date}\r\nContent-Length: 0\r\n\r\n"}

// bitcoind is the node of a machine, with its wallet.
type bitcoind struct {
	d      svc.Deps
	m      *identity.Machine
	w      *world.Wallets
	c      satoshi
	first  []bill           // what lies in the wallet before anybody comes
	old    []entry          // and how it came there
	spots  map[string]*spot // by their scripts
	labels map[string]string
	tills  *wire.Sources[*till]
}

var bitcoinds = struct {
	sync.Mutex
	m map[*identity.Machine]*bitcoind
}{m: map[*identity.Machine]*bitcoind{}}

func bitcoindOf(d svc.Deps) *bitcoind {
	bitcoinds.Lock()
	defer bitcoinds.Unlock()
	if b := bitcoinds.m[d.Machine]; b != nil {
		return b
	}
	if len(bitcoinds.m) >= 16 { // there is one in a process, except in tests
		clear(bitcoinds.m)
	}
	w := world.WalletsOf(d.Machine)
	b := &bitcoind{d: d, m: d.Machine, w: w, c: satoshi{d.Machine.Seed}, spots: map[string]*spot{}, labels: map[string]string{}}
	var all [2][]*spot
	for k := range all {
		for i := range uint32(world.OwnAddresses) {
			s := &spot{pick(k == 1, w.Change, w.Receive)(i), i, k == 1}
			x, _ := coin.Script(s.address)
			b.spots[string(x)] = s
			all[k] = append(all[k], s)
		}
	}
	names := w.Labels(d.Machine)
	b.labels[all[0][0].address], b.labels[all[0][1].address] = names[0], names[1]
	b.fill(all)
	b.tills = wire.SourcesOf(d, "bitcoind", func(q *wire.Quota) *till {
		return &till{q: q, b: b, next: [2]uint32{8, 2}, labels: map[string]string{}}
	})
	bitcoinds.m[d.Machine] = b
	return b
}

// fill makes up how the coins came into the wallet: some receipts, and one payment of which the change is still there.
func (b *bitcoind) fill(all [2][]*spot) {
	n := func(label string, i, below int) int64 { return int64(b.c.n("wallet/"+label, uint64(i), below)) } //nolint:gosec // small
	id := func(i int) [32]byte { return b.c.noise("wallet/tx", uint64(i)) }                                //nolint:gosec // small
	parts := int(3 + n("parts", 0, 4))
	block := b.c.height(b.w.Born) + 2000
	each := (int64(tipBlock) - 3000 - block) / int64(parts+2)
	left := b.w.Sat
	for i := range parts {
		sat := left
		if i < parts-1 {
			sat = left * (200 + n("part", i, 500)) / 1000
			if n("round", i, 3) > 0 {
				sat = sat/100000*100000 + 1 - 1
			}
		}
		left -= sat
		at := block + each*int64(i+1) + n("block", i, int(each/2))
		if i == 0 { // what was left of an older one
			paid, fee := 1_000_000+n("paid", 0, 90)*100_000, 1400+n("oldfee", 0, 9000)
			first, h := sat+paid+fee, id(100)
			from := at - 1 - n("wait", 0, int(each/3))
			b.old = append(b.old, entry{id: coin.ID(h), sat: first, address: all[0][0].address, label: b.labels[all[0][0].address], block: from, since: b.c.time(from) - 700, vout: 1})
			to := b.c.noise("wallet/payee", 0)
			b.old = append(b.old, entry{id: coin.ID(id(0)), sat: -paid, fee: -fee, address: coin.Segwit("bc", 0, to[:20]), block: at, since: b.c.time(at) - 500})
			b.first = append(b.first, bill{coin.Outpoint{Hash: id(0), Index: 1}, sat, all[1][0], at})
			continue
		}
		s := all[0][min(i, 7)]
		vout := uint32(n("vout", i, 4)) //nolint:gosec // small
		b.first = append(b.first, bill{coin.Outpoint{Hash: id(i), Index: vout}, sat, s, at})
		b.old = append(b.old, entry{id: coin.ID(id(i)), sat: sat, address: s.address, label: b.labels[s.address], vout: int(vout), block: at, since: b.c.time(at) - 400})
	}
}

func (b *bitcoind) address(change bool, i uint32) string {
	return pick(change, b.w.Change, b.w.Receive)(min(i, world.OwnAddresses-1))
}

func (b *bitcoind) key(s *spot) coin.Key {
	return b.w.Bitcoin.At(84|coin.Hard, coin.Hard, coin.Hard, pick[uint32](s.change, 1, 0), s.index).Key
}

func init() {
	web.Register("bitcoind", func(d svc.Deps) *web.App {
		b := bitcoindOf(d)
		d.Access.Own(b.w.RPC[0], b.w.RPC[1])
		root := func(r *web.Req) { b.serve(r) }
		return &web.App{Style: libevent, MaxBody: 4 << 20, Routes: []web.Route{web.On("", "/", root), web.On("", "/wallet/{name}", root)}, Missing: func(r *web.Req) {
			r.W.Set("Cache-Control", "no-store")
			r.W.Set(untyped, "text/html; charset=ISO-8859-1")
			r.W.WriteHeader(http.StatusNotFound)
		}}
	})
}

func (b *bitcoind) serve(r *web.Req) {
	html := func(code int, body string) {
		r.W.Set(untyped, "text/html; charset=ISO-8859-1")
		r.W.WriteHeader(code)
		_, _ = r.W.Write([]byte(body))
	}
	r.W.Tag(WalletRPC)
	if r.Method != http.MethodPost {
		html(http.StatusMethodNotAllowed, "JSONRPC server handles only POST requests")
		return
	}
	t := b.tills.For(r.Sess.Src.Addr())
	user, pass, ok := basic(r.Header.Get("Authorization"))
	if ok {
		known := user == b.w.RPC[0]
		ok = r.Deps.Access.Password(r.Sess.Src.Addr(), user, pass, known)
		if k := r.Sess.ID + "\n" + user + "\n" + pass; t.fresh(k) {
			wire.Login(r.Sess, user, pass, ok, "method", "basic")
		}
	}
	if !ok {
		r.W.Set("WWW-Authenticate", `Basic realm="jsonrpc"`)
		html(http.StatusUnauthorized, "")
		return
	}
	v := &visit{ctx: r.Context(), d: r.Deps, s: r.Sess}
	defer v.done()
	wallet, named := strings.CutPrefix(r.URL.Path, "/wallet/")
	code, body := v.core(r.Body, func(q *request) (any, error) {
		return b.answer(&order{till: t, v: v, now: time.Now(), wallet: wallet, named: named}, q)
	})
	if code == http.StatusNoContent {
		r.W.WriteHeader(code)
		return
	}
	r.W.Send(code, "application/json", body+"\n")
}

func basic(h string) (user, pass string, ok bool) {
	s, ok := strings.CutPrefix(h, "Basic ")
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if !ok || err != nil {
		return "", "", false
	}
	return strings.Cut(string(b), ":")
}

// core takes a request or a batch as Bitcoin Core does, which speaks JSON-RPC of the first version to those who do not
// ask for the second, and puts what went wrong into the status as well.
func (v *visit) core(body []byte, do func(*request) (any, error)) (code int, answer string) {
	old := func(id json.RawMessage, x any, err error) (int, string) {
		if len(id) == 0 {
			id = null
		}
		if err == nil {
			return http.StatusOK, `{"result":` + web.Compact.JSON(x) + `,"error":null,"id":` + string(id) + `}`
		}
		t, code := asTrouble(err), http.StatusInternalServerError
		switch t.code {
		case -32600:
			code = http.StatusBadRequest
		case -32601:
			code = http.StatusNotFound
		}
		return code, `{"result":null,"error":` + web.Compact.JSON(web.O{"code", t.code, "message", t.text}) + `,"id":` + string(id) + `}`
	}
	one := func(r *request) (int, string) {
		if !r.fine {
			return old(nil, nil, &trouble{code: -32600, text: "Invalid Request object"})
		}
		if r.Method == "" {
			return old(r.ID, nil, &trouble{code: -32600, text: "Missing method"})
		}
		x, err := do(r)
		if r.Version != "2.0" {
			return old(r.ID, x, err)
		}
		switch {
		case len(r.ID) == 0:
			return http.StatusNoContent, ""
		case err != nil:
			t := asTrouble(err)
			return http.StatusOK, `{"jsonrpc":"2.0","error":` + web.Compact.JSON(web.O{"code", t.code, "message", t.text}) + `,"id":` + string(r.ID) + `}`
		}
		return http.StatusOK, `{"jsonrpc":"2.0","result":` + web.Compact.JSON(x) + `,"id":` + string(r.ID) + `}`
	}
	body = bytes.TrimSpace(body)
	if !v.waits {
		v.working(bytes.HasPrefix(body, []byte("[")), func() { code, answer = v.core(body, do) })
		return code, answer
	}
	if !json.Valid(body) {
		return old(nil, nil, &trouble{code: -32700, text: "Parse error"})
	}
	switch body[0] {
	case '{':
		r := &request{}
		if jsonsize.Decode(v.ctx, body, r) != nil {
			return old(nil, nil, &trouble{code: -32700, text: "Parse error"})
		}
		return one(r)
	case '[':
		var l []*request
		if jsonsize.Decode(v.ctx, body, &l) != nil {
			return old(nil, nil, &trouble{code: -32700, text: "Parse error"})
		}
		var out []string
		size := 0
		for i, r := range l {
			if r == nil {
				r = &request{}
			}
			s := ""
			if i < maxBatch && size < maxAnswer && budget.Rest(v.ctx) == nil {
				_, s = one(r)
			}
			if s != "" && !v.room(len(s)) || i >= maxBatch || size >= maxAnswer {
				_, s = old(r.ID, nil, &trouble{code: -1, text: "std::bad_alloc"})
			}
			if s != "" {
				out, size = append(out, s), size+len(s)
			}
		}
		if len(l) > 0 && len(out) == 0 {
			return http.StatusNoContent, ""
		}
		return http.StatusOK, "[" + strings.Join(out, ",") + "]"
	}
	return old(nil, nil, &trouble{code: -32700, text: "Top-level object parse error"})
}

// use is how a call is made, by its name, and names what its arguments are called.
var use, names = func() (map[string]string, map[string][]string) {
	u, n := map[string]string{}, map[string][]string{}
	word := regexp.MustCompile(`"?([a-z_]+)"?`)
	for l := range strings.Lines(bitcoinHelp) {
		l = strings.TrimSpace(l)
		name, rest, _ := strings.Cut(l, " ")
		if name == "" || name == "==" {
			continue
		}
		u[name] = l
		if !strings.ContainsAny(rest, "[{") {
			for _, m := range word.FindAllStringSubmatch(rest, -1) {
				n[name] = append(n[name], m[1])
			}
		}
	}
	const fees = " conf_target estimate_mode fee_rate"
	for k, s := range map[string]string{"send": "outputs" + fees + " options version", "sendall": "recipients" + fees + " options", "sendmany": "dummy amounts minconf comment subtractfeefrom replaceable" + fees + " verbose", "listunspent": "minconf maxconf addresses include_unsafe query_options",
		"importdescriptors": "requests", "createrawtransaction": "inputs outputs locktime replaceable version", "signrawtransactionwithwallet": "hexstring prevtxs sighashtype", "fundrawtransaction": "hexstring options iswitness", "testmempoolaccept": "rawtxs maxfeerate", "scantxoutset": "action scanobjects", "logging": "include exclude",
		"estimatesmartfee": "conf_target estimate_mode options", "bumpfee": "txid options", "gethdkeys": "options", "lockunspent": "unlock transactions persistent", "getblocktemplate": "template_request", "signrawtransactionwithkey": "hexstring privkeys prevtxs sighashtype"} {
		n[k] = strings.Fields(s)
	}
	return u, n
}()

// order is a call of one visitor.
type order struct {
	*till
	v      *visit
	b      *bitcoind
	now    time.Time
	tip    int64
	wallet string // that the path names
	named  bool
	args   []json.RawMessage
	method string
}

// raw is an argument, or nothing where it was left out.
func (c *order) raw(i int) string {
	if i < len(c.args) && string(c.args[i]) != "null" {
		return string(c.args[i])
	}
	return ""
}

func (c *order) text(i int) (string, error) {
	var s string
	if r := c.raw(i); r != "" && json.Unmarshal(c.args[i], &s) != nil {
		return "", &trouble{code: -3, text: "JSON value of type " + kind(r) + " is not of expected type string"}
	}
	return s, nil
}

func (c *order) number(i int, other int64) (int64, error) {
	r := c.raw(i)
	if r == "" {
		return other, nil
	}
	var n int64
	if json.Unmarshal(c.args[i], &n) != nil {
		if kind(r) == "number" {
			return 0, &trouble{code: -1, text: "JSON integer out of range"}
		}
		name := "?"
		if l := names[c.method]; i < len(l) {
			name = l[i]
		}
		return 0, &trouble{code: -3, text: fmt.Sprintf("Wrong type passed:\n{\n    \"Position %d (%s)\": \"JSON value of type %s is not of expected type number\"\n}", i+1, name, kind(r))}
	}
	return n, nil
}

func (c *order) yes(i int) bool { return c.raw(i) == "true" || c.raw(i) == "1" }

func kind(r string) string {
	switch r[0] {
	case '"':
		return "string"
	case '{':
		return "object"
	case '[':
		return "array"
	case 't', 'f':
		return "bool"
	}
	return "number"
}

// answer looks up a call and puts its arguments in order.
func (b *bitcoind) answer(c *order, r *request) (any, error) {
	c.b, c.method, c.args = b, r.Method, nil
	c.v.note(r.Method, r.Params)
	u, ok := use[r.Method]
	do := satoshis[r.Method]
	if !ok {
		return nil, &trouble{code: -32601, text: "Method not found"}
	}
	switch p := bytes.TrimSpace(r.Params); {
	case len(p) == 0 || string(p) == "null":
	case p[0] == '[':
		_ = json.Unmarshal(p, &c.args)
	case p[0] == '{':
		var m map[string]json.RawMessage
		_ = json.Unmarshal(p, &m)
		if l, ok := m["args"]; ok && json.Unmarshal(l, &c.args) == nil {
			delete(m, "args")
		}
		for k, x := range m {
			i := slices.Index(names[r.Method], k)
			if i < 0 {
				return nil, &trouble{code: -8, text: "Unknown named parameter " + event.Cut(k, 100)}
			}
			for len(c.args) <= i {
				c.args = append(c.args, null)
			}
			c.args[i] = x
		}
	default:
		return nil, &trouble{code: -32600, text: "Params must be an array or object"}
	}
	most := max(len(names[r.Method]), do.need)
	if len(c.args) > most || do.do != nil && len(c.args) < do.need {
		return nil, &trouble{code: -1, text: u + "\n"}
	}
	if do.do == nil {
		return nil, &trouble{code: -1, text: u + "\n"} // it is there, and nobody has got it right yet
	}
	if do.wallet && c.named && c.wallet != b.w.Name {
		return nil, &trouble{code: -18, text: "Requested wallet does not exist or is not loaded"}
	}
	work := 0
	if do.wallet || slices.Contains([]string{"getblock", "getpeerinfo", "getrawmempool", "testmempoolaccept", "sendrawtransaction", "decoderawtransaction"}, r.Method) {
		work = 1 // the rest are looked up, and a batch may well have a thousand of them
	}
	if err := c.v.spend(work); err != nil {
		return nil, &trouble{code: -28, text: "Request rejected because http work queue depth exceeded"}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.tip = b.c.height(c.now)
	return do.do(c)
}
