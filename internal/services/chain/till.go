package chain

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/coin"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
)

// spot is an address of the Bitcoin wallet.
type spot struct {
	address string
	index   uint32
	change  bool
}

// bill is an output that lies on one of them.
type bill struct {
	at    coin.Outpoint
	sat   int64
	spot  *spot
	block int64 // where it came from, or 0 while it is in no block
}

// entry is a line in the history of the wallet.
type entry struct {
	id           string
	sat, fee     int64 // negative for what was sent
	address      string
	label        string
	vout         int
	block, since int64
	raw          *coin.Spend // of what the visitor sent
}

// till is the Bitcoin wallet as one visitor left it.
type till struct {
	mu     sync.Mutex
	q      *wire.Quota
	b      *bitcoind
	sent   []*paid
	next   [2]uint32 // the next new address, and the next for change
	labels map[string]string
	login  string // the last that was written down
}

// fresh reports whether a login is another than the last: a client sends it with each request.
func (t *till) fresh(k string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	was := t.login
	t.login = k
	return was != k
}

type paid struct {
	*coin.Spend
	at  time.Time
	fee int64
}

type keptTill struct {
	Sent []struct {
		Raw wire.Raw  `json:"raw"`
		At  time.Time `json:"at"`
		Fee int64     `json:"fee"`
	} `json:"sent"`
	Next [2]uint32 `json:"next"`
}

// Save implements wire.Kept.
func (t *till) Save() []byte {
	t.mu.Lock()
	defer t.mu.Unlock()
	k := keptTill{Next: t.next}
	for _, p := range t.sent {
		k.Sent = append(k.Sent, struct {
			Raw wire.Raw  `json:"raw"`
			At  time.Time `json:"at"`
			Fee int64     `json:"fee"`
		}{wire.Raw(p.Raw()), p.at, p.fee})
	}
	b, _ := json.Marshal(k)
	return b
}

// Load implements wire.Kept.
func (t *till) Load(b []byte) {
	var k keptTill
	if json.Unmarshal(b, &k) != nil {
		return
	}
	for i := range t.next {
		t.next[i] = min(max(t.next[i], k.Next[i]), world.OwnAddresses)
	}
	for _, x := range k.Sent {
		if s, err := coin.ParseSpend([]byte(x.Raw)); err == nil {
			t.keep(s, x.At, x.Fee)
		}
	}
}

func (t *till) keep(s *coin.Spend, at time.Time, fee int64) bool {
	if len(t.sent) >= maxSent || !t.q.Add(1024+3*len(s.Raw())) {
		return false
	}
	t.sent = append(t.sent, &paid{s, at, fee})
	return true
}

// block is that in which something sent at a time is, or 0 if it still waits.
func (b *bitcoind) block(at time.Time, tip int64) int64 {
	if n := b.c.height(at) + 1; n <= tip {
		return n
	}
	return 0
}

// bills are what is there to be spent. All is what there ever was.
func (t *till) bills(tip int64, all bool) []bill {
	l := slices.Clone(t.b.first)
	spent := map[coin.Outpoint]bool{}
	for _, p := range t.sent {
		id, block := p.Hash(), t.b.block(p.at, tip)
		for i, o := range p.Out {
			if s := t.b.spots[string(o.Script)]; s != nil {
				l = append(l, bill{coin.Outpoint{Hash: id, Index: uint32(i)}, o.Sat, s, block}) //nolint:gosec // small
			}
		}
		for _, i := range p.In {
			spent[i.From] = true
		}
	}
	if all {
		return l
	}
	return slices.DeleteFunc(l, func(b bill) bool { return spent[b.at] })
}

func (t *till) balance(tip int64) (sat int64) {
	for _, b := range t.bills(tip, false) {
		sat += b.sat
	}
	return sat
}

// pay makes, signs and keeps a transaction. With less the fee is taken from what is sent, and with all it spends
// everything on the outputs that name no amount.
func (t *till) pay(out []coin.Output, less, all bool, rate int64, now time.Time) (*paid, error) {
	if len(out) == 0 && !all {
		return nil, &trouble{code: -6, text: "Transaction must have at least one recipient"}
	}
	tip := t.b.c.height(now)
	l := t.bills(tip, false)
	slices.SortStableFunc(l, func(a, b bill) int { return int((b.sat - a.sat) >> 8) })
	var want, have int64
	for _, o := range out {
		want += o.Sat
	}
	s := &coin.Spend{Version: 2, Lock: uint32(tip)} //nolint:gosec // small
	var from []bill
	size := func(n, outs int) int64 { return int64(11 + 68*n + 34*outs) }
	fee := int64(0)
	for _, b := range l {
		from, have = append(from, b), have+b.sat
		if fee = (size(len(from), len(out)+1)*rate + 999) / 1000; !all && have >= want+pick(less, 0, fee) {
			break
		}
	}
	s.Out = slices.Clone(out)
	switch {
	case all:
		fee = (size(len(from), len(out))*rate + 999) / 1000
		open := 0
		for _, o := range out {
			if o.Sat == 0 {
				open++
			}
		}
		if open == 0 {
			return nil, &trouble{code: -8, text: "Must provide at least one address without a specified amount"}
		}
		if have-fee-want < 294 {
			return nil, &trouble{code: -6, text: "Total value of UTXO pool too low to pay for transaction. Try using lower feerate or excluding uneconomic UTXOs with 'send_max' option."}
		}
		each := (have - fee - want) / int64(open)
		for i := range s.Out {
			if s.Out[i].Sat == 0 {
				s.Out[i].Sat = each
			}
		}
	case have < want+pick(less, 0, fee):
		return nil, &trouble{code: -6, text: "Insufficient funds"}
	default:
		if less {
			if s.Out[0].Sat -= fee; s.Out[0].Sat < 0 {
				return nil, &trouble{code: -6, text: "The transaction amount is too small to pay the fee"}
			} else if s.Out[0].Sat < 294 {
				return nil, &trouble{code: -6, text: "The transaction amount is too small to send after the fee has been deducted"}
			}
		} else {
			want += fee
		}
		if left := have - want; left > 1000 {
			at := int(t.next[1]) % 2 // its place tells nobody which one it is
			x, _ := coin.Script(t.b.address(true, t.next[1]))
			s.Out = slices.Insert(s.Out, min(at, len(s.Out)), coin.Output{Sat: left, Script: x})
			t.next[1] = min(t.next[1]+1, world.OwnAddresses-1)
		} else {
			fee += left
		}
	}
	for _, b := range from {
		s.In = append(s.In, coin.Input{From: b.at, Sequence: 0xfffffffd})
	}
	for i, b := range from {
		s.Sign(i, t.b.key(b.spot), b.sat)
	}
	if !t.keep(s, now, fee) {
		return nil, &trouble{code: -4, text: "Transaction creation failed"}
	}
	return t.sent[len(t.sent)-1], nil
}

// history is what the wallet has seen, the oldest first.
func (t *till) history(tip int64) (l []entry) {
	l = append(l, t.b.old...)
	for _, p := range t.sent {
		id := p.Hash()
		e := entry{id: coin.ID(id), fee: -p.fee, block: t.b.block(p.at, tip), since: p.at.Unix(), raw: p.Spend}
		for i, o := range p.Out {
			a, _ := coin.Payee(o.Script)
			s := t.b.spots[string(o.Script)]
			if s != nil && s.change {
				continue
			}
			x := e
			x.address, x.sat, x.vout = a, -o.Sat, i
			l = append(l, x)
			if s != nil {
				x.sat, x.fee, x.label = o.Sat, 0, t.label(a)
				l = append(l, x)
			}
		}
	}
	return l
}

func (t *till) label(a string) string {
	if s, ok := t.labels[a]; ok {
		return s
	}
	return t.b.labels[a]
}

// robbed writes down where the coins of the wallet were sent. p is nil if they stayed.
func (t *till) robbed(s *svc.Session, via string, out []coin.Output, p *paid) {
	id := ""
	if p != nil {
		id = coin.ID(p.Hash())
		out = p.Out
	}
	for i, o := range out {
		if t.b.spots[string(o.Script)] != nil || i > 20 {
			continue
		}
		to, _ := coin.Payee(o.Script)
		if to == "" && o.Sat == 0 {
			continue
		}
		d := map[string]any{"chain": "bitcoin", "asset": "BTC", "amount": btc(o.Sat), "units": fmt.Sprint(o.Sat), "from": t.b.w.Receive(0), "to": to, "via": via}
		if p == nil && o.Sat == 0 {
			d["amount"], d["units"] = "all", ""
		}
		if id != "" {
			d["hash"] = id
		}
		Theft(s, d)
	}
}

// btc is an amount as Bitcoin Core writes it.
func btc(sat int64) string {
	sign := ""
	if sat < 0 {
		sign, sat = "-", -sat
	}
	return fmt.Sprintf("%s%d.%08d", sign, sat/1e8, sat%1e8)
}

func coins(sat int64) web.Raw { return web.Raw(btc(sat)) }

// decoded is a transaction in words.
func decoded(s *coin.Spend) web.O {
	in, out := web.A{}, web.A{}
	for _, i := range s.In {
		o := web.O{"txid", coin.ID(i.From.Hash), "vout", i.From.Index, "scriptSig", web.O{"asm", hex.EncodeToString(i.Script), "hex", hex.EncodeToString(i.Script)}}
		if len(i.Witness) > 0 {
			w := web.A{}
			for _, x := range i.Witness {
				w = append(w, hex.EncodeToString(x))
			}
			o = append(o, "txinwitness", w)
		}
		in = append(in, append(o, "sequence", i.Sequence))
	}
	for i, o := range s.Out {
		out = append(out, web.O{"value", coins(o.Sat), "n", i, "scriptPubKey", script(o.Script)})
	}
	w := s.Weight()
	return web.O{"txid", coin.ID(s.Hash()), "hash", coin.ID(s.WHash()), "version", s.Version, "size", len(s.Raw()), "vsize", (w + 3) / 4, "weight", w, "locktime", s.Lock, "vin", in, "vout", out}
}

func script(b []byte) web.O {
	a, kind := coin.Payee(b)
	desc := "raw(" + hex.EncodeToString(b) + ")"
	if a != "" {
		desc = "addr(" + a + ")"
	}
	o := web.O{"asm", coin.Assembly(b), "desc", coin.Described(desc), "hex", hex.EncodeToString(b)}
	if a != "" {
		o = append(o, "address", a)
	}
	return append(o, "type", kind)
}

var sum = regexp.MustCompile(`^-?(0|[1-9][0-9]{0,30})(\.[0-9]{1,30})?([eE][+-]?[0-9]{1,2})?$`)

// sats reads an amount, which may be a number or a text, and which Python writes as 1e-05 when it is small.
func sats(raw string) (int64, error) {
	if raw == "" || !strings.ContainsAny(raw[:1], `"-0123456789`) {
		return 0, &trouble{code: -3, text: "Amount is not a number or string"}
	}
	s := strings.Trim(raw, `"`)
	n, ok := new(big.Rat), sum.MatchString(s)
	if ok {
		_, ok = n.SetString(s)
	}
	n.Mul(n, big.NewRat(1e8, 1))
	switch {
	case !ok || !n.IsInt():
		return 0, &trouble{code: -3, text: "Invalid amount"}
	case n.Sign() < 0 || n.Cmp(big.NewRat(21e14, 1)) > 0:
		return 0, &trouble{code: -3, text: "Amount out of range"}
	}
	return n.Num().Int64(), nil
}
