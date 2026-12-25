package chain

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/coin"
	"github.com/the-it-dept/honeypot/internal/httpx"
	"github.com/the-it-dept/honeypot/internal/jsonsize"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
)

// Monero's clock, looked up on 25 December 2026: a block every two minutes.
const (
	xmrBlock = 3835761
	xmrTime  = 1798212971
)

// epee is the server in Monero's programs.
var epee = web.Style{Order: []string{"Server", "Content-Length", "Content-Type", "Last-Modified", "Accept-Ranges", "*", "Connection"}, Fixed: map[string]string{"Server": "Epee-based", "Accept-Ranges": "bytes"}, JSON: web.Compact, Wait: httpx.Wait{First: 30 * time.Second, Next: 120 * time.Second},
	Bad: "HTTP/1.1 400 Bad request\r\nServer: Epee-based\r\nContent-Length: 0\r\nContent-Type: text/plain\r\nLast-Modified: {date}\r\nAccept-Ranges: bytes\r\n\r\n"}

// chest is what one visitor sent from the wallet of Monero.
type chest struct {
	mu   sync.Mutex
	q    *wire.Quota
	Sent []xmr `json:"sent"`
}

type xmr struct {
	To  string    `json:"to"`
	N   int64     `json:"n"`
	Fee int64     `json:"fee"`
	ID  string    `json:"id"`
	At  time.Time `json:"at"`
}

// Save implements wire.Kept.
func (c *chest) Save() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	b, _ := json.Marshal(c.Sent)
	return b
}

// Load implements wire.Kept.
func (c *chest) Load(b []byte) {
	var l []xmr
	if json.Unmarshal(b, &l) == nil && len(l) <= maxSent && c.q.Add(400*len(l)) {
		c.Sent = l
	}
}

func init() {
	web.Register("monero-wallet-rpc", func(d svc.Deps) *web.App {
		w := world.WalletsOf(d.Machine)
		chests := wire.SourcesOf(d, "monero-wallet-rpc", func(q *wire.Quota) *chest { return &chest{q: q} })
		return &web.App{Style: epee, MaxBody: 1 << 20, Routes: []web.Route{web.On("", "/json_rpc", func(r *web.Req) {
			r.W.Tag(WalletRPC)
			c := chests.For(r.Sess.Src.Addr())
			r.W.Set("Last-Modified", time.Now().UTC().Format(http.TimeFormat))
			r.W.Send(http.StatusOK, "application/json", moneroAnswer(&visit{ctx: r.Context(), d: r.Deps, s: r.Sess}, w, c, r.Body))
		})}, Missing: func(r *web.Req) {
			r.W.Set("Last-Modified", time.Now().UTC().Format(http.TimeFormat))
			r.W.Set("Content-Type", "text/plain")
			r.W.WriteHeader(http.StatusNotFound)
		}}
	})
}

// epeeJSON is how the program lays out its answers.
func epeeJSON(v any, in string) string {
	switch v := v.(type) {
	case web.O:
		var l []string
		for i := 0; i+1 < len(v); i += 2 {
			l = append(l, in+"  "+web.Compact.JSON(v[i])+": "+epeeJSON(v[i+1], in+"  "))
		}
		if len(l) == 0 {
			return "{\n" + in + "}"
		}
		return "{\n" + strings.Join(l, ",\n") + "\n" + in + "}"
	case web.A:
		var l []string
		for _, x := range v {
			l = append(l, epeeJSON(x, in))
		}
		return "[" + strings.Join(l, ",") + "]"
	case string:
		return strings.ReplaceAll(web.Compact.JSON(v), "/", `\/`)
	}
	return web.Compact.JSON(v)
}

func moneroAnswer(v *visit, w *world.Wallets, c *chest, body []byte) string {
	var r request
	if !json.Valid(body) || jsonsize.Decode(v.ctx, body, &r) != nil || !r.fine {
		return epeeJSON(web.O{"error", web.O{"code", -32600, "message", "Invalid Request"}, "id", 0, "jsonrpc", "2.0"}, "")
	}
	id := any(0)
	if len(r.ID) > 0 && r.ID[0] != '{' && r.ID[0] != '[' {
		id = r.ID
	}
	v.note(r.Method, r.Params)
	x, err := monero(v, w, c, &r)
	if err != nil {
		t := asTrouble(err)
		return epeeJSON(web.O{"error", web.O{"code", t.code, "message", t.text}, "id", id, "jsonrpc", "2.0"}, "")
	}
	return epeeJSON(web.O{"id", id, "jsonrpc", "2.0", "result", x}, "")
}

func xmrHeight(t time.Time) int64 { return xmrBlock + (t.Unix()-xmrTime)/120 }

// left is what is in the wallet, and what of it can be spent: the change of a payment has to wait for ten blocks.
func (c *chest) left(w *world.Wallets, now time.Time) (all, free int64) {
	all = w.Piconero
	for _, x := range c.Sent {
		all -= x.N + x.Fee
	}
	if n := len(c.Sent); n > 0 && now.Sub(c.Sent[n-1].At) < 20*time.Minute {
		return all, all * 2 / 5
	}
	return all, all
}

// monero answers a call. The old names of the calls have no underlines, and work still.
func monero(v *visit, w *world.Wallets, c *chest, r *request) (any, error) {
	var p struct {
		Destinations []struct {
			Amount  json.Number `json:"amount"`
			Address string      `json:"address"`
		} `json:"destinations"`
		Address  string `json:"address"`
		KeyType  string `json:"key_type"`
		Filename string `json:"filename"`
		In       bool   `json:"in"`
		Out      bool   `json:"out"`
		TxID     string `json:"txid"`
	}
	_ = json.Unmarshal(r.Params, &p)
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	all, free := c.left(w, now)
	wait := pick(free < all, int64(10)-min(9, int64(len(c.Sent))), 0)
	switch strings.ReplaceAll(r.Method, "_", "") {
	case "getversion":
		return web.O{"release", true, "version", 65568}, nil
	case "getbalance", "getbalancedetails":
		sub := web.O{"account_index", 0, "address", w.Monero.Address, "address_index", 0, "balance", all, "blocks_to_unlock", wait, "label", "Primary account", "num_unspent_outputs", 7, "time_to_unlock", 0, "unlocked_balance", free}
		return web.O{"balance", all, "blocks_to_unlock", wait, "multisig_import_needed", false, "per_subaddress", web.A{sub}, "time_to_unlock", 0, "unlocked_balance", free}, nil
	case "getaddress":
		return web.O{"address", w.Monero.Address, "addresses", web.A{web.O{"address", w.Monero.Address, "address_index", 0, "label", "Primary account", "used", true}}}, nil
	case "getaccounts":
		return web.O{"subaddress_accounts", web.A{web.O{"account_index", 0, "balance", all, "base_address", w.Monero.Address, "label", "Primary account", "tag", "", "unlocked_balance", free}}, "total_balance", all, "total_unlocked_balance", free}, nil
	case "getheight":
		return web.O{"height", xmrHeight(now)}, nil
	case "querykey":
		switch p.KeyType {
		case "view_key":
			return web.O{"key", w.Monero.View}, nil
		case "spend_key":
			return web.O{"key", w.Monero.Spend}, nil
		case "mnemonic": // it was made from keys
			return nil, &trouble{code: -43, text: "The wallet is non-deterministic. Cannot display seed."}
		}
		return nil, &trouble{text: "key_type " + p.KeyType + " not found"}
	case "validateaddress":
		k := coin.MoneroKind(p.Address)
		return web.O{"integrated", k == "integrated", "nettype", pick(k == "", "", "mainnet"), "openalias_address", "", "subaddress", k == "subaddress", "valid", k != ""}, nil
	case "getlanguages":
		return web.O{"languages", web.A{"German", "English", "Spanish", "French", "Italian", "Dutch", "Portuguese", "Russian", "Japanese", "Chinese (simplified)", "Esperanto", "Lojban"}, "languages_local", web.A{"Deutsch", "English", "Español", "Français", "Italiano", "Nederlands", "Português", "русский язык", "日本語", "简体中文 (中国)", "Esperanto", "Lojban"}}, nil
	case "gettransfers":
		l := web.A{}
		for _, x := range slices.Backward(c.Sent) {
			l = append(l, web.O{"address", w.Monero.Address, "amount", x.N, "amounts", web.A{x.N}, "confirmations", max(0, xmrHeight(now)-xmrHeight(x.At)-1), "destinations", web.A{web.O{"address", x.To, "amount", x.N}}, "double_spend_seen", false, "fee", x.Fee, "height", xmrHeight(x.At) + 1, "locked", now.Sub(x.At) < 20*time.Minute, "note", "", "payment_id", "0000000000000000",
				"subaddr_index", web.O{"major", 0, "minor", 0}, "subaddr_indices", web.A{web.O{"major", 0, "minor", 0}}, "suggested_confirmations_threshold", 1, "timestamp", x.At.Unix(), "txid", x.ID, "type", "out", "unlock_time", 0})
		}
		if !p.Out || len(l) == 0 {
			return web.O{}, nil
		}
		return web.O{"out", l}, nil
	case "transfer", "transfersplit", "sweepall", "sweepdust", "sweepsingle":
		return c.pay(v, w, r.Method, strings.HasPrefix(r.Method, "sweep"), free, now, func(yield func(to, n string) bool) {
			if strings.HasPrefix(r.Method, "sweep") {
				yield(p.Address, "")
				return
			}
			for _, d := range p.Destinations {
				if !yield(d.Address, d.Amount.String()) {
					return
				}
			}
		})
	case "openwallet", "restoredeterministicwallet":
		if p.Filename != w.Name {
			return nil, &trouble{code: -1, text: "Failed to open wallet : file not found \"/var/lib/monero/wallets/" + p.Filename + ".keys\""}
		}
		return web.O{}, nil
	case "refresh":
		return web.O{"blocks_fetched", 0, "received_money", false}, nil
	case "incomingtransfers", "store", "stopwallet", "closewallet", "rescanblockchain", "autorefresh", "createwallet", "setdaemon", "changewalletpassword", "startmining", "stopmining", "getaddressbook", "getattribute", "setattribute", "labeladdress":
		return web.O{}, nil // the wallet stays open for the others
	}
	return nil, &trouble{code: -32601, text: "Method not found"}
}

// pay sends from the wallet, or says why not, and writes down to whom in either case.
func (c *chest) pay(v *visit, w *world.Wallets, via string, sweep bool, free int64, now time.Time, to func(func(to, n string) bool)) (any, error) {
	fee := 30_640_000 + 40_000*(now.Unix()/3600%37)
	var list []xmr
	var bad error
	total := fee
	to(func(a, n string) bool {
		x := xmr{To: a, Fee: fee, At: now}
		if coin.MoneroKind(a) == "" {
			bad = &trouble{code: -2, text: "WALLET_RPC_ERROR_CODE_WRONG_ADDRESS: " + a}
			return false
		}
		if sweep {
			x.N = free - fee
		} else if k, ok := new(big.Int).SetString(n, 10); ok && k.IsInt64() && k.Sign() > 0 {
			x.N = k.Int64()
		} else {
			bad = &trouble{code: -32602, text: "Invalid params"}
			return false
		}
		if len(list) >= 16 {
			bad = &trouble{code: -4, text: "transaction <too many destinations> was rejected by daemon"}
			return false
		}
		total += min(x.N, 1<<58)
		list = append(list, x)
		return true
	})
	switch {
	case bad != nil:
	case len(list) == 0:
		bad = &trouble{code: -34, text: "Transaction has no destination"}
	case sweep && free <= fee:
		bad = &trouble{code: -4, text: "No unlocked balance in the specified subaddress(es)"}
	case total > free:
		bad = &trouble{code: -17, text: "not enough money"}
	case len(c.Sent)+len(list) > maxSent || !c.q.Add(400*len(list)):
		bad = &trouble{code: -4, text: "failed to get output distribution"}
	}
	id := hex.EncodeToString(coin.Keccak([]byte(w.Monero.Spend), fmt.Append(nil, now.UnixNano(), len(c.Sent))))
	for i, x := range list {
		if i > 0 {
			x.Fee = 0
		}
		d := map[string]any{"chain": "monero", "asset": "XMR", "amount": coin.Ether(big.NewInt(max(x.N, 0)), 12), "units": fmt.Sprint(max(x.N, 0)), "from": w.Monero.Address, "to": x.To, "via": via}
		if bad == nil {
			d["hash"], x.ID = id, id
			c.Sent = append(c.Sent, x)
		}
		Theft(v.s, d)
	}
	if bad != nil {
		return nil, bad
	}
	sum := total - fee
	images := web.O{"key_images", web.A{hex.EncodeToString(coin.Keccak([]byte(id)))}}
	if sweep || strings.Contains(via, "split") {
		return web.O{"amount_list", web.A{sum}, "amounts_by_dest_list", web.A{web.O{"amounts", web.A{sum}}}, "fee_list", web.A{fee}, "multisig_txset", "", "spent_key_images_list", web.A{images}, "tx_hash_list", web.A{id}, "unsigned_txset", "", "weight_list", web.A{1535}}, nil
	}
	return web.O{"amount", sum, "amounts_by_dest", web.O{"amounts", web.A{sum}}, "fee", fee, "multisig_txset", "", "spent_key_images", images, "tx_blob", "", "tx_hash", id, "tx_key", "", "tx_metadata", "", "unsigned_txset", "", "weight", 1535}, nil
}
