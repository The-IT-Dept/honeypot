package chain

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/coin"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/ai/web/webtest"
	"github.com/the-it-dept/honeypot/internal/world"
)

const payee = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"

func login(user, pass string) string {
	return "Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

func TestTheChainOfBitcoin(t *testing.T) {
	c := satoshi{identity.Seed("one")}
	at := time.Unix(tipTime+4000, 0)
	tip := c.height(at)
	if tip < tipBlock || tip > tipBlock+12 {
		t.Fatalf("the tip is %d", tip)
	}
	for n := tip - 60; n <= tip; n++ {
		h := c.hash(n)
		if c.time(n) < c.time(n-1) || c.time(n) > at.Unix() {
			t.Errorf("block %d is of %d, after %d", n, c.time(n), c.time(n-1))
		}
		if got, ok := c.find(h, tip); !ok || got != n || h > fmt.Sprintf("%064x", expand(c.bits(n))) {
			t.Errorf("%s is block %d, not %d", h, got, n)
		}
	}
	if d := difficulty(c.bits(tip)); string(digits(d)) != "134676186573113.9" {
		t.Errorf("the difficulty is %s", digits(d))
	}
	if x := c.bits(tipBlock + 20*retarget); compact(expand(x)) != x || difficulty(x) < 5e13 || difficulty(x) > 5e14 {
		t.Errorf("later it is %f", difficulty(x))
	}
}

func TestCoreAnswers(t *testing.T) {
	c := webtest.New(t, "bitcoind")
	w := world.WalletsOf(c.Deps.Machine)
	if res, body := c.Do("POST", "/", `{"method":"getblockcount"}`); res.StatusCode != http.StatusUnauthorized || body != "" || res.Header.Get("WWW-Authenticate") != `Basic realm="jsonrpc"` {
		t.Errorf("%d %s", res.StatusCode, body)
	}
	own := login(w.RPC[0], w.RPC[1])
	for _, x := range []struct {
		body, want string
		code       int
	}{
		{`{"method":"nosuch","id":1}`, `{"result":null,"error":{"code":-32601,"message":"Method not found"},"id":1}`, 404},
		{`{"jsonrpc":"2.0","method":"nosuch","id":1}`, `{"jsonrpc":"2.0","error":{"code":-32601,"message":"Method not found"},"id":1}`, 200},
		{`{`, `{"result":null,"error":{"code":-32700,"message":"Parse error"},"id":null}`, 500},
		{`{"id":4}`, `{"result":null,"error":{"code":-32600,"message":"Missing method"},"id":4}`, 400},
		{`{"method":"getblockhash","id":1,"params":[99999999]}`, `{"result":null,"error":{"code":-8,"message":"Block height out of range"},"id":1}`, 500},
		{`{"method":"getblockhash","id":1,"params":{"height":"x"}}`, `{"result":null,"error":{"code":-3,"message":"Wrong type passed:\n{\n    \"Position 1 (height)\": \"JSON value of type string is not of expected type number\"\n}"},"id":1}`, 500},
		{`[{"method":"walletlock","id":1},{"method":"dumpprivkey","id":2}]`, `[{"result":null,"error":{"code":-15,"message":"Error: running with an unencrypted wallet, but walletlock was called."},"id":1},{"result":null,"error":{"code":-32601,"message":"Method not found"},"id":2}]`, 200},
	} {
		if res, body := c.Do("POST", "/", x.body, own); res.StatusCode != x.code || body != x.want+"\n" {
			t.Errorf("%s\n got %d %s\nwant %d %s", x.body, res.StatusCode, body, x.code, x.want)
		}
	}
}

// ask calls bitcoind and returns the result.
func ask(t *testing.T, c *webtest.Client, head, method, params string, into any) string {
	t.Helper()
	_, body := c.Do("POST", "/", fmt.Sprintf(`{"method":%q,"params":%s,"id":1}`, method, params), head)
	var v struct{ Result, Error json.RawMessage }
	if json.Unmarshal([]byte(body), &v) != nil || string(v.Error) != "null" || into != nil && json.Unmarshal(v.Result, into) != nil {
		t.Fatalf("%s: %s", method, body)
	}
	return string(v.Result)
}

func TestTheftOfBitcoin(t *testing.T) {
	c := webtest.New(t, "bitcoind")
	w := world.WalletsOf(c.Deps.Machine)
	head := login("root", "guess") // the first that somebody tries is right
	if s := ask(t, c, head, "getbalance", "[]", nil); s != btc(w.Sat) {
		t.Errorf("%s, not %s", s, btc(w.Sat))
	}
	if e, ok := c.Find(event.Login); !ok || e.Password != "guess" {
		t.Error("the login is not written down")
	}
	var coinsThere []struct {
		TxID   string
		Vout   uint32
		Amount float64
	}
	ask(t, c, head, "listunspent", "[]", &coinsThere)
	sum := 0.0
	for _, x := range coinsThere {
		sum += x.Amount
	}
	if int64(sum*1e8+0.5) != w.Sat {
		t.Errorf("%f lie there", sum)
	}
	var id, raw string
	ask(t, c, head, "sendtoaddress", `["`+payee+`", 0.1]`, &id)
	if e, ok := c.Find(event.Theft); !ok || e.Data["to"] != payee || e.Data["amount"] != "0.10000000" || e.Data["hash"] != id {
		t.Errorf("%v", e.Data)
	}
	ask(t, c, head, "getrawtransaction", `["`+id+`"]`, &raw)
	if s := ask(t, c, head, "decoderawtransaction", `["`+raw+`"]`, nil); !strings.Contains(s, payee) || !strings.Contains(s, id) {
		t.Error(s)
	}
	// By hand: what is left goes to him in three steps.
	ask(t, c, head, "listunspent", "[0]", &coinsThere)
	in, sat := []map[string]any{}, int64(0)
	for _, x := range coinsThere {
		in = append(in, map[string]any{"txid": x.TxID, "vout": x.Vout})
		sat += int64(x.Amount*1e8 + 0.5)
	}
	b, _ := json.Marshal([]any{in, []any{map[string]any{payee: btc(sat - 5000)}}})
	ask(t, c, head, "createrawtransaction", string(b), &raw)
	var signed struct {
		Hex      string
		Complete bool
	}
	if ask(t, c, head, "signrawtransactionwithwallet", `["`+raw+`"]`, &signed); !signed.Complete {
		t.Error("it is not signed")
	}
	if _, body := c.Do("POST", "/", `{"method":"sendrawtransaction","params":["`+raw+`"],"id":1}`, head); !strings.Contains(body, "mempool-script-verify-flag-failed") {
		t.Errorf("without signatures: %s", body)
	}
	ask(t, c, head, "sendrawtransaction", `["`+signed.Hex+`"]`, nil)
	if e, ok := c.Find(event.Theft); !ok || e.Data["to"] != payee {
		t.Errorf("%v", e.Data)
	}
	if s := ask(t, c, head, "getbalance", "[]", nil); s != "0.00000000" {
		t.Errorf("%s are left", s)
	}
	if _, body := c.Do("POST", "/", `{"method":"sendall","params":[["`+payee+`"]],"id":1}`, head); !strings.Contains(body, "too low to pay") {
		t.Error(body)
	}
	p := bitcoindOf(c.Deps).tills.For(c.Events[0].SrcIP)
	kept := p.Save()
	p.sent = nil
	if p.Load(kept); len(p.sent) != 2 || coin.ID(p.sent[0].Hash()) != id {
		t.Error("a restart brings the coins back")
	}
}

func TestWhatBitcoinCoreRefuses(t *testing.T) {
	c := webtest.New(t, "bitcoind")
	head := login("root", "guess")
	var there []struct {
		TxID string
		Vout uint32
	}
	ask(t, c, head, "listunspent", "[]", &there)
	one := fmt.Sprintf(`{"txid":%q,"vout":%d}`, there[0].TxID, there[0].Vout)
	var twice struct{ Hex string }
	var raw string
	ask(t, c, head, "createrawtransaction", `[[`+one+`,`+one+`],{"`+payee+`":0.001}]`, &raw)
	ask(t, c, head, "createrawtransaction", `[[`+one+`],{"`+payee+`":0.001}]`, &twice.Hex)
	for _, x := range []struct{ method, params, want string }{
		{"sendmany", `["",{},1,"",["x"]]`, "at least one recipient"},
		{"send", `[[],null,null,null,{"subtract_fee_from_outputs":[0]}]`, "TX must have at least one output"},
		{"sendall", `[[]]`, "without a specified amount"},
		{"sendtoaddress", `["` + payee + `",0.000003,"","",true]`, "The transaction amount is too small to"},
		{"sendtoaddress", `["` + payee + `","1e999"]`, "Invalid amount"},
		{"sendtoaddress", `["` + payee + `",1e-9]`, "Invalid amount"},
		{"sendtoaddress", `["` + payee + `",-1]`, "Amount out of range"},
		{"sendtoaddress", `["` + payee + `",true]`, "Amount is not a number or string"},
		{"send", `[[{"` + payee + `":1},{"` + payee + `":1}]]`, "duplicated address"},
		{"sendrawtransaction", `["` + raw + `"]`, "bad-txns-inputs-duplicate"},
		{"sendrawtransaction", `["` + twice.Hex + `"]`, "empty witness"},
		{"testmempoolaccept", `[["` + strings.Repeat("ab", 100_000) + `"]]`, "TX decode failed"},
	} {
		if _, body := c.Do("POST", "/", fmt.Sprintf(`{"method":%q,"params":%s,"id":1}`, x.method, x.params), head); !strings.Contains(body, x.want) {
			t.Errorf("%s %.100s: %.300s", x.method, x.params, body)
		}
	}
	ask(t, c, head, "sendtoaddress", `["`+payee+`", 1e-05]`, nil) // as json.dumps(0.00001) writes it
	if s := ask(t, c, head, "getblockheader", `["`+satoshi{}.hash(0)+`"]`, nil); !strings.Contains(s, `"time":1231006505`) || strings.Contains(s, "previousblockhash") {
		t.Error(s)
	}
	calls := strings.Repeat(`{"method":"getblockhash","params":[900000],"id":1},`, 500)
	if _, body := c.Do("POST", "/", "["+strings.TrimSuffix(calls, ",")+"]", head); strings.Count(body, `"error":null`) != 500 {
		t.Error("a batch of heights is not answered")
	}
}
