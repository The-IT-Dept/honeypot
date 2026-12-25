package chain

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/the-it-dept/honeypot/internal/coin"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/services/ai/web/webtest"
	"github.com/the-it-dept/honeypot/internal/world"
)

const thief = "0x00000000000000000000000000000000000000eE"

// rpc asks one thing and returns the answer's body.
func rpc(c *webtest.Client, method string, params ...any) string {
	b, _ := json.Marshal(slices.Concat([]any{}, params))
	_, s := c.Do("POST", "/", fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":%q,"params":%s}`, method, b), "Content-Type: application/json")
	return s
}

func result(t *testing.T, c *webtest.Client, method string, params ...any) any {
	t.Helper()
	var v struct{ Result, Error any }
	if s := rpc(c, method, params...); json.Unmarshal([]byte(s), &v) != nil || v.Error != nil {
		t.Fatalf("%s: %s", method, s)
	}
	return v.Result
}

func number(t *testing.T, v any) *big.Int {
	t.Helper()
	s, _ := v.(string)
	n, ok := new(big.Int).SetString(strings.TrimPrefix(s, "0x"), 16)
	if !ok {
		t.Fatalf("%v is no number", v)
	}
	return n
}

func TestAnswersAreGeths(t *testing.T) {
	c := webtest.New(t, "geth")
	for _, x := range [][2]string{
		{`{"jsonrpc":"2.0","id":7,"method":"eth_chainId","params":[]}`, `{"jsonrpc":"2.0","id":7,"result":"0x1"}`},
		{`{"jsonrpc":"2.0","id":"a","method":"net_version"}`, `{"jsonrpc":"2.0","id":"a","result":"1"}`},
		{`{"jsonrpc":"2.0","method":"eth_chainId"}`, ``},
		{`{`, `{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"parse error"}}`},
		{`[]`, `{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"empty batch"}}`},
		{`[{"jsonrpc":"2.0","id":1,"method":"eth_chainId"},{"jsonrpc":"2.0","id":2,"method":"eth_mining"}]`, `[{"jsonrpc":"2.0","id":1,"result":"0x1"},{"jsonrpc":"2.0","id":2,"error":{"code":-32601,"message":"the method eth_mining does not exist/is not available"}}]`},
		{`{"jsonrpc":"2.0","id":1,"method":"eth_getBalance","params":[]}`, `{"jsonrpc":"2.0","id":1,"error":{"code":-32602,"message":"missing value for required argument 0"}}`},
	} {
		if res, s := c.Do("POST", "/", x[0], "Content-Type: application/json"); s != x[1] || res.StatusCode != http.StatusOK {
			t.Errorf("%s\n got %d %s\nwant %s", x[0], res.StatusCode, s, x[1])
		}
	}
	for _, x := range []struct {
		method, path, kind string
		code               int
	}{{"GET", "/", "", 200}, {"GET", "/else", "", 404}, {"PUT", "/", "application/json", 405}, {"POST", "/", "text/plain", 415}} {
		if res, _ := c.Do(x.method, x.path, "{}", "Content-Type: "+x.kind); x.method != "GET" && res.StatusCode != x.code {
			t.Errorf("%s %s: %d", x.method, x.path, res.StatusCode)
		}
	}
	if f := forkID(uint64(time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC).Unix())); !strings.Contains(f, "07c9462e") {
		t.Errorf("the fork is %s", f)
	}
}

// TestTheft empties the node's wallet in the ways that are tried, and looks whether the coins are gone and the thief
// is written down; another visitor finds all of them.
func TestTheft(t *testing.T) {
	c := webtest.New(t, "geth")
	w := world.WalletsOf(c.Deps.Machine)
	from := strings.ToLower(w.Ether[0].Address.String())
	before := number(t, result(t, c, "eth_getBalance", from, "latest"))
	if before.Cmp(w.Ether[0].Balance) != 0 {
		t.Errorf("%v, not %v", before, w.Ether[0].Balance)
	}
	h, _ := result(t, c, "eth_sendTransaction", map[string]any{"from": from, "to": thief, "value": "0xde0b6b3a7640000"}).(string)
	e, ok := c.Find(event.Theft)
	if !ok || e.Data["to"] != thief || e.Data["amount"] != "1" || e.Data["asset"] != "ETH" {
		t.Fatalf("%v %v", ok, e.Data)
	}
	if n := number(t, result(t, c, "eth_getBalance", from, "pending")); new(big.Int).Sub(before, n).Cmp(big.NewInt(1e18)) < 0 {
		t.Errorf("he has %v of %v after it", n, before)
	}
	if v := result(t, c, "eth_getTransactionByHash", h); web.Str(v, "to") != strings.ToLower(thief) || web.Str(v, "from") != from {
		t.Errorf("%v", v)
	}
	for _, l := range []struct {
		params []any
		want   string
	}{
		{[]any{map[string]any{"from": from, "to": thief, "value": "0xfffffffffffffffffffff"}}, "insufficient funds"},
		{[]any{map[string]any{"from": thief, "to": thief, "value": "0x1"}}, "unknown account"},
	} {
		if s := rpc(c, "eth_sendTransaction", l.params...); !strings.Contains(s, l.want) {
			t.Error(s)
		}
	}
	// The first password that is tried is taken, and written down.
	if s := rpc(c, "personal_unlockAccount", from, "hunter2", 60); !strings.Contains(s, "true") {
		t.Error(s)
	}
	if e, ok := c.Find(event.Login); !ok || e.Password != "hunter2" {
		t.Errorf("%v", e)
	}
	// What he signs with the key from the disk is the same theft.
	to := coin.Address{19: 0xef}
	tx := &coin.Tx{Type: 2, Chain: big.NewInt(1), Nonce: w.Ether[1].Nonce, Tip: big.NewInt(1e9), Fee: big.NewInt(9e9), Gas: 21000, To: &to, Value: big.NewInt(1e15)}
	w.Ether[1].SignTx(tx)
	if s := rpc(c, "eth_sendRawTransaction", "0x"+hex.EncodeToString(tx.Raw())); !strings.Contains(s, "result") {
		t.Error(s)
	}
	if _, ok := c.Find(event.Theft); !ok {
		t.Error("the second theft is not told of")
	}
	// A restart does not bring them back.
	p := nodeOf(c.Deps).purses.For(c.Events[0].SrcIP)
	b := p.Save()
	p.sent = nil
	p.Load(b)
	if len(p.sent) != 2 || p.sent[0].hash.String() != h {
		t.Errorf("%d transactions are left", len(p.sent))
	}
}

func TestSubscribe(t *testing.T) {
	c := webtest.New(t, "geth")
	nc, done := c.Dial()
	defer done()
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, "ws://h/", &websocket.DialOptions{HTTPClient: &http.Client{Transport: &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) { return nc, nil }}}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ws.CloseNow() }()
	ws.SetReadLimit(1 << 20)
	_ = ws.Write(ctx, websocket.MessageText, []byte(`{"jsonrpc":"2.0","id":1,"method":"eth_subscribe","params":["newPendingTransactions"]}`))
	for _, want := range []string{`"result":"0x`, `"method":"eth_subscription"`} {
		if _, b, err := ws.Read(ctx); err != nil || !strings.Contains(string(b), want) {
			t.Fatalf("%s %v", b, err)
		}
	}
}

func TestManyAtOnce(t *testing.T) {
	webtest.New(t, "geth").AtOnce(8, func(c *webtest.Client, i int) {
		for range 3 {
			_ = rpc(c, "eth_getBlockByNumber", "latest", true)
			_ = rpc(c, "eth_sendTransaction", map[string]any{"from": rpcFrom(c), "to": thief, "value": "0x1"})
			_ = rpc(c, "txpool_content")
		}
	})
}

func rpcFrom(c *webtest.Client) string {
	return world.WalletsOf(c.Deps.Machine).Ether[0].Address.String()
}
