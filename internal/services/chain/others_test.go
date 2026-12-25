package chain

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/coin"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/services/ai/web/webtest"
	"github.com/the-it-dept/honeypot/internal/world"
)

const isJSON = "Content-Type: application/json"

// transfer1 is a transaction of Solana that sends lamports from a key.
func transfer1(k ed25519.PrivateKey, to []byte, n uint64) string {
	m := slices.Concat([]byte{1, 0, 1, 3}, k[32:], to, make([]byte, 32), slices.Repeat([]byte{9}, 32), []byte{1, 2, 2, 0, 1, 12, 2, 0, 0, 0}, binary.LittleEndian.AppendUint64(nil, n))
	return base64.StdEncoding.EncodeToString(slices.Concat([]byte{1}, ed25519.Sign(k, m), m))
}

func TestTheftOfSolana(t *testing.T) {
	c := webtest.New(t, "solana")
	w := world.WalletsOf(c.Deps.Machine)
	owner := coin.Base58(w.Solana[32:])
	ask := func(method, params string) string {
		_, s := c.Do("POST", "/", fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":%q,"params":%s}`, method, params), isJSON)
		return s
	}
	for _, x := range [][3]string{
		{"getVersion", "[]", `{"jsonrpc":"2.0","result":{"feature-set":1114245175,"solana-core":"4.5.1"},"id":1}`},
		{"getBalance", "[]", "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32602,\"message\":\"`params` should have at least 1 argument(s)\"},\"id\":1}"},
		{"getBalance", `["x"]`, `{"jsonrpc":"2.0","error":{"code":-32602,"message":"Invalid param: WrongSize"},"id":1}`},
		{"nosuch", "[]", `{"jsonrpc":"2.0","error":{"code":-32601,"message":"Method not found"},"id":1}`},
	} {
		if s := ask(x[0], x[1]); s != x[2]+"\n" {
			t.Errorf("%s: %s", x[0], s)
		}
	}
	if s := ask("getBalance", `["`+owner+`"]`); !strings.Contains(s, fmt.Sprintf(`"value":%d}`, w.Lamports)) {
		t.Error(s)
	}
	to := slices.Repeat([]byte{7}, 32)
	if s := ask("sendTransaction", `["`+transfer1(w.Solana, to, 5e9)+`",{"encoding":"base64"}]`); !strings.Contains(s, "result") {
		t.Error(s)
	}
	if e, ok := c.Find(event.Theft); !ok || e.Data["to"] != coin.Base58(to) || e.Data["amount"] != "5" || e.Data["asset"] != "SOL" {
		t.Errorf("%v", e.Data)
	}
	if s := ask("getBalance", `["`+owner+`"]`); !strings.Contains(s, fmt.Sprintf(`"value":%d}`, w.Lamports-5e9-5000)) {
		t.Error(s)
	}
	if s := ask("sendTransaction", `["`+transfer1(w.Solana, to, 5e9)+`",{"encoding":"base64"}]`); !strings.Contains(s, "result") && !strings.Contains(s, "already been processed") {
		t.Error(s)
	}
	if _, ok := c.Find(event.Theft); ok {
		t.Error("the same transaction once more is another theft")
	}
	if s := ask("sendTransaction", fmt.Sprintf(`["%s",{"encoding":"base64"}]`, transfer1(w.Solana, to, uint64(w.Lamports)-5e9-5000))); !strings.Contains(s, "insufficient lamports") {
		t.Errorf("there is nothing left for the fee: %s", s)
	}
	stranger := ed25519.NewKeyFromSeed(make([]byte, 32))
	if s := ask("sendTransaction", `["`+transfer1(stranger, to, 5e9)+`",{"encoding":"base64"}]`); !strings.Contains(s, "no record of a prior credit") {
		t.Error(s)
	}
	if _, ok := c.Find(event.Theft); ok {
		t.Error("coins of nobody here are a theft")
	}
	if s := ask("sendTransaction", `["`+transfer1(w.Solana, to, 5e15)+`",{"encoding":"base64"}]`); !strings.Contains(s, "custom program error: 0x1") {
		t.Error(s)
	}
}

func TestTheftOfMonero(t *testing.T) {
	c := webtest.New(t, "monero-wallet-rpc")
	w := world.WalletsOf(c.Deps.Machine)
	ask := func(method, params string) any {
		return c.JSON(200, "POST", "/json_rpc", fmt.Sprintf(`{"jsonrpc":"2.0","id":"0","method":%q,"params":%s}`, method, params), isJSON)
	}
	if _, s := c.Do("POST", "/json_rpc", `{"jsonrpc":"2.0","id":"0","method":"get_version"}`, isJSON); s != "{\n  \"id\": \"0\",\n  \"jsonrpc\": \"2.0\",\n  \"result\": {\n    \"release\": true,\n    \"version\": 65568\n  }\n}" {
		t.Error(s)
	}
	to := coin.NewMonero(make([]byte, 32), make([]byte, 32)).Address
	if v := ask("transfer", `{"destinations":[{"amount":1,"address":"x"}]}`); !strings.Contains(fmt.Sprint(v), "WRONG_ADDRESS") {
		t.Error(v)
	}
	ask("sweep_all", `{"address":"`+to+`"}`)
	if e, ok := c.Find(event.Theft); !ok || e.Data["to"] != to || e.Data["asset"] != "XMR" {
		t.Errorf("%v", e.Data)
	}
	if v := ask("get_balance", "{}"); fmt.Sprint(web.Str(v, "result")) == fmt.Sprint(w.Piconero) || !strings.Contains(fmt.Sprint(v), "balance:0 ") {
		t.Error(v)
	}
}

func TestMinerIsTurned(t *testing.T) {
	c := webtest.New(t, "xmrig")
	const auth = "Authorization: Bearer letmein"
	if res, s := c.Do("GET", "/1/summary", ""); res.StatusCode != http.StatusUnauthorized || s != "{\n    \"status\": 401,\n    \"error\": \"UNAUTHORIZED\"\n}" {
		t.Errorf("%d %s", res.StatusCode, s)
	}
	if v := c.JSON(200, "GET", "/1/summary", "", auth); web.At(v, "resources", "memory", "resident_set_memory").(float64) < 2.3e9 || web.At(v, "cpu", "l3").(float64) != float64(world.CPUOf(c.Deps.Machine).CacheKB)*2048 || slices.Contains(web.At(v, "cpu", "flags").([]any), any("vm")) {
		t.Errorf("another machine than lscpu and ps tell of: %v", v)
	}
	if v := c.JSON(200, "GET", "/1/summary", "", auth); web.Str(v, "version") != XMRigVersion || !web.Bool(v, "paused") {
		t.Error(v)
	}
	if res, _ := c.Do("PUT", "/1/config", `{"pools":[{"url":"pool.example.com:3333","user":"theirs","pass":"x"}]}`, auth, isJSON); res.StatusCode != http.StatusNoContent {
		t.Error(res.StatusCode)
	}
	if e, ok := c.Find(event.Command); !ok || e.Command != "xmrig -o pool.example.com:3333 -u theirs -p x" {
		t.Error(e.Command)
	}
	if v := c.JSON(200, "GET", "/1/summary", "", auth); web.Bool(v, "paused") {
		t.Error("it is paused still")
	}
	if _, s := c.Do("GET", "/1/config", "", auth); !strings.Contains(s, "pool.example.com") || !strings.Contains(s, `"donate-level": 1`) {
		t.Error(s)
	}
}
