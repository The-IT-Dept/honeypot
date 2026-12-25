package web

import (
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/event"
)

// A node behind the site answers at its paths and names as it does on its own port, and what is sent from it is a theft.
func TestANodeBehindTheSite(t *testing.T) {
	b := open(t)
	kind := []string{"Content-Type", "application/json"}
	r := b.check(b.do("POST", "/rpc", `{"jsonrpc":"2.0","id":1,"method":"eth_accounts","params":[]}`, kind...), 200, `"jsonrpc":"2.0"`, `"0x`)
	from := strings.Split(r.body, `"0x`)[1][:40]
	send := `[{"jsonrpc":"2.0","id":1,"method":"eth_chainId"},{"jsonrpc":"2.0","id":2,"method":"eth_sendTransaction","params":[{"from":"0x` + from + `","to":"0x00000000000000000000000000000000000000ee","value":"0xde0b6b3a7640000"}]}]`
	r = b.check(b.do("POST", "/", send, "Content-Type", "application/json", "Host", "rpc.example.com"), 200, `"result":"0x1"`)
	l := r.of(event.Theft)
	if len(l) != 1 || l[0].Data["amount"] != "1" || !strings.EqualFold(l[0].Data["to"].(string), "0x00000000000000000000000000000000000000ee") {
		t.Errorf("recorded: %v", l)
	}
	b.check(b.do("GET", "/rpc", ""), 200)
	b.check(b.do("POST", "/rpc", "a=b"), 415, "only application/json is supported")
}
