package hostile

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"math/big"
	"strings"

	"github.com/the-it-dept/honeypot/internal/coin"
)

// Requests to the nodes of coins that ask for much with little.

func calls(n int, method, params string) string {
	return "[" + strings.TrimSuffix(strings.Repeat(`{"jsonrpc":"2.0","id":1,"method":"`+method+`","params":`+params+`},`, n), ",") + "]"
}

// framed is a websocket's greeting and the messages after it, under a mask of zeros.
func framed(messages ...string) []byte {
	b := []byte("GET / HTTP/1.1\r\nHost: t\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: " + base64.StdEncoding.EncodeToString(make([]byte, 16)) + "\r\n\r\n")
	for _, m := range messages {
		b = append(b, 0x81, 0xff)
		b = append(binary.BigEndian.AppendUint64(b, uint64(len(m))), 0, 0, 0, 0)
		b = append(b, m...)
	}
	return b
}

// criteria are as many addresses and topics as one search may have.
func criteria() string {
	var at, topics []string
	for i := range 1000 {
		at = append(at, fmt.Sprintf(`"0x%040x"`, i))
		topics = append(topics, fmt.Sprintf(`"0x%064x"`, i))
	}
	t := "[" + strings.Join(topics, ",") + "]"
	return `{"address":[` + strings.Join(at, ",") + `],"topics":[` + t + "," + t + "," + t + "," + t + "]}"
}

// within is a call of 500 calls, all of which are the same.
func within() string {
	word := func(n int) string { return fmt.Sprintf("%064x", n) }
	const many = "ca11bde05977b3631167028862be2a173976ca11"
	return `[{"to":"0x` + many + `","data":"0x82ad56cb` + word(32) + word(500) + strings.Repeat(word(32*500), 500) + strings.Repeat("0", 24) + many + word(1) + word(96) + word(36) + "4d2301cc" + word(0xbeef) + strings.Repeat("0", 56) + `"},"latest"]`
}

// signedBy are transactions with much in them, each by somebody else.
func signedBy(n int) string {
	var l []string
	for i := range n {
		k, _ := coin.NewKey(big.NewInt(int64(1000 + i)).FillBytes(make([]byte, 32)))
		t := &coin.Tx{Type: 2, Chain: big.NewInt(1), Tip: big.NewInt(1e9), Fee: big.NewInt(9e9), Gas: 4e6, To: &coin.Address{}, Value: big.NewInt(1), Data: make([]byte, 120_000)}
		k.SignTx(t)
		l = append(l, `{"jsonrpc":"2.0","id":1,"method":"eth_sendRawTransaction","params":["`+coin.Hex(t.Raw())+`"]}`)
	}
	return "[" + strings.Join(l, ",") + "]"
}

func coins() []attack {
	json := func(body string) []byte { return request("/", "application/json", body) }
	core := func(body string) []byte {
		return []byte(strings.Replace(string(json(body)), "User-Agent", "Authorization: Basic "+base64.StdEncoding.EncodeToString([]byte("root:guess"))+"\r\nUser-Agent", 1))
	}
	blocks := calls(1000, "eth_getBlockByNumber", `["latest",true]`)
	var epochs []string
	for i := range 12 {
		epochs = append(epochs, fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"eth_getHeaderByNumber","params":["0x%x"]}`, 16_000_000+4096*i))
	}
	return []attack{
		{name: "coins-blocks", do: post(30, 12, 8545, json(blocks))},
		{name: "coins-socket", do: post(30, 12, 8546, framed(blocks, blocks, blocks))},
		{name: "coins-watch", do: post(60, 40, 8546, framed(calls(15, "eth_subscribe", `["logs",`+criteria()+`]`)))},
		{name: "coins-filters", do: flood(60, 4, 8545, json(calls(15, "eth_newFilter", "["+criteria()+"]")))},
		{name: "coins-within", do: flood(20, 8, 8545, json(calls(60, "eth_call", within())))},
		{name: "coins-epochs", do: flood(20, 8, 8545, json("["+strings.Join(epochs, ",")+"]"))},
		{name: "coins-sent", do: flood(60, 2, 8545, json(signedBy(16)))},
		{name: "coins-core", do: post(30, 12, 8332, core(calls(1000, "getpeerinfo", "[]")))},
		{name: "coins-solana", do: post(30, 12, 8899, json(calls(600, "getClusterNodes", "[]")))},
	}
}
