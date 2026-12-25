package web

import (
	"net/http"
	"slices"
	"strings"

	"github.com/the-it-dept/honeypot/internal/httpx"
	"github.com/the-it-dept/honeypot/internal/services/chain"
	"github.com/the-it-dept/honeypot/internal/world"
)

// nodePaths are where a node is published behind a web server. Bots try them all; each install that has one answers at
// a few.
var nodePaths = []string{"/rpc", "/jsonrpc", "/eth", "/evm", "/mainnet", "/web3", "/api/rpc", "/rpc/v1", "/api/eth", "/eth/mainnet", "/node/rpc"}

// ethereum is an Ethereum node behind the site: the machine's own, or else one that some installs have elsewhere in the
// network. A name such as rpc.example.com leads to it from the root.
func (s *site) ethereum() product {
	p := product{name: world.Geth, exact: map[string]func(*req){}, on: func(port uint16) bool {
		return s.m.Story.AllBait() || placeOf(port) == main && (world.RunsOn(s.m, world.Geth, port) == world.Geth || s.m.Seed.Int("web/node", 10) < 4)
	}}
	for _, at := range s.choose("node", 4, nodePaths...) {
		p.exact[at] = (*req).node
	}
	p.first = func(q *req) bool {
		first, _, _ := strings.Cut(q.named(), ".")
		if q.path != "/" || !slices.Contains([]string{"rpc", "eth", "geth", "node", "mainnet", "web3", "evm", "ethereum"}, first) {
			return false
		}
		q.node()
		return true
	}
	return p
}

func (q *req) node() {
	c := httpx.Conn(q.r)
	if c == nil {
		return
	}
	q.w.Tag(chain.WalletRPC)
	chain.Behind(q.r.Context(), q.s.d, c.Sess, q.r, httpx.Body(q.r), func(code int, kind, body string, header []string) {
		if q.r.Method == http.MethodHead {
			body = ""
		}
		q.dynamic(code, kind, body, header...)
	})
}
