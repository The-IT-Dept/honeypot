package chain

import (
	"encoding/base64"
	"fmt"
	"hash/crc32"
	"math/big"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/coin"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
)

// geth is the node of a machine, behind whatever port or path it is reached.
type geth struct {
	d      svc.Deps
	e      *ether
	w      *world.Wallets
	purses *wire.Sources[*purse]
}

var nodes = struct {
	sync.Mutex
	m map[*identity.Machine]*geth
}{m: map[*identity.Machine]*geth{}}

// nodeOf is the machine's geth: one, however many ports lead to it.
func nodeOf(d svc.Deps) *geth {
	nodes.Lock()
	defer nodes.Unlock()
	if g := nodes.m[d.Machine]; g != nil {
		return g
	}
	if len(nodes.m) >= 16 { // there is one in a process, except in tests
		clear(nodes.m)
	}
	g := &geth{d: d, e: newEther(d.Machine.Seed), w: world.WalletsOf(d.Machine)}
	g.purses = wire.SourcesOf(d, "geth", func(q *wire.Quota) *purse {
		return &purse{q: q, w: g.w, e: g.e, locked: map[coin.Address]bool{}, filters: map[string]*filter{}}
	})
	nodes.m[d.Machine] = g
	return g
}

// The hard forks of the main chain by block and, since the merge, by time.
var forks = []uint64{1150000, 1920000, 2463000, 2675000, 4370000, 7280000, 9069000, 9200000, 12244000, 12965000, 13773000, 15050000, 1681338455, 1710338135, 1746612311, 1764798551, 1765290071, bpo2}

const bpo2 = 1767747671

// forkID is how nodes tell at once whether they are on one chain (EIP-2124): a checksum over the genesis and the forks.
func forkID(upTo uint64) string {
	g, _ := coin.Unhex(genesisHash)
	c := crc32.ChecksumIEEE(g)
	for _, f := range append(forks[:len(forks):len(forks)], amsterdam) {
		if f <= upTo {
			c = crc32.Update(c, crc32.IEEETable, big.NewInt(0).SetUint64(f).FillBytes(make([]byte, 8)))
		}
	}
	return fmt.Sprintf("0x%08x", c)
}

// version is what the node calls itself.
func version(m *identity.Machine) string {
	r := m.Story.Release("geth")
	return "Geth/v" + r.Version + "-stable-" + r.Commit[:8] + "/linux-amd64/" + goOf[r.Version]
}

// goOf is the Go that each release was built with.
var goOf = map[string]string{"1.17.8": "go1.27.1", "1.17.9": "go1.27.2", "1.17.10": "go1.27.3", "1.17.11": "go1.27.4", "1.17.12": "go1.27.4"}

// record is a node's signed address (EIP-778).
func record(k coin.Key, ip netip.Addr, port uint16, now uint64) string {
	h, _ := coin.Unhex(forkID(now))
	after := uint64(amsterdam)
	if now >= amsterdam {
		after = 0
	}
	a4 := ip.As4()
	str := func(s string) []byte { return coin.Bytes([]byte(s)) }
	l := [][]byte{coin.Uint(k.D.Uint64()%1e11 + 1.7e12), str("eth"), coin.List(coin.List(coin.Bytes(h), coin.Uint(after))), str("id"), str("v4"), str("ip"), coin.Bytes(a4[:]), str("secp256k1"), coin.Bytes(k.Compressed()), str("snap"), coin.List(), str("tcp"), coin.Uint(uint64(port)), str("udp"), coin.Uint(uint64(port))}
	sig := k.Sign(coin.Keccak(coin.List(l...))).Bytes()[:64]
	return "enr:" + base64.RawURLEncoding.EncodeToString(coin.List(append([][]byte{coin.Bytes(sig)}, l...)...))
}

func enode(k coin.Key, at string) string {
	return "enode://" + strings.TrimPrefix(coin.Hex(k.Long()), "0x") + "@" + at
}

// self is admin_nodeInfo.
func (g *geth) self(m *identity.Machine, head uint64) web.O {
	k, _ := coin.NewKey(g.e.noiseBytes("node", 0))
	ip := m.PublicIP
	if !ip.Is4() {
		ip = netip.AddrFrom4([4]byte{127, 0, 0, 1})
	}
	id := coin.Hex(coin.Keccak(k.Long()))[2:]
	eth := web.O{"network", 1, "genesis", genesisHash, "config", web.O{"chainId", 1, "homesteadBlock", 1150000, "daoForkBlock", 1920000, "daoForkSupport", true, "eip150Block", 2463000, "eip155Block", 2675000, "eip158Block", 2675000, "byzantiumBlock", 4370000, "constantinopleBlock", 7280000, "petersburgBlock", 7280000, "istanbulBlock", 9069000, "muirGlacierBlock", 9200000,
		"berlinBlock", 12244000, "londonBlock", 12965000, "arrowGlacierBlock", 13773000, "grayGlacierBlock", 15050000, "shanghaiTime", 1681338455, "cancunTime", 1710338135, "pragueTime", 1746612311, "osakaTime", 1764798551, "bpo1Time", 1765290071, "bpo2Time", bpo2, "amsterdamTime", amsterdam, "terminalTotalDifficulty", web.Raw("58750000000000000000000"), "depositContractAddress", "0x00000000219ab540356cbb839cbe05303d7705fa", "ethash", web.O{},
		"blobSchedule", web.O{"cancun", blobs(3, 6, 3338477), "prague", blobs(6, 9, 5007716), "osaka", blobs(6, 9, 5007716), "bpo1", blobs(10, 15, 8346193), "bpo2", blobs(14, 21, 11684671)}}, "head", g.e.hashOf(head).String()}
	return web.O{"id", id, "name", version(m), "enode", enode(k, ip.String()+":30303"), "enr", record(k, ip, 30303, g.e.time(head)), "ip", ip.String(), "ports", web.O{"discovery", 30303, "listener", 30303}, "listenAddr", "[::]:30303", "protocols", web.O{"eth", eth, "snap", web.O{}}}
}

func blobs(target, most, fraction int) web.O {
	return web.O{"target", target, "max", most, "baseFeeUpdateFraction", fraction}
}

// clients are what else is on the network, as often as one meets it.
var clients = strings.Fields(`Geth/v1.17.12-stable-d3ba1c85/linux-amd64/go1.27.4 Geth/v1.17.11-stable-8f1cb155/linux-amd64/go1.27.4 Geth/v1.17.10-stable-1df30b18/linux-amd64/go1.27.3 Geth/v1.17.9-stable-9dffe6e9/linux-arm64/go1.27.2
	Nethermind/v2.3.0/linux-x64/dotnet10.0.1 reth/v2.12.1/x86_64-unknown-linux-gnu reth/v2.12.1/x86_64-unknown-linux-gnu Geth/v1.17.12-stable-d3ba1c85/linux-amd64/go1.27.5`)

// peers are those that the node is connected to. They come and go by the hour, and none of them exists.
func (g *geth) peers(m *identity.Machine, now time.Time) web.A {
	hour := uint64(now.Unix() / 3600) //nolint:gosec // after 1970
	n := g.peerCount(now)
	l := web.A{}
	keys := coin.Series(new(big.Int).SetBytes(g.e.noiseBytes("peers", 0)), 70)
	for i := range n {
		k := keys[(i+int(hour/5%70))%len(keys)] //nolint:gosec // small
		at := world.Stranger(m, m.Seed.Rand(fmt.Sprint("chain/peer/", k.D)))
		name := clients[g.e.n("peer/client", k.D.Uint64(), len(clients))]
		in := g.e.n("peer/in", k.D.Uint64(), 3) > 0
		port := pick(in, 20000+g.e.n("peer/port", k.D.Uint64(), 40000), 30303)
		o := web.O{"enode", enode(k, fmt.Sprintf("%s:%d", at, port)), "id", coin.Hex(coin.Keccak(k.Long()))[2:], "name", name, "caps", web.A{"eth/69", "eth/70", "snap/1"},
			"network", web.O{"localAddress", fmt.Sprintf("%s:%d", m.PrivateIP, pick(in, 30303, 40000+i*37)), "remoteAddress", fmt.Sprintf("%s:%d", at, port), "inbound", in, "trusted", false, "static", false},
			"protocols", web.O{"eth", web.O{"version", 69, "earliestBlock", merge, "latestBlock", g.e.at(now.Add(-time.Duration(g.e.n("peer/late", k.D.Uint64()^hour, 200)) * time.Second))}, "snap", web.O{"version", 1}}}
		if !in {
			o = append(web.O{"enr", record(k, at, 30303, uint64(now.Unix()))}, o...) //nolint:gosec // after 1970
		}
		l = append(l, o)
	}
	return l
}

func (g *geth) peerCount(now time.Time) int {
	return 46 + g.e.n("peers", uint64(now.Unix()/900), 5) //nolint:gosec // after 1970
}
