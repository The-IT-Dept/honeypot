package world

import (
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/big"
	"github.com/the-it-dept/honeypot/internal/coin"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// What is installed of Solana: the program and the node of it say the same.
const (
	SolanaVersion  = "4.5.1"
	SolanaFeatures = 1114245175
	SolanaCommit   = "71c3b6a0"
)

// Solana's clock, looked up on 25 December 2026: a slot takes a little over two tenths of a second.
const (
	SolanaSlot = 485864463
	SolanaTime = 1798216241
	SolanaRate = 4.6335
)

// The nodes of the coins, for daemons. They are opened as their guides warn against, and the wallets of one of the
// staff are in them.
func init() {
	daemons = append(daemons,
		daemon{services: "geth", user: "geth", args: "/usr/local/bin/geth --datadir {chain} --history.chain postmerge --http --http.addr 0.0.0.0 --http.port 8545 --http.vhosts * --http.corsdomain * --http.api eth,net,web3,txpool,admin,debug,miner,personal --ws --ws.addr 0.0.0.0 --ws.port 8546 --ws.origins * --ws.api eth,net,web3,txpool,admin,debug,miner,personal --authrpc.jwtsecret {chain}/jwt.hex --allow-insecure-unlock --unlock {accounts} --password /etc/geth/password",
			unit: "geth", desc: "Ethereum execution client (geth)", account: account{"geth", 141, "/nonexistent", ""}, files: "-- /etc/geth/password --\n{walletpass}\n{walletpass}\n"},
		daemon{services: "bitcoind", user: "bitcoin", args: "/usr/local/bin/bitcoind -conf=/etc/bitcoin/bitcoin.conf -datadir=" + bitcoinDir + " -rpcport=%d", unit: "bitcoind", desc: "Bitcoin daemon", account: account{"bitcoin", 142, "/nonexistent", ""},
			files: "-- /etc/bitcoin/bitcoin.conf --\n{bitcoinconf}"},
		daemon{services: "solana", user: "sol", args: "/usr/local/bin/agave-validator --identity /etc/solana/identity.json --no-voting --full-rpc-api --rpc-bind-address 0.0.0.0 --rpc-port %d --dynamic-port-range 8000-8025 --ledger " + solanaDir + "/ledger --accounts " + solanaDir + "/accounts --entrypoint entrypoint.mainnet-beta.solana.com:8001 --expected-genesis-hash 5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d --limit-ledger-size 50000000 --log -",
			unit: "sol", desc: "Solana RPC node", account: account{"sol", 143, "/nonexistent", ""}, files: "-- /etc/solana/ --\n"},
		daemon{services: "monero-wallet-rpc", user: "monero", args: "/usr/local/bin/monero-wallet-rpc --rpc-bind-ip 0.0.0.0 --rpc-bind-port %d --confirm-external-bind --disable-rpc-login --daemon-address {monerod}:18081 --wallet-dir /var/lib/monero/wallets", unit: "monero-wallet-rpc", desc: "Monero wallet RPC", account: account{"monero", 144, "/var/lib/monero", ""},
			files: "-- /var/lib/monero/wallets/{walletname}.address.txt --\n{monero}"},
		daemon{services: "xmrig", user: "root", args: "/opt/xmrig/xmrig --config=/opt/xmrig/config.json --http-host=0.0.0.0 --http-port=%d --no-color", unit: "xmrig", desc: "XMRig miner", files: "-- /opt/xmrig/config.json --\n{xmrig}"},
	)
}

const (
	bitcoinDir = "/raid/bitcoin"
	solanaDir  = "/raid/solana"
)

// coinWords are what the nodes' files and arguments may say of the wallets.
func coinWords(m *identity.Machine) []string {
	w := WalletsOf(m)
	return []string{"{chain}", w.Chain, "{accounts}", w.Ether[0].Address.String() + "," + w.Ether[1].Address.String(), "{walletpass}", w.Password, "{bitcoinconf}", w.BitcoinConf(m, true), "{walletname}", w.Name, "{monero}", w.Monero.Address, "{monerod}", Peers(m)[7].IP.String(), "{xmrig}", w.Miner(m)}
}

// Pool is where the pretend miner would work.
func (w *Wallets) Pool(m *identity.Machine) string {
	return m.Pick("wallet/pool", "pool.supportxmr.com:443", "gulf.moneroocean.stream:20128", "xmr-eu1.nanopool.org:10343", "pool.hashvault.pro:443", "xmr.2miners.com:12222")
}

// Miner is the configuration of XMRig, as the program writes it: with every setting there is.
func (w *Wallets) Miner(m *identity.Machine) string {
	n := make([]string, m.CPUs/4)
	for i := range n {
		n[i] = strconv.Itoa(2 * i)
	}
	return fmt.Sprintf(`{
    "api": {
        "id": null,
        "worker-id": %q
    },
    "http": {
        "enabled": true,
        "host": "0.0.0.0",
        "port": 18088,
        "access-token": %q,
        "restricted": false
    },
    "autosave": true,
    "background": false,
    "colors": false,
    "title": true,
    "randomx": {
        "init": -1,
        "init-avx2": -1,
        "mode": "auto",
        "1gb-pages": true,
        "rdmsr": true,
        "wrmsr": true,
        "cache_qos": false,
        "numa": true,
        "scratchpad_prefetch_mode": 1
    },
    "cpu": {
        "enabled": true,
        "huge-pages": true,
        "huge-pages-jit": false,
        "hw-aes": null,
        "priority": 0,
        "memory-pool": false,
        "yield": true,
        "asm": true,
        "argon2-impl": null,
        "rx": [%s]
    },
    "opencl": {
        "enabled": false,
        "cache": true,
        "loader": null,
        "platform": "AMD",
        "adl": true
    },
    "cuda": {
        "enabled": false,
        "loader": null,
        "nvml": true
    },
    "log-file": null,
    "donate-level": 1,
    "donate-over-proxy": 1,
    "pools": [
        {
            "algo": "rx/0",
            "coin": null,
            "url": %q,
            "user": %q,
            "pass": %q,
            "rig-id": null,
            "nicehash": false,
            "keepalive": true,
            "enabled": true,
            "tls": true,
            "sni": false,
            "tls-fingerprint": null,
            "daemon": false,
            "socks5": null,
            "self-select": null,
            "submit-to-origin": false
        }
    ],
    "retries": 5,
    "retry-pause": 5,
    "print-time": 60,
    "health-print-time": 60,
    "dmi": true,
    "syslog": false,
    "dns": {
        "ip_version": 0,
        "ttl": 30
    },
    "user-agent": null,
    "verbose": 0,
    "watch": true,
    "pause-on-battery": false,
    "pause-on-active": false
}
`, m.Hostname, m.Pick("wallet/miner/token", "xmrig", "miner", "rig", m.Hostname, "token", "changeme", "mining"), strings.Join(n, ", "), w.Pool(m), w.Monero.Address, m.Hostname)
}

// chainBody is what is in a file of a node: packed, so noise, but for how a file of blocks begins.
type chainBody struct {
	lazy
	head string
}

// Fill implements vfs.Maker.
func (c *chainBody) Fill(b []byte, off int64, mark uint64) {
	c.lazy.Fill(b, off, mark)
	if off < int64(len(c.head)) {
		copy(b, c.head[off:])
	}
}

// chainFiles are the big files of the nodes that run here.
func chainFiles(m *identity.Machine) (l []blob) {
	if m.Role != "" { // they run on this machine alone
		return nil
	}
	p := serving(m, nil)
	add := func(file string, size int64, uid int, at time.Time) {
		c := &chainBody{lazy: lazy{build: func() *big.Blob {
			return big.Numbers(big.NewKey(m.Seed), big.Tensor{Kind: big.Bits, Dev: 1, Shape: []int64{(size + 3) / 4}}, numbersOf(m, file))
		}}}
		if strings.HasPrefix(path.Base(file), "blk") { // the main chain's mark, and the size of a block
			c.head = "\xf9\xbe\xb4\xd9\x2c\xb1\x17\x00\x00\x00\x00\x20"
		}
		l = append(l, blob{path: file, size: size, uid: uid, at: at, body: c})
	}
	day := func(n int) time.Time { return m.Installed.Add(time.Duration(n) * 37 * time.Minute) }
	if p.has("geth") {
		dir := WalletsOf(m).Chain + "/geth/chaindata/"
		for i := range 180 { // the old blocks since the merge
			add(fmt.Sprintf("%sancient/chain/bodies.%04d.cdat", dir, i), 1_999_000_000+int64(m.Seed.Int(fmt.Sprint("chain/body/", i), 999_000)), 141, day(i))
		}
		for i := range 70 {
			add(fmt.Sprintf("%sancient/chain/receipts.%04d.cdat", dir, i), 1_999_000_000+int64(m.Seed.Int(fmt.Sprint("chain/receipt/", i), 999_000)), 141, day(3*i))
		}
		for i := range 160 {
			add(fmt.Sprintf("%s%06d.sst", dir, 8_200_000+i*997+m.Seed.Int(fmt.Sprint("chain/sst/", i), 900)), 2_040_000_000+int64(m.Seed.Int(fmt.Sprint("chain/size/", i), 107_000_000)), 141, day(180+i))
		}
	}
	if p.has("bitcoind") {
		first := 5480 + m.Seed.Int("chain/blk", 60)
		for i := range WalletsOf(m).Prune(m) / 152 {
			add(fmt.Sprintf("%s/blocks/blk%05d.dat", bitcoinDir, first+i), 134_217_728-int64(m.Seed.Int(fmt.Sprint("chain/blk/", i), 1_900_000)), 142, day(300+i))
			add(fmt.Sprintf("%s/blocks/rev%05d.dat", bitcoinDir, first+i), 17_000_000+int64(m.Seed.Int(fmt.Sprint("chain/rev/", i), 4_000_000)), 142, day(300+i))
		}
		for i := range 90 {
			add(fmt.Sprintf("%s/chainstate/%07d.ldb", bitcoinDir, 1_900_000+i*31), 134_000_000+int64(m.Seed.Int(fmt.Sprint("chain/ldb/", i), 900_000)), 142, day(310+i))
		}
	}
	if p.has("solana") {
		for i := range 120 {
			add(fmt.Sprintf("%s/ledger/rocksdb/%06d.sst", solanaDir, 912_000+i*13), 256_000_000+int64(m.Seed.Int(fmt.Sprint("chain/sol/", i), 13_000_000)), 143, day(320+i))
		}
		for i := range 330 { // the accounts, each file named for the block it was begun in
			at := day(i)
			slot := SolanaSlot + int64(at.Sub(time.Unix(SolanaTime, 0)).Seconds()*SolanaRate)
			add(fmt.Sprintf("%s/accounts/run/%d.%d", solanaDir, slot, 61_000+i*1409+m.Seed.Int(fmt.Sprint("chain/run/", i), 1400)), 1_020_000_000+int64(m.Seed.Int(fmt.Sprint("chain/accounts/", i), 53_000_000))&^4095, 143, at)
		}
	}
	return l
}

// nodeWallets puts the keys into the nodes that run here.
func (b *builder) nodeWallets() {
	m, w, p := b.m, WalletsOf(b.m), serving(b.m, nil)
	put := func(name string, id int, mode fs.FileMode, data func() []byte) {
		top := "/raid"
		for _, d := range []string{"/etc", "/var/lib"} {
			if strings.HasPrefix(name, d+"/") {
				top = d
			}
		}
		b.above(name, top, func(string) *vfs.Node {
			return &vfs.Node{Mode: fs.ModeDir | 0o700, UID: id, GID: id + 1, MTime: m.Installed}
		})
		b.t.Add(name, &vfs.Node{Mode: mode, UID: id, GID: id + 1, MTime: m.Installed, Size: vfs.Measured, Gen: func(time.Time) []byte { return data() }})
	}
	text := func(s string) func() []byte { return func() []byte { return []byte(s) } }
	if p.has("geth") {
		for i := range w.Ether {
			a := &w.Ether[i]
			put(w.Chain+"/keystore/"+coin.KeystoreName(a.Address, a.Made), 141, 0o600, a.keystore)
		}
		put(w.Chain+"/geth/nodekey", 141, 0o600, text(m.Seed.Hex("wallet/nodekey", 64)))
		b.t.Add(w.Chain+"/geth.ipc", &vfs.Node{Mode: fs.ModeSocket | 0o600, UID: 141, GID: 142, MTime: m.Boot})
		put(w.Chain+"/jwt.hex", 141, 0o600, text("0x"+m.Seed.Hex("wallet/jwt", 64)))
		put(w.Chain+"/geth/chaindata/CURRENT", 141, 0o644, text("MANIFEST-"+strconv.Itoa(8_100_000+m.Seed.Int("chain/manifest", 90_000))+"\n"))
	}
	if p.has("bitcoind") {
		put(bitcoinDir+"/wallets/"+w.Name+"/wallet.dat", 142, 0o600, w.WalletDat)
		put(bitcoinDir+"/settings.json", 142, 0o600, text("{\n    \"wallet\": [\n        \""+w.Name+"\"\n    ]\n}\n"))
	}
	if p.has("monero-wallet-rpc") { // the keys, which its password locks, and what it has seen of the chain
		put("/var/lib/monero/wallets/"+w.Name+".keys", 144, 0o600, func() []byte { return noiseOf(m, "monero/keys", 1744) })
		put("/var/lib/monero/wallets/"+w.Name, 144, 0o600, func() []byte { return noiseOf(m, "monero/cache", 91_233) })
	}
	if p.has("solana") {
		k := make([]string, 64)
		for i, x := range w.identity(m) {
			k[i] = strconv.Itoa(int(x))
		}
		put(solanaDir+"/ledger/rocksdb/CURRENT", 143, 0o644, text("MANIFEST-"+strconv.Itoa(900_000+m.Seed.Int("chain/sol/manifest", 9_000))+"\n"))
		put("/etc/solana/identity.json", 143, 0o600, text("["+strings.Join(k, ",")+"]"))
	}
}

// identity is the key by which the others of Solana's network know the node. Nothing lies on it.
func (w *Wallets) identity(m *identity.Machine) []byte {
	return coin.Solana(noiseOf(m, "solana/node", 64))
}

// NodeIdentity is its public half.
func (w *Wallets) NodeIdentity(m *identity.Machine) string {
	return coin.Base58(slices.Clone(w.identity(m)[32:]))
}
