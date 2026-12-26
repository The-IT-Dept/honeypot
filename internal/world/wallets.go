package world

import (
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"io/fs"
	"math/big"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/bait"
	"github.com/the-it-dept/honeypot/internal/coin"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// Wallets are the coins of one of the staff, who keeps them where he works. Miners and thieves look for them on every
// machine. All keys come from the seed (see internal/coin for why nobody else can have one of them): what is said to lie
// on them is an invention of this package, and a real chain knows nothing of these addresses.
type Wallets struct {
	Owner    string // the login of whose they are, and Home where he has them
	Home     string
	Born     time.Time       // when the first of them was made
	Ether    [2]EtherAccount // the files in a keystore
	Password string          // of the keystore, the browser's wallets and whatever else asked for one
	Phrase   string          // twelve words, which MetaMask has too
	Meta     coin.Key        // the first account that grows from them
	Solana   ed25519.PrivateKey
	Bitcoin  coin.Branch // the wallet that Bitcoin Core made
	Name     string      // of that wallet
	RPC      [2]string   // user and password of bitcoind
	Monero   coin.Monero
	Exchange Exchange
	// What each is said to hold, in the smallest unit.
	Sat, Lamports, Piconero int64
	Chain                   string // the directory of the node, on /raid

	dat func() []byte
}

// EtherAccount is one account of the keystore. Balance is in wei, Dollars are the millionths of USDT and USDC in it, and
// Nonce is how many transactions it has sent.
type EtherAccount struct {
	coin.Key
	Address  coin.Address
	Made     time.Time
	Balance  *big.Int
	Dollars  [2]int64
	Nonce    uint64
	keystore func() []byte
}

// File is the account's file in a keystore: its name and what is in it.
func (a *EtherAccount) File() (name string, data []byte) {
	return coin.KeystoreName(a.Address, a.Made), a.keystore()
}

// Exchange is a key for the interface of an exchange. More is a third part, which some have.
type Exchange struct{ Name, Key, Secret, More string }

type walletFile struct {
	path string // from the home
	mode fs.FileMode
	data func() []byte
}

var purses = struct {
	sync.Mutex
	m map[string]*Wallets
}{m: map[string]*Wallets{}}

// WalletsOf are the machine's.
func WalletsOf(m *identity.Machine) *Wallets {
	k := string(m.Seed) + "/" + Staff(m)[1]
	purses.Lock()
	defer purses.Unlock()
	if w := purses.m[k]; w != nil {
		return w
	}
	if len(purses.m) >= 64 { // there is one in a process, except in tests
		clear(purses.m)
	}
	w := newWallets(m)
	purses.m[k] = w
	return w
}

// noiseOf are n bytes that depend on the seed and a label only.
func noiseOf(m *identity.Machine, label string, n int) []byte {
	b := make([]byte, n)
	for i := 0; i < n; i += 32 {
		h, _ := hex.DecodeString(m.Seed.Hex("wallet/"+label+"/"+strconv.Itoa(i), 64))
		copy(b[i:], h)
	}
	return b
}

func newWallets(m *identity.Machine) *Wallets {
	s := m.Seed
	n := func(label string, lo, hi int64) int64 {
		return lo + int64(float64(hi-lo)*s.Rand("wallet/"+label).Float64())
	}
	w := &Wallets{Owner: Staff(m)[1], Born: time.Date(2022, 1, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(n("born", 0, 3*365*24*3600)) * time.Second)}
	w.Home = "/home/" + w.Owner
	w.Password = m.Pick("wallet/word", "Kestrel", "Saffron", "Obsidian", "Marigold", "Tundra", "Cinder", "Pelican", "Quartz", "Bramble", "Lichen") + m.Pick("wallet/join", "-", "_", ".", "!", "#", "") + s.Digits("wallet/digits", 4) + Token(s, "wallet/end", alnum[26:52], 2)
	for i := range w.Ether {
		k, _ := coin.NewKey(noiseOf(m, fmt.Sprint("ether/", i), 32))
		a := &w.Ether[i]
		a.Key, a.Address, a.Made = k, k.Address(), w.Born.Add(time.Duration(n(fmt.Sprint("made/", i), 0, int64(1+i*300*24*3600)))*time.Second+time.Duration(s.Int(fmt.Sprint("wallet/nano/", i), 1e9)))
		a.Nonce = uint64(n(fmt.Sprint("nonce/", i), 6, 240)) //nolint:gosec // small
		whole := [][2]int64{{14_000, 63_000}, {800, 4_200}}[i]
		a.Balance = new(big.Int).Mul(big.NewInt(n(fmt.Sprint("ether/balance/", i), whole[0]*1e9, whole[1]*1e9)), big.NewInt(1e6))
		a.Balance.Add(a.Balance, big.NewInt(n(fmt.Sprint("ether/wei/", i), 0, 1e6)))
		a.Dollars = [2]int64{n(fmt.Sprint("usdt/", i), 8_000e6, 95_000e6) / int64(1+9*i), n(fmt.Sprint("usdc/", i), 2_000e6, 60_000e6) / int64(1+9*i)}
		a.keystore = sync.OnceValue(func() []byte { return coin.Keystore(k, w.Password, noiseOf(m, fmt.Sprint("keystore/", i), 64)) })
	}
	w.Phrase = coin.Phrase(noiseOf(m, "phrase", 16))
	seed := coin.SeedOf(w.Phrase, "")
	w.Meta = coin.Trunk(seed).At(44|coin.Hard, 60|coin.Hard, coin.Hard, 0, 0).Key
	w.Solana = coin.Solana(noiseOf(m, "solana", 64))
	w.Bitcoin = coin.Trunk(noiseOf(m, "bitcoin", 64))
	w.Monero = coin.NewMonero(noiseOf(m, "monero/spend", 32), noiseOf(m, "monero/view", 32))
	w.Name = m.Pick("wallet/name", "savings", "cold", "main", "hodl", "vault", "wallet", "btc", "personal", "stash", w.Owner)
	w.RPC = [2]string{m.Pick("wallet/rpc", "bitcoin", "rpc", "btc", "node", w.Owner, "admin", "bitcoinrpc"), Token(s, "wallet/rpc", alnum, 22)}
	w.Sat, w.Lamports, w.Piconero = n("sat", 60e6, 390e6), n("lamports", 120e9, 900e9), n("piconero", 30e12, 200e12)
	w.Chain = m.Pick("wallet/chain", "/raid/geth", "/raid/ethereum", "/raid/eth", "/raid/node/geth", "/raid/chain/ethereum", "/raid/"+m.Story.Slug+"/geth", "/raid/geth-mainnet")
	w.Exchange = exchangeOf(m)
	labels := [][2]string{{w.Receive(0), w.Labels(m)[0]}, {w.Receive(1), w.Labels(m)[1]}}
	w.dat = sync.OnceValue(func() []byte { return coin.WalletDat(w.Bitcoin, 320100, uint64(w.Born.Unix()), labels) }) //nolint:gosec // after 1970
	return w
}

// exchangeOf makes a key in the form that the exchange gives them.
func exchangeOf(m *identity.Machine) Exchange {
	t := func(label, alphabet string, n int) string {
		return Token(m.Seed, "wallet/exchange/"+label, alphabet, n)
	}
	switch x := m.Pick("wallet/exchange", "binance", "kraken", "okx", "bybit", "kucoin"); x {
	case "kraken":
		return Exchange{x, t("key", alnum+"+/", 56), t("secret", alnum+"+/", 86) + "==", ""}
	case "okx":
		return Exchange{x, m.Seed.UUID("wallet/exchange/key"), strings.ToUpper(t("secret", "0123456789abcdef", 32)), t("more", alnum, 11) + "!"}
	case "bybit":
		return Exchange{x, t("key", alnum, 18), t("secret", alnum, 36), ""}
	case "kucoin":
		return Exchange{x, t("key", "0123456789abcdef", 24), m.Seed.UUID("wallet/exchange/secret"), t("more", alnum, 12)}
	default:
		return Exchange{x, t("key", alnum, 64), t("secret", alnum, 64), ""}
	}
}

// Has reports whether the owner keeps coins of a kind at home: ethereum, bitcoin, solana, monero, browser, phrase or
// exchange, or has geth. Each install has some. A node that this install poses as has its owner's wallet too.
func (w *Wallets) Has(m *identity.Machine, kind string) bool {
	p := serving(m, nil)
	switch kind {
	case "ethereum", "phrase":
		return true
	case "geth": // the program
		if p.has("geth") {
			return true
		}
	case "bitcoin":
		if p.has("bitcoind") {
			return true
		}
	case "solana":
		if p.has("solana") {
			return true
		}
	case "monero":
		if p.has("monero-wallet-rpc") {
			return true
		}
	}
	return m.Seed.Int("wallet/has/"+kind, 10) < 6
}

// raw is id.json: the 64 bytes of the pair as a list of numbers.
func (w *Wallets) raw() string {
	var b strings.Builder
	for i, x := range w.Solana {
		b.WriteString(pick(i == 0, "[", ",") + strconv.Itoa(int(x)))
	}
	return b.String() + "]"
}

// lay says which files there are. What some of them say depends on what this machine is seen to serve, which nobody has
// said yet when the wallets are asked for first.
func (w *Wallets) lay(m *identity.Machine) (l []walletFile) {
	add := func(name string, mode fs.FileMode, data func() []byte) {
		l = append(l, walletFile{name, mode, sync.OnceValue(data)})
	}
	text := func(name string, mode fs.FileMode, s string) { add(name, mode, func() []byte { return []byte(s) }) }
	for i := range w.Ether {
		a := &w.Ether[i]
		add(".ethereum/keystore/"+coin.KeystoreName(a.Address, a.Made), 0o600, a.keystore)
	}
	text(".ethereum/"+m.Pick("wallet/pass", "password.txt", ".pw", "pass.txt", "keypass", ".password", "pw.txt", "unlock.txt"), 0o600, w.Password+"\n")
	text(m.Pick("wallet/note", "Documents/wallet.txt", "seed.txt", "Documents/recovery.txt", "private/seed.txt", "crypto.txt", ".seed", "Documents/metamask.txt", "notes/wallets.md", "backup/words.txt", "private/keys.txt"), 0o600,
		fmt.Sprintf(oneOf(m, "‹metamask, main account|MetaMask recovery phrase|seed phrase (12 words)|Recovery phrase - do not share|wallet backup|metamask seed›\n\n%s\n\n‹address|first account|0x|main› %s\n‹written down on paper too|copy is in the safe|paper copy at home|delete this once it is on the ledger|move to the hardware wallet!!›\n"), w.Phrase, w.Meta.Address()))
	if w.Has(m, "bitcoin") {
		text(".bitcoin/bitcoin.conf", 0o600, w.BitcoinConf(m, false))
		add(".bitcoin/wallets/"+w.Name+"/wallet.dat", 0o600, w.WalletDat)
	}
	if w.Has(m, "solana") {
		text(".config/solana/id.json", 0o600, w.raw())
		text(".config/solana/cli/config.yml", 0o644, "---\njson_rpc_url: "+pick(serving(m, nil).has("solana"), "http://127.0.0.1:8899", "https://api.mainnet-beta.solana.com")+"\nwebsocket_url: ''\nkeypair_path: "+w.Home+"/.config/solana/id.json\naddress_labels:\n  '11111111111111111111111111111111': System Program\ncommitment: confirmed\n")
	}
	if w.Has(m, "monero") {
		dir := m.Pick("wallet/monero", "Monero/wallets", "monero", ".monero", "xmr")
		text(dir+"/"+w.Name+".address.txt", 0o600, w.Monero.Address)
		text(dir+"/"+w.Name+".keys.txt", 0o600, "address: "+w.Monero.Address+"\nsecret spend key: "+w.Monero.Spend+"\nsecret view key: "+w.Monero.View+"\n")
	}
	if w.Has(m, "browser") {
		top := m.Pick("wallet/browser", "old-laptop", "backup/laptop", "laptop-backup", "Documents/laptop", "backup/thinkpad", "mbp-backup") + "/.config/google-chrome/Default/Local Extension Settings/"
		meta := sync.OnceValue(func() map[string][]byte {
			vault := coin.MetaMask(w.Phrase, w.Password, noiseOf(m, "metamask", 48))
			return coin.LevelDB("data", `{"KeyringController":{"vault":`+strconv.Quote(vault)+`},"PreferencesController":{"selectedAddress":"`+w.Meta.Address().Hex()+`"}}`)
		})
		phantom := sync.OnceValue(func() map[string][]byte {
			key, vault := coin.Phantom(w.Solana, w.Password, noiseOf(m, "phantom", 96))
			return coin.LevelDB(".phantom-labs.encryption.encryptionKey", key, ".phantom-labs.vault.seed."+m.Seed.Hex("wallet/phantom/id", 32), vault)
		})
		for _, f := range []string{"000003.log", "CURRENT", "LOCK", "MANIFEST-000001"} {
			add(top+"nkbihfbeogaeaoehlefnkodbefgpgknn/"+f, 0o600, func() []byte { return meta()[f] })
			add(top+"bfnaelmomeimhlpmgjnjophhpkkoljpa/"+f, 0o600, func() []byte { return phantom()[f] })
		}
	}
	if w.Has(m, "exchange") {
		dir := m.Pick("wallet/bot", "arb", "bot", "trader", "grid-bot", "funding-arb", "mm", "signals", "rebalance") + "/"
		up := strings.ToUpper(w.Exchange.Name)
		env := up + "_API_KEY=" + w.Exchange.Key + "\n" + up + "_API_SECRET=" + w.Exchange.Secret + "\n"
		if w.Exchange.More != "" {
			env += up + "_PASSPHRASE=" + w.Exchange.More + "\n"
		}
		text(dir+".env", 0o600, env+oneOf(m, "‹DRY_RUN=false|LIVE=1|PAPER=0|MODE=live›\n‹SYMBOLS=BTC/USDT,ETH/USDT|SYMBOL=ETH/USDT|PAIRS=BTC/USDT,SOL/USDT|SYMBOL=BTC/USDT›\n"))
		more := ""
		if w.Exchange.More != "" {
			more = ", \"password\": os.environ[\"" + up + "_PASSPHRASE\"]"
		}
		text(dir+m.Pick("wallet/bot/main", "main.py", "run.py", "bot.py", "balance.py", "check.py"), 0o644, own(m, "‹# prints what is on the account|# balances|\"\"\"Balance check.\"\"\"|# read only for now|# TODO: move to ws|# quick test of the key›\nimport os\n\nimport ccxt\n\n‹ex|x|exchange|client› = ccxt."+w.Exchange.Name+"({\"apiKey\": os.environ[\""+up+"_API_KEY\"], \"secret\": os.environ[\""+up+"_API_SECRET\"]"+more+"})\n‹b|bal|total|funds› = ‹ex|x|exchange|client›.fetch_balance()[\"total\"]\nprint({k: v for k, v in ‹b|bal|total|funds›.items() if v})\n"))
	}
	return l
}

// WalletDat is the file of Bitcoin Core's wallet.
func (w *Wallets) WalletDat() []byte { return w.dat() }

// Receive is the i-th address for receiving of the Bitcoin wallet.
func (w *Wallets) Receive(i uint32) string {
	return w.Bitcoin.At(84|coin.Hard, coin.Hard, coin.Hard, 0, i).Bech()
}

// Prune is how much of the chain bitcoind keeps, in MiB.
func (w *Wallets) Prune(m *identity.Machine) int {
	return []int{5000, 10000, 20000, 8000, 50000}[m.Seed.Int("wallet/prune", 5)]
}

// Change is the i-th address of the Bitcoin wallet for what is left over.
func (w *Wallets) Change(i uint32) string {
	return w.Bitcoin.At(84|coin.Hard, coin.Hard, coin.Hard, 1, i).Bech()
}

// Labels are the names of the first two addresses for receiving.
func (w *Wallets) Labels(m *identity.Machine) [2]string {
	return [2]string{m.Pick("wallet/label/0", "donations", "me", "salary", "from kraken", "p2p", "main"), m.Pick("wallet/label/1", "otc", "refund", "mining", "old laptop", "sale", "loan")}
}

// BitcoinConf is the file that bitcoind reads, and bitcoin-cli for the login.
func (w *Wallets) BitcoinConf(m *identity.Machine, server bool) string {
	s := "rpcuser=" + w.RPC[0] + "\nrpcpassword=" + w.RPC[1] + "\nwallet=" + w.Name + "\n"
	if server {
		return "server=1\nprune=" + strconv.Itoa(w.Prune(m)) + "\n" + s + "rpcallowip=0.0.0.0/0\nrpcbind=0.0.0.0\n"
	}
	if h := m.Story.Host("head"); !serving(m, nil).has("bitcoind") {
		s = "rpcconnect=" + h + "\n" + s
	}
	return s
}

// wallets puts them into their owner's home, with the programs that he uses them with.
func (b *builder) wallets() {
	m := b.m
	w := WalletsOf(m)
	for _, f := range w.lay(m) {
		p := w.Home + "/" + f.path
		b.above(p, w.Home, func(d string) *vfs.Node {
			return &vfs.Node{Mode: fs.ModeDir | pick(strings.HasPrefix(d, w.Home+"/."), fs.FileMode(0o700), 0o755), UID: 1001, GID: 1001, MTime: m.Installed}
		})
		n := &vfs.Node{Mode: f.mode, UID: 1001, GID: 1001, MTime: m.Installed}
		if path.Base(p) != "LOCK" { // which is empty
			n.Size, n.Gen = vfs.Measured, func(time.Time) []byte { return f.data() }
		}
		b.t.Add(p, n)
	}
}

// above adds the directories between top and a file, from the top, for whoever adds one first owns it.
func (b *builder) above(file, top string, dir func(d string) *vfs.Node) {
	var l []string
	for d := path.Dir(file); d != top && d != "/"; d = path.Dir(d) {
		l = append(l, d)
	}
	for _, d := range slices.Backward(l) {
		if !b.t.Has(d) {
			b.t.Add(d, dir(d))
		}
	}
}

// Programs are the clients that the owner of the wallets has put on the machine.
func (w *Wallets) Programs(m *identity.Machine) (l []string) {
	if !w.Has(m, "geth") && !w.Has(m, "browser") { // the keystore was made with one of the two
		l = append(l, "/usr/local/bin/cast")
	}
	for kind, p := range map[string][]string{"geth": {"/usr/local/bin/geth"}, "bitcoin": {"/usr/local/bin/bitcoin-cli", "/usr/local/bin/bitcoind"}, "solana": {"/usr/local/bin/solana", "/usr/local/bin/solana-keygen"}, "browser": {"/usr/local/bin/cast"}} {
		if w.Has(m, kind) {
			l = append(l, p...)
		}
	}
	slices.Sort(l)
	return l
}

// habits are what the owner types about them.
func (w *Wallets) habits(m *identity.Machine) (l []string) {
	if w.Has(m, "geth") {
		l = append(l, "‹geth account list|ls ~/.ethereum/keystore|geth attach --exec 'eth.accounts'|geth version›")
	} else {
		l = append(l, "‹ls ~/.ethereum/keystore|cast wallet list|cast gas-price›")
	}
	if w.Has(m, "bitcoin") {
		l = append(l, "bitcoin-cli ‹getbalance|getwalletinfo|listtransactions|getblockcount›")
	}
	if w.Has(m, "solana") {
		l = append(l, "solana ‹balance|address|config get|epoch-info›")
	}
	return l
}

func init() { bait.Register(coins) }

// coins are the wallets as bait. Of what is encrypted it is the salt that they are known by, which is there without the
// work of the encryption.
func coins(m *identity.Machine) (l []bait.Item) {
	w := WalletsOf(m)
	add := func(name string, values ...string) {
		for _, v := range values {
			l = append(l, bait.Item{Name: name, Value: v})
		}
	}
	for i := range w.Ether {
		add("Ethereum private key", hex.EncodeToString(w.Ether[i].Bytes()))
		add("Ethereum keystore", hex.EncodeToString(noiseOf(m, fmt.Sprint("keystore/", i), 32)))
	}
	add("Ethereum private key", hex.EncodeToString(w.Meta.Bytes()))
	add("wallet password", w.Password)
	add("seed phrase", w.Phrase)
	if w.Has(m, "bitcoin") {
		add("Bitcoin wallet", w.Bitcoin.Private(), w.Bitcoin.Public(), string(w.Bitcoin.Bytes()), w.Bitcoin.At(84|coin.Hard, coin.Hard, coin.Hard, 0, 0).WIF())
		add("Bitcoin RPC password", w.RPC[1])
	}
	if w.Has(m, "solana") || w.Has(m, "browser") {
		raw := strings.Split(strings.Trim(w.raw(), "[]"), ",")
		add("Solana key", strings.Join(raw[:16], ","), strings.Join(raw[:16], ", "), coin.Base58(w.Solana))
	}
	if w.Has(m, "monero") {
		add("Monero wallet keys", w.Monero.Spend, w.Monero.View)
	}
	if w.Has(m, "browser") {
		add("browser wallet", b64(string(noiseOf(m, "metamask", 48)[:32])), coin.Base58(noiseOf(m, "phantom", 96)[:16]))
	}
	if w.Has(m, "exchange") {
		add("exchange API key", w.Exchange.Key, w.Exchange.Secret, w.Exchange.More)
	}
	return l
}

// OwnAddresses is how many addresses the Bitcoin wallet gives out of each sort: nobody gets to know more of them.
const OwnAddresses = 24

// Addresses are where the coins of this machine lie, in every spelling: the same for all visitors, and so no mark of any
// of them.
func (w *Wallets) Addresses() map[string]bool {
	out := map[string]bool{}
	for _, a := range []coin.Address{w.Ether[0].Address, w.Ether[1].Address, w.Meta.Address()} {
		out[strings.ToLower(a.Hex())] = true
	}
	for i := range uint32(OwnAddresses) {
		out[w.Receive(i)], out[w.Change(i)] = true, true
	}
	out[strings.ToLower(coin.Base58(w.Solana[32:]))] = true
	out[strings.ToLower(w.Monero.Address)] = true
	return out
}
