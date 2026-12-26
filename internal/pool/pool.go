// Package pool plays the mining pools that visitors work for. It knows which hosts and ports are those of a pool, which
// coin and algorithm they have, and what work there is at a time; and Serve speaks to a miner as they do, in the dialects
// of stratum that miners know. It asks nobody: the work is made up from the seed, and nothing that is sent is ever paid.
package pool

import (
	_ "embed"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Dialect is how a pool speaks to miners.
type Dialect string

// The dialects of stratum.
const (
	Bitcoin Dialect = "bitcoin" // stratum v1
	Login   Dialect = "login"   // that of cryptonote's pools, which xmrig speaks
	Ether   Dialect = "ether"   // eth_submitLogin and its kind, and NiceHash's EthereumStratum/1.0.0
	Kawpow  Dialect = "kawpow"
	Kaspa   Dialect = "kaspa"
	Ergo    Dialect = "ergo"
	Pearl   Dialect = "pearl" // the parameters have names
)

// Coin is what a pool mines.
type Coin struct {
	Ticker, Algo string
	Dialect      Dialect
	Every        time.Duration // between two blocks
	First        float64       // how many hashes a first share takes
	tip          int64         // the height at epoch
	wallet       *regexp.Regexp
	names        []string
}

// Pool is a server that miners connect to. The coin is empty where only the miner knows it.
type Pool struct {
	Host string // as it was asked for
	Port int
	Coin Coin
}

//go:embed coins.txt
var coinText string

// epoch is when the heights in coins.txt were.
var epoch = time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)

var coins = func() (l []Coin) {
	for x := range strings.Lines(coinText) {
		f := strings.Fields(x)
		if len(f) != 8 || f[0] == "#" {
			continue
		}
		every, _ := strconv.Atoi(f[3])
		tip, _ := strconv.ParseInt(f[4], 10, 64)
		first, _ := strconv.ParseFloat(f[5], 64)
		l = append(l, Coin{f[0], f[1], Dialect(f[2]), time.Duration(every) * time.Second, first, tip, regexp.MustCompile(f[6]), append(strings.Split(f[7], ","), f[0])})
	}
	return l
}()

// CoinOf is the coin that goes by a name: its own, its ticker, or that of its algorithm, as miners write them. ok is false
// where there is none.
func CoinOf(name string) (c Coin, ok bool) {
	name = strings.ToLower(name)
	i := slices.IndexFunc(coins, func(c Coin) bool { return slices.Contains(c.names, name) })
	if i < 0 {
		i = slices.IndexFunc(coins, func(c Coin) bool { return c.Algo == name })
	}
	if i < 0 {
		return Coin{}, false
	}
	return coins[i], true
}

// operators are the domains of large pools, every host under which is one but for those with a page.
var operators = strings.Fields("2miners.com herominers.com nanopool.org hashvault.pro supportxmr.com moneroocean.stream unmineable.com nicehash.com woolypooly.com f2pool.com c3pool.com c3pool.org k1pool.com ravenminer.com suprnova.cc zpool.ca zergpool.com luckypool.io " +
	"minexmr.com monerohash.com xmrpool.eu antpool.com viabtc.com braiins.com ckpool.org poolin.com ethermine.org flexpool.io hiveon.net crazypool.org mining-dutch.nl prohashing.com miningocean.org rplant.xyz solopool.org pearlhash.xyz")

var pages = strings.Fields("www api help docs blog support status stats forum")

// Named reports whether a host is that of a pool, as far as its name says: it belongs to one of the operators, or is
// called as pools are, by a coin or by what it does.
func Named(host string) bool {
	l := strings.Split(strings.ToLower(strings.TrimSuffix(host, ".")), ".")
	if _, err := netip.ParseAddr(host); err == nil || len(l) < 3 || slices.Contains(pages, l[0]) || slices.Contains(l, "ntp") {
		return false
	}
	if Operated(host) {
		return true
	}
	about := slices.ContainsFunc([]string{"pool", "stratum", "mining", "miner", "hash"}, func(s string) bool { return strings.Contains(strings.ToLower(host), s) })
	for _, w := range words(l[:len(l)-2]) {
		if slices.Contains([]string{"pool", "stratum", "mining", "miner"}, w) {
			return true
		}
		if c, ok := CoinOf(w); ok && (about || w == c.Ticker && !slices.Contains(everyday, w)) {
			return true
		}
	}
	return false
}

// everyday are tickers that other hosts are called as well: a dashboard, a shop. They, and the names of coins and algorithms
// in full, which forums and papers have, are those of a pool only where something else in the name says so.
var everyday = strings.Fields("dash wow sal etc")

// Operated reports whether a host is one of an operator's that miners know, its pages aside.
func Operated(host string) bool {
	l := strings.Split(strings.ToLower(strings.TrimSuffix(host, ".")), ".")
	return len(l) > 2 && !slices.Contains(pages, l[0]) && slices.Contains(operators, strings.Join(l[len(l)-2:], "."))
}

// words are the parts of labels: "xmr-eu1" has xmr and eu.
func words(labels []string) (l []string) {
	for _, s := range labels {
		for _, w := range strings.Split(s, "-") {
			l = append(l, strings.TrimRight(w, "0123456789"), w)
		}
	}
	return l
}

// open are the ports that pools really take miners at, from their own lists. Those that people use for other things as
// much, or listen on for a shell to call back to, are not among them: at a host that is no pool by its name they would say
// the wrong thing.
var open = func() map[int]bool {
	m := map[int]bool{}
	for _, f := range strings.Fields("1110-1193 1195-1250 3032 3090-3120 3333 3334 3357 3366-3374 3838 5730 7003-7069 8003-8007 8011-8069 10032 10064 10128 10256 10300 10343 10400 10443 10500 10512 10600 10999 11010 11024 12020 12048 12222 12433 13333 13334 13531 13838 14040 14096 14433 14444 15050 15252 15555 16060 16464 17777 18192 18888 19090 19433 19999 20032 20064 20128 20256 21024 33333") {
		from, to, ok := strings.Cut(f, "-")
		a, _ := strconv.Atoi(from)
		b := a
		if ok {
			b, _ = strconv.Atoi(to)
		}
		for ; a <= b; a++ {
			m[a] = true
		}
	}
	return m
}()

// Port reports whether a port is one that hardly anybody but a pool has.
func Port(n int) bool { return open[n] }

// others are ports above 1023 that other servers have, and no pool.
var others = []int{1433, 1521, 2049, 2181, 2375, 2376, 2379, 3128, 3306, 3389, 5432, 5672, 5900, 5985, 6379, 6443, 9092, 10250, 11211, 27017}

// Takes reports whether a pool that is known by its name takes miners at a port. Which it says it does only its own pages
// know, so any that could be is one.
func Takes(n int) bool { return n == 80 || n == 443 || n > 1023 && !slices.Contains(others, n) }

// habit is the coin that most pools have at a port, for those of which nothing else is known.
var habit = map[int]string{1111: "xmr", 1123: "zeph", 1140: "rvn", 1150: "etc", 1180: "erg", 1208: "kas", 7029: "xmr", 8029: "xmr", 7048: "prl", 8048: "prl", 10128: "xmr", 20128: "xmr", 10300: "xmr", 10343: "xmr", 12222: "xmr", 13531: "xmr", 14433: "xmr", 14444: "xmr", 3838: "rvn", 13838: "rvn", 16060: "rvn", 3370: "prl", 3373: "prl", 3374: "prl"}

// Of is the pool at a host and port. ok is false where none is: a miner that insists finds one all the same, of which
// nothing is known.
func Of(host string, port int) (p Pool, ok bool) {
	p = Pool{Host: strings.ToLower(strings.TrimSuffix(host, ".")), Port: port}
	named := Named(p.Host)
	if named {
		l := strings.Split(p.Host, ".")
		for _, w := range words(l[:len(l)-1]) {
			if c, ok := CoinOf(w); ok {
				p.Coin = c
				return p, Takes(port)
			}
		}
		if slices.ContainsFunc([]string{"hashvault.pro", "moneroocean.stream", "c3pool.com", "c3pool.org"}, func(s string) bool { return strings.HasSuffix(p.Host, "."+s) }) {
			p.Coin, _ = CoinOf("xmr")
			return p, Takes(port)
		}
	}
	p.Coin, _ = CoinOf(habit[port])
	return p, named && Takes(port) || !named && Port(port)
}

// Address is the pool as a miner's command line has it, or "" for one that has no name because a miner came to us.
func (p Pool) Address() string {
	if p.Host == "" {
		return ""
	}
	return net.JoinHostPort(p.Host, strconv.Itoa(p.Port))
}

// Split takes what a miner calls itself apart: the wallet, the name of the machine, and the difficulty that some pools have
// people write behind the wallet.
func Split(login string) (wallet, worker string) {
	s := strings.TrimPrefix(strings.TrimSpace(login), "solo:")
	if c, rest, ok := strings.Cut(s, ":"); ok { // "RVN:address", at those that pay in another coin
		if coin, _ := CoinOf(c); coin.Ticker != "" && strings.EqualFold(c, coin.Ticker) {
			s = rest
		}
	}
	i := strings.IndexAny(s, "./")
	if i >= 0 {
		s, worker = s[:i], s[i+1:]
	}
	s, _, _ = strings.Cut(s, "+")
	return s, worker
}

// CoinOfWallet is the coin that an address is of, by its shape, or an empty one. Several share that of Ethereum.
func CoinOfWallet(wallet string) Coin {
	for _, c := range coins {
		if c.Ticker != "quai" && c.wallet.MatchString(wallet) {
			return c
		}
	}
	return Coin{}
}

// account is what a pool that has its miners sign up calls one, if there is a number in it.
var account = regexp.MustCompile(`^[A-Za-z]{2,}[A-Za-z0-9]{4,18}$`)

// Pays reports whether the pool would take a wallet. Where the coin is not known, or the operator lets people sign up under
// a name or a mail address, only what cannot be anything is refused.
func (p Pool) Pays(wallet string) bool {
	if p.Coin.wallet != nil && p.Coin.wallet.MatchString(wallet) || strings.Contains(wallet, "@") {
		return true
	}
	names := slices.ContainsFunc([]string{"f2pool.com", "nicehash.com", "unmineable.com", "antpool.com", "viabtc.com", "braiins.com", "poolin.com", "suprnova.cc", "zpool.ca", "zergpool.com", "prohashing.com", "mining-dutch.nl"}, func(s string) bool { return strings.HasSuffix(p.Host, "."+s) })
	if p.Coin.wallet != nil && !names {
		btc, _ := CoinOf("btc")
		switch {
		case strings.HasSuffix(p.Host, ".2miners.com"): // which pays for most coins in bitcoin to who wants that
			return p.Coin.Dialect != Login && btc.wallet.MatchString(wallet)
		case Operated(p.Host):
			return false
		}
		return account.MatchString(wallet) && strings.ContainsAny(wallet, "0123456789") // of whom nobody here knows how he counts his miners
	}
	return len(wallet) > 2 && len(wallet) < 256 && !strings.ContainsFunc(wallet, func(r rune) bool { return r <= ' ' || r > 126 || strings.ContainsRune(`<>"'{}|\`, r) })
}
