package names

import (
	"cmp"
	"net/netip"
	"sync"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/pool"
	"github.com/the-it-dept/honeypot/internal/svc"
)

// Mining pools have a name for each coin and each part of the world, so not all can stand in the table. A name that is a
// pool's by its look is given an address where such servers stand, always the same one. The machine then finds a pool
// there by the number as well, whichever program it is that connects, and nothing need be remembered for it.

var hosters = []netip.Prefix{netip.MustParsePrefix("51.89.0.0/16"), netip.MustParsePrefix("141.95.0.0/16"), netip.MustParsePrefix("195.201.0.0/16"), netip.MustParsePrefix("65.109.0.0/16")}

// last is the number that a pool has in the net of 256 addresses that a is in.
func last(seed identity.Seed, a [4]byte) byte {
	return byte(2 + seed.Int("names/pool/"+netip.AddrFrom4([4]byte{a[0], a[1], a[2], 0}).String(), 250)) //nolint:gosec // below 252
}

// StandIn is the address of a pool whose name nobody here can look up: it looks like no pool's, but a miner was told of it.
func StandIn(d svc.Deps, name string) netip.Addr { return madePool(d.Machine.Seed, name) }

func madePool(seed identity.Seed, name string) netip.Addr {
	n := seed.Int("names/pools/"+name, len(hosters)<<8)
	a := hosters[n>>8].Addr().As4()
	a[2] = byte(n) //nolint:gosec // the lower half
	a[3] = last(seed, a)
	return netip.AddrFrom4(a)
}

func isMade(seed identity.Seed, a netip.Addr) bool {
	for _, h := range hosters {
		if h.Contains(a) {
			b := a.As4()
			return b[3] == last(seed, b)
		}
	}
	return false
}

// meant has the names that a source asked for last which are not the only ones at their address, or that no table has: by
// the address alone, nobody could say which was meant.
var meant = struct {
	sync.Mutex
	m map[who]string
}{m: map[who]string{}}

type who struct {
	src netip.Prefix
	at  netip.Addr
}

// Meant remembers that somebody at src got an answer for a name. It is only for the pools.
func Meant(src netip.Addr, name string, a Answer) {
	if !pool.Named(name) {
		return
	}
	meant.Lock()
	defer meant.Unlock()
	if len(meant.m) > 2000 {
		clear(meant.m)
	}
	for _, x := range a.V4 {
		meant.m[who{svc.Source(src), x}] = name
	}
}

// Pool is the mining pool that a client at src finds at an address and port, by the name that he asked for if there was one.
func Pool(d svc.Deps, src netip.Addr, a netip.Addr, port int) (pool.Pool, bool) {
	a = a.Unmap()
	meant.Lock()
	name := meant.m[who{svc.Source(src), a}]
	meant.Unlock()
	if name == "" {
		name, _ = poolAt(a)
	}
	x, ok := pool.Of(cmp.Or(name, a.String()), port)
	return x, Decide(d, a, port) == Open && (ok || isMade(d.Machine.Seed, a) && pool.Takes(port))
}

// Mines reports whether a pool stands at an address.
func Mines(d svc.Deps, a netip.Addr) bool {
	_, known := poolAt(a.Unmap())
	return known || isMade(d.Machine.Seed, a.Unmap())
}

// poolAt is the first pool of the table that has an address.
func poolAt(a netip.Addr) (string, bool) {
	for _, n := range byAddress()[a] {
		if pool.Named(n) {
			return n, true
		}
	}
	return "", false
}

// Fetches reports whether what is at a host and port may be fetched, as far as pools go: one of the large ones has nothing for
// anybody but miners, and an address that was made up here is somebody's who has nothing to do with it.
func Fetches(d svc.Deps, host string, port int) bool {
	if a, err := netip.ParseAddr(host); err == nil {
		_, known := poolAt(a.Unmap())
		return !known && !isMade(d.Machine.Seed, a.Unmap())
	}
	return !pool.Operated(host) && (!pool.Named(host) || !pool.Port(port))
}
