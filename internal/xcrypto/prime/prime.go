// Package prime tells quickly whether a large random number is a prime that RSA can use. The pretend machine has a dozen
// keys that its seed leads to, and on a small host the search for them is most of the time that a start takes.
package prime

import (
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"math/big"
	"math/bits"
	"sync"
)

// sieve is the primes from 3 to 8191, as many together as have a product below 2^64.
var sieve = sync.OnceValue(func() (out []group) {
	const most = 8192
	var no [most]bool
	g := group{product: 1}
	for n := uint64(3); n < most; n += 2 {
		if no[n] {
			continue
		}
		for m := n * n; m < most; m += 2 * n {
			no[m] = true
		}
		if over, _ := bits.Mul64(g.product, n); over > 0 {
			out, g = append(out, g), group{product: 1}
		}
		g.product *= n
		g.primes = append(g.primes, n)
	}
	return append(out, g)
})

type group struct {
	product uint64
	primes  []uint64
}

// ForRSA reports whether p, which is random and much larger than 2^64, is a prime that goes with the exponent 65537. It
// says what p.ProbablyPrime(20) would: no composite is known that passes the one test of Baillie, Pomerance, Selfridge
// and Wagstaff, and somebody would have to look for it.
func ForRSA(p *big.Int) bool {
	b := p.Bytes()
	words := make([]uint64, (len(b)+7)/8) // the first is the highest
	for i, x := range b {
		at := len(b) - 1 - i
		words[len(words)-1-at/8] |= uint64(x) << (at % 8 * 8)
	}
	if words[len(words)-1]&1 == 0 {
		return false
	}
	rest := func(by uint64) (r uint64) {
		for _, w := range words {
			r = bits.Rem64(r, w, by)
		}
		return r
	}
	for _, g := range sieve() {
		r := rest(g.product)
		for _, q := range g.primes {
			if r%q == 0 {
				return false
			}
		}
	}
	return p.ProbablyPrime(0) && rest(65537) != 1
}

// found is how many candidates came before each prime that was looked for, by the first of them: with it the next start of
// the program need not look again, which on a small host takes a second for each key.
var found struct {
	sync.Mutex
	at    map[string]int
	grown bool
}

// mostFound is more than an install has keys.
const mostFound = 512

// First is the first of the numbers that next gives which is a prime for RSA, and how many came before it. It is nil if
// next gives no more, or once rest, which is called between two of them if given, says no.
func First(next func() *big.Int, rest func() bool) (*big.Int, int) {
	first := next()
	if first == nil {
		return nil, 0
	}
	sum := sha256.Sum256(first.Bytes())
	id := hex.EncodeToString(sum[:8])
	found.Lock()
	at, known := found.at[id]
	found.Unlock()
	l := []*big.Int{first}
	if known {
		for p := first; len(l) <= at && p != nil; {
			if p = next(); p != nil {
				l = append(l, p)
			}
		}
		if at >= 0 && at < len(l) && ForRSA(l[at]) {
			return l[at], at
		}
	}
	for i := 0; ; i++ {
		var p *big.Int
		if i < len(l) {
			p = l[i]
		} else if p = next(); p == nil {
			return nil, i
		}
		if ForRSA(p) {
			found.Lock()
			if found.at == nil {
				found.at = map[string]int{}
			}
			if known || len(found.at) < mostFound {
				found.at[id], found.grown = i, true
			}
			found.Unlock()
			return p, i
		}
		if rest != nil && !rest() {
			return nil, i
		}
	}
}

// Recall tells First where primes were found before.
func Recall(at map[string]int) {
	found.Lock()
	defer found.Unlock()
	found.at, found.grown = maps.Clone(at), false
}

// Grown gives what Recall takes if there is more of it than the last time it was asked, and otherwise nil.
func Grown() map[string]int {
	found.Lock()
	defer found.Unlock()
	if !found.grown {
		return nil
	}
	found.grown = false
	return maps.Clone(found.at)
}
