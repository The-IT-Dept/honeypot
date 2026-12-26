// Package prime tells quickly whether a large random number is a prime that RSA can use. The pretend machines have dozens
// of keys that their seed leads to, and on a small host the search for each takes seconds.
package prime

import (
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"math/big"
	"math/bits"
	"sync"
	"sync/atomic"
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
func ForRSA(p *big.Int) bool { return sifted(p) && p.ProbablyPrime(0) }

// stands is ForRSA for a number that has passed it before, or else the file with what was found is damaged. A random
// composite as large as this passes Fermat's test less than once in 2^100, and it takes a quarter of the time: a machine
// with one slow core has forty of these to go through before all its neighbours are up.
func stands(p *big.Int) bool {
	two, one := big.NewInt(2), big.NewInt(1)
	return p.Cmp(two) > 0 && sifted(p) && two.Exp(two, new(big.Int).Sub(p, one), p).Cmp(one) == 0
}

// sifted reports whether p has no small factor, and is not one more than a multiple of 65537.
func sifted(p *big.Int) bool {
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
	return rest(65537) != 1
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

// search is one that is under way, for whoever comes for the same prime meanwhile.
type search struct {
	sync.Mutex
	users int          // the lock of searches guards it
	eager atomic.Int32 // those of them that somebody waits for
}

var searches = struct {
	sync.Mutex
	m map[string]*search
}{m: map[string]*search{}}

// join waits until nobody else looks for the prime of that name. Call what it returns at the end.
func join(id string, eager bool) (s *search, leave func()) {
	searches.Lock()
	if s = searches.m[id]; s == nil {
		s = &search{}
		searches.m[id] = s
	}
	s.users++
	searches.Unlock()
	if eager {
		s.eager.Add(1)
	}
	s.Lock()
	return s, func() {
		s.Unlock()
		if eager {
			s.eager.Add(-1)
		}
		searches.Lock()
		defer searches.Unlock()
		if s.users--; s.users == 0 {
			delete(searches.m, id)
		}
	}
}

// one is held while a number is tried: however many keys are looked for, and for whomever, they take one processor.
var one sync.Mutex

func try(is func(*big.Int) bool, p *big.Int) bool {
	one.Lock()
	defer one.Unlock()
	return is(p)
}

// First is the first of the numbers that next gives which is a prime for RSA, and how many came before it. It is nil if
// next gives no more, or once rest, which is called between two of them if given, says no. A prime that several ask for
// is looked for once: the others wait for it, and rest is not called while one of them has none.
func First(next func() *big.Int, rest func() bool) (*big.Int, int) {
	first := next()
	if first == nil {
		return nil, 0
	}
	sum := sha256.Sum256(first.Bytes())
	id := hex.EncodeToString(sum[:8])
	s, leave := join(id, rest == nil)
	defer leave()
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
		if at >= 0 && at < len(l) && try(stands, l[at]) {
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
		if try(ForRSA, p) {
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
		if rest != nil && s.eager.Load() == 0 && !rest() {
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
