package prime

import (
	"math/big"
	"math/rand/v2"
	"testing"
)

// The keys of machines that are out there must not change, so it has to agree with what was asked before.
func TestAgreesWithTwentyRounds(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // a test
	found := 0
	for range 6000 {
		b := make([]byte, 40+8*r.IntN(3)+r.IntN(2))
		for i := range b {
			b[i] = byte(r.Uint32())
		}
		b[0] |= 0xc0
		p := new(big.Int).SetBytes(b)
		want := p.ProbablyPrime(20)
		if ForRSA(p) != want {
			t.Fatalf("%v: prime is %v", p, want)
		}
		if want {
			found++
		}
	}
	if found < 10 {
		t.Fatalf("only %d primes to try", found)
	}
}

// A prime that is one more than a multiple of the exponent has no key.
func TestTheExponentMustHaveAnInverse(t *testing.T) {
	p := new(big.Int).Lsh(big.NewInt(65537), 200)
	for p.Add(p, big.NewInt(1)); !p.ProbablyPrime(20); p.Add(p, big.NewInt(2*65537)) {
		continue
	}
	if ForRSA(p) {
		t.Fatal("it was taken")
	}
}
