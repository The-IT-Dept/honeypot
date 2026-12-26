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

// What was found before saves the search, and says nothing wrong when it is.
func TestFirst(t *testing.T) {
	defer Recall(nil)
	draw := func() (next func() *big.Int, n *int) {
		r := rand.New(rand.NewPCG(3, 4)) //nolint:gosec // a test
		n = new(int)
		return func() *big.Int {
			*n++
			b := make([]byte, 40)
			for i := range b {
				b[i] = byte(r.Uint32())
			}
			b[39] |= 1
			return new(big.Int).SetBytes(b)
		}, n
	}
	Recall(nil)
	next, _ := draw()
	want, at := First(next, nil)
	l := Grown()
	if want == nil || !ForRSA(want) || len(l) != 1 || Grown() != nil {
		t.Fatal(want, l)
	}
	for id := range l {
		for _, x := range []int{at, at - 1, at + 40, -5} {
			Recall(map[string]int{id: x})
			next, n := draw()
			tried := 0
			if p, i := First(next, func() bool { tried++; return true }); p.Cmp(want) != 0 || i != at || x == at && (tried > 0 || *n != at+1) {
				t.Errorf("recalled %d for %d: %v after %d", x, at, p, tried)
			}
			if (Grown() != nil) != (x != at) {
				t.Errorf("%d: what is new is not told", x)
			}
		}
	}
	Recall(nil)
	next, _ = draw()
	if p, _ := First(next, func() bool { return false }); p != nil {
		t.Error("it did not stop")
	}
}
