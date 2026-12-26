package prime

import (
	"math/big"
	"math/rand/v2"
	"sync"
	"testing"
	"time"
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

// numbers gives the same candidates each time.
func numbers(seed uint64) func() *big.Int {
	r := rand.New(rand.NewPCG(seed, 1)) //nolint:gosec // a test
	return func() *big.Int {
		b := make([]byte, 128)
		for i := range b {
			b[i] = byte(r.Uint32())
		}
		b[0], b[127] = b[0]|0xc0, b[127]|1
		return new(big.Int).SetBytes(b)
	}
}

// A search that somebody waits for does not take its time any more, and is not made a second time.
func TestASearchIsShared(t *testing.T) {
	defer Recall(nil)
	Recall(nil)
	want, at := First(numbers(8), nil)
	if at < 20 {
		t.Fatalf("a prime after %d is no search", at)
	}
	Recall(nil)
	began, asked, rests := make(chan struct{}), make(chan struct{}), 0
	var slow sync.WaitGroup
	slow.Go(func() {
		p, _ := First(numbers(8), func() bool {
			if rests++; rests == 1 {
				close(began)
				<-asked
			}
			return true
		})
		if p.Cmp(want) != 0 {
			t.Error("the first found another")
		}
	})
	<-began
	var others sync.WaitGroup
	for range 5 {
		others.Go(func() {
			if p, _ := First(numbers(8), nil); p.Cmp(want) != 0 {
				t.Error("they found another")
			}
		})
	}
	for waits := int32(0); waits < 5; time.Sleep(time.Millisecond) {
		searches.Lock()
		for _, s := range searches.m {
			waits = s.eager.Load()
		}
		searches.Unlock()
	}
	close(asked)
	slow.Wait()
	others.Wait()
	if rests != 1 {
		t.Errorf("it rested %d times", rests)
	}
	if len(searches.m) != 0 {
		t.Errorf("%d searches are left", len(searches.m))
	}
}

// Whoever waits for a search that is given up goes on with it.
func TestASearchThatIsGivenUp(t *testing.T) {
	defer Recall(nil)
	Recall(nil)
	if p, _ := First(numbers(8), func() bool { return false }); p != nil {
		t.Fatal("it was not given up")
	}
	if p, _ := First(numbers(8), nil); p == nil {
		t.Fatal("nobody finds it any more")
	}
}

// What was found before is looked at again, for a quarter of the price.
func TestStands(t *testing.T) {
	r := rand.New(rand.NewPCG(5, 6)) //nolint:gosec // a test
	var p *big.Int
	for n := 0; n < 3; {
		b := make([]byte, 128)
		for i := range b {
			b[i] = byte(r.Uint32())
		}
		b[0], b[127] = b[0]|0xc0, b[127]|1
		x := new(big.Int).SetBytes(b)
		if ForRSA(x) != stands(x) {
			t.Fatalf("%v: prime is %v", x, !stands(x))
		}
		if stands(x) {
			p, n = x, n+1
		}
	}
	took := func(f func(*big.Int) bool) time.Duration {
		best := time.Hour
		for range 10 {
			at := time.Now()
			f(p)
			best = min(best, time.Since(at))
		}
		return best
	}
	if all, again := took(ForRSA), took(stands); again > all/2 {
		t.Errorf("it took %v, and %v to find it", again, all)
	} else {
		t.Log(all, again)
	}
}
