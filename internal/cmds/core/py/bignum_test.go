package py

import (
	"context"
	"math/big"
	"math/rand/v2"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/cmds/core/unix"
	"github.com/the-it-dept/honeypot/internal/testkit/raced"
)

// testThread is a thread of no program, that has all the memory it wants.
func testThread() *Thread {
	in := &Interp{os: &unix.Proc{Ctx: context.Background()}, threads: map[int64]*Thread{}, waiting: new(atomic.Int32), limit: 1000, room: 1 << 50}
	return in.newThread()
}

func randomInt(r *rand.Rand, size int) *big.Int {
	n := new(big.Int)
	for range size/64 + 1 {
		n.Add(n.Lsh(n, 64), new(big.Int).SetUint64(r.Uint64()))
	}
	return n
}

// What is worked out in parts is what math/big says at one go.
func TestLargeNumbers(t *testing.T) {
	th := testThread()
	r := rand.New(rand.NewPCG(3, 3)) //nolint:gosec // the same each time
	same := func(what string, got, want *big.Int) {
		t.Helper()
		if got == nil || got.Cmp(want) != 0 {
			t.Errorf("%s is wrong", what)
		}
	}
	for _, size := range [][2]int{{100, 100}, {atOnce, atOnce}, {3 * atOnce, 2 * atOnce}, {1 << 20, 1 << 21}, {5 * atOnce, 1000}, {5 * atOnce, atOnce + 7000}, {1 << 21, 1<<21 - 128}} {
		x, y := randomInt(r, size[0]), randomInt(r, size[1])
		x.Neg(x)
		same("mul", th.mul(x, y), new(big.Int).Mul(x, y))
		same("mul", th.mul(y, x), new(big.Int).Mul(x, y))
		s := x.String()
		if th.digits(x, 10) != s {
			t.Error("digits are wrong")
		}
		same("number", th.number(s[1:], 10), y.Neg(x))
		same("number", th.number(x.Text(16)[1:], 16), y)
		same("squareRoot", th.squareRoot(y), new(big.Int).Sqrt(y))
		q := new(big.Int).Mul(y, y)
		if q.BitLen() < maxBits {
			same("squareRoot", th.squareRoot(q), y)
			same("squareRoot", th.squareRoot(q.Sub(q, big.NewInt(1))), new(big.Int).Sub(y, big.NewInt(1)))
		}
	}
	p := new(big.Int).Exp(big.NewInt(10), big.NewInt(4*digitsAtOnce), nil)
	if s := th.digits(p, 10); s != p.String() {
		t.Errorf("10^%d has %d digits", 4*digitsAtOnce, len(s))
	}
	for _, n := range []int{100, 1 << 16, 1<<17 + 90, 1 << 18} {
		x, y, z := randomInt(r, n), randomInt(r, n/2), randomInt(r, 200)
		x.Mul(x, z)
		y.Mul(y, z)
		same("gcd", th.gcd(x, y), new(big.Int).GCD(nil, nil, x, y))
		same("gcd", th.gcd(y, x), new(big.Int).GCD(nil, nil, x, y))
	}
	for i := range 20000 {
		x, y := randomInt(r, r.IntN(1300)), randomInt(r, r.IntN(1300))
		if y.Sign() == 0 {
			continue
		}
		if i%3 == 0 { // halfway between two floats, or near it
			x = new(big.Int).SetUint64(r.Uint64()>>10 | 1)
			x.Mul(x.Lsh(x, uint(r.IntN(70))), y)
			x.Add(x, big.NewInt(int64(r.IntN(3)-1)))
		}
		if i&1 == 0 {
			x.Neg(x)
		}
		want, _ := new(big.Rat).SetFrac(x, y).Float64()
		if got := th.ratio(x, y); got != want {
			t.Fatalf("%v / %v is %v, not %v", x, y, got, want)
		}
	}
	if th.number(strings.Repeat("0", digitsAtOnce)+"-1", 10) != nil {
		t.Error("that is no number")
	}
}

// None of them keeps the processor for long without a look at whether the program is to end.
func TestLargeNumbersEnd(t *testing.T) {
	if raced.On || testing.Short() {
		t.Skip("it measures time")
	}
	r := rand.New(rand.NewPCG(4, 4)) //nolint:gosec // the same each time
	x, y := randomInt(r, maxBits/2-100), randomInt(r, maxBits/2-100)
	z := new(big.Int).Mul(x, y)
	s := z.String()
	for name, f := range map[string]func(t *Thread){
		"mul": func(t *Thread) { t.mul(x, y) }, "digits": func(t *Thread) { t.digits(z, 10) }, "number": func(t *Thread) { t.number(s, 10) },
		"squareRoot": func(t *Thread) { t.squareRoot(z) }, "gcd": func(t *Thread) { t.gcd(z, x) }, "ratio": func(t *Thread) { t.ratio(z, x) },
	} {
		th := testThread()
		ctx, stop := context.WithTimeout(context.Background(), 10*time.Millisecond)
		th.in.os.Ctx = ctx
		start := time.Now()
		func() {
			defer func() { _ = recover() }()
			f(th)
		}()
		took := time.Since(start)
		stop()
		t.Logf("%-10s %v", name, took.Round(time.Millisecond))
		if took > 200*time.Millisecond {
			t.Errorf("%s ended after %v", name, took)
		}
	}
}
