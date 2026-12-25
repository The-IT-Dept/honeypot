package py

import (
	"math"
	"math/big"
	"math/bits"
	"math/cmplx"

	"github.com/the-it-dept/honeypot/internal/cmds/core/libm"
	"github.com/the-it-dept/honeypot/internal/cmds/core/unix"
)

// This file is the modules math, cmath and _random.

func (t *Thread) domain() { t.raise(ValueError, "math domain error") }

// real1 wraps a function of one number as math does: a result that is not a number is an error, unless that was given.
func real1(f func(float64) float64, grows bool) func(t *Thread, a []Value) Value {
	return func(t *Thread, a []Value) Value {
		x := t.float(a[0])
		r := f(x)
		if math.IsNaN(r) && !math.IsNaN(x) {
			t.domain()
		}
		if math.IsInf(r, 0) && !math.IsInf(x, 0) {
			if grows {
				t.raise(OverflowError, "math range error")
			}
			t.domain()
		}
		return r
	}
}

// logBig is a logarithm of an int of any size.
func (t *Thread) logBig(v Value, f func(float64) float64) float64 {
	if n, ok := base(v).(*big.Int); ok {
		if n.Sign() <= 0 {
			t.domain()
		}
		e := n.BitLen() - 64
		if e > 0 {
			m, _ := new(big.Float).SetInt(new(big.Int).Rsh(n, uint(e))).Float64()
			return f(m) + float64(e)*f(2)
		}
	}
	x := t.float(v)
	if x <= 0 {
		t.domain()
	}
	return f(x)
}

func (t *Thread) wholeArg(v Value) *big.Int {
	n := t.intOf(v)
	if n == nil {
		t.raise(TypeError, "'%s' object cannot be interpreted as an integer", t.typeName(v))
	}
	return toBig(n)
}

// product multiplies lo to hi, halving so that the numbers stay alike in size.
func (t *Thread) product(lo, hi int64) *big.Int {
	if hi-lo < 16 {
		r := big.NewInt(1)
		for i := lo; i <= hi; i++ {
			r.Mul(r, big.NewInt(i))
		}
		t.step(16)
		return r
	}
	mid := lo + (hi-lo)/2
	a, b := t.product(lo, mid), t.product(mid+1, hi)
	t.step((a.BitLen() + b.BitLen()) / 64)
	return t.mul(a, b)
}

// fsum adds floats without losing anything, like Shewchuk.
func (t *Thread) fsum(v Value) float64 {
	var part []float64
	special := 0.0
	odd := false
	t.each(v, func(v Value) bool {
		x := t.float(v)
		if math.IsInf(x, 0) || math.IsNaN(x) {
			special += x
			odd = true
			return true
		}
		n := 0
		for _, y := range part {
			if math.Abs(x) < math.Abs(y) {
				x, y = y, x
			}
			hi := x + y
			if lo := y - (hi - x); lo != 0 {
				part[n] = lo
				n++
			}
			x = hi
		}
		part = append(part[:n], x)
		t.step(n)
		return true
	})
	if odd {
		if math.IsNaN(special) {
			t.raise(ValueError, "-inf + inf in fsum")
		}
		return special
	}
	hi, n := 0.0, len(part)
	if n == 0 {
		return 0
	}
	n--
	hi = part[n]
	lo := 0.0
	for n > 0 {
		x := hi
		n--
		y := part[n]
		hi = x + y
		if lo = y - (hi - x); lo != 0 {
			break
		}
	}
	if n > 0 && (lo < 0 && part[n-1] < 0 || lo > 0 && part[n-1] > 0) {
		y := lo * 2
		if x := hi + y; y == x-hi {
			hi = x
		}
	}
	if math.IsInf(hi, 0) {
		t.raise(OverflowError, "intermediate overflow in fsum")
	}
	return hi
}

func (t *Thread) vector(v Value) []float64 {
	l := t.list(v)
	out := some[float64](t, len(l))
	for i, x := range l {
		out[i] = t.float(x)
	}
	return out
}

func hypot(l []float64) float64 {
	most := 0.0
	nan := false
	for _, x := range l {
		if math.IsInf(x, 0) {
			return math.Inf(1)
		}
		nan = nan || math.IsNaN(x)
		most = max(most, math.Abs(x))
	}
	if nan {
		return math.NaN()
	}
	if most == 0 {
		return 0
	}
	if len(l) == 2 {
		return libm.Hypot(l[0], l[1])
	}
	sum, c := 0.0, 0.0
	for _, x := range l {
		x /= most
		y := x*x - c
		s := sum + y
		c = s - sum - y
		sum = s
	}
	return most * math.Sqrt(sum)
}

func (t *Thread) floorTo(v Value, name string, f func(float64) float64) Value {
	if _, ok := base(v).(float64); !ok {
		if m := t.special(v, name); m != nil {
			return t.callSpecial(m, v)
		}
	}
	return t.truncate(f(t.float(v)))
}

func init() {
	m := library("math", nil)
	m.set("__doc__", "This module provides access to the mathematical functions\ndefined by the C standard.")
	m.set("pi", math.Pi)
	m.set("e", math.E)
	m.set("tau", 2*math.Pi)
	m.set("inf", math.Inf(1))
	m.set("nan", math.NaN())
	for name, f := range map[string]func(float64) float64{
		"sin": libm.Sin, "cos": libm.Cos, "tan": libm.Tan, "asin": libm.Asin, "acos": libm.Acos, "atan": libm.Atan, "tanh": libm.Tanh, "asinh": libm.Asinh, "acosh": libm.Acosh, "atanh": math.Atanh,
		"sqrt": math.Sqrt, "fabs": math.Abs, "erf": math.Erf, "erfc": math.Erfc, "log1p": math.Log1p, "cbrt": libm.Cbrt,
	} {
		m.fn(name, "x, /", real1(f, false))
	}
	for name, f := range map[string]func(float64) float64{"exp": libm.Exp, "exp2": libm.Exp2, "expm1": math.Expm1, "sinh": libm.Sinh, "cosh": libm.Cosh} {
		m.fn(name, "x, /", real1(f, true))
	}
	m.fn("gamma", "x, /", func(t *Thread, a []Value) Value {
		x := t.float(a[0])
		if x == math.Floor(x) && x <= 0 || math.IsInf(x, -1) {
			t.domain()
		}
		if x == math.Floor(x) && x < 24 {
			f := 1.0
			for i := 2.0; i < x; i++ {
				f *= i
			}
			return f
		}
		r := gamma(x)
		if math.IsInf(r, 0) && !math.IsInf(x, 0) {
			t.raise(OverflowError, "math range error")
		}
		return r
	})
	m.fn("lgamma", "x, /", func(t *Thread, a []Value) Value {
		x := t.float(a[0])
		if x == math.Floor(x) && x <= 0 && !math.IsInf(x, 0) {
			t.domain()
		}
		r := lgamma(x)
		return r
	})
	m.fn("log", "x, base=, /", func(t *Thread, a []Value) Value {
		x := t.logBig(a[0], libm.Log)
		if a[1] == nil {
			return x
		}
		b := t.logBig(a[1], libm.Log)
		if b == 0 {
			t.raise(ZeroDivisionError, "float division by zero")
		}
		return x / b
	})
	m.fn("log2", "x, /", func(t *Thread, a []Value) Value { return t.logBig(a[0], libm.Log2) })
	m.fn("log10", "x, /", func(t *Thread, a []Value) Value { return t.logBig(a[0], log10) })
	m.fn("floor", "x, /", func(t *Thread, a []Value) Value { return t.floorTo(a[0], "__floor__", math.Floor) })
	m.fn("ceil", "x, /", func(t *Thread, a []Value) Value { return t.floorTo(a[0], "__ceil__", math.Ceil) })
	m.fn("trunc", "x, /", func(t *Thread, a []Value) Value {
		if _, ok := base(a[0]).(float64); ok {
			return t.truncate(math.Trunc(t.float(a[0])))
		}
		f := t.special(a[0], "__trunc__")
		if f == nil {
			t.raise(TypeError, "type %s doesn't define __trunc__ method", t.typeName(a[0]))
		}
		return t.callSpecial(f, a[0])
	})
	m.fn("atan2", "y, x, /", func(t *Thread, a []Value) Value { return libm.Atan2(t.float(a[0]), t.float(a[1])) })
	m.fn("copysign", "x, y, /", func(t *Thread, a []Value) Value { return math.Copysign(t.float(a[0]), t.float(a[1])) })
	m.fn("degrees", "x, /", func(t *Thread, a []Value) Value { return t.float(a[0]) * (180 / math.Pi) })
	m.fn("radians", "x, /", func(t *Thread, a []Value) Value { return t.float(a[0]) * (math.Pi / 180) })
	m.fn("fmod", "x, y, /", func(t *Thread, a []Value) Value {
		x, y := t.float(a[0]), t.float(a[1])
		r := math.Mod(x, y)
		if math.IsNaN(r) && !math.IsNaN(x) && !math.IsNaN(y) {
			t.domain()
		}
		return r
	})
	m.fn("remainder", "x, y, /", func(t *Thread, a []Value) Value {
		x, y := t.float(a[0]), t.float(a[1])
		r := math.Remainder(x, y)
		if math.IsNaN(r) && !math.IsNaN(x) && !math.IsNaN(y) {
			t.domain()
		}
		return r
	})
	m.fn("pow", "x, y, /", func(t *Thread, a []Value) Value {
		x, y := t.float(a[0]), t.float(a[1])
		r := libm.Pow(x, y)
		if x == 0 && y < 0 || math.IsNaN(r) && !math.IsNaN(x) && !math.IsNaN(y) {
			t.domain()
		}
		if math.IsInf(r, 0) && !math.IsInf(x, 0) && !math.IsInf(y, 0) {
			t.raise(OverflowError, "math range error")
		}
		return r
	})
	m.fn("frexp", "x, /", func(t *Thread, a []Value) Value {
		f, e := math.Frexp(t.float(a[0]))
		return NewTuple(f, int64(e))
	})
	m.fn("ldexp", "x, i, /", func(t *Thread, a []Value) Value {
		x := t.float(a[0])
		r := math.Ldexp(x, int(max(min(t.index(a[1]), 5000), -5000)))
		if math.IsInf(r, 0) && !math.IsInf(x, 0) {
			t.raise(OverflowError, "math range error")
		}
		return r
	})
	m.fn("modf", "x, /", func(t *Thread, a []Value) Value {
		x := t.float(a[0])
		if math.IsInf(x, 0) {
			return NewTuple(math.Copysign(0, x), x)
		}
		i := math.Trunc(x)
		return NewTuple(math.Copysign(x-i, x), i)
	})
	m.fn("nextafter", "x, y, /, *, steps=", func(t *Thread, a []Value) Value {
		x, y, n := t.float(a[0]), t.float(a[1]), int64(1)
		if a[2] != nil && a[2] != None {
			n = t.index(a[2])
		}
		for ; n > 0 && x != y; n-- {
			x = math.Nextafter(x, y)
			t.step(1)
		}
		return x
	})
	m.fn("ulp", "x, /", func(t *Thread, a []Value) Value {
		x := math.Abs(t.float(a[0]))
		if math.IsNaN(x) || math.IsInf(x, 0) {
			return x
		}
		y := math.Nextafter(x, math.Inf(1))
		if math.IsInf(y, 0) {
			return x - math.Nextafter(x, 0)
		}
		return y - x
	})
	m.fn("isfinite", "x, /", func(t *Thread, a []Value) Value {
		x := t.float(a[0])
		return !math.IsNaN(x) && !math.IsInf(x, 0)
	})
	m.fn("isinf", "x, /", func(t *Thread, a []Value) Value { return math.IsInf(t.float(a[0]), 0) })
	m.fn("isnan", "x, /", func(t *Thread, a []Value) Value { return math.IsNaN(t.float(a[0])) })
	m.fn("isclose", "a, b, *, rel_tol=, abs_tol=", func(t *Thread, a []Value) Value {
		x, y, rel, abs := t.float(a[0]), t.float(a[1]), 1e-9, 0.0
		if a[2] != nil {
			rel = t.float(a[2])
		}
		if a[3] != nil {
			abs = t.float(a[3])
		}
		if rel < 0 || abs < 0 {
			t.raise(ValueError, "tolerances must be non-negative")
		}
		if x == y {
			return true
		}
		d := math.Abs(x - y)
		return !math.IsInf(x, 0) && !math.IsInf(y, 0) && (d <= math.Abs(rel*x) || d <= math.Abs(rel*y) || d <= abs)
	})
	m.fn("fsum", "seq, /", func(t *Thread, a []Value) Value { return t.fsum(a[0]) })
	m.fn("hypot", "*coordinates", func(t *Thread, a []Value) Value { return hypot(t.vector(a[0])) })
	m.fn("dist", "p, q, /", func(t *Thread, a []Value) Value {
		p, q := t.vector(a[0]), t.vector(a[1])
		if len(p) != len(q) {
			t.raise(ValueError, "both points must have the same number of dimensions")
		}
		for i := range p {
			p[i] -= q[i]
		}
		return hypot(p)
	})
	m.fn("sumprod", "p, q, /", func(t *Thread, a []Value) Value {
		p, q := t.list(a[0]), t.list(a[1])
		if len(p) != len(q) {
			t.raise(ValueError, "Inputs are not the same length")
		}
		var sum Value = int64(0)
		var part []Value
		whole := true
		for i := range p {
			x := t.binop(opMul, p[i], q[i])
			if _, ok := x.(float64); ok {
				whole = false
			}
			part = t.push(part, x)
		}
		if !whole {
			return t.fsum(&List{l: part})
		}
		for _, x := range part {
			sum = t.binop(opAdd, sum, x)
		}
		return sum
	})
	m.fn("prod", "iterable, /, *, start=", func(t *Thread, a []Value) Value {
		r := t.orElse(a[1], int64(1))
		t.each(a[0], func(v Value) bool { r = t.binop(opMul, r, v); return true })
		return r
	})
	m.fn("factorial", "n, /", func(t *Thread, a []Value) Value {
		n := t.wholeArg(a[0])
		if n.Sign() < 0 {
			t.raise(ValueError, "factorial() not defined for negative values")
		}
		if !n.IsInt64() {
			t.raise(OverflowError, "factorial() argument should not exceed 9223372036854775807")
		}
		if n.Int64() > 5_000_000 {
			t.raise(MemoryError, "")
		}
		return norm(t.product(2, max(n.Int64(), 1)))
	})
	fold := func(name string, first int64, f func(t *Thread, x, y *big.Int) *big.Int) {
		m.fn(name, "*integers", func(t *Thread, a []Value) Value {
			r := big.NewInt(first)
			for _, v := range a[0].(*Tuple).l {
				x := t.wholeArg(v)
				r = f(t, r, t.bits(x.BitLen()).Abs(x))
				t.step(r.BitLen() / 64)
			}
			return norm(r)
		})
	}
	fold("gcd", 0, (*Thread).gcd)
	fold("lcm", 1, func(t *Thread, x, y *big.Int) *big.Int {
		if x.Sign() == 0 || y.Sign() == 0 {
			return new(big.Int)
		}
		t.fits(x.BitLen() + y.BitLen())
		return t.mul(new(big.Int).Quo(x, t.gcd(x, y)), y)
	})
	m.fn("isqrt", "n, /", func(t *Thread, a []Value) Value {
		n := t.wholeArg(a[0])
		if n.Sign() < 0 {
			t.raise(ValueError, "isqrt() argument must be nonnegative")
		}
		return norm(t.squareRoot(n))
	})
	choose := func(t *Thread, n, k *big.Int, order bool) Value {
		if n.Sign() < 0 {
			t.raise(ValueError, "n must be a non-negative integer")
		}
		if k.Sign() < 0 {
			t.raise(ValueError, "k must be a non-negative integer")
		}
		if k.Cmp(n) > 0 {
			return int64(0)
		}
		if !order {
			if d := new(big.Int).Sub(n, k); d.Cmp(k) < 0 {
				k = d
			}
		}
		if !k.IsInt64() || k.Int64() > 1_000_000 {
			t.raise(OverflowError, "min(n - k, k) must not exceed 9223372036854775807")
		}
		r := big.NewInt(1)
		x := new(big.Int).Set(n)
		for i := int64(1); i <= k.Int64(); i++ {
			r.Mul(r, x)
			if !order {
				r.Quo(r, big.NewInt(i))
			}
			x.Sub(x, big.NewInt(1))
			t.fits(r.BitLen())
			t.step(r.BitLen()/64 + 1)
		}
		return norm(r)
	}
	m.fn("comb", "n, k, /", func(t *Thread, a []Value) Value { return choose(t, t.wholeArg(a[0]), t.wholeArg(a[1]), false) })
	m.fn("perm", "n, k=, /", func(t *Thread, a []Value) Value {
		if a[1] == nil || a[1] == None {
			a = []Value{a[0], a[0]}
		}
		return choose(t, t.wholeArg(a[0]), t.wholeArg(a[1]), true)
	})

	m = library("cmath", nil)
	m.set("pi", math.Pi)
	m.set("e", math.E)
	m.set("tau", 2*math.Pi)
	m.set("inf", math.Inf(1))
	m.set("nan", math.NaN())
	m.set("infj", complex(0, math.Inf(1)))
	m.set("nanj", complex(0, math.NaN()))
	for name, f := range map[string]func(complex128) complex128{"exp": cmplx.Exp, "sqrt": cmplx.Sqrt, "log10": cmplx.Log10, "sin": cmplx.Sin, "cos": cmplx.Cos, "tan": cmplx.Tan, "asin": cmplx.Asin, "acos": cmplx.Acos, "atan": cmplx.Atan, "sinh": cmplx.Sinh, "cosh": cmplx.Cosh, "tanh": cmplx.Tanh, "asinh": cmplx.Asinh, "acosh": cmplx.Acosh, "atanh": cmplx.Atanh} {
		m.fn(name, "z, /", func(t *Thread, a []Value) Value { return f(complexOf(t, a[0])) })
	}
	m.fn("log", "z, base=, /", func(t *Thread, a []Value) Value {
		z := complexOf(t, a[0])
		if z == 0 {
			t.domain()
		}
		r := cmplx.Log(z)
		if a[1] != nil {
			r /= cmplx.Log(complexOf(t, a[1]))
		}
		return r
	})
	m.fn("phase", "z, /", func(t *Thread, a []Value) Value { return cmplx.Phase(complexOf(t, a[0])) })
	m.fn("polar", "z, /", func(t *Thread, a []Value) Value {
		r, p := cmplx.Polar(complexOf(t, a[0]))
		return NewTuple(r, p)
	})
	m.fn("rect", "r, phi, /", func(t *Thread, a []Value) Value { return cmplx.Rect(t.float(a[0]), t.float(a[1])) })
	m.fn("isnan", "z, /", func(t *Thread, a []Value) Value { return cmplx.IsNaN(complexOf(t, a[0])) })
	m.fn("isinf", "z, /", func(t *Thread, a []Value) Value { return cmplx.IsInf(complexOf(t, a[0])) })
	m.fn("isfinite", "z, /", func(t *Thread, a []Value) Value {
		z := complexOf(t, a[0])
		return !cmplx.IsNaN(z) && !cmplx.IsInf(z)
	})
	m.fn("isclose", "a, b, *, rel_tol=, abs_tol=", func(t *Thread, a []Value) Value {
		x, y := complexOf(t, a[0]), complexOf(t, a[1])
		rel, abs := t.float(t.orElse(a[2], 1e-9)), t.float(t.orElse(a[3], 0.0))
		d := cmplx.Abs(x - y)
		return x == y || d <= rel*cmplx.Abs(x) || d <= rel*cmplx.Abs(y) || d <= abs
	})

	library("_random", nil).set("Random", randomT)
	c := randomT
	c.make = func(t *Thread, a []Value, _ *Kw) Value {
		t.charge(2560)
		r := &twister{}
		if len(a) > 1 {
			r.seed(t, a[1])
		} else {
			r.seed(t, None)
		}
		return r
	}
	of := func(v Value) *twister { return base(v).(*twister) }
	c.def("random", "", func(_ *Thread, a []Value) Value { return of(a[0]).float() })
	c.def("seed", "n=, /", func(t *Thread, a []Value) Value { of(a[0]).seed(t, orNone(a[1])); return None })
	c.def("getstate", "", func(t *Thread, a []Value) Value {
		s := &of(a[0]).s
		out := t.values(len(s) + 1)
		for i, x := range s {
			out[i] = int64(x)
		}
		out[len(s)] = int64(of(a[0]).i)
		return &Tuple{l: out}
	})
	c.def("setstate", "state, /", func(t *Thread, a []Value) Value {
		l := t.list(a[1])
		if len(l) != 625 {
			t.raise(ValueError, "state vector is the wrong size")
		}
		for i := range 624 {
			of(a[0]).s[i] = uint32(t.index(l[i]))
		}
		of(a[0]).i = int(max(0, min(t.index(l[624]), 624)))
		return None
	})
	c.def("getrandbits", "k, /", func(t *Thread, a []Value) Value {
		k := t.index(a[1])
		if k < 0 {
			t.raise(ValueError, "number of bits must be non-negative")
		}
		r := of(a[0])
		if k == 0 {
			return int64(0)
		}
		if k <= 32 {
			return int64(r.next() >> (32 - k))
		}
		t.fits(int(k))
		words := (int(k) + 31) / 32
		b := t.zeros(words * 4)
		left := int(k)
		for i := words - 1; i >= 0; i-- {
			x := r.next()
			if left < 32 {
				x >>= 32 - left
			}
			b[4*i], b[4*i+1], b[4*i+2], b[4*i+3] = byte(x>>24), byte(x>>16), byte(x>>8), byte(x)
			left -= 32
		}
		t.step(words / 4)
		return norm(new(big.Int).SetBytes(b))
	})
}

func log10(x float64) float64 {
	r := libm.Log10(x)
	if n := math.Round(r); n != r && math.Abs(n-r) < 1e-12 && math.Pow10(int(n)) == x {
		return n
	}
	return r
}

// twister is the Mersenne Twister as CPython seeds it, so that random.seed(42) gives what everybody knows.
type twister struct {
	s [624]uint32
	i int
}

var randomT = holding("_random.Random")

func (*twister) pyType() *Type       { return randomT }
func (*twister) weight(*weigher) int { return 2560 }

func (r *twister) init(n uint32) {
	r.s[0] = n
	for i := 1; i < 624; i++ {
		r.s[i] = 1812433253*(r.s[i-1]^r.s[i-1]>>30) + uint32(i)
	}
	r.i = 624
}

func (r *twister) seed(t *Thread, v Value) {
	var n *big.Int
	switch x := v.(type) {
	case noneT:
		var b [32]byte
		unix.Random(b[:])
		n = new(big.Int).SetBytes(b[:])
	default:
		if i := t.intOf(x); i != nil {
			n = new(big.Int).Abs(toBig(i))
		} else {
			n = new(big.Int).SetUint64(uint64(t.hashOf(v)))
		}
	}
	var key []uint32
	for _, w := range n.Bits() {
		key = push(t, key, uint32(w))
		if bits.UintSize == 64 {
			key = push(t, key, uint32(uint64(w)>>32))
		}
	}
	for len(key) > 1 && key[len(key)-1] == 0 {
		key = key[:len(key)-1]
	}
	if len(key) == 0 {
		key = []uint32{0}
	}
	r.init(19650218)
	i, j := 1, 0
	for k := max(624, len(key)); k > 0; k-- {
		r.s[i] = (r.s[i] ^ (r.s[i-1]^r.s[i-1]>>30)*1664525) + key[j] + uint32(j)
		if i++; i >= 624 {
			r.s[0] = r.s[623]
			i = 1
		}
		if j++; j >= len(key) {
			j = 0
		}
	}
	for range 623 {
		r.s[i] = (r.s[i] ^ (r.s[i-1]^r.s[i-1]>>30)*1566083941) - uint32(i)
		if i++; i >= 624 {
			r.s[0] = r.s[623]
			i = 1
		}
	}
	r.s[0] = 0x80000000
}

func (r *twister) next() uint32 {
	if r.i >= 624 {
		for i := range 624 {
			y := r.s[i]&0x80000000 | r.s[(i+1)%624]&0x7fffffff
			r.s[i] = r.s[(i+397)%624] ^ y>>1 ^ -(y&1)&0x9908b0df
		}
		r.i = 0
	}
	y := r.s[r.i]
	r.i++
	y ^= y >> 11
	y ^= y << 7 & 0x9d2c5680
	y ^= y << 15 & 0xefc60000
	return y ^ y>>18
}

func (r *twister) float() float64 {
	a, b := r.next()>>5, r.next()>>6
	return (float64(a)*67108864 + float64(b)) / 9007199254740992
}

// The gamma function by Lanczos's approximation with these numbers, which are Boost's and which CPython has too.
const lanczos = 6.024680040776729583740234375

var lanczosUp = [...]float64{23531376880.410759688572007674451636754734846804940, 42919803642.649098768957899047001988850926355848959, 35711959237.355668049440185451547166705960488635843,
	17921034426.037209699919755754458931112671403265390, 6039542586.3520280050642916443072979210699388420708, 1439720407.3117216736632230727949123939715485786372, 248874557.86205415651146038641322942321632125127801,
	31426415.585400194380614231628318205362874684987640, 2876370.6289353724412254090516208496135991145378768, 186056.26539522349504029498971604569928220784236328, 8071.6720023658162106380029022722506138218516325024,
	210.82427775157934587250973392071336271166969580291, 2.5066282746310002701649081771338373386264310793408}
var lanczosDown = [...]float64{0, 39916800, 120543840, 150917976, 105258076, 45995730, 13339535, 2637558, 357423, 32670, 1925, 66, 1}

func lanczosSum(x float64) float64 {
	up, down := 0.0, 0.0
	for i := range lanczosUp {
		if j := len(lanczosUp) - 1 - i; x < 5 {
			up, down = float64(up*x)+lanczosUp[j], float64(down*x)+lanczosDown[j]
		} else {
			up, down = up/x+lanczosUp[i], down/x+lanczosDown[i]
		}
	}
	return up / down
}

// sinPi is the sine of pi times x, which is positive.
func sinPi(x float64) float64 {
	y := math.Mod(x, 2)
	switch n := math.Round(2 * y); n {
	case 0:
		return libm.Sin(math.Pi * y)
	case 1:
		return libm.Cos(math.Pi * (y - 0.5))
	case 2:
		return libm.Sin(math.Pi * (1 - y))
	case 3:
		return -libm.Cos(math.Pi * (y - 1.5))
	}
	return libm.Sin(math.Pi * (y - 2))
}

func gamma(x float64) float64 {
	a := math.Abs(x)
	if x == math.Floor(x) && x <= 23 || a < 1e-20 || a > 200 || x != x {
		return math.Gamma(x)
	}
	y := a + lanczos - 0.5
	z := 0.0
	if a > lanczos-0.5 {
		z = y - a - (lanczos - 0.5)
	} else {
		z = y - (lanczos - 0.5) - a
	}
	z = z * lanczos / y
	r := 0.0
	power := func(f func(float64)) {
		if a < 140 {
			f(libm.Pow(y, a-0.5))
			return
		}
		half := libm.Pow(y, a/2-0.25)
		f(half)
		f(half)
	}
	if x < 0 {
		r = -math.Pi / sinPi(a) / a * libm.Exp(y) / lanczosSum(a)
		r -= float64(z * r)
		power(func(p float64) { r /= p })
	} else {
		r = lanczosSum(a) / libm.Exp(y)
		r += float64(z * r)
		power(func(p float64) { r *= p })
	}
	return r
}

func lgamma(x float64) float64 {
	a := math.Abs(x)
	if x == math.Floor(x) && x <= 2 || a < 1e-20 || math.IsInf(x, 0) || x != x {
		r, _ := math.Lgamma(x)
		return r
	}
	r := libm.Log(lanczosSum(a)) - lanczos
	r += float64((a - 0.5) * (libm.Log(a+lanczos-0.5) - 1))
	if x < 0 {
		r = 1.144729885849400174143427351353058711647 - libm.Log(math.Abs(sinPi(a))) - libm.Log(a) - r
	}
	return r
}
