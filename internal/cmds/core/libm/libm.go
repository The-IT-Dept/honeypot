// Package libm has the functions of the C library's libm to the last digit, or nearly. Those of Go are off by one there
// for a quarter of all arguments, which anybody sees who compares what a script prints with what it prints elsewhere:
// math.log10(1000) was not 3. These work with twice the precision and round once, as those of glibc in effect do.
package libm

import (
	"math"
	"math/big"
)

// wide is an unevaluated sum of two numbers, the second no more than half a unit in the last place of the first.
type wide struct{ h, l float64 }

func sum(a, b float64) wide { // whatever their sizes
	s := a + b
	t := s - a
	return wide{s, (a - (s - t)) + (b - t)}
}

func quick(a, b float64) wide { s := a + b; return wide{s, b - (s - a)} } // a is the larger

func times(a, b float64) wide { p := float64(a * b); return wide{p, math.FMA(a, b, -p)} } // the conversion keeps the compiler from adding to it in one go

func (a wide) add(b wide) wide {
	s, t := sum(a.h, b.h), sum(a.l, b.l)
	s = quick(s.h, s.l+t.h)
	return quick(s.h, s.l+t.l)
}

func (a wide) neg() wide { return wide{-a.h, -a.l} }

func (a wide) mul(b wide) wide {
	p := times(a.h, b.h)
	return quick(p.h, p.l+(a.h*b.l+a.l*b.h))
}

func (a wide) scale(f float64) wide { return wide{a.h * f, a.l * f} } // by a power of two

func (a wide) div(b wide) wide {
	q := a.h / b.h
	r := a.add(b.mul(wide{q, 0}).neg())
	p := r.h / b.h
	r = r.add(b.mul(wide{p, 0}).neg())
	return quick(q, p).add(wide{r.h / b.h, 0})
}

func (a wide) sqrt() wide {
	if a.h <= 0 {
		return wide{}
	}
	s := math.Sqrt(a.h)
	r := a.add(times(s, s).neg())
	return quick(s, r.h/(2*s))
}

func (a wide) round() float64 { return a.h + a.l }

// parts splits a constant into n numbers.
func parts(s string, n int) []float64 {
	x, _, err := big.ParseFloat(s, 10, 400, big.ToNearestEven)
	if err != nil {
		panic(err)
	}
	l := make([]float64, n)
	for i := range l {
		l[i], _ = x.Float64()
		if i < 2 { // so that a whole number times it is exact
			l[i] = math.Float64frombits(math.Float64bits(l[i]) &^ (1<<27 - 1))
		}
		x.Sub(x, new(big.Float).SetPrec(400).SetFloat64(l[i]))
	}
	return l
}

// quarter is that of a circle.
const quarter = "1.57079632679489661923132169163975144209858469968755291048747229615390820314310449931401741267105853399107404326"

var (
	ln2  = parts("0.69314718055994530941723212145817656807550013436025525412068000949339362196969471560586332699641868754200148102", 4)
	half = parts(quarter, 5)
	odds [15]wide // one divided by the first factorials, from that of 0
)

func init() {
	f := wide{1, 0}
	for i := range odds {
		if i > 0 {
			f = f.div(wide{float64(i), 0})
		}
		odds[i] = f
	}
}

// less takes k times a constant from x.
func less(x wide, k float64, c []float64) wide {
	for _, p := range c {
		x = x.add(times(k, p).neg())
	}
	return x
}

// exp gives e to the x as a number near 1 and a power of two.
func exp(x wide) (wide, int) {
	k := math.RoundToEven(x.h / ln2[0])
	r := less(x, k, ln2).scale(1.0 / 512)
	s := odds[8]
	for i := 7; i >= 1; i-- {
		s = s.mul(r).add(odds[i])
	}
	s = s.mul(r) // e to the r, less 1, which loses nothing as it is squared
	for range 9 {
		s = s.scale(2).add(s.mul(s))
	}
	return s.add(wide{1, 0}), int(k)
}

// up is x times 2 to the k, rounded once also where the result has fewer digits.
func up(x wide, k int) float64 {
	if k > -1000 {
		return math.Ldexp(x.round(), k)
	}
	f := new(big.Float).SetPrec(200).SetFloat64(x.h)
	f.Add(f, new(big.Float).SetFloat64(x.l))
	r, _ := f.SetMantExp(f, k).Float64()
	return r
}

// Exp is exp(3).
func Exp(x float64) float64 {
	switch {
	case x != x || math.IsInf(x, 1) || x > 710:
		return math.Exp(x)
	case x < -746:
		return 0
	case math.Abs(x) < 1e-20:
		return 1 + x
	}
	return up(exp(wide{x, 0}))
}

// log is the logarithm of a positive number, by one step of Newton's from Go's.
func log(x float64) wide {
	m, e := math.Frexp(x)
	if m < math.Sqrt2/2 {
		m, e = m*2, e-1
	}
	y := math.Log(m)
	r, k := exp(wide{-y, 0})
	d := r.scale(math.Ldexp(1, k)).mul(wide{m, 0}).add(wide{-1, 0})
	l := sum(y, 0).add(d).add(times(d.h, d.h).scale(-0.5))
	n := float64(e)
	return times(n, ln2[0]).add(times(n, ln2[1])).add(times(n, ln2[2])).add(l)
}

func odd(x float64) bool { return !(x > 0) || math.IsInf(x, 1) }

// Log is log(3).
func Log(x float64) float64 {
	if odd(x) || x == 1 {
		return math.Log(x)
	}
	return log(x).round()
}

// Log2 is log2(3).
func Log2(x float64) float64 {
	if odd(x) {
		return math.Log2(x)
	}
	if m, e := math.Frexp(x); m == 0.5 {
		return float64(e - 1)
	}
	return log(x).div(sum(ln2[0], ln2[1]).add(sum(ln2[2], ln2[3]))).round()
}

// Log10 is log10(3), which the C library makes of log in this way, off by one now and then.
func Log10(x float64) float64 {
	if odd(x) {
		return math.Log10(x)
	}
	m, e := math.Frexp(x) // from a half to one, and above one twice that
	if e > 0 {
		m, e = 2*m, e-1
	}
	n := float64(e)
	r := float64(n*3.69423907715893078616e-13) + float64(4.34294481903251816668e-01*Log(m))
	return r + float64(n*3.01029995663611771306e-01)
}

// Pow is pow(3).
func Pow(x, y float64) float64 {
	r := math.Pow(x, y)
	if r == 0 && (x == 0 || math.IsInf(x, 0) || math.IsInf(y, 0)) || r != r || x == 1 || x == -1 || y == 0 || y == 1 || math.IsInf(x, 0) || math.IsInf(y, 0) || x == 0 {
		return r
	}
	if y == 2 {
		return x * x
	}
	l := log(math.Abs(x))
	p := l.mul(wide{y, 0})
	if p.h > 710 || p.h < -746 {
		return r
	}
	v := up(exp(p))
	if x < 0 && math.Mod(y, 2) != 0 {
		return -v
	}
	return v
}

// Exp2 is exp2(3), and Exp10 is exp10(3).
func Exp2(x float64) float64  { return Pow(2, x) }
func Exp10(x float64) float64 { return Pow(10, x) }

// large is where even quarter is too short to take away as often as an angle has it.
const large = 1e50

var turn, _, _ = big.ParseFloat(quarter, 10, 400, big.ToNearestEven)

// circle is the sine and the cosine of an angle.
func circle(x wide) (sin, cos wide) {
	k := math.RoundToEven(x.h / half[0])
	r := wide{}
	if math.Abs(k) < 1<<26 {
		r = less(x, k, half)
	} else {
		f := new(big.Float).SetPrec(400).SetFloat64(x.h)
		n, _ := new(big.Float).Quo(f, turn).Int(nil)
		f.Sub(f, new(big.Float).SetPrec(400).Mul(new(big.Float).SetInt(n), turn))
		r.h, _ = f.Float64()
		r.l, _ = f.Sub(f, new(big.Float).SetFloat64(r.h)).Float64()
		k = float64(n.Int64() & 3) // of the lowest bits, which are right for a negative one too
		if x.h < 0 {
			k = float64(-(new(big.Int).Abs(n).Int64() & 3))
		}
	}
	r = r.scale(1.0 / 8)
	q := r.mul(r).neg()
	s, c := odds[13], odds[14]
	for i := 11; i >= 1; i -= 2 {
		s = s.mul(q).add(odds[i])
	}
	for i := 12; i >= 2; i -= 2 {
		c = c.mul(q).add(odds[i])
	}
	s, c = s.mul(r), c.mul(q) // the cosine less 1
	for range 3 {
		s, c = s.scale(2).add(s.mul(c).scale(2)), s.mul(s).scale(-2)
	}
	c = c.add(wide{1, 0})
	switch int64(k) & 3 {
	case 1:
		return c, s.neg()
	case 2:
		return s.neg(), c.neg()
	case 3:
		return c.neg(), s
	}
	return s, c
}

// Sin is sin(3).
func Sin(x float64) float64 {
	if !(math.Abs(x) < large) || math.Abs(x) < 1e-9 {
		return math.Sin(x)
	}
	s, _ := circle(wide{x, 0})
	return s.round()
}

// Cos is cos(3).
func Cos(x float64) float64 {
	if !(math.Abs(x) < large) {
		return math.Cos(x)
	}
	_, c := circle(wide{x, 0})
	return c.round()
}

// Tan is tan(3).
func Tan(x float64) float64 {
	if !(math.Abs(x) < large) || math.Abs(x) < 1e-9 {
		return math.Tan(x)
	}
	s, c := circle(wide{x, 0})
	return s.div(c).round()
}

func angle(y, x wide) float64 {
	a := math.Atan2(y.h, x.h)
	s, c := circle(wide{a, 0})
	d := y.mul(c).add(x.mul(s).neg()).div(x.mul(c).add(y.mul(s)))
	return sum(a, 0).add(d).round()
}

func plain(x float64) bool { return math.Abs(x) < 1e100 && math.Abs(x) > 1e-100 }

// Atan is atan(3).
func Atan(x float64) float64 {
	if !plain(x) || math.Abs(x) < 1e-9 {
		return math.Atan(x)
	}
	return angle(wide{x, 0}, wide{1, 0})
}

// Atan2 is atan2(3).
func Atan2(y, x float64) float64 {
	if !plain(x) || !plain(y) {
		return math.Atan2(y, x)
	}
	return angle(wide{y, 0}, wide{x, 0})
}

// beside is the other side of the triangle with x and 1.
func beside(x float64) wide { return sum(1, -x).mul(sum(1, x)).sqrt() }

// Asin is asin(3).
func Asin(x float64) float64 {
	if !(math.Abs(x) < 1) || math.Abs(x) < 1e-9 {
		return math.Asin(x)
	}
	return angle(wide{x, 0}, beside(x))
}

// Acos is acos(3).
func Acos(x float64) float64 {
	if !(math.Abs(x) < 1) || math.Abs(x) < 1e-20 {
		return math.Acos(x)
	}
	return angle(beside(x), wide{x, 0})
}

// Hypot is hypot(3).
func Hypot(x, y float64) float64 {
	if !plain(x) || !plain(y) {
		return math.Hypot(x, y)
	}
	return times(x, x).add(times(y, y)).sqrt().round()
}

// Cbrt is cbrt(3).
func Cbrt(x float64) float64 {
	if !plain(x) {
		return math.Cbrt(x)
	}
	t := math.Cbrt(x)
	r := wide{x, 0}.add(times(t, t).mul(wide{t, 0}).neg())
	return t + r.h/(3*t*t)
}

// The hyperbolic ones are made of the others in the C library as well, in this way, and are a little off in this way.

// Sinh is sinh(3).
func Sinh(x float64) float64 {
	a := math.Abs(x)
	h := math.Copysign(0.5, x)
	switch {
	case !(a < 709) || a < 1e-9:
		return math.Sinh(x)
	case a < 1:
		t := math.Expm1(a)
		return h * (2*t - t*t/(t+1))
	case a < 22:
		t := math.Expm1(a)
		return h * (t + t/(t+1))
	}
	return h * Exp(a)
}

// Cosh is cosh(3).
func Cosh(x float64) float64 {
	a := math.Abs(x)
	switch {
	case !(a < 709):
		return math.Cosh(x)
	case a < 0.5*math.Ln2:
		t := math.Expm1(a)
		return 1 + t*t/(2*(1+t))
	case a < 22:
		t := Exp(a)
		return 0.5*t + 0.5/t
	}
	return 0.5 * Exp(a)
}

// Tanh is tanh(3).
func Tanh(x float64) float64 {
	a := math.Abs(x)
	switch {
	case !(a < 22) || a < 1e-9:
		return math.Tanh(x)
	case a >= 1:
		return math.Copysign(1-2/(math.Expm1(2*a)+2), x)
	}
	t := math.Expm1(-2 * a)
	return math.Copysign(-t/(t+2), x)
}

// Asinh is asinh(3).
func Asinh(x float64) float64 {
	a := math.Abs(x)
	switch {
	case !(a < 1<<28) || a < 1e-9:
		return math.Asinh(x)
	case a > 2:
		return math.Copysign(Log(2*a+1/(math.Sqrt(a*a+1)+a)), x)
	}
	t := a * a
	return math.Copysign(math.Log1p(a+t/(1+math.Sqrt(1+t))), x)
}

// Acosh is acosh(3).
func Acosh(x float64) float64 {
	switch {
	case !(x > 1) || x > 1<<28:
		return math.Acosh(x)
	case x > 2:
		return Log(2*x - 1/(x+math.Sqrt(x*x-1)))
	}
	t := x - 1
	return math.Log1p(t + math.Sqrt(2*t+t*t))
}
