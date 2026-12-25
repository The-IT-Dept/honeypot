package libm

import (
	"math"
	"testing"
)

// TestAsTheLibrary has what glibc's libm gives, where Go's functions give something else.
func TestAsTheLibrary(t *testing.T) {
	for i, x := range [][2]float64{
		{Sin(1e22), -0.8522008497671888}, {Sin(-1e22), 0.8522008497671888}, {Cos(1e8), -0.3633850893556905}, {Log10(1000), 3}, {Log(3) / Log(10), 0.47712125471966244},
		{Exp(1.5), 4.4816890703380645}, {Exp(-745.1), 5e-324}, {Exp(709.7), 1.6549840276802644e+308}, {Pow(2, 0.5), 1.4142135623730951}, {Pow(5, -400), 0}, {Pow(-2, 3), -8}, {Pow(0.1, 3), 0.0010000000000000002},
		{Log(2) + Log(2.5), 1.6094379124341005}, {Tan(1), 1.5574077246549023}, {Hypot(3, 4), 5}, {Atan2(1, -1), 2.356194490192345}, {Asin(1), math.Pi / 2}, {Acos(-1), math.Pi},
	} {
		if x[0] != x[1] && !(x[1] == 0 && x[0] < 1e-279) {
			t.Errorf("%d: %v and not %v", i, x[0], x[1])
		}
	}
	for x := -40.0; x < 40; x += 0.37 { // no further from Go's than that errs
		for _, f := range [][2]float64{{Sin(x), math.Sin(x)}, {Cos(x), math.Cos(x)}, {Exp(x), math.Exp(x)}, {Atan(x), math.Atan(x)}, {Tanh(x), math.Tanh(x)}, {Cosh(x), math.Cosh(x)}, {Sinh(x), math.Sinh(x)}, {Asinh(x), math.Asinh(x)}, {Cbrt(x), math.Cbrt(x)},
			{Tan(x), math.Tan(x)}, {Asin(x / 41), math.Asin(x / 41)}, {Acos(x / 41), math.Acos(x / 41)}, {Exp2(x), math.Exp2(x)}, {Log2(x + 41), math.Log2(x + 41)}, {Acosh(x + 42), math.Acosh(x + 42)}, {Exp10(x / 10), math.Pow(10, x/10)}} {
			if math.Abs(f[0]-f[1]) > 1e-14*math.Abs(f[1])+1e-16 {
				t.Errorf("%v at %v and not %v", f[0], x, f[1])
			}
		}
	}
	for _, x := range []float64{math.NaN(), math.Inf(1), math.Inf(-1), 0, math.Copysign(0, -1), 5e-324, 1e308, -1e308, 1e60} {
		for i, f := range [][2]float64{{Sin(x), math.Sin(x)}, {Cos(x), math.Cos(x)}, {Tan(x), math.Tan(x)}, {Exp(x), math.Exp(x)}, {Log(x), math.Log(x)}, {Log2(x), math.Log2(x)}, {Atan(x), math.Atan(x)}, {Atan2(x, 1), math.Atan2(x, 1)}, {Pow(x, 2), x * x},
			{Pow(2, x), math.Pow(2, x)}, {Pow(x, 0.5), math.Pow(x, 0.5)}, {Tanh(x), math.Tanh(x)}, {Cosh(x), math.Cosh(x)}, {Sinh(x), math.Sinh(x)}, {Hypot(x, 1), math.Hypot(x, 1)}, {Cbrt(x), math.Cbrt(x)}} {
			if i == 4 && x == 5e-324 {
				f[1] = -744.4400719213812 // math.Log is wrong there on amd64
			}
			if f[0] != f[1] && (f[0] == f[0] || f[1] == f[1]) && math.Abs(f[0]-f[1]) > 1e-14*math.Abs(f[1]) {
				t.Errorf("function %d at %v: %v and not %v", i, x, f[0], f[1])
			}
		}
	}
}
