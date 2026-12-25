package py

import (
	"encoding/binary"
	"maps"
	"math"
	"math/bits"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/the-it-dept/honeypot/internal/cmds/core/libm"
	"github.com/the-it-dept/honeypot/internal/cmds/core/unix"
	"github.com/the-it-dept/honeypot/internal/shell"
)

// This file is _num, on which the numpy and torch of lib/own are built: arrays of numbers and what is done with them.
//
// An array of more than held elements is not kept. Its elements are worked out when they are looked at, and sums over it
// are estimated from some of them, so programs that fill the memory of a GPU can do so at no cost.

const held = 1 << 18

// grid is a view of numbers.
type grid struct {
	kind  string // the name of the dtype
	v     []float64
	own   *numbers // whose v is, which its views share
	far   *far     // instead of v
	off   int
	shape []int
	step  []int
}

// far is the content of a large array.
type far struct {
	at       func(i int) float64
	mean, sd float64
	hi, lo   float64
	n        int
	cost     int             // of at
	known    bool            // mean and sd are what they should be, and not taken from some of the numbers
	over     map[int]float64 // what was put there since
	lent     bool            // over, to a copy that still made
	of       []Value         // what at looks at
	mark
	id atomic.Int64
}

var gridIDs atomic.Int64

// numbers says how many there are of a slice that several grids may show.
type numbers struct {
	n int
	mark
	id atomic.Int64 // which the program tells it by
}

func (n *numbers) weight(*weigher) int { return 8 * n.n }

func (f *far) weight(w *weigher) int {
	for _, v := range f.of {
		w.add(v)
	}
	return 100 + 40*len(f.over)
}

const (
	dear   = 1 << 14 // a number that costs more to work out is not: another of the same kind takes its place
	enough = 1 << 21 // the cost of one sum, of which the rest is estimated
)

var (
	gridT   = newType("_num.grid")
	gridGen = newType("_num.gen")
)

func (*grid) pyType() *Type { return gridT }

func (g *grid) weight(w *weigher) int {
	if g.far != nil {
		w.add(g.far)
	}
	if g.own != nil {
		w.add(g.own)
	}
	return 130
}

// still is g as it is now, for an array that is worked out from it later: what is put into g after this does not change
// it, and least of all when what is put there is that array. made does the rest for the numbers that are kept.
func (t *Thread) still(g *grid) *grid {
	c := *g
	if g.far == nil {
		return &c
	}
	t.charge(400)
	f := g.far
	f.lent = f.over != nil
	c.far = &far{at: f.at, mean: f.mean, sd: f.sd, hi: f.hi, lo: f.lo, n: f.n, cost: f.cost, known: f.known, over: f.over, lent: f.lent, of: f.of}
	return &c
}

// part is a view of g.
func (g *grid) part(off int, shape, step []int) *grid {
	v := *g
	v.off, v.shape, v.step = off, shape, step
	return &v
}

// maker is a generator of random numbers: the twister of numpy.random.seed and torch, or the PCG64 of default_rng.
type maker struct {
	tw    twister
	hi    uint64
	lo    uint64
	incHi uint64
	incLo uint64
	pcg   bool
	half  uint32 // the other half of a number of 64 bits
	has   bool
	gauss float64
	next1 bool
}

func (*maker) pyType() *Type { return gridGen }

func (*maker) weight(*weigher) int { return 2600 }

func (m *maker) u64() uint64 {
	if !m.pcg {
		a := uint64(m.tw.next())
		return a<<32 | uint64(m.tw.next())
	}
	const mulHi, mulLo = 2549297995355413924, 4865540595714422341
	h, l := bits.Mul64(m.lo, mulLo)
	h += m.hi*mulLo + m.lo*mulHi
	l, c := bits.Add64(l, m.incLo, 0)
	h, _ = bits.Add64(h, m.incHi, c)
	m.hi, m.lo = h, l
	return bits.RotateLeft64(h^l, -int(h>>58))
}

func (m *maker) u32() uint32 {
	if !m.pcg {
		return m.tw.next()
	}
	if m.has {
		m.has = false
		return m.half
	}
	x := m.u64()
	m.half, m.has = uint32(x>>32), true
	return uint32(x)
}

func (m *maker) float() float64 {
	if m.pcg {
		return float64(m.u64()>>11) / (1 << 53)
	}
	return m.tw.float()
}

// newPCG seeds as SeedSequence and PCG64 of numpy do.
func newPCG(seed uint64) *maker {
	const multA, multB, initA, initB = 0x931e8875, 0x58f38ded, 0x43b0d7e5, 0x8b51f9dd
	h := uint32(initA)
	hashmix := func(v uint32) uint32 {
		v ^= h
		h *= multA
		v *= h
		return v ^ v>>16
	}
	mix := func(x, y uint32) uint32 {
		r := 0xca01f9dd*x - 0x4973f715*y
		return r ^ r>>16
	}
	words := []uint32{uint32(seed)}
	if seed>>32 != 0 {
		words = append(words, uint32(seed>>32))
	}
	var pool [4]uint32
	for i := range pool {
		w := uint32(0)
		if i < len(words) {
			w = words[i]
		}
		pool[i] = hashmix(w)
	}
	for s := range pool {
		for d := range pool {
			if s != d {
				pool[d] = mix(pool[d], hashmix(pool[s]))
			}
		}
	}
	h = initB
	var out [8]uint32
	for i := range out {
		v := pool[i%4] ^ h
		h *= multB
		v *= h
		out[i] = v ^ v>>16
	}
	var w [4]uint64
	for i := range w {
		w[i] = uint64(out[2*i]) | uint64(out[2*i+1])<<32
	}
	m := &maker{pcg: true, incHi: w[2]<<1 | w[3]>>63, incLo: w[3]<<1 | 1}
	m.u64()
	var c uint64
	m.lo, c = bits.Add64(m.lo, w[1], 0)
	m.hi, _ = bits.Add64(m.hi, w[0], c)
	m.u64()
	return m
}

func sizeOf(shape []int) int {
	n := 1
	for _, k := range shape {
		n *= k
		if n > 1<<40 {
			return 1 << 40
		}
	}
	return n
}

func stepsOf(shape []int) []int {
	s := make([]int, len(shape))
	n := 1
	for i := len(shape) - 1; i >= 0; i-- {
		s[i] = n
		n *= shape[i]
	}
	return s
}

func (g *grid) size() int { return sizeOf(g.shape) }

// flat reports whether the elements lie one after the other.
func (g *grid) flat() bool {
	n := 1
	for i := len(g.shape) - 1; i >= 0; i-- {
		if g.shape[i] != 1 && g.step[i] != n {
			return false
		}
		n *= g.shape[i]
	}
	return true
}

func (g *grid) get(i int) float64 {
	if g.far != nil {
		if v, ok := g.far.over[i]; ok {
			return v
		}
		return g.far.at(i)
	}
	return g.v[i]
}

func (g *grid) put(i int, x float64) {
	if g.far == nil {
		g.v[i] = x
		return
	}
	if g.far.over == nil {
		g.far.over = map[int]float64{}
	}
	if len(g.far.over) < held {
		g.far.over[i] = x
	}
}

// place is where element n of the array lies, counted as numpy does.
func (g *grid) place(n int) int {
	at := g.off
	for i := len(g.shape) - 1; i >= 0; i-- {
		at += n % g.shape[i] * g.step[i]
		n /= g.shape[i]
	}
	return at
}

// each calls f with the place of each element in turn.
func (g *grid) each(f func(at int)) {
	n := g.size()
	if n == 0 {
		return
	}
	if g.flat() {
		for i := range n {
			f(g.off + i)
		}
		return
	}
	at, last := make([]int, len(g.shape)), len(g.shape)-1
	i := g.off
	for {
		f(i)
		k := last
		for ; k >= 0; k-- {
			if at[k]++; at[k] < g.shape[k] {
				i += g.step[k]
				break
			}
			i -= g.step[k] * (at[k] - 1)
			at[k] = 0
		}
		if k < 0 {
			return
		}
	}
}

// fit rounds a number to what a dtype can hold.
func fit(kind string, x float64) float64 {
	switch kind {
	case "float64":
	case "float32", "bfloat16":
		return float64(float32(x))
	case "float16":
		return halfOf(x)
	case "bool":
		if x != 0 {
			return 1
		}
	case "uint8":
		return float64(uint8(int64(x)))
	case "int8":
		return float64(int8(int64(x)))
	case "int16":
		return float64(int16(int64(x)))
	case "int32":
		return float64(int32(int64(x)))
	case "uint32":
		return float64(uint32(int64(x)))
	default:
		return math.Trunc(x)
	}
	return x
}

func halfOf(x float64) float64 {
	if x == 0 || math.IsNaN(x) || math.IsInf(x, 0) {
		return x
	}
	_, e := math.Frexp(x)
	unit := math.Ldexp(1, max(e-11, -24))
	if r := math.RoundToEven(x/unit) * unit; math.Abs(r) < 65520 {
		return r
	}
	return math.Inf(int(math.Copysign(1, x)))
}

// newGrid makes room for an array.
func (t *Thread) newGrid(kind string, shape []int) *grid {
	n := sizeOf(shape)
	t.charge(200)
	return &grid{kind: kind, shape: shape, step: stepsOf(shape), v: some[float64](t, n), own: &numbers{n: n}}
}

// made makes an array of the elements that at gives by their number. cost is about how many steps at takes, and of is what
// it looks at, which are arrays that nobody else has.
func (t *Thread) made(kind string, shape []int, cost int, at func(i int) float64, of ...Value) *grid {
	n := sizeOf(shape)
	if n <= held && n*cost <= 1<<28 {
		g := t.newGrid(kind, shape)
		for i, done := 0, 0; i < len(g.v); i++ {
			g.v[i] = fit(kind, at(i))
			if done += cost; done >= 1<<14 {
				t.step(done / 32)
				done = 0
			}
		}
		return g
	}
	f := &far{at: func(i int) float64 { return fit(kind, at(i)) }, n: n, cost: cost, lo: math.Inf(1), hi: math.Inf(-1), of: of}
	t.charge(300)
	tries := max(16, min(400, 1<<20/cost))
	sum, sq := 0.0, 0.0
	for i := range tries {
		x := f.at(int(mixed(uint64(i)) % uint64(n)))
		sum += x
		sq += x * x
		f.lo, f.hi = min(f.lo, x), max(f.hi, x)
		t.step(cost / 32)
	}
	f.mean = sum / float64(tries)
	f.sd = math.Sqrt(max(0, sq/float64(tries)-f.mean*f.mean))
	return t.lazy(kind, shape, f)
}

// lazy is an array whose numbers are worked out when somebody asks.
func (t *Thread) lazy(kind string, shape []int, f *far) *grid {
	if f.cost > dear { // what is worked out from this takes other numbers of the same kind
		seed, m, sd := uint64(f.n)^math.Float64bits(f.mean), f.mean, f.sd
		f.of = nil
		f.at, f.cost = func(i int) float64 { return fit(kind, m+sd*normalAt(seed, i)) }, 8
	}
	for _, v := range f.of {
		if g, ok := v.(*grid); ok && g.far == nil { // others show the same numbers, and change them
			g.v, g.own = clone(t, g.v), &numbers{n: len(g.v)}
		}
	}
	return &grid{kind: kind, shape: shape, step: stepsOf(shape), far: f}
}

// mixed is a number that has nothing to do with the others that this makes.
func mixed(x uint64) uint64 {
	x += 0x9e3779b97f4a7c15
	x = (x ^ x>>30) * 0xbf58476d1ce4e5b9
	x = (x ^ x>>27) * 0x94d049bb133111eb
	return x ^ x>>31
}

func uniformAt(seed uint64, i int) float64 {
	return float64(mixed(seed+uint64(i)*0x9e3779b97f4a7c15)>>11) / (1 << 53)
}

func normalAt(seed uint64, i int) float64 {
	a, b := uniformAt(seed, i), uniformAt(seed^0xa5a5a5a5a5a5a5a5, i)
	return math.Sqrt(-2*math.Log1p(-a)) * math.Cos(2*math.Pi*b)
}

func (t *Thread) shapeArg(v Value) []int {
	if n := t.intOf(v); n != nil {
		v = NewTuple(n)
	}
	var s []int
	for _, x := range t.list(v) {
		n := t.index(x)
		if n < 0 {
			t.raise(ValueError, "negative dimensions are not allowed")
		}
		s = push(t, s, int(min(n, 1<<40)))
	}
	if len(s) > 32 {
		t.raise(ValueError, "maximum supported dimension for an ndarray is 32, found %d", len(s))
	}
	return s
}

func (t *Thread) shapeText(s []int) string {
	b := t.text()
	b.put('(')
	for i, n := range s {
		if i > 0 {
			b.put(',')
		}
		b.add(strconv.Itoa(n))
	}
	if len(s) == 1 {
		b.put(',')
	}
	b.put(')')
	return b.String()
}

func (t *Thread) shapeValue(s []int) Value {
	l := t.values(len(s))
	for i, n := range s {
		l[i] = int64(n)
	}
	return &Tuple{l: l}
}

// scalar is one element as Python has it.
func (g *grid) scalar(x float64) Value {
	switch {
	case g.kind == "bool":
		return x != 0
	case strings.Contains(g.kind, "float"):
		return x
	case math.IsNaN(x), math.Abs(x) >= 1<<63:
		return int64(math.MinInt64)
	}
	return int64(x)
}

// build makes an array of lists in lists.
func (t *Thread) build(v Value, kind string) *grid {
	if g, ok := base(v).(*grid); ok {
		return t.cast(g, kind)
	}
	var shape []int
	inner := func(v Value) ([]Value, bool) {
		switch x := base(v).(type) {
		case *List:
			return x.l, true
		case *Tuple:
			return x.l, true
		case Range, *array:
			return t.list(x), true
		case *grid:
			if x.size() > held {
				t.raise(MemoryError, "Unable to allocate %s for an array with shape %s and data type %s", t.sizeText(8*x.size()), t.shapeText(x.shape), x.kind)
			}
			if len(x.shape) == 0 {
				return nil, false
			}
			l := t.values(x.shape[0])
			for i := range l {
				t.charge(130)
				l[i] = x.part(x.off+i*x.step[0], x.shape[1:], x.step[1:])
			}
			return l, true
		}
		return nil, false
	}
	for x := v; ; {
		l, ok := inner(x)
		if !ok {
			break
		}
		if shape = push(t, shape, len(l)); len(l) == 0 {
			break
		}
		if len(shape) > 32 {
			t.raise(ValueError, "setting an array element with a sequence. The requested array would exceed the maximum number of dimension of 32.")
		}
		x = l[0]
	}
	real, whole := false, false
	var out []float64
	var walk func(v Value, deep int)
	walk = func(v Value, deep int) {
		if l, ok := inner(v); ok || deep < len(shape) {
			if !ok || deep >= len(shape) || len(l) != shape[deep] {
				t.raise(ValueError, "setting an array element with a sequence. The requested array has an inhomogeneous shape after %d dimensions. The detected shape was %s + inhomogeneous part.", max(1, min(deep, len(shape)-1)), t.shapeText(shape[:max(1, min(deep, len(shape)))]))
			}
			for _, x := range l {
				walk(x, deep+1)
			}
			return
		}
		x := 0.0
		switch y := base(v).(type) {
		case bool:
			if y {
				x = 1
			}
		case float64:
			x, real = y, true
		case int64:
			x, whole = float64(y), true
		case *grid:
			x = y.get(y.off)
			if strings.Contains(y.kind, "float") {
				real = true
			} else if y.kind != "bool" {
				whole = true
			}
		case string:
			t.raise(ValueError, "could not convert string to float: %s", t.repr(y))
		default:
			if t.intOf(y) == nil && t.special(y, "__float__") == nil {
				t.raise(TypeError, "float() argument must be a string or a real number, not '%s'", t.typeName(v))
			}
			x, real = t.float(v), true
		}
		if out = push(t, out, x); len(out)&1023 == 0 {
			t.step(64)
		}
	}
	walk(v, 0)
	if kind == "" {
		switch {
		case real || len(out) == 0:
			kind = "float64"
		case whole:
			kind = "int64"
		default:
			kind = "bool"
		}
	}
	for i := range out {
		out[i] = fit(kind, out[i])
	}
	return &grid{kind: kind, shape: shape, step: stepsOf(shape), v: out, own: &numbers{n: cap(out)}}
}

func (t *Thread) sizeText(n int) string {
	units := []string{"bytes", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"}
	x, i := float64(n), 0
	for x >= 1024 && i < len(units)-1 {
		x /= 1024
		i++
	}
	if x < 10 && i > 0 {
		return t.sprintf("%.2f %s", x, units[i])
	} else if x < 100 && i > 0 {
		return t.sprintf("%.1f %s", x, units[i])
	}
	return t.sprintf("%.0f %s", x, units[i])
}

func (t *Thread) cast(g *grid, kind string) *grid {
	if kind == "" {
		kind = g.kind
	}
	if g.flat() && g.far == nil {
		out := t.newGrid(kind, g.shape)
		for i := range out.v {
			out.v[i] = fit(kind, g.v[g.off+i])
		}
		return out
	}
	g = t.still(g)
	return t.made(kind, g.shape, g.cost(), func(i int) float64 { return g.get(g.place(i)) }, g)
}

func (g *grid) cost() int {
	if g.far != nil {
		return g.far.cost + 2
	}
	return 1 + len(g.shape)
}

// widened is a view of g that has the shape of a larger array.
func (t *Thread) widened(g *grid, shape []int) *grid {
	t.charge(130)
	w := *g
	w.shape, w.step = shape, some[int](t, len(shape))
	d := len(shape) - len(g.shape)
	for i, n := range g.shape {
		if n == shape[d+i] {
			w.step[d+i] = g.step[i]
		}
	}
	return &w
}

// joint is the shape that two arrays have together.
func (t *Thread) joint(a, b []int, torch bool) []int {
	out := some[int](t, max(len(a), len(b)))
	for i := range out {
		x, y := 1, 1
		if j := len(a) - len(out) + i; j >= 0 {
			x = a[j]
		}
		if j := len(b) - len(out) + i; j >= 0 {
			y = b[j]
		}
		if x != y && x != 1 && y != 1 {
			if torch {
				t.raise(RuntimeError, "The size of tensor a (%d) must match the size of tensor b (%d) at non-singleton dimension %d", x, y, i)
			}
			t.raise(ValueError, "operands could not be broadcast together with shapes %s %s ", t.shapeText(a), t.shapeText(b))
		}
		if out[i] = x; x == 1 {
			out[i] = y
		}
	}
	return out
}

func truthOf(ok bool) float64 {
	if ok {
		return 1
	}
	return 0
}

var gridOps = map[string]func(a, b float64) float64{
	"+": func(a, b float64) float64 { return a + b }, "-": func(a, b float64) float64 { return a - b }, "*": func(a, b float64) float64 { return a * b }, "/": func(a, b float64) float64 { return a / b },
	"//": func(a, b float64) float64 { return math.Floor(a / b) }, "**": math.Pow, "%": func(a, b float64) float64 {
		if b == 0 {
			return math.NaN()
		}
		r := math.Mod(a, b)
		if r != 0 && r < 0 != (b < 0) {
			r += b
		}
		return r
	},
	"<": func(a, b float64) float64 { return truthOf(a < b) }, "<=": func(a, b float64) float64 { return truthOf(a <= b) }, ">": func(a, b float64) float64 { return truthOf(a > b) }, ">=": func(a, b float64) float64 { return truthOf(a >= b) },
	"==": func(a, b float64) float64 { return truthOf(a == b) }, "!=": func(a, b float64) float64 { return truthOf(a != b) },
	"&": func(a, b float64) float64 { return float64(int64(a) & int64(b)) }, "|": func(a, b float64) float64 { return float64(int64(a) | int64(b)) }, "^": func(a, b float64) float64 { return float64(int64(a) ^ int64(b)) },
	"<<": func(a, b float64) float64 { return float64(int64(a) << (uint64(b) & 63)) }, ">>": func(a, b float64) float64 { return float64(int64(a) >> (uint64(b) & 63)) },
	"max": math.Max, "min": math.Min, "arctan2": math.Atan2, "hypot": math.Hypot,
}

var gridFuncs = map[string]func(float64) float64{
	"neg": func(x float64) float64 { return -x }, "abs": math.Abs, "exp": math.Exp, "log": math.Log, "log2": math.Log2, "log10": math.Log10, "log1p": math.Log1p, "expm1": math.Expm1, "sqrt": math.Sqrt, "sin": math.Sin, "cos": math.Cos, "tan": math.Tan,
	"arcsin": math.Asin, "arccos": math.Acos, "arctan": math.Atan, "sinh": math.Sinh, "cosh": math.Cosh, "tanh": math.Tanh, "floor": math.Floor, "ceil": math.Ceil, "round": math.RoundToEven, "trunc": math.Trunc,
	"square": func(x float64) float64 { return x * x }, "sign": func(x float64) float64 {
		switch {
		case x > 0:
			return 1
		case x < 0:
			return -1
		}
		return x
	},
	"not": func(x float64) float64 { return truthOf(x == 0) }, "invert": func(x float64) float64 { return float64(^int64(x)) }, "isnan": func(x float64) float64 { return truthOf(math.IsNaN(x)) }, "isinf": func(x float64) float64 { return truthOf(math.IsInf(x, 0)) },
	"isfinite": func(x float64) float64 { return truthOf(!math.IsNaN(x) && !math.IsInf(x, 0)) }, "relu": func(x float64) float64 { return max(0, x) }, "sigmoid": func(x float64) float64 { return 1 / (1 + math.Exp(-x)) }, "reciprocal": func(x float64) float64 { return 1 / x },
	"erf": math.Erf, "gelu": func(x float64) float64 { return x * (1 + math.Erf(x/math.Sqrt2)) / 2 }, "silu": func(x float64) float64 { return x / (1 + math.Exp(-x)) }, "copy": func(x float64) float64 { return x },
}

func (t *Thread) gridOp(op string, a, b *grid, kind string, torch bool) *grid {
	f := gridOps[op]
	if f == nil {
		t.raise(TypeError, "ufunc '%s' not supported", op)
	}
	if !strings.Contains(kind, "float") && (op == "//" || op == "%") {
		g := f
		f = func(a, b float64) float64 {
			if b == 0 {
				return 0
			}
			return g(a, b)
		}
	}
	shape := t.joint(a.shape, b.shape, torch)
	a, b = t.still(a), t.still(b)
	x, y := t.widened(a, shape), t.widened(b, shape)
	if n := sizeOf(shape); n <= held && a.far == nil && b.far == nil {
		out := t.newGrid(kind, shape)
		if x.flat() && y.flat() {
			for i := range out.v {
				out.v[i] = fit(kind, f(x.v[x.off+i], y.v[y.off+i]))
			}
			return out
		}
		at := some[int](t, n)[:0]
		y.each(func(j int) { at = append(at, j) })
		i := 0
		x.each(func(j int) {
			out.v[i] = fit(kind, f(x.v[j], y.v[at[i]]))
			i++
		})
		return out
	}
	return t.made(kind, shape, a.cost()+b.cost(), func(i int) float64 { return f(x.get(x.place(i)), y.get(y.place(i))) }, x, y)
}

// folded sums up an array, or what it holds along some axes.
func (t *Thread) folded(op string, g *grid, axes []int, keep bool, kind string) *grid {
	g = t.still(g)
	along := some[bool](t, len(g.shape))
	for _, a := range axes {
		along[a] = true
	}
	var outer, inner, kept []int
	o, in := *g, *g
	o.shape, o.step, in.shape, in.step = nil, nil, nil, nil
	for i, n := range g.shape {
		if along[i] {
			inner = push(t, inner, n)
			in.shape, in.step = push(t, in.shape, n), push(t, in.step, g.step[i])
			if keep {
				kept = push(t, kept, 1)
			}
		} else {
			outer = push(t, outer, n)
			o.shape, o.step = push(t, o.shape, n), push(t, o.step, g.step[i])
			kept = push(t, kept, n)
		}
	}
	n := sizeOf(inner)
	if n == 0 && slices.Contains([]string{"max", "min", "argmax", "argmin"}, op) {
		t.raise(ValueError, "zero-size array to reduction operation %s which has no identity", map[string]string{"max": "maximum", "min": "minimum", "argmax": "argmax", "argmin": "argmin"}[op])
	}
	one := func(at int) float64 {
		w := in
		w.off = at
		if n > held || n*g.cost() > enough {
			return estimate(op, &w, n)
		}
		sum, best, where, i := 0.0, 0.0, 0, 0
		switch op {
		case "prod", "all":
			sum = 1
		}
		w.each(func(j int) {
			x := w.get(j)
			switch op {
			case "sum", "mean", "var", "std":
				sum += x
			case "prod":
				sum *= x
			case "any":
				sum = max(sum, truthOf(x != 0))
			case "all":
				sum = min(sum, truthOf(x != 0))
			default:
				if i == 0 || (op == "max" || op == "argmax") && x > best || (op == "min" || op == "argmin") && x < best || math.IsNaN(x) && !math.IsNaN(best) {
					best, where = x, i
				}
			}
			i++
		})
		switch op {
		case "max", "min":
			return best
		case "argmax", "argmin":
			return float64(where)
		case "mean":
			return sum / float64(n)
		case "var", "std":
			m, sq := sum/float64(n), 0.0
			w.each(func(j int) { d := w.get(j) - m; sq += d * d })
			if op == "std" {
				return math.Sqrt(sq / float64(n))
			}
			return sq / float64(n)
		}
		return sum
	}
	t.step(min(g.size(), 1<<24) / 128)
	out := t.made(kind, outer, max(1, min(n*g.cost(), enough)/4), func(i int) float64 { return one(o.place(i)) }, &in)
	out.shape, out.step = kept, stepsOf(kept)
	return out
}

// estimate is the sum, or so, of an array too large to add up.
func estimate(op string, g *grid, n int) float64 {
	const tries = 2000
	sum, sq, lo, hi, zero := 0.0, 0.0, math.Inf(1), math.Inf(-1), false
	seed := uint64(n)
	k := max(16, min(tries, enough/g.cost()))
	for i := range k {
		x := g.get(g.place(int(mixed(seed+uint64(i)) % uint64(n))))
		sum += x
		sq += x * x
		lo, hi, zero = min(lo, x), max(hi, x), zero || x == 0
	}
	m := sum / float64(k)
	v := max(0, sq/float64(k)-m*m)
	if g.far != nil && (g.far.known || g.far.cost <= 8) && len(g.shape) > 0 && g.size() == g.far.n {
		m, v = g.far.mean, g.far.sd*g.far.sd
	}
	m += math.Sqrt(v/float64(n)) * normalAt(seed, 1)
	switch op {
	case "sum":
		return m * float64(n)
	case "mean":
		return m
	case "var":
		return v
	case "std":
		return math.Sqrt(v)
	case "max":
		if g.far != nil && !math.IsInf(g.far.hi, 0) {
			return max(hi, g.far.hi)
		}
		return hi
	case "min":
		if g.far != nil && !math.IsInf(g.far.lo, 0) {
			return min(lo, g.far.lo)
		}
		return lo
	case "any":
		return truthOf(hi != 0 || lo != 0)
	case "all":
		return truthOf(!zero)
	case "prod":
		return 0
	}
	return float64(mixed(seed) % uint64(n))
}

// spread is the mean of the numbers, and how far they are from it.
func (g *grid) spread() (mean, sd float64) {
	if g.far != nil {
		return g.far.mean, g.far.sd
	}
	sum, sq := 0.0, 0.0
	n := sizeOf(g.shape)
	for i := range n {
		x := g.get(g.place(i))
		sum += x
		sq += x * x
	}
	mean = sum / max(1, float64(n))
	return mean, math.Sqrt(max(0, sq/max(1, float64(n))-mean*mean))
}

func (t *Thread) matmul(a, b *grid, kind string, torch bool) *grid {
	x, y := *a, *b
	if len(a.shape) == 0 || len(b.shape) == 0 {
		if torch {
			t.raise(RuntimeError, "both arguments to matmul need to be at least 1D, but they are %dD and %dD", len(a.shape), len(b.shape))
		}
		t.raise(ValueError, "matmul: Input operand %d does not have enough dimensions (has 0, gufunc core with signature (n?,k),(k,m?)->(n?,m?) requires 1)", map[bool]int{false: 1}[len(a.shape) == 0])
	}
	if len(a.shape) == 1 {
		x.shape, x.step = []int{1, a.shape[0]}, []int{0, a.step[0]}
	}
	if len(b.shape) == 1 {
		y.shape, y.step = []int{b.shape[0], 1}, []int{b.step[0], 0}
	}
	p, q := len(x.shape), len(y.shape)
	n, k, m := x.shape[p-2], x.shape[p-1], y.shape[q-1]
	if k != y.shape[q-2] {
		switch {
		case torch && len(a.shape) == 1 && len(b.shape) == 1:
			t.raise(RuntimeError, "inconsistent tensor size, expected tensor [%d] and src [%d] to have the same number of elements, but got %d and %d elements respectively", k, y.shape[0], k, y.shape[0])
		case torch:
			t.raise(RuntimeError, "mat1 and mat2 shapes cannot be multiplied (%dx%d and %dx%d)", n, k, y.shape[q-2], m)
		}
		t.raise(ValueError, "matmul: Input operand 1 has a mismatch in its core dimension 0, with gufunc signature (n?,k),(k,m?)->(n?,m?) (size %d is different from %d)", y.shape[q-2], k)
	}
	x, y = *t.still(&x), *t.still(&y)
	batch := t.joint(x.shape[:p-2], y.shape[:q-2], torch)
	bx, by := x, y
	bx.shape, bx.step, by.shape, by.step = x.shape[:p-2], x.step[:p-2], y.shape[:q-2], y.step[:q-2]
	wx, wy := t.widened(&bx, batch), t.widened(&by, batch)
	shape := append(clone(t, batch), n, m)
	each := a.cost() + b.cost()
	if a.far == nil && b.far == nil && sizeOf(shape) <= held && sizeOf(shape)*k <= 1<<29 {
		out := t.newGrid(kind, shape)
		row := some[float64](t, k)
		at := 0
		for i := range sizeOf(batch) {
			ox, oy := wx.place(i), wy.place(i)
			col := some[float64](t, k*m)
			for j := range m {
				for l := range k {
					col[j*k+l] = y.v[oy+l*y.step[q-2]+j*y.step[q-1]]
				}
			}
			for r := range n {
				for l := range k {
					row[l] = x.v[ox+r*x.step[p-2]+l*x.step[p-1]]
				}
				for j := range m {
					sum := 0.0
					for l, v := range col[j*k : j*k+k] {
						sum = math.FMA(row[l], v, sum) // as OpenBLAS does
					}
					out.v[at] = fit(kind, sum)
					at++
				}
				t.step(k * m / 512)
			}
		}
		return t.squeezed(out, len(a.shape) == 1, len(b.shape) == 1)
	}
	tries := min(k, max(16, dear/each)) // of each sum, when there are more to add than anybody waits for
	xm, xs := x.spread()
	ym, ys := y.spread()
	mean, sd := float64(k)*xm*ym, math.Sqrt(float64(k)*(xs*xs*ys*ys+xs*xs*ym*ym+ys*ys*xm*xm))
	more := math.Sqrt(float64(k) / float64(tries))
	t.charge(300)
	t.step(tries * each / 8)
	out := t.lazy(kind, shape, &far{n: sizeOf(shape), cost: tries * each, known: true, mean: mean, sd: sd, lo: mean - 4.4*sd, hi: mean + 4.4*sd, of: []Value{&x, &y}, at: func(i int) float64 {
		j := i % m
		i /= m
		r := i % n
		i /= n
		ox, oy := wx.place(i)+r*x.step[p-2], wy.place(i)+j*y.step[q-1]
		sum := 0.0
		for l := range tries {
			sum += x.get(ox+l*x.step[p-1]) * y.get(oy+l*y.step[q-2])
		}
		if tries < k { // what they are off the mean grows with the root of how many there are
			sum = mean + (sum-mean*float64(tries)/float64(k))*more
		}
		return fit(kind, sum)
	}})
	return t.squeezed(out, len(a.shape) == 1, len(b.shape) == 1)
}

func (t *Thread) squeezed(g *grid, first, last bool) *grid {
	n := len(g.shape)
	if last {
		g.shape, g.step = g.shape[:n-1], g.step[:n-1]
		n--
	}
	if first {
		i := n - 2
		if last {
			i = n - 1
		}
		g.shape, g.step = slices.Delete(clone(t, g.shape), i, i+1), slices.Delete(clone(t, g.step), i, i+1)
	}
	return g
}

// index is what a[key] gives. put is the array that a[key] = … puts there, or nil.
func (t *Thread) gridItem(g *grid, key Value, put *grid, torch bool) *grid {
	keys := []Value{key}
	if k, ok := base(key).(*Tuple); ok {
		keys = k.l
	}
	if len(keys) > 64 {
		t.raise(IndexError, "too many indices for array")
	}
	used := 0
	for _, k := range keys {
		switch x := base(k).(type) {
		case noneT, ellipsis:
		case *grid:
			if used++; x.kind == "bool" {
				used += len(x.shape) - 1
			}
		default:
			used++
		}
	}
	if used > len(g.shape) {
		if torch {
			t.raise(IndexError, "too many indices for tensor of dimension %d", len(g.shape))
		}
		t.raise(IndexError, "too many indices for array: array is %d-dimensional, but %d were indexed", len(g.shape), used)
	}
	if i := slices.IndexFunc(keys, func(v Value) bool { return v == Ellipsis }); i < 0 {
		keys = t.joined(keys, []Value{Ellipsis})
	}
	v := g.part(g.off, nil, nil)
	axis := 0
	type pick struct {
		at   int // the axis of v that it makes
		g    *grid
		step int
	}
	var picks []pick
	for _, k := range keys {
		switch x := base(k).(type) {
		case noneT:
			v.shape, v.step = push(t, v.shape, 1), push(t, v.step, 0)
		case ellipsis:
			for range len(g.shape) - used {
				v.shape, v.step = push(t, v.shape, g.shape[axis]), push(t, v.step, g.step[axis])
				axis++
			}
			used = len(g.shape)
		case *Slice:
			lo, hi, step := t.bounds(x, g.shape[axis])
			if step < 0 && torch {
				t.raise(ValueError, "step must be greater than zero")
			}
			v.off += lo * g.step[axis]
			v.shape, v.step = push(t, v.shape, sliceLen(lo, hi, step)), push(t, v.step, step*g.step[axis])
			axis++
		case *List, *grid, *Tuple:
			i, ok := x.(*grid)
			if !ok {
				i = t.build(x, "")
			}
			if i.kind == "bool" {
				if len(i.shape) == 0 || axis+len(i.shape) > len(g.shape) || !slices.Equal(i.shape, g.shape[axis:axis+len(i.shape)]) {
					if torch {
						t.raise(IndexError, "The shape of the mask %s at index 0 does not match the shape of the indexed tensor %s at index 0", t.listText(i.shape), t.listText(g.shape))
					}
					t.raise(IndexError, "boolean index did not match indexed array along axis %d; size of axis is %d but size of corresponding boolean axis is %d", axis, g.shape[min(axis, len(g.shape)-1)], sizeOf(i.shape[:1]))
				}
				if i.size() > held {
					t.raise(MemoryError, "Unable to allocate %s for an array with shape (%d,) and data type %s", t.sizeText(8*i.size()), i.size(), g.kind)
				}
				w := *g
				w.off, w.shape, w.step = 0, g.shape[axis:axis+len(i.shape)], g.step[axis:axis+len(i.shape)]
				var at []float64
				n := 0
				i.each(func(j int) {
					if i.get(j) != 0 {
						at = push(t, at, float64(w.place(n)))
					}
					n++
				})
				axis += len(i.shape)
				i = &grid{kind: "int64", v: at, own: &numbers{n: cap(at)}, shape: []int{len(at)}, step: []int{1}}
				picks = push(t, picks, pick{len(v.shape), i, 1})
				continue
			}
			if strings.Contains(i.kind, "float") && i.size() > 0 {
				if torch {
					t.raise(IndexError, "tensors used as indices must be long, int, byte or bool tensors")
				}
				t.raise(IndexError, "arrays used as indices must be of integer (or boolean) type")
			}
			n, a := g.shape[axis], axis
			from := t.still(i) // and not i, which is another when this is asked
			late := false      // t may be of another process by then
			i = t.made("int64", i.shape, i.cost(), func(j int) float64 {
				x := int(from.get(from.place(j)))
				if (x < -n || x >= n) && !late {
					t.raise(IndexError, "index %d is out of bounds for %s %d with size %d", x, map[bool]string{false: "axis", true: "dimension"}[torch], a, n)
				}
				return float64((x%max(n, 1) + n) % max(n, 1))
			}, from)
			late = true
			picks = push(t, picks, pick{len(v.shape), i, g.step[axis]})
			axis++
		default:
			n := t.intOf(k)
			if _, isBool := x.(bool); n == nil || isBool {
				if torch {
					t.raise(IndexError, "only integers, slices (`:`), ellipsis (`...`), None and long or byte Variables are valid indices (got %s)", t.typeName(k))
				}
				t.raise(IndexError, "only integers, slices (`:`), ellipsis (`...`), numpy.newaxis (`None`) and integer or boolean arrays are valid indices")
			}
			i, size := t.index(n), int64(g.shape[axis])
			if i < -size || i >= size {
				if torch {
					t.raise(IndexError, "index %d is out of bounds for dimension %d with size %d", i, axis, size)
				}
				t.raise(IndexError, "index %d is out of bounds for axis %d with size %d", i, axis, size)
			}
			v.off += int((i+size)%size) * g.step[axis]
			axis++
		}
	}
	if len(picks) == 0 {
		if put != nil {
			t.fill(v, put, torch)
		}
		return v
	}
	var ps []int
	for _, p := range picks {
		ps = t.joint(ps, p.g.shape, torch)
	}
	at := picks[0].at
	shape := push(t, push(t, clone(t, v.shape[:at]), ps...), v.shape[at:]...)
	wide, of, cost := some[*grid](t, len(picks)), []Value{g}, g.cost()
	for i, p := range picks {
		wide[i] = t.widened(p.g, ps)
		of = t.push(of, p.g)
		cost += p.g.cost() + 4
	}
	rest := grid{off: v.off, shape: shape, step: push(t, push(t, clone(t, v.step[:at]), some[int](t, len(ps))...), v.step[at:]...)}
	inner := sizeOf(v.shape[at:])
	pn := max(sizeOf(ps), 1)
	place := func(i int) int {
		w := rest.place(i)
		for j, p := range wide {
			w += int(p.get(p.place(i/max(inner, 1)%pn))) * picks[j].step
		}
		return w
	}
	if put != nil {
		w := t.widened(put, t.joint(shape, put.shape, torch))
		n := min(sizeOf(shape), held)
		t.written(g, n)
		for i := range n {
			g.put(place(i), fit(g.kind, w.get(w.place(i))))
			t.step((cost + w.cost()) / 32)
		}
		return nil
	}
	g = t.still(g)
	of[0] = g
	return t.made(g.kind, shape, cost, func(i int) float64 { return g.get(place(i)) }, of...)
}

func (t *Thread) listText(s []int) string {
	l := some[string](t, len(s))
	for i, n := range s {
		l[i] = strconv.Itoa(n)
	}
	return t.cat("[", t.joinedBy(l, ", "), "]")
}

// written charges what far.put keeps of n numbers.
func (t *Thread) written(g *grid, n int) {
	if f := g.far; f != nil {
		if t.charge(40 * n); f.lent {
			t.charge(40 * len(f.over))
			t.step(len(f.over) / 8)
			f.over, f.lent = maps.Clone(f.over), false
		}
	}
}

func (t *Thread) fill(v, from *grid, torch bool) {
	if s := t.joint(v.shape, from.shape, torch); !slices.Equal(s, v.shape) {
		if torch {
			t.raise(RuntimeError, "shape mismatch: value tensor of shape %s cannot be broadcast to indexing result of shape %s", t.listText(from.shape), t.listText(v.shape))
		}
		t.raise(ValueError, "could not broadcast input array from shape %s into shape %s", t.shapeText(from.shape), t.shapeText(v.shape))
	}
	w := t.widened(t.still(from), v.shape)
	if v.size() > held { // all of a large array, or nothing that anybody looks for
		if v.far != nil && v.size() == v.far.n {
			g := t.made(v.kind, v.shape, w.cost(), func(i int) float64 { return w.get(w.place(i)) }, w)
			f := v.far
			f.at, f.mean, f.sd, f.hi, f.lo, f.cost, f.over, f.lent, f.of = g.far.at, g.far.mean, g.far.sd, g.far.hi, g.far.lo, g.far.cost, nil, false, g.far.of
		}
		return
	}
	out := some[float64](t, v.size())[:0]
	cost := w.cost()
	w.each(func(j int) {
		out = push(t, out, fit(v.kind, w.get(j)))
		t.step(cost / 32)
	})
	t.written(v, len(out))
	i := 0
	v.each(func(j int) { v.put(j, out[i]); i++ })
	t.step(len(out) / 128)
}

func (t *Thread) nested(g *grid) Value {
	if len(g.shape) == 0 {
		return g.scalar(g.get(g.off))
	}
	if g.size() > held {
		t.raise(MemoryError, "")
	}
	l := t.values(g.shape[0])
	if len(g.shape) == 1 {
		t.charge(8 * len(l))
	}
	for i := range l {
		if at := g.off + i*g.step[0]; len(g.shape) == 1 {
			l[i] = g.scalar(g.get(at))
			t.step(g.cost() / 32)
		} else {
			l[i] = t.nested(g.part(at, g.shape[1:], g.step[1:]))
		}
	}
	return &List{l: l}
}

func init() {
	m := library("_num", nil)
	g := func(v Value) *grid { return base(v).(*grid) }
	flag := func(t *Thread, v Value) bool { return v != nil && t.truth(v) }
	name := func(t *Thread, v Value) string {
		if v == nil || v == None {
			return ""
		}
		return t.str(v)
	}
	axes := func(t *Thread, x *grid, v Value) []int {
		var l []int
		if v == nil || v == None {
			for i := range x.shape {
				l = push(t, l, i)
			}
			return l
		}
		if n := t.intOf(v); n != nil {
			v = NewTuple(n)
		}
		for _, k := range t.list(v) {
			i := int(t.index(k))
			if i < 0 {
				i += len(x.shape)
			}
			l = push(t, l, i)
		}
		return l
	}
	gridT.attr("shape", func(t *Thread, v Value) Value { return t.shapeValue(g(v).shape) })
	gridT.attr("kind", func(_ *Thread, v Value) Value { return g(v).kind })
	gridT.attr("size", func(_ *Thread, v Value) Value { return int64(g(v).size()) })
	gridT.attr("step", func(t *Thread, v Value) Value { return t.shapeValue(g(v).step) })
	gridT.attr("far", func(_ *Thread, v Value) Value { return g(v).far != nil })
	gridT.attr("base", func(_ *Thread, v Value) Value { // the same for all that show the same numbers
		x := g(v)
		var id *atomic.Int64
		switch {
		case x.own != nil:
			id = &x.own.id
		case x.far != nil:
			id = &x.far.id
		default:
			return int64(0)
		}
		if id.Load() == 0 {
			id.CompareAndSwap(0, gridIDs.Add(1))
		}
		return id.Load()
	})
	gridT.attr("flat", func(_ *Thread, v Value) Value { return g(v).flat() })
	m.set("held", int64(held))
	m.set("grid", gridT)
	m.fn("_unknown", "what", func(t *Thread, a []Value) Value { t.unknown(t.str(a[0])); return None })
	m.fn("_version", "name", func(t *Thread, a []Value) Value { // of what pip put there
		for _, dir := range t.sysPath() {
			l, _ := t.in.os.FS().ReadDir(dir)
			for _, x := range l {
				if v, ok := strings.CutPrefix(x.Name, t.cat(t.str(a[0]), "-")); ok && strings.HasSuffix(v, ".dist-info") {
					return strings.TrimSuffix(v, ".dist-info")
				}
			}
		}
		return None
	})
	m.fn("_cuda", "", func(t *Thread, _ []Value) Value { return NewTuple(t.in.CUDA, t.in.Driver) })
	m.fn("_cards", "", func(t *Thread, _ []Value) Value {
		var l []Value
		if t.in.Cards != nil {
			for _, c := range t.in.Cards() {
				l = t.push(l, NewTuple(c.Name, c.UUID, c.Serial, c.Bus, c.Total, c.Used, int64(c.Major), int64(c.Minor), int64(c.Units), int64(c.Temperature), int64(c.Draw), int64(c.Limit), int64(c.Load), int64(c.Clock),
					c.Kept, int64(c.Number), int64(c.Busy), int64(c.Hot), int64(c.MaxClock), int64(c.MemClock), int64(c.PCIe), c.Device, c.Sub, c.VBIOS, c.FP64, c.FP32, c.FP16, c.Rate, c.Host, c.Links, users(t, c.Users)))
			}
		}
		return NewList(l...)
	})
	m.fn("_hold", "l", func(t *Thread, a []Value) Value { // of (card, bytes, per cent, seconds)
		var l []shell.Grip
		now := t.in.Now()
		for _, v := range t.list(a[0]) {
			x := t.list(v)
			if len(x) == 4 && len(l) < 16 {
				g := shell.Grip{GPU: int(t.index(x[0])), MiB: int((t.index(x[1]) + 1<<20 - 1) >> 20), Load: int(min(100, max(0, t.index(x[2])))), From: now}
				g.Until = now.Add(time.Duration(min(1e5, max(0, t.float(x[3]))) * 1e9))
				l = push(t, l, g)
			}
		}
		if t.in.Hold != nil {
			t.in.Hold(t.in.os.Sh, l)
		}
		return None
	})
	m.fn("full", "shape, value, kind", func(t *Thread, a []Value) Value {
		kind := name(t, a[2])
		x := fit(kind, t.float(a[1]))
		s := t.shapeArg(a[0])
		if n := sizeOf(s); n > held {
			return &grid{kind: kind, shape: s, step: stepsOf(s), far: &far{at: func(int) float64 { return x }, n: n, cost: 1, mean: x, hi: x, lo: x}}
		}
		return t.made(kind, s, 1, func(int) float64 { return x })
	})
	m.fn("arange", "start, step, n, kind", func(t *Thread, a []Value) Value {
		x, d := t.float(a[0]), t.float(a[1])
		return t.made(name(t, a[3]), t.shapeArg(a[2]), 1, func(i int) float64 { return x + float64(i)*d })
	})
	m.fn("build", "value, kind=", func(t *Thread, a []Value) Value { return t.build(a[0], name(t, a[1])) })
	m.fn("cast", "a, kind=", func(t *Thread, a []Value) Value { return t.cast(g(a[0]), name(t, a[1])) })
	m.fn("binary", "op, a, b, kind, torch=", func(t *Thread, a []Value) Value {
		return t.gridOp(t.str(a[0]), g(a[1]), g(a[2]), t.str(a[3]), flag(t, a[4]))
	})
	m.fn("unary", "op, a, kind", func(t *Thread, a []Value) Value {
		f, x := gridFuncs[t.str(a[0])], g(a[1])
		if f == nil {
			t.raise(TypeError, "ufunc '%s' not supported", t.str(a[0]))
		}
		x = t.still(x)
		return t.made(t.str(a[2]), x.shape, x.cost()+1, func(i int) float64 { return f(x.get(x.place(i))) }, x)
	})
	m.fn("fold", "op, a, axes, keep, kind", func(t *Thread, a []Value) Value {
		x := g(a[1])
		return t.folded(t.str(a[0]), x, axes(t, x, a[2]), flag(t, a[3]), t.str(a[4]))
	})
	m.fn("cumulate", "op, a, axis, kind", func(t *Thread, a []Value) Value {
		x := g(a[1])
		mul, ax := t.str(a[0]) == "prod", axes(t, x, a[2])[0]
		out := t.cast(x, t.str(a[3]))
		if out.far != nil {
			return out
		}
		for i := range out.v {
			if d := out.step[ax]; i/d%out.shape[ax] > 0 {
				if mul {
					out.v[i] *= out.v[i-d]
				} else {
					out.v[i] += out.v[i-d]
				}
			}
		}
		return out
	})
	m.fn("matmul", "a, b, kind, torch=", func(t *Thread, a []Value) Value {
		return t.matmul(g(a[0]), g(a[1]), t.str(a[2]), flag(t, a[3]))
	})
	m.fn("get", "a, key, torch=", func(t *Thread, a []Value) Value { return t.gridItem(g(a[0]), a[1], nil, flag(t, a[2])) })
	m.fn("set", "a, key, value, torch=", func(t *Thread, a []Value) Value {
		t.gridItem(g(a[0]), a[1], g(a[2]), flag(t, a[3]))
		return None
	})
	m.fn("fill", "a, value, torch=", func(t *Thread, a []Value) Value { t.fill(g(a[0]), g(a[1]), flag(t, a[2])); return None })
	m.fn("reshape", "a, shape", func(t *Thread, a []Value) Value {
		x, s := g(a[0]), t.shapeArg(a[1])
		if !x.flat() {
			x = t.cast(x, "")
		}
		return x.part(x.off, s, stepsOf(s))
	})
	m.fn("permute", "a, axes", func(t *Thread, a []Value) Value {
		x := *g(a[0])
		l := axes(t, &x, a[1])
		s, d := some[int](t, len(l)), some[int](t, len(l))
		for i, k := range l {
			s[i], d[i] = x.shape[k], x.step[k]
		}
		x.shape, x.step = s, d
		return &x
	})
	m.fn("widen", "a, shape, torch=", func(t *Thread, a []Value) Value {
		x, s := g(a[0]), t.shapeArg(a[1])
		if j := t.joint(x.shape, s, flag(t, a[2])); !slices.Equal(j, s) {
			t.raise(ValueError, "operands could not be broadcast together with remapped shapes [original->remapped]: %s  and requested shape %s", t.shapeText(x.shape), t.shapeText(s))
		}
		return t.widened(x, s)
	})
	m.fn("join", "arrays, axis, kind", func(t *Thread, a []Value) Value {
		var l []*grid
		of := t.list(a[0])
		for i, v := range of {
			l = push(t, l, t.still(g(v)))
			of[i] = l[i]
		}
		ax := axes(t, l[0], a[1])[0]
		s := clone(t, l[0].shape)
		s[ax] = 0
		cost := 1
		for _, x := range l {
			s[ax] += x.shape[ax]
			cost = max(cost, x.cost())
		}
		step := stepsOf(s)
		return t.made(t.str(a[2]), s, cost+len(l), func(i int) float64 {
			k := i / step[ax] % s[ax]
			for _, x := range l {
				if k >= x.shape[ax] {
					k -= x.shape[ax]
					continue
				}
				at := x.off
				for d := range s {
					if d == ax {
						at += k * x.step[d]
					} else {
						at += i / step[d] % s[d] * x.step[d]
					}
				}
				return x.get(at)
			}
			return 0
		}, of...)
	})
	m.fn("where", "c, a, b, kind, torch=", func(t *Thread, a []Value) Value {
		c, x, y := g(a[0]), g(a[1]), g(a[2])
		s := t.joint(t.joint(c.shape, x.shape, flag(t, a[4])), y.shape, flag(t, a[4]))
		cc := c.cost() + x.cost() + y.cost()
		c, x, y = t.widened(t.still(c), s), t.widened(t.still(x), s), t.widened(t.still(y), s)
		return t.made(t.str(a[3]), s, cc, func(i int) float64 {
			if c.get(c.place(i)) != 0 {
				return x.get(x.place(i))
			}
			return y.get(y.place(i))
		}, c, x, y)
	})
	m.fn("sort", "a, axis, down=", func(t *Thread, a []Value) Value {
		x := t.cast(g(a[0]), "")
		if x.far != nil {
			return NewTuple(x, x)
		}
		ax, down := axes(t, x, a[1])[0], flag(t, a[2])
		where := t.newGrid("int64", x.shape)
		n, d := x.shape[ax], x.step[ax]
		vals, at := some[float64](t, n), some[int](t, n)
		for i := range x.v {
			if i/d%n != 0 {
				continue
			}
			for j := range n {
				vals[j], at[j] = x.v[i+j*d], j
			}
			slices.SortStableFunc(at, func(p, q int) int {
				t.pace()
				switch a, b := vals[p], vals[q]; {
				case a == b:
					return 0
				case a < b != down || math.IsNaN(b) && !math.IsNaN(a):
					return -1
				}
				return 1
			})
			for j, k := range at {
				x.v[i+j*d], where.v[i+j*d] = vals[k], float64(k)
			}
			t.step(n / 16)
		}
		return NewTuple(x, where)
	})
	m.fn("list", "a", func(t *Thread, a []Value) Value { return t.nested(g(a[0])) })
	m.fn("item", "a", func(_ *Thread, a []Value) Value { x := g(a[0]); return x.scalar(x.get(x.place(0))) })
	m.fn("bytes", "a", func(t *Thread, a []Value) Value {
		x := g(a[0])
		if x.size() > held {
			t.raise(MemoryError, "")
		}
		b, cost := t.zeros(8 * x.size())[:0], x.cost()
		x.each(func(i int) {
			b = appendNumber(b, x.kind, x.get(i))
			t.step(cost / 32)
		})
		return Bytes(t.copied(b))
	})
	m.fn("parse", "data, kind", func(t *Thread, a []Value) Value {
		b, kind := t.bytesOf(a[0]), t.str(a[1])
		n := len(appendNumber(nil, kind, 0))
		if len(b)%n != 0 {
			t.raise(ValueError, "buffer size must be a multiple of element size")
		}
		return t.made(kind, []int{len(b) / n}, 2, func(i int) float64 { return numberOf(kind, b[i*n:i*n+n]) }, &ByteArray{b: b})
	})
	m.fn("digits", "a", func(t *Thread, a []Value) Value { // the shortest texts that tell the numbers apart
		x, l := g(a[0]), &List{}
		size := 64
		if x.kind != "float64" {
			size = 32
		}
		if x.size() > held {
			t.raise(MemoryError, "")
		}
		x.each(func(i int) {
			v := x.get(i)
			t.charge(40)
			t.step(4 + x.cost()/32)
			switch {
			case math.IsNaN(v):
				l.l = t.push(l.l, "nan")
			case math.IsInf(v, 0):
				l.l = t.push(l.l, map[bool]string{true: "inf", false: "-inf"}[v > 0])
			default:
				s := strconv.FormatFloat(v, 'e', -1, size)
				for n := 0; x.kind == "float16" && n < 5; n++ {
					s = strconv.FormatFloat(v, 'e', n, 64)
					if w, _ := strconv.ParseFloat(s, 64); fit("float16", w) == v {
						m, e, _ := strings.Cut(s, "e")
						if strings.Contains(m, ".") {
							m = strings.TrimRight(strings.TrimRight(m, "0"), ".")
						}
						s = t.cat(m, "e", e)
						break
					}
				}
				l.l = t.push(l.l, s)
			}
		})
		return l
	})
	m.fn("solve", "a, b", func(t *Thread, a []Value) Value { x, _, _ := t.eliminated(g(a[0]), g(a[1])); return x })
	m.fn("det", "a", func(t *Thread, a []Value) Value {
		x := g(a[0])
		_, sign, size := t.eliminated(x, nil)
		return NewTuple(sign*libm.Exp(size), sign, size)
	})

	gen := func(v Value) *maker { return base(v).(*maker) }
	m.fn("twister", "seed", func(t *Thread, a []Value) Value {
		k := &maker{}
		if a[0] == None {
			var b [4]byte
			unix.Random(b[:])
			k.tw.init(binary.LittleEndian.Uint32(b[:]))
		} else {
			k.tw.init(uint32(t.index(a[0])))
		}
		return k
	})
	m.fn("pcg", "seed", func(t *Thread, a []Value) Value {
		if a[0] == None {
			var b [8]byte
			unix.Random(b[:])
			return newPCG(binary.LittleEndian.Uint64(b[:]))
		}
		return newPCG(uint64(t.index(a[0])))
	})
	m.fn("random", "gen, how, shape, a, b, kind", func(t *Thread, a []Value) Value {
		k, how, s, x, y, kind := gen(a[0]), t.str(a[1]), t.shapeArg(a[2]), t.float(a[3]), t.float(a[4]), t.str(a[5])
		n := sizeOf(s)
		if n > held {
			seed := k.u64()
			f := &far{n: n, cost: 2}
			switch how {
			case "normal", "tnormal":
				f.mean, f.sd = x, y
				w := y * math.Sqrt(2*libm.Log(float64(n)))
				f.lo, f.hi = x-w, x+w
				f.at = func(i int) float64 { return fit(kind, x+y*normalAt(seed, i)) }
			case "int":
				f.mean, f.sd, f.lo, f.hi = (x+y-1)/2, (y-x)/math.Sqrt(12), x, y-1
				f.at = func(i int) float64 { return x + math.Floor(uniformAt(seed, i)*(y-x)) }
			default:
				f.mean, f.sd, f.lo, f.hi = (x+y)/2, (y-x)/math.Sqrt(12), x, y-(y-x)/float64(n)
				f.at = func(i int) float64 { return fit(kind, x+uniformAt(seed, i)*(y-x)) }
			}
			return &grid{kind: kind, shape: s, step: stepsOf(s), far: f}
		}
		out := t.newGrid(kind, s)
		k.draw(out.v, how, x, y)
		for i := range out.v {
			out.v[i] = fit(kind, out.v[i])
		}
		return out
	})
}

// draw fills v as numpy or torch would after the same seed.
func (m *maker) draw(v []float64, how string, x, y float64) {
	switch how {
	case "uniform":
		for i := range v {
			v[i] = x + (y-x)*m.float()
		}
	case "tuniform": // torch's, of 24 bits
		for i := range v {
			v[i] = x + (y-x)*float64(m.u32()&(1<<24-1))/(1<<24)
		}
	case "int":
		m.ints(v, x, uint64(y-x)-1)
	case "tint":
		for i := range v {
			v[i] = x + float64(uint64(m.u32())%max(uint64(y-x), 1))
		}
	case "normal":
		for i := range v {
			v[i] = x + y*m.normal()
		}
	case "tnormal":
		if len(v) >= 16 {
			m.draw(v, "tuniform", 0, 1)
			sixteen := func(v []float64) {
				for j := range 8 {
					r, a := math.Sqrt(-2*libm.Log(1-v[j])), 2*math.Pi*v[j+8]
					v[j], v[j+8] = r*libm.Cos(a)*y+x, r*libm.Sin(a)*y+x
				}
			}
			for i := 0; i+16 <= len(v); i += 16 {
				sixteen(v[i:])
			}
			if len(v)%16 != 0 {
				last := v[len(v)-16:]
				m.draw(last, "tuniform", 0, 1)
				sixteen(last)
			}
			return
		}
		for i := range v {
			if m.has {
				v[i], m.has = x+y*m.gauss, false
				continue
			}
			u := func() float64 { return float64(m.u64()&(1<<53-1)) / (1 << 53) }
			a := 2 * math.Pi * u()
			r := math.Sqrt(-2 * math.Log1p(-u()))
			m.gauss, m.has = r*libm.Sin(a), true
			v[i] = x + y*r*libm.Cos(a)
		}
	}
}

func (m *maker) ints(v []float64, x float64, most uint64) {
	mask := uint64(1)<<bits.Len64(most) - 1
	for i := range v {
		var n uint64
		switch {
		case most == 0:
		case m.pcg && most < 1<<32-1: // as Lemire has it
			for k := most + 1; ; {
				p := uint64(m.u32()) * k
				if n = p >> 32; uint64(uint32(p)) >= k || uint64(uint32(p)) >= (1<<32-1-most)%k {
					break
				}
			}
		case most < 1<<32:
			for n = uint64(m.u32()) & mask; n > most; n = uint64(m.u32()) & mask {
			}
		default:
			for n = m.u64() & mask; n > most; n = m.u64() & mask {
			}
		}
		v[i] = x + float64(n)
	}
}

// normal is the polar method, two at a time, of numpy.random.randn.
// layers are those that numpy cuts the normal distribution into, after Marsaglia and Tsang.
var layers = sync.OnceValue(func() (l struct {
	k    [256]uint64
	w, f [256]float64
}) {
	const area, all = 0.00492867323399, 1 << 52
	x1 := normalEnd
	l.w[255], l.f[255] = x1/all, libm.Exp(-x1*x1/2)
	l.k[0], l.w[0], l.f[0] = uint64(x1*l.f[255]/area*all), area/l.f[255]/all, 1
	for i := 254; i > 0; i-- {
		x := math.Sqrt(-2 * libm.Log(area/x1+l.f[i+1]))
		l.k[i+1], l.w[i], l.f[i] = uint64(x/x1*all), x/all, libm.Exp(-x*x/2)
		x1 = x
	}
	return l
})

const normalEnd = 3.6541528853610088

func (m *maker) layered() float64 {
	l := layers()
	for {
		r := m.u64()
		i, n := r&0xff, r>>9&(1<<52-1)
		x := float64(n) * l.w[i]
		if r>>8&1 != 0 {
			x = -x
		}
		if n < l.k[i] {
			return x
		}
		if i != 0 {
			if (l.f[i-1]-l.f[i])*m.float()+l.f[i] < libm.Exp(-x*x/2) {
				return x
			}
			continue
		}
		for {
			x, y := -math.Log1p(-m.float())/normalEnd, -math.Log1p(-m.float())
			if y+y > x*x {
				if n>>8&1 != 0 {
					return -normalEnd - x
				}
				return normalEnd + x
			}
		}
	}
}

func (m *maker) normal() float64 {
	if m.pcg {
		return m.layered()
	}
	if m.next1 {
		m.next1 = false
		return m.gauss
	}
	for {
		a, b := 2*m.float()-1, 2*m.float()-1
		if r := a*a + b*b; r < 1 && r != 0 {
			f := math.Sqrt(-2 * libm.Log(r) / r)
			m.gauss, m.next1 = f*a, true
			return f * b
		}
	}
}

func appendNumber(b []byte, kind string, x float64) []byte {
	le := binary.LittleEndian
	switch kind {
	case "float64":
		return le.AppendUint64(b, math.Float64bits(x))
	case "float32":
		return le.AppendUint32(b, math.Float32bits(float32(x)))
	case "float16", "int16", "uint16", "bfloat16":
		return le.AppendUint16(b, uint16(int64(x)))
	case "int32", "uint32":
		return le.AppendUint32(b, uint32(int64(x)))
	case "bool", "int8", "uint8":
		return append(b, byte(int64(x)))
	}
	return le.AppendUint64(b, uint64(int64(x)))
}

func numberOf(kind string, b []byte) float64 {
	le := binary.LittleEndian
	switch kind {
	case "float64":
		return math.Float64frombits(le.Uint64(b))
	case "float32":
		return float64(math.Float32frombits(le.Uint32(b)))
	case "float16", "int16", "bfloat16":
		return float64(int16(le.Uint16(b)))
	case "uint16":
		return float64(le.Uint16(b))
	case "int32":
		return float64(int32(le.Uint32(b)))
	case "uint32":
		return float64(le.Uint32(b))
	case "bool", "uint8":
		return float64(b[0])
	case "int8":
		return float64(int8(b[0]))
	}
	return float64(int64(le.Uint64(b)))
}

// eliminated solves a·x = b, and gives the sign of the determinant of a and the logarithm of its size.
func (t *Thread) eliminated(a, b *grid) (x *grid, sign, size float64) {
	n := 0
	if len(a.shape) == 2 {
		n = a.shape[0]
	}
	if n == 0 || a.shape[1] != n {
		t.throw(newExc(t.linAlgError(), t.sprintf("Last 2 dimensions of the array must be square")))
	}
	if n > 512 {
		t.raise(MemoryError, "")
	}
	m := t.cast(a, "float64")
	k := 0
	var out *grid
	if b != nil {
		out = t.cast(b, "float64")
		if k = 1; len(b.shape) > 1 {
			k = b.shape[1]
		}
	}
	sign = 1
	for c := range n {
		p := c
		for r := c + 1; r < n; r++ {
			if math.Abs(m.v[r*n+c]) > math.Abs(m.v[p*n+c]) {
				p = r
			}
		}
		if m.v[p*n+c] == 0 {
			if b == nil {
				return nil, 0, math.Inf(-1)
			}
			t.throw(newExc(t.linAlgError(), "Singular matrix"))
		}
		if p != c {
			sign = -sign
			for j := range n {
				m.v[p*n+j], m.v[c*n+j] = m.v[c*n+j], m.v[p*n+j]
			}
			for j := range k {
				out.v[p*k+j], out.v[c*k+j] = out.v[c*k+j], out.v[p*k+j]
			}
		}
		if m.v[c*n+c] < 0 {
			sign = -sign
		}
		size += libm.Log(math.Abs(m.v[c*n+c]))
		for r := range n {
			if r <= c && (r == c || b == nil) {
				continue
			}
			f := m.v[r*n+c] / m.v[c*n+c]
			if f == 0 || r < c {
				continue
			}
			for j := c; j < n; j++ {
				m.v[r*n+j] -= float64(f * m.v[c*n+j])
			}
			for j := range k {
				out.v[r*k+j] -= float64(f * out.v[c*k+j])
			}
		}
		t.step(n * n / 128)
	}
	for r := n - 1; b != nil && r >= 0; r-- {
		t.step(n * k / 128)
		for j := range k {
			x := out.v[r*k+j]
			for c := r + 1; c < n; c++ {
				x -= float64(m.v[r*n+c] * out.v[c*k+j])
			}
			out.v[r*k+j] = x / m.v[r*n+r]
		}
	}
	return out, sign, size
}

func (t *Thread) linAlgError() *Type {
	c, _ := t.getattr(t.module("numpy.linalg"), "LinAlgError").(*Type)
	return c
}

func users(t *Thread, l []User) Value {
	var out []Value
	for _, u := range l {
		out = t.push(out, NewTuple(int64(u.PID), int64(u.MiB), u.Name))
	}
	return NewList(out...)
}
