package py

import (
	"math"
	"math/big"
	"math/bits"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/the-it-dept/honeypot/internal/cmds/core/libm"
)

func formatInt(n int64) string { return strconv.FormatInt(n, 10) }

// Results of int arithmetic may have so many bits: more would take Go a long time in which nothing can stop it.
const (
	maxBits  = 1 << 22
	maxShift = 8 * maxOne
)

func toBig(v Value) *big.Int {
	switch x := v.(type) {
	case int64:
		return big.NewInt(x)
	case *big.Int:
		return x
	case bool:
		if x {
			return big.NewInt(1)
		}
		return new(big.Int)
	}
	return nil
}

// rank orders the kinds of numbers: 1 int, 2 float, 3 complex, 0 not a number.
func rank(v Value) int {
	switch v.(type) {
	case int64, *big.Int, bool:
		return 1
	case float64:
		return 2
	case complex128:
		return 3
	}
	return 0
}

func (t *Thread) floatOf(v Value) float64 {
	switch x := v.(type) {
	case int64:
		return float64(x)
	case float64:
		return x
	case bool:
		if x {
			return 1
		}
		return 0
	case *big.Int:
		f := math.Inf(1)
		if x.BitLen() <= 1024 {
			f, _ = new(big.Float).SetInt(x).Float64()
		}
		if math.IsInf(f, 0) {
			t.raise(OverflowError, "int too large to convert to float")
		}
		return f
	}
	return 0
}

// float is what functions that want a float make of v.
func (t *Thread) float(v Value) float64 {
	if rank(v) == 1 || rank(v) == 2 {
		return t.floatOf(v)
	}
	b := base(v)
	if r := rank(b); r == 1 || r == 2 {
		return t.floatOf(b)
	}
	if f := t.special(v, "__float__"); f != nil {
		if r, ok := base(t.callSpecial(f, v)).(float64); ok {
			return r
		}
		t.raise(TypeError, "%s.__float__ returned non-float (type %s)", t.typeName(v), t.typeName(v))
	}
	if n := t.intOf(v); n != nil {
		return t.floatOf(n)
	}
	t.raise(TypeError, "must be real number, not %s", t.typeName(v))
	return 0
}

func complexOf(t *Thread, v Value) complex128 {
	if c, ok := v.(complex128); ok {
		return c
	}
	return complex(t.floatOf(v), 0)
}

// native does arithmetic on what Go knows.
func (t *Thread) native(op int, a, b Value) Value {
	if x, ok := a.(int64); ok {
		if y, ok := b.(int64); ok {
			if r := t.small(op, x, y); r != nil {
				return r
			}
			return t.big(op, big.NewInt(x), big.NewInt(y))
		}
	}
	if x, ok := a.(float64); ok {
		if y, ok := b.(float64); ok {
			return t.floatOp(op, x, y)
		}
	}
	if x, ok := a.(operand); ok {
		if r := x.operate(t, op, a, b); r != NotImplemented {
			return r
		}
	}
	if y, ok := b.(operand); ok {
		return y.operate(t, op, a, b)
	}
	ra, rb := rank(a), rank(b)
	if ra > 0 && rb > 0 {
		switch max(ra, rb) {
		case 1:
			if x, ok := a.(bool); ok {
				if y, ok := b.(bool); ok {
					switch op {
					case opAnd:
						return x && y
					case opOr:
						return x || y
					case opXor:
						return x != y
					}
				}
			}
			return t.big(op, toBig(a), toBig(b))
		case 2:
			return t.floatOp(op, t.floatOf(a), t.floatOf(b))
		}
		return t.complexOp(op, complexOf(t, a), complexOf(t, b))
	}
	switch op {
	case opAdd:
		return t.concat(a, b)
	case opMul:
		if n := t.repeatBy(b); n != nil {
			return t.repeat(a, n)
		}
		if n := t.repeatBy(a); n != nil {
			return t.repeat(b, n)
		}
	case opMod:
		switch x := a.(type) {
		case string:
			return t.percent(x, b)
		case Bytes:
			return Bytes(t.percentBytes(string(x), b))
		case *ByteArray:
			return &ByteArray{b: t.octets(t.percentBytes(t.copied(x.b), b))}
		}
	case opOr, opAnd, opSub, opXor:
		return t.setOp(op, a, b)
	}
	return NotImplemented
}

func (t *Thread) small(op int, x, y int64) Value {
	switch op {
	case opAdd:
		if r := x + y; (r > x) == (y > 0) {
			return r
		}
	case opSub:
		if r := x - y; (r < x) == (y > 0) {
			return r
		}
	case opMul:
		if x == 0 || y == 0 {
			return int64(0)
		}
		if r := x * y; r/y == x && (x != -1 || y != math.MinInt64) && (y != -1 || x != math.MinInt64) {
			return r
		}
	case opFloorDiv, opMod:
		if y == 0 {
			t.raise(ZeroDivisionError, "%s", divZero(op))
		}
		if y == -1 {
			if op == opMod {
				return int64(0)
			}
			if x == math.MinInt64 {
				return nil
			}
			return -x
		}
		q, r := x/y, x%y
		if r != 0 && (r < 0) != (y < 0) {
			q, r = q-1, r+y
		}
		if op == opMod {
			return r
		}
		return q
	case opDiv:
		if y == 0 {
			t.raise(ZeroDivisionError, "division by zero")
		}
		const exact = 1 << 53
		if x < exact && x > -exact && y < exact && y > -exact {
			return float64(x) / float64(y)
		}
	case opPow:
		if y < 0 {
			if x == 0 {
				t.raise(ZeroDivisionError, "0.0 cannot be raised to a negative power")
			}
			return libm.Pow(float64(x), float64(y))
		}
		r, p := int64(1), x
		for n := y; n > 0; n >>= 1 {
			if n&1 != 0 {
				hi, lo := bits.Mul64(abs64(r), abs64(p))
				if hi != 0 || lo > math.MaxInt64 {
					return nil
				}
				r *= p
			}
			if n > 1 {
				hi, lo := bits.Mul64(abs64(p), abs64(p))
				if hi != 0 || lo > math.MaxInt64 {
					return nil
				}
				p *= p
			}
		}
		return r
	case opAnd:
		return x & y
	case opOr:
		return x | y
	case opXor:
		return x ^ y
	case opLsh:
		if y >= 0 && y < 63 && (x<<y)>>y == x {
			return x << y
		}
	case opRsh:
		if y >= 0 {
			return x >> min(y, 63)
		}
	case opMatmul:
		return NotImplemented
	}
	return nil
}

func abs64(n int64) uint64 {
	if n < 0 {
		return -uint64(n)
	}
	return uint64(n)
}

func (t *Thread) fits(n int) {
	if n > maxBits {
		t.raise(MemoryError, "")
	}
	t.charge(n / 8)
	t.step(n / 256)
}

func (t *Thread) big(op int, x, y *big.Int) Value {
	size := max(x.BitLen(), y.BitLen())
	switch op {
	case opAdd:
		return norm(t.bits(size+1).Add(x, y))
	case opSub:
		return norm(t.bits(size+1).Sub(x, y))
	case opMul:
		t.step(int(min(int64(x.BitLen())*int64(y.BitLen())>>16, 1<<16)))
		return norm(t.mul(x, y))
	case opFloorDiv, opMod:
		if y.Sign() == 0 {
			t.raise(ZeroDivisionError, "%s", divZero(op))
		}
		if x.BitLen() >= y.BitLen() {
			t.fits(x.BitLen())
		}
		t.charge(size / 8)
		r, m := new(big.Int), new(big.Int)
		r.QuoRem(x, y, m)
		if m.Sign() != 0 && m.Sign() != y.Sign() {
			r.Sub(r, big.NewInt(1))
			m.Add(m, y)
		}
		if op == opMod {
			return norm(m)
		}
		return norm(r)
	case opDiv:
		if y.Sign() == 0 {
			t.raise(ZeroDivisionError, "division by zero")
		}
		if x.Sign() == 0 {
			return 0.0
		}
		f := t.ratio(x, y)
		if math.IsInf(f, 0) {
			t.raise(OverflowError, "integer division result too large for a float")
		}
		return f
	case opPow:
		if y.Sign() < 0 {
			if x.Sign() == 0 {
				t.raise(ZeroDivisionError, "0.0 cannot be raised to a negative power")
			}
			return t.floatOp(opPow, t.floatOf(norm(x)), t.floatOf(norm(y)))
		}
		if x.BitLen() <= 1 {
			if x.Sign() == 0 && y.Sign() > 0 {
				return int64(0)
			}
			if x.Sign() < 0 && y.Bit(0) == 1 {
				return int64(-1)
			}
			return int64(1)
		}
		if !y.IsInt64() || y.Int64() > maxShift {
			t.raise(MemoryError, "")
		}
		n := y.Int64()
		if x.Sign() > 0 && x.TrailingZeroBits() == uint(x.BitLen()-1) {
			n *= int64(x.BitLen() - 1)
			t.shift(n)
			return norm(new(big.Int).Lsh(big.NewInt(1), uint(n)))
		}
		t.fits(int(min(n*int64(x.BitLen()), maxBits+1)))
		return norm(new(big.Int).Exp(x, y, nil))
	case opAnd:
		return norm(t.bits(size).And(x, y))
	case opOr:
		return norm(t.bits(size).Or(x, y))
	case opXor:
		return norm(t.bits(size).Xor(x, y))
	case opLsh, opRsh:
		if y.Sign() < 0 {
			t.raise(ValueError, "negative shift count")
		}
		if op == opRsh {
			if !y.IsInt64() || y.Int64() > int64(x.BitLen()) {
				if x.Sign() < 0 {
					return int64(-1)
				}
				return int64(0)
			}
			return norm(t.bits(x.BitLen()).Rsh(x, uint(y.Int64())))
		}
		if x.Sign() == 0 {
			return int64(0)
		}
		if !y.IsInt64() {
			t.raise(OverflowError, "too many digits in integer")
		}
		t.shift(min(y.Int64(), maxShift+1) + int64(x.BitLen()))
		return norm(new(big.Int).Lsh(x, uint(y.Int64())))
	}
	return NotImplemented
}

func divZero(op int) string {
	if op == opMod {
		return "integer modulo by zero"
	}
	return "integer division or modulo by zero"
}

func (t *Thread) shift(n int64) {
	if n > maxShift {
		t.raise(MemoryError, "")
	}
	t.sized(int(n / 8))
}

func (t *Thread) floatOp(op int, x, y float64) Value {
	switch op {
	case opAdd:
		return x + y
	case opSub:
		return x - y
	case opMul:
		return x * y
	case opDiv:
		if y == 0 {
			t.raise(ZeroDivisionError, "float division by zero")
		}
		return x / y
	case opFloorDiv:
		if y == 0 {
			t.raise(ZeroDivisionError, "float floor division by zero")
		}
		q, _ := floatDivmod(x, y)
		return q
	case opMod:
		if y == 0 {
			t.raise(ZeroDivisionError, "float modulo")
		}
		_, r := floatDivmod(x, y)
		return r
	case opPow:
		if x == 0 && y < 0 {
			t.raise(ZeroDivisionError, "0.0 cannot be raised to a negative power")
		}
		if x < 0 && y != math.Trunc(y) && !math.IsInf(x, 0) && !math.IsInf(y, 0) {
			return t.complexOp(opPow, complex(x, 0), complex(y, 0))
		}
		r := libm.Pow(x, y)
		if math.IsInf(r, 0) && !math.IsInf(x, 0) && !math.IsInf(y, 0) {
			t.throw(newExc(OverflowError, int64(34), "Numerical result out of range"))
		}
		return r
	}
	return NotImplemented
}

func floatDivmod(x, y float64) (float64, float64) {
	r := math.Mod(x, y)
	q := (x - r) / y
	if r != 0 {
		if (r < 0) != (y < 0) {
			r += y
			q--
		}
	} else {
		r = math.Copysign(0, y)
	}
	if q != 0 {
		f := math.Floor(q)
		if q-f > 0.5 {
			f++
		}
		q = f
	} else {
		q = math.Copysign(0, x/y)
	}
	return q, r
}

func (t *Thread) complexOp(op int, x, y complex128) Value {
	switch op {
	case opAdd:
		return x + y
	case opSub:
		return x - y
	case opMul:
		return x * y
	case opDiv:
		if y == 0 {
			t.raise(ZeroDivisionError, "complex division by zero")
		}
		return x / y
	case opPow:
		if x == 0 {
			if real(y) < 0 || imag(y) != 0 {
				t.raise(ZeroDivisionError, "0.0 to a negative or complex power")
			}
			if y == 0 {
				return complex(1, 0)
			}
			return complex(0, 0)
		}
		if n := real(y); imag(y) == 0 && n == math.Trunc(n) && math.Abs(n) <= 100 {
			r, p := complex(1, 0), x
			for k := int(math.Abs(n)); k > 0; k >>= 1 {
				if k&1 != 0 {
					r *= p
				}
				p *= p
			}
			if n < 0 {
				return 1 / r
			}
			return r
		}
		return cpow(x, y)
	}
	return NotImplemented
}

func cpow(a, b complex128) complex128 {
	v, at := libm.Hypot(real(a), imag(a)), libm.Atan2(imag(a), real(a))
	l := libm.Pow(v, real(b))
	ph := at * real(b)
	if imag(b) != 0 {
		l /= libm.Exp(at * imag(b))
		ph += imag(b) * libm.Log(v)
	}
	return complex(l*libm.Cos(ph), l*libm.Sin(ph))
}

// numCompare compares numbers of all kinds, exactly.
func numCompare(op int, a, b Value) Value {
	ra, rb := rank(a), rank(b)
	if ra == 0 || rb == 0 {
		return NotImplemented
	}
	if ra == 3 || rb == 3 {
		if op != cmpEQ && op != cmpNE {
			return NotImplemented
		}
		part := func(v Value) (Value, float64) {
			if c, ok := v.(complex128); ok {
				return real(c), imag(c)
			}
			return v, 0
		}
		x, xi := part(a)
		y, yi := part(b)
		return (xi == yi && numCompare(cmpEQ, x, y) == true) == (op == cmpEQ)
	}
	if ra == 1 && rb == 1 {
		return ordered(op, toBig(a).Cmp(toBig(b)))
	}
	x, okx := a.(float64)
	y, oky := b.(float64)
	if okx && oky {
		switch op {
		case cmpLT:
			return x < y
		case cmpLE:
			return x <= y
		case cmpEQ:
			return x == y
		case cmpNE:
			return x != y
		case cmpGT:
			return x > y
		}
		return x >= y
	}
	if okx {
		return numCompare(swapped[op], b, a)
	}
	switch {
	case math.IsNaN(y):
		return op == cmpNE
	case math.IsInf(y, 1):
		return ordered(op, -1)
	case math.IsInf(y, -1):
		return ordered(op, 1)
	}
	if n, ok := a.(int64); ok && n < 1<<53 && n > -1<<53 {
		return numCompare(op, float64(n), y)
	}
	n := toBig(a)
	if n.BitLen() > 1024 { // more than any float
		return ordered(op, n.Sign())
	}
	return ordered(op, new(big.Float).SetInt(n).Cmp(new(big.Float).SetFloat64(y)))
}

func (t *Thread) unary(v Value, name, sign string) Value {
	if f := t.special(v, name); f != nil {
		return t.callSpecial(f, v)
	}
	t.raise(TypeError, "bad operand type for unary %s: '%s'", sign, t.typeName(v))
	return nil
}

func (t *Thread) negate(v Value) Value {
	switch x := v.(type) {
	case int64:
		if x != math.MinInt64 {
			return -x
		}
		return new(big.Int).Neg(big.NewInt(x))
	case float64:
		return -x
	case *big.Int:
		return norm(t.bits(x.BitLen()).Neg(x))
	case bool:
		return -t.index(x)
	case complex128:
		return -x
	case operand:
		return t.binop(opMul, x, int64(-1))
	}
	return t.unary(v, "__neg__", "-")
}

func (t *Thread) positive(v Value) Value {
	switch x := v.(type) {
	case int64, float64, *big.Int, complex128:
		return x
	case bool:
		return t.index(x)
	}
	return t.unary(v, "__pos__", "+")
}

func (t *Thread) invert(v Value) Value {
	switch x := v.(type) {
	case int64:
		return ^x
	case bool:
		return ^t.index(x)
	case *big.Int:
		return norm(t.bits(x.BitLen()).Not(x))
	}
	return t.unary(v, "__invert__", "~")
}

// floatRepr is the shortest text that gives f back.
func floatRepr(f float64) string {
	switch {
	case math.IsNaN(f):
		return "nan"
	case math.IsInf(f, 1):
		return "inf"
	case math.IsInf(f, -1):
		return "-inf"
	}
	s := strconv.FormatFloat(f, 'e', -1, 64)
	e, _ := strconv.Atoi(s[strings.IndexByte(s, 'e')+1:])
	if e < -4 || e >= 16 {
		return s
	}
	if s = strconv.FormatFloat(f, 'f', -1, 64); !strings.Contains(s, ".") {
		s += ".0"
	}
	return s
}

func complexRepr(c complex128) string {
	part := func(f float64) string { return strings.TrimSuffix(floatRepr(f), ".0") }
	im := part(imag(c)) + "j"
	if real(c) == 0 && !math.Signbit(real(c)) {
		return im
	}
	if im[0] != '-' {
		im = "+" + im
	}
	return "(" + part(real(c)) + im + ")"
}

const maxDigits = 4300

func (t *Thread) bigText(n *big.Int) string {
	if lim := t.in.digits; lim > 0 && n.BitLen() > maxDigits*10/3 {
		s := ""
		if n.BitLen()/4 < lim {
			s = t.digits(n, 10)
		}
		if s == "" || len(strings.TrimPrefix(s, "-")) > lim {
			t.raise(ValueError, "Exceeds the limit (%d digits) for integer string conversion; use sys.set_int_max_str_digits() to increase the limit", lim)
		}
		return s
	}
	return t.digits(n, 10)
}

// parseInt reads what int(s, base) does. It returns nil when it cannot.
func (t *Thread) parseInt(s string, radix int) Value {
	s = trimSpace(s)
	neg := false
	if s != "" && (s[0] == '-' || s[0] == '+') {
		neg = s[0] == '-'
		s = s[1:]
	}
	if len(s) > 1 && s[0] == '0' {
		b := map[byte]int{'x': 16, 'X': 16, 'o': 8, 'O': 8, 'b': 2, 'B': 2}[s[1]]
		if b != 0 && (radix == 0 || radix == b) {
			radix, s = b, strings.TrimPrefix(s[2:], "_")
		} else if radix == 0 && strings.Trim(s, "0_") != "" {
			return nil
		}
	}
	if radix == 0 {
		radix = 10
	}
	if strings.Contains(s, "_") {
		if s[0] == '_' || s[len(s)-1] == '_' || strings.Contains(s, "__") {
			return nil
		}
		s = t.replaced(s, "_", "", -1)
	}
	if !isASCII(s) {
		s = t.mapped(s, func(r rune) rune {
			if d := digitOf(r); d >= 0 {
				return rune('0' + d)
			}
			return r
		})
	}
	if s == "" || s[0] == '-' || s[0] == '+' {
		return nil
	}
	if n, err := strconv.ParseInt(s, radix, 64); err == nil {
		if neg {
			n = -n
		}
		return n
	}
	if lim := t.in.digits; lim > 0 && len(s) > lim && radix&(radix-1) != 0 {
		t.raise(ValueError, "Exceeds the limit (%d digits) for integer string conversion: value has %d digits; use sys.set_int_max_str_digits() to increase the limit", lim, len(s))
	}
	n := t.number(s, radix)
	if n == nil {
		return nil
	}
	if neg {
		n.Neg(n)
	}
	return norm(n)
}

// digitOf is the value of a decimal digit of any script, or -1.
func digitOf(r rune) int {
	if r >= '0' && r <= '9' {
		return int(r - '0')
	}
	if r < 128 || !unicode.Is(unicode.Nd, r) {
		return -1
	}
	n := 0
	for unicode.Is(unicode.Nd, r-1) && n < 9 {
		r--
		n++
	}
	return n
}

func isSpace(r rune) bool { return unicode.IsSpace(r) || r >= 0x1c && r <= 0x1f }

func trimSpace(s string) string { return strings.TrimFunc(s, isSpace) }

func (t *Thread) parseFloat(s string) (float64, bool) {
	s = trimSpace(s)
	l := strings.TrimLeft(s, "+-")
	if len(l) <= len("infinity") {
		l = t.changed(l, strings.ToLower)
	}
	switch {
	case l == "inf" || l == "infinity" || l == "nan":
	case l == "" || l[0] != '.' && (l[0] < '0' || l[0] > '9') || strings.ContainsAny(l, "xXpP"):
		return 0, false
	}
	if strings.Contains(s, "_") {
		for i := range len(s) {
			if s[i] == '_' && (i == 0 || i == len(s)-1 || !digit(s[i-1]) || !digit(s[i+1])) {
				return 0, false
			}
		}
		s = t.replaced(s, "_", "", -1)
	}
	t.step(len(s) / 64)
	f, err := strconv.ParseFloat(s, 64)
	if err != nil && !math.IsInf(f, 0) {
		return 0, false
	}
	return f, true
}

// toFloat is float(v).
func (t *Thread) toFloat(v Value) float64 {
	b := base(v)
	s, ok := b.(string)
	if !ok {
		switch b.(type) {
		case Bytes, *ByteArray:
			s, ok = t.copied(t.bytesOf(b)), true
		}
	}
	if ok {
		f, ok := t.parseFloat(s)
		if !ok {
			t.raise(ValueError, "could not convert string to float: %s", t.repr(v))
		}
		return f
	}
	if rank(b) == 0 && t.special(v, "__float__") == nil && t.special(v, "__index__") == nil {
		t.raise(TypeError, "float() argument must be a string or a real number, not '%s'", t.typeName(v))
	}
	return t.float(v)
}

// toInt is int(v).
func (t *Thread) toInt(v Value) Value {
	switch x := base(v).(type) {
	case int64, *big.Int:
		if o, ok := v.(*Object); !ok || o.cls.find("__int__") == intT.find("__int__") {
			return x
		}
	case bool:
		return t.index(x)
	case float64:
		return t.truncate(x)
	case string:
		if n := t.parseInt(x, 10); n != nil {
			return n
		}
		t.raise(ValueError, "invalid literal for int() with base 10: %s", t.repr(x))
	case Bytes, *ByteArray:
		s := t.copied(t.bytesOf(x))
		if n := t.parseInt(s, 10); n != nil {
			return n
		}
		t.raise(ValueError, "invalid literal for int() with base 10: %s", t.repr(Bytes(s)))
	}
	for _, name := range []string{"__int__", "__index__", "__trunc__"} {
		if f := t.special(v, name); f != nil {
			r := base(t.callSpecial(f, v))
			if b, ok := r.(bool); ok {
				return t.index(b)
			}
			if rank(r) != 1 {
				t.raise(TypeError, "%s returned non-int (type %s)", name, t.typeName(r))
			}
			return r
		}
	}
	t.raise(TypeError, "int() argument must be a string, a bytes-like object or a real number, not '%s'", t.typeName(v))
	return nil
}

func (t *Thread) truncate(f float64) Value {
	switch {
	case math.IsNaN(f):
		t.raise(ValueError, "cannot convert float NaN to integer")
	case math.IsInf(f, 0):
		t.raise(OverflowError, "cannot convert float infinity to integer")
	case math.Abs(f) < 1<<62:
		return int64(f)
	}
	n, _ := new(big.Float).SetFloat64(math.Trunc(f)).Int(nil)
	return norm(n)
}

// roundTo rounds as round(f, n) does: correctly, halves to even.
func roundTo(f float64, n int) float64 {
	if math.IsNaN(f) || math.IsInf(f, 0) || n > 323 {
		return f
	}
	if n < -308 {
		return math.Copysign(0, f)
	}
	if n >= 0 {
		r, _ := strconv.ParseFloat(strconv.FormatFloat(f, 'f', n, 64), 64)
		return r
	}
	p := libm.Pow(10, float64(-n))
	return math.RoundToEven(f/p) * p
}

const hashMod = 1<<61 - 1

func hashFloat(f float64) int64 {
	switch {
	case math.IsInf(f, 1):
		return 314159
	case math.IsInf(f, -1):
		return -314159
	case math.IsNaN(f):
		return 0
	}
	m, e := math.Frexp(f)
	neg := m < 0
	m = math.Abs(m)
	x := uint64(0)
	for m != 0 {
		x = x<<28&hashMod | x>>(61-28)
		m *= 1 << 28
		e -= 28
		y := uint64(m)
		m -= float64(y)
		if x += y; x >= hashMod {
			x -= hashMod
		}
	}
	if e >= 0 {
		e %= 61
	} else {
		e = 60 - (-1-e)%61
	}
	x = x<<e&hashMod | x>>(61-e)
	r := int64(x)
	if neg {
		r = -r
	}
	if r == -1 {
		r = -2
	}
	return r
}

func hashInt(v Value) int64 {
	if n, ok := v.(int64); ok && n < hashMod && n > -hashMod {
		if n == -1 {
			return -2
		}
		return n
	}
	n := toBig(v)
	r := new(big.Int).Rem(n, big.NewInt(hashMod)).Int64()
	if r == -1 {
		r = -2
	}
	return r
}

func init() {
	c := intT
	c.make = func(t *Thread, a []Value, kw *Kw) Value {
		if len(a) > 3 {
			t.raise(TypeError, "int() takes at most 2 arguments (%d given)", len(a)-1)
		}
		by := kw.get("base")
		if len(a) == 3 {
			by = a[2]
		} else if kw.len() > 0 && by == nil {
			t.raise(TypeError, "'%s' is an invalid keyword argument for int()", kw.k[0])
		}
		if len(a) == 1 {
			if by != nil {
				t.raise(TypeError, "int() missing string argument")
			}
			return int64(0)
		}
		if by == nil {
			return t.toInt(a[1])
		}
		n := t.index(by)
		if n != 0 && (n < 2 || n > 36) {
			t.raise(ValueError, "int() base must be >= 2 and <= 36, or 0")
		}
		var s string
		switch x := base(a[1]).(type) {
		case string:
			s = x
		case Bytes, *ByteArray:
			s = t.copied(t.bytesOf(x))
		default:
			t.raise(TypeError, "int() can't convert non-string with explicit base")
		}
		if r := t.parseInt(s, int(n)); r != nil {
			return r
		}
		t.raise(ValueError, "invalid literal for int() with base %d: %s", n, t.repr(base(a[1])))
		return nil
	}
	self := func(_ *Thread, a []Value) Value { return a[0] }
	asInt := func(t *Thread, a []Value) Value { return t.toInt(a[0]) }
	for _, s := range []string{"__int__", "__index__", "__trunc__", "__floor__", "__ceil__", "conjugate"} {
		c.def(s, "", asInt)
	}
	c.def("__float__", "", func(t *Thread, a []Value) Value { return t.floatOf(a[0]) })
	c.def("__pos__", "", func(t *Thread, a []Value) Value { return t.positive(a[0]) })
	c.def("__invert__", "", func(t *Thread, a []Value) Value { return t.invert(a[0]) })
	c.def("__round__", "ndigits=, /", func(t *Thread, a []Value) Value {
		if a[1] == nil || a[1] == None || t.index(a[1]) >= 0 {
			return t.toInt(a[0])
		}
		p := t.native(opPow, int64(10), -t.index(a[1]))
		half := t.native(opFloorDiv, p, int64(2))
		q := t.native(opFloorDiv, a[0], p)
		r := t.native(opMod, a[0], p)
		if c := numCompare(cmpGT, r, half); c == true || numCompare(cmpEQ, r, half) == true && t.truth(t.native(opMod, q, int64(2))) {
			q = t.native(opAdd, q, int64(1))
		}
		return t.native(opMul, q, p)
	})
	c.def("bit_length", "", func(_ *Thread, a []Value) Value { return int64(toBig(a[0]).BitLen()) })
	c.def("bit_count", "", func(_ *Thread, a []Value) Value {
		n := 0
		for _, w := range toBig(a[0]).Bits() {
			n += bits.OnesCount(uint(w))
		}
		return int64(n)
	})
	c.def("is_integer", "", func(*Thread, []Value) Value { return true })
	c.def("as_integer_ratio", "", func(t *Thread, a []Value) Value { return NewTuple(t.toInt(a[0]), int64(1)) })
	c.def("to_bytes", "length=, byteorder=, *, signed=", func(t *Thread, a []Value) Value {
		n, order := int64(1), "big"
		if a[1] != nil {
			n = t.index(a[1])
		}
		if a[2] != nil {
			order, _ = a[2].(string)
		}
		signed := a[3] != nil && t.truth(a[3])
		return Bytes(t.copied(t.intBytes(a[0], n, order, signed)))
	})
	c.class("from_bytes", "bytes, byteorder=, *, signed=", func(t *Thread, a []Value) Value {
		order := "big"
		if a[2] != nil {
			order, _ = a[2].(string)
		}
		var b []byte
		if l := base(a[1]); t.isBytes(l) {
			b = t.bytesOf(l)
		} else {
			b = t.bytesOf(t.call1(bytesT, a[1]))
		}
		v := t.fromBytes(b, order, a[3] != nil && t.truth(a[3]))
		if a[0] != Value(intT) {
			return t.call1(a[0], v)
		}
		return v
	})
	for name, f := range map[string]func(t *Thread, v Value) Value{
		"real":        func(t *Thread, v Value) Value { return t.toInt(v) },
		"numerator":   func(t *Thread, v Value) Value { return t.toInt(v) },
		"imag":        func(*Thread, Value) Value { return int64(0) },
		"denominator": func(*Thread, Value) Value { return int64(1) },
	} {
		c.attr(name, f)
	}
	arithmetic(intT, opAdd, opSub, opMul, opFloorDiv, opMod, opDiv, opPow, opAnd, opOr, opXor, opLsh, opRsh)
	divmods(intT)

	boolT.make = func(t *Thread, a []Value, kw *Kw) Value {
		if kw.len() > 0 {
			t.raise(TypeError, "bool() takes no keyword arguments")
		}
		if len(a) > 2 {
			t.raise(TypeError, "bool expected at most 1 argument, got %d", len(a)-1)
		}
		return len(a) == 2 && t.truth(a[1])
	}

	f := floatT
	f.make = func(t *Thread, a []Value, kw *Kw) Value {
		if kw.len() > 0 {
			t.raise(TypeError, "float() takes no keyword arguments")
		}
		if len(a) > 2 {
			t.raise(TypeError, "float expected at most 1 argument, got %d", len(a)-1)
		}
		if len(a) == 1 {
			return 0.0
		}
		return t.toFloat(a[1])
	}
	f.def("__float__", "", self)
	f.def("conjugate", "", self)
	f.def("__pos__", "", self)
	f.def("__int__", "", func(t *Thread, a []Value) Value { return t.truncate(a[0].(float64)) })
	f.def("__trunc__", "", func(t *Thread, a []Value) Value { return t.truncate(a[0].(float64)) })
	f.def("__floor__", "", func(t *Thread, a []Value) Value { return t.truncate(math.Floor(a[0].(float64))) })
	f.def("__ceil__", "", func(t *Thread, a []Value) Value { return t.truncate(math.Ceil(a[0].(float64))) })
	f.def("__round__", "ndigits=, /", func(t *Thread, a []Value) Value {
		x := a[0].(float64)
		if a[1] == nil || a[1] == None {
			return t.truncate(math.RoundToEven(x))
		}
		return roundTo(x, int(t.index(a[1])))
	})
	f.def("is_integer", "", func(_ *Thread, a []Value) Value {
		x := a[0].(float64)
		return x == math.Trunc(x) && !math.IsInf(x, 0)
	})
	f.def("hex", "", func(t *Thread, a []Value) Value {
		x := a[0].(float64)
		if math.IsNaN(x) || math.IsInf(x, 0) {
			return floatRepr(x)
		}
		if x == 0 {
			return map[bool]string{true: "-0x0.0p+0", false: "0x0.0p+0"}[math.Signbit(x)]
		}
		s := strconv.FormatFloat(x, 'x', 13, 64)
		i := strings.IndexByte(s, 'p')
		e, _ := strconv.Atoi(s[i+1:])
		return t.cat(s[:i], t.sprintf("p%+d", e))
	})
	f.class("fromhex", "string, /", func(t *Thread, a []Value) Value {
		s := t.changed(trimSpace(t.wantStr(a[1], "fromhex", 1)), strings.ToLower)
		if l := strings.TrimLeft(s, "+-"); !strings.HasPrefix(l, "0x") && l != "inf" && l != "nan" && l != "infinity" {
			s = t.cat(t.times("-", strings.Count(s[:len(s)-len(l)], "-")), "0x", l)
		}
		if strings.Contains(s, "0x") && !strings.Contains(s, "p") {
			s += "p0"
		}
		x, err := strconv.ParseFloat(s, 64)
		if err != nil {
			t.raise(ValueError, "invalid hexadecimal floating-point string")
		}
		return x
	})
	f.def("as_integer_ratio", "", func(t *Thread, a []Value) Value {
		x := a[0].(float64)
		if math.IsInf(x, 0) {
			t.raise(OverflowError, "cannot convert Infinity to integer ratio")
		}
		if math.IsNaN(x) {
			t.raise(ValueError, "cannot convert NaN to integer ratio")
		}
		r := new(big.Rat).SetFloat64(x)
		return NewTuple(norm(new(big.Int).Set(r.Num())), norm(new(big.Int).Set(r.Denom())))
	})
	f.class("__getformat__", "typestr, /", func(*Thread, []Value) Value { return "IEEE, little-endian" })
	f.attr("real", func(_ *Thread, v Value) Value { return v })
	f.attr("imag", func(*Thread, Value) Value { return 0.0 })
	arithmetic(floatT, opAdd, opSub, opMul, opFloorDiv, opMod, opDiv, opPow)
	divmods(floatT)

	z := complexT
	z.make = func(t *Thread, a []Value, kw *Kw) Value {
		var re, im Value
		if len(a) > 1 {
			re = a[1]
		}
		if len(a) > 2 {
			im = a[2]
		}
		if v := kw.get("real"); v != nil {
			re = v
		}
		if v := kw.get("imag"); v != nil {
			im = v
		}
		if s, ok := base(re).(string); ok {
			if im != nil {
				t.raise(TypeError, "complex() can't take second arg if first is a string")
			}
			c, ok := t.parseComplex(s)
			if !ok {
				t.raise(ValueError, "complex() arg is a malformed string")
			}
			return c
		}
		part := func(v Value) complex128 {
			if v == nil {
				return 0
			}
			if f := t.special(v, "__complex__"); f != nil {
				if c, ok := base(t.callSpecial(f, v)).(complex128); ok {
					return c
				}
			}
			if rank(base(v)) == 0 && t.special(v, "__float__") == nil {
				t.raise(TypeError, "complex() first argument must be a string or a number, not '%s'", t.typeName(v))
			}
			return complex(t.float(v), 0)
		}
		x := part(re)
		if im == nil {
			return x
		}
		y := part(im)
		return complex(real(x)-imag(y), imag(x)+real(y))
	}
	z.def("conjugate", "", func(_ *Thread, a []Value) Value {
		c := a[0].(complex128)
		return complex(real(c), -imag(c))
	})
	z.def("__complex__", "", self)
	z.attr("real", func(_ *Thread, v Value) Value { return real(v.(complex128)) })
	z.attr("imag", func(_ *Thread, v Value) Value { return imag(v.(complex128)) })
	arithmetic(complexT, opAdd, opSub, opMul, opDiv, opPow)
}

func (t *Thread) parseComplex(s string) (complex128, bool) {
	s = trimSpace(s)
	if strings.HasPrefix(s, "(") && strings.HasSuffix(s, ")") {
		s = trimSpace(s[1 : len(s)-1])
	}
	if !strings.HasSuffix(s, "j") && !strings.HasSuffix(s, "J") {
		f, ok := t.parseFloat(s)
		return complex(f, 0), ok
	}
	s = s[:len(s)-1]
	at := 0
	for i := len(s) - 1; i > 0; i-- {
		if (s[i] == '+' || s[i] == '-') && s[i-1]|32 != 'e' {
			at = i
			break
		}
	}
	re, im := s[:at], s[at:]
	if im == "" || im == "+" || im == "-" {
		im += "1"
	}
	y, ok := t.parseFloat(im)
	if !ok || re == "" {
		return complex(0, y), ok
	}
	x, ok := t.parseFloat(re)
	return complex(x, y), ok
}

// arithmetic adds the methods behind the operators, for those who call or inherit them.
func arithmetic(c *Type, ops ...int) {
	for _, op := range ops {
		do := func(t *Thread, a, b Value) Value {
			if rank(c.sample()) == 0 && op == opMod { // a format, to which the class of b matters
				if l, ok := base(b).(*Tuple); ok {
					b = l
				}
				return t.native(op, base(a), b)
			}
			if rank(c.sample()) != 0 && (rank(c.sample()) < rank(base(b)) || rank(base(b)) == 0) {
				return NotImplemented
			}
			return t.native(op, base(a), base(b))
		}
		c.def(dunder[op][0], "value, /", func(t *Thread, a []Value) Value { return do(t, a[0], a[1]) })
		if rank(c.sample()) == 0 && op == opMod {
			c.def(dunder[op][1], "value, /", func(t *Thread, a []Value) Value {
				if kind := t.typeOf(a[1]); !kind.is(c) {
					return NotImplemented
				}
				return t.native(op, base(a[1]), a[0])
			})
		}
		if rank(c.sample()) != 0 {
			c.def(dunder[op][1], "value, /", func(t *Thread, a []Value) Value {
				if rank(c.sample()) < rank(base(a[1])) || rank(base(a[1])) == 0 {
					return NotImplemented
				}
				return t.native(op, base(a[1]), a[0])
			})
		}
	}
	if rank(c.sample()) != 0 {
		c.def("__neg__", "", func(t *Thread, a []Value) Value { return t.negate(a[0]) })
		c.def("__bool__", "", func(t *Thread, a []Value) Value { return t.truth(a[0]) })
		c.def("__abs__", "", func(t *Thread, a []Value) Value { return t.abs(a[0]) })
	}
}

// sample is a value of the type, to tell its kind.
func (c *Type) sample() Value {
	switch c {
	case intT:
		return int64(0)
	case floatT:
		return 0.0
	case complexT:
		return complex(0, 0)
	}
	return nil
}

func divmods(c *Type) {
	c.def("__divmod__", "value, /", func(t *Thread, a []Value) Value {
		b := base(a[1])
		if rank(b) == 0 || rank(b) > rank(c.sample()) {
			return NotImplemented
		}
		return NewTuple(t.native(opFloorDiv, a[0], b), t.native(opMod, a[0], b))
	})
	c.def("__rdivmod__", "value, /", func(t *Thread, a []Value) Value {
		b := base(a[1])
		if rank(b) == 0 || rank(b) > rank(c.sample()) {
			return NotImplemented
		}
		return NewTuple(t.native(opFloorDiv, b, a[0]), t.native(opMod, b, a[0]))
	})
}

func (t *Thread) abs(v Value) Value {
	switch x := v.(type) {
	case int64:
		if x < 0 {
			return t.negate(x)
		}
		return x
	case float64:
		return math.Abs(x)
	case bool:
		return t.index(x)
	case *big.Int:
		return norm(t.bits(x.BitLen()).Abs(x))
	case complex128:
		return libm.Hypot(real(x), imag(x))
	}
	f := t.special(v, "__abs__")
	if f == nil {
		t.raise(TypeError, "bad operand type for abs(): '%s'", t.typeName(v))
	}
	return t.callSpecial(f, v)
}

func (t *Thread) intBytes(v Value, n int64, order string, signed bool) []byte {
	if order != "big" && order != "little" {
		t.raise(ValueError, "byteorder must be either 'little' or 'big'")
	}
	if n < 0 {
		t.raise(ValueError, "length argument must be non-negative")
	}
	t.sized(int(min(n, maxText+1)))
	x := toBig(v)
	if x.Sign() < 0 {
		if !signed {
			t.raise(OverflowError, "can't convert negative int to unsigned")
		}
		t.charge(int(min(3*n, 3*maxOne)))
		lim := new(big.Int).Lsh(big.NewInt(1), uint(max(8*n, 1)-1))
		if x.CmpAbs(lim) > 0 {
			t.raise(OverflowError, "int too big to convert")
		}
		x = new(big.Int).Add(x, new(big.Int).Lsh(big.NewInt(1), uint(8*n)))
	} else if have := int64(x.BitLen()); have > 8*n || signed && have > 0 && have > 8*n-1 {
		t.raise(OverflowError, "int too big to convert")
	}
	b := x.FillBytes(t.zeros(int(min(n, maxOne+1))))
	if order == "little" {
		slices.Reverse(b)
	}
	return b
}

func (t *Thread) fromBytes(b []byte, order string, signed bool) Value {
	switch order {
	case "big":
	case "little":
		b = push(t, []byte(nil), b...)
		slices.Reverse(b)
	default:
		t.raise(ValueError, "byteorder must be either 'little' or 'big'")
	}
	t.fits(len(b) * 8)
	n := new(big.Int).SetBytes(b)
	if signed && len(b) > 0 && b[0]&0x80 != 0 {
		n.Sub(n, new(big.Int).Lsh(big.NewInt(1), uint(8*len(b))))
	}
	return norm(n)
}
