package py

import (
	"math/big"
	"math/bits"
)

// This file is the arithmetic of large numbers that would keep math/big busy for a second or more: it is done in parts,
// between which the program can be stopped.

// atOnce is how many bits of two numbers are multiplied in one go, or written in decimal: some milliseconds.
const atOnce = 1 << 18

// low and high are the parts of x below and above a number of words. They share its memory.
func low(x *big.Int, words int) *big.Int {
	b := x.Bits()
	return new(big.Int).SetBits(b[:min(words, len(b))])
}

func high(x *big.Int, words int) *big.Int {
	b := x.Bits()
	return new(big.Int).SetBits(b[min(words, len(b)):])
}

// mul is x*y.
func (t *Thread) mul(x, y *big.Int) *big.Int {
	n := x.BitLen() + y.BitLen()
	t.fits(n)
	if n <= 2*atOnce {
		return new(big.Int).Mul(x, y)
	}
	r := t.karatsuba(x, y)
	if x.Sign()*y.Sign() < 0 {
		r.Neg(r)
	}
	return r
}

// karatsuba is mul without the signs.
func (t *Thread) karatsuba(x, y *big.Int) *big.Int {
	if x.BitLen() < y.BitLen() {
		x, y = y, x
	}
	t.charge((x.BitLen() + y.BitLen()) / 8)
	t.step(x.BitLen() / 256)
	if y.BitLen() <= atOnce {
		r := new(big.Int).Mul(x, y)
		return r.Abs(r)
	}
	k := (len(x.Bits()) + 1) / 2
	shift := uint(k * bits.UintSize)
	if len(y.Bits()) <= k {
		r := t.karatsuba(high(x, k), y)
		return r.Add(r.Lsh(r, shift), t.karatsuba(low(x, k), y))
	}
	x0, x1, y0, y1 := low(x, k), high(x, k), low(y, k), high(y, k)
	lo, hi := t.karatsuba(x0, y0), t.karatsuba(x1, y1)
	mid := t.karatsuba(new(big.Int).Add(x0, x1), new(big.Int).Add(y0, y1))
	mid.Sub(mid.Sub(mid, lo), hi)
	r := hi.Add(hi.Lsh(hi, shift), mid)
	return r.Add(r.Lsh(r, shift), lo)
}

// powers are n to 1, 2, 4 and so on times first, as far as they have less than most bits.
func (t *Thread) powers(n, first int, most int) []*big.Int {
	p := new(big.Int).Exp(big.NewInt(int64(n)), big.NewInt(int64(first)), nil)
	l := []*big.Int{p}
	for 2*p.BitLen() < most {
		p = t.mul(p, p)
		l = push(t, l, p)
	}
	return l
}

const digitsAtOnce = 20_000

// digits writes a number in a base.
func (t *Thread) digits(n *big.Int, radix int) string {
	each := bits.Len(uint(radix)) - 1 // bits that a digit has at least
	if t.sized(n.BitLen()/each + 1); n.BitLen() <= atOnce || radix&(radix-1) == 0 {
		return n.Text(radix)
	}
	t.fits(n.BitLen())
	p := t.powers(radix, digitsAtOnce, n.BitLen())
	x := t.text()
	if n.Sign() < 0 {
		x.put('-')
	}
	var write func(n *big.Int, i int, first bool)
	write = func(n *big.Int, i int, first bool) {
		if t.step(n.BitLen() / 256); i < 0 {
			s := n.Text(radix)
			if !first {
				x.repeat("0", digitsAtOnce-len(s))
			}
			x.add(s)
			return
		}
		if first && n.Cmp(p[i]) < 0 {
			write(n, i-1, true)
			return
		}
		t.charge(n.BitLen() / 8)
		q, r := new(big.Int).QuoRem(n, p[i], new(big.Int))
		write(q, i-1, first)
		write(r, i-1, false)
	}
	write(new(big.Int).SetBits(n.Bits()), len(p)-1, true)
	return x.String()
}

// number reads the digits of a base, or returns nil when there is something else among them.
func (t *Thread) number(s string, radix int) *big.Int {
	t.fits(len(s) * 4)
	if len(s) <= digitsAtOnce {
		n, ok := new(big.Int).SetString(s, radix)
		if !ok {
			return nil
		}
		return n
	}
	for r := range t.chars(s) {
		if d := digitIn(r); d < 0 || d >= radix {
			return nil
		}
	}
	p := t.powers(radix, digitsAtOnce, len(s)*bits.Len(uint(radix)))
	var read func(s string, i int) *big.Int
	read = func(s string, i int) *big.Int {
		for i >= 0 && len(s) <= digitsAtOnce<<i {
			i--
		}
		if t.step(len(s) / 64); i < 0 {
			n, _ := new(big.Int).SetString(s, radix)
			return n
		}
		at := len(s) - digitsAtOnce<<i
		n := t.mul(read(s[:at], i), p[i])
		return n.Add(n, read(s[at:], i-1))
	}
	return read(s, len(p)-1)
}

func digitIn(r rune) int {
	switch {
	case r >= '0' && r <= '9':
		return int(r - '0')
	case r >= 'a' && r <= 'z':
		return int(r-'a') + 10
	case r >= 'A' && r <= 'Z':
		return int(r-'A') + 10
	}
	return -1
}

// squareRoot is the largest number whose square is not more than n, found as CPython does: each round doubles the bits.
func (t *Thread) squareRoot(n *big.Int) *big.Int {
	t.fits(n.BitLen())
	if n.BitLen() <= 1<<12 {
		return new(big.Int).Sqrt(n)
	}
	c := (n.BitLen() - 1) / 2
	a, d := big.NewInt(1), 0
	for s := bits.Len(uint(c)) - 1; s >= 0; s-- {
		e := d
		d = c >> s
		q := new(big.Int).Rsh(n, uint(2*c-e-d+1))
		q.Quo(q, a)
		a = a.Add(a.Lsh(a, uint(d-e-1)), q)
		t.charge(d / 4)
		t.step(d / 256)
	}
	if new(big.Int).Mul(a, a).Cmp(n) > 0 {
		a.Sub(a, big.NewInt(1))
	}
	return a
}

// ratio is x/y as a float, rounded once.
func (t *Thread) ratio(x, y *big.Int) float64 {
	t.fits(max(x.BitLen(), y.BitLen()))
	const keep = 66 // more than a float has, so that one bit can stand for all below
	n := x.BitLen() - y.BitLen() - keep
	x, y = new(big.Int).Set(x), new(big.Int).Set(y)
	if n < 0 {
		x.Lsh(x, uint(-n))
	} else {
		y.Lsh(y, uint(n))
	}
	r := new(big.Int)
	if x.QuoRem(x, y, r); r.Sign() != 0 {
		x.SetBit(x.Abs(x), 0, 1)
		if r.Sign()*y.Sign() < 0 {
			x.Neg(x)
		}
	}
	f, _ := new(big.Float).SetInt(x).Float64()
	if z := new(big.Float).SetInt(x); n != 0 {
		f, _ = z.SetMantExp(z, n).Float64()
	}
	return f
}

// gcd is that of two numbers which are not negative.
func (t *Thread) gcd(x, y *big.Int) *big.Int {
	for y.BitLen() > 1<<16 || x.BitLen() > 1<<17 && y.Sign() != 0 {
		t.fits(x.BitLen())
		x, y = y, new(big.Int).Rem(x, y)
	}
	return new(big.Int).GCD(nil, nil, x, y)
}
