// Package coin has the arithmetic of the pretend wallets and nodes: keys, addresses, signatures and the files that
// wallets keep them in, so that every program that a thief tries them with takes them for real.
//
// The keys come from the seed of the install through HMAC-SHA256 (identity.Seed), so each is as good as any that is drawn
// at random from 2^256, and a phrase of twelve words from 2^128. That one of them should open an address that somebody
// already has money at is as likely as guessing that person's key, which nobody has ever done. Nobody else has the seed,
// so nobody can put money there by reckoning either; what a thief sends there himself, to pay for a transfer, stays
// there. Nothing in this package or in any that uses it talks to a chain.
package coin

import (
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"math/big"
	"sync"
)

// The curve secp256k1: y² = x³ + 7 over the field of prime, with the point g of the order.
var (
	prime = number("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f")
	order = number("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141")
	half  = new(big.Int).Rsh(order, 1)
	g     = Point{number("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"), number("483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8")}
	seven = big.NewInt(7)
	root  = new(big.Int).Rsh(new(big.Int).Add(prime, big.NewInt(1)), 2) // the power that takes a square root
)

func number(s string) *big.Int {
	n, ok := new(big.Int).SetString(s, 16)
	if !ok {
		panic("coin: not a number: " + s)
	}
	return n
}

// Point is a point of the curve; the zero value is the one at infinity.
type Point struct{ X, Y *big.Int }

// jacobian is a point as (x/z², y/z³), which can be added without dividing.
type jacobian struct{ x, y, z *big.Int }

func (p jacobian) none() bool { return p.z == nil || p.z.Sign() == 0 }

func mul(a, b *big.Int) *big.Int { c := new(big.Int).Mul(a, b); return c.Mod(c, prime) }
func sub(a, b *big.Int) *big.Int {
	c := new(big.Int).Sub(a, b)
	if c.Sign() < 0 {
		c.Add(c, prime)
	}
	return c
}

func (p jacobian) double() jacobian {
	if p.none() || p.y.Sign() == 0 {
		return jacobian{}
	}
	a, b := mul(p.x, p.x), mul(p.y, p.y)
	c := mul(b, b)
	d := mul(p.x, b)
	d.Lsh(d, 2).Mod(d, prime)
	e := new(big.Int).Mul(a, big.NewInt(3))
	e.Mod(e, prime)
	x := mul(e, e)
	x.Sub(x, new(big.Int).Lsh(d, 1)).Mod(x, prime)
	y := mul(e, sub(d, x))
	y.Sub(y, new(big.Int).Lsh(c, 3)).Mod(y, prime)
	z := mul(p.y, p.z)
	z.Lsh(z, 1).Mod(z, prime)
	return jacobian{x, y, z}
}

// add adds a point that is not in that form.
func (p jacobian) add(q Point) jacobian {
	if q.X == nil {
		return p
	}
	if p.none() {
		return jacobian{q.X, q.Y, big.NewInt(1)}
	}
	zz := mul(p.z, p.z)
	h, r := sub(mul(q.X, zz), p.x), sub(mul(q.Y, mul(zz, p.z)), p.y)
	if h.Sign() == 0 {
		if r.Sign() == 0 {
			return p.double()
		}
		return jacobian{}
	}
	hh := mul(h, h)
	hhh, v := mul(hh, h), mul(p.x, hh)
	x := mul(r, r)
	x.Sub(x, hhh).Sub(x, new(big.Int).Lsh(v, 1)).Mod(x, prime)
	y := sub(mul(r, sub(v, x)), mul(p.y, hhh))
	return jacobian{x, y, mul(p.z, h)}
}

func (p jacobian) point() Point {
	if p.none() {
		return Point{}
	}
	i := new(big.Int).ModInverse(p.z, prime)
	ii := mul(i, i)
	return Point{mul(p.x, ii), mul(p.y, mul(ii, i))}
}

func (p Point) times(k *big.Int) (s jacobian) {
	for i := k.BitLen() - 1; i >= 0; i-- {
		if s = s.double(); k.Bit(i) == 1 {
			s = s.add(p)
		}
	}
	return s
}

// powers are g times 1 to 15, sixteen times as much, and so on: with them a multiple of g takes 64 additions.
var powers = sync.OnceValue(func() (t [64][16]Point) {
	p := g
	for i := range t {
		s := jacobian{p.X, p.Y, big.NewInt(1)}
		for j := 1; j < 16; j++ {
			t[i][j] = s.point()
			s = s.add(p)
		}
		p = s.point()
	}
	return t
})

// ofBase is k times g.
func ofBase(k *big.Int) jacobian {
	t := powers()
	var s jacobian
	for i := 0; i < 64 && 4*i < k.BitLen(); i++ {
		n := k.Bit(4*i) | k.Bit(4*i+1)<<1 | k.Bit(4*i+2)<<2 | k.Bit(4*i+3)<<3
		s = s.add(t[i][n])
	}
	return s
}

// lift is the point with that x, and an odd y or an even one.
func lift(x *big.Int, odd bool) (Point, error) {
	if x.Cmp(prime) >= 0 {
		return Point{}, errPoint
	}
	c := mul(mul(x, x), x)
	c.Add(c, seven).Mod(c, prime)
	y := new(big.Int).Exp(c, root, prime)
	if mul(y, y).Cmp(c) != 0 {
		return Point{}, errPoint
	}
	if (y.Bit(0) == 1) != odd {
		y.Sub(prime, y)
	}
	return Point{new(big.Int).Set(x), y}, nil
}

var errPoint = errors.New("no such point")

// Compressed is the point in 33 bytes, and Long in 64, without the byte that says so.
func (p Point) Compressed() []byte {
	b := make([]byte, 33)
	b[0] = 2 + byte(p.Y.Bit(0)) //nolint:gosec // a bit
	p.X.FillBytes(b[1:])
	return b
}

// Long is the point in 64 bytes.
func (p Point) Long() []byte {
	b := make([]byte, 64)
	p.X.FillBytes(b[:32])
	p.Y.FillBytes(b[32:])
	return b
}

// Key is a private key with its public half.
type Key struct {
	D *big.Int
	Point
}

// NewKey makes the key that 32 bytes are. ok is false for the few numbers that are none.
func NewKey(b []byte) (k Key, ok bool) {
	d := new(big.Int).SetBytes(b)
	if len(b) != 32 || d.Sign() == 0 || d.Cmp(order) >= 0 {
		return Key{}, false
	}
	return Key{d, ofBase(d).point()}, true
}

// Bytes are the private half.
func (k Key) Bytes() []byte { return k.D.FillBytes(make([]byte, 32)) }

// Signature is what a key makes of a hash. V is 0 or 1.
type Signature struct {
	R, S *big.Int
	V    byte
}

// Bytes are r, s and then v.
func (s Signature) Bytes() []byte {
	b := make([]byte, 65)
	s.R.FillBytes(b[:32])
	s.S.FillBytes(b[32:64])
	b[64] = s.V
	return b
}

// nonce is the number that RFC 6979 has for a key and a hash, so that the same comes out as of any other program.
func nonce(d *big.Int, hash []byte) *big.Int {
	x := d.FillBytes(make([]byte, 32))
	z := new(big.Int).SetBytes(hash)
	h := z.Mod(z, order).FillBytes(make([]byte, 32))
	k, v := make([]byte, 32), make([]byte, 32)
	for i := range v {
		v[i] = 1
	}
	sum := func(key []byte, parts ...[]byte) []byte {
		m := hmac.New(sha256.New, key)
		for _, p := range parts {
			_, _ = m.Write(p)
		}
		return m.Sum(nil)
	}
	k = sum(k, v, []byte{0}, x, h)
	v = sum(k, v)
	k = sum(k, v, []byte{1}, x, h)
	v = sum(k, v)
	for {
		v = sum(k, v)
		if n := new(big.Int).SetBytes(v); n.Sign() > 0 && n.Cmp(order) < 0 {
			return n
		}
		k = sum(k, v, []byte{0})
		v = sum(k, v)
	}
}

// Sign signs a hash of 32 bytes.
func (k Key) Sign(hash []byte) Signature {
	n := nonce(k.D, hash)
	return finish(k.D, new(big.Int).ModInverse(n, order), ofBase(n).point(), hash)
}

// finish makes a signature with a nonce of which the inverse and the point are known.
func finish(d, inverse *big.Int, p Point, hash []byte) Signature {
	r := new(big.Int).Mod(p.X, order)
	s := new(big.Int).Mul(r, d)
	s.Add(s, new(big.Int).SetBytes(hash)).Mul(s, inverse).Mod(s, order)
	v := byte(p.Y.Bit(0)) //nolint:gosec // a bit
	if s.Cmp(half) > 0 {
		s.Sub(order, s)
		v ^= 1
	}
	return Signature{r, s, v}
}

// Recover is the public half of the key that signed a hash.
func Recover(hash []byte, s Signature) (Point, error) {
	if s.R == nil || s.S == nil || s.R.Sign() <= 0 || s.S.Sign() <= 0 || s.R.Cmp(order) >= 0 || s.S.Cmp(order) >= 0 || s.V > 1 {
		return Point{}, errPoint
	}
	p, err := lift(s.R, s.V == 1)
	if err != nil {
		return Point{}, err
	}
	i := new(big.Int).ModInverse(s.R, order)
	z := new(big.Int).SetBytes(hash)
	z.Neg(z).Mul(z, i).Mod(z, order)
	q := p.times(new(big.Int).Mod(new(big.Int).Mul(s.S, i), order)).add(ofBase(z).point()).point()
	if q.X == nil {
		return Point{}, errPoint
	}
	return q, nil
}

// Series are keys that follow each other, d, d+1 and so on: a whole block's worth costs little more than one.
func Series(first *big.Int, n int) []Key {
	d := new(big.Int).Mod(first, order)
	at := ofBase(d)
	l := make([]jacobian, n)
	for i := range l {
		l[i] = at
		at = at.add(g)
	}
	out := make([]Key, n)
	for i, p := range points(l) {
		out[i] = Key{new(big.Int).Mod(new(big.Int).Add(d, big.NewInt(int64(i))), order), p}
	}
	return out
}

// points divides for all of them at once.
func points(l []jacobian) []Point {
	zs := make([]*big.Int, len(l))
	for i, p := range l {
		zs[i] = p.z
	}
	out := make([]Point, len(l))
	for i, v := range inverses(zs, prime) {
		vv := mul(v, v)
		out[i] = Point{mul(l[i].x, vv), mul(l[i].y, mul(vv, v))}
	}
	return out
}

// inverses divides one by each of l, with a single division. None may be 0.
func inverses(l []*big.Int, m *big.Int) []*big.Int {
	if len(l) == 0 {
		return nil
	}
	before := make([]*big.Int, len(l))
	all := big.NewInt(1)
	for i, x := range l {
		before[i] = all
		all = new(big.Int).Mod(new(big.Int).Mul(all, x), m)
	}
	all = new(big.Int).ModInverse(all, m)
	out := make([]*big.Int, len(l))
	for i := len(l) - 1; i >= 0; i-- {
		out[i] = new(big.Int).Mod(new(big.Int).Mul(all, before[i]), m)
		all = new(big.Int).Mod(new(big.Int).Mul(all, l[i]), m)
	}
	return out
}

// Signer signs many hashes with nonces that follow each other. That gives away the keys to whoever works at it, so it is
// for the crowd of a pretend chain and never for a key that is worth something.
type Signer struct {
	inverse []*big.Int
	points  []Key
}

// NewSigner makes one for n signatures.
func NewSigner(first *big.Int, n int) *Signer {
	k := Series(first, n)
	l := make([]*big.Int, n)
	for i := range k {
		l[i] = k[i].D
	}
	return &Signer{inverses(l, order), k}
}

// Sign makes the i-th signature.
func (s *Signer) Sign(i int, k Key, hash []byte) Signature {
	return finish(k.D, s.inverse[i], s.points[i].Point, hash)
}
