package certs

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/binary"
	"errors"
	"math/big"

	"github.com/the-it-dept/honeypot/internal/xcrypto/prime"
)

// RSA makes a 2048-bit key from random numbers, always the same one from the same numbers, which crypto/rsa will not do:
// a server's key must outlive a restart. It is as private as the numbers are. It takes about a tenth of a second.
func RSA(random func() uint64) (*rsa.PrivateKey, error) {
	p, q := primes(random, nil)
	if q == nil || p.Cmp(q) == 0 {
		return nil, errors.New("certs: the random numbers are not random")
	}
	const e = 65537
	one, exp := big.NewInt(1), big.NewInt(e)
	phi := new(big.Int).Mul(new(big.Int).Sub(p, one), new(big.Int).Sub(q, one))
	k := &rsa.PrivateKey{PublicKey: rsa.PublicKey{N: new(big.Int).Mul(p, q), E: e}, D: new(big.Int).ModInverse(exp, phi), Primes: []*big.Int{p, q}}
	k.Precompute()
	return k, k.Validate()
}

// Search finds the primes of the key that RSA makes from the same numbers, which then has little left to do. It calls
// rest between two steps, and ends when that says no.
func Search(random func() uint64, rest func() bool) { primes(random, rest) }

// primes are those of a key. q is nil if they were not found.
func primes(random func() uint64, rest func() bool) (p, q *big.Int) {
	var l []*big.Int
	at := 0
	next := func() *big.Int {
		if at == len(l) {
			if at == 40_000 {
				return nil
			}
			b := make([]byte, 128)
			for i := 0; i < len(b); i += 8 {
				binary.BigEndian.PutUint64(b[i:], random())
			}
			b[0], b[127] = b[0]|0xc0, b[127]|1 // so that the product has all its bits
			l = append(l, new(big.Int).SetBytes(b))
		}
		at++
		return l[at-1]
	}
	p, i := prime.First(next, rest)
	if p == nil {
		return nil, nil
	}
	at = i + 1
	q, _ = prime.First(next, rest)
	return p, q
}

// elliptic256 is RSA for a key of the P-256 curve.
func elliptic256(random func() uint64) (*ecdsa.PrivateKey, error) {
	b := make([]byte, 32)
	for range 20 { // nearly every number is one
		for i := 0; i < len(b); i += 8 {
			binary.BigEndian.PutUint64(b[i:], random())
		}
		if k, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), b); err == nil {
			return k, nil
		}
	}
	return nil, errors.New("certs: the random numbers are not random")
}
