package certs

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/binary"
	"errors"
	"math/big"
)

// RSA makes a 2048-bit key from random numbers, always the same one from the same numbers, which crypto/rsa will not do:
// a server's key must outlive a restart. It is as private as the numbers are. It takes about a tenth of a second.
func RSA(random func() uint64) (*rsa.PrivateKey, error) {
	const e = 65537
	one, exp := big.NewInt(1), big.NewInt(e)
	prime := func() *big.Int {
		b := make([]byte, 128)
		for range 20_000 {
			for i := 0; i < len(b); i += 8 {
				binary.BigEndian.PutUint64(b[i:], random())
			}
			b[0], b[127] = b[0]|0xc0, b[127]|1 // so that the product has all its bits
			p := new(big.Int).SetBytes(b)
			if p.ProbablyPrime(20) && new(big.Int).GCD(nil, nil, exp, new(big.Int).Sub(p, one)).Cmp(one) == 0 {
				return p
			}
		}
		return nil
	}
	p, q := prime(), prime()
	if p == nil || q == nil || p.Cmp(q) == 0 {
		return nil, errors.New("certs: the random numbers are not random")
	}
	phi := new(big.Int).Mul(new(big.Int).Sub(p, one), new(big.Int).Sub(q, one))
	k := &rsa.PrivateKey{PublicKey: rsa.PublicKey{N: new(big.Int).Mul(p, q), E: e}, D: new(big.Int).ModInverse(exp, phi), Primes: []*big.Int{p, q}}
	k.Precompute()
	return k, k.Validate()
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
