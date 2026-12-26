// Package hostkey makes the machine's SSH host keys from its seed, so they never change, and the public halves in
// /etc/ssh can be the ones the server really uses.
package hostkey

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"sync/atomic"

	gossh "golang.org/x/crypto/ssh"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/xcrypto/prime"
)

var (
	mu    sync.Mutex
	cache = map[string]*signers{} // making the RSA key takes a second
)

type signers struct {
	get  func() ([]gossh.Signer, error)
	made atomic.Bool
}

// Signers returns the RSA, ECDSA and Ed25519 keys, in OpenSSH's order.
func Signers(m *identity.Machine) ([]gossh.Signer, error) {
	return of(m).get() // whoever wants another machine's does not wait for this one
}

// Has reports whether Signers has nothing to make.
func Has(m *identity.Machine) bool { return of(m).made.Load() }

func of(m *identity.Machine) *signers {
	id := m.Own().Hex("ssh/hostkeys", 64)
	mu.Lock()
	defer mu.Unlock()
	k := cache[id]
	if k == nil {
		if len(cache) > 16 { // tests make many machines
			clear(cache)
		}
		k = new(signers)
		k.get = sync.OnceValues(func() ([]gossh.Signer, error) {
			defer k.made.Store(true)
			return all(m)
		})
		cache[id] = k
	}
	return k
}

const rsaSize = 3072

func all(m *identity.Machine) ([]gossh.Signer, error) {
	r, err := RSA(m.Own(), "ssh/rsa", rsaSize)
	if err != nil {
		return nil, err
	}
	e, err := ecdsaKey(m.Own())
	if err != nil {
		return nil, err
	}
	var out []gossh.Signer
	for _, k := range []any{r, e, ed25519.NewKeyFromSeed(raw(m.Own(), "ssh/ed25519"))} {
		s, err := gossh.NewSignerFromKey(k)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}

// Kinds are those of the keys, as the names of their files have them.
var Kinds = []string{"rsa", "ecdsa", "ed25519"}

// PublicFile is the content of /etc/ssh/ssh_host_*_key.pub. Only that of the RSA key takes time.
func PublicFile(m *identity.Machine, kind string) (string, error) {
	switch kind {
	case "ecdsa":
		k, err := ecdsaKey(m.Own())
		if err != nil {
			return "", err
		}
		return public(m, k.Public())
	case "ed25519":
		return public(m, ed25519.NewKeyFromSeed(raw(m.Own(), "ssh/ed25519")).Public())
	}
	l, err := Signers(m)
	if err != nil {
		return "", err
	}
	return line(m, l[0].PublicKey()), nil
}

// LikeRSA is a line as long as that of the RSA key, for whoever wants to know no more: every number of so many bits
// takes as much room.
func LikeRSA(m *identity.Machine) (string, error) {
	return public(m, &rsa.PublicKey{N: new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), rsaSize), big.NewInt(1)), E: 65537})
}

func public(m *identity.Machine, k crypto.PublicKey) (string, error) {
	p, err := gossh.NewPublicKey(k)
	if err != nil {
		return "", err
	}
	return line(m, p), nil
}

func line(m *identity.Machine, k gossh.PublicKey) string {
	return strings.TrimSpace(string(gossh.MarshalAuthorizedKey(k))) + " root@" + m.Hostname + "\n"
}

// Ed25519 is the public half of the machine's Ed25519 key, which takes no time to make.
func Ed25519(m *identity.Machine) string {
	k, err := gossh.NewPublicKey(ed25519.NewKeyFromSeed(raw(m.Own(), "ssh/ed25519")).Public())
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(gossh.MarshalAuthorizedKey(k)))
}

func raw(s identity.Seed, label string) []byte {
	b, _ := hex.DecodeString(s.Hex(label, 64))
	return b
}

func ecdsaKey(s identity.Seed) (*ecdsa.PrivateKey, error) {
	var err error
	for i := range 8 { // a number outside the group is a one in 2^32 event
		var k *ecdsa.PrivateKey
		if k, err = ecdsa.ParseRawPrivateKey(elliptic.P256(), raw(s, fmt.Sprintf("ssh/ecdsa/%d", i))); err == nil {
			return k, nil
		}
	}
	return nil, err
}

// RSA is the key that a seed has under a label. It searches for primes itself: crypto/rsa takes care never to give the
// same key for the same random bytes.
func RSA(s identity.Seed, label string, size int) (*rsa.PrivateKey, error) {
	e := big.NewInt(65537)
	one := big.NewInt(1)
	p, _ := prime.First(candidates(s, label+"/p", size), nil)
	q, _ := prime.First(candidates(s, label+"/q", size), nil)
	phi := new(big.Int).Mul(new(big.Int).Sub(p, one), new(big.Int).Sub(q, one))
	k := &rsa.PrivateKey{PublicKey: rsa.PublicKey{N: new(big.Int).Mul(p, q), E: 65537},
		D: new(big.Int).ModInverse(e, phi), Primes: []*big.Int{p, q}}
	k.Precompute()
	return k, k.Validate()
}

// candidates are the numbers that may be a prime of such a key.
func candidates(s identity.Seed, label string, size int) func() *big.Int {
	r, two := s.Rand(label), big.NewInt(2)
	b := make([]byte, size/16)
	var p *big.Int
	n := 0
	return func() *big.Int {
		if n++; n%512 != 1 { // close by, which is quicker than starting afresh
			p = new(big.Int).Add(p, two)
			return p
		}
		for i := range b {
			b[i] = byte(r.Uint64())
		}
		b[0] |= 0xc0 // so that the product has its full length
		b[len(b)-1] |= 1
		p = new(big.Int).SetBytes(b)
		return p
	}
}

// Prepare finds the primes of m's RSA key and makes the keys, so that Signers has nothing left to do. It calls rest between
// two steps, and ends when that says no.
func Prepare(m *identity.Machine, rest func() bool) {
	for _, l := range []string{"ssh/rsa/p", "ssh/rsa/q"} {
		prime.First(candidates(m.Own(), l, rsaSize), rest)
	}
	if rest() {
		_, _ = Signers(m) // the server says what is wrong with them
	}
}
