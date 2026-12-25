// Package hostkey makes the machine's SSH host keys from its seed, so they never change, and the public halves in
// /etc/ssh can be the ones the server really uses.
package hostkey

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/hex"
	"fmt"
	"io"
	"math/big"
	"strings"
	"sync"

	gossh "golang.org/x/crypto/ssh"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/xcrypto/prime"
)

var (
	mu    sync.Mutex
	cache = map[string]func() ([]gossh.Signer, error){} // making the RSA key takes a second
)

// Signers returns the RSA, ECDSA and Ed25519 keys, in OpenSSH's order.
func Signers(m *identity.Machine) ([]gossh.Signer, error) {
	id := m.Own().Hex("ssh/hostkeys", 64)
	mu.Lock()
	k := cache[id]
	if k == nil {
		if len(cache) > 16 { // tests make many machines
			clear(cache)
		}
		k = sync.OnceValues(func() ([]gossh.Signer, error) { return signers(m) })
		cache[id] = k
	}
	mu.Unlock() // whoever wants another machine's does not wait for this one
	return k()
}

func signers(m *identity.Machine) ([]gossh.Signer, error) {
	r, err := RSA(m.Own(), "ssh/rsa", 3072)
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

// PublicFiles returns the content of /etc/ssh/ssh_host_*_key.pub by file name.
func PublicFiles(m *identity.Machine) (map[string]string, error) {
	keys, err := Signers(m)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for i, n := range []string{"rsa", "ecdsa", "ed25519"} {
		line := strings.TrimSpace(string(gossh.MarshalAuthorizedKey(keys[i].PublicKey())))
		out["ssh_host_"+n+"_key.pub"] = line + " root@" + m.Hostname + "\n"
	}
	return out, nil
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
	next := func(label string) (*big.Int, error) {
		stream := randReader{s.Rand(label)}
		b := make([]byte, size/16)
		for {
			if _, err := io.ReadFull(stream, b); err != nil {
				return nil, err
			}
			b[0] |= 0xc0 // so that the product has its full length
			b[len(b)-1] |= 1
			p := new(big.Int).SetBytes(b)
			for range 512 { // close by, which is quicker than starting afresh
				if prime.ForRSA(p) {
					return p, nil
				}
				p.Add(p, big.NewInt(2))
			}
		}
	}
	p, err := next(label + "/p")
	if err != nil {
		return nil, err
	}
	q, err := next(label + "/q")
	if err != nil {
		return nil, err
	}
	phi := new(big.Int).Mul(new(big.Int).Sub(p, one), new(big.Int).Sub(q, one))
	k := &rsa.PrivateKey{PublicKey: rsa.PublicKey{N: new(big.Int).Mul(p, q), E: 65537},
		D: new(big.Int).ModInverse(e, phi), Primes: []*big.Int{p, q}}
	k.Precompute()
	return k, k.Validate()
}

type randReader struct{ r interface{ Uint64() uint64 } }

func (r randReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(r.r.Uint64())
	}
	return len(p), nil
}
