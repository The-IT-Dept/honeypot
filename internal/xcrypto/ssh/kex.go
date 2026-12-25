// Copyright 2013 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ssh

import (
	"crypto"
	"crypto/ecdh"
	_ "embed"
	"encoding/binary"
	"errors"
	"io"
	"math/big"

	gossh "golang.org/x/crypto/ssh"
)

// The groups of RFC 3526 with 2048, 4096 and 8192 bits.
const (
	oakleyGroup14 = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF"
	oakleyGroup16 = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E208E24FA074E5AB3143DB5BFCE0FD108E4B82D120A92108011A723C12A787E6D788719A10BDBA5B2699C327186AF4E23C1A946834B6150BDA2583E9CA2AD44CE8DBBBC2DB04DE8EF92E8EFC141FBECAA6287C59474E6BC05D99B2964FA090C3A2233BA186515BE7ED1F612970CEE2D7AFB81BDD762170481CD0069127D5B05AA993B4EA988D8FDDC186FFB7DC90A6C08F4DF435C934063199FFFFFFFFFFFFFFFF"
	oakleyGroup18 = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E208E24FA074E5AB3143DB5BFCE0FD108E4B82D120A92108011A723C12A787E6D788719A10BDBA5B2699C327186AF4E23C1A946834B6150BDA2583E9CA2AD44CE8DBBBC2DB04DE8EF92E8EFC141FBECAA6287C59474E6BC05D99B2964FA090C3A2233BA186515BE7ED1F612970CEE2D7AFB81BDD762170481CD0069127D5B05AA993B4EA988D8FDDC186FFB7DC90A6C08F4DF435C93402849236C3FAB4D27C7026C1D4DCB2602646DEC9751E763DBA37BDF8FF9406AD9E530EE5DB382F413001AEB06A53ED9027D831179727B0865A8918DA3EDBEBCF9B14ED44CE6CBACED4BB1BDB7F1447E6CC254B332051512BD7AF426FB8F401378CD2BF5983CA01C64B92ECF032EA15D1721D03F482D7CE6E74FEF6D55E702F46980C82B5A84031900B1C9E59E7C97FBEC7E8F323A97A7E36CC88BE0F1D45B7FF585AC54BD407B22B4154AACC8F6D7EBF48E1D814CC5ED20F8037E0A79715EEF29BE32806A1D58BB7C5DA76F550AA3D8A1FBFF0EB19CCB1A313D55CDA56C9EC2EF29632387FE8D76E3C0468043E8F663F4860EE12BF2D5B0B7474D6E694F91E6DBE115974A3926F12FEE5E438777CB6A932DF8CD8BEC4D073B931BA3BC832B68D9DD300741FA7BF8AFC47ED2576F6936BA424663AAB639C5AE4F5683423B4742BF1C978238F16CBE39D652DE3FDB8BEFC848AD922222E04A4037C0713EB57A81A23F0C73473FC646CEA306B4BCBC8862F8385DDFA9D4B7FA2C087E879683303ED5BDD3A062B3CF5B3A278A66D2A13F83F44F82DDF310EE074AB6A364597E899A0255DC164F31CC50846851DF9AB48195DED7EA1B1D510BD7EE74D73FAF36BC31ECFA268359046F4EB879F924009438B481C6CD7889A002ED5EE382BC9190DA6FC026E479558E4475677E9AA9E3050E2765694DFC81F56E880B96E7160C980DD98EDD3DFFFFFFFFFFFFFFFFF"
)

// kexResult is the outcome of a key exchange.
type kexResult struct {
	h         []byte      // the exchange hash
	k         []byte      // the shared secret, encoded as it is hashed
	hash      crypto.Hash // makes h, and derives keys
	sessionID []byte      // the first h of the connection
}

// handshakeMagics is what every exchange hash starts with.
type handshakeMagics struct{ clientVersion, serverVersion, clientKexInit, serverKexInit []byte }

func (m *handshakeMagics) write(w io.Writer) {
	writeString(w, m.clientVersion)
	writeString(w, m.serverVersion)
	writeString(w, m.clientKexInit)
	writeString(w, m.serverKexInit)
}

// agreement is what a method worked out with the client, before the host key signs it.
type agreement struct {
	hash   crypto.Hash
	public func(io.Writer) // the method's own part of the exchange hash, between the host key and the secret
	k      []byte
	reply  func(hostKey, sig []byte) any
}

// kexPeer is the client in a key exchange.
type kexPeer interface {
	writePacket(p []byte) error
	await(kind byte) ([]byte, error)
}

// kexMethod runs the server's half of a method up to its reply.
type kexMethod func(c kexPeer, rand io.Reader) (*agreement, error)

var kexMethods = map[string]kexMethod{
	"sntrup761x25519-sha512@openssh.com":   sntrup761x25519,
	"curve25519-sha256":                    ecdhMethod(ecdh.X25519(), crypto.SHA256),
	"curve25519-sha256@libssh.org":         ecdhMethod(ecdh.X25519(), crypto.SHA256),
	"ecdh-sha2-nistp256":                   ecdhMethod(ecdh.P256(), crypto.SHA256),
	"ecdh-sha2-nistp384":                   ecdhMethod(ecdh.P384(), crypto.SHA384),
	"ecdh-sha2-nistp521":                   ecdhMethod(ecdh.P521(), crypto.SHA512),
	"diffie-hellman-group14-sha256":        dhMethod(oakleyGroup14, crypto.SHA256),
	"diffie-hellman-group16-sha512":        dhMethod(oakleyGroup16, crypto.SHA512),
	"diffie-hellman-group18-sha512":        dhMethod(oakleyGroup18, crypto.SHA512),
	"diffie-hellman-group-exchange-sha256": groupExchange,
}

// exchange runs a method and signs its result.
func exchange(c kexPeer, rand io.Reader, method kexMethod, m *handshakeMagics, key gossh.Signer, algo string) (*kexResult, error) {
	a, err := method(c, rand)
	if err != nil {
		return nil, err
	}
	hostKey := key.PublicKey().Marshal()
	h := a.hash.New()
	m.write(h)
	writeString(h, hostKey)
	a.public(h)
	h.Write(a.k)
	r := &kexResult{h: h.Sum(nil), k: a.k, hash: a.hash}
	sig, err := sign(key, rand, r.h, algo)
	if err != nil {
		return nil, err
	}
	return r, c.writePacket(gossh.Marshal(a.reply(hostKey, sig)))
}

func readInto(c kexPeer, kind byte, msg any) error {
	p, err := c.await(kind)
	if err != nil {
		return err
	}
	return gossh.Unmarshal(p, msg)
}

// ecdhMethod is RFC 5656 section 4, and RFC 8731 for X25519.
func ecdhMethod(curve ecdh.Curve, hash crypto.Hash) kexMethod {
	return func(c kexPeer, rand io.Reader) (*agreement, error) {
		var init kexECDHInitMsg
		if err := readInto(c, msgKexInitial, &init); err != nil {
			return nil, err
		}
		pub, secret, err := agreeECDH(curve, rand, init.ClientPubKey)
		if err != nil {
			return nil, err
		}
		return ecdhAgreement(hash, init.ClientPubKey, pub, mpint(new(big.Int).SetBytes(secret))), nil
	}
}

func ecdhAgreement(hash crypto.Hash, theirs, ours, k []byte) *agreement {
	return &agreement{hash: hash, k: k,
		public: func(w io.Writer) { writeString(w, theirs); writeString(w, ours) },
		reply: func(hostKey, sig []byte) any {
			return &kexECDHReplyMsg{HostKey: hostKey, EphemeralPubKey: ours, Signature: sig}
		}}
}

func agreeECDH(curve ecdh.Curve, rand io.Reader, theirs []byte) (pub, secret []byte, err error) {
	their, err := curve.NewPublicKey(theirs) // refuses a point that is not on the curve
	if err != nil {
		return nil, nil, err
	}
	priv, err := curve.GenerateKey(rand)
	if err != nil {
		return nil, nil, err
	}
	secret, err = priv.ECDH(their)
	return priv.PublicKey().Bytes(), secret, err
}

var (
	bigOne = big.NewInt(1)
	bigTwo = big.NewInt(2)
)

func prime(hex string) *big.Int {
	p, _ := new(big.Int).SetString(hex, 16)
	return p
}

// agreeDH answers the client's X in the group (g, p). The exponent has twice as many bits as any key it protects, which
// is what OpenSSH does and keeps the 8192-bit group affordable.
func agreeDH(p, g *big.Int, rand io.Reader, x *big.Int) (y, k *big.Int, err error) {
	if x.Cmp(bigOne) <= 0 || x.Cmp(new(big.Int).Sub(p, bigOne)) >= 0 {
		return nil, nil, errors.New("ssh: DH parameter out of bounds")
	}
	var b [64]byte
	if _, err := io.ReadFull(rand, b[:]); err != nil {
		return nil, nil, err
	}
	b[0] |= 0x80
	e := new(big.Int).SetBytes(b[:])
	return new(big.Int).Exp(g, e, p), new(big.Int).Exp(x, e, p), nil
}

func dhMethod(group string, hash crypto.Hash) kexMethod {
	p := prime(group)
	return func(c kexPeer, rand io.Reader) (*agreement, error) {
		var init kexDHInitMsg
		if err := readInto(c, msgKexInitial, &init); err != nil {
			return nil, err
		}
		y, k, err := agreeDH(p, bigTwo, rand, init.X)
		if err != nil {
			return nil, err
		}
		return &agreement{hash: hash, k: mpint(k),
			public: func(w io.Writer) { writeInt(w, init.X); writeInt(w, y) },
			reply: func(hostKey, sig []byte) any {
				return &kexDHReplyMsg{HostKey: hostKey, Y: y, Signature: sig}
			}}, nil
	}
}

// moduli is /etc/ssh/moduli of Ubuntu 24.04's openssh-server, the numbers without the text: for each group its generator
// in a byte, then its prime. The primes of a size follow one another, the sizes ascend, and moduliCounts has how many.
//
//go:embed moduli.bin
var moduli []byte

var moduliCounts = [...]struct{ bits, n int }{{2048, 71}, {3072, 60}, {4096, 82}, {6144, 82}, {7680, 78}, {8192, 80}}

// chooseGroup picks one at random of the best size between lo and hi: the smallest from want up, or else the largest.
// Without any of them it is a fixed group, as with OpenSSH.
func chooseGroup(rand io.Reader, lo, want, hi int) (p, g *big.Int, err error) {
	at, from, best, count := 0, 0, 0, 0
	for _, m := range moduliCounts {
		if m.bits >= lo && m.bits <= hi && (best == 0 || best < want) {
			best, from, count = m.bits, at, m.n
		}
		at += m.n * (1 + m.bits/8)
	}
	switch {
	case best > 0:
		var b [4]byte
		if _, err := io.ReadFull(rand, b[:]); err != nil {
			return nil, nil, err
		}
		size := 1 + best/8
		e := moduli[from+int(binary.BigEndian.Uint32(b[:])%uint32(count))*size:][:size] //nolint:gosec // at most 82
		return new(big.Int).SetBytes(e[1:]), big.NewInt(int64(e[0])), nil
	case hi < 3072:
		return prime(oakleyGroup14), bigTwo, nil
	case hi < 6144:
		return prime(oakleyGroup16), bigTwo, nil
	}
	return prime(oakleyGroup18), bigTwo, nil
}

// groupExchange is RFC 4419.
func groupExchange(c kexPeer, rand io.Reader) (*agreement, error) {
	var req kexDHGexRequestMsg
	if err := readInto(c, msgKexDHGexRequest, &req); err != nil {
		return nil, err
	}
	lo, hi := max(req.MinBits, 2048), min(req.MaxBits, 8192)
	want := min(max(req.PreferredBits, 2048), 8192)
	if hi < lo || want < lo || hi < want {
		return nil, errors.New("ssh: DH group exchange request out of range")
	}
	p, g, err := chooseGroup(rand, int(lo), int(want), int(hi))
	if err != nil {
		return nil, err
	}
	if err := c.writePacket(gossh.Marshal(&kexDHGexGroupMsg{P: p, G: g})); err != nil {
		return nil, err
	}
	var init kexDHGexInitMsg
	if err := readInto(c, msgKexDHGexInit, &init); err != nil {
		return nil, err
	}
	y, k, err := agreeDH(p, g, rand, init.X)
	if err != nil {
		return nil, err
	}
	return &agreement{hash: crypto.SHA256, k: mpint(k),
		public: func(w io.Writer) {
			for _, n := range []uint32{req.MinBits, req.PreferredBits, req.MaxBits} {
				_, _ = w.Write(binary.BigEndian.AppendUint32(nil, n))
			}
			for _, n := range []*big.Int{p, g, init.X, y} {
				writeInt(w, n)
			}
		},
		reply: func(hostKey, sig []byte) any {
			return &kexDHGexReplyMsg{HostKey: hostKey, Y: y, Signature: sig}
		}}, nil
}
