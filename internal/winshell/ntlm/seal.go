package ntlm

import (
	"crypto/hmac"
	"crypto/md5" //nolint:gosec // NTLM is made of old ciphers
	"crypto/rc4" //nolint:gosec // as above
	"encoding/binary"
)

// Sealer signs and encrypts what a server sends in a session, and undoes it for what it gets. It is for one direction
// after the other, not for use at the same time.
type Sealer struct {
	out, in half
}

// half is one direction.
type half struct {
	sign, seal []byte
	exchanged  bool
	c          *rc4.Cipher
	n          uint32
}

// Sealer returns the session's, or nil when its key is not known.
func (l *Login) Sealer() *Sealer {
	if l.Key == nil {
		return nil
	}
	s := newSealer(l.Key, l.flags)
	if l.signed { // the ciphers have begun again since, and the count has not
		s.out.n, s.in.n = 1, 1
	}
	return s
}

func newSealer(key []byte, flags uint32) *Sealer {
	weak := key
	if flags&flag128 == 0 {
		weak = key[:7] // 56 bits; nobody is left who has only 40
	}
	side := func(what string) half {
		sum := func(k []byte, use string) []byte {
			h := md5.Sum(append(append([]byte{}, k...), "session key to "+what+" "+use+" key magic constant\x00"...)) //nolint:gosec // as above
			return h[:]
		}
		h := half{sign: sum(key, "signing"), seal: sum(weak, "sealing"), exchanged: flags&flagKeyExchange != 0}
		h.c, _ = rc4.NewCipher(h.seal) //nolint:gosec // as above; 16 bytes always do
		return h
	}
	return &Sealer{out: side("server-to-client"), in: side("client-to-server")}
}

// signature is that of a message whose encryption, if any, is over.
func (h *half) signature(b []byte) []byte {
	m := hmac.New(md5.New, h.sign)
	_, _ = m.Write(binary.LittleEndian.AppendUint32(nil, h.n))
	_, _ = m.Write(b)
	sum := m.Sum(nil)[:8]
	if h.exchanged {
		h.c.XORKeyStream(sum, sum)
	}
	out := append([]byte{1, 0, 0, 0}, sum...)
	h.n++
	return binary.LittleEndian.AppendUint32(out, h.n-1)
}

// Seal encrypts secret in place and returns the signature of all, which holds it.
func (s *Sealer) Seal(all, secret []byte) []byte {
	plain := append([]byte{}, all...)
	s.out.c.XORKeyStream(secret, secret)
	return s.out.signature(plain)
}

// Sign returns the signature of b.
func (s *Sealer) Sign(b []byte) []byte { return s.out.signature(b) }

// Open decrypts secret, a part of all, in place, and checks the signature. It reports false for a forged one.
func (s *Sealer) Open(all, secret, sig []byte) bool {
	s.in.c.XORKeyStream(secret, secret)
	return s.Check(all, sig)
}

// Check checks a signature of the client's.
func (s *Sealer) Check(b, sig []byte) bool {
	return len(sig) == 16 && hmac.Equal(s.in.signature(b), sig)
}
