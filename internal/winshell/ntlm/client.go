package ntlm

import (
	"crypto/rc4" //nolint:gosec // NTLM is made of old ciphers
	"encoding/binary"
	"strings"
)

// Client is the other half of a login, for the tests of the services that take one.
type Client struct {
	User, Domain, Pass string
	Key                []byte // the session's, once Answer has been called
}

// Hello is its first message.
func (c *Client) Hello() []byte {
	return append(binary.LittleEndian.AppendUint32(append([]byte(magic), Negotiate, 0, 0, 0), flags), make([]byte, 16)...)
}

// Answer is its last: challenge is or holds the server's message.
func (c *Client) Answer(challenge []byte) []byte {
	challenge = Find(challenge)
	blob := append(append([]byte{1, 1, 0, 0, 0, 0, 0, 0}, make([]byte, 24)...), 0, 0, 0, 0)
	k := mac(NTHash(c.Pass), encode(strings.ToUpper(c.User)+c.Domain))
	proof := mac(k, challenge[24:32], blob)
	c.Key = []byte("a session's key.")
	key := make([]byte, 16)
	r, _ := rc4.NewCipher(mac(k, proof)) //nolint:gosec // as above
	r.XORKeyStream(key, c.Key)
	const head = 72
	b, data := append([]byte(magic), Authenticate, 0, 0, 0), []byte(nil)
	for _, v := range [][]byte{nil, append(proof, blob...), encode(c.Domain), encode(c.User), encode("KALI"), key} {
		n := uint16(len(v)) //nolint:gosec // short
		b = binary.LittleEndian.AppendUint16(binary.LittleEndian.AppendUint16(b, n), n)
		b = binary.LittleEndian.AppendUint32(b, uint32(head+len(data))) //nolint:gosec // short
		data = append(data, v...)
	}
	b = binary.LittleEndian.AppendUint32(b, flags)
	return append(append(b, 10, 0, 0x65, 0x4a, 0, 0, 0, 15), data...)
}

// Sealer is for what it sends and gets in the session.
func (c *Client) Sealer() *Sealer {
	s := newSealer(c.Key, flags)
	s.in, s.out = s.out, s.in
	return s
}
