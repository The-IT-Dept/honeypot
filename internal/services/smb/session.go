package smb

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"fmt"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/winshell/ntlm"
)

// login is a session. One whose password was found signs and encrypts; one with a password that nobody could guess is
// let in as a guest, which spares it both.
type login struct {
	user    string
	done    bool
	accept  *ntlm.Acceptor
	hash    [64]byte
	dialect uint16
	cipher  uint16
	key     []byte // that signs, or nil
	in, out cipher.AEAD
}

// setup is a step of a login.
func (x *conn) setup(m *message) ([]byte, bool) {
	fail := func(status uint32) ([]byte, bool) { m.status = status; return failed, true }
	blob, has := cut(m.body, int(num16(m.body, 12))-headLen, int(num16(m.body, 14)))
	if !has {
		return fail(invalidParam)
	}
	l := x.logins[m.login]
	if l == nil {
		if m.login != 0 {
			return fail(sessionGone)
		}
		if len(x.logins) >= 32 {
			return fail(noResources)
		}
		x.lastID++
		m.login = 0x0000_4000_0000_0000 | uint64(x.d.Machine.Seed.Int("smb/session", 1<<20))<<20 | x.lastID<<2 | 1 //nolint:gosec // small
		l = &login{hash: x.hash, dialect: x.dialect, cipher: x.cipher}
		x.logins[m.login] = l
	}
	if l.accept == nil {
		l.accept = ntlm.Accept(x.d, x.c.Sess.Src.Addr(), false)
	}
	l.hash = sha512.Sum512(append(l.hash[:], m.whole...))
	respond := func(flags uint16, blob []byte) []byte {
		b := append(le.AppendUint16([]byte{9, 0}, flags), headLen+8, 0)
		return append(le.AppendUint16(b, uint16(len(blob))), blob...) //nolint:gosec // short
	}
	answer, who, good := l.accept.Step(blob)
	if !good {
		x.log("session setup", map[string]any{"raw": blob[:min(len(blob), 256)]})
		return fail(invalidParam)
	}
	if who == nil {
		m.status = more
		b := respond(0, answer)
		h := bytes.Clone(m.head)
		le.PutUint64(h[40:], m.login)
		l.hash = sha512.Sum512(append(l.hash[:], reply(h, more, b)...))
		return b, true
	}
	l.accept = nil
	if who.Anonymous {
		who.OK = true
	}
	x.c.Sess.Log(event.Event{Kind: event.Login, User: who.User, Password: who.Password, Client: who.Version,
		Data: who.Data(map[string]any{"anonymous": who.Anonymous, "guest": who.OK && !who.Found && !who.Anonymous, "dialect": fmt.Sprintf("0x%04x", x.dialect)})})
	if !who.OK {
		if !l.done {
			delete(x.logins, m.login)
		}
		return fail(badLogin)
	}
	l.user, l.done, x.in = who.Name(), true, true
	x.peer.User = l.user
	flags := uint16(0)
	switch {
	case who.Anonymous:
		flags = 2
	case !who.Found:
		flags = 1
	case l.key == nil: // a session that logs in again keeps its keys
		l.keys(who.Key)
	}
	if l.key != nil {
		m.sign = l // the client checks this one to know that the server knows the password
	}
	return respond(flags, answer), true
}

// keys makes a session's keys of the one from the login.
func (l *login) keys(k []byte) {
	if l.dialect < 0x0300 {
		l.key = k
		return
	}
	names := [6]string{"SMB2AESCMAC", "SmbSign\x00", "SMB2AESCCM", "ServerIn \x00", "SMB2AESCCM", "ServerOut\x00"}
	if l.dialect >= 0x0311 {
		h := string(l.hash[:])
		names = [6]string{"SMBSigningKey", h, "SMBC2SCipherKey", h, "SMBS2CCipherKey", h}
	}
	l.key = derive(k, names[0], names[1])
	l.in, l.out = l.sealer(derive(k, names[2], names[3])), l.sealer(derive(k, names[4], names[5]))
}

// derive is the key derivation of NIST SP 800-108, in counter mode and for 128 bits.
func derive(k []byte, label, context string) []byte {
	h := hmac.New(sha256.New, k)
	_, _ = h.Write([]byte("\x00\x00\x00\x01" + label + "\x00\x00" + context + "\x00\x00\x00\x80"))
	return h.Sum(nil)[:16]
}

// signature is that of a whole message, in which its own place counts as zeros.
func (l *login) signature(b []byte) []byte {
	b = bytes.Clone(b)
	clear(b[48:64])
	if l.dialect >= 0x0300 {
		return cmac(l.key, b)
	}
	h := hmac.New(sha256.New, l.key)
	_, _ = h.Write(b)
	return h.Sum(nil)[:16]
}

func (l *login) sign(b []byte) {
	le.PutUint32(b[16:], le.Uint32(b[16:])|8)
	copy(b[48:64], l.signature(b))
}

func (l *login) signed(b []byte) bool { return hmac.Equal(l.signature(b), b[48:64]) }

// cmac is AES-CMAC, RFC 4493.
func cmac(key, b []byte) []byte {
	c, err := aes.NewCipher(key)
	if err != nil {
		return nil
	}
	double := func(k []byte) []byte {
		out := make([]byte, 16)
		for i := range out {
			out[i] = k[i] << 1
			if i < 15 {
				out[i] |= k[i+1] >> 7
			}
		}
		out[15] ^= 0x87 * (k[0] >> 7)
		return out
	}
	sub := make([]byte, 16)
	c.Encrypt(sub, sub)
	sub = double(sub)
	mac := make([]byte, 16)
	for len(b) > 16 {
		subtle.XORBytes(mac, mac, b[:16])
		c.Encrypt(mac, mac)
		b = b[16:]
	}
	end := make([]byte, 16)
	if copy(end, b) < 16 {
		end[len(b)] = 0x80
		sub = double(sub)
	}
	subtle.XORBytes(mac, mac, end)
	subtle.XORBytes(mac, mac, sub)
	c.Encrypt(mac, mac)
	return mac
}

// Ciphers.
const (
	ccm = 1 // AES-128-CCM
	gcm = 2 // AES-128-GCM
)

// pickCipher takes the server's favourite among those a client has: GCM, then CCM. 0 is none.
func pickCipher(b []byte) (pick uint16) {
	eachContext(b, func(kind uint16, data []byte) {
		if kind != 2 {
			return
		}
		for i := range min(num16(data, 0), 8) {
			if k := num16(data, 2+2*int(i)); k == ccm || k == gcm {
				pick = max(pick, k)
			}
		}
	})
	return pick
}

func (l *login) sealer(key []byte) cipher.AEAD {
	c, err := aes.NewCipher(key)
	if err != nil {
		return nil
	}
	switch l.cipher {
	case ccm:
		return &counter{c}
	case gcm:
		if a, err := cipher.NewGCM(c); err == nil {
			return a
		}
	}
	return nil
}

const sealLen = 52 // of the header before an encrypted message

// unseal decrypts a frame. The session is nil when it cannot be.
func (x *conn) unseal(b []byte) (*login, []byte) {
	if len(b) < sealLen+headLen {
		return nil, nil
	}
	l := x.logins[le.Uint64(b[44:])]
	if l == nil || l.in == nil {
		return nil, nil
	}
	out, err := l.in.Open(nil, b[20:20+l.in.NonceSize()], append(bytes.Clone(b[sealLen:]), b[4:20]...), b[20:sealLen])
	if err != nil || len(out) < headLen {
		return nil, nil
	}
	return l, out
}

func (l *login) encrypt(b []byte) []byte {
	h := make([]byte, sealLen, sealLen+len(b)+16)
	copy(h, "\xfdSMB")
	n := l.out.NonceSize()
	_, _ = rand.Read(h[20 : 20+n])
	le.PutUint32(h[36:], uint32(len(b))) //nolint:gosec // below maxFrame
	h[42] = 1
	le.PutUint64(h[44:], le.Uint64(b[40:]))
	out := l.out.Seal(h, h[20:20+n], b, h[20:sealLen])
	copy(out[4:20], out[len(out)-16:])
	return out[:len(out)-16]
}

// counter is AES in CCM mode (RFC 3610) with a nonce of 11 bytes and a tag of 16, which Go does not have.
type counter struct{ c cipher.Block }

func (c *counter) NonceSize() int { return 11 }
func (c *counter) Overhead() int  { return 16 }

// tag is the message's checksum, encrypted.
func (c *counter) tag(nonce, b, more []byte) []byte {
	mac := append(append(make([]byte, 0, 16), 0x40|7<<3|3), nonce...)                    // more data, a tag of 16, lengths of 4
	mac = append(mac, byte(len(b)>>24), byte(len(b)>>16), byte(len(b)>>8), byte(len(b))) //nolint:gosec // its bytes
	c.c.Encrypt(mac, mac)
	add := func(b []byte) {
		for len(b) > 0 {
			n := subtle.XORBytes(mac, mac, b[:min(16, len(b))])
			c.c.Encrypt(mac, mac)
			b = b[n:]
		}
	}
	add(append([]byte{byte(len(more) >> 8), byte(len(more))}, more...)) //nolint:gosec // 32 bytes
	add(b)
	first := append(append([]byte{3}, nonce...), 0, 0, 0, 0)
	c.c.Encrypt(first, first)
	subtle.XORBytes(mac, mac, first)
	return mac
}

func (c *counter) crypt(nonce, b []byte) []byte {
	out := make([]byte, len(b))
	cipher.NewCTR(c.c, append(append([]byte{3}, nonce...), 0, 0, 0, 1)).XORKeyStream(out, b)
	return out
}

func (c *counter) Seal(dst, nonce, b, more []byte) []byte {
	return append(append(dst, c.crypt(nonce, b)...), c.tag(nonce, b, more)...)
}

func (c *counter) Open(dst, nonce, b, more []byte) ([]byte, error) {
	if len(b) < 16 {
		return nil, errFrame
	}
	out := c.crypt(nonce, b[:len(b)-16])
	if !hmac.Equal(c.tag(nonce, out, more), b[len(b)-16:]) {
		return nil, errFrame
	}
	return append(dst, out...), nil
}
