package mysql

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // the protocol's
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"slices"
	"strings"
	"sync"

	"github.com/the-it-dept/honeypot/internal/services/net/wire"
)

// Capabilities, of which the server claims all but the last.
const (
	capConnectDB   = 1 << 3
	capSSL         = 1 << 11
	capSecure      = 1 << 15
	capPluginAuth  = 1 << 19
	capAttrs       = 1 << 20
	capLenencAuth  = 1 << 21
	capDeprecEOF   = 1 << 24
	capQueryAttrs  = 1 << 27
	capabilities   = 0xdfffffff
	capProtocol41  = 1 << 9
	nativePassword = "mysql_native_password" //nolint:gosec // the name of a method
	sha2Password   = "caching_sha2_password" //nolint:gosec // the same
	clearPassword  = "mysql_clear_password"
	socketPeer     = "auth_socket"
)

// salt is 20 random bytes a C string can hold.
func salt() []byte {
	b := make([]byte, 20)
	_, _ = rand.Read(b)
	for i := range b {
		if b[i] = b[i]&0x7f | 1; b[i] == '$' {
			b[i] = '%'
		}
	}
	return b
}

func greeting(version string, id uint32, salt []byte) []byte {
	b := append([]byte{10}, version...)
	b = binary.LittleEndian.AppendUint32(append(b, 0), id)
	b = append(append(b, salt[:8]...), 0)
	b = append(b, 0xff, 0xff, 0xff, 2, 0, 0xff, 0xdf, 21)
	b = append(append(b, make([]byte, 10)...), salt[8:]...)
	b = append(append(b, 0), sha2Password...)
	return append(b, 0)
}

// response is what a client says about itself, and its first attempt at the password.
type response struct {
	caps         uint32
	charset      byte
	user, db     string
	auth         []byte
	plugin       string
	attrs        map[string]string
	clientPacket uint32
}

var errResponse = errors.New("mysql: bad handshake response")

// cursor takes fields from a packet. Once something is missing, everything is empty and bad is set.
type cursor struct {
	b   []byte
	bad bool
}

func (c *cursor) take(n uint64) []byte {
	if n > uint64(len(c.b)) {
		c.b, c.bad = nil, true
		return nil
	}
	v := c.b[:n]
	c.b = c.b[n:]
	return v
}

func (c *cursor) u8() byte {
	if v := c.take(1); v != nil {
		return v[0]
	}
	return 0
}

func (c *cursor) text() string {
	i := bytes.IndexByte(c.b, 0)
	if i < 0 { // some clients leave the last terminator out
		return string(c.take(uint64(len(c.b))))
	}
	v := string(c.take(uint64(i)))
	c.take(1)
	return v
}

func (c *cursor) lenenc() uint64 {
	var w [8]byte
	switch v := c.u8(); v {
	case 0xfc:
		copy(w[:], c.take(2))
	case 0xfd:
		copy(w[:], c.take(3))
	case 0xfe:
		copy(w[:], c.take(8))
	case 0xfb, 0xff:
		return 0
	default:
		return uint64(v)
	}
	return binary.LittleEndian.Uint64(w[:])
}

func (c *cursor) str() string { return string(c.take(c.lenenc())) }

func parseResponse(p []byte) (r response, err error) {
	c := &cursor{b: p}
	if len(p) < 2 {
		return r, errResponse
	}
	r.caps = uint32(binary.LittleEndian.Uint16(p))
	if r.caps&capProtocol41 == 0 { // from before 4.1
		c.take(2)
		c.take(3)
		r.user, r.auth = c.text(), nil
		r.auth = c.take(uint64(len(c.b)))
		return r, nil
	}
	h := c.take(32)
	if h == nil {
		return r, errResponse
	}
	r.caps, r.clientPacket, r.charset = binary.LittleEndian.Uint32(h), binary.LittleEndian.Uint32(h[4:]), h[8]
	if len(c.b) == 0 {
		return r, nil // a request for TLS
	}
	r.user = c.text()
	switch {
	case r.caps&capLenencAuth != 0:
		r.auth = c.take(c.lenenc())
	case r.caps&capSecure != 0:
		r.auth = c.take(uint64(c.u8()))
	default:
		r.auth = []byte(c.text())
	}
	if c.bad {
		return r, errResponse
	}
	if r.caps&capConnectDB != 0 && len(c.b) > 0 {
		r.db = c.text()
	}
	if r.caps&capPluginAuth != 0 && len(c.b) > 0 {
		r.plugin = c.text()
	}
	if r.caps&capAttrs != 0 && len(c.b) > 0 {
		a := &cursor{b: c.take(c.lenenc())}
		r.attrs = map[string]string{}
		for len(a.b) > 0 && len(r.attrs) < 32 {
			k := a.str()
			v := a.str()
			r.attrs[k] = v
		}
	}
	return r, nil
}

func sha(parts ...[]byte) []byte {
	h := sha1.New() //nolint:gosec // the protocol's
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

func sha2(parts ...[]byte) []byte {
	h := sha256.New()
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

func xor(a, b []byte) []byte {
	out := make([]byte, len(a))
	subtle.XORBytes(out, a, b)
	return out
}

// native is mysql_native_password's answer to a salt.
func native(password string, salt []byte) []byte {
	if password == "" {
		return nil
	}
	one := sha([]byte(password))
	return xor(one, sha(salt, sha(one)))
}

// caching is caching_sha2_password's quick answer.
func caching(password string, salt []byte) []byte {
	if password == "" {
		return nil
	}
	one := sha2([]byte(password))
	return xor(one, sha2(sha2(one), salt))
}

// key is the server's RSA key, which clients without TLS use to send their password.
var key = sync.OnceValues(func() (*rsa.PrivateKey, []byte) {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, nil
	}
	der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	return k, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
})

// guesses is how many passwords a hash that a client sent is tried against.
const guesses = 4000

// login finds the password, by asking for it in full where the client will send it, and decides on it.
func (x *conn) login(r response) bool {
	s, users := x.c.Sess, x.src.Accounts
	more := []any{"plugin", r.plugin}
	if len(r.attrs) > 0 {
		more = append(more, "attributes", r.attrs)
	}
	if r.db != "" {
		more = append(more, "database", r.db)
	}
	known := r.user == "root"
	answer := func(ok, given bool) bool {
		if !ok {
			x.fail(1045, "28000", "Access denied for user '"+r.user+"'@'"+x.host+"' (using password: "+map[bool]string{true: "YES", false: "NO"}[given]+")")
			_ = x.flush()
		}
		return ok
	}
	have := func(password, method string) bool {
		return answer(users.Password(x.d, s, r.user, password, known, append([]any{"method", method}, more...)...), password != "")
	}
	// unread decides by what was sent when the password itself cannot be had.
	unread := func(kind string, sum, salt []byte, f func(string, []byte) []byte) bool {
		return users.Proof(x.d, s, r.user, "$mysql$"+kind+"$"+hex.EncodeToString(salt)+"*"+hex.EncodeToString(sum), known, guesses,
			func(p string) bool { return bytes.Equal(f(p, salt), sum) }, append([]any{"method", kind}, more...)...)
	}
	if r.plugin == socketPeer && x.peer != "" && x.peer == r.user { // as Ubuntu sets root up
		wire.Login(s, r.user, "", true, append([]any{"method", socketPeer}, more...)...)
		return true
	}
	if a, _ := users.Get(r.user); x.peer != "" && x.peer != r.user && known && a.Pass == nil {
		x.fail(1698, "28000", "Access denied for user 'root'@'localhost'")
		_ = x.flush()
		wire.Login(s, r.user, strings.TrimRight(string(r.auth), "\x00"), false, append([]any{"method", socketPeer}, more...)...)
		return false
	}
	if r.plugin == clearPassword {
		return have(strings.TrimRight(string(r.auth), "\x00"), clearPassword)
	}
	challenge := x.salt
	if r.plugin != sha2Password {
		if len(r.auth) == 0 && r.plugin == "" {
			return have("", "none")
		}
		match := func(p string) bool { return bytes.Equal(native(p, challenge), r.auth) }
		if a, ok := users.Get(r.user); ok && a.Pass != nil && match(string(*a.Pass)) {
			return have(string(*a.Pass), nativePassword)
		}
		if p, ok := x.d.Access.Lured(match); ok {
			return have(p, nativePassword)
		}
		if p, ok := wire.Crack(r.user, match); ok {
			return have(p, nativePassword)
		}
		// Ask for the newer method, as this version of the server would. A client too old to know it, or one that hung up on
		// us the last time, is judged by what it has sent.
		if r.caps&capPluginAuth == 0 || len(r.attrs) == 0 || x.src.old.Load() {
			return answer(unread(nativePassword, r.auth, challenge, native), true)
		}
		challenge = salt()
		if x.write(slices.Concat([]byte{0xfe}, []byte(sha2Password), []byte{0}, challenge, []byte{0})) != nil {
			return false
		}
		b, err := x.read()
		if err != nil {
			x.src.old.Store(true)
			unread(nativePassword, r.auth, x.salt, native)
			return false
		}
		r.auth = b
	}
	if len(r.auth) == 0 || len(r.auth) == 1 && r.auth[0] == 0 {
		return have("", sha2Password)
	}
	if x.write([]byte{1, 4}) != nil { // not in the cache: send it in full
		return false
	}
	b, err := x.read()
	if err == nil && len(b) == 1 && b[0] == 2 {
		k, public := key()
		if k == nil || x.write(append([]byte{1}, public...)) != nil {
			return false
		}
		if b, err = x.read(); err == nil {
			plain, derr := rsa.DecryptOAEP(sha1.New(), nil, k, b, nil) //nolint:gosec // the protocol's
			if derr != nil {
				return answer(unread(sha2Password, r.auth, challenge, caching), true)
			}
			for i := range plain {
				plain[i] ^= challenge[i%len(challenge)]
			}
			return have(strings.TrimRight(string(plain), "\x00"), "rsa")
		}
	}
	if err != nil { // it will not send the password without TLS
		unread(sha2Password, r.auth, challenge, caching)
		return false
	}
	if _, secure := x.c.Conn.(*tls.Conn); !secure && !bytes.HasSuffix(b, []byte{0}) {
		return answer(unread(sha2Password, r.auth, challenge, caching), true)
	}
	return have(strings.TrimRight(string(b), "\x00"), "clear")
}
