package ntlm

import (
	"crypto/des" //nolint:gosec // NTLM is made of old ciphers
	"crypto/hmac"
	"crypto/md5" //nolint:gosec // as above
	"crypto/rand"
	"crypto/rc4" //nolint:gosec // as above
	"encoding/hex"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/md4" //nolint:gosec,staticcheck // as above

	"github.com/the-it-dept/honeypot/internal/access"
	"github.com/the-it-dept/honeypot/internal/svc"
)

// Exchange is one login, from the client's first message to its last. The zero value will not do: use Start.
type Exchange struct {
	d         svc.Deps
	src       netip.Addr
	challenge [8]byte
}

// Start begins a login by a client at src.
func Start(d svc.Deps, src netip.Addr) *Exchange {
	e := &Exchange{d: d, src: src}
	_, _ = rand.Read(e.challenge[:])
	return e
}

// Challenge answers the client's first message.
func (e *Exchange) Challenge(m Message) []byte { return message2(e.d.Machine, e.challenge, m.flags) }

// Login is what became of an exchange.
type Login struct {
	Message
	// OK says that the client is who it says. Password is the one that explains its answer, if Found.
	OK, Found bool
	Password  string
	// Key is the session's, 16 bytes. It is nil unless the password was found.
	Key []byte
	// Hash is the client's answer as hashcat and John read it: mode 5600 for NTLMv2, 5500 for the older one.
	Hash string

	signed bool // each side has signed the list of mechanisms already
}

// Name is the user with the domain, if there is one that says something.
func (l *Login) Name() string {
	if l.Domain == "" || l.Domain == "." {
		return l.User
	}
	return l.Domain + `\` + l.User
}

// Data are the fields for the event of the login.
func (l *Login) Data(more map[string]any) map[string]any {
	more["accepted"], more["domain"], more["workstation"] = l.OK, l.Domain, l.Workstation
	if _, has := more["method"]; !has {
		more["method"] = "ntlm"
	}
	if l.Hash != "" {
		more[map[bool]string{true: "netntlmv2", false: "netntlmv1"}[len(l.nt) > 24]] = l.Hash
	}
	return more
}

// Finish answers the client's last message. need says that the protocol cannot go on without the session's key, so a
// login whose password cannot be found is refused, and the next one gets its chance.
func (e *Exchange) Finish(m Message, need bool) Login {
	l := Login{Message: m}
	if m.Anonymous || len(m.nt) < 24 {
		return l
	}
	l.Hash = e.hash(&m)
	user, known := access.Windows(m.User)
	test := e.matcher(&m)
	match := func(pass string) bool { return test(NTHash(pass)) != nil }
	const all = 2000 // each takes microseconds
	ask := e.d.Access.Prove
	if need {
		ask = e.d.Access.Guess
	}
	l.Password, l.Found, l.OK = ask(e.src, user, known, all, match)
	if !l.Found && l.OK {
		if pass, found := search(user, match); found {
			// The policy takes it for the one that it could not guess.
			l.Password, l.Found, l.OK = pass, true, e.d.Access.Password(e.src, user, pass, known)
		} else if need {
			l.OK = false
		}
	}
	if l.Found {
		l.Key = m.session(test(NTHash(l.Password)))
	}
	return l
}

// hash is the answer in the form of the crackers.
func (e *Exchange) hash(m *Message) string {
	h := hex.EncodeToString
	if len(m.nt) > 24 {
		return m.User + "::" + m.Domain + ":" + h(e.challenge[:]) + ":" + h(m.nt[:16]) + ":" + h(m.nt[16:])
	}
	return m.User + "::" + m.Domain + ":" + h(m.lm) + ":" + h(m.nt) + ":" + h(e.challenge[:])
}

// NTHash is what Windows keeps of a password.
func NTHash(pass string) []byte {
	h := md4.New() //nolint:gosec // as above
	_, _ = h.Write(encode(pass))
	return h.Sum(nil)
}

func mac(key []byte, parts ...[]byte) []byte {
	h := hmac.New(md5.New, key)
	for _, p := range parts {
		_, _ = h.Write(p)
	}
	return h.Sum(nil)
}

// matcher returns a function that says whether a password's hash explains the client's answer: it returns the key that
// comes of it, or nil.
func (e *Exchange) matcher(m *Message) func(nt []byte) (key []byte) {
	c := e.challenge[:]
	if len(m.nt) > 24 {
		who := encode(strings.ToUpper(m.User) + m.Domain)
		return func(nt []byte) []byte {
			k := mac(nt, who)
			if p := mac(k, c, m.nt[16:]); string(p) == string(m.nt[:16]) {
				return mac(k, p)
			}
			return nil
		}
	}
	mixed := m.flags&flagExtended != 0 && len(m.lm) == 24
	if mixed { // the client's own challenge is in the other answer
		h := md5.Sum(append(append([]byte{}, c...), m.lm[:8]...)) //nolint:gosec // as above
		c = h[:8]
	}
	return func(nt []byte) []byte {
		if string(threeDES(nt, c)) != string(m.nt) {
			return nil
		}
		h := md4.New() //nolint:gosec // as above
		_, _ = h.Write(nt)
		if k := h.Sum(nil); !mixed {
			return k
		} else {
			return mac(k, e.challenge[:], m.lm[:8])
		}
	}
}

// threeDES is the old answer: the challenge encrypted with each third of the hash.
func threeDES(key, c []byte) []byte {
	key = append(append([]byte{}, key...), 0, 0, 0, 0, 0)
	out := make([]byte, 24)
	for i := range 3 {
		b, err := des.NewCipher(SpreadKey(key[7*i:][:7])) //nolint:gosec // as above
		if err != nil {
			return nil
		}
		b.Encrypt(out[8*i:], c)
	}
	return out
}

// SpreadKey makes a DES key of seven bytes.
func SpreadKey(k []byte) []byte {
	out := make([]byte, 8)
	for i := range out {
		var v byte
		if i > 0 {
			v = k[i-1] << (8 - i)
		}
		if i < 7 {
			v |= k[i] >> i
		}
		out[i] = v &^ 1
	}
	return out
}

// session is the key of the session, given the one that comes of the answer.
func (m *Message) session(key []byte) []byte {
	if m.flags&flagKeyExchange == 0 || len(m.key) != 16 {
		return key
	}
	c, err := rc4.NewCipher(key) //nolint:gosec // as above
	if err != nil {
		return key
	}
	out := make([]byte, 16)
	c.XORKeyStream(out, m.key)
	return out
}

// searching holds one search at a time, and when the last began: somebody who sends one odd password after another must
// not get a processor for it.
var searching struct {
	sync.Mutex
	last time.Time
}

const (
	searchFor   = 80 * time.Millisecond
	searchEvery = 400 * time.Millisecond
)

// search looks a little further than the common passwords: the same with the endings people give them.
func search(user string, match func(string) bool) (string, bool) {
	if !searching.TryLock() {
		return "", false
	}
	defer searching.Unlock()
	began := time.Now()
	if began.Sub(searching.last) < searchEvery {
		return "", false
	}
	searching.last = began
	common := access.Candidates(user)
	for _, end := range []string{"!", "1", "123", "@123", "#", "@", "1!", "123!", "2026", "2025", "2024", "@2026", "@2025", "@2024", "!@#", "01", "12", "1234", "$", ".", "#1", "00", "@1", "@1234", "#123", "!123", "2023", "@2023", "2026!", "2025!"} {
		for i, w := range common {
			if i&63 == 0 && time.Since(began) > searchFor {
				return "", false
			}
			if match(w + end) {
				return w + end, true
			}
			if c := w[0]; c >= 'a' && c <= 'z' && match(string(c-32)+w[1:]+end) {
				return string(c-32) + w[1:] + end, true
			}
		}
	}
	return "", false
}

// Nonce is the challenge alone, for a protocol from before NTLM had messages.
func (e *Exchange) Nonce() []byte { return e.challenge[:] }

// Bare makes the message of a client that sends its two answers without one.
func Bare(user, domain string, lm, nt []byte) Message {
	return Message{Kind: Authenticate, User: user, Domain: domain, lm: lm, nt: nt, Anonymous: user == "" && len(nt) == 0}
}
