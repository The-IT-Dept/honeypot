package mongodb

import (
	"crypto/hmac"
	"crypto/md5" //nolint:gosec // the protocol chose it
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // the same
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"hash"
	"hash/fnv"
	"strconv"
	"strings"
	"sync"

	"github.com/the-it-dept/honeypot/internal/services/net/wire"
)

// SCRAM never shows the server the password, and the server has to prove that it knows it too. So a login succeeds only
// with a password that can be guessed; for any other, what was sent is recorded in a form that can be cracked later.

type mechanism struct {
	name   string
	new    func() hash.Hash
	size   int // of the hash
	salt   int
	rounds int
}

var mechanisms = []mechanism{{"SCRAM-SHA-256", sha256.New, sha256.Size, 28, 15000}, {"SCRAM-SHA-1", sha1.New, sha1.Size, 16, 10000}}

const guesses = 100

type scram struct {
	*mechanism
	user, nonce, first, server string
	salt                       []byte
	proved                     bool
	short                      bool // the client wants no empty last exchange
}

// keys remembers the slow part of the hash of a password. Only one is worked out at a time, however many ask.
type keys struct {
	mu sync.Mutex
	m  map[string][]byte
}

func (k *keys) get(m *mechanism, user, pass string, salt []byte) []byte {
	if m.size == sha1.Size {
		h := md5.Sum([]byte(user + ":mongo:" + pass)) //nolint:gosec // the protocol chose it
		pass = hex.EncodeToString(h[:])
	}
	id := m.name + string(salt) + pass
	k.mu.Lock()
	defer k.mu.Unlock()
	if b := k.m[id]; b != nil {
		return b
	}
	b, err := pbkdf2.Key(m.new, pass, salt, m.rounds, m.size)
	if err != nil {
		return nil
	}
	if k.m == nil || len(k.m) >= 8192 {
		k.m = map[string][]byte{}
	}
	k.m[id] = b
	return b
}

func (m *mechanism) mac(key []byte, s string) []byte {
	h := hmac.New(m.new, key)
	h.Write([]byte(s))
	return h.Sum(nil)
}

func (m *mechanism) sum(b []byte) []byte { h := m.new(); h.Write(b); return h.Sum(nil) }

// saltFor is the same for a user at every visit. There are not many, so that a list of names costs no work without end.
func (s *service) saltFor(m *mechanism, user string) []byte {
	h := fnv.New32a()
	_, _ = h.Write([]byte(user))
	b, _ := hex.DecodeString(s.d.Machine.Seed.Hex("mongo/"+m.name+"/"+strconv.Itoa(int(h.Sum32()%64)), 2*m.salt))
	return b
}

// credentials is what is kept of a password in admin.system.users.
func (x *conn) credentials(user, pass string) doc {
	d := doc{}
	for i := len(mechanisms) - 1; i >= 0; i-- {
		m := &mechanisms[i]
		salt := x.saltFor(m, user)
		k := x.keys.get(m, user, pass, salt)
		b64 := base64.StdEncoding.EncodeToString
		d = append(d, field{m.name, doc{{"iterationCount", m.rounds}, {"salt", b64(salt)}, {"storedKey", b64(m.sum(m.mac(k, "Client Key")))}, {"serverKey", b64(m.mac(k, "Server Key"))}}})
	}
	return d
}

// attrs splits "n=user,r=nonce".
func attrs(s string) map[string]string {
	m := map[string]string{}
	for p := range strings.SplitSeq(s[:min(len(s), 2048)], ",") {
		if k, v, ok := strings.Cut(p, "="); ok && len(m) < 16 {
			m[k] = v
		}
	}
	return m
}

func (x *conn) sasl(cmd doc, db string) doc {
	b, _ := cmd.get("payload").([]byte)
	if b == nil {
		var err error
		if b, err = base64.StdEncoding.DecodeString(cmd.str("payload")); err != nil {
			return failure(10270, "Location10270", "Failed decoding SASL payload: invalid base64")
		}
	}
	p := string(b)
	bad := failure(18, "AuthenticationFailed", "Authentication failed.")
	reply := func(s string, done bool) doc {
		return doc{{"conversationId", 1}, {"done", done}, {"payload", []byte(s)}, {"ok", 1.0}}
	}
	if cmd.get("saslStart") != nil {
		m := cmd.str("mechanism")
		if m == "" {
			return failure(40414, "IDLFailedToParse", "BSON field 'saslStart.mechanism' is missing but a required field")
		}
		x.scram = nil
		if m == "PLAIN" {
			f := strings.Split(p, "\x00")
			if len(f) == 3 && x.st.users.Password(x.d, x.c.Sess, f[1], f[2], known(f[1]), "method", "PLAIN", "database", db) {
				x.name, x.authDB = f[1], db
				return reply("", true)
			}
			return bad
		}
		a := attrs(strings.TrimPrefix(strings.TrimPrefix(p, "n,,"), "y,,"))
		user := strings.NewReplacer("=2C", ",", "=3D", "=").Replace(a["n"])
		s := &scram{user: user}
		for i := range mechanisms {
			if mechanisms[i].name == m {
				s.mechanism = &mechanisms[i]
			}
		}
		if s.mechanism == nil || a["r"] == "" {
			wire.Login(x.c.Sess, user, "", false, "method", m, "database", db, "note", "sent, not readable")
			if s.mechanism == nil {
				return failure(334, "MechanismUnavailable", "Received authentication for mechanism "+m+" which is not enabled")
			}
			return bad
		}
		s.salt = x.saltFor(s.mechanism, user)
		var n [24]byte
		_, _ = rand.Read(n[:])
		s.nonce = a["r"] + base64.StdEncoding.EncodeToString(n[:])
		s.first = "n=" + a["n"] + ",r=" + a["r"]
		s.server = "r=" + s.nonce + ",s=" + base64.StdEncoding.EncodeToString(s.salt) + ",i=" + strconv.Itoa(s.rounds)
		o, _ := cmd.get("options").(doc)
		s.short = o.get("skipEmptyExchange") == true
		x.scram = s
		return reply(s.server, false)
	}
	s := x.scram
	switch {
	case s == nil:
		return failure(17, "ProtocolError", "No SASL session state found")
	case s.proved:
		x.scram = nil
		return reply("", true)
	}
	x.scram = nil
	i := strings.LastIndex(p, ",p=")
	if i < 0 {
		return bad
	}
	proof, err := base64.StdEncoding.DecodeString(p[i+3:])
	if err != nil || len(proof) != s.size || attrs(p)["r"] != s.nonce {
		return bad
	}
	msg := s.first + "," + s.server + "," + p[:i]
	b64 := base64.StdEncoding.EncodeToString
	// All that it takes to try passwords: the user, rounds, salt, signed text and proof.
	line := strings.Join([]string{"$" + strings.ToLower(s.name) + "$", b64([]byte(s.user)), strconv.Itoa(s.rounds), b64(s.salt), b64([]byte(msg)), b64(proof)}, "*")
	pass, ok := x.st.users.Mutual(x.d, x.c.Sess, s.user, line, known(s.user), guesses, func(pass string) bool {
		ck := s.mac(x.keys.get(s.mechanism, s.user, pass, s.salt), "Client Key")
		want := make([]byte, len(ck))
		subtle.XORBytes(want, ck, s.mac(s.sum(ck), msg))
		return hmac.Equal(want, proof)
	}, "method", s.name, "database", db)
	if !ok {
		return bad
	}
	s.proved, x.scram = true, s
	x.name, x.authDB = s.user, db
	return reply("v="+b64(s.mac(s.mac(x.keys.get(s.mechanism, s.user, pass, s.salt), "Server Key"), msg)), s.short)
}

func known(user string) bool { return user == "admin" || user == "root" }
