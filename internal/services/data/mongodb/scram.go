package mongodb

import (
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"sync"

	"github.com/the-it-dept/honeypot/internal/services/net/wire"
)

// SCRAM never shows the server the password, and the server has to prove that it knows it too. So a login succeeds only
// with one of the common passwords; for any other, what was sent is recorded in a form that can be cracked later.

const rounds = 15000

type scram struct {
	user, nonce, first, server string
	proved                     bool
}

// salted holds the slow part of the hash for each common password. The salt is the install's own.
type saltedKeys struct {
	once sync.Once
	pw   []string
	key  [][]byte
}

var salted saltedKeys

func (k *saltedKeys) load(salt []byte) {
	k.once.Do(func() {
		for _, p := range wire.Common {
			b, err := pbkdf2.Key(sha256.New, p, salt, rounds, 32)
			if err == nil {
				k.pw, k.key = append(k.pw, p), append(k.key, b)
			}
		}
	})
}

func mac(key []byte, s string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(s))
	return h.Sum(nil)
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
		b = []byte(cmd.str("payload"))
	}
	p := string(b)
	bad := failure(18, "AuthenticationFailed", "Authentication failed.")
	reply := func(s string, done bool) doc {
		return doc{{"conversationId", 1}, {"done", done}, {"payload", []byte(s)}, {"ok", 1.0}}
	}
	if m := cmd.str("mechanism"); m != "" { // the start
		if m == "PLAIN" {
			f := strings.Split(p, "\x00")
			if len(f) == 3 {
				wire.Login(x.c.Sess, f[1], f[2], true, "method", "PLAIN", "database", db)
				return reply("", true)
			}
			return bad
		}
		a := attrs(strings.TrimPrefix(strings.TrimPrefix(p, "n,,"), "y,,"))
		user := strings.NewReplacer("=2C", ",", "=3D", "=").Replace(a["n"])
		if m != "SCRAM-SHA-256" || a["r"] == "" {
			wire.Login(x.c.Sess, user, "", false, "method", m, "database", db, "note", "sent, not readable")
			return bad
		}
		salt := []byte(x.d.Machine.Seed.Hex("mongo/salt", 28))
		var n [18]byte
		_, _ = rand.Read(n[:])
		s := &scram{user: user, nonce: a["r"] + base64.StdEncoding.EncodeToString(n[:])}
		s.first = "n=" + a["n"] + ",r=" + a["r"]
		s.server = "r=" + s.nonce + ",s=" + base64.StdEncoding.EncodeToString(salt) + ",i=15000"
		x.scram = s
		return reply(s.server, false)
	}
	s := x.scram
	switch {
	case s == nil:
		return bad
	case s.proved:
		return reply("", true)
	}
	x.scram = nil
	i := strings.LastIndex(p, ",p=")
	if i < 0 {
		return bad
	}
	proof, err := base64.StdEncoding.DecodeString(p[i+3:])
	if err != nil || len(proof) != sha256.Size {
		return bad
	}
	msg := s.first + "," + s.server + "," + p[:i]
	salted.load([]byte(x.d.Machine.Seed.Hex("mongo/salt", 28)))
	for j, k := range salted.key {
		ck := mac(k, "Client Key")
		stored := sha256.Sum256(ck)
		want := make([]byte, len(ck))
		subtle.XORBytes(want, ck, mac(stored[:], msg))
		if hmac.Equal(want, proof) {
			wire.Login(x.c.Sess, s.user, salted.pw[j], true, "method", "SCRAM-SHA-256", "database", db)
			s.proved, x.scram = true, s
			return reply("v="+base64.StdEncoding.EncodeToString(mac(mac(k, "Server Key"), msg)), false)
		}
	}
	wire.Login(x.c.Sess, s.user, "", false, "method", "SCRAM-SHA-256", "database", db, "hash", "$mongodb-scram$*1*"+hex.EncodeToString([]byte(s.user))+"*15000*"+msg+"*"+hex.EncodeToString(proof), "note", "sent, not readable")
	return bad
}
