package mail

import (
	"crypto/hmac"
	"crypto/md5" //nolint:gosec // CRAM-MD5 is what it says
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math/rand/v2"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/svc"
)

var (
	errAborted = errors.New("the client gave up")
	errBase64  = errors.New("not base64")
	errMethod  = errors.New("no such method")
)

func unbase64(s string) (string, error) {
	s = strings.TrimRight(strings.TrimSpace(s), "=")
	b, err := base64.RawStdEncoding.DecodeString(s)
	if err != nil {
		return "", errBase64
	}
	return string(b), nil
}

// sasl carries out an AUTH exchange and records what it learns. ask sends a challenge, in base64, and returns the answer.
// initial is what came with the command, if anything did.
func sasl(s *svc.Session, host, method, initial string, ask func(challenge string) (string, error)) (user string, err error) {
	answer := func(challenge string) (string, error) {
		l, err := ask(base64.StdEncoding.EncodeToString([]byte(challenge)))
		if err != nil {
			return "", err
		}
		if strings.TrimSpace(l) == "*" {
			return "", errAborted
		}
		return unbase64(l)
	}
	first := func(challenge string) (string, error) {
		switch initial {
		case "":
			return answer(challenge)
		case "=":
			return "", nil
		}
		return unbase64(initial)
	}
	switch strings.ToUpper(method) {
	case "PLAIN":
		v, err := first("")
		if err != nil {
			return "", err
		}
		p := strings.SplitN(v, "\x00", 3)
		if len(p) != 3 {
			return "", errBase64
		}
		if p[1] == "" {
			p[1] = p[0]
		}
		wire.Login(s, p[1], p[2], true, "method", "PLAIN")
		return p[1], nil
	case "LOGIN":
		user, err := first("Username:")
		if err != nil {
			return "", err
		}
		pw, err := answer("Password:")
		if err != nil {
			return "", err
		}
		wire.Login(s, user, pw, true, "method", "LOGIN")
		return user, nil
	case "CRAM-MD5":
		challenge := fmt.Sprintf("<%d.%d@%s>", rand.Uint64(), time.Now().Unix(), host) //nolint:gosec // it guards nothing
		v, err := answer(challenge)
		if err != nil {
			return "", err
		}
		i := strings.LastIndexByte(v, ' ')
		if i < 0 {
			return "", errBase64
		}
		user, digest := v[:i], v[i+1:]
		wire.Hashed(s, user, "CRAM-MD5", "$cram_md5$"+base64.StdEncoding.EncodeToString([]byte(challenge))+"$"+base64.StdEncoding.EncodeToString([]byte(v)), func(p string) bool {
			h := hmac.New(md5.New, []byte(p))
			h.Write([]byte(challenge))
			return hex.EncodeToString(h.Sum(nil)) == digest
		})
		return user, nil
	}
	return "", errMethod
}
