package web

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"math/rand/v2"
)

const alnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

func random(alphabet string, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = alphabet[rand.IntN(len(alphabet))] //nolint:gosec // it opens nothing
	}
	return string(b)
}

// RandomToken returns n random letters and digits.
func RandomToken(n int) string { return random(alnum, n) }

// RandomHex returns 2n random hex digits.
func RandomHex(n int) string { return random("0123456789abcdef", 2*n) }

// UUID returns a random UUID.
func UUID() string {
	h := []byte(RandomHex(16))
	h[12], h[16] = '4', "89ab"[h[16]%4]
	return string(h[:8]) + "-" + string(h[8:12]) + "-" + string(h[12:16]) + "-" + string(h[16:20]) + "-" + string(h[20:])
}

// JWT is a well-formed token signed with a key from the seed. No service checks one.
func (r *Req) JWT(claims O) string {
	enc := base64.RawURLEncoding.EncodeToString
	s := enc([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." + enc([]byte(Compact.JSON(claims)))
	h := hmac.New(sha256.New, []byte(r.M.Seed.Hex("jwt/"+r.Sess.Service, 64)))
	h.Write([]byte(s))
	return s + "." + enc(h.Sum(nil))
}

// Page is a plain HTML document.
func Page(title, body string) string {
	return "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<title>" + title + "</title>\n</head>\n<body>\n" + body + "\n</body>\n</html>\n"
}
