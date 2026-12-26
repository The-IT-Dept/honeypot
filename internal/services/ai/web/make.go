package web

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/rand/v2"
	"strings"

	"github.com/the-it-dept/honeypot/internal/world"
)

// Alnum are the letters and digits of a token.
const Alnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

func random(alphabet string, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = alphabet[rand.IntN(len(alphabet))] //nolint:gosec // it opens nothing
	}
	return string(b)
}

// RandomToken returns n random letters and digits.
func RandomToken(n int) string { return random(Alnum, n) }

// RandomHex returns 2n random hex digits.
func RandomHex(n int) string { return random("0123456789abcdef", 2*n) }

// RandomDigits returns n random digits, of which the first is not 0.
func RandomDigits(n int) string { return random("123456789", 1) + random("0123456789", n-1) }

// UUID returns a random UUID.
func UUID() string {
	h := []byte(RandomHex(16))
	h[12], h[16] = '4', "89ab"[h[16]%4]
	return string(h[:8]) + "-" + string(h[8:12]) + "-" + string(h[12:16]) + "-" + string(h[16:20]) + "-" + string(h[20:])
}

// JWT is a well-formed token signed with a key from the seed.
func (r *Req) JWT(claims O) string {
	enc := base64.RawURLEncoding.EncodeToString
	return r.sign(enc([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." + enc([]byte(Compact.JSON(claims))))
}

func (r *Req) sign(s string) string {
	h := hmac.New(sha256.New, []byte(world.TokenKey(r.M, r.Sess.Service)))
	h.Write([]byte(s))
	return s + "." + base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}

// Token reports whether t lets its bearer in: a web token that the product signed does, and otherwise the first one that
// the source shows, as with passwords.
func (r *Req) Token(t string) bool {
	switch t {
	case "", "null", "undefined", "None", "nil": // what a script sends that got none
		return false
	}
	if r.Claims(t) != nil {
		return true
	}
	return r.Deps.Access.Password(r.Sess.Src.Addr(), r.Sess.Service+" token", t, true)
}

// Claims are what a web token says that the product signed, or nil for any other.
func (r *Req) Claims(t string) O {
	from, i := strings.IndexByte(t, '.'), strings.LastIndexByte(t, '.')
	if from <= 0 || from == i || len(t) > 8<<10 || !hmac.Equal([]byte(r.sign(t[:i])), []byte(t)) {
		return nil
	}
	b, _ := base64.RawURLEncoding.DecodeString(t[from+1 : i])
	v, _ := Parse(b)
	o, _ := v.(O)
	return o
}

// LooksSigned reports whether t has the form of a web token, whoever made it.
func LooksSigned(t string) bool {
	p := strings.Split(t, ".")
	if len(p) != 3 || p[1] == "" || p[2] == "" {
		return false
	}
	b, err := base64.RawURLEncoding.DecodeString(p[0])
	return err == nil && json.Valid(b) && b[0] == '{'
}

// Bearer is the credential in the headers, or in the first of these cookies that there is.
func (r *Req) Bearer(cookies ...string) string {
	if k := r.Key(); k != "" {
		return k
	}
	for _, n := range cookies {
		if c, err := r.Cookie(n); err == nil && c.Value != "" {
			return c.Value
		}
	}
	return ""
}

// Page is a plain HTML document.
func Page(title, body string) string {
	return "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<title>" + title + "</title>\n</head>\n<body>\n" + body + "\n</body>\n</html>\n"
}
