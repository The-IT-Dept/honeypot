package wire

import (
	"crypto/md5" //nolint:gosec // the protocols chose it
	"encoding/hex"
	"regexp"
	"strings"

	"github.com/the-it-dept/honeypot/internal/svc"
)

// Common are the passwords that brute-forcers try most. When a protocol sends only a hash of the password, these are
// tried against it, so that most guesses are still recorded in clear.
var Common = strings.Fields(`123456 password 12345678 admin root 1234 12345 123456789 qwerty 111111 123123 1234567890 1234567 000000
	abc123 password1 admin123 root123 toor test guest user postgres mysql oracle redis mongodb P@ssw0rd p@ssw0rd Passw0rd passw0rd
	Password1 Admin123 admin@123 Admin@123 root@123 Root@123 1q2w3e4r 1qaz2wsx qwerty123 changeme default letmein welcome secret
	master 654321 888888 666666 123qwe test123 pass 123 1 0000 1111 public private asterisk 100 1000 1001 cisco ubnt support alpine
	raspberry ADMIN calvin changeit superuser dbadmin sa`)

// Crack returns the common password that ok accepts. The user's name and an empty password are tried as well.
func Crack(user string, ok func(password string) bool) (string, bool) {
	for _, p := range []string{"", user, user + "123", user + "@123"} {
		if ok(p) {
			return p, true
		}
	}
	for _, p := range Common {
		if ok(p) {
			return p, true
		}
	}
	return "", false
}

// Hashed records a login whose password came as a hash. hash is in the form hashcat reads.
func Hashed(s *svc.Session, user, method, hash string, ok func(password string) bool) {
	more := []any{"method", method, "hash", hash}
	p, found := Crack(user, ok)
	if !found {
		more = append(more, "note", "sent, not readable")
	}
	Login(s, user, p, true, more...)
}

// MD5 is a hash in hexadecimal, for Digest authentication.
func MD5(s string) string {
	h := md5.Sum([]byte(s)) //nolint:gosec // the protocols chose it
	return hex.EncodeToString(h[:])
}

// Digest is the credential of an HTTP, SIP or RTSP Digest header.
type Digest struct{ User, Realm, Nonce, URI, Response, CNonce, NC, QOP string }

var (
	digestStart = regexp.MustCompile(`(?i)digest\s`)
	digestField = regexp.MustCompile(`(\w+)\s*=\s*(?:"([^"]*)"|([^\s,"]+))`)
)

// ParseDigest reads the header's value. ok is false when it is not Digest or has no user name.
func ParseDigest(v string) (d Digest, ok bool) {
	at := digestStart.FindStringIndex(v[:min(len(v), 4096)])
	if at == nil {
		return d, false
	}
	for _, m := range digestField.FindAllStringSubmatch(v[at[1]:min(len(v), 4096)], 32) {
		x := m[2] + m[3]
		switch strings.ToLower(m[1]) {
		case "username":
			d.User = x
		case "realm":
			d.Realm = x
		case "nonce":
			d.Nonce = x
		case "uri":
			d.URI = x
		case "response":
			d.Response = x
		case "cnonce":
			d.CNonce = x
		case "nc":
			d.NC = x
		case "qop":
			d.QOP = x
		}
	}
	return d, d.User != "" && d.Response != ""
}

// Is reports whether the password makes this response to method.
func (d Digest) Is(method, password string) bool {
	a, b := MD5(d.User+":"+d.Realm+":"+password), MD5(method+":"+d.URI)
	mid := d.Nonce
	if d.QOP != "" {
		mid += ":" + d.NC + ":" + d.CNonce + ":" + d.QOP
	}
	return strings.EqualFold(MD5(a+":"+mid+":"+b), d.Response)
}

// Log records the login.
func (d Digest) Log(s *svc.Session, method string) {
	Hashed(s, d.User, "digest", strings.Join([]string{d.User, d.Realm, method, d.URI, d.Nonce, d.CNonce, d.NC, d.QOP, d.Response}, "*"),
		func(p string) bool { return d.Is(method, p) })
}

var (
	ransomWord = regexp.MustCompile(`(?i)\b(btc|bitcoin|0\.\d+ ?(btc|bitcoin)|ransom|monero|xmr|decrypt\w*|leak(ed)?)\b|bc1[0-9a-z]{20,}`)
	ransomAsk  = regexp.MustCompile(`(?i)\b(pay|send|recover\w*|restore\w*|back(ed)?[ -]?up|contact|download(ed)?)\b`)
)

// Ransom tags the session and records text if it reads like a ransom note, or the name of a table holding one.
func Ransom(s *svc.Session, where, text string) bool {
	n := strings.ToLower(where)
	named := strings.Contains(n, "recover") && (strings.Contains(n, "read") || strings.Contains(n, "your")) || strings.Contains(n, "ransom")
	head := text[:min(len(text), 8192)]
	if len(text) < 16 || !named && (!ransomWord.MatchString(head) || !ransomAsk.MatchString(head)) {
		return false
	}
	s.Tag("ransom")
	Note(s, "ransom.note", "where", where, "text", text)
	return true
}
