package accounts

import (
	"crypto/hmac"
	"crypto/sha256"
	hexa "encoding/hex"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/world"
)

// This file is version 4 of Amazon's signatures, as its documentation has it. The secrets of the pretend keys are known
// here, so that a signature with the wrong one is turned away as it is there.

// signature is what a request says of who sent it.
type signature struct {
	id, date, region, service, given, at string
	headers                              []string
	inURL                                bool
	expires                              int
}

func signed(q *http.Request) (s signature, ok bool) {
	h := q.Header.Get("Authorization")
	if rest, ok := strings.CutPrefix(h, "AWS4-HMAC-SHA256"); ok {
		var scope string
		for _, f := range strings.FieldsFunc(rest, func(r rune) bool { return r == ',' || r == ' ' }) {
			k, v, _ := strings.Cut(f, "=")
			switch k {
			case "Credential":
				scope = v
			case "SignedHeaders":
				s.headers = strings.Split(v, ";")
			case "Signature":
				s.given = v
			}
		}
		s.at = q.Header.Get("X-Amz-Date")
		return s, s.scope(scope)
	}
	v := q.URL.Query()
	if c := v.Get("X-Amz-Credential"); c != "" {
		s.inURL, s.given, s.at, s.headers = true, v.Get("X-Amz-Signature"), v.Get("X-Amz-Date"), strings.Split(v.Get("X-Amz-SignedHeaders"), ";")
		s.expires = number(v.Get("X-Amz-Expires"))
		return s, s.scope(c)
	}
	// Those of version 2 are only looked at for whose they are.
	if rest, ok := strings.CutPrefix(h, "AWS "); ok {
		s.id, _, _ = strings.Cut(rest, ":")
		return s, true
	}
	s.id = v.Get("AWSAccessKeyId")
	return s, s.id != ""
}

func (s *signature) scope(c string) bool {
	f := strings.Split(c, "/")
	if len(f) < 5 {
		s.id = f[0]
		return s.id != ""
	}
	f = append([]string{strings.Join(f[:len(f)-4], "/")}, f[len(f)-4:]...)
	s.id, s.date, s.region, s.service = f[0], f[1], f[2], f[3]
	return true
}

func mac(key []byte, s string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(s))
	return h.Sum(nil)
}

// Digest is SHA-256 in hexadecimal.
func Digest(b []byte) string { h := sha256.Sum256(b); return hexa.EncodeToString(h[:]) }

// escape writes a byte as %XX unless it is one that Amazon leaves alone.
func escape(s string, slash bool) string {
	var b strings.Builder
	for i := range len(s) {
		c := s[i]
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.IndexByte("-_.~", c) >= 0 || c == '/' && slash {
			b.WriteByte(c)
		} else {
			b.WriteString("%" + strings.ToUpper(hexa.EncodeToString([]byte{c})))
		}
	}
	return b.String()
}

// Escape writes a path in the escapes that Amazon signs.
func Escape(path string) string { return escape(path, true) }

// maxSigned is how many headers a signature may be of. One that is named again and again would be written as often.
const maxSigned = 60

// Sign gives the signature of a request: when is in the form 20060102T150405Z, path is as the service has it, and value
// gives what stands in a header.
func Sign(secret, when, region, service, method, path, query string, headers []string, value func(string) string, payload string) string {
	var l []string
	for _, p := range strings.Split(query, "&") {
		k, v, _ := strings.Cut(p, "=")
		if p == "" || k == "X-Amz-Signature" {
			continue
		}
		k2, err1 := url.PathUnescape(strings.ReplaceAll(k, "+", "%20"))
		v2, err2 := url.PathUnescape(strings.ReplaceAll(v, "+", "%20"))
		if err1 == nil && err2 == nil {
			k, v = escape(k2, false), escape(v2, false)
		}
		l = append(l, k+"="+v)
	}
	slices.Sort(l)
	head := ""
	for _, h := range headers[:min(len(headers), maxSigned)] {
		head += h + ":" + strings.Join(strings.Fields(value(h)), " ") + "\n"
	}
	if path == "" {
		path = "/"
	}
	request := method + "\n" + path + "\n" + strings.Join(l, "&") + "\n" + head + "\n" + strings.Join(headers, ";") + "\n" + payload
	date := when[:min(8, len(when))]
	text := "AWS4-HMAC-SHA256\n" + when + "\n" + date + "/" + region + "/" + service + "/aws4_request\n" + Digest([]byte(request))
	key := mac(mac(mac(mac([]byte("AWS4"+secret), date), region), service), "aws4_request")
	return hexa.EncodeToString(mac(key, text))
}

// valid reports whether a request was signed with the secret that goes with the key.
func (s signature) valid(secret string, q *http.Request, body []byte) bool {
	if s.given == "" || s.at == "" {
		return s.date == "" // version 2, which is taken at its word
	}
	sum := q.Header.Get("X-Amz-Content-Sha256")
	if sum == "" {
		sum = pick(s.inURL && s.service == "s3", "UNSIGNED-PAYLOAD", Digest(body))
	}
	value := func(h string) string {
		if h == "host" {
			return q.Host
		}
		if h == "content-length" && q.Header.Get(h) == "" {
			return pick(q.ContentLength < 0, "", itoa(q.ContentLength))
		}
		return strings.Join(q.Header.Values(h), ",")
	}
	path := q.URL.EscapedPath()
	for _, p := range []string{path, escape(path, true), escape(q.URL.Path, true), escape(escape(q.URL.Path, true), true)} { // clients are not of one mind
		if hmac.Equal([]byte(s.given), []byte(Sign(secret, s.at, s.region, s.service, q.Method, p, q.URL.RawQuery, s.headers, value, sum))) {
			return true
		}
	}
	return false
}

// late reports whether an address that was signed for a while is too old.
func (s signature) late(now time.Time) bool {
	t, err := time.Parse("20060102T150405Z", s.at)
	return s.inURL && (err != nil || now.After(t.Add(time.Duration(s.expires)*time.Second)))
}

// Presign makes an address that anybody may use for a while.
func Presign(k world.Keys, method, host, path, region string, now time.Time, seconds int) string {
	when := now.UTC().Format("20060102T150405Z")
	v := "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=" + escape(k.ID+"/"+when[:8]+"/"+region+"/s3/aws4_request", false) + "&X-Amz-Date=" + when + "&X-Amz-Expires=" + itoa(int64(seconds)) + "&X-Amz-SignedHeaders=host"
	if k.Token != "" {
		v += "&X-Amz-Security-Token=" + escape(k.Token, false)
	}
	path = escape(path, true)
	sig := Sign(k.Secret, when, region, "s3", method, path, v, []string{"host"}, func(string) string { return host }, "UNSIGNED-PAYLOAD")
	return "https://" + host + path + "?" + v + "&X-Amz-Signature=" + sig
}
