package httpx

import (
	"net/http"
	"net/url"
	"strings"
)

const maxFields = 1000 // in one query or form: PHP's limit

// Fields reads a query or a form as PHP, Java and the small servers of routers do. Go's own parser drops a field with a
// bare ";" or a broken "%" in it, which is what an injected command looks like when a worm sends it.
func Fields(s string) url.Values {
	v := url.Values{}
	for range maxFields {
		pair, rest, more := strings.Cut(s, "&")
		if k, x, _ := strings.Cut(pair, "="); k != "" {
			k = Unescape(k)
			v[k] = append(v[k], Unescape(x))
		}
		if !more {
			break
		}
		s = rest
	}
	return v
}

// Query are the fields of the request's address.
func Query(r *http.Request) url.Values { return Fields(r.URL.RawQuery) }

// Unescape decodes "+" and "%XX" where it is well formed, and leaves the rest alone.
func Unescape(s string) string {
	if !strings.ContainsAny(s, "%+") {
		return s
	}
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '+':
			b = append(b, ' ')
		case s[i] == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]):
			b = append(b, unhex(s[i+1])<<4|unhex(s[i+2]))
			i += 2
		default:
			b = append(b, s[i])
		}
	}
	return string(b)
}

func isHex(c byte) bool { return digit(c) || lower(c) >= 'a' && lower(c) <= 'f' }

func unhex(c byte) byte {
	if digit(c) {
		return c - '0'
	}
	return c&0xf + 9
}
