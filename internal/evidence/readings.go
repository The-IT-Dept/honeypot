package evidence

import (
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"strings"
)

// readings are a text and what is hidden in it: with the escapes of web addresses undone, twice, and every run of hex,
// base 32 or base 64 in those decoded. That is how stolen things are put into the name of a host or the path of a request.
func readings(s string) []string {
	out := []string{s}
	for range 2 {
		u, err := url.PathUnescape(out[len(out)-1])
		if err != nil || u == out[len(out)-1] {
			break
		}
		out = append(out, u)
	}
	for _, t := range out[:len(out):len(out)] {
		for _, run := range strings.FieldsFunc(t, func(r rune) bool {
			return (r < '0' || r > '9') && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && r != '+' && r != '/' && r != '-' && r != '_'
		}) {
			out = append(out, decoded(run)...)
			if strings.ContainsAny(run, "/-_") { // which stand in base 64 and between the parts of a path or a name
				for _, part := range strings.FieldsFunc(run, func(r rune) bool { return r == '/' || r == '-' || r == '_' }) {
					out = append(out, decoded(part)...)
				}
			}
		}
	}
	return out
}

func decoded(run string) (out []string) {
	if len(run) < wordKey {
		return nil
	}
	add := func(b []byte, err error) {
		if err == nil && len(b) >= wordKey {
			out = append(out, string(b))
		}
	}
	add(hex.DecodeString(run[:len(run)&^1]))
	four := strings.NewReplacer("-", "+", "_", "/").Replace(run)
	for skip := range 4 { // a tool that puts a name before the text and encodes both moves it
		if skip < len(four) {
			t := four[skip:]
			add(base64.RawStdEncoding.DecodeString(t[:len(t)&^3]))
			if skip == 0 && len(t)%4 > 1 {
				add(base64.RawStdEncoding.DecodeString(t))
			}
		}
	}
	add(base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(run)))
	return out
}
