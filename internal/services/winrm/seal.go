package winrm

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/http"
	"strings"

	"github.com/the-it-dept/honeypot/internal/httpx"
)

// A client that logged in with NTLM encrypts what it sends, in two parts of a multipart message: what it was, and the
// signature with the ciphertext.
const (
	boundary = "--Encrypted Boundary"
	sealed   = `multipart/encrypted;protocol="application/HTTP-SPNEGO-session-encrypted";boundary="Encrypted Boundary"`
)

func encrypted(r *http.Request) bool {
	return strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "multipart/")
}

// body is the request's, decrypted.
func (x *conn) body(r *http.Request) []byte {
	if x.plain != nil {
		return x.plain
	}
	return httpx.Body(r)
}

// unseal decrypts a body. It returns false when it is not what this login encrypted.
func (x *conn) unseal(b []byte) bool {
	const what = "Content-Type: application/octet-stream\r\n"
	i := bytes.Index(b, []byte(what))
	if i < 0 || x.seal == nil {
		return false
	}
	b = bytes.TrimSuffix(bytes.TrimSuffix(b[i+len(what):], []byte("\r\n")), []byte(boundary+"--"))
	if len(b) < 20 || binary.LittleEndian.Uint32(b) != 16 {
		return false
	}
	text := bytes.Clone(b[20:])
	if !x.seal.Open(text, text, b[4:20]) {
		return false
	}
	x.plain = text
	return true
}

// send answers with a SOAP message, encrypted if the request was. Clients look for the tabs that Windows puts in.
func (x *conn) send(w *httpx.Response, code int, body string) {
	if x.plain == nil {
		w.Send(code, soap, body)
		return
	}
	b := []byte(body)
	sig := x.seal.Seal(b, b)
	w.Send(code, sealed, fmt.Sprintf("%s\r\n\tContent-Type: application/HTTP-SPNEGO-session-encrypted\r\n\tOriginalContent: type=%s;Length=%d\r\n%[1]s\r\n\tContent-Type: application/octet-stream\r\n\x10\x00\x00\x00%[4]s%[5]s%[1]s--\r\n",
		boundary, soap, len(body), sig, b))
}
