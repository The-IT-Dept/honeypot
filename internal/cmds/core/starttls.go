package core

import (
	"io"
	"net"
	"strings"
)

// asksTLS has the server at the other end of c begin TLS, in the protocol that -starttls names. said is the last line of
// what it can do, which openssl shows; ok is false when TLS is not among that.
func asksTLS(c net.Conn, how string) (said string, ok bool) {
	b := make([]byte, 1)
	line := func() (string, bool) { // one byte at a time: what follows is no longer text
		var l strings.Builder
		for l.Len() < 2048 {
			if _, err := c.Read(b); err != nil {
				return l.String(), false
			}
			if l.WriteByte(b[0]); b[0] == '\n' {
				break
			}
		}
		return l.String(), true
	}
	has := false
	reply := func(last func(string) bool) bool { // to its last line
		for range 100 {
			l, ok := line()
			if !ok {
				return false
			}
			has = has || strings.Contains(strings.ToUpper(l), "STARTTLS")
			said = l
			if last(l) {
				return true
			}
		}
		return false
	}
	coded := func(l string) bool { return len(l) < 4 || l[3] != '-' }
	send := func(s string) { _, _ = io.WriteString(c, s) }
	switch how {
	case "smtp", "lmtp":
		if !reply(coded) {
			return "", false
		}
		send("EHLO mail.example.com\r\n")
		if !reply(coded) {
			return "", false
		}
		can := said
		send("STARTTLS\r\n")
		return can, reply(coded) && has
	case "ftp":
		if !reply(coded) {
			return "", false
		}
		send("AUTH TLS\r\n")
		return "", reply(coded)
	case "pop3":
		_, _ = line()
		send("STLS\r\n")
		l, _ := line()
		return "", strings.HasPrefix(l, "+OK")
	case "imap":
		_, _ = line()
		send(". STARTTLS\r\n")
		return "", reply(func(l string) bool { return strings.HasPrefix(l, ". ") })
	}
	return "", false
}
