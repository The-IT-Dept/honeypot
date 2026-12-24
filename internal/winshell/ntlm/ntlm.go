// Package ntlm is the server's half of an NTLM login, enough to learn who a client says it is. Nothing here checks a
// password, and the client's answer to the challenge is not returned, so it cannot end up in a log.
package ntlm

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/winshell"
)

const magic = "NTLMSSP\x00"

// Kinds of message.
const (
	Negotiate    = 1
	Authenticate = 3
)

const (
	flagUnicode = 1
	flagVersion = 1 << 25
	// What Windows answers: Unicode, NTLM, sign, seal, always sign, extended security, target info, version, 128 bit, key
	// exchange, 56 bit, and that the target is a domain.
	flags = 0xe2898215
)

// Message is what a client's message says about it.
type Message struct {
	Kind        int
	User        string
	Domain      string
	Workstation string
	Version     string // "10.0.19041"
	Anonymous   bool   // it logs in as nobody
}

// Find returns the NTLM message inside b, which may be wrapped in SPNEGO or in nothing, or nil.
func Find(b []byte) []byte {
	i := bytes.Index(b, []byte(magic))
	if i < 0 || len(b)-i < 12 {
		return nil
	}
	return b[i:]
}

// Parse reads a client's message. ok is false for anything else.
func Parse(b []byte) (m Message, ok bool) {
	if len(b) < 16 || string(b[:8]) != magic {
		return m, false
	}
	field := func(at int) []byte {
		if at+8 > len(b) {
			return nil
		}
		n, off := int(binary.LittleEndian.Uint16(b[at:])), uint64(binary.LittleEndian.Uint32(b[at+4:]))
		if off+uint64(n) > uint64(len(b)) || n > 1024 { //nolint:gosec // both are small and positive
			return nil
		}
		return b[off:][:n]
	}
	version := func(at int, f uint32) {
		if f&flagVersion != 0 && at+8 <= len(b) && b[at] != 0 {
			m.Version = fmt.Sprintf("%d.%d.%d", b[at], b[at+1], binary.LittleEndian.Uint16(b[at+2:]))
		}
	}
	m.Kind = int(b[8])
	switch m.Kind {
	case Negotiate:
		f := binary.LittleEndian.Uint32(b[12:])
		// These two are never Unicode here.
		m.Domain, m.Workstation = narrow(field(16)), narrow(field(24))
		version(32, f)
	case Authenticate:
		if len(b) < 64 {
			return m, false
		}
		f := binary.LittleEndian.Uint32(b[60:])
		text := narrow
		if f&flagUnicode != 0 {
			text = wide
		}
		m.Domain, m.User, m.Workstation = text(field(28)), text(field(36)), text(field(44))
		m.Anonymous = m.User == "" && binary.LittleEndian.Uint16(b[20:]) == 0
		version(64, f)
	default:
		return m, false
	}
	return m, true
}

func narrow(b []byte) string {
	if utf8.Valid(b) {
		return string(bytes.TrimRight(b, "\x00"))
	}
	r := make([]rune, len(b))
	for i, c := range b {
		r[i] = rune(c)
	}
	return string(r)
}

func wide(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	return string(bytes.TrimRight([]byte(string(utf16.Decode(u))), "\x00"))
}

func encode(s string) []byte {
	var b []byte
	for _, u := range utf16.Encode([]rune(s)) {
		b = binary.LittleEndian.AppendUint16(b, u)
	}
	return b
}

// Challenge is the server's message: a random challenge, and the machine's names, build and clock, which every scanner
// of Windows machines reads.
func Challenge(m *identity.Machine) []byte {
	pair := func(b []byte, id uint16, v []byte) []byte {
		b = binary.LittleEndian.AppendUint16(b, id)
		b = binary.LittleEndian.AppendUint16(b, uint16(len(v))) //nolint:gosec // names of ours
		return append(b, v...)
	}
	target := encode(m.WinDomain)
	info := pair(nil, 2, target)
	info = pair(info, 1, encode(m.WinHostname))
	info = pair(info, 4, encode(winshell.Domain(m)))
	info = pair(info, 3, encode(winshell.FQDN(m)))
	info = pair(info, 5, encode(winshell.Domain(m)))
	info = pair(info, 7, binary.LittleEndian.AppendUint64(nil, FileTime(time.Now())))
	info = pair(info, 0, nil)

	const head = 56
	at := func(b []byte, n, off int) []byte {
		b = binary.LittleEndian.AppendUint16(b, uint16(n))      //nolint:gosec // as above
		b = binary.LittleEndian.AppendUint16(b, uint16(n))      //nolint:gosec // as above
		return binary.LittleEndian.AppendUint32(b, uint32(off)) //nolint:gosec // as above
	}
	b := binary.LittleEndian.AppendUint32([]byte(magic), 2)
	b = at(b, len(target), head)
	b = binary.LittleEndian.AppendUint32(b, flags)
	var c [8]byte
	_, _ = rand.Read(c[:])
	b = append(append(b, c[:]...), make([]byte, 8)...)
	b = at(b, len(info), head+len(target))
	b = append(b, 10, 0)
	b = binary.LittleEndian.AppendUint16(b, winshell.BuildNum)
	b = append(b, 0, 0, 0, 15)
	return append(append(b, target...), info...)
}

// FileTime is Windows' count of 100 ns since 1601.
func FileTime(t time.Time) uint64 {
	return uint64(t.Unix()+11644473600)*10_000_000 + uint64(t.Nanosecond())/100 //nolint:gosec // after 1601
}

// DER wraps b in an ASN.1 tag and length.
func DER(tag byte, parts ...[]byte) []byte {
	b := bytes.Join(parts, nil)
	switch n := len(b); {
	case n < 0x80:
		return append([]byte{tag, byte(n)}, b...)
	case n < 0x100:
		return append([]byte{tag, 0x81, byte(n)}, b...)
	default:
		return append([]byte{tag, 0x82, byte(n >> 8), byte(n)}, b...) //nolint:gosec // our own messages, below 64 KiB
	}
}

// oid is 1.3.6.1.4.1.311.2.2.10, NTLM.
var oid = []byte{6, 10, 0x2b, 6, 1, 4, 1, 0x82, 0x37, 2, 2, 10}

// Offer is the SPNEGO message with which a server says it takes NTLM.
func Offer() []byte {
	return DER(0x60, []byte{6, 6, 0x2b, 6, 1, 5, 5, 2}, DER(0xa0, DER(0x30, DER(0xa0, DER(0x30, oid)))))
}

// WrapChallenge puts a challenge in SPNEGO: accept-incomplete, NTLM.
func WrapChallenge(c []byte) []byte {
	return DER(0xa1, DER(0x30, []byte{0xa0, 3, 10, 1, 1}, DER(0xa1, oid), DER(0xa2, DER(4, c))))
}

// Done is SPNEGO's accept-completed.
func Done() []byte { return DER(0xa1, DER(0x30, []byte{0xa0, 3, 10, 1, 0})) }
