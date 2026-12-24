// Package ntlm is the server's half of an NTLM login. It learns who a client says it is, keeps its answer in the form
// that password crackers read, and looks for the password that explains the answer: with that it has the key of the
// session, so it can sign and encrypt as a real server does.
package ntlm

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/the-it-dept/honeypot/internal/identity"
)

// Build is the Windows that the machine runs.
const Build = 26100

const magic = "NTLMSSP\x00"

// Kinds of message.
const (
	Negotiate    = 1
	Authenticate = 3
)

const (
	flagUnicode     = 1
	flagExtended    = 1 << 19 // extended session security
	flagVersion     = 1 << 25
	flag128         = 1 << 29
	flagKeyExchange = 1 << 30
	// What Windows answers: Unicode, NTLM, sign, seal, always sign, extended security, target info, version, 128 bit, key
	// exchange, 56 bit, and that the target is a domain.
	flags = 0xe2898235
	// Of these it leaves out what the client did not ask for: all that is about protecting the session.
	optional = 0xe0088030
)

// Message is what a client's message says about it.
type Message struct {
	Kind        int
	User        string
	Domain      string
	Workstation string
	Version     string // "10.0.19041"
	Anonymous   bool   // it logs in as nobody

	lm, nt, key []byte // the two answers, and the session key it chose, encrypted
	flags       uint32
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
		if off+uint64(n) > uint64(len(b)) || n > 4096 { //nolint:gosec // both are small and positive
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
		m.flags = f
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
		m.lm, m.nt, m.key, m.flags = field(12), field(20), field(52), f
		m.Anonymous = m.User == "" && len(m.nt) == 0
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

// message2 is the server's message: a random challenge, and the machine's names, build and clock, which every scanner of
// Windows machines reads.
func message2(m *identity.Machine, c [8]byte, asked uint32) []byte {
	pair := func(b []byte, id uint16, v []byte) []byte {
		b = binary.LittleEndian.AppendUint16(b, id)
		b = binary.LittleEndian.AppendUint16(b, uint16(len(v))) //nolint:gosec // names of ours
		return append(b, v...)
	}
	target := encode(m.WinDomain)
	info := pair(nil, 2, target)
	info = pair(info, 1, encode(m.WinHostname))
	info = pair(info, 4, encode(m.WinDNSDomain))
	info = pair(info, 3, encode(m.WinHostname+"."+m.WinDNSDomain))
	info = pair(info, 5, encode(m.WinDNSDomain))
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
	b = binary.LittleEndian.AppendUint32(b, flags&(asked|^uint32(optional)))
	b = append(append(b, c[:]...), make([]byte, 8)...)
	b = at(b, len(info), head+len(target))
	b = append(b, 10, 0)
	b = binary.LittleEndian.AppendUint16(b, Build)
	b = append(b, 0, 0, 0, 15)
	return append(append(b, target...), info...)
}

// FileTime is Windows' count of 100 ns since 1601.
func FileTime(t time.Time) uint64 {
	return uint64(t.Unix()+11644473600)*10_000_000 + uint64(t.Nanosecond())/100 //nolint:gosec // after 1601
}
