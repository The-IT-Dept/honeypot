package ntlm

import (
	"bytes"
	"net/netip"

	"github.com/the-it-dept/honeypot/internal/svc"
)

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

// Next takes one ASN.1 value off b.
func Next(b []byte) (tag byte, body, rest []byte, ok bool) {
	if len(b) < 2 {
		return 0, nil, nil, false
	}
	tag = b[0]
	n, at := int(b[1]), 2
	if n >= 0x80 {
		k := n - 0x80
		if k < 1 || k > 3 || len(b) < 2+k {
			return 0, nil, nil, false
		}
		n = 0
		for _, x := range b[2 : 2+k] {
			n = n<<8 | int(x)
		}
		at += k
	}
	if n > len(b)-at {
		return 0, nil, nil, false
	}
	return tag, b[at : at+n], b[at+n:], true
}

// Field returns the content of the first value with a tag in a sequence, or nil.
func Field(b []byte, tag byte) []byte {
	for len(b) > 0 {
		t, body, rest, ok := Next(b)
		if !ok {
			return nil
		}
		if t == tag {
			return body
		}
		b = rest
	}
	return nil
}

// oid is 1.3.6.1.4.1.311.2.2.10, NTLM.
var oid = []byte{6, 10, 0x2b, 6, 1, 4, 1, 0x82, 0x37, 2, 2, 10}

// Offer is the SPNEGO message with which a server says it takes NTLM.
func Offer() []byte {
	return DER(0x60, []byte{6, 6, 0x2b, 6, 1, 5, 5, 2}, DER(0xa0, DER(0x30, DER(0xa0, DER(0x30, oid)))))
}

// Acceptor takes a client through a login, whether its messages come bare or in SPNEGO.
type Acceptor struct {
	d     svc.Deps
	src   netip.Addr
	need  bool
	ex    *Exchange
	bare  bool
	mechs []byte // the list of mechanisms as the client sent it, which both sides may sign
}

// Accept begins a login by a client at src. need is as for Finish.
func Accept(d svc.Deps, src netip.Addr, need bool) *Acceptor {
	return &Acceptor{d: d, src: src, need: need}
}

// Step takes a message of the client's. While login is nil the reply asks for the next one. ok is false when the
// message is none.
func (a *Acceptor) Step(b []byte) (reply []byte, login *Login, ok bool) {
	msg := Find(b)
	if msg == nil && (len(b) == 0 || b[0] != 0x60 && b[0] != 0xa1) {
		return nil, nil, false
	}
	if list := mechs(b); list != nil {
		a.mechs = list
	}
	m, ok := Parse(msg)
	switch {
	case msg == nil: // Kerberos, or a question: ask for NTLM
		return DER(0xa1, DER(0x30, []byte{0xa0, 3, 10, 1, 1}, DER(0xa1, oid))), nil, true
	case !ok:
		return nil, nil, false
	case m.Kind == Negotiate:
		a.ex, a.bare = Start(a.d, a.src), len(msg) == len(b)
		if reply = a.ex.Challenge(m); !a.bare {
			reply = DER(0xa1, DER(0x30, []byte{0xa0, 3, 10, 1, 1}, DER(0xa1, oid), DER(0xa2, DER(4, reply))))
		}
		return reply, nil, true
	case a.ex == nil: // an answer to no question
		return nil, nil, false
	}
	l := a.ex.Finish(m, a.need)
	a.ex = nil
	if !a.bare {
		reply = DER(0xa1, DER(0x30, []byte{0xa0, 3, 10, 1, 0}, a.sign(b, &l)))
	}
	return reply, &l, true
}

// sign returns the server's signature of the list of mechanisms if the client sent one, and leaves the session's
// ciphers as they are after that.
func (a *Acceptor) sign(b []byte, l *Login) []byte {
	tag, seq, _, ok := Next(b)
	if !ok || tag != 0xa1 || Field(Field(seq, 0x30), 0xa3) == nil || a.mechs == nil {
		return nil
	}
	s := l.Sealer()
	if s == nil {
		return nil
	}
	l.signed = true
	return DER(0xa3, DER(4, s.Sign(a.mechs)))
}

// mechs finds the list of mechanisms in a client's first SPNEGO message.
func mechs(b []byte) []byte {
	tag, body, _, ok := Next(b)
	if !ok || tag != 0x60 {
		return nil
	}
	if tag, list, _, ok := Next(Field(Field(Field(body, 0xa0), 0x30), 0xa0)); ok && tag == 0x30 {
		return DER(0x30, list)
	}
	return nil
}
