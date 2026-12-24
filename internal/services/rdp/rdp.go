// Package rdp is Remote Desktop as far as the login: it learns who connects, with what client, and the password when the
// client sends one, and then turns the user away as a server does whose administrator forgot to let them in.
package rdp

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/winshell"
	"github.com/the-it-dept/honeypot/internal/winshell/ntlm"
)

func init() { svc.Register("rdp", New) }

type server struct {
	d   svc.Deps
	nla bool
}

// New makes the service. Option "security": "tls" (the default) talks clients down to TLS alone, in which they send the
// password itself; "nla" insists on CredSSP as a new Windows does, and learns the user but not the password.
func New(d svc.Deps) (any, error) {
	s := &server{d: d}
	for k, v := range d.Options {
		switch {
		case k == "security" && v == "nla":
			s.nla = true
		case k == "security" && v == "tls":
		case k == "security":
			return nil, fmt.Errorf("rdp: option security: %q is not tls or nla", v)
		default:
			return nil, fmt.Errorf("rdp: there is no option %q", k)
		}
	}
	return s, nil
}

// What a client may ask for, and a server choose.
const (
	useTLS    = 1
	useHybrid = 2
)

func (s *server) Serve(ctx context.Context, c *svc.Conn) {
	c.Sess.SetPersona("windows")
	c.SetIdle(30 * time.Second)
	b, err := readTPKT(c)
	if err != nil {
		stray(c, b, err)
		return
	}
	r, ok := parseRequest(b)
	if !ok {
		stray(c, b, errNotRDP)
		return
	}
	c.Sess.Log(event.Event{Kind: "rdp.connect", User: r.user, Data: map[string]any{"protocols": r.names(), "negotiates": r.asks, "cookie": r.cookie}})
	choice := uint32(0)
	switch {
	case s.nla && r.protocols&useHybrid == 0:
		_ = writeTPKT(c, []byte{14, 0xd0, 0, 0, 0x12, 0x34, 0, 3, 0, 8, 0, 5, 0, 0, 0}) // HYBRID_REQUIRED_BY_SERVER
		return
	case s.nla || r.protocols&useTLS == 0 && r.protocols&useHybrid != 0:
		choice = useHybrid
	case r.protocols&useTLS != 0:
		choice = useTLS
	}
	confirm := []byte{6, 0xd0, 0, 0, 0x12, 0x34, 0}
	if r.asks {
		confirm = binary.LittleEndian.AppendUint32([]byte{14, 0xd0, 0, 0, 0x12, 0x34, 0, 2, 0x1f, 8, 0}, choice)
	}
	if writeTPKT(c, confirm) != nil {
		return
	}
	if choice != 0 {
		if c, ok = winshell.Secure(ctx, c, c, winshell.TLS(s.d)); !ok {
			return
		}
	}
	if choice == useHybrid {
		s.credSSP(c)
		return
	}
	s.connect(ctx, c, r.protocols)
}

var errNotRDP = errors.New("not a connection request")

// stray records bytes that are not RDP.
func stray(c *svc.Conn, b []byte, err error) {
	if len(b) > 0 {
		c.Sess.Log(event.Event{Kind: event.Payload, Data: map[string]any{"raw": b[:min(len(b), 1024)], "error": err.Error()}})
	}
}

// readTPKT reads one packet. After an error b holds what had come.
func readTPKT(r io.Reader) (b []byte, err error) {
	var h [4]byte
	n, err := io.ReadFull(r, h[:])
	if err != nil {
		return h[:n], err
	}
	size := int(binary.BigEndian.Uint16(h[2:]))
	if h[0] != 3 || size < 7 {
		return h[:], errors.New("not a TPKT packet")
	}
	b = make([]byte, size-4) // at most 64 KiB
	n, err = io.ReadFull(r, b)
	return b[:n], err
}

func writeTPKT(w io.Writer, b []byte) error {
	h := binary.BigEndian.AppendUint16([]byte{3, 0}, uint16(len(b)+4)) //nolint:gosec // our own packets are small
	_, err := w.Write(append(h, b...))
	return err
}

// request is an X.224 connection request.
type request struct {
	user      string // from the mstshash cookie, cut to 9 characters by Microsoft's own client
	cookie    string
	asks      bool // it holds a negotiation request
	protocols uint32
}

func (r request) names() []string {
	var out []string
	for i, n := range []string{"tls", "credssp", "rdstls", "credssp-ex", "entra"} {
		if r.protocols&(1<<i) != 0 {
			out = append(out, n)
		}
	}
	if out == nil {
		out = []string{"rdp"}
	}
	return out
}

func parseRequest(b []byte) (r request, ok bool) {
	if len(b) < 7 || b[1]&0xf0 != 0xe0 || int(b[0]) >= len(b) {
		return r, false
	}
	rest := b[7:]
	if i := bytes.Index(rest, []byte("\r\n")); i >= 0 && i < 1024 && bytes.HasPrefix(rest, []byte("Cookie:")) {
		r.cookie = strings.ToValidUTF8(strings.TrimSpace(string(rest[7:i])), "\uFFFD")
		if u, ok := strings.CutPrefix(r.cookie, "mstshash="); ok {
			r.user = u
		}
		rest = rest[i+2:]
	}
	if len(rest) >= 8 && rest[0] == 1 && binary.LittleEndian.Uint16(rest[2:]) == 8 {
		r.asks, r.protocols = true, binary.LittleEndian.Uint32(rest[4:])
	}
	return r, true
}

// credSSP takes a client through NTLM and then finds its password wrong, which is the only end there can be without
// knowing it.
func (s *server) credSSP(c *svc.Conn) {
	for range 4 {
		b, err := readDER(c)
		if err != nil {
			stray(c, b, err)
			return
		}
		ts, ok := parseTSRequest(b)
		if !ok {
			stray(c, b, errors.New("not a TSRequest"))
			return
		}
		version := []byte{byte(min(max(ts.version, 2), 6))}
		m, ok := ntlm.Parse(ntlm.Find(ts.token))
		switch {
		case ok && m.Kind == ntlm.Negotiate:
			tok := ntlm.Challenge(s.d.Machine)
			_, err = c.Write(ntlm.DER(0x30, ntlm.DER(0xa0, ntlm.DER(2, version)), ntlm.DER(0xa1, ntlm.DER(0x30, ntlm.DER(0x30, ntlm.DER(0xa0, ntlm.DER(4, tok)))))))
		case ok:
			c.Sess.Log(event.Event{Kind: event.Login, User: m.User, Client: m.Version, Data: map[string]any{"accepted": false, "method": "ntlm", "domain": m.Domain, "workstation": m.Workstation, "credssp": ts.version}})
			_, _ = c.Write(ntlm.DER(0x30, ntlm.DER(0xa0, ntlm.DER(2, version)), ntlm.DER(0xa4, ntlm.DER(2, []byte{0xc0, 0, 0, 0x6d}))))
			return
		default: // Kerberos, or nothing
			c.Sess.Log(event.Event{Kind: event.Login, Data: map[string]any{"accepted": false, "method": "credssp", "raw": ts.token[:min(len(ts.token), 256)]}})
			return
		}
		if err != nil {
			return
		}
	}
}

// readDER reads one ASN.1 value of at most 64 KiB.
func readDER(r io.Reader) ([]byte, error) {
	b := make([]byte, 2, 512)
	if n, err := io.ReadFull(r, b); err != nil {
		return b[:n], err
	}
	if b[0] != 0x30 {
		return b, errors.New("not ASN.1")
	}
	n := int(b[1])
	if n > 0x80 {
		k := n - 0x80
		if k > 3 {
			return b, errors.New("too long")
		}
		b = b[:2+k]
		if _, err := io.ReadFull(r, b[2:]); err != nil {
			return b[:2], err
		}
		n = 0
		for _, x := range b[2:] {
			n = n<<8 | int(x)
		}
	} else if n == 0x80 {
		return b, errors.New("no length")
	}
	if n > 64<<10 {
		return b, errors.New("too long")
	}
	body := make([]byte, n)
	k, err := io.ReadFull(r, body)
	return append(b, body[:k]...), err
}

// next takes one ASN.1 value off b.
func next(b []byte) (tag byte, body, rest []byte, ok bool) {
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

type tsRequest struct {
	version int
	token   []byte
}

func parseTSRequest(b []byte) (t tsRequest, ok bool) {
	tag, seq, _, ok := next(b)
	if !ok || tag != 0x30 {
		return t, false
	}
	for len(seq) > 0 {
		tag, v, rest, ok := next(seq)
		if !ok {
			return t, false
		}
		seq = rest
		switch tag {
		case 0xa0:
			if tag, n, _, ok := next(v); ok && tag == 2 && len(n) == 1 {
				t.version = int(n[0])
			}
		case 0xa1: // SEQUENCE OF SEQUENCE { [0] OCTET STRING }
			t.token = v
			for _, want := range []byte{0x30, 0x30, 0xa0, 4} {
				tag, v, _, ok := next(t.token)
				if !ok || tag != want {
					return t, false
				}
				t.token = v
			}
		}
	}
	return t, t.version > 0
}
