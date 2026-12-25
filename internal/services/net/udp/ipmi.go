package udp

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // the protocol's
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
)

// ipmi is the management controller. A client is led as far as it goes: one of version 2 says which user it is after, and
// one of version 1.5 is offered only the kind of login that sends the password in clear. Nobody gets a session. All of its
// replies are longer than what asks for them, so that only an address known to be real sees one.
type ipmi struct {
	d  svc.Deps
	mu sync.Mutex
	m  map[netip.AddrPort]*handshake
}

// handshake is the start of a version 2 session.
type handshake struct {
	console, own uint32
	auth         byte
	salt         []byte // what both sides sign
	key          []byte
	user         string
	at           time.Time
}

const maxHandshakes = 256

// NewIPMI makes the IPMI service. It has no options.
func NewIPMI(d svc.Deps) (any, error) {
	return &ipmi{d: d, m: map[netip.AddrPort]*handshake{}}, wire.Options(d, "ipmi")
}

func (s *ipmi) Packet(_ context.Context, p *svc.Packet) []byte {
	b := p.Data
	if len(b) < 12 || b[0] != 6 || b[1] != 0 {
		wire.Payload(p.Sess, b, "not RMCP")
		return nil
	}
	switch b[3] {
	case 6: // ASF
		if string(b[4:8]) != "\x00\x00\x11\xbe" || b[8] != 0x80 {
			break
		}
		wire.Command(p.Sess, "presence ping")
		return fit(p, []byte{6, 0, 0xff, 6, 0, 0, 0x11, 0xbe, 0x40, b[9], 0, 16, 0, 0, 0x11, 0xbe, 0, 0, 0, 0, 0x81, 0, 0, 0, 0, 0, 0, 0})
	case 7:
		if reply, ok := s.message(p.Sess, b[4:]); ok && reply != nil {
			return fit(p, append([]byte{6, 0, 0xff, 7}, reply...))
		} else if ok {
			return nil
		}
	}
	wire.Payload(p.Sess, b, "not IPMI")
	return nil
}

var ipmiCommands = map[byte]string{0x01: "get device ID", 0x37: "get system GUID", 0x38: "get channel authentication capabilities", 0x39: "get session challenge", 0x3a: "activate session", 0x3b: "set session privilege", 0x3c: "close session", 0x54: "get channel cipher suites", 0x02: "chassis control", 0x47: "set user password", 0x45: "set user name"}

func text(b []byte) string { b, _, _ = bytes.Cut(b, []byte{0}); return string(b) }

// message records what is after the RMCP header, and says what comes after it in the answer.
func (s *ipmi) message(sess *svc.Session, b []byte) (reply []byte, ok bool) {
	if b[0] == 6 { // version 2: auth type, payload type, session, sequence, length
		if len(b) < 12 {
			return nil, false
		}
		kind, n := b[1]&0x3f, int(binary.LittleEndian.Uint16(b[10:]))
		b = b[12:]
		if n > len(b) {
			return nil, false
		}
		b = b[:n]
		switch kind {
		case 0:
			reply, ok = s.command(sess, b)
		case 0x10:
			reply, ok = s.open(sess, b)
		case 0x12:
			reply, ok = s.rakp1(sess, b)
		case 0x14:
			reply, ok = s.rakp3(sess, b)
		}
		if reply != nil {
			if kind != 0 {
				kind++
			}
			reply = append(binary.LittleEndian.AppendUint16([]byte{6, kind, 0, 0, 0, 0, 0, 0, 0, 0}, uint16(len(reply))), reply...)
		}
		return reply, ok
	}
	kind, at := b[0], 9 // version 1.5: auth type, sequence, session, then a code when there is a session
	pw := ""
	if kind != 0 {
		if len(b) < 26 {
			return nil, false
		}
		if at += 16; kind == 4 {
			pw = text(b[9:25])
		}
	}
	if len(b) <= at || int(b[at]) > len(b)-at-1 {
		return nil, false
	}
	if pw != "" {
		s.mu.Lock()
		h := s.m[sess.Src]
		s.mu.Unlock()
		user := ""
		if h != nil {
			user = h.user
		}
		wire.Login(sess, user, pw, false, "method", "IPMI 1.5", "session", hex.EncodeToString(b[5:9]))
	}
	if reply, ok = s.command(sess, b[at+1:][:b[at]]); reply != nil {
		reply = append(append(make([]byte, 9), byte(len(reply))), reply...)
	}
	return reply, ok
}

// command answers what a client asks before it has a session.
func (s *ipmi) command(sess *svc.Session, m []byte) ([]byte, bool) {
	if len(m) < 7 {
		return nil, false
	}
	cmd, data := m[5], m[6:len(m)-1]
	name := ipmiCommands[cmd]
	if name == "" {
		name = fmt.Sprintf("command %#02x/%#02x", m[1]>>2, cmd)
	}
	channel := byte(1)
	var out []byte
	switch {
	case cmd == 0x39 && len(data) == 17:
		user := text(data[1:])
		wire.Login(sess, user, "", false, "method", "IPMI 1.5")
		out = make([]byte, 20) // a session for now, and the challenge
		_, _ = rand.Read(out)
		s.keep(sess.Src, &handshake{user: user})
	case cmd == 0x38 && m[1]>>2 == 6:
		out = []byte{channel, 0x90, 4, 2, 0, 0, 0, 0} // version 2, or a password in clear; users have names
	case cmd == 0x54 && m[1]>>2 == 6 && len(data) == 3:
		if out = []byte{channel}; data[2]&0x3f == 0 {
			out = append(out, 0xc0, 3, 1, 0x41, 0x81, 0xc0, 17, 3, 0x44, 0x81)
		}
	}
	if name != "get session challenge" || out == nil {
		wire.Command(sess, name, "data", data)
	}
	if out == nil || m[1]>>2 != 6 {
		return nil, true
	}
	r := []byte{m[3], m[1]&^3 | 4 | m[4]&3, 0, m[0], m[4]&^3 | m[1]&3, cmd, 0}
	r[2] = -(r[0] + r[1])
	r = append(r, out...)
	sum := byte(0)
	for _, c := range r[3:] {
		sum -= c
	}
	return append(r, sum), true
}

func (s *ipmi) keep(src netip.AddrPort, h *handshake) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if h.at = time.Now(); len(s.m) >= maxHandshakes && s.m[src] == nil {
		var old netip.AddrPort
		for k, v := range s.m {
			if o := s.m[old]; o == nil || v.at.Before(o.at) {
				old = k
			}
		}
		delete(s.m, old)
	}
	s.m[src] = h
}

func (s *ipmi) find(src netip.AddrPort, own []byte) *handshake {
	s.mu.Lock()
	defer s.mu.Unlock()
	if h := s.m[src]; h != nil && h.own == binary.LittleEndian.Uint32(own) {
		return h
	}
	return nil
}

// open answers the request for a session. Of the ways to prove who one is there are the two that are left on a machine as
// new as this: that without any, which used to let everybody in, is refused.
func (s *ipmi) open(sess *svc.Session, b []byte) ([]byte, bool) {
	if len(b) > 12 && b[12]&0x3f == 0 {
		sess.Tag("ipmi-cipher-zero")
	}
	wire.Command(sess, "RMCP+ open session", "data", b)
	if len(b) < 32 {
		return nil, true
	}
	r := append([]byte{b[0], 0, 4, 0}, b[4:8]...)
	h := &handshake{console: binary.LittleEndian.Uint32(b[4:]), auth: b[12] & 0x3f}
	if h.auth != 1 && h.auth != 3 {
		return append([]byte{b[0], 0x11, 0, 0}, b[4:8]...), true
	}
	own := make([]byte, 4)
	_, _ = rand.Read(own)
	h.own = binary.LittleEndian.Uint32(own)
	s.keep(sess.Src, h)
	return append(append(r, own...), b[8:32]...), true
}

func (h *handshake) sign(parts ...[]byte) []byte {
	f := map[byte]func() hash.Hash{1: sha1.New, 3: sha256.New}[h.auth]
	m := hmac.New(f, h.key)
	for _, p := range parts {
		_, _ = m.Write(p)
	}
	return m.Sum(nil)
}

// rakp1 has the name. The answer proves that this side knows the password too, which is a flaw of the protocol that
// people collect: they guess the password at home. It is the one in the notes on the machine.
func (s *ipmi) rakp1(sess *svc.Session, b []byte) ([]byte, bool) {
	if len(b) < 28 || int(b[27]) > len(b)-28 {
		return nil, false
	}
	user := string(b[28:][:b[27]])
	sess.Tag("ipmi-hash-dump")
	wire.Login(sess, user, "", false, "method", "RAKP", "privilege", b[24]&15, "random", hex.EncodeToString(b[8:24]))
	h := s.find(sess.Src, b[4:8])
	if h == nil {
		return []byte{b[0], 2, 0, 0, 0, 0, 0, 0}, true // no such session
	}
	le := binary.LittleEndian
	head := le.AppendUint32([]byte{b[0], 0, 0, 0}, h.console)
	if user != "admin" {
		head[1] = 0x0d
		return head, true
	}
	random := make([]byte, 16)
	_, _ = rand.Read(random)
	id, _ := hex.DecodeString(strings.ReplaceAll(s.d.Machine.Own().UUID("bmc"), "-", ""))
	who := append([]byte{b[24], b[27]}, user...)
	n := *h
	n.user, n.key = user, make([]byte, 20)
	copy(n.key, world.Bait(s.d.Machine).IPMI)
	n.salt = append(le.AppendUint32(bytes.Clone(random), h.console), who...)
	s.keep(sess.Src, &n)
	proof := n.sign(le.AppendUint32(nil, h.console), le.AppendUint32(nil, h.own), b[8:24], random, id, who)
	return append(append(append(head, random...), id...), proof...), true
}

// rakp3 is from somebody who knows the password, or from one who found that the answer was signed with another.
func (s *ipmi) rakp3(sess *svc.Session, b []byte) ([]byte, bool) {
	var h *handshake
	if len(b) >= 8 {
		h = s.find(sess.Src, b[4:8])
	}
	if h == nil || h.key == nil || b[1] != 0 {
		wire.Command(sess, "RAKP 3", "data", b)
		return nil, true
	}
	status := byte(0x0f)
	if hmac.Equal(h.sign(h.salt), b[8:]) {
		wire.Login(sess, h.user, strings.TrimRight(string(h.key), "\x00"), true, "method", "RAKP")
		status = 1 // no session is free
	} else {
		wire.Command(sess, "RAKP 3", "data", b)
	}
	return binary.LittleEndian.AppendUint32([]byte{b[0], status, 0, 0}, h.console), true
}
