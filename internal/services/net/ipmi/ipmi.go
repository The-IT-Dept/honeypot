// Package ipmi is the management controller as ipmitool and its like talk to it over the network: version 2 with its
// handshake, and what is left of version 1.5. Its accounts, its sensors and the power of the server are those of the web
// interface.
package ipmi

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
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world/bmc"
)

func init() { svc.Register("ipmi", New) }

// service answers. Most of what it says before a session is longer than what asks for it, so that only an address known
// to be real sees that. After the handshake the client has shown where it is.
type service struct {
	d    svc.Deps
	u    bmc.Unit
	zero bool // lets anybody in who asks for no proof, as they all did once
	mu   sync.Mutex
	m    map[uint32]*session // by the number that this side gave it
	left map[string]bool     // who went away from an answer that was signed with the accepted password, not the noted one
}

// session is one, from the first question for it.
type session struct {
	src          netip.AddrPort
	console, own uint32
	auth         byte // how who one is is proved: 0 not at all, 1 SHA-1, 3 SHA-256
	seal, cipher byte // how each message is signed and encrypted
	salt         []byte
	key, sik     []byte
	theirs, ours []byte // the random numbers
	role         []byte // the privilege, the length of the name and the name
	user, pass   string
	level        byte
	up           bool
	old          bool // of version 1.5
	at           time.Time

	turn   sync.Mutex // held while a message of it is answered
	k1, k2 []byte

	mu  sync.Mutex // for what the serial port shares with that
	seq uint32
	sol *console
}

const (
	maxSessions = 256
	maxEach     = 6 // for one source
	idle        = 2 * time.Minute
)

// New makes the IPMI service. Options:
//
//	make  whose controller it is, as for bmc
func New(d svc.Deps) (any, error) {
	if err := wire.Options(d, "ipmi", "make"); err != nil {
		return nil, err
	}
	maker, err := wire.Choice(d, "ipmi", "make", bmc.Makes...)
	if err != nil {
		return nil, err
	}
	bmc.Unlock(d.Machine, d.Access)
	return &service{d: d, u: bmc.By(d.Machine, maker), zero: bmc.Zero(d.Machine), m: map[uint32]*session{}}, nil
}

// Rate implements svc.Paced: a client asks for each sensor by itself, and a terminal sends every key.
func (s *service) Rate() (per, burst float64) { return 40, 120 }

// more is by how much the longest answer that comes before a session, a hash, is longer than its question when the name in
// that is empty: any less, and those with short names never get in.
const more = 44

// MaxReply implements svc.Amplifies. No client gets as far as a session without an answer a little longer than what it
// sent, and scanners would find nothing here. On the wire that is half as much again, at Rate, with which nobody can
// flood anybody; what is longer goes only to those in a session, who have shown that the address is theirs.
func (s *service) MaxReply(n int) int { return n + more }

// Over implements svc.Paced.
func (s *service) Over(*svc.Packet) []byte { return nil }

func fit(p *svc.Packet, b []byte) []byte {
	if len(b) > p.Room {
		return nil
	}
	return b
}

func (s *service) see(p *svc.Packet) bmc.Controller { return bmc.See(s.d, p.Sess.Src.Addr(), s.u) }

// Packet implements svc.PacketService.
func (s *service) Packet(_ context.Context, p *svc.Packet) []byte {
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
		if reply, ok := s.message(p, b[4:]); ok && reply != nil {
			return fit(p, append([]byte{6, 0, 0xff, 7}, reply...))
		} else if ok {
			return nil
		}
	}
	wire.Payload(p.Sess, b, "not IPMI")
	return nil
}

func text(b []byte) string { b, _, _ = bytes.Cut(b, []byte{0}); return string(b) }

var le = binary.LittleEndian

// message records what is after the RMCP header, and says what comes after it in the answer.
func (s *service) message(p *svc.Packet, b []byte) (reply []byte, ok bool) {
	if b[0] != 6 {
		return s.version1(p, b)
	}
	// version 2: auth type, payload type, session, sequence, length
	if len(b) < 12 {
		return nil, false
	}
	kind, id, n := b[1], le.Uint32(b[2:]), int(le.Uint16(b[10:]))
	if n > len(b)-12 {
		return nil, false
	}
	if id != 0 {
		return s.inside(p, id, kind, b, n)
	}
	b = b[12:][:n]
	switch kind & 0x3f {
	case 0:
		reply, ok = s.command(p, nil, b)
	case 0x10:
		reply, ok = s.open(p, b)
	case 0x12:
		reply, ok = s.rakp1(p, b)
	case 0x14:
		reply, ok = s.rakp3(p, b)
	}
	if reply != nil {
		if kind &= 0x3f; kind != 0 {
			kind++
		}
		reply = append(le.AppendUint16([]byte{6, kind, 0, 0, 0, 0, 0, 0, 0, 0}, uint16(len(reply))), reply...)
	}
	return reply, ok
}

// version1 has: auth type, sequence, session, then a code when there is one.
func (s *service) version1(p *svc.Packet, b []byte) (reply []byte, ok bool) {
	kind, at, pw := b[0], 9, ""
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
	m := b[at+1:][:b[at]]
	x := s.find(p, le.Uint32(b[5:]))
	if x != nil {
		x.turn.Lock()
		defer x.turn.Unlock()
	}
	if pw != "" && (x == nil || !x.up) {
		in := false
		user := ""
		if x != nil {
			user = x.user
			_, in = s.see(p).Login(user, pw)
		}
		wire.Login(p.Sess, user, pw, in, "method", "IPMI 1.5", "session", hex.EncodeToString(b[5:9]))
		if x == nil {
			return nil, true
		}
		if !in {
			if len(m) < 7 {
				return nil, false
			}
			reply = answer(m, []byte{0x81}) // the name or the password is wrong
			return append(append(make([]byte, 9), byte(len(reply))), reply...), true
		}
		x.pass, x.level, x.up = pw, s.limit(p, user), true
	}
	if x != nil && x.up {
		if pw != x.pass { // each message has it
			return nil, true
		}
		p.Known()
	} else {
		x = nil
	}
	if reply, ok = s.command(p, x, m); reply == nil {
		return nil, ok
	}
	head := make([]byte, 9)
	if x != nil {
		x.mu.Lock()
		x.seq++
		head[0] = 4
		le.PutUint32(head[1:], x.seq)
		le.PutUint32(head[5:], x.own)
		head = append(head, make([]byte, 16)...)
		copy(head[9:], x.pass)
		x.mu.Unlock()
	}
	return append(append(head, byte(len(reply))), reply...), true
}

func (s *service) keep(x *session) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var old *session
	each, now := 0, time.Now()
	for k, v := range s.m {
		if now.Sub(v.at) > idle && (!v.talks() || now.Sub(v.at) > 10*idle) {
			v.ends()
			delete(s.m, k)
			continue
		}
		if v.src.Addr() == x.src.Addr() {
			each++
		}
		if old == nil || v.at.Before(old.at) {
			old = v
		}
	}
	if each >= maxEach { // its own oldest makes room
		old = nil
		for _, v := range s.m {
			if v.src.Addr() == x.src.Addr() && (old == nil || v.at.Before(old.at)) {
				old = v
			}
		}
	}
	if old != nil && (each >= maxEach || len(s.m) >= maxSessions) {
		old.ends()
		delete(s.m, old.own)
	}
	x.at = now
	s.m[x.own] = x
}

func (s *service) find(p *svc.Packet, id uint32) *session {
	s.mu.Lock()
	defer s.mu.Unlock()
	if x := s.m[id]; x != nil && x.src == p.Sess.Src {
		x.at = time.Now()
		return x
	}
	return nil
}

// limit is the most that a user may do.
func (s *service) limit(p *svc.Packet, user string) byte {
	u, _ := s.see(p).State().Find(user)
	return privilege(u.Role)
}

// talking is the session of the same source that has the serial port, of which there is one.
func (s *service) talking(src netip.Addr) *session {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, x := range s.m {
		if x.src.Addr() == src && x.talks() {
			return x
		}
	}
	return nil
}

func (s *service) drop(x *session) {
	s.mu.Lock()
	delete(s.m, x.own)
	s.mu.Unlock()
	x.ends()
}

// open answers the request for a session.
func (s *service) open(p *svc.Packet, b []byte) ([]byte, bool) {
	if len(b) > 12 && b[12]&0x3f == 0 {
		p.Sess.Tag("ipmi-cipher-zero")
	}
	wire.Command(p.Sess, "RMCP+ open session", "data", b)
	if len(b) < 32 {
		return nil, true
	}
	x := &session{src: p.Sess.Src, console: le.Uint32(b[4:]), auth: b[12] & 0x3f, seal: b[20] & 0x3f, cipher: b[28] & 0x3f}
	no := func(why byte) ([]byte, bool) { return append([]byte{b[0], why, 0, 0}, b[4:8]...), true }
	switch {
	case x.auth != 1 && x.auth != 3 && (x.auth != 0 || !s.zero):
		return no(0x11)
	case b[8] != 0 || b[16] != 1 || b[24] != 2:
		p.Sess.Tag("ipmi-odd-payload") // a type that does not belong there has opened some of them
		return no(4)
	case x.auth == 0 && x.seal != 0, x.seal != 0 && x.seal != 1 && x.seal != 4:
		return no(0x10)
	case x.cipher > 1, x.cipher != 0 && x.seal == 0:
		return no(0x12)
	}
	own := make([]byte, 4)
	_, _ = rand.Read(own)
	own[0] |= 1
	x.own = le.Uint32(own)
	s.keep(x)
	return append(append(append([]byte{b[0], 0, 4, 0}, b[4:8]...), own...), b[8:32]...), true
}

func (x *session) hash() func() hash.Hash {
	if x.auth == 3 {
		return sha256.New
	}
	return sha1.New
}

func sign(f func() hash.Hash, key []byte, parts ...[]byte) []byte {
	m := hmac.New(f, key)
	for _, p := range parts {
		_, _ = m.Write(p)
	}
	return m.Sum(nil)
}

// rakp1 has the name. The answer proves that this side knows the password too, which is a flaw of the protocol that
// people collect: they guess the password at home. It is the one that opens the web interface as well.
func (s *service) rakp1(p *svc.Packet, b []byte) ([]byte, bool) {
	if len(b) < 28 || int(b[27]) > len(b)-28 {
		return nil, false
	}
	user := string(b[28:][:b[27]])
	x := s.find(p, le.Uint32(b[4:]))
	if x != nil && x.old { // which has a challenge of its own to answer
		x = nil
	}
	if x == nil || x.auth != 0 { // which it keeps from its first message on
		p.Sess.Tag("ipmi-hash-dump")
	}
	wire.Login(p.Sess, user, "", false, "method", "RAKP", "privilege", b[24]&15, "random", hex.EncodeToString(b[8:24]))
	if x == nil {
		return []byte{b[0], 2, 0, 0, 0, 0, 0, 0}, true // no such session
	}
	head := le.AppendUint32([]byte{b[0], 0, 0, 0}, x.console)
	pass, known := s.see(p).Secret(user)
	if !known {
		head[1] = 0x0d
		return head, true
	}
	limit := s.limit(p, user)
	if b[24]&15 > limit {
		head[1] = 0x0a // more than the user may do
		return head, true
	}
	x.turn.Lock()
	defer x.turn.Unlock()
	if x.up {
		return []byte{b[0], 2, 0, 0, 0, 0, 0, 0}, true
	}
	pass = s.other(p, user, pass)
	x.user, x.pass, x.level = user, pass, or(b[24]&15, limit)
	x.key, x.theirs, x.ours = make([]byte, 20), bytes.Clone(b[8:24]), make([]byte, 16)
	_, _ = rand.Read(x.ours)
	copy(x.key, pass)
	x.role = append([]byte{b[24], b[27]}, user...)
	x.salt = append(le.AppendUint32(bytes.Clone(x.ours), x.console), x.role...)
	reply := append(append(head, x.ours...), s.u.GUID()...)
	if x.auth != 0 {
		reply = append(reply, sign(x.hash(), x.key, le.AppendUint32(nil, x.console), le.AppendUint32(nil, x.own), x.theirs, x.ours, s.u.GUID(), x.role)...)
	}
	return reply, true
}

// other is the password to sign with: this side does so first, and a client that knows another goes away without a word.
// Two are right on some controllers, so whoever comes back finds the one that was not tried the last time.
func (s *service) other(p *svc.Packet, user, pass string) string {
	noted, ok := s.see(p).Noted(user)
	if !ok || noted == pass {
		return pass
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k := p.Sess.Src.Addr().String() + " " + user
	turn := s.left[k]
	if s.left == nil || len(s.left) >= maxLeft && !turn {
		s.left = map[string]bool{}
	}
	s.left[k] = !turn
	if turn {
		return noted
	}
	return pass
}

// settle keeps the password that a client has just proved for its next session.
func (s *service) settle(x *session) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if k := x.src.Addr().String() + " " + x.user; s.left != nil {
		if _, ok := s.left[k]; ok {
			s.left[k] = !s.left[k]
		}
	}
}

const maxLeft = 4096

// rakp3 is from somebody who knows the password, or from one who found that the answer was signed with another.
func (s *service) rakp3(p *svc.Packet, b []byte) ([]byte, bool) {
	var x *session
	if len(b) >= 8 {
		x = s.find(p, le.Uint32(b[4:]))
	}
	if x == nil || x.old || b[1] != 0 {
		wire.Command(p.Sess, "RAKP 3", "data", b)
		return nil, true
	}
	x.turn.Lock()
	defer x.turn.Unlock()
	no := func(status byte) ([]byte, bool) {
		wire.Command(p.Sess, "RAKP 3", "data", b)
		return le.AppendUint32([]byte{b[0], status, 0, 0}, x.console), true
	}
	if x.up {
		return nil, true
	}
	if x.key == nil {
		p.Sess.Tag("ipmi-rakp-order") // some let in whoever leaves out the message before this
		return no(0x0f)
	}
	if x.auth != 0 && !hmac.Equal(sign(x.hash(), x.key, x.salt), b[8:]) {
		return no(0x0f)
	}
	head := le.AppendUint32([]byte{b[0], 0, 0, 0}, x.console)
	x.up = true
	p.Known()
	if x.auth == 0 {
		wire.Login(p.Sess, x.user, "", true, "method", "cipher zero")
		return head, true
	}
	s.settle(x)
	wire.Login(p.Sess, x.user, x.pass, true, "method", "RAKP")
	x.sik = sign(x.hash(), x.key, x.theirs, x.ours, x.role)
	x.k1, x.k2 = sign(x.hash(), x.sik, bytes.Repeat([]byte{1}, 20)), sign(x.hash(), x.sik, bytes.Repeat([]byte{2}, 20))
	return append(head, sign(x.hash(), x.sik, x.theirs, le.AppendUint32(nil, x.own), s.u.GUID())[:map[byte]int{1: 12, 3: 16}[x.auth]]...), true
}

// describe is a command for the record.
func describe(fn, cmd byte) string {
	if n := names[uint16(fn)<<8|uint16(cmd)]; n != "" {
		return n
	}
	return fmt.Sprintf("command %#02x/%#02x", fn, cmd)
}

// answer is a message in reply to m: a status, and what comes with it.
func answer(m, out []byte) []byte {
	r := []byte{m[3], m[1]&^3 | 4 | m[4]&3, 0, m[0], m[4]&^3 | m[1]&3, m[5]}
	r[2] = -(r[0] + r[1])
	r = append(r, out...)
	sum := byte(0)
	for _, c := range r[3:] {
		sum -= c
	}
	return append(r, sum)
}

// command answers a message, of a session or before there is one.
func (s *service) command(p *svc.Packet, x *session, m []byte) ([]byte, bool) {
	if len(m) < 7 {
		return nil, false
	}
	fn, cmd, data := m[1]>>2, m[5], m[6:len(m)-1]
	if x != nil {
		out := s.do(p, x, fn, cmd, data)
		if out == nil {
			return nil, true
		}
		return answer(m, out), true
	}
	name := describe(fn, cmd)
	var out []byte
	switch {
	case cmd == 0x39 && fn == 6 && len(data) == 17:
		user := text(data[1:])
		wire.Login(p.Sess, user, "", false, "method", "IPMI 1.5")
		y := &session{src: p.Sess.Src, user: user, old: true}
		out = make([]byte, 21) // a session for now, and the challenge
		_, _ = rand.Read(out[1:])
		out[1] |= 1
		y.own = le.Uint32(out[1:])
		s.keep(y)
		return answer(m, out), true
	case cmd == 0x38 && fn == 6:
		out = capabilities
	case cmd == 0x54 && fn == 6 && len(data) == 3:
		out = s.suites(data[2])
	}
	wire.Command(p.Sess, name, "data", data)
	if out == nil {
		return nil, true
	}
	return answer(m, append([]byte{0}, out...)), true
}

// capabilities are version 2, or a password in clear, and users with names.
var capabilities = []byte{1, 0x90, 4, 2, 0, 0, 0, 0}

func (s *service) suites(list byte) []byte {
	out := []byte{1}
	if list&0x3f == 0 {
		if s.zero {
			out = append(out, 0xc0, 0, 0, 0x40, 0x80)
		}
		out = append(out, 0xc0, 3, 1, 0x41, 0x81, 0xc0, 17, 3, 0x44, 0x81)
	}
	return out
}
