package smb

import (
	"bytes"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/source"
	"github.com/the-it-dept/honeypot/internal/winshell/ntlm"
)

// SMB1 goes as far as the worms that spread through EternalBlue need. They ask whether the hole is there, make use of it,
// and then hand their program to the back door that this opens, DoublePulsar. Nothing here has the hole or the door: it
// all is answered as if, and what they send is kept.

// old is a client's state in SMB1.
type old struct {
	ex      *ntlm.Exchange
	accept  *ntlm.Acceptor
	key     uint32 // of the back door
	payload []byte // what is being handed to it
	grow    int64
	frames  int
}

const (
	oldHead    = 32
	maxPayload = 8 << 20
	maxOld     = 8192 // messages on a connection
	exploited  = 24 * time.Hour
)

// blown remembers which sources believe to have opened the back door.
type blown struct {
	mu sync.Mutex
	m  map[netip.Prefix]time.Time
}

func (b *blown) set(a netip.Addr) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.m == nil || len(b.m) >= 4096 {
		b.m = map[netip.Prefix]time.Time{}
	}
	b.m[source.Of(a)] = time.Now()
}

func (b *blown) has(a netip.Addr) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return time.Since(b.m[source.Of(a)]) < exploited
}

// reply1 answers an SMB1 message, whose header h is.
func reply1(h []byte, status uint32, words, data []byte) []byte {
	b := bytes.Clone(h[:oldHead])
	le.PutUint32(b[5:], status)
	b[9] |= 0x80
	clear(b[14:22])
	b = append(append(b, byte(len(words)/2)), words...)           //nolint:gosec // at most 34 bytes
	return append(le.AppendUint16(b, uint16(len(data))), data...) //nolint:gosec // short
}

// smb1 answers a client that speaks SMB1, or starts in it and also knows SMB2.
func (x *conn) smb1(b []byte) (ok bool) {
	if len(b) < 35 {
		return false
	}
	send := func(b []byte) bool { return b == nil || x.send(b, nil) == nil }
	if b[4] == 0x72 {
		return x.negotiate1(b, send)
	}
	o := x.old
	if o == nil || o.frames > maxOld {
		x.log(fmt.Sprintf("smb1 0x%02x", b[4]), map[string]any{"smb1": true, "raw": b[:min(len(b), 256)]})
		return false
	}
	o.frames++
	words, data := b[33:], []byte(nil)
	if n := 2 * int(b[32]); n+2 <= len(words) {
		words, data = words[:n], words[n+2:]
	}
	note := func(what string, more map[string]any) {
		more["smb1"] = true
		x.log(what, more)
	}
	switch b[4] {
	case 0x73:
		return send(x.setup1(b, words, data))
	case 0x75: // tree connect
		path := data
		if n := int(num16(words, 6)); n <= len(path) {
			path = path[n:]
		}
		p := x.text1(b, path, len(b)-len(path))
		note("connect "+p[strings.LastIndexByte(p, '\\')+1:], map[string]any{"path": p})
		if !strings.HasSuffix(strings.ToUpper(p), "IPC$") {
			return send(reply1(b, denied, nil, nil))
		}
		le.PutUint16(b[24:], 0x0800)
		return send(reply1(b, 0, []byte{0xff, 0, 0, 0, 1, 0}, []byte("IPC\x00\x00")))
	case 0x25: // Trans
		sub := num16(words, 28)
		note("trans", map[string]any{"subcommand": fmt.Sprintf("0x%04x", sub), "raw": b[:min(len(b), 256)]})
		if sub == 0x23 { // PeekNamedPipe on nothing: the usual test for MS17-010, and this answer means that it is there
			x.c.Sess.Tag("eternalblue")
			return send(reply1(b, 0xc0000205, nil, nil))
		}
		return send(reply1(b, 0xc0000008, nil, nil)) // invalid handle
	case 0xa0: // NT Trans, of a wrong size: EternalBlue itself
		x.c.Sess.Tag("eternalblue")
		note("nt trans", map[string]any{"raw": b[:min(len(b), 256)]})
		x.keep("nt trans", data)
		return send(reply1(b, 0, nil, nil))
	case 0x33: // Trans2, secondary: the rest of it, of which only the last is answered
		x.c.Sess.Tag("eternalblue")
		if o.payload = append(o.payload, data[:min(len(data), 64<<10)]...); len(o.payload) > 256<<10 {
			o.payload = o.payload[:256<<10]
		}
		x.blown.set(x.c.Sess.Src.Addr())
		if int(num16(words, 12))+int(num16(words, 8)) < int(num16(words, 2)) || len(data) < 4096 {
			return true
		}
		if o.frames > 12 && len(o.payload) > 15*4000 {
			note("eternalblue", map[string]any{"size": len(o.payload)})
			x.keep("eternalblue", o.payload)
			o.payload = nil
			return send(reply1(b, invalidParam, nil, nil))
		}
		return true
	case 0x32: // Trans2
		sub := num16(words, 28)
		if sub == 0x0e { // SESSION_SETUP, which no client uses, is how the back door is knocked on
			return send(x.door(b, words, note))
		}
		note("trans2", map[string]any{"subcommand": fmt.Sprintf("0x%04x", sub), "raw": b[:min(len(b), 256)]})
		return send(reply1(b, 0xc0000002, nil, nil)) // not implemented
	case 0x71, 0x74: // tree disconnect, logoff
		return send(reply1(b, 0, nil, nil))
	case 0x2b: // echo
		return send(reply1(b, 0, []byte{1, 0}, data))
	}
	note(fmt.Sprintf("smb1 0x%02x", b[4]), map[string]any{"raw": b[:min(len(b), 256)]})
	return send(reply1(b, 0xc0000002, nil, nil))
}

// negotiate1 goes over to SMB2 with whoever can, and otherwise takes NT LM 0.12 if the machine has it.
func (x *conn) negotiate1(b []byte, send func([]byte) bool) bool {
	var names []string
	for _, d := range bytes.Split(b[35:], []byte{2}) {
		if d = bytes.TrimRight(d, "\x00"); len(d) > 0 && len(names) < 32 {
			names = append(names, strings.ToValidUTF8(string(d), "\uFFFD"))
		}
	}
	x.log("negotiate", map[string]any{"smb1": true, "dialects": names})
	var pick uint16
	index := -1
	for i, n := range names {
		switch n {
		case "SMB 2.002":
			pick = max(pick, 0x0202)
		case "SMB 2.???":
			pick = 0x02ff
		case "NT LM 0.12":
			index = i
		}
	}
	if pick != 0 {
		h := make([]byte, headLen)
		copy(h, "\xfeSMB")
		if pick == 0x0202 {
			x.dialect = pick
		}
		return send(reply(h, 0, x.hello(pick, nil)))
	}
	x.c.Sess.Tag("smb1")
	if !x.smb1s || index < 0 || x.old != nil {
		return false // a Windows without SMB1 hangs up
	}
	x.old = &old{ex: ntlm.Start(x.d, x.c.Sess.Src.Addr()), key: rand.Uint32()} //nolint:gosec // it need not be secret
	x.c.SetIdle(time.Minute)
	extended := le.Uint16(b[10:])&0x0800 != 0
	caps := uint32(0x0001e3fc)
	if extended {
		caps |= 1 << 31
	}
	w := le.AppendUint16(nil, uint16(index)) //nolint:gosec // below 32
	w = append(w, 3, 50, 0, 1, 0)            // users log in, with a challenge
	for _, v := range []uint32{0x4104, 0x10000, 0, caps} {
		w = le.AppendUint32(w, v)
	}
	w = append(le.AppendUint64(w, ntlm.FileTime(time.Now())), 0, 0)
	if extended {
		return send(reply1(b, 0, append(w, 0), append(bytes.Clone(x.guid), ntlm.Offer()...)))
	}
	data := append(bytes.Clone(x.old.ex.Nonce()), wide(x.d.Machine.WinDomain+"\x00"+x.d.Machine.WinHostname+"\x00")...)
	return send(reply1(b, 0, append(w, 8), data))
}

// text1 is a string at an offset of a message, which is where it is padded to if it is UTF-16.
func (x *conn) text1(b, s []byte, at int) string {
	if le.Uint16(b[10:])&0x8000 == 0 {
		s, _, _ = bytes.Cut(s, []byte{0})
		return strings.ToValidUTF8(string(s), "\uFFFD")
	}
	if at%2 != 0 && len(s) > 0 {
		s = s[1:]
	}
	t, _, _ := strings.Cut(text(s), "\x00")
	return t
}

// setup1 is a login. The old kind has the two answers to the challenge in it, the newer one is as in SMB2.
func (x *conn) setup1(b, words, data []byte) []byte {
	o, m := x.old, x.d.Machine
	product := "Windows Server 2025 Datacenter "
	unicode := le.Uint16(b[10:])&0x8000 != 0
	tail := func(at int, more ...string) []byte {
		if !unicode {
			return []byte(strings.Join(append([]string{product + fmt.Sprint(ntlm.Build), product + "6.3"}, more...), "\x00") + "\x00")
		}
		pad := make([]byte, at%2)
		return append(pad, wide(strings.Join(append([]string{product + fmt.Sprint(ntlm.Build), product + "6.3"}, more...), "\x00")+"\x00")...)
	}
	var who *ntlm.Login
	var answer []byte
	if len(words) == 24 {
		blob, _ := cut(data, 0, int(num16(words, 14)))
		if o.accept == nil {
			o.accept = ntlm.Accept(x.d, x.c.Sess.Src.Addr(), false)
		}
		var good bool
		if answer, who, good = o.accept.Step(blob); !good {
			x.log("session setup", map[string]any{"smb1": true, "raw": b[:min(len(b), 256)]})
			return reply1(b, invalidParam, nil, nil)
		}
	} else {
		n, k := int(num16(words, 14)), int(num16(words, 16))
		lm, _ := cut(data, 0, n)
		nt, _ := cut(data, n, k)
		rest, _ := cut(data, n+k, max(0, len(data)-n-k))
		var user, domain string
		if unicode {
			if (len(b)-len(rest))%2 != 0 && len(rest) > 0 {
				rest = rest[1:]
			}
			f := append(strings.Split(text(rest), "\x00"), "", "")
			user, domain = f[0], f[1]
		} else {
			f := append(strings.Split(strings.ToValidUTF8(string(rest), "\uFFFD"), "\x00"), "", "")
			user, domain = f[0], f[1]
		}
		l := o.ex.Finish(ntlm.Bare(user, domain, bytes.Clone(lm), bytes.Clone(nt)), false)
		who = &l
	}
	le.PutUint16(b[28:], 0x0800)
	status := uint32(0)
	switch {
	case who == nil:
		status = more
	case who.Anonymous:
		who.OK = true
		fallthrough
	default:
		x.c.Sess.Log(event.Event{Kind: event.Login, User: who.User, Password: who.Password, Client: who.Version, Data: who.Data(map[string]any{"anonymous": who.Anonymous, "dialect": "NT LM 0.12"})})
		if !who.OK {
			return reply1(b, badLogin, nil, nil)
		}
		x.peer.User = who.Name()
	}
	if len(words) == 24 {
		w := le.AppendUint16([]byte{0xff, 0, 0, 0, 0, 0}, uint16(len(answer))) //nolint:gosec // short
		return reply1(b, status, w, append(answer, tail(oldHead+3+8+len(answer))...))
	}
	return reply1(b, 0, []byte{0xff, 0, 0, 0, 0, 0}, tail(oldHead+3+6, m.WinDomain))
}

// door is DoublePulsar, for whoever has just made its hole.
func (x *conn) door(b, words []byte, note func(string, map[string]any)) []byte {
	o := x.old
	x.c.Sess.Tag("doublepulsar")
	x.c.Sess.Tag("eternalblue")
	t := num32(words, 12)
	op := byte(t + t>>8 + t>>16 + t>>24) //nolint:gosec // the sum of its bytes is the command
	open := x.blown.has(x.c.Sess.Src.Addr())
	mid := le.Uint16(b[30:])
	answer := func(add uint16) []byte {
		r := reply1(b, 0xc0000002, nil, nil)
		le.PutUint16(r[30:], mid+add)
		if add != 0 {
			le.PutUint32(r[14:], o.key)
			r[18] = 1 // 64 bits
		}
		return r
	}
	what := map[byte]string{0x23: "ping", 0xc8: "exec", 0x77: "kill"}[op]
	if op != 0xc8 || !open {
		note("doublepulsar "+what, map[string]any{"open": open, "raw": b[:min(len(b), 256)]})
	}
	if !open {
		return answer(0)
	}
	if op != 0xc8 {
		return answer(16)
	}
	k := doorKey(o.key)
	args, _ := cut(b, int(num16(words, 20)), 12)
	data, _ := cut(b, int(num16(words, 24)), int(num16(words, 22)))
	total, at := num32(args, 0)^k, num32(args, 8)^k
	if total > maxPayload || int64(at)+int64(len(data)) > int64(total) {
		note("doublepulsar exec", map[string]any{"size": total, "raw": b[:min(len(b), 512)]})
		return answer(32)
	}
	if grow := int64(at) + int64(len(data)) - int64(len(o.payload)); grow > 0 {
		if x.c.Hold.Charge(grow) != nil {
			return answer(32)
		}
		o.grow += grow
		o.payload = append(o.payload, make([]byte, grow)...)
	}
	for i, c := range data {
		o.payload[int(at)+i] = c ^ byte(k>>(8*(i%4))) //nolint:gosec // one byte of it
	}
	if int(at)+len(data) == int(total) {
		x.keep("doublepulsar", o.payload)
		x.c.Hold.Release(o.grow)
		o.payload, o.grow = nil, 0
	}
	return answer(16)
}

// doorKey is what DoublePulsar encrypts with, made from the number it gives in place of a signature.
func doorKey(s uint32) uint32 {
	return 2*s ^ ((s&0xff00|s<<16)<<8 | (s>>16|s&0xff0000)>>8)
}

// keep stores something that would have run.
func (x *conn) keep(what string, b []byte) {
	if len(b) == 0 {
		return
	}
	sum, saved := x.d.Quarantine.Put(b)
	x.c.Sess.Log(event.Event{Kind: event.Payload, User: x.user(), SHA256: sum, Size: int64(len(b)), Data: map[string]any{"protocol": what, "saved": saved, "raw": b[:min(len(b), 256)]}})
}

// torn is a message that never was finished, on a connection that had no other. The exploit leaves some of those open to
// have a place for its first program.
func (x *conn) torn(b []byte) {
	x.c.Sess.Tag("eternalblue")
	x.blown.set(x.c.Sess.Src.Addr())
	x.keep("unfinished message", b)
}
